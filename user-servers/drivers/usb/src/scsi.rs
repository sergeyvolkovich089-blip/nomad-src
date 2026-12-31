//! SCSI direct-access commands used by the GIO volume. The 10-byte
//! command layouts were checked against usbh-scsi 0.1.0's command codec;
//! the 16-byte forms follow SBC-3 (READ CAPACITY(16) is SERVICE ACTION
//! IN(16) 0x9E/0x10).
//!
//! One BOT interface can serve several LUNs (card readers), so the
//! transport is shared: every LUN holds the same [`SharedBot`] and the
//! driver's single task serializes the commands.

use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use gio::DeviceInfo;
use ioserver_disk::device::{BlockDevice, DeviceError};

use crate::bot::{Bot, BulkTransport, Data, Error, TransferError};

const MAX_TRANSFER_BYTES: usize = 64 * 1024;
/// Commands a LUN may answer with UNIT ATTENTION before TEST UNIT READY
/// settles. Attach, bus reset and media change each queue one.
const ATTENTION_RETRIES: usize = 4;

const KEY_NOT_READY: u8 = 0x02;
const KEY_UNIT_ATTENTION: u8 = 0x06;
const ASC_MEDIUM_MAY_HAVE_CHANGED: u8 = 0x28;
const ASC_MEDIUM_NOT_PRESENT: u8 = 0x3a;

pub type SharedBot<T> = Rc<RefCell<Bot<T>>>;

/// Sense key and additional sense code of a failed command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sense {
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
}

/// The outcome of probing one LUN. Everything but `Ready` and `Absent`
/// is worth probing again later.
pub enum Probe<T> {
    Ready(ScsiDisk<T>),
    /// The LUN exists but reports no medium (an empty card slot).
    NoMedium,
    /// The medium is spinning up or otherwise not ready yet.
    NotReady,
    /// No direct-access device at this LUN.
    Absent,
}

enum Readiness {
    Ready,
    NoMedium,
    NotReady,
}

pub struct ScsiDisk<T> {
    bot: SharedBot<T>,
    lun: u8,
    info: DeviceInfo,
    model: String,
    removable: bool,
    lost: bool,
    read_buffer: Vec<u8>,
}

impl<T: BulkTransport> ScsiDisk<T> {
    /// Vendor and product as the device says them; may be empty.
    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn probe(shared: &SharedBot<T>, lun: u8) -> Result<Probe<T>, Error> {
        let mut bot = shared.borrow_mut();
        let mut inquiry = [0; 36];
        let inquiry_len = bot.execute(lun, &[0x12, 0, 0, 0, 36, 0], Data::In(&mut inquiry))?;
        if inquiry_len < 5 {
            return Err(Error::InvalidResponse);
        }
        // Peripheral qualifier 0 and device type 0: a connected disk.
        if inquiry[0] != 0 {
            return Ok(Probe::Absent);
        }
        let removable = inquiry[1] & 0x80 != 0;
        // Vendor and product, ASCII padded with spaces.
        let words = |field: &[u8]| String::from_utf8_lossy(field).trim_matches(|c: char| c <= ' ').into();
        let named: [String; 2] = [&inquiry[8..16], &inquiry[16..32]].map(words);
        let model = named.join(" ").trim().into();
        match test_ready(&mut bot, lun)? {
            Readiness::Ready => {}
            Readiness::NoMedium => return Ok(Probe::NoMedium),
            Readiness::NotReady => return Ok(Probe::NotReady),
        }

        let (last, block_size) = match read_capacity(&mut bot, lun) {
            Ok(capacity) => capacity,
            Err(Error::CommandFailed) => {
                return match readiness(request_sense(&mut bot, lun)?) {
                    Some(Readiness::NoMedium) => Ok(Probe::NoMedium),
                    Some(_) => Ok(Probe::NotReady),
                    None => Err(Error::CommandFailed),
                };
            }
            Err(error) => return Err(error),
        };
        if !block_size.is_power_of_two() || !(512..=4096).contains(&block_size) {
            return Err(Error::InvalidResponse);
        }
        let lba_count = last.checked_add(1).ok_or(Error::InvalidResponse)?;

        let mut mode = [0; 4];
        // Ask only for the MODE SENSE(6) header, which carries write protection.
        let media_ro = match bot.execute(lun, &[0x1a, 0x08, 0x3f, 0, 4, 0], Data::In(&mut mode)) {
            Ok(size) if size >= 3 => mode[2] & 0x80 != 0,
            Ok(_) => true,
            Err(Error::CommandFailed) => true,
            Err(error) => return Err(error),
        };
        let media_ro = if media_ro {
            true
        } else {
            match bot.execute(lun, &flush_cdb(), Data::None) {
                Ok(_) => false,
                Err(Error::CommandFailed) => true,
                Err(error) => return Err(error),
            }
        };
        drop(bot);
        Ok(Probe::Ready(Self {
            bot: shared.clone(),
            lun,
            info: DeviceInfo {
                block_size: u64::from(block_size),
                lba_count,
                media_ro,
            },
            model,
            removable,
            lost: false,
            read_buffer: Vec::new(),
        }))
    }

    /// The medium left or may have been swapped. The disk refuses all
    /// further I/O; the driver withdraws it and probes the LUN again.
    pub fn medium_lost(&self) -> bool {
        self.lost
    }

    /// Polls a removable medium with TEST UNIT READY, so an ejected card
    /// is noticed while FS is idle. Marks the disk lost as I/O would.
    pub fn check_medium(&mut self) {
        if self.removable && !self.lost {
            let _ = self.command(|bot, lun| bot.execute(lun, &[0; 6], Data::None));
        }
    }

    fn block_range(&self, lba: u64, bytes: usize) -> Result<usize, DeviceError> {
        let block_size = self.info.block_size as usize;
        let blocks = bytes / block_size;
        if self.lost
            || bytes == 0
            || !bytes.is_multiple_of(block_size)
            || !lba.checked_add(blocks as u64).is_some_and(|end| end <= self.info.lba_count)
        {
            return Err(DeviceError::Io);
        }
        Ok(MAX_TRANSFER_BYTES / block_size * block_size)
    }

    /// Runs one command, retrying once after a plain UNIT ATTENTION
    /// (such as a power-on or bus reset). Attention for a medium change,
    /// a missing medium and a gone device mark the disk lost.
    fn command(
        &mut self,
        mut run: impl FnMut(&mut Bot<T>, u8) -> Result<usize, Error>,
    ) -> Result<usize, DeviceError> {
        let mut bot = self.bot.borrow_mut();
        for _ in 0..2 {
            match run(&mut bot, self.lun) {
                Ok(processed) => return Ok(processed),
                Err(Error::CommandFailed) => {}
                Err(Error::Transfer(TransferError::Disconnected)) => {
                    self.lost = true;
                    return Err(DeviceError::Io);
                }
                Err(_) => return Err(DeviceError::Io),
            }
            match request_sense(&mut bot, self.lun) {
                Ok(sense) if sense.key == KEY_UNIT_ATTENTION && sense.asc != ASC_MEDIUM_MAY_HAVE_CHANGED => {}
                Ok(sense) if sense.key == KEY_UNIT_ATTENTION
                    || (sense.key == KEY_NOT_READY && sense.asc == ASC_MEDIUM_NOT_PRESENT) =>
                {
                    self.lost = true;
                    return Err(DeviceError::Io);
                }
                Err(Error::Transfer(TransferError::Disconnected)) => {
                    self.lost = true;
                    return Err(DeviceError::Io);
                }
                _ => return Err(DeviceError::Io),
            }
        }
        Err(DeviceError::Io)
    }
}

impl<T: BulkTransport> BlockDevice for ScsiDisk<T> {
    fn info(&self) -> DeviceInfo {
        self.info
    }

    fn read(&mut self, mut lba: u64, bytes: &mut [u8]) -> Result<(), DeviceError> {
        let batch = self.block_range(lba, bytes.len())?;
        let block_size = self.info.block_size as usize;
        self.read_buffer.try_reserve_exact(bytes.len().saturating_sub(self.read_buffer.len()))
            .map_err(|_| DeviceError::Io)?;
        let mut staged = core::mem::take(&mut self.read_buffer);
        staged.resize(bytes.len(), 0);
        let result = (|| {
            for chunk in staged.chunks_mut(batch) {
                let count = (chunk.len() / block_size) as u16;
                let (cdb, length) = rw_cdb(false, lba, count);
                let processed = self.command(|bot, lun| bot.execute(lun, &cdb[..length], Data::In(&mut *chunk)))?;
                if processed != chunk.len() {
                    return Err(DeviceError::Io);
                }
                lba += u64::from(count);
            }
            Ok(())
        })();
        if result.is_ok() {
            bytes.copy_from_slice(&staged);
        }
        self.read_buffer = staged;
        result
    }

    fn write(&mut self, mut lba: u64, bytes: &[u8]) -> Result<(), DeviceError> {
        if self.info.media_ro {
            return Err(DeviceError::Io);
        }
        let batch = self.block_range(lba, bytes.len())?;
        let block_size = self.info.block_size as usize;
        let first = lba;
        for chunk in bytes.chunks(batch) {
            let count = (chunk.len() / block_size) as u16;
            let (cdb, length) = rw_cdb(true, lba, count);
            let processed = self.command(|bot, lun| bot.execute(lun, &cdb[..length], Data::Out(chunk)));
            if processed != Ok(chunk.len()) {
                return Err(DeviceError::IncompleteWrite {
                    written: lba - first,
                    uncertain: u64::from(count),
                });
            }
            lba += u64::from(count);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        if self.info.media_ro {
            return Ok(());
        }
        if self.lost {
            return Err(DeviceError::Io);
        }
        self.command(|bot, lun| bot.execute(lun, &flush_cdb(), Data::None)).map(|_| ())
    }
}

/// REQUEST SENSE in fixed (0x70/0x71) or descriptor (0x72/0x73) format.
pub fn request_sense<T: BulkTransport>(bot: &mut Bot<T>, lun: u8) -> Result<Sense, Error> {
    let mut sense = [0; 18];
    let length = bot.execute(lun, &[0x03, 0, 0, 0, 18, 0], Data::In(&mut sense))?;
    match sense[0] & 0x7f {
        0x70 | 0x71 if length >= 14 => Ok(Sense { key: sense[2] & 0x0f, asc: sense[12], ascq: sense[13] }),
        0x72 | 0x73 if length >= 4 => Ok(Sense { key: sense[1] & 0x0f, asc: sense[2], ascq: sense[3] }),
        _ => Err(Error::InvalidResponse),
    }
}

fn readiness(sense: Sense) -> Option<Readiness> {
    match (sense.key, sense.asc) {
        (KEY_NOT_READY, ASC_MEDIUM_NOT_PRESENT) => Some(Readiness::NoMedium),
        (KEY_NOT_READY, _) | (KEY_UNIT_ATTENTION, _) => Some(Readiness::NotReady),
        _ => None,
    }
}

fn test_ready<T: BulkTransport>(bot: &mut Bot<T>, lun: u8) -> Result<Readiness, Error> {
    for _ in 0..ATTENTION_RETRIES {
        match bot.execute(lun, &[0; 6], Data::None) {
            Ok(_) => return Ok(Readiness::Ready),
            Err(Error::CommandFailed) => {}
            Err(error) => return Err(error),
        }
        let sense = request_sense(bot, lun)?;
        if sense.key == KEY_UNIT_ATTENTION {
            continue;
        }
        return readiness(sense).ok_or(Error::CommandFailed);
    }
    Ok(Readiness::NotReady)
}

/// Last LBA and block size. READ CAPACITY(10) saturates at 0xFFFFFFFF
/// on media past 2 TiB (at 512-byte blocks); READ CAPACITY(16) follows.
fn read_capacity<T: BulkTransport>(bot: &mut Bot<T>, lun: u8) -> Result<(u64, u32), Error> {
    let mut capacity = [0; 8];
    let mut cdb = [0; 10];
    cdb[0] = 0x25;
    if bot.execute(lun, &cdb, Data::In(&mut capacity))? != capacity.len() {
        return Err(Error::InvalidResponse);
    }
    let last = u32::from_be_bytes(capacity[..4].try_into().unwrap());
    let block_size = u32::from_be_bytes(capacity[4..].try_into().unwrap());
    if last != u32::MAX {
        return Ok((u64::from(last), block_size));
    }
    let mut capacity = [0; 32];
    let mut cdb = [0; 16];
    cdb[0] = 0x9e;
    cdb[1] = 0x10;
    cdb[10..14].copy_from_slice(&(capacity.len() as u32).to_be_bytes());
    if bot.execute(lun, &cdb, Data::In(&mut capacity))? < 12 {
        return Err(Error::InvalidResponse);
    }
    Ok((
        u64::from_be_bytes(capacity[..8].try_into().unwrap()),
        u32::from_be_bytes(capacity[8..12].try_into().unwrap()),
    ))
}

/// READ/WRITE(10) while the range fits 32-bit LBAs, otherwise (16).
fn rw_cdb(write: bool, lba: u64, count: u16) -> ([u8; 16], usize) {
    let mut command = [0; 16];
    if lba + u64::from(count) <= 1 << 32 {
        command[0] = if write { 0x2a } else { 0x28 };
        command[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
        command[7..9].copy_from_slice(&count.to_be_bytes());
        (command, 10)
    } else {
        command[0] = if write { 0x8a } else { 0x88 };
        command[2..10].copy_from_slice(&lba.to_be_bytes());
        command[10..14].copy_from_slice(&u32::from(count).to_be_bytes());
        (command, 16)
    }
}

fn flush_cdb() -> [u8; 10] {
    let mut command = [0; 10];
    command[0] = 0x35; // SYNCHRONIZE CACHE(10), IMMED clear.
    command
}
