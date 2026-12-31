//! A disk on a port, as the shared block server sees it.

use alloc::{string::String, vec::Vec};

use gio::DeviceInfo;
use ioserver_disk::device::{BlockDevice, DeviceError};

use crate::controller::{Area, Command, Data, Fault, Hba, Port};
use crate::identify::Identity;
use crate::regs::{ATA_FLUSH, ATA_READ, ATA_WRITE};

pub struct Disk<H> {
    port: Port<H>,
    identity: Identity,
    read_only: bool,
    /// The disk's cache may hold writes: ours, or those of whoever had the
    /// disk before us.
    unflushed: bool,
    /// It lost its power, maybe, with such writes in it.
    lost: bool,
    /// The latest failure, for the log.
    fault: Option<Fault>,
}

impl<H: Hba> Disk<H> {
    pub(crate) fn new(port: Port<H>, identity: Identity, read_only: bool) -> Self {
        let read_only = read_only || !identity.flush;
        Self { port, identity, read_only, unflushed: true, lost: false, fault: None }
    }

    pub fn model(&self) -> String {
        self.identity.model()
    }

    /// The latest failure since the last call.
    pub fn take_fault(&mut self) -> Option<Fault> {
        self.fault.take()
    }

    fn run(&mut self, command: &Command<'_>) -> Result<(), Fault> {
        let result = self.port.run(&self.identity, command);
        self.lost |= self.port.take_dropped() && self.unflushed;
        if let Err(fault) = result {
            self.fault = Some(fault);
        }
        result
    }

    /// The transfer's sectors, if the disk has them all.
    fn sectors(&self, lba: u64, bytes: usize) -> Result<u64, DeviceError> {
        let size = self.identity.sector_bytes as usize;
        let sectors = (bytes / size) as u64;
        let fits = bytes.is_multiple_of(size) && lba.checked_add(sectors).is_some_and(|end| end <= self.identity.sectors);
        if fits { Ok(sectors) } else { Err(DeviceError::Io) }
    }

    fn sectors_per_command(&self) -> usize {
        Area::BUFFER_BYTES / self.identity.sector_bytes as usize
    }
}

impl<H: Hba> BlockDevice for Disk<H> {
    fn info(&self) -> DeviceInfo {
        DeviceInfo {
            lba_count: self.identity.sectors,
            block_size: u64::from(self.identity.sector_bytes),
            media_ro: self.read_only,
        }
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        if buf.len() <= Area::BUFFER_BYTES {
            // One command: the bytes come when it has succeeded.
            return self.read_into_scratch(lba, buf);
        }
        let mut whole = Vec::new();
        whole.try_reserve_exact(buf.len()).map_err(|_| DeviceError::Io)?;
        whole.resize(buf.len(), 0);
        self.read_into_scratch(lba, &mut whole)?;
        buf.copy_from_slice(&whole);
        Ok(())
    }

    fn read_into_scratch(&mut self, mut lba: u64, scratch: &mut [u8]) -> Result<(), DeviceError> {
        self.sectors(lba, scratch.len())?;
        let size = self.identity.sector_bytes as usize;
        for part in scratch.chunks_mut(self.sectors_per_command() * size) {
            let sectors = (part.len() / size) as u16;
            let command = Command { code: ATA_READ, lba, sectors, data: Data::In(part.len()) };
            self.run(&command).map_err(|_| DeviceError::Io)?;
            self.port.take_buffer(part);
            lba += u64::from(sectors);
        }
        Ok(())
    }

    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        if self.read_only {
            return Err(DeviceError::Io);
        }
        self.sectors(lba, buf.len())?;
        let size = self.identity.sector_bytes as usize;
        let mut written = 0;
        for part in buf.chunks(self.sectors_per_command() * size) {
            let sectors = (part.len() / size) as u16;
            let command = Command { code: ATA_WRITE, lba: lba + written, sectors, data: Data::Out(part) };
            // Before the command: a failed one may have written too.
            self.unflushed = true;
            if let Err(fault) = self.run(&command) {
                let uncertain = if fault == Fault::Absent { 0 } else { u64::from(sectors) };
                return Err(match written + uncertain {
                    0 => DeviceError::Io,
                    _ => DeviceError::IncompleteWrite { written, uncertain },
                });
            }
            written += u64::from(sectors);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        if self.read_only || !self.unflushed {
            return Ok(());
        }
        let flushed = self.run(&Command { code: ATA_FLUSH, lba: 0, sectors: 0, data: Data::None });
        // Said once: whoever wrote has to write again.
        let lost = core::mem::take(&mut self.lost);
        flushed.map_err(|_| DeviceError::Io)?;
        self.unflushed = false;
        if lost { Err(DeviceError::Io) } else { Ok(()) }
    }
}
