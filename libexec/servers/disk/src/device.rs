//! Block devices behind one trait — the server's device half.
//!
//! The monolithic exception holds its device authority itself (device,
//! IRQ and DMA capabilities), so the device is private server state: the
//! [`BlockDevice`] trait is the seam the backends implement (the virtio-blk
//! backend, the hand-rolled AHCI one) and the request dispatcher never
//! sees below it.

use gio::DeviceInfo;

/// Why a device operation failed. The dispatcher maps every variant to
/// the protocol's `GIO_E_IO` — the device's internal reasons are its own
/// (they surface in server logs, not in the client ABI).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    /// A read/flush failed, or a write was refused without changing its blocks.
    Io,
    /// The write accepted a leading run of blocks, followed by an attempted
    /// run whose contents are unknown. The remaining blocks were untouched.
    /// Either run may be empty. Durability still requires a successful flush.
    IncompleteWrite { written: u64, uncertain: u64 },
}

/// One block device, in the server's own terms: LBA-addressed blocks of
/// [`DeviceInfo::block_size`] bytes. Reads publish bytes only on full success.
/// Writes report any known or possible partial effect through
/// [`DeviceError::IncompleteWrite`].
pub trait BlockDevice {
    /// The volume description (`INFO`'s source of truth). Must agree with
    /// what `read`/`write` accept: a transfer is in bounds iff
    /// `lba + count <= lba_count` in `block_size` units.
    fn info(&self) -> DeviceInfo;

    /// Reads `buf.len() / block_size` blocks starting at `lba`. The
    /// buffer length is always a whole number of blocks (the dispatcher
    /// checks before calling).
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError>;

    /// Reads into private scratch space whose contents the caller discards
    /// on error. Devices may fill it incrementally to avoid staging twice.
    fn read_into_scratch(&mut self, lba: u64, scratch: &mut [u8]) -> Result<(), DeviceError> {
        self.read(lba, scratch)
    }

    /// Writes `buf.len() / block_size` blocks at `lba`.
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError>;

    /// Writes `buf.len() / block_size` blocks at `lba` with the FUA
    /// guarantee: the transfer reaches non-volatile media before the call
    /// returns, whatever volatile caches sit in between. The default is
    /// the honest two-step emulation — write, then flush — so no
    /// implementor is forced to change; a backend with a hardware
    /// write-with-FUA command may override with that single step. The
    /// block cache overrides to bypass its dirty tier (ЗД-1: the ordered
    /// journal's commit block must not wait behind pending dirty lines).
    fn write_fua(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        self.write(lba, buf)?;
        self.flush().map_err(|_| DeviceError::IncompleteWrite {
            written: buf.len() as u64 / self.info().block_size,
            uncertain: 0,
        })
    }

    /// Forces volatile media caches.
    fn flush(&mut self) -> Result<(), DeviceError>;
}

/// A RAM disk — the host-test stand-in (and the shape the first QEMU
/// smoke will compare the virtio backend against): plain memory with
/// block semantics and an optional read-only medium.
pub struct MemDevice {
    block_size: u64,
    media_ro: bool,
    data: alloc::vec::Vec<u8>,
}

impl MemDevice {
    /// A zero-filled RAM disk of `blocks` blocks.
    pub fn new(blocks: u64, block_size: u64, media_ro: bool) -> Self {
        Self {
            block_size,
            media_ro,
            data: alloc::vec::from_elem(0, (blocks * block_size) as usize),
        }
    }

    /// Fills the whole disk with a repeating byte (test scaffolding).
    pub fn fill(&mut self, byte: u8) {
        self.data.fill(byte);
    }
}

impl BlockDevice for MemDevice {
    fn info(&self) -> DeviceInfo {
        DeviceInfo {
            lba_count: (self.data.len() as u64) / self.block_size,
            block_size: self.block_size,
            media_ro: self.media_ro,
        }
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        let bytes = buf.len();
        let start = lba
            .checked_mul(self.block_size)
            .ok_or(DeviceError::Io)? as usize;
        if start + bytes > self.data.len() {
            return Err(DeviceError::Io);
        }
        buf.copy_from_slice(&self.data[start..start + bytes]);
        Ok(())
    }

    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        if self.media_ro {
            return Err(DeviceError::Io);
        }
        let bytes = buf.len();
        let start = lba
            .checked_mul(self.block_size)
            .ok_or(DeviceError::Io)? as usize;
        if start + bytes > self.data.len() {
            return Err(DeviceError::Io);
        }
        self.data[start..start + bytes].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        Ok(())
    }
}
