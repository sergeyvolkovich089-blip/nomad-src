//! The request dispatcher: protocol validation, frame coverage, replies.

use gio::{DeviceInfo, Reply, Request};

use crate::device::{BlockDevice, DeviceError};

/// The client buffer the server sees after resolving a request's frame
/// capability. The syscall-facing half of the server turns the frame cap
/// into this (map the frame, learn its authority); host tests build it
/// directly over plain slices.
pub struct ClientBuffer<'a> {
    pub bytes: &'a mut [u8],
    /// The frame capability is read-only: the device may *read* the
    /// buffer but never write it (the hardened write path — and the
    /// refusal for `READ`, which needs the device to fill the buffer).
    pub read_only: bool,
}

/// One served volume: a device plus its frozen description (`INFO`
/// answers from the same snapshot the bounds checks use, so a device
/// cannot change the rules mid-flight).
pub struct Volume<D: BlockDevice> {
    device: D,
    info: DeviceInfo,
}

impl<D: BlockDevice> Volume<D> {
    /// Wraps a device. Refuses a device whose description has a zero
    /// block size (not a volume — see `DeviceInfo::decode_result1`).
    pub fn new(device: D) -> Result<Self, DeviceError> {
        let info = device.info();
        if info.block_size == 0 {
            return Err(DeviceError::Io);
        }
        Ok(Self { device, info })
    }

    /// The frozen volume description.
    pub fn info(&self) -> &DeviceInfo {
        &self.info
    }

    /// The device, mutably (server-internal: diagnostics, backend bring-up).
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    /// Serves one request: validates the words against the frozen
    /// description, resolves the buffer semantics, runs the device, and
    /// answers. Every failure replies with the request's tag echoed — a
    /// caller with several requests in flight always knows which one
    /// failed. Transfers are all-or-nothing *as claimed*: a device
    /// error mid-transfer is reported (`GIO_E_IO`) with nothing claimed
    /// transferred. The frame's own bytes on that error path are
    /// unspecified — a READ that filled two of eight blocks before the
    /// failing third leaves those two in the client's window (the
    /// 2026-11-14 audit; staging the whole transfer would double the
    /// buffer cost — the honest contract is this note, not the copy).
    pub fn serve(&mut self, req: Request, buf: Option<ClientBuffer<'_>>) -> Reply {
        let tag = req.tag;
        if let Err(status) = req.validate(&self.info) {
            return Reply::err(tag, status);
        }
        match req.opcode {
            gio::GIO_OP_INFO => Reply::info(tag, &self.info),
            gio::GIO_OP_FLUSH => match self.device.flush() {
                Ok(()) => Reply::ok(tag, 0, 0),
                Err(_) => Reply::err(tag, gio::GIO_E_IO),
            },
            gio::GIO_OP_READ | gio::GIO_OP_WRITE | gio::GIO_OP_WRITE_FUA => {
                let Some(bytes) = self.info.transfer_bytes(req.count) else {
                    return Reply::err(tag, gio::GIO_E_BOUNDS);
                };
                let Some(buf) = buf else {
                    return Reply::err(tag, gio::GIO_E_NO_BUFFER);
                };
                if (buf.bytes.len() as u64) < bytes {
                    return Reply::err(tag, gio::GIO_E_BUFFER_RANGE);
                }
                let slice = &mut buf.bytes[..bytes as usize];
                let result = match req.opcode {
                    gio::GIO_OP_READ => {
                        if buf.read_only {
                            // Read-only authority cannot convey a device
                            // write: the frame must not be handed to the
                            // device as a DMA target.
                            return Reply::err(tag, gio::GIO_E_NO_BUFFER);
                        }
                        self.device.read(req.lba, slice)
                    }
                    gio::GIO_OP_WRITE_FUA => {
                        // A read-only frame is *good* here (as for plain
                        // WRITE): the device is pointed at the buffer
                        // read-only (hardened write path — the device
                        // cannot scribble the client). The FUA barrier
                        // rides in the seam's `write_fua` — the cache
                        // bypasses its dirty tier, a plain backend does
                        // write-then-flush (ЗД-1: the ordered journal's
                        // commit block).
                        self.device.write_fua(req.lba, slice)
                    }
                    _ => {
                        // A read-only frame is *good* here: the device is
                        // pointed at the buffer read-only (hardened write
                        // path — the device cannot scribble the client).
                        self.device.write(req.lba, slice)
                    }
                };
                match result {
                    Ok(()) => Reply::transferred(tag, req.count),
                    Err(_) => Reply::err(tag, gio::GIO_E_IO),
                }
            }
            // `validate` rejected unknown opcodes already.
            _ => Reply::err(tag, gio::GIO_E_BAD_OPCODE),
        }
    }
}
