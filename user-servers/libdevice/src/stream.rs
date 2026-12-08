//! The byte-stream interface: a GIO-stream client.
//!
//! The wire (the serial driver's dialect, `libdrv`'s stream contract):
//! `READ`/`WRITE` move bytes through a conveyed frame (`count` bytes,
//! `lba` unused), the reply's `result0` is the count moved. `READ` is
//! non-blocking: it answers what the device has pending, possibly 0.
//! `INFO` answers the receive ring's capacity, `FLUSH` drains the
//! transmitter.

use crate::{Channel, Error, VOID};
use gio::{GIO_OK, GIO_OP_FLUSH, GIO_OP_INFO, GIO_OP_READ, GIO_OP_WRITE};

/// The data plane's buffer: one frame the client owns, reused for every
/// transfer. Each transfer conveys a fresh transferable reference
/// ([`Buffer::ride`]) — the server consumes it.
pub trait Buffer {
    /// The frame's bytes as the client sees them.
    fn bytes(&mut self) -> &mut [u8];
    /// A cap word on the frame to ride one request (moved to the
    /// server).
    fn ride(&mut self) -> Result<u64, Error>;
}

/// A stream device object.
pub struct Stream<C: Channel, B: Buffer> {
    ch: C,
    buf: B,
    tag: u64,
}

impl<C: Channel, B: Buffer> Stream<C, B> {
    pub fn new(ch: C, buf: B) -> Self {
        Self { ch, buf, tag: 0 }
    }

    fn op(&mut self, opcode: u64, count: u64, frame: u64) -> Result<(u64, u64), Error> {
        self.tag = self.tag.wrapping_add(1);
        let tag = self.tag;
        let (data, _caps) = self
            .ch
            .call([opcode, tag, 0, count], [frame, VOID, VOID, VOID])?;
        let reply = gio::Reply::decode(&data);
        if reply.tag != tag {
            return Err(Error::Protocol);
        }
        if reply.status != GIO_OK {
            return Err(Error::Status(reply.status));
        }
        Ok((reply.result0, reply.result1))
    }

    /// Writes `data`, frame by frame; returns how many bytes the device
    /// accepted (short when the device took less than a frame's worth).
    pub fn write(&mut self, data: &[u8]) -> Result<usize, Error> {
        let mut done = 0;
        while done < data.len() {
            let room = self.buf.bytes().len();
            let n = (data.len() - done).min(room);
            self.buf.bytes()[..n].copy_from_slice(&data[done..done + n]);
            let frame = self.buf.ride()?;
            let (moved, _) = self.op(GIO_OP_WRITE, n as u64, frame)?;
            let moved = (moved as usize).min(n);
            done += moved;
            if moved < n {
                break;
            }
        }
        Ok(done)
    }

    /// Reads what the device has pending (non-blocking: 0 when nothing).
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        if out.is_empty() {
            return Ok(0);
        }
        let n = out.len().min(self.buf.bytes().len());
        let frame = self.buf.ride()?;
        let (moved, _) = self.op(GIO_OP_READ, n as u64, frame)?;
        let moved = (moved as usize).min(n);
        out[..moved].copy_from_slice(&self.buf.bytes()[..moved]);
        Ok(moved)
    }

    /// Drains the transmitter.
    pub fn flush(&mut self) -> Result<(), Error> {
        self.op(GIO_OP_FLUSH, 0, VOID).map(|_| ())
    }

    /// The receive ring's capacity.
    pub fn rx_capacity(&mut self) -> Result<u64, Error> {
        self.op(GIO_OP_INFO, 0, VOID).map(|(cap, _)| cap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeChannel;
    use std::vec::Vec;

    struct VecBuf(Vec<u8>, u64);
    impl Buffer for VecBuf {
        fn bytes(&mut self) -> &mut [u8] {
            &mut self.0
        }
        fn ride(&mut self) -> Result<u64, Error> {
            self.1 += 1;
            Ok(0x3_0000_0000_0000 | self.1)
        }
    }

    #[test]
    fn a_write_larger_than_the_frame_goes_in_frames() {
        let mut ch = FakeChannel::default();
        ch.answer([1, GIO_OK, 4, 0], [VOID; 4]);
        ch.answer([2, GIO_OK, 2, 0], [VOID; 4]);
        let mut s = Stream::new(ch, VecBuf(vec![0; 4], 0));
        assert_eq!(s.write(b"hello!").unwrap(), 6);
        assert_eq!(s.ch.calls.len(), 2);
        assert_eq!(s.ch.calls[0].0, [GIO_OP_WRITE, 1, 0, 4]);
        assert_eq!(s.ch.calls[1].0, [GIO_OP_WRITE, 2, 0, 2]);
        assert_ne!(s.ch.calls[0].1[0], s.ch.calls[1].1[0], "a fresh ride per transfer");
    }

    #[test]
    fn a_short_write_stops_and_reports() {
        let mut ch = FakeChannel::default();
        ch.answer([1, GIO_OK, 1, 0], [VOID; 4]);
        let mut s = Stream::new(ch, VecBuf(vec![0; 4], 0));
        assert_eq!(s.write(b"abcdef").unwrap(), 1);
        assert_eq!(s.ch.calls.len(), 1);
    }

    #[test]
    fn a_read_copies_what_the_device_filled() {
        let mut ch = FakeChannel::default();
        ch.answer([1, GIO_OK, 3, 0], [VOID; 4]);
        ch.answer([2, gio::GIO_E_IO, 0, 0], [VOID; 4]);
        let mut s = Stream::new(ch, VecBuf(b"xyzw".to_vec(), 0));
        let mut out = [0u8; 8];
        assert_eq!(s.read(&mut out).unwrap(), 3);
        assert_eq!(&out[..3], b"xyz");
        assert_eq!(s.ch.calls[0].0, [GIO_OP_READ, 1, 0, 4], "clamped to the frame");
        assert_eq!(s.flush(), Err(Error::Status(gio::GIO_E_IO)));
    }
}
