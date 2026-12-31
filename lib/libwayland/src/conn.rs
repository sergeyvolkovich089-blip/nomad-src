//! One end of a connection: buffers, the fd (capability) queues, and
//! the flush/pump discipline over a [`Frame`] and a [`Link`].
//!
//! # Ordering of capabilities and bytes
//!
//! `h` arguments travel on the kernel channel, the bytes travel in the
//! ring. The sender always sends a message's capabilities **before** it
//! publishes the message's bytes, so a receiver that finds a message in
//! the ring but not yet its capability only has to drain the channel
//! once more ([`ConnError::NeedCaps`] tells the caller to do that). The
//! queue is FIFO across messages, exactly like libwayland's fd buffer.
//!
//! # Back-pressure
//!
//! A full ring leaves the rest of the bytes in `out`; the producer sets
//! the ring's `want_space` flag and the consumer kicks it after reading.
//! A full kernel channel leaves the rest of the capabilities in
//! `out_caps`. In both cases [`Connection::flush`] returns
//! [`Flush::Pending`] and the owner retries on the next kick.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::link::{door, word, Convey, Envelope, Link, LinkError, Mapped};
use crate::ring::{Frame, Ring, RingError, Side};
use crate::wire::{self, Arg, Header, WireError};
use nomad::caps::Cap;

/// Why a connection operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnError {
    Link(LinkError),
    Ring(RingError),
    Wire(WireError),
    /// The peer said BYE or closed its channel.
    Closed,
    /// A message's capabilities have not arrived yet: drain the
    /// channel and try again.
    NeedCaps,
    /// More buffered output than [`MAX_BUFFERED`].
    Overflow,
}

impl From<LinkError> for ConnError {
    fn from(e: LinkError) -> Self {
        match e {
            LinkError::Closed => ConnError::Closed,
            e => ConnError::Link(e),
        }
    }
}
impl From<RingError> for ConnError {
    fn from(e: RingError) -> Self {
        ConnError::Ring(e)
    }
}
impl From<WireError> for ConnError {
    fn from(e: WireError) -> Self {
        ConnError::Wire(e)
    }
}

/// The result of a flush.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flush {
    /// Everything is with the peer.
    Done,
    /// Something is still buffered; retry after the next kick.
    Pending,
}

/// The most bytes a connection buffers before it refuses (a peer that
/// stops reading must not exhaust our heap). libwayland-server's limit
/// is in the same range.
pub const MAX_BUFFERED: usize = 1 << 20;
/// The most capabilities waiting in either direction (libwayland caps
/// its fd buffer, too).
pub const MAX_CAPS: usize = 256;

/// One end of a connection.
pub struct Connection {
    tx: Ring,
    rx: Ring,
    mapped: Mapped,
    /// The frame cap this end holds (owned on the client, a reference
    /// on the server).
    frame: Cap,
    /// Where kicks and capabilities go.
    door: Cap,
    out: Vec<u8>,
    out_caps: VecDeque<Cap>,
    input: Vec<u8>,
    in_off: usize,
    in_caps: VecDeque<Cap>,
    peer_bye: bool,
}

impl Connection {
    /// Wraps a mapped frame.
    pub fn new(frame: Frame, side: Side, mapped: Mapped, frame_cap: Cap, door: Cap) -> Self {
        let (tx, rx) = frame.rings(side);
        Connection {
            tx,
            rx,
            mapped,
            frame: frame_cap,
            door,
            out: Vec::new(),
            out_caps: VecDeque::new(),
            input: Vec::new(),
            in_off: 0,
            in_caps: VecDeque::new(),
            peer_bye: false,
        }
    }

    /// Queues one message.
    pub fn queue(&mut self, object: u32, opcode: u16, signature: &[u8], args: &[Arg]) -> Result<(), ConnError> {
        let mut caps = Vec::new();
        wire::encode(object, opcode, signature, args, &mut self.out, &mut caps)?;
        self.out_caps.extend(caps);
        if self.out.len() > MAX_BUFFERED || self.out_caps.len() > MAX_CAPS {
            return Err(ConnError::Overflow);
        }
        Ok(())
    }

    /// Whether output is waiting.
    pub fn has_output(&self) -> bool {
        !self.out.is_empty() || !self.out_caps.is_empty()
    }

    /// Sends what can be sent: capabilities first, then bytes, then a
    /// kick if the peer is not already kicked.
    pub fn flush(&mut self, link: &mut dyn Link) -> Result<Flush, ConnError> {
        while let Some(&c) = self.out_caps.front() {
            match link.try_send(self.door, word(door::CAP, 0), Some((c, Convey::Copy))) {
                Ok(()) => {
                    self.out_caps.pop_front();
                }
                Err(LinkError::WouldBlock) => return Ok(Flush::Pending),
                Err(e) => return Err(e.into()),
            }
        }
        if self.out.is_empty() {
            return Ok(Flush::Done);
        }
        let mut n = self.tx.write(&self.out)?;
        if n < self.out.len() {
            // Ask for room, then look again (see Ring::want_space).
            self.tx.want_space();
            n += self.tx.write(&self.out[n..])?;
            if n == self.out.len() {
                self.tx.cancel_want_space();
            }
        }
        self.out.drain(..n);
        if n > 0 {
            self.kick(link)?;
        }
        Ok(if self.out.is_empty() { Flush::Done } else { Flush::Pending })
    }

    fn kick(&mut self, link: &mut dyn Link) -> Result<(), ConnError> {
        if self.tx.arm() {
            match link.try_send(self.door, word(door::KICK, 0), None) {
                Ok(()) => {}
                // The channel is full, so the peer has wakeups queued
                // and reads the ring after each; clearing the flag lets
                // the next flush kick again.
                Err(LinkError::WouldBlock) => self.tx.disarm_from_producer(),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Takes one channel message addressed to this connection.
    pub fn deliver(&mut self, env: Envelope, link: &mut dyn Link) {
        let (kind, _) = crate::link::split(env.word);
        match (kind, env.cap) {
            (door::CAP, Some(c)) => {
                if self.in_caps.len() >= MAX_CAPS {
                    link.release(c);
                    self.peer_bye = true;
                } else {
                    self.in_caps.push_back(c);
                }
            }
            (door::BYE, c) => {
                if let Some(c) = c {
                    link.release(c);
                }
                self.peer_bye = true;
            }
            // KICK needs no bookkeeping: the owner pumps after delivery.
            (_, Some(c)) => link.release(c),
            _ => {}
        }
    }

    /// Moves every readable ring byte into the input buffer and answers
    /// a waiting producer. Returns whether anything arrived.
    pub fn pump(&mut self, link: &mut dyn Link) -> Result<bool, ConnError> {
        self.rx.disarm();
        if self.in_off > 0 && self.in_off == self.input.len() {
            self.input.clear();
            self.in_off = 0;
        }
        let n = self.rx.read(&mut self.input)?;
        if self.input.len() - self.in_off > MAX_BUFFERED {
            return Err(ConnError::Overflow);
        }
        if self.rx.take_space_request() {
            match link.try_send(self.door, word(door::KICK, 0), None) {
                Ok(()) | Err(LinkError::WouldBlock) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(n > 0)
    }

    /// The header of the next complete message, if any.
    pub fn peek(&self) -> Result<Option<Header>, ConnError> {
        let bytes = &self.input[self.in_off..];
        let Some(h) = wire::peek_header(bytes) else { return Ok(None) };
        if h.size < wire::HEADER || h.size % 4 != 0 || h.size > wire::MAX_MESSAGE {
            return Err(WireError::Malformed.into());
        }
        Ok((bytes.len() >= h.size).then_some(h))
    }

    /// Decodes and consumes the message `peek` returned. On
    /// [`ConnError::NeedCaps`] nothing is consumed.
    pub fn take(&mut self, h: Header, signature: &[u8]) -> Result<alloc::vec::Vec<Arg>, ConnError> {
        let need = wire::fd_count(signature);
        if self.in_caps.len() < need {
            return Err(ConnError::NeedCaps);
        }
        let body = &self.input[self.in_off + wire::HEADER..self.in_off + h.size];
        let caps = &mut self.in_caps;
        let args = wire::decode(signature, body, &mut || caps.pop_front())?;
        self.in_off += h.size;
        Ok(args)
    }

    /// Consumes a message without decoding it, releasing its
    /// capabilities (events for a destroyed object).
    pub fn discard(&mut self, h: Header, fds: usize, link: &mut dyn Link) -> Result<(), ConnError> {
        if self.in_caps.len() < fds {
            return Err(ConnError::NeedCaps);
        }
        for _ in 0..fds {
            if let Some(c) = self.in_caps.pop_front() {
                link.release(c);
            }
        }
        self.in_off += h.size;
        Ok(())
    }

    /// Whether the peer is gone and everything it sent is consumed.
    pub fn peer_finished(&self) -> bool {
        (self.peer_bye || self.rx.is_closed()) && self.in_off == self.input.len()
    }

    /// Whether the peer said goodbye.
    pub fn peer_bye(&self) -> bool {
        self.peer_bye || self.rx.is_closed()
    }

    /// Says goodbye and releases every resource of this end.
    pub fn close(mut self, link: &mut dyn Link, own_door: bool) {
        let _ = self.flush(link);
        self.tx.close();
        let _ = link.try_send(self.door, word(door::BYE, 0), None);
        for c in self.in_caps.drain(..) {
            link.release(c);
        }
        link.unmap(self.mapped);
        link.release(self.frame);
        if own_door {
            link.release(self.door);
        }
    }

    /// The door this connection sends on.
    pub fn door(&self) -> Cap {
        self.door
    }
}
