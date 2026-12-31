//! The kernel-effect seam: doorbell words and the [`Link`] trait.
//!
//! Every kernel effect the library needs goes through [`Link`]: channel
//! sends and receives, minting, frame allocation and mapping. The core
//! (`conn`, `client`, `server`) knows nothing else, so it runs on the
//! host against [`host::HostKernel`] and on nomad against
//! [`nomad_link::NomadLink`].
//!
//! # Doorbell words
//!
//! A kernel channel message is one 64-bit word plus at most one
//! capability. The word is `kind << 56 | aux`:
//!
//! | kind | direction | cap | meaning |
//! |---|---|---|---|
//! | `CONNECT` | client → public door | the client's event-channel sender (moved) | open a connection |
//! | `ACCEPT` | server → event channel | the client's personal door (moved) | `aux` = connection id |
//! | `FRAME` | client → personal door | the connection frame (copied) | `aux` = frame pages |
//! | `KICK` | both | — | bytes are waiting in the ring |
//! | `CAP` | both | one `h` argument (copied) | appended to the peer's fd queue |
//! | `BYE` | both | — | the sender is gone |
//! | `REFUSE` | server → event channel | — | `aux` = reason |
//!
//! The personal door carries a badge minted by the server, so the
//! server's single listening channel tells its clients apart the way a
//! socket server tells file descriptors apart. The public door is the
//! nomad analogue of `$XDG_RUNTIME_DIR/wayland-0`: whoever holds a
//! sender cap to it can connect, any number of times.

use nomad::caps::Cap;

/// Doorbell kinds.
pub mod door {
    pub const CONNECT: u64 = 1;
    pub const ACCEPT: u64 = 2;
    pub const FRAME: u64 = 3;
    pub const KICK: u64 = 4;
    pub const CAP: u64 = 5;
    pub const BYE: u64 = 6;
    pub const REFUSE: u64 = 7;
}

/// Builds a doorbell word.
pub const fn word(kind: u64, aux: u64) -> u64 {
    (kind << 56) | (aux & ((1 << 56) - 1))
}

/// Splits a doorbell word into `(kind, aux)`.
pub const fn split(word: u64) -> (u64, u64) {
    (word >> 56, word & ((1 << 56) - 1))
}

/// Why a kernel effect failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// The channel is full (non-blocking send) — retry after a drain.
    WouldBlock,
    /// The other end is gone.
    Closed,
    /// Another kernel refusal.
    Kernel(u32),
}

/// One received channel message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub word: u64,
    /// The badge of the sender cap (the sender's identity).
    pub badge: u64,
    /// The capability that rode the message, if any (always a reference).
    pub cap: Option<Cap>,
}

/// How a capability rides a send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Convey {
    /// The sender keeps its cap; the receiver gets a new reference
    /// (the `SCM_RIGHTS` semantics: the sending fd stays open).
    Copy,
    /// The cap leaves the sender's table.
    Move,
}

/// A mapped window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapped {
    pub base: *mut u8,
    pub len: usize,
}

/// Every kernel effect of the library.
pub trait Link {
    /// Non-blocking send of `word` (and maybe a cap) on the sender `door`.
    fn try_send(&mut self, door: Cap, word: u64, cap: Option<(Cap, Convey)>) -> Result<(), LinkError>;
    /// Blocking send (handshakes only: the data path never blocks).
    fn send(&mut self, door: Cap, word: u64, cap: Option<(Cap, Convey)>) -> Result<(), LinkError>;
    /// Receive on the channel `inbox`; `Ok(None)` when nothing is
    /// waiting and `block` is false.
    fn recv(&mut self, inbox: Cap, block: bool) -> Result<Option<Envelope>, LinkError>;
    /// Receive on `inbox`, waiting at most `timeout_ms` (`None`: as long
    /// as it takes); `Ok(None)` when the time ran out. The default waits
    /// for nothing but the two ends of the range, which is what a model
    /// without a clock can do.
    fn recv_until(&mut self, inbox: Cap, timeout_ms: Option<u32>) -> Result<Option<Envelope>, LinkError> {
        match timeout_ms {
            None => self.recv(inbox, true),
            Some(_) => self.recv(inbox, false),
        }
    }
    /// Create a channel (owned: send and receive rights).
    fn create_channel(&mut self) -> Result<Cap, LinkError>;
    /// Mint a send-only reference to `chan` carrying `badge`.
    fn mint_sender(&mut self, chan: Cap, badge: u64) -> Result<Cap, LinkError>;
    /// Allocate a zeroed frame of `2^order` pages (owned).
    fn alloc_frame(&mut self, order: usize) -> Result<Cap, LinkError>;
    /// The real page count of a frame (never the peer's claim).
    fn frame_pages(&mut self, frame: Cap) -> Result<usize, LinkError>;
    /// Map a whole frame into this address space. The mapping is
    /// pinned: it outlives the frame owner's revoke or death, so a peer
    /// that pulls its frame cannot fault the reader (the pages stay
    /// until [`Link::unmap`]).
    fn map(&mut self, frame: Cap, pages: usize, writable: bool) -> Result<Mapped, LinkError>;
    /// Undo a [`Link::map`].
    fn unmap(&mut self, m: Mapped);
    /// Drop a capability (reference or owned).
    fn release(&mut self, cap: Cap);
}

pub mod host;
pub mod nomad_link;
