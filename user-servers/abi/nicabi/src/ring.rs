//! The packet ring: one frame shared by the stack and the driver for
//! the life of their session (`NIC_OP_ATTACH`). The capability crosses
//! IPC once; packets then move with plain copies, and IPC carries only
//! the wakes, at most one per batch.
//!
//! ```text
//! 0      magic, version                (the stack writes both)
//! 64     RX lane   driver -> stack     head, tail, kick, want (one cache line each)
//! 320    TX lane   stack -> driver     the same
//! 1024   RX lengths  u32 x RX_SLOTS
//! 2048   TX lengths  u32 x TX_SLOTS
//! 4096   RX packets  SLOT_LEN x RX_SLOTS, then the TX packets
//! ```
//!
//! A lane is single-producer, single-consumer. `head` and `tail` count
//! packets and wrap at 2^32.
//!
//! # Wakes
//!
//! `kick`: the producer wakes the consumer only when it turns the flag
//! from 0 to 1; the consumer clears it before it drains. `want`: a
//! producer that met a full lane sets it and looks once more; the
//! consumer that frees a slot takes the flag and wakes the producer.
//!
//! # Trust
//!
//! The peer can write the whole frame at any time. Each end keeps its
//! own position privately, checks the peer's against it on every read
//! (an impossible distance is [`Corrupt`]), bounds every length, and
//! copies a packet out before it looks at it.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The header's magic.
pub const MAGIC: u64 = u64::from_le_bytes(*b"NMDNIC01");
/// The layout's version.
pub const VERSION: u64 = 1;
/// The frame: 2^6 pages (256 KiB).
pub const ORDER: usize = 6;
pub const PAGES: usize = 1 << ORDER;
/// The received packets the lane holds.
pub const RX_SLOTS: u32 = 64;
/// The packets to send the lane holds.
pub const TX_SLOTS: u32 = 32;
/// The bytes of a packet slot.
pub const SLOT_LEN: usize = 2048;

const RX_LANE: usize = 64;
const TX_LANE: usize = 320;
const RX_LENS: usize = 1024;
const TX_LENS: usize = 2048;
const RX_DATA: usize = 4096;
const TX_DATA: usize = RX_DATA + RX_SLOTS as usize * SLOT_LEN;

const _: () = assert!(TX_DATA + TX_SLOTS as usize * SLOT_LEN <= PAGES * 4096);
const _: () = assert!(RX_SLOTS.is_power_of_two() && TX_SLOTS.is_power_of_two());
const _: () = assert!(RX_LENS + RX_SLOTS as usize * 4 <= TX_LENS);
const _: () = assert!(TX_LENS + TX_SLOTS as usize * 4 <= RX_DATA);

/// The peer broke the lane's rules; the session is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Corrupt;

/// One direction, as one end sees it.
struct Lane {
    base: *mut u8,
    words: usize,
    lens: usize,
    data: usize,
    slots: u32,
    /// This end's own position: never read back from the frame.
    mine: u32,
}

impl Lane {
    fn word(&self, i: usize) -> &AtomicU32 {
        // SAFETY: inside the frame, aligned; the peer uses atomics too.
        unsafe { &*(self.base.add(self.words + i * 64) as *const AtomicU32) }
    }
    fn head(&self) -> &AtomicU32 {
        self.word(0)
    }
    fn tail(&self) -> &AtomicU32 {
        self.word(1)
    }
    fn kick(&self) -> &AtomicU32 {
        self.word(2)
    }
    fn want(&self) -> &AtomicU32 {
        self.word(3)
    }
    fn len(&self, at: u32) -> &AtomicU32 {
        let i = (at % self.slots) as usize;
        // SAFETY: as in `word`.
        unsafe { &*(self.base.add(self.lens + i * 4) as *const AtomicU32) }
    }
    fn slot(&self, at: u32) -> *mut u8 {
        // SAFETY: `i < slots`, inside the frame.
        unsafe { self.base.add(self.data + (at % self.slots) as usize * SLOT_LEN) }
    }

    fn room(&self) -> Result<u32, Corrupt> {
        let used = self.mine.wrapping_sub(self.tail().load(Ordering::SeqCst));
        self.slots.checked_sub(used).ok_or(Corrupt)
    }

    fn ready(&self) -> Result<u32, Corrupt> {
        let n = self.head().load(Ordering::SeqCst).wrapping_sub(self.mine);
        if n > self.slots { Err(Corrupt) } else { Ok(n) }
    }
}

/// The producing end of a lane.
pub struct Producer(Lane);

impl Producer {
    /// Whether a packet fits. On `false` the consumer has been asked to
    /// wake this end once one does.
    pub fn has_room(&mut self) -> Result<bool, Corrupt> {
        if self.0.room()? > 0 {
            return Ok(true);
        }
        self.0.want().store(1, Ordering::SeqCst);
        // Again: the consumer may have freed a slot just before.
        if self.0.room()? > 0 {
            self.0.want().store(0, Ordering::SeqCst);
            return Ok(true);
        }
        Ok(false)
    }

    /// Copies one packet in. `false`: no room, or not a packet's size.
    pub fn push(&mut self, packet: &[u8]) -> Result<bool, Corrupt> {
        if packet.is_empty() || packet.len() > SLOT_LEN || !self.has_room()? {
            return Ok(false);
        }
        // SAFETY: the slot is this end's until `head` passes it.
        unsafe { core::ptr::copy_nonoverlapping(packet.as_ptr(), self.0.slot(self.0.mine), packet.len()) };
        self.0.len(self.0.mine).store(packet.len() as u32, Ordering::Relaxed);
        self.0.mine = self.0.mine.wrapping_add(1);
        self.0.head().store(self.0.mine, Ordering::SeqCst);
        Ok(true)
    }

    /// After a batch: whether the consumer must be woken.
    pub fn must_kick(&self) -> bool {
        self.0.kick().swap(1, Ordering::SeqCst) == 0
    }

    /// The wake could not be sent: the next batch tries again.
    pub fn kick_failed(&self) {
        self.0.kick().store(0, Ordering::SeqCst);
    }
}

/// The consuming end of a lane.
pub struct Consumer(Lane);

impl Consumer {
    /// Before a drain: packets published from here on wake again.
    pub fn arm(&self) {
        self.0.kick().store(0, Ordering::SeqCst);
    }

    /// Whether a packet waits.
    pub fn ready(&self) -> Result<bool, Corrupt> {
        Ok(self.0.ready()? > 0)
    }

    /// Copies the next packet out; its length, or `None` when the lane
    /// is empty.
    pub fn pop(&mut self, into: &mut [u8]) -> Result<Option<usize>, Corrupt> {
        if self.0.ready()? == 0 {
            return Ok(None);
        }
        let len = self.0.len(self.0.mine).load(Ordering::Relaxed) as usize;
        if len == 0 || len > SLOT_LEN || len > into.len() {
            return Err(Corrupt);
        }
        // SAFETY: both spans were just bounded.
        unsafe { core::ptr::copy_nonoverlapping(self.0.slot(self.0.mine), into.as_mut_ptr(), len) };
        self.0.mine = self.0.mine.wrapping_add(1);
        self.0.tail().store(self.0.mine, Ordering::SeqCst);
        Ok(Some(len))
    }

    /// After a drain: whether the producer waits for room.
    pub fn must_wake_producer(&self) -> bool {
        self.0.want().swap(0, Ordering::SeqCst) != 0
    }
}

fn lanes(base: *mut u8) -> (Lane, Lane) {
    let rx = Lane { base, words: RX_LANE, lens: RX_LENS, data: RX_DATA, slots: RX_SLOTS, mine: 0 };
    let tx = Lane { base, words: TX_LANE, lens: TX_LENS, data: TX_DATA, slots: TX_SLOTS, mine: 0 };
    (rx, tx)
}

/// The stack's end.
pub struct StackEnd {
    pub rx: Consumer,
    pub tx: Producer,
}

impl StackEnd {
    /// Stamps a fresh frame.
    ///
    /// # Safety
    /// `base` is a writable, page-aligned mapping of [`PAGES`] pages that
    /// outlives the value, and the driver does not have it yet.
    pub unsafe fn create(base: *mut u8) -> Self {
        // SAFETY: the header page is the caller's.
        unsafe {
            core::ptr::write_bytes(base, 0, RX_DATA);
            (*(base.add(8) as *const AtomicU64)).store(VERSION, Ordering::Relaxed);
            (*(base as *const AtomicU64)).store(MAGIC, Ordering::SeqCst);
        }
        let (rx, tx) = lanes(base);
        Self { rx: Consumer(rx), tx: Producer(tx) }
    }
}

/// The driver's end.
pub struct DriverEnd {
    pub rx: Producer,
    pub tx: Consumer,
    base: *mut u8,
}

// SAFETY: plain memory addresses; every shared word is atomic.
unsafe impl Send for StackEnd {}
// SAFETY: as above.
unsafe impl Send for DriverEnd {}

impl DriverEnd {
    /// Checks a conveyed frame. `None`: not a ring.
    ///
    /// # Safety
    /// `base` is a writable, page-aligned mapping of [`PAGES`] pages that
    /// outlives the value, pinned against its owner.
    pub unsafe fn open(base: *mut u8) -> Option<Self> {
        // SAFETY: the header page is mapped.
        let (magic, version) = unsafe {
            (
                (*(base as *const AtomicU64)).load(Ordering::SeqCst),
                (*(base.add(8) as *const AtomicU64)).load(Ordering::Relaxed),
            )
        };
        if magic != MAGIC || version != VERSION {
            return None;
        }
        let (rx, tx) = lanes(base);
        Some(Self { rx: Producer(rx), tx: Consumer(tx), base })
    }

    /// The mapping's base (to unmap it).
    pub fn base(&self) -> *mut u8 {
        self.base
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::alloc::{alloc_zeroed, Layout};
    use std::vec;

    fn pair() -> (StackEnd, DriverEnd, *mut u8) {
        // SAFETY: a nonzero layout; leaked for the test's life.
        let base = unsafe { alloc_zeroed(Layout::from_size_align(PAGES * 4096, 4096).unwrap()) };
        // SAFETY: the allocation is PAGES pages.
        unsafe {
            assert!(DriverEnd::open(base).is_none(), "an unstamped frame is not a ring");
            let stack = StackEnd::create(base);
            (stack, DriverEnd::open(base).unwrap(), base)
        }
    }

    #[test]
    fn packets_cross_both_ways_in_order_over_many_laps() {
        let (mut s, mut d, _) = pair();
        let mut buf = [0u8; SLOT_LEN];
        for i in 0..1000usize {
            let out = vec![i as u8; 1 + i % SLOT_LEN];
            assert_eq!(s.tx.push(&out), Ok(true));
            assert_eq!(d.tx.pop(&mut buf), Ok(Some(out.len())));
            assert_eq!(&buf[..out.len()], &out[..]);
            assert_eq!(d.rx.push(&out), Ok(true));
            assert_eq!(s.rx.pop(&mut buf), Ok(Some(out.len())));
            assert_eq!(&buf[..out.len()], &out[..]);
        }
        assert_eq!(s.rx.pop(&mut buf), Ok(None));
    }

    #[test]
    fn positions_wrap_at_the_word() {
        let (mut s, mut d, _) = pair();
        let near = u32::MAX - 1;
        for lane in [&mut s.tx.0, &mut d.tx.0] {
            lane.mine = near;
            lane.head().store(near, Ordering::SeqCst);
            lane.tail().store(near, Ordering::SeqCst);
        }
        let mut buf = [0u8; SLOT_LEN];
        for i in 0..5u8 {
            assert_eq!(s.tx.push(&[i]), Ok(true));
        }
        for i in 0..5u8 {
            assert_eq!(d.tx.pop(&mut buf), Ok(Some(1)));
            assert_eq!(buf[0], i);
        }
    }

    #[test]
    fn a_full_lane_refuses_and_asks_for_a_wake() {
        let (mut s, mut d, _) = pair();
        for _ in 0..TX_SLOTS {
            assert_eq!(s.tx.push(&[1]), Ok(true));
        }
        assert!(!d.tx.must_wake_producer(), "nobody waits yet");
        assert_eq!(s.tx.push(&[1]), Ok(false));
        let mut buf = [0u8; SLOT_LEN];
        assert_eq!(d.tx.pop(&mut buf), Ok(Some(1)));
        assert!(d.tx.must_wake_producer());
        assert!(!d.tx.must_wake_producer(), "one wake per wait");
        assert_eq!(s.tx.push(&[1]), Ok(true));
    }

    #[test]
    fn one_kick_per_drain() {
        let (mut s, d, _) = pair();
        s.tx.push(&[1]).unwrap();
        assert!(s.tx.must_kick());
        s.tx.push(&[1]).unwrap();
        assert!(!s.tx.must_kick(), "a kick is pending");
        d.tx.arm();
        assert!(s.tx.must_kick());
        s.tx.kick_failed();
        assert!(s.tx.must_kick(), "a lost kick is retried");
    }

    #[test]
    fn a_lying_peer_is_caught() {
        let mut buf = [0u8; SLOT_LEN];
        let (s, mut d, _) = pair();
        s.tx.0.head().store(TX_SLOTS + 1, Ordering::SeqCst);
        assert_eq!(d.tx.pop(&mut buf), Err(Corrupt), "more packets than slots");

        let (s, mut d, _) = pair();
        s.tx.0.head().store(1, Ordering::SeqCst);
        for len in [0, SLOT_LEN as u32 + 1, u32::MAX] {
            s.tx.0.len(0).store(len, Ordering::SeqCst);
            assert_eq!(d.tx.pop(&mut buf), Err(Corrupt), "length {len}");
        }

        let (s, mut d, _) = pair();
        s.rx.0.tail().store(5, Ordering::SeqCst);
        assert_eq!(d.rx.push(&[1]), Err(Corrupt), "consumed what was never sent");

        // The peer rewinds a position of ours: ours is private.
        let (mut s, mut d, _) = pair();
        s.tx.push(&[1]).unwrap();
        s.tx.push(&[2]).unwrap();
        d.tx.pop(&mut buf).unwrap();
        d.tx.0.tail().store(0, Ordering::SeqCst);
        assert_eq!(d.tx.pop(&mut buf), Ok(Some(1)));
        assert_eq!(buf[0], 2);
    }

    #[test]
    fn sizes_outside_a_slot_never_enter() {
        let (mut s, _d, _) = pair();
        assert_eq!(s.tx.push(&[]), Ok(false));
        assert_eq!(s.tx.push(&vec![0; SLOT_LEN + 1]), Ok(false));
        assert_eq!(s.tx.push(&vec![0; SLOT_LEN]), Ok(true));
    }
}
