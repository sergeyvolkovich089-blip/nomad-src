//! The shared-frame byte rings: SPSC queues in a frame range mapped by
//! both ends — the one transport the userspace owns end to end.
//!
//! (Ex `libwayland::ring`, moved 2026-12-08 — D6: one ring, two
//! users. The Wayland connection frame and the input event plane ride
//! the same machinery; the tests moved with it.)
//!
//! # The ring
//!
//! Each ring is a byte stream with monotonic 64-bit positions: the
//! producer owns `head`, the consumer owns `tail`. A one-way ring is a
//! [`RingCtl`] control block plus the data area; the two layouts here
//! bake it into a frame:
//!
//! ```text
//! The Wayland connection frame (Frame):      The input event frame (EventFrame):
//! 0      FrameHeader   magic, version         0      EventHeader  magic, version
//! 64     RingCtl c2s   client → server        64     RingCtl      producer → consumer
//! 256    RingCtl s2c   server → client        4096   data         `capacity` bytes
//! 4096   c2s data      `capacity` bytes
//! 4096+capacity  s2c data
//! ```
//!
//! # Doorbell suppression
//!
//! The kernel channel is the doorbell. To avoid one kernel message per
//! record, `notify` is a "kick pending" flag: the producer publishes
//! bytes and sends a kick only when it flips `notify` from 0 to 1. The
//! consumer clears `notify` *before* it drains, so a byte published
//! after the drain started always finds `notify == 0` and kicks again.
//! A lost wakeup would need the producer to see 1 after the consumer's
//! clear, which the SeqCst order forbids.
//!
//! # Trust
//!
//! The peer can scribble on the whole frame. Positions are re-validated
//! on every access (`head - tail` never exceeds the capacity), bytes are
//! copied out before they are parsed, and a broken invariant is reported
//! as [`RingError::Corrupt`] (the server then drops the client).
//!
//! # Records (the input event plane)
//!
//! The input plane writes fixed-size [`records`](write_record) — a
//! partial record would corrupt the stream, so the write is all or
//! nothing: no room means the event is dropped and the *next* record
//! carries `SYNC_LOST` (INPUT.md §6.2 — the server never waits for a
//! slow consumer). [`read_into`] is the allocation-free drain; the
//! `Vec`-appending [`read`] links the alloc crate (the `alloc`
//! feature — srv-init's boot binary stays allocation-free without it).

#[cfg(any(test, feature = "alloc"))]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// `"NMDWL001"` — the Wayland connection frame.
pub const FRAME_MAGIC: u64 = u64::from_le_bytes(*b"NMDWL001");
/// `"NMDRG001"` — the input event frame (one ring).
pub const EVENT_FRAME_MAGIC: u64 = u64::from_le_bytes(*b"NMDRG001");
/// Frame layout version.
pub const FRAME_VERSION: u32 = 1;
/// The default frame order: 16 pages (64 KiB) — 30 KiB per direction
/// for a connection, one 60 KiB event stream (≈2000 input events) for
/// a client ring (D5).
pub const DEFAULT_ORDER: usize = 4;
/// Where the data area starts (after the header page).
pub const DATA_OFFSET: usize = 4096;
const C2S_CTL: usize = 64;
const S2C_CTL: usize = 256;
const EVENT_CTL: usize = 64;

/// The frame header of the two-ring connection frame.
#[repr(C)]
pub struct FrameHeader {
    pub magic: u64,
    pub version: u32,
    pub order: u32,
    /// Bytes of data per ring.
    pub capacity: u64,
}

/// The frame header of the one-ring event frame.
#[repr(C)]
pub struct EventHeader {
    pub magic: u64,
    pub version: u32,
    pub order: u32,
    /// Bytes of data (the event stream's capacity).
    pub capacity: u64,
}

/// One ring's control block.
#[repr(C, align(64))]
pub struct RingCtl {
    /// Producer position (bytes ever written).
    pub head: AtomicU64,
    /// Consumer position (bytes ever read).
    pub tail: AtomicU64,
    /// 1 while a kick is pending (see the module docs).
    pub notify: AtomicU32,
    /// Set by the producer when it will never write again.
    pub closed: AtomicU32,
    /// Set by a producer that found the ring full; the consumer kicks
    /// it back after making room (the `POLLOUT` of a socket).
    pub want_space: AtomicU32,
}

/// Why a ring access failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    /// The frame is too small, unstamped or of another layout.
    BadFrame,
    /// The peer broke the ring invariants.
    Corrupt,
}

/// Which end of a connection this process is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

/// The data capacity of each ring in a connection frame of `len`
/// bytes.
pub const fn capacity_for(len: usize) -> usize {
    ((len - DATA_OFFSET) / 2) & !63
}

/// The data capacity of an event frame of `len` bytes: the whole data
/// area, cut to whole 32-byte events (a wrap never splits a record).
pub const fn event_capacity_for(len: usize) -> usize {
    ((len - DATA_OFFSET)) & !31
}

/// A mapped connection frame (the two-ring layout).
#[derive(Clone, Copy)]
pub struct Frame {
    base: *mut u8,
    capacity: usize,
}

// SAFETY: the frame is shared memory accessed through atomics for the
// control words and through the single-producer/single-consumer
// discipline for the data; the struct is just an address.
unsafe impl Send for Frame {}

impl Frame {
    /// Stamps a freshly mapped, zeroed frame (the client does this).
    ///
    /// # Safety
    /// `base..base+len` must be mapped read-write, 64-byte aligned, and
    /// stay mapped while the returned `Frame` is used.
    pub unsafe fn init(base: *mut u8, len: usize, order: u32) -> Result<Frame, RingError> {
        if len < DATA_OFFSET * 2 || (base as usize) & 63 != 0 {
            return Err(RingError::BadFrame);
        }
        let capacity = capacity_for(len);
        // SAFETY: caller guarantees the mapping.
        unsafe {
            core::ptr::write_bytes(base, 0, DATA_OFFSET);
            let h = base as *mut FrameHeader;
            (*h).magic = FRAME_MAGIC;
            (*h).version = FRAME_VERSION;
            (*h).order = order;
            (*h).capacity = capacity as u64;
        }
        Ok(Frame { base, capacity })
    }

    /// Attaches to a frame the peer stamped (the server does this).
    /// The capacity is recomputed from the mapped length, never trusted.
    ///
    /// # Safety
    /// As for [`Frame::init`].
    pub unsafe fn attach(base: *mut u8, len: usize) -> Result<Frame, RingError> {
        if len < DATA_OFFSET * 2 || (base as usize) & 63 != 0 {
            return Err(RingError::BadFrame);
        }
        let capacity = capacity_for(len);
        // SAFETY: caller guarantees the mapping; a volatile read because
        // the peer may change it at any time.
        let (magic, version, cap) = unsafe {
            let h = base as *const FrameHeader;
            (
                core::ptr::read_volatile(&(*h).magic),
                core::ptr::read_volatile(&(*h).version),
                core::ptr::read_volatile(&(*h).capacity),
            )
        };
        if magic != FRAME_MAGIC || version != FRAME_VERSION || cap != capacity as u64 {
            return Err(RingError::BadFrame);
        }
        Ok(Frame { base, capacity })
    }

    /// The data capacity per ring.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn ring(&self, ctl: usize, data: usize) -> Ring {
        Ring {
            // SAFETY: inside the frame validated at construction.
            ctl: unsafe { &*(self.base.add(ctl) as *const RingCtl) },
            data: unsafe { self.base.add(data) },
            capacity: self.capacity as u64,
        }
    }

    /// `(tx, rx)` for one side.
    pub fn rings(&self, side: Side) -> (Ring, Ring) {
        let c2s = self.ring(C2S_CTL, DATA_OFFSET);
        let s2c = self.ring(S2C_CTL, DATA_OFFSET + self.capacity);
        match side {
            Side::Client => (c2s, s2c),
            Side::Server => (s2c, c2s),
        }
    }
}

/// A mapped event frame (the one-ring layout): the producer publishes
/// the event stream, the consumer drains it. Same header discipline as
/// [`Frame`], one control block.
#[derive(Clone, Copy)]
pub struct EventFrame {
    base: *mut u8,
    capacity: usize,
}

// SAFETY: as for `Frame`.
unsafe impl Send for EventFrame {}

impl EventFrame {
    /// Stamps a freshly mapped, zeroed frame (the producer's side does
    /// this — the driver for a source ring, the server for a client
    /// ring).
    ///
    /// # Safety
    /// `base..base+len` must be mapped read-write, 64-byte aligned,
    /// and stay mapped while the returned `EventFrame` is used.
    pub unsafe fn init(base: *mut u8, len: usize, order: u32) -> Result<EventFrame, RingError> {
        if len < DATA_OFFSET * 2 || (base as usize) & 63 != 0 {
            return Err(RingError::BadFrame);
        }
        let capacity = event_capacity_for(len);
        // SAFETY: caller guarantees the mapping.
        unsafe {
            core::ptr::write_bytes(base, 0, DATA_OFFSET);
            let h = base as *mut EventHeader;
            (*h).magic = EVENT_FRAME_MAGIC;
            (*h).version = FRAME_VERSION;
            (*h).order = order;
            (*h).capacity = capacity as u64;
        }
        Ok(EventFrame { base, capacity })
    }

    /// Attaches to a frame the peer stamped (the consumer's side does
    /// this). The capacity is recomputed from the mapped length, never
    /// trusted.
    ///
    /// # Safety
    /// As for [`EventFrame::init`].
    pub unsafe fn attach(base: *mut u8, len: usize) -> Result<EventFrame, RingError> {
        if len < DATA_OFFSET * 2 || (base as usize) & 63 != 0 {
            return Err(RingError::BadFrame);
        }
        let capacity = event_capacity_for(len);
        // SAFETY: caller guarantees the mapping; a volatile read because
        // the peer may change it at any time.
        let (magic, version, cap) = unsafe {
            let h = base as *const EventHeader;
            (
                core::ptr::read_volatile(&(*h).magic),
                core::ptr::read_volatile(&(*h).version),
                core::ptr::read_volatile(&(*h).capacity),
            )
        };
        if magic != EVENT_FRAME_MAGIC || version != FRAME_VERSION || cap != capacity as u64 {
            return Err(RingError::BadFrame);
        }
        Ok(EventFrame { base, capacity })
    }

    /// The data capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The one ring: the producer's write end, the consumer's read end —
    /// the same [`Ring`], discipline included.
    pub fn ring(&self) -> Ring {
        Ring {
            // SAFETY: inside the frame validated at construction.
            ctl: unsafe { &*(self.base.add(EVENT_CTL) as *const RingCtl) },
            data: unsafe { self.base.add(DATA_OFFSET) },
            capacity: self.capacity as u64,
        }
    }
}

/// One direction of a frame.
pub struct Ring {
    ctl: &'static RingCtl,
    data: *mut u8,
    capacity: u64,
}

// SAFETY: see `Frame`.
unsafe impl Send for Ring {}

impl Ring {
    fn used(&self, head: u64, tail: u64) -> Result<u64, RingError> {
        let used = head.wrapping_sub(tail);
        if used > self.capacity {
            return Err(RingError::Corrupt);
        }
        Ok(used)
    }

    /// Producer: copies as much of `src` as fits; returns the count.
    pub fn write(&self, src: &[u8]) -> Result<usize, RingError> {
        let head = self.ctl.head.load(Ordering::Relaxed);
        let tail = self.ctl.tail.load(Ordering::SeqCst);
        let free = (self.capacity - self.used(head, tail)?) as usize;
        let n = free.min(src.len());
        let mut done = 0;
        while done < n {
            let pos = ((head + done as u64) % self.capacity) as usize;
            let chunk = (n - done).min(self.capacity as usize - pos);
            // SAFETY: `pos + chunk <= capacity`, inside the data area,
            // and the consumer does not read past `head`.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr().add(done), self.data.add(pos), chunk) };
            done += chunk;
        }
        self.ctl.head.store(head + n as u64, Ordering::SeqCst);
        Ok(n)
    }

    /// Producer: writes the whole record or nothing — a partial record
    /// would corrupt the stream. `Ok(false)` means no room: the event
    /// is dropped, the *next* record the consumer sees carries
    /// `SYNC_LOST` (the input plane's never-wait discipline; the
    /// consumer re-syncs from the device state).
    pub fn write_record(&self, rec: &[u8]) -> Result<bool, RingError> {
        if rec.is_empty() || rec.len() as u64 > self.capacity {
            return Ok(false);
        }
        let head = self.ctl.head.load(Ordering::Relaxed);
        let tail = self.ctl.tail.load(Ordering::SeqCst);
        if (self.capacity - self.used(head, tail)?) < rec.len() as u64 {
            return Ok(false);
        }
        self.write(rec).map(|n| n == rec.len())
    }

    /// Producer: marks a kick pending; `true` means the caller must
    /// send the doorbell (the flag was clear).
    pub fn arm(&self) -> bool {
        self.ctl.notify.swap(1, Ordering::SeqCst) == 0
    }

    /// Producer: drops a kick it could not deliver (the channel was
    /// full), so the next flush tries again.
    pub fn disarm_from_producer(&self) {
        self.ctl.notify.store(0, Ordering::SeqCst);
    }

    /// Consumer: clears the kick flag. Call before draining.
    pub fn disarm(&self) {
        self.ctl.notify.store(0, Ordering::SeqCst);
    }

    /// Consumer: copies up to `dst.len()` readable bytes into `dst`
    /// (the allocation-free drain — the whole record count comes back,
    /// the caller peels its records off the slice); returns the count.
    pub fn read_into(&self, dst: &mut [u8]) -> Result<usize, RingError> {
        let tail = self.ctl.tail.load(Ordering::Relaxed);
        let head = self.ctl.head.load(Ordering::SeqCst);
        let n = self.used(head, tail)? as usize;
        let n = n.min(dst.len());
        let mut done = 0;
        while done < n {
            let pos = ((tail + done as u64) % self.capacity) as usize;
            let chunk = (n - done).min(self.capacity as usize - pos);
            // SAFETY: inside the data area; the producer does not write
            // these bytes until `tail` moves past them.
            unsafe {
                core::ptr::copy_nonoverlapping(self.data.add(pos), dst.as_mut_ptr().add(done), chunk)
            };
            done += chunk;
        }
        self.ctl.tail.store(tail + n as u64, Ordering::SeqCst);
        Ok(n)
    }

    /// Consumer: appends every readable byte to `dst`; returns the
    /// count. Links the alloc crate — the [`Ring::read_into`] twin is
    /// allocation-free.
    #[cfg(feature = "alloc")]
    pub fn read(&self, dst: &mut Vec<u8>) -> Result<usize, RingError> {
        let tail = self.ctl.tail.load(Ordering::Relaxed);
        let head = self.ctl.head.load(Ordering::SeqCst);
        let n = self.used(head, tail)? as usize;
        dst.reserve(n);
        let mut done = 0;
        while done < n {
            let pos = ((tail + done as u64) % self.capacity) as usize;
            let chunk = (n - done).min(self.capacity as usize - pos);
            // SAFETY: inside the data area; the producer does not write
            // these bytes until `tail` moves past them.
            let s = unsafe { core::slice::from_raw_parts(self.data.add(pos), chunk) };
            dst.extend_from_slice(s);
            done += chunk;
        }
        self.ctl.tail.store(tail + n as u64, Ordering::SeqCst);
        Ok(n)
    }

    /// Producer: ask for a kick once the consumer has made room. Call
    /// it, then retry the write: either the retry sees the room or the
    /// consumer sees the request.
    pub fn want_space(&self) {
        self.ctl.want_space.store(1, Ordering::SeqCst);
    }

    /// Producer: the retry succeeded, the request is moot.
    pub fn cancel_want_space(&self) {
        self.ctl.want_space.store(0, Ordering::SeqCst);
    }

    /// Consumer, after a read: `true` if the producer is waiting for
    /// room and must be kicked.
    pub fn take_space_request(&self) -> bool {
        self.ctl.want_space.load(Ordering::SeqCst) != 0 && self.ctl.want_space.swap(0, Ordering::SeqCst) != 0
    }

    /// Bytes waiting (consumer view).
    pub fn pending(&self) -> Result<usize, RingError> {
        let tail = self.ctl.tail.load(Ordering::Relaxed);
        let head = self.ctl.head.load(Ordering::SeqCst);
        self.used(head, tail).map(|u| u as usize)
    }

    /// Producer: no more bytes will come.
    pub fn close(&self) {
        self.ctl.closed.store(1, Ordering::Release);
    }

    /// Consumer: whether the producer closed its end.
    pub fn is_closed(&self) -> bool {
        self.ctl.closed.load(Ordering::Acquire) != 0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A leaked, 64-byte aligned host "frame" (tests only).
    pub fn host_frame(len: usize) -> *mut u8 {
        let words: core::mem::ManuallyDrop<alloc::vec::Vec<u64>> =
            core::mem::ManuallyDrop::new(alloc::vec![0u64; len / 8 + 8]);
        let p = words.as_ptr() as *mut u8;
        let aligned = (p as usize + 63) & !63;
        aligned as *mut u8
    }

    #[test]
    fn stream_wraps_and_validates() {
        let len = 16 * 4096;
        let base = host_frame(len);
        let client = unsafe { Frame::init(base, len, 4) }.unwrap();
        let server = unsafe { Frame::attach(base, len) }.unwrap();
        let (ctx, crx) = client.rings(Side::Client);
        let (stx, srx) = server.rings(Side::Server);
        assert_eq!(client.capacity(), capacity_for(len));

        let cap = client.capacity();
        let mut got = [0u8; 1 << 20];
        let mut sent = alloc::vec::Vec::new();
        for round in 0..10u8 {
            let chunk: alloc::vec::Vec<u8> = (0..cap - 100).map(|i| (i as u8) ^ round).collect();
            assert_eq!(ctx.write(&chunk).unwrap(), chunk.len());
            // The ring is nearly full: a large write is short.
            assert_eq!(ctx.write(&[0u8; 200]).unwrap(), 100);
            sent.extend_from_slice(&chunk);
            sent.extend_from_slice(&[0u8; 100]);
            let mut at = 0;
            while at < sent.len() {
                at += srx.read_into(&mut got[at..]).unwrap();
            }
            // Everything sent so far has been read back.
            assert_eq!(&got[..at], &sent[..]);
            sent.clear();
        }

        // The other direction.
        assert_eq!(stx.write(b"hello").unwrap(), 5);
        let mut back = [0u8; 16];
        assert_eq!(crx.read_into(&mut back).unwrap(), 5);
        assert_eq!(&back[..5], b"hello");
    }

    #[test]
    fn kick_suppression() {
        let len = 16 * 4096;
        let base = host_frame(len);
        let f = unsafe { Frame::init(base, len, 4) }.unwrap();
        let (tx, _) = f.rings(Side::Client);
        let (_, rx) = f.rings(Side::Server);
        assert!(tx.arm());
        assert!(!tx.arm());
        rx.disarm();
        assert!(tx.arm());
    }

    #[test]
    fn corrupt_positions_are_detected() {
        let len = 16 * 4096;
        let base = host_frame(len);
        let f = unsafe { Frame::init(base, len, 4) }.unwrap();
        let (tx, _) = f.rings(Side::Client);
        let (_, rx) = f.rings(Side::Server);
        tx.ctl.head.store(1 << 40, Ordering::Relaxed);
        let mut v = [0u8; 8];
        assert_eq!(rx.read_into(&mut v), Err(RingError::Corrupt));
        // A forged header is refused on attach.
        unsafe { (*(base as *mut FrameHeader)).capacity = 1 };
        assert!(unsafe { Frame::attach(base, len) }.is_err());
    }

    #[test]
    fn the_event_frame_is_one_ring_whole_records() {
        let len = 16 * 4096;
        let base = host_frame(len);
        let producer = unsafe { EventFrame::init(base, len, 4) }.unwrap();
        let consumer = unsafe { EventFrame::attach(base, len) }.unwrap();
        assert_eq!(producer.capacity(), event_capacity_for(len));
        assert_eq!(producer.capacity() % 32, 0, "records never straddle a wrap");
        let tx = producer.ring();
        let rx = consumer.ring();
        // A record lands whole and reads back whole.
        let rec = [0xA5u8; 32];
        assert_eq!(tx.write_record(&rec), Ok(true));
        let mut buf = [0u8; 64];
        assert_eq!(rx.read_into(&mut buf).unwrap(), 32);
        assert_eq!(&buf[..32], &rec);
        assert_eq!(rx.pending(), Ok(0));
    }

    #[test]
    fn a_full_ring_refuses_the_whole_record() {
        let len = 8 * 4096; // 16 KiB of data
        let base = host_frame(len);
        let f = unsafe { EventFrame::init(base, len, 3) }.unwrap();
        let tx = f.ring();
        let rx = f.ring();
        let rec = [1u8; 32];
        let room = event_capacity_for(len) / 32;
        for _ in 0..room {
            assert_eq!(tx.write_record(&rec), Ok(true));
        }
        // Full: the record is dropped whole, never half-written.
        assert_eq!(tx.write_record(&rec), Ok(false));
        assert_eq!(tx.pending(), Ok(event_capacity_for(len)));
        // Nothing was half-written: every byte is a record byte.
        let mut drain = [0u8; 4096];
        let mut total = 0;
        while total < event_capacity_for(len) {
            let n = rx.read_into(&mut drain).unwrap();
            assert_eq!(n % 32, 0);
            total += n;
        }
        assert_eq!(total, event_capacity_for(len));
        // Room again: the writer recovers.
        assert_eq!(tx.write_record(&rec), Ok(true));
    }

    #[test]
    fn a_forged_event_header_is_refused() {
        let len = 8 * 4096;
        let base = host_frame(len);
        assert!(unsafe { EventFrame::init(base, len, 3) }.is_ok());
        // The connection frame's magic is not the event frame's.
        unsafe {
            let h = base as *mut EventHeader;
            (*h).magic = FRAME_MAGIC;
        }
        assert!(unsafe { EventFrame::attach(base, len) }.is_err());
        assert!(unsafe { EventFrame::init(base, 4096, 0) }.is_err(), "no data area");
        let unaligned = unsafe { base.add(8) };
        assert!(unsafe { EventFrame::init(unaligned, len, 3) }.is_err(), "unaligned");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn the_vec_reader_drains_the_stream() {
        let len = 16 * 4096;
        let base = host_frame(len);
        let f = unsafe { Frame::init(base, len, 4) }.unwrap();
        let (tx, _) = f.rings(Side::Client);
        let (_, rx) = f.rings(Side::Server);
        let chunk: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        tx.write(&chunk).unwrap();
        let mut got = Vec::new();
        assert_eq!(rx.read(&mut got).unwrap(), chunk.len());
        assert_eq!(got, chunk);
    }
}
