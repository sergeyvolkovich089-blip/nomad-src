//! The byte ring over a pipe page ([`PipeHeader`] at 0, the data at
//! [`PIPE_DATA_OFFSET`](crate::PIPE_DATA_OFFSET)). Every holder maps the same frame; nothing here
//! trusts the page: the positions are checked on every access, and a
//! spoiled page answers [`Fault::Spoiled`] instead of copying out of
//! bounds.
//!
//! Writers serialize on `write_lock`, readers on `read_lock`; a lock
//! word is the holder's pid, so srv-exec can free one a dead process
//! left ([`Ring::release_locks_of`]). A write of at most
//! [`PIPE_ATOMIC_MAX`](crate::PIPE_ATOMIC_MAX) bytes goes in whole or waits for room.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::{PipeHeader, PIPE_ATOMIC_MAX as ATOMIC_MAX, PIPE_DATA_OFFSET as DATA_OFFSET, PIPE_MAGIC as MAGIC, PIPE_VERSION as VERSION};

// Header offsets (include/proto/pipe.nidl; the test below checks them).
const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 8;
const OFF_CAPACITY: usize = 12;
const OFF_HEAD: usize = 16;
const OFF_TAIL: usize = 24;
const OFF_WRITE_LOCK: usize = 32;
const OFF_READ_LOCK: usize = 36;
const OFF_DATA_WANTED: usize = 40;
const OFF_ROOM_WANTED: usize = 44;
const OFF_READERS: usize = 48;
const OFF_WRITERS: usize = 52;
const OFF_SHOWN: usize = 56;

/// Why an access could not go on now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Nothing to read, no room to write, or the side's lock is held:
    /// wait (or `EAGAIN`).
    Busy,
    /// Writing with no reader left: `EPIPE`.
    Broken,
    /// The page is not a pipe page, or its positions are spoiled: `EIO`.
    Spoiled,
}

/// What a write or read did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    /// Bytes moved; a read's 0 is the end of the data (no writer left).
    pub bytes: usize,
    /// The other side waits: ring its channel (DATA after a write, ROOM
    /// after a read).
    pub ring: bool,
}

/// A pipe page in memory.
#[derive(Clone, Copy, Debug)]
pub struct Ring {
    base: *mut u8,
    len: usize,
}

// SAFETY: every access goes through atomics or a lock-guarded copy.
unsafe impl Send for Ring {}
unsafe impl Sync for Ring {}

impl Ring {
    /// # Safety
    /// `base..base+len` is mapped, writable and 8-byte aligned for as
    /// long as the value is used; `len` is at least [`DATA_OFFSET`].
    pub unsafe fn new(base: *mut u8, len: usize) -> Self {
        Self { base, len }
    }

    fn u32(&self, off: usize) -> &AtomicU32 {
        // SAFETY: off + 4 <= PipeHeader::LEN <= len, aligned (new).
        unsafe { &*(self.base.add(off) as *const AtomicU32) }
    }

    fn u64(&self, off: usize) -> &AtomicU64 {
        // SAFETY: as above.
        unsafe { &*(self.base.add(off) as *const AtomicU64) }
    }

    /// srv-exec: stamps a fresh page (the frame comes zeroed).
    pub fn init(&self) {
        let capacity = (self.len - DATA_OFFSET).min(u32::MAX as usize) as u32;
        self.u32(OFF_VERSION).store(VERSION as u32, Ordering::Relaxed);
        self.u32(OFF_CAPACITY).store(capacity, Ordering::Relaxed);
        self.u64(OFF_MAGIC).store(MAGIC, Ordering::Release);
    }

    /// srv-exec: the live counts of processes holding each end.
    pub fn set_counts(&self, readers: u32, writers: u32) {
        self.u32(OFF_READERS).store(readers, Ordering::SeqCst);
        self.u32(OFF_WRITERS).store(writers, Ordering::SeqCst);
    }

    /// srv-exec: a dead process's locks fall.
    pub fn release_locks_of(&self, pid: u32) {
        for off in [OFF_WRITE_LOCK, OFF_READ_LOCK] {
            let _ = self.u32(off).compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst);
        }
    }

    /// The data capacity, once the page checks out.
    fn capacity(&self) -> Result<u64, Fault> {
        if self.u64(OFF_MAGIC).load(Ordering::Acquire) != MAGIC
            || self.u32(OFF_VERSION).load(Ordering::Relaxed) != VERSION as u32
        {
            return Err(Fault::Spoiled);
        }
        let capacity = self.u32(OFF_CAPACITY).load(Ordering::Relaxed) as usize;
        if capacity == 0 || capacity > self.len - DATA_OFFSET {
            return Err(Fault::Spoiled);
        }
        Ok(capacity as u64)
    }

    /// Bytes written since [`Ring::init`], a word of the page as it is.
    pub fn written(&self) -> u64 {
        self.u64(OFF_HEAD).load(Ordering::SeqCst)
    }

    /// The reader shows what comes (the header's `shown`).
    pub fn set_shown(&self) {
        self.u32(OFF_SHOWN).store(1, Ordering::SeqCst);
    }

    /// Whether [`Fault::Broken`] means the log and not an error.
    pub fn shown(&self) -> bool {
        self.u32(OFF_SHOWN).load(Ordering::SeqCst) != 0
    }

    /// `head - tail`, checked against the capacity.
    fn filled(&self, capacity: u64) -> Result<(u64, u64, u64), Fault> {
        let head = self.u64(OFF_HEAD).load(Ordering::SeqCst);
        let tail = self.u64(OFF_TAIL).load(Ordering::SeqCst);
        let filled = head.wrapping_sub(tail);
        if filled > capacity {
            return Err(Fault::Spoiled);
        }
        Ok((head, tail, filled))
    }

    fn lock(&self, off: usize, me: u32) -> Result<(), Fault> {
        let me = me.max(1);
        for _ in 0..64 {
            match self.u32(off).compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return Ok(()),
                Err(_) => core::hint::spin_loop(),
            }
        }
        Err(Fault::Busy)
    }

    fn unlock(&self, off: usize) {
        self.u32(off).store(0, Ordering::Release);
    }

    /// Copies `n` bytes between the ring at position `pos` and `buf`
    /// (`into_ring`: buf → ring).
    fn copy(&self, capacity: u64, pos: u64, buf: *mut u8, n: usize, into_ring: bool) {
        let at = (pos % capacity) as usize;
        let first = n.min(capacity as usize - at);
        // SAFETY: at + first <= capacity and n - first < capacity, all
        // inside DATA_OFFSET..DATA_OFFSET+capacity <= len (capacity()).
        unsafe {
            let data = self.base.add(DATA_OFFSET);
            if into_ring {
                core::ptr::copy_nonoverlapping(buf, data.add(at), first);
                core::ptr::copy_nonoverlapping(buf.add(first), data, n - first);
            } else {
                core::ptr::copy_nonoverlapping(data.add(at), buf, first);
                core::ptr::copy_nonoverlapping(data, buf.add(first), n - first);
            }
        }
    }

    /// Appends from `data` as process `me`. A write up to
    /// [`ATOMIC_MAX`] goes in whole or not at all; a longer one takes
    /// what fits. `Busy` — no room (or the lock is held).
    pub fn write(&self, data: &[u8], me: u32) -> Result<Done, Fault> {
        let capacity = self.capacity()?;
        if self.u32(OFF_READERS).load(Ordering::SeqCst) == 0 {
            return Err(Fault::Broken);
        }
        if data.is_empty() {
            return Ok(Done { bytes: 0, ring: false });
        }
        self.lock(OFF_WRITE_LOCK, me)?;
        let result = (|| {
            let (head, _, filled) = self.filled(capacity)?;
            let room = (capacity - filled) as usize;
            let n = if data.len() <= ATOMIC_MAX.min(capacity as usize) {
                if room < data.len() {
                    return Err(Fault::Busy);
                }
                data.len()
            } else {
                room.min(data.len())
            };
            if n == 0 {
                return Err(Fault::Busy);
            }
            self.copy(capacity, head, data.as_ptr() as *mut u8, n, true);
            self.u64(OFF_HEAD).store(head.wrapping_add(n as u64), Ordering::SeqCst);
            Ok(n)
        })();
        self.unlock(OFF_WRITE_LOCK);
        let bytes = result?;
        let ring = self.u32(OFF_DATA_WANTED).swap(0, Ordering::SeqCst) != 0;
        Ok(Done { bytes, ring })
    }

    /// Takes up to `out.len()` bytes as process `me`. `Ok` with 0 bytes
    /// — the end: empty and no writer left; `Busy` — empty for now.
    pub fn read(&self, out: &mut [u8], me: u32) -> Result<Done, Fault> {
        let capacity = self.capacity()?;
        if out.is_empty() {
            return Ok(Done { bytes: 0, ring: false });
        }
        // The count first: a writer that wrote and left is seen as data.
        let writers = self.u32(OFF_WRITERS).load(Ordering::SeqCst);
        self.lock(OFF_READ_LOCK, me)?;
        let result = (|| {
            let (_, tail, filled) = self.filled(capacity)?;
            if filled == 0 {
                return if writers == 0 { Ok(0) } else { Err(Fault::Busy) };
            }
            let n = (filled as usize).min(out.len());
            self.copy(capacity, tail, out.as_mut_ptr(), n, false);
            self.u64(OFF_TAIL).store(tail.wrapping_add(n as u64), Ordering::SeqCst);
            Ok(n)
        })();
        self.unlock(OFF_READ_LOCK);
        let bytes = result?;
        let ring = bytes > 0 && self.u32(OFF_ROOM_WANTED).swap(0, Ordering::SeqCst) != 0;
        Ok(Done { bytes, ring })
    }

    /// A reader is about to wait: the next write rings DATA. Look again
    /// after this (and after binding DATA) before sleeping.
    pub fn want_data(&self) {
        self.u32(OFF_DATA_WANTED).store(1, Ordering::SeqCst);
    }

    /// A writer is about to wait: the next read rings ROOM.
    pub fn want_room(&self) {
        self.u32(OFF_ROOM_WANTED).store(1, Ordering::SeqCst);
    }

    /// Whether some process still holds the read end.
    pub fn readers_alive(&self) -> bool {
        self.u32(OFF_READERS).load(Ordering::SeqCst) != 0
    }

    /// How many processes hold the write end.
    pub fn writers(&self) -> u32 {
        self.u32(OFF_WRITERS).load(Ordering::SeqCst)
    }

    /// Whether some process still holds the write end.
    pub fn writers_alive(&self) -> bool {
        self.u32(OFF_WRITERS).load(Ordering::SeqCst) != 0
    }

    /// Whether a read would not wait: data, the end, or a spoiled page.
    pub fn readable(&self) -> bool {
        let Ok(capacity) = self.capacity() else {
            return true;
        };
        match self.filled(capacity) {
            Ok((_, _, filled)) => filled > 0 || self.u32(OFF_WRITERS).load(Ordering::SeqCst) == 0,
            Err(_) => true,
        }
    }

    /// Whether a write of `n` bytes would not wait (room, no reader, or
    /// a spoiled page).
    pub fn writable(&self, n: usize) -> bool {
        let Ok(capacity) = self.capacity() else {
            return true;
        };
        if self.u32(OFF_READERS).load(Ordering::SeqCst) == 0 {
            return true;
        }
        match self.filled(capacity) {
            Ok((_, _, filled)) => (capacity - filled) as usize >= n.clamp(1, ATOMIC_MAX.min(capacity as usize)),
            Err(_) => true,
        }
    }
}

const _: () = assert!(PipeHeader::LEN <= DATA_OFFSET);

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn page(data: usize) -> (Vec<u64>, Ring) {
        let mut mem = vec![0u64; (DATA_OFFSET + data) / 8];
        let ring = unsafe { Ring::new(mem.as_mut_ptr() as *mut u8, mem.len() * 8) };
        ring.init();
        ring.set_counts(1, 1);
        (mem, ring)
    }

    #[test]
    fn the_offsets_are_the_nidl_ones() {
        let h = PipeHeader {
            magic: 1,
            version: 2,
            capacity: 3,
            head: 4,
            tail: 5,
            write_lock: 6,
            read_lock: 7,
            data_wanted: 8,
            room_wanted: 9,
            readers: 10,
            writers: 11,
            shown: 12,
        };
        let mut b = [0u8; PipeHeader::LEN];
        h.encode_into(&mut b).unwrap();
        assert_eq!(b[OFF_MAGIC], 1);
        assert_eq!(b[OFF_VERSION], 2);
        assert_eq!(b[OFF_CAPACITY], 3);
        assert_eq!(b[OFF_HEAD], 4);
        assert_eq!(b[OFF_TAIL], 5);
        assert_eq!(b[OFF_WRITE_LOCK], 6);
        assert_eq!(b[OFF_READ_LOCK], 7);
        assert_eq!(b[OFF_DATA_WANTED], 8);
        assert_eq!(b[OFF_ROOM_WANTED], 9);
        assert_eq!(b[OFF_READERS], 10);
        assert_eq!(b[OFF_WRITERS], 11);
        assert_eq!(b[OFF_SHOWN], 12);
    }

    #[test]
    fn bytes_go_through_and_wrap() {
        let (_m, r) = page(64);
        let mut out = [0u8; 64];
        for round in 0..20u8 {
            let data: Vec<u8> = (0..40).map(|i| i ^ round).collect();
            assert_eq!(r.write(&data, 7).unwrap().bytes, 40);
            assert_eq!(r.read(&mut out, 8).unwrap().bytes, 40);
            assert_eq!(&out[..40], &data[..]);
        }
    }

    #[test]
    fn an_atomic_write_waits_for_room_a_long_one_takes_what_fits() {
        let (_m, r) = page(64);
        assert_eq!(r.write(&[1; 50], 7).unwrap().bytes, 50);
        assert_eq!(r.write(&[2; 20], 7), Err(Fault::Busy)); // whole or nothing
        let (_m2, big) = page(8192);
        assert_eq!(big.write(&[1; 6000], 7).unwrap().bytes, 6000);
        assert_eq!(big.write(&vec![2; ATOMIC_MAX + 10], 7).unwrap().bytes, 2192);
        assert!(!big.writable(1));
    }

    #[test]
    fn the_end_and_the_broken_pipe() {
        let (_m, r) = page(64);
        let mut out = [0u8; 8];
        assert_eq!(r.read(&mut out, 8), Err(Fault::Busy));
        r.write(b"abc", 7).unwrap();
        r.set_counts(1, 0); // the writer is gone: the rest, then the end
        assert_eq!(r.read(&mut out, 8).unwrap().bytes, 3);
        assert_eq!(r.read(&mut out, 8).unwrap().bytes, 0);
        assert!(r.readable());
        r.set_counts(0, 1);
        assert_eq!(r.write(b"x", 7), Err(Fault::Broken));
        assert!(r.writable(1));
    }

    #[test]
    fn spoiled_positions_and_headers_never_copy() {
        let (mut m, r) = page(64);
        r.write(b"abc", 7).unwrap();
        // head far beyond tail + capacity
        m[OFF_HEAD / 8] = 1 << 40;
        let mut out = [0u8; 8];
        assert_eq!(r.read(&mut out, 8), Err(Fault::Spoiled));
        assert_eq!(r.write(b"x", 7), Err(Fault::Spoiled));
        // tail ahead of head
        m[OFF_HEAD / 8] = 3;
        m[OFF_TAIL / 8] = 9;
        assert_eq!(r.read(&mut out, 8), Err(Fault::Spoiled));
        // a capacity past the frame
        m[OFF_HEAD / 8] = 0;
        m[OFF_TAIL / 8] = 0;
        m[OFF_CAPACITY / 8] = (1u64 << 40) | ((1 << 20) << 32) | (VERSION as u64);
        assert_eq!(r.read(&mut out, 8), Err(Fault::Spoiled));
        m[OFF_MAGIC / 8] = 0;
        assert_eq!(r.write(b"x", 7), Err(Fault::Spoiled));
        assert!(r.readable() && r.writable(1));
    }

    #[test]
    fn a_dead_writers_lock_falls() {
        let (_m, r) = page(64);
        // Process 42 died holding the write lock.
        r.u32(OFF_WRITE_LOCK).store(42, Ordering::SeqCst);
        assert_eq!(r.write(b"x", 7), Err(Fault::Busy));
        r.release_locks_of(41); // someone else's death: no change
        assert_eq!(r.write(b"x", 7), Err(Fault::Busy));
        r.release_locks_of(42);
        assert_eq!(r.write(b"x", 7).unwrap().bytes, 1);
    }

    #[test]
    fn the_waiting_side_is_rung_once() {
        let (_m, r) = page(64);
        r.want_data();
        assert!(r.write(b"a", 7).unwrap().ring);
        assert!(!r.write(b"b", 7).unwrap().ring);
        let mut out = [0u8; 2];
        assert!(!r.read(&mut out, 8).unwrap().ring);
        r.want_room();
        r.write(b"c", 7).unwrap();
        assert!(r.read(&mut out, 8).unwrap().ring);
    }

    #[test]
    fn several_writers_never_interleave_an_atomic_write() {
        use std::sync::Arc;
        let mut mem = vec![0u64; (DATA_OFFSET + 1024) / 8];
        let r = unsafe { Ring::new(mem.as_mut_ptr() as *mut u8, mem.len() * 8) };
        r.init();
        r.set_counts(1, 4);
        let r = Arc::new(r);
        let mut threads = Vec::new();
        for w in 0..4u8 {
            let r = Arc::clone(&r);
            threads.push(std::thread::spawn(move || {
                let rec = [b'a' + w; 100];
                let mut sent = 0;
                while sent < 50 {
                    match r.write(&rec, 10 + w as u32) {
                        Ok(_) => sent += 1,
                        Err(Fault::Busy) => std::thread::yield_now(),
                        Err(e) => panic!("{e:?}"),
                    }
                }
            }));
        }
        let mut got = Vec::new();
        let mut buf = [0u8; 100];
        while got.len() < 4 * 50 * 100 {
            match r.read(&mut buf, 1) {
                Ok(d) => got.extend_from_slice(&buf[..d.bytes]),
                Err(Fault::Busy) => std::thread::yield_now(),
                Err(e) => panic!("{e:?}"),
            }
        }
        for t in threads {
            t.join().unwrap();
        }
        for rec in got.chunks(100) {
            assert!(rec.iter().all(|&b| b == rec[0]), "a record was interleaved");
        }
        drop(mem);
    }
}
