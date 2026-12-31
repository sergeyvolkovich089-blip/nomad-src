//! A write-through block cache with adaptive readahead, as a
//! [`BlockDevice`] decorator (2026-12-09).
//!
//! The volume had no block cache: every lookup re-read the directory's
//! HLD1 blocks, every read re-read the group header, and every block was
//! one synchronous round trip to the disk provider. Wrapping the device
//! once at mount fixes all of them without touching the volume code.
//!
//! ## Policy
//!
//! * **Write-through.** A write goes to the device first; only a write
//!   the device accepted updates the cached line, a refused one drops
//!   it (the media's state is unknown). The journal's ordering rests on
//!   the device seeing writes in program order and on `flush`/`fua`,
//!   so a write-through cache changes nothing it relies on.
//! * **Reads are cached** by LBA, evicted by the clock (second chance)
//!   rule: a hit costs a map lookup and a copy.
//! * **Readahead.** A miss right where one of the last [`STREAMS`] walks
//!   stopped doubles that walk's window (1 → 2 → … →
//!   [`CachedDevice::max_window`]); a miss anywhere else begins a walk with
//!   a window of 1. Every reader has a walk of its own: with one for the
//!   volume, two programs reading files made each other's window 1, and
//!   together were half as fast as one. The window rides one
//!   multi-block device read ([`BlockDevice::read_blocks`]), so a
//!   sequential walk pays one round trip per window, not per block.
//!   A run asked for as one, or announced
//!   ([`BlockDevice::expect_blocks`]), is not guessed at: its first miss
//!   reads the rest of it.
//!   Blocks already cached are not re-read over (they are the newer
//!   truth only if a write raced, and writes go through this cache).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::block::BlockDevice;
use crate::consts::BLK;
use crate::err::HlfsResult;

/// The default capacity in blocks (4 MiB of lines).
pub const DEFAULT_CACHE_BLOCKS: usize = 1024;

/// The readahead ceiling in blocks when the device allows more.
pub const MAX_READAHEAD: usize = 32;

/// Walks told apart: readers at once, and the places each of them reads.
const STREAMS: usize = 16;

/// The longest written run (blocks) that enters the cache whole.
const WRITE_ALLOCATE: usize = 64;

struct Line {
    lba: u64,
    referenced: bool,
    data: Box<[u8]>,
}

/// A walk over blocks in order.
#[derive(Clone, Copy)]
struct Stream {
    /// The block after the last one asked for.
    next: u64,
    window: usize,
}

const NO_STREAMS: [Stream; STREAMS] = [Stream { next: u64::MAX, window: 1 }; STREAMS];

/// The cache over `D`.
pub struct CachedDevice<D: BlockDevice> {
    inner: D,
    capacity: usize,
    index: BTreeMap<u64, usize>,
    lines: Vec<Line>,
    hand: usize,
    /// The latest first.
    streams: [Stream; STREAMS],
    /// Blocks somebody is reading right now.
    expected: core::ops::Range<u64>,
    /// Statistics: hits, misses, device reads.
    pub hits: u64,
    pub misses: u64,
    pub device_reads: u64,
}

impl<D: BlockDevice> CachedDevice<D> {
    pub fn new(inner: D) -> Self {
        Self::with_capacity(inner, DEFAULT_CACHE_BLOCKS)
    }

    pub fn with_capacity(inner: D, capacity: usize) -> Self {
        Self {
            inner,
            capacity: capacity.max(1),
            index: BTreeMap::new(),
            lines: Vec::new(),
            hand: 0,
            streams: NO_STREAMS,
            expected: 0..0,
            hits: 0,
            misses: 0,
            device_reads: 0,
        }
    }

    pub fn inner(&self) -> &D {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut D {
        &mut self.inner
    }

    /// Drops every line (the device changed under the cache).
    pub fn invalidate(&mut self) {
        self.index.clear();
        self.lines.clear();
        self.hand = 0;
        self.streams = NO_STREAMS;
    }

    fn max_window(&self) -> usize {
        self.inner.max_transfer_blocks().clamp(1, MAX_READAHEAD).min(self.capacity)
    }

    /// A slot for `lba`: a fresh line while under capacity, else the
    /// clock's victim (a referenced line gets a second chance). Where memory
    /// ends, so does the capacity; `None`: there was none for one line.
    fn slot_for(&mut self, lba: u64) -> Option<usize> {
        if self.lines.len() < self.capacity {
            let mut data = Vec::new();
            if self.lines.try_reserve(1).is_ok() && data.try_reserve_exact(BLK).is_ok() {
                data.resize(BLK, 0);
                self.lines.push(Line { lba, referenced: false, data: data.into_boxed_slice() });
                return Some(self.lines.len() - 1);
            }
            if self.lines.is_empty() {
                return None;
            }
            self.capacity = self.lines.len();
        }
        loop {
            let i = self.hand;
            self.hand = (self.hand + 1) % self.lines.len();
            let line = &mut self.lines[i];
            if line.referenced {
                line.referenced = false;
                continue;
            }
            self.index.remove(&line.lba);
            line.lba = lba;
            return Some(i);
        }
    }

    fn insert(&mut self, lba: u64, data: &[u8]) {
        let slot = match self.index.get(&lba) {
            Some(&slot) => slot,
            None => {
                let Some(slot) = self.slot_for(lba) else { return };
                self.index.insert(lba, slot);
                slot
            }
        };
        let line = &mut self.lines[slot];
        line.data.copy_from_slice(data);
        line.referenced = true;
    }

    /// The media's state is unknown: the next read asks it. The slot stays
    /// allocated, a free victim.
    fn forget(&mut self, lba: u64) {
        if let Some(slot) = self.index.remove(&lba) {
            self.lines[slot].referenced = false;
            self.lines[slot].lba = u64::MAX;
        }
    }

    fn lookup(&mut self, lba: u64, buf: &mut [u8]) -> bool {
        match self.index.get(&lba) {
            Some(&slot) => {
                let line = &mut self.lines[slot];
                buf.copy_from_slice(&line.data[..]);
                line.referenced = true;
                true
            }
            None => false,
        }
    }

    /// The walk that `lba` goes on with is the latest now; `false`: none.
    fn step(&mut self, lba: u64) -> bool {
        let Some(at) = self.streams.iter().position(|s| s.next == lba) else { return false };
        self.streams[..=at].rotate_right(1);
        self.streams[0].next = lba + 1;
        true
    }

    /// The miss path: `lba` plus the readahead window past it (or the rest
    /// of the expected run, if that is longer), in one device read; stops
    /// before the first block already cached.
    fn fill(&mut self, lba: u64, goes_on: bool, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        if goes_on {
            self.streams[0].window = (self.streams[0].window * 2).min(self.max_window());
        } else {
            self.streams.rotate_right(1);
            self.streams[0] = Stream { next: lba + 1, window: 1 };
        }
        let rest = if self.expected.contains(&lba) { self.expected.end - lba } else { 0 };
        let reach = self.streams[0].window.max(self.max_window().min(rest as usize));
        let mut n = 1usize;
        while n < reach
            && lba + (n as u64) < self.inner.nblocks()
            && !self.index.contains_key(&(lba + n as u64))
        {
            n += 1;
        }
        self.device_reads += 1;
        if n == 1 {
            self.inner.read_block(lba, buf)?;
            self.insert(lba, &buf[..]);
            return Ok(());
        }
        let mut run = vec![0u8; n * BLK];
        self.inner.read_blocks(lba, &mut run)?;
        for (i, block) in run.chunks_exact(BLK).enumerate() {
            self.insert(lba + i as u64, block);
        }
        // The readahead lines enter unreferenced: an unused prefetch is
        // the clock's first victim.
        for i in 1..n {
            if let Some(&slot) = self.index.get(&(lba + i as u64)) {
                self.lines[slot].referenced = false;
            }
        }
        buf.copy_from_slice(&run[..BLK]);
        Ok(())
    }
}

impl<D: BlockDevice> BlockDevice for CachedDevice<D> {
    fn nblocks(&self) -> u64 {
        self.inner.nblocks()
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.check_lba(lba)?;
        let goes_on = self.step(lba);
        if self.lookup(lba, &mut buf[..]) {
            self.hits += 1;
            return Ok(());
        }
        self.misses += 1;
        self.fill(lba, goes_on, buf)
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> HlfsResult<()> {
        // Block by block over the cache: hits copy, a miss fills its
        // window (which serves the following blocks of this call).
        self.expect_blocks(lba, (buf.len() / BLK) as u64);
        for (i, chunk) in buf.chunks_exact_mut(BLK).enumerate() {
            let block: &mut [u8; BLK] = chunk.try_into().expect("exact chunk");
            self.read_block(lba + i as u64, block)?;
        }
        Ok(())
    }

    fn expect_blocks(&mut self, lba: u64, n: u64) {
        self.expected = lba..lba.saturating_add(n);
    }

    fn max_transfer_blocks(&self) -> usize {
        self.inner.max_transfer_blocks()
    }

    /// A long run refreshes the lines it covers and takes no new ones: one
    /// big file must not push every directory out.
    fn write_blocks(&mut self, lba: u64, data: &[u8]) -> HlfsResult<()> {
        let result = self.inner.write_blocks(lba, data);
        let all = data.len() / BLK <= WRITE_ALLOCATE;
        for (at, block) in (lba..).zip(data.chunks_exact(BLK)) {
            if result.is_err() {
                self.forget(at);
            } else if all || self.index.contains_key(&at) {
                self.insert(at, block);
            }
        }
        result
    }

    fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        match self.inner.write_block(lba, data, fua) {
            Ok(()) => {
                self.insert(lba, &data[..]);
                Ok(())
            }
            Err(e) => {
                self.forget(lba);
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> HlfsResult<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemDevice;

    fn dev(blocks: u64) -> MemDevice {
        let mut d = MemDevice::new(blocks);
        for lba in 0..blocks {
            let mut b = [0u8; BLK];
            b[0] = lba as u8;
            b[BLK - 1] = !(lba as u8);
            d.write_block(lba, &b, false).unwrap();
        }
        d
    }

    #[test]
    fn hits_answer_without_the_device_and_writes_go_through() {
        let mut c = CachedDevice::with_capacity(dev(16), 8);
        let mut b = [0u8; BLK];
        c.read_block(3, &mut b).unwrap();
        assert_eq!(b[0], 3);
        let reads = c.inner().reads;
        c.read_block(3, &mut b).unwrap();
        assert_eq!(c.inner().reads, reads, "a hit never reaches the device");
        b[0] = 0xAA;
        c.write_block(3, &b, false).unwrap();
        let mut back = [0u8; BLK];
        c.inner_mut().read_block(3, &mut back).unwrap();
        assert_eq!(back[0], 0xAA, "write-through");
        c.read_block(3, &mut back).unwrap();
        assert_eq!(back[0], 0xAA);
    }

    /// A device that takes the first `left` blocks of what it is given.
    struct Short(MemDevice, usize);

    impl BlockDevice for Short {
        fn nblocks(&self) -> u64 {
            self.0.nblocks()
        }
        fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
            self.0.read_block(lba, buf)
        }
        fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()> {
            if self.1 == 0 {
                return Err(crate::err::HlfsError::Io("full".into()));
            }
            self.1 -= 1;
            self.0.write_block(lba, data, fua)
        }
        fn flush(&mut self) -> HlfsResult<()> {
            Ok(())
        }
    }

    #[test]
    fn a_written_run_is_what_the_next_read_sees() {
        let mut c = CachedDevice::with_capacity(Short(dev(256), usize::MAX), 100);
        let mut b = [0u8; BLK];
        c.read_block(5, &mut b).unwrap();
        for n in [3usize, 80] {
            c.write_blocks(4, &vec![n as u8; n * BLK]).unwrap();
            for lba in 4..4 + n as u64 {
                c.read_block(lba, &mut b).unwrap();
                assert_eq!(b, [n as u8; BLK], "run of {n}, block {lba}");
            }
        }
        // A run cut short by the device: both halves come from the media.
        c.inner_mut().1 = 2;
        assert!(c.write_blocks(4, &vec![9; 4 * BLK]).is_err());
        for (lba, want) in [(5, 9), (6, 80)] {
            c.read_block(lba, &mut b).unwrap();
            assert_eq!(b[0], want, "block {lba}");
        }
    }

    #[test]
    fn eviction_keeps_contents_right_at_any_capacity() {
        let mut c = CachedDevice::with_capacity(dev(64), 5);
        let mut b = [0u8; BLK];
        for round in 0..3 {
            for lba in (0..64u64).rev().step_by(3).chain(0..64) {
                c.read_block(lba, &mut b).unwrap();
                assert_eq!((b[0], b[BLK - 1]), (lba as u8, !(lba as u8)), "round {round} lba {lba}");
            }
        }
        assert!(c.lines.len() <= 5);
    }

    #[test]
    fn sequential_misses_grow_the_window() {
        let mut c = CachedDevice::with_capacity(dev(256), 128);
        let mut b = [0u8; BLK];
        for lba in 0..64 {
            c.read_block(lba, &mut b).unwrap();
            assert_eq!(b[0], lba as u8);
        }
        // MemDevice reads one block per read_block, so count device reads
        // through the cache's own counter: far fewer than 64 round trips.
        assert!(c.device_reads < 16, "device reads: {}", c.device_reads);
    }

    #[test]
    fn readers_side_by_side_do_not_break_each_others_walk() {
        let alone = {
            let mut c = CachedDevice::with_capacity(dev(1024), 256);
            (0..128).for_each(|lba| c.read_block(lba, &mut [0u8; BLK]).unwrap());
            c.device_reads
        };
        let mut c = CachedDevice::with_capacity(dev(1024), 256);
        let mut b = [0u8; BLK];
        for i in 0..128 {
            for reader in 0..4 {
                let lba = reader * 200 + i;
                c.read_block(lba, &mut b).unwrap();
                assert_eq!(b[0], lba as u8);
            }
        }
        assert_eq!(c.device_reads, 4 * alone);
    }

    #[test]
    fn a_run_known_in_advance_is_one_device_read() {
        let mut c = CachedDevice::new(dev(256));
        let mut buf = [0u8; BLK];
        // Announced, read block by block.
        c.expect_blocks(100, 2);
        c.read_block(100, &mut buf).unwrap();
        c.read_block(101, &mut buf).unwrap();
        assert_eq!((c.device_reads, buf[0]), (1, 101));
        // Asked for as one, from where nobody read.
        let mut run = vec![0u8; 16 * BLK];
        c.read_blocks(200, &mut run).unwrap();
        assert_eq!(c.device_reads, 2);
        assert!(run.chunks_exact(BLK).zip(200u8..).all(|(b, n)| b[0] == n));
        // Past the run nothing is guessed.
        c.read_block(50, &mut buf).unwrap();
        assert!(c.index.contains_key(&50) && !c.index.contains_key(&51));
    }
}
