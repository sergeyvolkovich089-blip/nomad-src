//! The block cache: a write-back, LRU block cache as a [`BlockDevice`]
//! decorator — the dispatcher and every backend stay untouched, the
//! composition root wraps the device once.
//!
//! ## The policy, and why write-back (ЗД-1 / T0.5)
//!
//! * **Writes land dirty in the cache** (write-allocate): the client's
//!   `WRITE` is answered once the lines are cached — the device sees
//!   nothing yet. The deferred tier is this cache; the device's own
//!   volatile cache sits behind it.
//! * **`FLUSH` is the barrier**: every dirty line is forced down in
//!   *ascending LBA order* — a deterministic order the ordered journal
//!   can rely on (HLFS §4.9: data, `FLUSH`, commit block FUA) — and then
//!   the device's own volatile cache is flushed. After a successful
//!   `flush()` the media equals the cache's logical contents: the
//!   cache's central invariant (HLFS I2 — a committed transaction's
//!   data is already on the media).
//! * **`WRITE_FUA` bypasses the dirty tier**: the transfer goes down
//!   immediately and the device is flushed before the reply — the
//!   blocks are on non-volatile media while *other* dirty lines stay
//!   cached (the commit block must not wait behind them, nor drag them
//!   along). Overlapping cached copies are superseded — last write
//!   wins. Earlier dirty writes to overlapping blocks are submitted
//!   first so they survive a later command failure. Confirmed blocks
//!   update the cache, uncertain blocks are invalidated, and unrelated
//!   dirty blocks stay cached.
//! * **Eviction never loses dirty data**: a dirty LRU victim is written
//!   down *before* its slot is reused; on a device refusal the victim
//!   stays cached (dirty) and the allocation fails — the cache never
//!   drops the only copy of anything.
//!
//! This replaces the earlier write-through policy — the follow-up seam
//! those docs explicitly named (ЗД-1), not a silent flip. The honest
//! cost: a plain `WRITE` no longer fails at the client's call (the
//! device may never be consulted); a failing device now surfaces at
//! flush or eviction time, where the original writer is long gone. The
//! journal's contract does not mind — its durability steps are exactly
//! the barriers (`FLUSH`, `WRITE_FUA`).
//!
//! * **Reads are cached** — whole blocks, keyed by LBA, LRU-evicted at
//!   a fixed block capacity; a dirty line answers without the device.
//!   The read path is where a filesystem's re-read traffic (metadata,
//!   superblocks, directories) actually pays, and a miss costs nothing
//!   the uncached path did not already pay.
//! * **Reads coalesce maximal miss runs**: a multi-block read with
//!   misses at lba *l..l+n* draws them in **one** device read — the
//!   uncached path's transfer shape, not n single-block ones (a
//!   virtio-blk queue slot is a scarce thing).
//! * **Reads read ahead adaptively** (the port's VFS optimization,
//!   `readahead.rs`): a miss that continues the previous request's
//!   walk fetches a doubling window of blocks past it (2 → 16, in the
//!   same coalesced device read); a random miss fetches the floor and
//!   cools the window. The prefetched lines enter clean, never evict
//!   a live line for a speculative block, never overwrite a cached
//!   (possibly dirty) line, and stay inside the device's own bounds.
//!
//! ## Coherence
//!
//! Single-threaded server, one cache, every client's READ and WRITE
//! through the dispatcher: a read-after-write always sees the write
//! (dirty or clean, the line is in the cache). Direct device traffic
//! outside this server does not exist by construction — the device
//! capability is this task's private birthright.
//!
//! ## The honest numbers
//!
//! [`CacheStats`] counts hits, misses, evictions and device
//! operations; the composition root logs nothing (there is no console
//! — the numbers are the host tests' and the debugger's).
//!
//! **Not** a page cache: this caches device blocks for *this server's*
//! clients. Cross-task byte windows are the FS server's
//! `READ_WINDOW` plane (fs-abi-v2 §6) — the eviction policy those
//! windows will want is the next round's shared work (fs-abi-v2 §9).

use alloc::vec::Vec;
// The `vec!` macro (no_std: it lives in `alloc`).
use alloc::vec;

use gio::DeviceInfo;

use crate::device::{BlockDevice, DeviceError};

/// One cached block: the LRU list's tail is the least-recently used
/// line (fresh touches move to the head).
struct Line {
    lba: u64,
    /// The whole block's bytes (`block_size` long, by construction).
    data: Vec<u8>,
    /// The media may not hold these bytes yet — the cache is the only
    /// copy until a flush (or a forced eviction) writes the line down.
    dirty: bool,
}

/// The cache's observed counters (the tests' assertions and nothing
/// else — see the module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Block reads served from the cache (dirty lines included).
    pub hits: u64,
    /// Block reads that missed (and therefore touched the device).
    pub misses: u64,
    /// Lines evicted for capacity.
    pub evictions: u64,
    /// Whole device read calls issued (coalesced miss runs).
    pub device_reads: u64,
    /// Whole device write calls issued (dirty-line flushes: victims,
    /// `flush()` sweeps, and `write_fua` transfers).
    pub device_writes: u64,
    /// Blocks fetched past the requested range by the readahead policy
    /// (the speculative share of the coalesced device reads).
    pub prefetch_blocks: u64,
}

/// The write-back LRU block cache over `D`.
pub struct BlockCache<D: BlockDevice> {
    device: D,
    /// The frozen description — `info()` answers from the same
    /// snapshot the uncached path would (a device cannot change the
    /// rules mid-flight).
    info: DeviceInfo,
    /// The LRU list, head = most recent.
    lines: Vec<Line>,
    /// The capacity in whole blocks (≥ 1; the constructor clamps).
    capacity: usize,
    /// The adaptive readahead policy (the port's VFS optimization).
    readahead: crate::readahead::Readahead,
    /// Whether readahead is pinned off (the `without_readahead`
    /// constructor's mark).
    readahead_off: bool,
    /// The readahead scratch: the (count + window)-block staging
    /// buffer, grown on demand and reused for every miss run (the
    /// bounded-lifetime discipline — one allocation per high-water,
    /// never per read).
    scratch: Vec<u8>,
    /// Complete requested read, published only after all runs succeed.
    read_result: Vec<u8>,
    stats: CacheStats,
}

impl<D: BlockDevice> BlockCache<D> {
    /// Wraps `device` with a cache of `capacity_blocks` whole blocks.
    /// A zero capacity is clamped to one — a disabled cache is a
    /// composition decision (wrap nothing), not a silently-broken one.
    pub fn new(device: D, capacity_blocks: u64) -> Self {
        let info = device.info();
        let capacity = capacity_blocks.max(1) as usize;
        Self {
            device,
            info,
            lines: Vec::new(),
            capacity,
            readahead: crate::readahead::Readahead::new(),
            readahead_off: false,
            scratch: Vec::new(),
            read_result: Vec::new(),
            stats: CacheStats::default(),
        }
    }

    /// The policy-off twin of [`new`](Self::new): the same cache, the
    /// readahead pinned shut (window 0 — a miss fetches exactly the
    /// requested blocks). The LRU-mechanics tests' constructor (their
    /// narrative is the eviction order, not the prefetch policy) and
    /// the composition knob for a deliberately cold cache.
    pub fn without_readahead(device: D, capacity_blocks: u64) -> Self {
        let mut this = Self::new(device, capacity_blocks);
        this.readahead_off = true;
        this
    }

    /// The cache's observed counters.
    pub fn stats(&self) -> CacheStats {
        self.stats
    }

    /// The device, mutably (composition-internal: bring-up,
    /// diagnostics).
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    /// The line for `lba`, moved to the LRU head; `None` on a miss
    /// (a miss does not count here — the caller decides what happened).
    fn touch(&mut self, lba: u64) -> Option<&mut Line> {
        let at = self.lines.iter().position(|l| l.lba == lba)?;
        let line = self.lines.remove(at);
        self.lines.push(line);
        self.lines.last_mut()
    }

    /// Inserts (or refreshes) the line for `lba` with `data` — a whole
    /// block by construction, `dirty` marking it the only copy. Evicts
    /// the LRU tail when at capacity; a dirty victim is flushed down
    /// *first* — before its slot is reused, so the never-dropped rule
    /// has something to stand on. A refusal leaves the cache unchanged
    /// (the victim stays, the new line does not enter).
    fn store(&mut self, lba: u64, data: &[u8], dirty: bool) -> Result<(), DeviceError> {
        // The bump heap has no free (the pool reclaims wholesale) —
        // the pre-fix store dropped a block-sized allocation on every
        // same-lba rewrite and every eviction and allocated a fresh
        // one, churning dead blocks until the arena ran dry (the
        // 2026-11-14 audit's bounded-lifetime find). Every path
        // reuses an existing block-sized allocation; the fill phase
        // allocates each line once, then never again.
        if let Some(at) = self.lines.iter().position(|l| l.lba == lba) {
            let mut line = self.lines.remove(at);
            if line.data.len() == data.len() {
                line.data.copy_from_slice(data);
            } else {
                line.data = data.to_vec();
            }
            line.dirty = dirty;
            self.lines.push(line);
            return Ok(());
        }
        if self.lines.len() >= self.capacity {
            if self.lines[0].dirty {
                self.stats.device_writes += 1;
                self.device.write(self.lines[0].lba, &self.lines[0].data)?;
            }
            let victim = self.lines.remove(0);
            self.stats.evictions += 1;
            let mut line = victim.data;
            if line.len() == data.len() {
                line.copy_from_slice(data);
            } else {
                line = data.to_vec();
            }
            self.lines.push(Line { lba, data: line, dirty });
            return Ok(());
        }
        self.lines.push(Line {
            lba,
            data: data.to_vec(),
            dirty,
        });
        Ok(())
    }

    /// Copies the cached line for `lba` into `out` (a whole block).
    fn copy_hit(&mut self, lba: u64, out: &mut [u8]) -> bool {
        if let Some(line) = self.touch(lba) {
            out.copy_from_slice(&line.data);
            true
        } else {
            false
        }
    }

    /// The readahead policy's state (the tests' observation hook).
    pub fn readahead(&self) -> &crate::readahead::Readahead {
        &self.readahead
    }

    /// Forces one dirty line down: the device sees the bytes and the
    /// line turns clean (the next `flush` sweep will not repeat it).
    fn write_line_down(&mut self, lba: u64) -> Result<(), DeviceError> {
        let at = self
            .lines
            .iter()
            .position(|l| l.lba == lba)
            .ok_or(DeviceError::Io)?;
        self.stats.device_writes += 1;
        self.device.write(self.lines[at].lba, &self.lines[at].data)
            .map_err(|_| DeviceError::Io)?;
        self.lines[at].dirty = false;
        Ok(())
    }

    /// Record the blocks the device accepted. A FUA write does not need
    /// a cache slot, so this never evicts another dirty block.
    fn remember_written(&mut self, lba: u64, bytes: &[u8], block: usize) {
        for (index, chunk) in bytes.chunks_exact(block).enumerate() {
            let lba = lba + index as u64;
            if let Some(line) = self.touch(lba) {
                line.data.copy_from_slice(chunk);
                line.dirty = false;
            } else if self.lines.len() < self.capacity {
                self.lines.push(Line { lba, data: chunk.to_vec(), dirty: false });
            }
        }
    }

    fn write_geometry(&self, lba: u64, len: usize) -> Result<(usize, u64), DeviceError> {
        let block = self.info.block_size as usize;
        if block == 0 || !len.is_multiple_of(block) {
            return Err(DeviceError::Io);
        }
        let blocks = (len / block) as u64;
        if !lba.checked_add(blocks).is_some_and(|end| end <= self.info.lba_count) {
            return Err(DeviceError::Io);
        }
        Ok((block, blocks))
    }

    fn read_into(&mut self, lba: u64, buf: &mut [u8], block: usize) -> Result<(), DeviceError> {
        let blocks = buf.len() / block;

        // One pass: serve the hits (dirty ones included — the cache is
        // the authority until a flush), find the maximal miss runs, and
        // draw each run in a single device read.
        let mut served = vec![false; blocks];
        for i in 0..blocks {
            if self.copy_hit(lba + i as u64, &mut buf[i * block..(i + 1) * block]) {
                served[i] = true;
                self.stats.hits += 1;
                // The walk's continuation feeds the readahead detector
                // (a hit does not grow the window — see the policy).
                if !self.readahead_off {
                    self.readahead.observe_hit(lba + i as u64, 1);
                }
            }
        }

        let mut run_start = None;
        for i in 0..=blocks {
            let missed = i < blocks && !served[i];
            match (run_start, missed) {
                (None, true) => run_start = Some(i),
                (Some(start), false) => {
                    // The run [start, i): one coalesced device read —
                    // widened by the readahead window when the walk
                    // looks sequential (the policy's answer, clamped by
                    // the device's own end and the cache's spare room).
                    let count = i - start;
                    let run_lba = lba + start as u64;
                    let mut window = if self.readahead_off {
                        0
                    } else {
                        self.readahead.miss(run_lba, count as u64)
                    };
                    // Clamp 1: never past the device's last block.
                    let device_end = self.info.lba_count;
                    window = window.min(device_end.saturating_sub(run_lba + count as u64));
                    // Clamp 2: never evict a live line for a
                    // speculative block — only the cache's spare room
                    // (minus the run's own lines) may hold the window.
                    let spare = (self.capacity - self.lines.len()) as u64;
                    window = window.min(spare.saturating_sub(count as u64));
                    let total = count + window as usize;
                    self.stats.misses += count as u64;
                    self.stats.prefetch_blocks += window;
                    self.stats.device_reads += 1;
                    // The staging buffer: one contiguous device read of
                    // the run plus the window, reused across miss runs
                    // (taken out of `self` for the read-and-store span —
                    // the device read and every store borrow it while
                    // `self` mutates; a device error returns it intact).
                    let mut scratch = core::mem::take(&mut self.scratch);
                    let outcome = (|| {
                        let bytes = total.checked_mul(block).ok_or(DeviceError::Io)?;
                        scratch.try_reserve_exact(bytes.saturating_sub(scratch.len()))
                            .map_err(|_| DeviceError::Io)?;
                        scratch.resize(bytes, 0);
                        self.device.read(run_lba, &mut scratch)?;
                        // The requested part goes home; every line (run
                        // and window alike) enters clean — the media
                        // holds them by definition — EXCEPT a cached
                        // lba: overwriting a live (possibly dirty) line
                        // with media bytes would lose a write, so the
                        // window skips them.
                        buf[start * block..i * block]
                            .copy_from_slice(&scratch[..count * block]);
                        for k in 0..total {
                            let line_lba = run_lba + k as u64;
                            if k >= count && self.lines.iter().any(|l| l.lba == line_lba) {
                                continue;
                            }
                            self.store(line_lba, &scratch[k * block..(k + 1) * block], false)?;
                        }
                        Ok::<(), DeviceError>(())
                    })();
                    self.scratch = scratch;
                    outcome?;
                    run_start = None;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl<D: BlockDevice> BlockDevice for BlockCache<D> {
    fn info(&self) -> DeviceInfo {
        self.info
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        let block = self.info.block_size as usize;
        if block == 0 || !buf.len().is_multiple_of(block) {
            return Err(DeviceError::Io);
        }
        lba.checked_add((buf.len() / block) as u64).ok_or(DeviceError::Io)?;
        self.read_result.try_reserve_exact(buf.len().saturating_sub(self.read_result.len()))
            .map_err(|_| DeviceError::Io)?;
        let mut staged = core::mem::take(&mut self.read_result);
        staged.resize(buf.len(), 0);
        let result = self.read_into(lba, &mut staged, block).map_err(|_| DeviceError::Io);
        if result.is_ok() {
            buf.copy_from_slice(&staged);
        }
        self.read_result = staged;
        result
    }

    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        let (block, _) = self.write_geometry(lba, buf.len())?;
        for (index, chunk) in buf.chunks_exact(block).enumerate() {
            if self.store(lba + index as u64, chunk, true).is_err() {
                return Err(if index == 0 { DeviceError::Io } else {
                    DeviceError::IncompleteWrite { written: index as u64, uncertain: 0 }
                });
            }
        }
        Ok(())
    }

    fn write_fua(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        let (block, blocks) = self.write_geometry(lba, buf.len())?;
        // Preserve previous accepted writes before making their blocks
        // subject to a hardware command with an uncertain outcome.
        let mut overlap: Vec<_> = self.lines.iter()
            .filter(|line| line.dirty && (lba..lba + blocks).contains(&line.lba))
            .map(|line| line.lba)
            .collect();
        overlap.sort_unstable();
        for dirty in overlap {
            self.write_line_down(dirty)?;
        }

        self.stats.device_writes += 1;
        match self.device.write(lba, buf) {
            Ok(()) => {
                self.remember_written(lba, buf, block);
                self.device.flush().map_err(|_| DeviceError::IncompleteWrite {
                    written: blocks,
                    uncertain: 0,
                })
            }
            Err(error @ DeviceError::IncompleteWrite { written, uncertain }) => {
                let written = written.min(blocks);
                let uncertain = uncertain.min(blocks - written);
                let unknown = lba + written..lba + written + uncertain;
                self.lines.retain(|line| !unknown.contains(&line.lba));
                self.remember_written(lba, &buf[..written as usize * block], block);
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        // The barrier: every dirty line down, ascending by LBA — a
        // deterministic order an ordered journal can lean on — then the
        // device's own volatile cache. A refusal mid-sweep leaves the
        // already-written lines clean (the media holds them) and the
        // rest dirty (nothing lost, the retry sweeps only what is left).
        let mut dirty: Vec<u64> = self.lines.iter().filter(|l| l.dirty).map(|l| l.lba).collect();
        dirty.sort_unstable();
        for lba in dirty {
            self.write_line_down(lba)?;
        }
        self.device.flush()
    }
}
