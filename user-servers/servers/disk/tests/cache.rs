//! Tests of the block cache: the write-back policy (dirty lines, the
//! ascending-LBA flush sweep, the FUA bypass), the never-dropped dirty
//! victim rule, the LRU eviction order, the miss-run coalescing, the
//! stats, and the error contract (a failing device surfaces at the
//! barrier, never by losing data).

use ioserver_disk::cache::{BlockCache, CacheStats};
use ioserver_disk::device::{BlockDevice, DeviceError, MemDevice};

const BLOCKS: u64 = 64;
const BLOCK: u64 = 512;

/// A whole block of one byte value (test scaffolding).
fn block(byte: u8) -> std::vec::Vec<u8> {
    vec![byte; BLOCK as usize]
}

/// The counting wrapper: every device call is witnessed, so the tests
/// assert *what the device saw*, not just what the caller got back.
struct Counting {
    inner: MemDevice,
    reads: u64,
    writes: u64,
    flushes: u64,
    read_bytes: u64,
}

impl Counting {
    fn new() -> Self {
        Self {
            inner: MemDevice::new(BLOCKS, BLOCK, false),
            reads: 0,
            writes: 0,
            flushes: 0,
            read_bytes: 0,
        }
    }
}

impl BlockDevice for Counting {
    fn info(&self) -> gio::DeviceInfo {
        self.inner.info()
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        self.reads += 1;
        self.read_bytes += buf.len() as u64;
        self.inner.read(lba, buf)
    }

    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        self.writes += 1;
        self.inner.write(lba, buf)
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        self.flushes += 1;
        self.inner.flush()
    }
}

/// The logging wrapper: every device call is recorded *in order*, so
/// the barrier tests assert the sequence the device saw — write-back's
/// ordering claims, not just its outcomes.
struct Logging {
    inner: MemDevice,
    log: std::vec::Vec<(&'static str, u64)>,
}

impl Logging {
    fn new() -> Self {
        Self {
            inner: MemDevice::new(BLOCKS, BLOCK, false),
            log: std::vec::Vec::new(),
        }
    }
}

impl BlockDevice for Logging {
    fn info(&self) -> gio::DeviceInfo {
        self.inner.info()
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        self.log.push(("read", lba));
        self.inner.read(lba, buf)
    }

    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        self.log.push(("write", lba));
        self.inner.write(lba, buf)
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        self.log.push(("flush", 0));
        self.inner.flush()
    }
}

/// A read-only-medium stand-in whose writes always fail (the
/// error-contract test).
struct RoMedia {
    inner: MemDevice,
}

impl BlockDevice for RoMedia {
    fn info(&self) -> gio::DeviceInfo {
        self.inner.info()
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        self.inner.read(lba, buf)
    }
    fn write(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), DeviceError> {
        Err(DeviceError::Io)
    }
    fn flush(&mut self) -> Result<(), DeviceError> {
        self.inner.flush()
    }
}

#[test]
fn a_miss_populates_and_the_second_read_hits() {
    let mut cache = BlockCache::new(Counting::new(), 8);
    let mut buf = vec![0u8; BLOCK as usize];

    cache.read(10, &mut buf).unwrap();
    assert_eq!(cache.stats().misses, 1);
    assert_eq!(cache.stats().device_reads, 1);
    assert_eq!(cache.stats().hits, 0);

    // The second read of the same block never touches the device.
    cache.read(10, &mut buf).unwrap();
    assert_eq!(cache.stats().hits, 1);
    assert_eq!(cache.stats().device_reads, 1);
    assert_eq!(cache.device_mut().reads, 1);
}

#[test]
fn writes_land_dirty_reads_hit_and_flush_carries_them_down() {
    let mut cache = BlockCache::new(Counting::new(), 8);
    let data = block(0xA5);
    let mut buf = vec![0u8; BLOCK as usize];

    // Write-back: the write lands in the cache — the device sees
    // nothing yet.
    cache.write(20, &data).unwrap();
    {
        let dev = cache.device_mut();
        assert_eq!(dev.writes, 0);
        assert_eq!(dev.reads, 0);
    }
    assert_eq!(cache.stats().device_writes, 0);

    // Read-after-write: served from the dirty line, no device traffic.
    cache.read(20, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0xA5));
    assert_eq!(cache.stats().hits, 1);
    assert_eq!(cache.stats().device_reads, 0);
    assert_eq!(cache.device_mut().reads, 0);

    // The flush is the barrier: only then does the media carry the
    // bytes.
    cache.flush().unwrap();
    assert_eq!(cache.device_mut().writes, 1);
    assert_eq!(cache.stats().device_writes, 1);
    let mut direct = vec![0u8; BLOCK as usize];
    cache.device_mut().read(20, &mut direct).unwrap();
    assert!(direct.iter().all(|&b| b == 0xA5));
}

#[test]
fn a_failing_device_surfaces_at_flush_and_the_dirty_data_survives() {
    let mut cache = BlockCache::new(
        RoMedia {
            inner: MemDevice::new(BLOCKS, BLOCK, true),
        },
        8,
    );
    let data = block(0xA5);

    // Write-back accepts into the cache (the dispatcher's own media_ro
    // check refuses earlier on the real path); the device's refusal
    // surfaces at the barrier — the honest write-back error contract.
    cache.write(20, &data).unwrap();
    assert_eq!(cache.flush(), Err(DeviceError::Io));
    assert_eq!(cache.stats().device_writes, 1, "the refused attempt counted");

    // The line stays dirty: the cache still serves the bytes, nothing
    // was dropped, and a later successful sweep would carry them down.
    let mut buf = vec![0u8; BLOCK as usize];
    cache.read(20, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0xA5));
    assert_eq!(cache.stats().hits, 1);
}

#[test]
fn flush_sweeps_dirty_lines_down_in_ascending_lba_order() {
    let mut cache = BlockCache::new(Logging::new(), 8);

    // Written in reverse order on purpose: the sweep must impose the
    // deterministic ascending order — the barrier an ordered journal
    // leans on (its data reaches the media before its commit block).
    cache.write(2, &block(0xAA)).unwrap();
    cache.write(1, &block(0x55)).unwrap();
    cache.flush().unwrap();

    assert_eq!(
        cache.device_mut().log,
        vec![("write", 1), ("write", 2), ("flush", 0)],
        "A before B, both before the device flush"
    );
    // And the media holds both (read through the wrapper's disk, not
    // through the cache).
    let mut direct = vec![0u8; BLOCK as usize];
    cache.device_mut().inner.read(1, &mut direct).unwrap();
    assert!(direct.iter().all(|&b| b == 0x55));
    let mut direct = vec![0u8; BLOCK as usize];
    cache.device_mut().inner.read(2, &mut direct).unwrap();
    assert!(direct.iter().all(|&b| b == 0xAA));
}

#[test]
fn a_read_after_a_dirty_write_is_served_without_the_device() {
    let mut cache = BlockCache::new(Logging::new(), 8);
    let mut buf = vec![0u8; BLOCK as usize];

    cache.write(5, &block(0x77)).unwrap();
    cache.read(5, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x77));
    assert_eq!(cache.stats().hits, 1);
    // No device traffic at all: the write is still pending dirty.
    assert!(cache.device_mut().log.is_empty());
    assert_eq!(cache.stats().device_writes, 0);
    // The media does not have it yet — flush is the barrier that does.
    cache.flush().unwrap();
    assert_eq!(cache.device_mut().log, vec![("write", 5), ("flush", 0)]);
}

#[test]
fn an_evicted_dirty_victim_is_flushed_down_first() {
    let mut cache = BlockCache::new(Logging::new(), 2);

    cache.write(1, &block(0x11)).unwrap();
    cache.write(2, &block(0x22)).unwrap();
    // A miss at capacity: the LRU victim (lba 1, dirty) must reach the
    // device during the eviction — before the new line takes the slot.
    let mut buf = vec![0u8; BLOCK as usize];
    cache.read(3, &mut buf).unwrap();
    assert_eq!(cache.stats().evictions, 1);
    assert_eq!(
        cache.device_mut().log,
        vec![("read", 3), ("write", 1)],
        "the victim went down as part of the eviction"
    );
    // The media holds the victim: the cache is no longer its only copy.
    let mut direct = vec![0u8; BLOCK as usize];
    cache.device_mut().inner.read(1, &mut direct).unwrap();
    assert!(direct.iter().all(|&b| b == 0x11));
}

#[test]
fn a_failed_victim_flush_keeps_the_victim_and_allocates_nothing() {
    // A device whose writes always fail: eviction must not drop the
    // dirty victim — until it reaches the media, the cache is the only
    // copy, and the cache never drops the only copy.
    struct FailWrites {
        inner: MemDevice,
    }
    impl BlockDevice for FailWrites {
        fn info(&self) -> gio::DeviceInfo {
            self.inner.info()
        }
        fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
            self.inner.read(lba, buf)
        }
        fn write(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), DeviceError> {
            Err(DeviceError::Io)
        }
        fn flush(&mut self) -> Result<(), DeviceError> {
            self.inner.flush()
        }
    }

    let mut cache = BlockCache::new(
        FailWrites {
            inner: MemDevice::new(BLOCKS, BLOCK, false),
        },
        2,
    );
    cache.write(1, &block(0x11)).unwrap();
    cache.write(2, &block(0x22)).unwrap();

    // The miss would evict dirty lba 1: the whole allocation fails.
    let mut buf = vec![0xFFu8; BLOCK as usize];
    assert_eq!(cache.read(3, &mut buf), Err(DeviceError::Io));
    // Nothing was cached: the retry misses again.
    assert_eq!(cache.read(3, &mut buf), Err(DeviceError::Io));
    assert_eq!(cache.stats().misses, 2);
    assert_eq!(cache.stats().evictions, 0, "the slot was never given away");
    // The victim is still cached, still dirty, still served.
    cache.read(1, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x11));
    cache.read(2, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x22));
}

#[test]
fn write_fua_reaches_the_media_immediately_despite_pending_dirty() {
    let mut cache = BlockCache::new(Logging::new(), 8);
    let mut buf = vec![0u8; BLOCK as usize];

    cache.write(1, &block(0x11)).unwrap(); // pending dirty
    cache.write_fua(2, &block(0x22)).unwrap();
    // The FUA transfer is on the media NOW (write + device flush), the
    // dirty neighbour has not moved — FUA is a point barrier, not a
    // cache-wide sweep.
    assert_eq!(cache.device_mut().log, vec![("write", 2), ("flush", 0)]);
    let mut direct = vec![0u8; BLOCK as usize];
    cache.device_mut().inner.read(2, &mut direct).unwrap();
    assert!(direct.iter().all(|&b| b == 0x22));
    let mut direct = vec![0u8; BLOCK as usize];
    cache.device_mut().inner.read(1, &mut direct).unwrap();
    assert!(direct.iter().all(|&b| b == 0), "pending dirty not dragged along");

    // Read-after-FUA-write: the new version, from the clean cached line.
    cache.read(2, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x22));
    assert_eq!(cache.stats().hits, 1);
    assert_eq!(cache.stats().device_reads, 0);

    // The pending dirty line still flushes later, in its own turn.
    cache.flush().unwrap();
    assert_eq!(
        cache.device_mut().log,
        vec![("write", 2), ("flush", 0), ("write", 1), ("flush", 0)]
    );
}

#[test]
fn write_fua_supersedes_a_pending_dirty_copy_of_the_same_lba() {
    let mut cache = BlockCache::new(Logging::new(), 8);

    cache.write(3, &block(0x33)).unwrap(); // dirty: 0x33 pending
    cache.write_fua(3, &block(0x44)).unwrap(); // last write wins
    // The superseded dirty copy was folded away: the flush sweep has
    // nothing left to carry for lba 3 — it does not repeat the
    // transfer.
    cache.flush().unwrap();
    assert_eq!(
        cache.device_mut().log,
        vec![("write", 3), ("flush", 0), ("flush", 0)]
    );
    let mut direct = vec![0u8; BLOCK as usize];
    cache.device_mut().inner.read(3, &mut direct).unwrap();
    assert!(direct.iter().all(|&b| b == 0x44));
}

#[test]
fn a_failed_read_caches_nothing_partial() {
    // A device whose reads always fail: the run's lines must not enter
    // the cache from a half-filled buffer.
    struct FailReads(MemDevice);
    impl BlockDevice for FailReads {
        fn info(&self) -> gio::DeviceInfo {
            self.0.info()
        }
        fn read(&mut self, _lba: u64, _buf: &mut [u8]) -> Result<(), DeviceError> {
            Err(DeviceError::Io)
        }
        fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
            self.0.write(lba, buf)
        }
        fn flush(&mut self) -> Result<(), DeviceError> {
            self.0.flush()
        }
    }

    let mut cache = BlockCache::new(FailReads(MemDevice::new(BLOCKS, BLOCK, false)), 8);
    let mut buf = vec![0u8; 2 * BLOCK as usize];
    assert_eq!(cache.read(30, &mut buf), Err(DeviceError::Io));
    assert_eq!(cache.stats().misses, 2);
    assert_eq!(cache.stats().device_reads, 1);
    assert_eq!(cache.stats().hits, 0);
    // Retry (the device would heal in reality): the misses count again —
    // the failed run left nothing cached.
    assert_eq!(cache.read(30, &mut buf), Err(DeviceError::Io));
    assert_eq!(cache.stats().misses, 4);
}

#[test]
fn lru_evicts_the_least_recently_used_line() {
    // Policy-off: this test pins the pure LRU mechanics — the
    // readahead's prefetch lines would write the narrative ahead of
    // the test's own hands (the policy has its own tests below).
    let mut cache = BlockCache::without_readahead(Counting::new(), 2);
    let mut buf = vec![0u8; BLOCK as usize];

    cache.read(1, &mut buf).unwrap();
    cache.read(2, &mut buf).unwrap();
    // Touch 1 again: 2 is now the LRU line.
    cache.read(1, &mut buf).unwrap();
    // The capacity-filling read evicts lba 2 (not 1).
    cache.read(3, &mut buf).unwrap();
    assert_eq!(cache.stats().evictions, 1);

    // The survivor answers: 1 and 3 both hit.
    cache.read(1, &mut buf).unwrap();
    cache.read(3, &mut buf).unwrap();
    assert_eq!(cache.stats().hits, 3); // 1 (the touch), 1, 3
    assert_eq!(cache.stats().misses, 3); // 1, 2, 3

    // The evicted 2 misses — and its re-insertion evicts 1 (the LRU
    // of [3, 1] after the touches above... [1, 3] touched to [3, 1]).
    cache.read(2, &mut buf).unwrap();
    assert_eq!(cache.stats().misses, 4);
    assert_eq!(cache.stats().evictions, 2);
    // 1 died with that eviction; 3 survives.
    cache.read(3, &mut buf).unwrap();
    assert_eq!(cache.stats().hits, 4);
    cache.read(1, &mut buf).unwrap();
    assert_eq!(cache.stats().misses, 5);
}

#[test]
fn miss_runs_coalesce_into_one_device_read() {
    let mut cache = BlockCache::new(Counting::new(), 8);
    let mut buf = vec![0u8; 4 * BLOCK as usize];

    // Four misses in a row: one device read of four blocks — plus the
    // readahead window (the cold floor of 2 blocks; the capacity-8
    // cache has the spare room), fetched in the SAME single read.
    cache.read(10, &mut buf).unwrap();
    assert_eq!(cache.stats().device_reads, 1);
    assert_eq!(cache.stats().prefetch_blocks, 2);
    assert_eq!(cache.device_mut().read_bytes, 6 * BLOCK);

    // Re-read: four hits, no device traffic.
    cache.read(10, &mut buf).unwrap();
    assert_eq!(cache.stats().hits, 4);
    assert_eq!(cache.stats().device_reads, 1);

    // A straddling read: [miss, hit, hit, hit] — only lba 9 missed
    // (10..13 are hot from the reads above), so exactly one device
    // read of ONE block plus its window serves the run: the walk JUMPED
    // to 9 (not the continuation of 10..14), so the floor again — 2
    // blocks for a 1-block run, one of them the miss itself.
    let mut buf = vec![0u8; 4 * BLOCK as usize];
    cache.read(9, &mut buf).unwrap();
    assert_eq!(cache.stats().device_reads, 2);
    assert_eq!(cache.stats().hits, 7); // +3 for blocks 10..12
    assert_eq!(cache.stats().misses, 5); // +1 for block 9
    assert_eq!(cache.stats().prefetch_blocks, 3); // +1: only one spare slot
    assert_eq!(cache.device_mut().read_bytes, 8 * BLOCK);
}

#[test]
fn multi_block_writes_refresh_every_line() {
    let mut cache = BlockCache::new(Counting::new(), 8);
    let data = vec![0x5Au8; 3 * BLOCK as usize];
    let mut buf = vec![0u8; BLOCK as usize];

    // All three lines land dirty — no device traffic yet.
    cache.write(40, &data).unwrap();
    assert_eq!(cache.stats().device_writes, 0);
    cache.read(40, &mut buf).unwrap();
    cache.read(41, &mut buf).unwrap();
    cache.read(42, &mut buf).unwrap();
    assert_eq!(cache.stats().hits, 3);
    assert_eq!(cache.stats().device_reads, 0);
    assert!(buf.iter().all(|&b| b == 0x5A));

    // And a multi-block read of the written range is a full hit too.
    let mut wide = vec![0u8; 3 * BLOCK as usize];
    cache.read(40, &mut wide).unwrap();
    assert_eq!(cache.stats().hits, 6);
    assert_eq!(cache.stats().device_reads, 0);
    assert!(wide.iter().all(|&b| b == 0x5A));

    // The sweep carries each dirty line down (one device write per
    // line, ascending by LBA) and forces the device.
    cache.flush().unwrap();
    assert_eq!(cache.stats().device_writes, 3);
    assert_eq!(cache.device_mut().writes, 3);
    assert_eq!(cache.device_mut().flushes, 1);
}

#[test]
fn the_frozen_description_passes_through() {
    let cache = BlockCache::new(Counting::new(), 8);
    assert_eq!(
        cache.info(),
        gio::DeviceInfo {
            lba_count: BLOCKS,
            block_size: BLOCK,
            media_ro: false
        }
    );
}

#[test]
fn flush_passes_through_to_the_device() {
    let mut cache = BlockCache::new(Counting::new(), 8);
    cache.flush().unwrap();
    assert_eq!(cache.device_mut().flushes, 1);
    // A flushed cache keeps serving its (clean) lines.
    let mut buf = vec![0u8; BLOCK as usize];
    cache.read(1, &mut buf).unwrap();
    cache.flush().unwrap();
    assert_eq!(cache.device_mut().flushes, 2);
    assert_eq!(cache.device_mut().reads, 1);
}

#[test]
fn out_of_bounds_reads_refuse_like_the_device() {
    let mut cache = BlockCache::new(Counting::new(), 8);
    let mut buf = vec![0u8; BLOCK as usize];
    // One block past the end: the device refuses, the cache refuses.
    assert_eq!(cache.read(BLOCKS, &mut buf), Err(DeviceError::Io));
    // And nothing entered the cache.
    assert_eq!(cache.stats().misses, 1);
    assert_eq!(cache.stats().hits, 0);
    // The successful range still works.
    cache.read(BLOCKS - 1, &mut buf).unwrap();
    assert_eq!(cache.stats().misses, 2);
}

#[test]
fn the_volume_serves_through_the_cache_unchanged() {
    // The decorator claim end-to-end: the dispatcher's answers are
    // byte-identical with and without the cache.
    use gio::{Reply, Request, GIO_OP_READ, GIO_OP_WRITE, VOID_CAP};
    use ioserver_disk::server::{ClientBuffer, Volume};

    fn req(opcode: u64, lba: u64, count: u64) -> Request {
        Request {
            opcode,
            tag: 7,
            lba,
            count,
            frame_cap: VOID_CAP,
        }
    }

    let mut plain = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut cached = Volume::new(BlockCache::new(MemDevice::new(BLOCKS, BLOCK, false), 4)).unwrap();

    let mut frame_a = vec![0x11u8; 2 * BLOCK as usize];
    let mut frame_b = vec![0x11u8; 2 * BLOCK as usize];
    assert_eq!(
        plain.serve(req(GIO_OP_WRITE, 10, 2), Some(ClientBuffer { bytes: &mut frame_a, read_only: false })),
        Reply::transferred(7, 2)
    );
    assert_eq!(
        cached.serve(req(GIO_OP_WRITE, 10, 2), Some(ClientBuffer { bytes: &mut frame_b, read_only: false })),
        Reply::transferred(7, 2)
    );

    frame_a.fill(0);
    frame_b.fill(0);
    assert_eq!(
        plain.serve(req(GIO_OP_READ, 10, 2), Some(ClientBuffer { bytes: &mut frame_a, read_only: false })),
        Reply::transferred(7, 2)
    );
    assert_eq!(
        cached.serve(req(GIO_OP_READ, 10, 2), Some(ClientBuffer { bytes: &mut frame_b, read_only: false })),
        Reply::transferred(7, 2)
    );
    assert_eq!(frame_a, frame_b);

    // The read-only authority refusal is the dispatcher's, unchanged.
    let reply = cached.serve(
        req(GIO_OP_READ, 10, 2),
        Some(ClientBuffer { bytes: &mut frame_b, read_only: true }),
    );
    assert_eq!(reply, Reply::err(7, gio::GIO_E_NO_BUFFER));

    // An out-of-bounds write: the dispatcher's own bounds check
    // refuses before the device is ever named — the same stable code
    // with and without the cache.
    let reply = cached.serve(
        req(GIO_OP_WRITE, BLOCKS, 1),
        Some(ClientBuffer { bytes: &mut frame_b, read_only: false }),
    );
    assert_eq!(reply, Reply::err(7, gio::GIO_E_BOUNDS));
}

#[test]
fn the_stats_counters_are_the_whole_picture() {
    let mut cache = BlockCache::new(Counting::new(), 2);
    let data = block(1);
    let mut buf = vec![0u8; BLOCK as usize];

    cache.read(1, &mut buf).unwrap(); // miss
    cache.read(1, &mut buf).unwrap(); // hit
    cache.write(2, &data).unwrap(); // dirty allocate — no device traffic
    cache.read(3, &mut buf).unwrap(); // miss (evicts clean 1: capacity 2)
    cache.read(2, &mut buf).unwrap(); // hit (the dirty line serves)

    assert_eq!(
        cache.stats(),
        CacheStats {
            hits: 2,
            misses: 2,
            evictions: 1,
            device_reads: 2,
            device_writes: 0,
            // The first miss prefetched one block (the capacity-2
            // cache's whole spare room); the second had none to give.
            prefetch_blocks: 1,
        }
    );

    // The sweep carries the one dirty line down and forces the device.
    cache.flush().unwrap();
    assert_eq!(cache.stats().device_writes, 1);
    assert_eq!(cache.device_mut().flushes, 1);
}

// ---------------------------------------------------------------------------
// The readahead policy, through the cache (the port's VFS optimization)
// ---------------------------------------------------------------------------

#[test]
fn sequential_walks_double_the_window_and_serve_prefetched_hits() {
    let mut cache = BlockCache::new(Counting::new(), 32);
    let mut buf = vec![0u8; BLOCK as usize];

    // Cold miss: the floor is 2 EXTRA blocks — the device read covers
    // the block plus two lookahead (3 blocks, one queue slot).
    cache.read(0, &mut buf).unwrap();
    assert_eq!(cache.stats().device_reads, 1);
    assert_eq!(cache.stats().prefetch_blocks, 2);
    assert_eq!(cache.device_mut().read_bytes, 3 * BLOCK);

    // The walk continues into the prefetched tail: hits, no device —
    // and the detector follows (observe_hit advances the walk).
    cache.read(1, &mut buf).unwrap();
    cache.read(2, &mut buf).unwrap();
    assert_eq!(cache.stats().hits, 2);
    assert_eq!(cache.stats().device_reads, 1);

    // Past the tail: the miss IS the continuation (the hits proved
    // the walk) — the window doubles to 4, one device read of 1 + 4.
    cache.read(3, &mut buf).unwrap();
    assert_eq!(cache.stats().device_reads, 2);
    assert_eq!(cache.stats().prefetch_blocks, 6); // 2 + 4
    assert_eq!(cache.device_mut().read_bytes, 8 * BLOCK);

    // The whole new prefetched tail answers from the cache.
    for lba in 4..8 {
        cache.read(lba, &mut buf).unwrap();
    }
    assert_eq!(cache.stats().device_reads, 2);
    assert_eq!(cache.stats().hits, 6); // 2 + blocks 4..8
}

#[test]
fn random_misses_stay_at_the_floor() {
    let mut cache = BlockCache::new(Counting::new(), 32);
    let mut buf = vec![0u8; BLOCK as usize];

    // Three random single-block misses: every one is a jump, so every
    // window stays at the floor (2 extra blocks per 1-block run), and
    // no window ever doubles.
    for lba in [0u64, 40, 20] {
        cache.read(lba, &mut buf).unwrap();
    }
    assert_eq!(cache.stats().device_reads, 3);
    assert_eq!(cache.stats().prefetch_blocks, 6); // 2 extra each
    assert_eq!(cache.device_mut().read_bytes, 9 * BLOCK);
}

#[test]
fn the_window_never_overwrites_a_dirty_line() {
    let mut cache = BlockCache::new(Counting::new(), 32);
    let data = vec![0xEEu8; BLOCK as usize];
    let mut buf = vec![0u8; BLOCK as usize];

    // A dirty line at 2 (a write the media has not seen).
    cache.write(2, &data).unwrap();

    // A miss run whose readahead window would cover lba 2: the media
    // read may fetch its bytes, but the store MUST skip the live dirty
    // line (the write survives — the cache is the only copy).
    cache.read(0, &mut buf).unwrap(); // window 1: covers block 1
    cache.read(1, &mut buf).unwrap(); // hit (or window), walk continues
    cache.read(3, &mut buf).unwrap(); // sequential-ish window reaching 4..7

    // The dirty line still answers with ITS bytes.
    cache.read(2, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0xEE));
    // And a flush still carries it down (it was never lost).
    cache.flush().unwrap();
    assert_eq!(cache.device_mut().writes, 1);
}

#[test]
fn the_window_respects_the_capacity() {
    // A tiny cache: the window may never evict a live line for a
    // speculative block — only spare room holds prefetch.
    let mut cache = BlockCache::new(Counting::new(), 2);
    let mut buf = vec![0u8; BLOCK as usize];

    // Miss at 0: spare = 2, run = 1 → window 1 (block 1 fills the
    // cache exactly; no eviction).
    cache.read(0, &mut buf).unwrap();
    assert_eq!(cache.stats().evictions, 0);
    assert_eq!(cache.stats().prefetch_blocks, 1);

    // Miss at 5 with a full cache: window 0 (nothing speculative —
    // the requested block itself evicts the LRU, as always).
    cache.read(5, &mut buf).unwrap();
    assert_eq!(cache.stats().evictions, 1);
    assert_eq!(cache.stats().prefetch_blocks, 1); // unchanged
}

#[test]
fn the_window_respects_the_device_end() {
    let mut cache = BlockCache::new(Counting::new(), 32);
    let mut buf = vec![0u8; BLOCK as usize];

    // The Counting device answers 64 blocks: a miss at the last block
    // has nothing to read ahead — the window clamps to 0 past the end.
    cache.read(63, &mut buf).unwrap();
    assert_eq!(cache.stats().device_reads, 1);
    assert_eq!(cache.stats().prefetch_blocks, 0);
    assert_eq!(cache.device_mut().read_bytes, BLOCK);

    // One before the end: exactly one lookahead block fits — the
    // second device read is 2 blocks (the miss plus block 63), 3
    // blocks of device traffic in total.
    cache.read(62, &mut buf).unwrap();
    assert_eq!(cache.stats().device_reads, 2);
    assert_eq!(cache.stats().prefetch_blocks, 1);
    assert_eq!(cache.device_mut().read_bytes, 3 * BLOCK);
}
