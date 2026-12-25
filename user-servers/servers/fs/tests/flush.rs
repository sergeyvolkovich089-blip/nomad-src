//! The volume while its disk flushes: a flush takes as long as it takes, and
//! only what needs the disk waits for it. Its own binary, because the threads
//! here are real (`sync::set_threaded` is for the whole process).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hadris_fat::FatOptions;
use hadris_fat::sync::{FatFs, format};
use hadris_fs::MountOptions;
use hlfs::cache::CachedDevice;
use hlfs::consts::{BLK, MAGIC_HLX1};
use hlfs::extents::MapLimits;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{MkfsOpts, mkfs};
use hlfs::volume::Volume;
use srv_fs::backend::{FsBackend, Kind, NodeId};
use srv_fs::disk::{Disk, DiskError, MemDisk, Sectors, SharedDisk, Slice};
use srv_fs::hlfs_backend::HlfsBackend;
use srv_fs::hadris_backend::{CLOCK, HadrisBackend};
use srv_fs::lanes::{Done, Job, Lane, Watched, Work, look};
use srv_fs::shared::{BackendCell, SharedBackend, cell_on};
use srv_fs::sync::{Lock, relax, set_threaded};

/// Holds the flushes that come while it is closed.
#[derive(Default)]
struct Gate {
    state: Mutex<(bool, usize)>,
    changed: Condvar,
    flushes: AtomicUsize,
    /// Every flush takes this long.
    slow_ms: AtomicU64,
    /// The nodes of file maps read damaged.
    bad_maps: AtomicBool,
}

impl Gate {
    fn close(&self) -> Closed<'_> {
        self.state.lock().unwrap().0 = true;
        Closed(self)
    }

    /// Until a flush stands at the gate.
    fn reached(&self) {
        let state = self.state.lock().unwrap();
        let limit = Duration::from_secs(20);
        let (_state, late) = self.changed.wait_timeout_while(state, limit, |s| s.1 == 0).unwrap();
        assert!(!late.timed_out(), "no flush came");
    }

    fn pass(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 += 1;
        self.changed.notify_all();
        let mut state = self.changed.wait_while(state, |s| s.0).unwrap();
        std::thread::sleep(Duration::from_millis(self.slow_ms.load(SeqCst)));
        state.1 -= 1;
        self.flushes.fetch_add(1, SeqCst);
    }
}

/// A closed gate; it opens when a test ends early, too: the thread behind it
/// must not hang.
struct Closed<'a>(&'a Gate);

impl Drop for Closed<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().0 = false;
        self.0.changed.notify_all();
    }
}

struct GatedDisk(MemDisk, Arc<Gate>);

impl Sectors for GatedDisk {
    fn sector_size(&self) -> u32 {
        self.0.sector_size()
    }
    fn sectors(&self) -> u64 {
        self.0.sectors()
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DiskError> {
        self.0.read(lba, buf)?;
        if self.1.bad_maps.load(SeqCst) {
            for node in buf.chunks_mut(BLK).filter(|b| b.starts_with(&MAGIC_HLX1.to_le_bytes())) {
                node[100] ^= 1;
            }
        }
        Ok(())
    }
    fn write(&mut self, lba: u64, data: &[u8], fua: bool) -> Result<(), DiskError> {
        self.0.write(lba, data, fua)
    }
    fn flush(&mut self) -> Result<(), DiskError> {
        self.1.pass();
        Ok(())
    }
}

const BIG: usize = 300_000;
/// The HLFS volume, and room for a neighbour after it.
const SECTORS: u64 = 8192 * 8 + 32 * 1024;

fn hlfs_slice(disk: &SharedDisk) -> Slice {
    Slice::whole(disk.clone(), false).sub(0, 8192 * 8).unwrap()
}

fn byte(i: usize) -> u8 {
    (i / 7 % 251) as u8
}

struct World {
    gate: Arc<Gate>,
    disk: SharedDisk,
    cell: BackendCell,
    root: NodeId,
}

fn mount(disk: &SharedDisk) -> BackendCell {
    let slice = hlfs_slice(disk);
    let volume = Volume::mount(CachedDevice::new(slice.clone())).unwrap();
    cell_on(Box::new(HlfsBackend::new(volume)), slice)
}

impl World {
    /// A mounted volume with "note" (its bytes are in memory) and "big"
    /// (they are not); the directory was listed.
    fn new() -> World {
        set_threaded();
        let gate = Arc::new(Gate::default());
        let disk = Disk::shared(Box::new(GatedDisk(MemDisk::new(SECTORS, 512), gate.clone())));
        mkfs(&mut hlfs_slice(&disk), &MkfsOpts {
            vol_blocks: 8192,
            journal_len_blocks: 0,
            ag_size_blocks: 0,
            cluster_cap: 0,
            uuid: [1; 16],
            time_ns: 0,
            embed: vec![("note".into(), b"before".to_vec()), ("big".into(), (0..BIG).map(byte).collect())],
        })
        .unwrap();
        let cell = mount(&disk);
        let root = cell.lock().root();
        let world = World { gate, disk, cell, root };
        assert_eq!(world.read("note", 6), b"before");
        world.cell.lock().readdir(root).unwrap();
        world
    }

    fn node(&self, name: &str) -> NodeId {
        self.cell.lock().lookup(self.root, name).unwrap()
    }

    fn create(&self, name: &str) -> NodeId {
        self.cell.lock().create(self.root, name, Kind::File, "t", 1).unwrap()
    }

    fn read(&self, name: &str, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        let node = self.node(name);
        let n = self.cell.lock().read(node, 0, &mut out).unwrap();
        out.truncate(n as usize);
        out
    }

    fn job(&self, id: u64, node: NodeId, work: Work) -> Job {
        Job::new(id, 0, self.cell.clone(), node, 0, work)
    }

    /// A FAT volume with a file on the rest of the disk.
    fn fat_beside(&self) -> (BackendCell, NodeId) {
        let mut slice = Slice::whole(self.disk.clone(), false).sub(8192 * 8, 32 * 1024).unwrap();
        format(&mut slice, &FatOptions::new()).unwrap();
        let fat = FatFs::mount(slice.clone(), MountOptions::new().with_clock(&CLOCK)).ok().unwrap();
        let cell = cell_on(Box::new(HadrisBackend::new(fat)), slice);
        let root = cell.lock().root();
        let log = cell.lock().create(root, "log", Kind::File, "t", 1).unwrap();
        (cell, log)
    }

    /// What the disk holds now, as the next mount sees it.
    fn after_power_cut(&self) -> World {
        let image = {
            let mut data = vec![0; SECTORS as usize * 512];
            self.disk.lock().read(0, &mut data).unwrap();
            data
        };
        let mut copy = MemDisk::new(SECTORS, 512);
        copy.data = image;
        let gate = Arc::new(Gate::default());
        let disk = Disk::shared(Box::new(GatedDisk(copy, gate.clone())));
        let cell = mount(&disk);
        let root = cell.lock().root();
        World { gate, disk, cell, root }
    }

    fn check(&self) {
        let issues = fsck_level2(hlfs_slice(&self.disk)).issues;
        assert!(issues.is_empty(), "{issues:?}");
    }
}

fn read_into(out: &mut [u8], fill: bool) -> Work {
    Work::Read { dst: out.as_mut_ptr(), len: out.len(), fill }
}

/// While the disk flushes: what is in memory is read, changed and created;
/// what needs the disk does not hold the volume, and gets its turn after.
#[test]
fn only_what_needs_the_disk_waits_for_a_flush() {
    let w = World::new();
    let a = w.create("a");
    let (note, big) = (w.node("note"), w.node("big"));

    std::thread::scope(|s| {
        let closed = w.gate.close();
        let fence = s.spawn(|| w.cell.fence());
        w.gate.reached();
        assert!(w.cell.flushing());

        // The volume is free, and so is all it has in memory.
        let mut small = [0u8; 6];
        assert_eq!(w.cell.read_now(note, 0, &mut small), Some(Ok(6)));
        assert_eq!(&small, b"before");
        let b = w.create("b");
        assert_eq!(w.cell.lock().stat(b).unwrap().size, 0);
        assert!(w.cell.lock().readdir(w.root).unwrap().iter().any(|(name, _)| name == "b"));
        // Closing a file does not wait either; its bytes stay readable.
        // They are too many for the file's head: moving them needs the disk.
        let tail = [b't'; 5000];
        assert_eq!(w.cell.lock().write(b, 0, &tail, 2), Ok(5000));
        SharedBackend(w.cell.clone()).release(b);
        assert_eq!(w.read("b", 9000), tail);

        // What needs the disk says so.
        assert_eq!(w.cell.read_now(big, 0, &mut [0; 512]), None);
        assert!(w.cell.lock_idle().is_none());

        // On a lane it steps aside for the others.
        let (mut cold, mut warm) = (vec![0u8; BIG + 100], [0u8; 6]);
        let log = *b"appended";
        let mut jobs = VecDeque::from([
            w.job(1, big, read_into(&mut cold, true)),
            w.job(2, a, Work::Append { src: log.as_ptr(), len: log.len(), now_ms: 3 }),
            w.job(3, note, read_into(&mut warm, false)),
        ]);
        let mut lane = Lane::default();
        let mut done: Vec<(Option<bool>, Done)> = Vec::new();
        assert!(lane.run(&mut || jobs.pop_front(), &mut |changed, d| done.push((changed, d))));
        assert_eq!(done.iter().map(|(_, d)| (d.id, d.result)).collect::<Vec<_>>(), [(3, Ok(6))]);
        assert_eq!(&warm, b"before");
        assert!(!fence.is_finished());

        drop(closed);
        assert_eq!(fence.join().unwrap(), Ok(true));
        assert!(!w.cell.flushing());
        done.clear();
        assert!(!lane.run(&mut || None, &mut |changed, d| done.push((changed, d))));
        let ends: Vec<_> = done.iter().map(|(changed, d)| (d.id, *changed, d.result, d.result1)).collect();
        assert_eq!(ends, [(1, None, Ok(BIG as u32), 0), (2, Some(false), Ok(8), 8)]);
        assert!(cold[..BIG].iter().enumerate().all(|(i, &b)| b == byte(i)));
    });

    // "b" came after the fence began: it waits for the next one.
    assert!(w.cell.lock().unsynced().is_some());
    let cut = w.after_power_cut();
    assert!(cut.cell.lock().lookup(cut.root, "a").is_ok());
    assert!(cut.cell.lock().lookup(cut.root, "b").is_err());
    assert_eq!(w.cell.fence(), Ok(true));
    assert_eq!(w.cell.lock().unsynced(), None);
    let cut = w.after_power_cut();
    assert_eq!((cut.read("a", 99), cut.read("b", 9000)), (b"appended".to_vec(), vec![b't'; 5000]));
    cut.check();
}

/// Two volumes on one stick share a lane, and the writes of a FAT volume
/// flush the disk themselves, with the volume held. They run on the flusher;
/// the worker waits neither for the disk nor for that volume.
#[test]
fn a_neighbour_on_the_disk_does_not_stop_the_lane() {
    let w = World::new();
    let note = w.node("note");
    let (beside, log) = w.fat_beside();
    std::thread::scope(|s| {
        let closed = w.gate.close();
        let (line, mut warm, mut back) = (*b"line", [0u8; 6], [0u8; 9]);
        let on_beside = |id, work| Job::new(id, 0, beside.clone(), log, 0, work);
        let mut append = on_beside(1, Work::Append { src: line.as_ptr(), len: line.len(), now_ms: 1 });
        assert!(append.flushes());
        let flusher = s.spawn(move || append.run());
        w.gate.reached();

        let mut jobs = VecDeque::from([
            on_beside(2, read_into(&mut back, false)),
            w.job(3, note, read_into(&mut warm, false)),
        ]);
        assert!(jobs.iter().all(|job| !job.flushes()));
        let (mut lane, mut done) = (Lane::default(), Vec::new());
        assert!(lane.run(&mut || jobs.pop_front(), &mut |_, d| done.push((d.id, d.result))));
        assert_eq!(done, [(3, Ok(6))]);
        drop(closed);
        assert_eq!(flusher.join().unwrap(), Ok((4, 4)));
        while lane.run(&mut || None, &mut |_, d| done.push((d.id, d.result))) {}
        assert_eq!(done, [(3, Ok(6)), (2, Ok(4))]);
        assert_eq!(&back[..4], b"line");
    });
}

/// A program that writes and syncs without a pause keeps the disk flushing.
/// Whoever reads from the disk still gets a turn, and soon.
#[test]
fn flushes_in_a_row_let_a_cold_read_through() {
    static LINE: [u8; 4] = *b"line";
    // Each write to FAT flushes; so does each fence.
    cold_read_beside(|| Work::Append { src: LINE.as_ptr(), len: LINE.len(), now_ms: 1 });
    cold_read_beside(|| Work::Fence);
}

fn cold_read_beside(work: fn() -> Work) {
    let w = World::new();
    let big = w.node("big");
    let (beside, log) = w.fat_beside();
    let stop = AtomicBool::new(false);
    w.gate.slow_ms.store(5, SeqCst);
    let taken = std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(SeqCst) {
                assert!(Job::new(1, 0, beside.clone(), log, 0, work()).run().is_ok());
            }
        });
        let before = w.gate.flushes.load(SeqCst);
        while w.gate.flushes.load(SeqCst) < before + 10 {
            std::thread::yield_now();
        }
        let start = w.gate.flushes.load(SeqCst);
        let mut cold = vec![0u8; BIG];
        let mut job = Some(w.job(2, big, read_into(&mut cold, true)));
        let (mut lane, mut done) = (Lane::default(), None);
        while lane.run(&mut || job.take(), &mut |_, d| done = Some(d.result)) && w.gate.flushes.load(SeqCst) < start + 200 {
            relax();
        }
        let taken = w.gate.flushes.load(SeqCst) - start;
        stop.store(true, SeqCst);
        assert_eq!(done, Some(Ok(BIG as u32)), "after {taken} flushes");
        assert!(cold.iter().enumerate().all(|(i, &b)| b == byte(i)));
        taken
    });
    // One, unless the machine is busy.
    assert!(taken <= 3, "it waited for {taken} flushes");
}

/// A read that the flushes cut short again and again stops giving way: it
/// waits for the disk with the volume held, and is sure to end.
#[test]
fn a_read_cut_short_too_often_holds_the_volume() {
    let w = World::new();
    w.create("a");
    let big = w.node("big");
    std::thread::scope(|s| {
        let closed = w.gate.close();
        let fence = s.spawn(|| w.cell.fence());
        w.gate.reached();
        let mut cold = vec![0u8; 5000];
        let mut job = w.job(1, big, read_into(&mut cold, false));
        let read = s.spawn(move || job.run());
        let start = Instant::now();
        while w.cell.try_lock().is_some() {
            assert!(start.elapsed() < Duration::from_secs(20), "it never took the volume");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(20));
        assert!(w.cell.try_lock().is_none(), "and keeps it");
        drop(closed);
        assert_eq!(read.join().unwrap(), Ok((5000, 0)));
        assert_eq!(fence.join().unwrap(), Ok(true));
        assert!(cold.iter().enumerate().all(|(i, &b)| b == byte(i)));
    });
}

/// The volume may finish the transaction itself while the flusher waits for
/// the disk; the flusher then has nothing left to do.
#[test]
fn an_unmount_overtakes_a_fence() {
    let w = World::new();
    w.create("a");
    std::thread::scope(|s| {
        let closed = w.gate.close();
        let fence = s.spawn(|| w.cell.fence());
        w.gate.reached();
        let unmount = s.spawn(|| SharedBackend(w.cell.clone()).unmount());
        std::thread::sleep(Duration::from_millis(30));
        assert!(!unmount.is_finished(), "it needs the disk");
        drop(closed);
        assert_eq!(unmount.join().unwrap(), Ok(()));
        assert_eq!(fence.join().unwrap(), Ok(true));
    });
    let flushes = w.gate.flushes.load(SeqCst);
    assert_eq!(w.cell.fence(), Ok(true));
    assert_eq!(w.gate.flushes.load(SeqCst), flushes, "the disk is not this volume's any more");
    w.check();
    assert!(w.after_power_cut().cell.lock().lookup(w.root, "a").is_ok());
}

/// A write was accepted, and then its file's map turned out to be damaged.
/// The flusher that found it out has nobody to tell; the file's own FSYNC
/// hears of it, once, and no other file's does.
#[test]
fn a_lost_write_is_told_to_its_own_file() {
    let w = World::new();
    SharedBackend(w.cell.clone()).unmount().unwrap();
    // A map in nodes of its own; no cache under the volume.
    let mut volume = Volume::mount(hlfs_slice(&w.disk)).unwrap();
    volume.map_limits = MapLimits { head: 4, leaf: 8, inner: 8, ..Default::default() };
    let file = volume.create("/file", &[1; 200 * BLK]).unwrap();
    for page in (0..200).step_by(2) {
        volume.write(file, page * BLK as u64, &[2; BLK]).unwrap();
    }
    volume.commit().unwrap();
    let slice = hlfs_slice(&w.disk);
    let mut volume = Volume::mount(slice.clone()).unwrap();
    // Every fence sends the pages home, and needs the map for it.
    volume.logged_max = 0;
    let w = World { cell: cell_on(Box::new(HlfsBackend::new(volume)), slice), ..w };
    let (file, note) = (file as NodeId, w.node("note"));
    let volumes = Lock::new(vec![Watched::new(w.cell.clone())]);
    let news = || {
        let mut told = 0;
        look(&volumes, &|| None, &mut |_| told += 1);
        told
    };
    let fsync = |node| w.job(1, node, Work::Fence).run();
    let write = |node, off, data: &[u8]| w.cell.lock().write(node, off, data, 1).unwrap();

    write(file, 100 * BLK as u64, &[3; BLK]);
    write(note, 0, b"behind");
    w.gate.bad_maps.store(true, SeqCst);
    assert_eq!(news(), 1, "the log hears of it");
    assert_eq!(w.cell.lock().unsynced(), None, "and the others are on the disk");
    write(note, 0, b"BEHIND");
    assert_eq!((news(), fsync(note)), (0, Ok((0, 0))));
    assert!(fsync(file).is_err());
    assert_eq!(fsync(file), Ok((0, 0)), "told once");

    // An FSYNC that finds it out itself; an unmount, which is the last to ask.
    for last in [false, true] {
        w.gate.bad_maps.store(false, SeqCst);
        write(file, 100 * BLK as u64, &[4; BLK]);
        w.gate.bad_maps.store(true, SeqCst);
        if last {
            assert!(SharedBackend(w.cell.clone()).unmount().is_err());
            assert_eq!(SharedBackend(w.cell.clone()).unmount(), Ok(()));
        } else {
            assert_eq!(fsync(note), Ok((0, 0)));
            assert!(fsync(file).is_err());
        }
    }
    w.gate.bad_maps.store(false, SeqCst);
    let after = w.after_power_cut();
    assert_eq!(after.read("note", 6), b"BEHIND");
    assert_eq!(after.read("file", 200 * BLK)[100 * BLK..][..3], [2; 3]);
}

/// An FSYNC of a few bytes costs one flush, the bytes are safe with it, and
/// closing the file asks nothing more of the disk.
#[test]
fn a_small_fsync_is_one_flush() {
    let w = World::new();
    let note = w.node("note");
    SharedBackend(w.cell.clone()).flush().unwrap();
    for i in 0..5u8 {
        w.cell.lock().write(note, 0, &[b'a' + i; 9], 1).unwrap();
        let before = w.gate.flushes.load(SeqCst);
        assert_eq!(w.job(1, note, Work::Fence).run(), Ok((0, 0)));
        assert_eq!(w.gate.flushes.load(SeqCst) - before, 1);
        w.cell.lock().release(note);
        assert_eq!(w.cell.lock().unsynced(), None);
        assert_eq!(w.after_power_cut().read("note", 9), [b'a' + i; 9]);
    }
    assert_eq!(SharedBackend(w.cell.clone()).unmount(), Ok(()));
    assert_eq!(w.after_power_cut().read("note", 9), *b"eeeeeeeee");
}

/// The three threads of the server at once: files grow on the lane while the
/// front makes and reads others and the flusher keeps them durable.
#[test]
fn the_front_the_worker_and_the_flusher_work_together() {
    const FILES: usize = 40;
    let w = World::new();
    let big = w.node("big");
    let volumes = Lock::new(vec![Watched::new(w.cell.clone())]);
    let (stop, fences) = (AtomicBool::new(false), AtomicUsize::new(0));
    let grown: Vec<NodeId> = (0..4).map(|i| w.create(&format!("grown{i}"))).collect();
    let chunk = |i: usize| vec![i as u8 + 1; 1500];
    std::thread::scope(|s| {
        s.spawn(|| {
            // Without a clock every change is due at once.
            while !stop.load(SeqCst) {
                look(&volumes, &|| None, &mut |error| panic!("{error:?}"));
                assert_eq!(w.cell.fence(), Ok(true));
                fences.fetch_add(1, SeqCst);
            }
        });
        let worker = s.spawn(|| {
            let mut lane = Lane::default();
            for round in 0..FILES {
                let data = chunk(round);
                let mut cold = vec![0u8; BIG];
                let mut jobs: VecDeque<Job> = grown
                    .iter()
                    .map(|&node| w.job(1, node, Work::Append { src: data.as_ptr(), len: data.len(), now_ms: 1 }))
                    .collect();
                jobs.push_back(w.job(2, big, read_into(&mut cold, true)));
                let mut ended = 0;
                while lane.run(&mut || jobs.pop_front(), &mut |_, d| {
                    assert!(d.result.is_ok(), "{:?}", d.result);
                    ended += 1;
                }) {
                    std::thread::yield_now();
                }
                assert_eq!(ended, grown.len() + 1);
                assert!(cold.iter().enumerate().all(|(i, &b)| b == byte(i)));
            }
        });
        for i in 0..FILES {
            let node = w.create(&format!("f{i}"));
            assert_eq!(w.cell.lock().write(node, 0, &chunk(i), 1), Ok(1500));
            SharedBackend(w.cell.clone()).release(node);
            assert_eq!(w.read(&format!("f{}", i / 2), 9999), chunk(i / 2));
            if i % 3 == 0 {
                w.cell.lock().remove(w.root, &format!("f{i}"), 1).unwrap();
                w.create(&format!("f{i}"));
                let node = w.node(&format!("f{i}"));
                assert_eq!(w.cell.lock().write(node, 0, &chunk(i), 1), Ok(1500));
            }
        }
        worker.join().unwrap();
        stop.store(true, SeqCst);
    });
    assert!(fences.load(SeqCst) > 0);
    assert_eq!(w.cell.fence(), Ok(true));
    let cut = w.after_power_cut();
    for i in 0..FILES {
        assert_eq!(cut.read(&format!("f{i}"), 9999), chunk(i));
    }
    let whole: Vec<u8> = (0..FILES).flat_map(chunk).collect();
    for i in 0..grown.len() {
        assert_eq!(cut.read(&format!("grown{i}"), 99_999), whole);
    }
    cut.check();
}
