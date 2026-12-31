//! The memory battery — the v11 round's own words: the mmap row
//! (anonymous mappings whole, the guard word, `mprotect`'s rights row,
//! the W^X refusal, `MAP_FIXED`'s replacement), the brk row (grow,
//! shrink, the ceiling), the file-backed `MAP_PRIVATE` copy (the
//! loaded bytes, the beyond-EOF zeros), and the malloc row over the
//! dlmalloc-lineage core (the pattern discipline, the coalescing, the
//! DIRECT word, the exhaustion) — every seam a fake twin, the same
//! discipline the full battery rides: the plane's `FakeMem` behind
//! an `Rc` door (the battery reads its ledgers), the file-content
//! tree FS, the library's own fake task plane.

use mimoza_libposix::mem::PAGE;
use mimoza_libposix::task::FakeTaskPlane;
use mimoza_libposix::vfs::{DirEntry, NodeStat, Vfs, VfsError, READDIR_END};
use mimoza_libposix::{
    Clock, Console, DevRegistry, Errno, FakeMem, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE,
    MAP_SHARED, MemPlane, MemRights, Planes, Posix, PROT_EXEC, PROT_NONE, PROT_READ,
    PROT_WRITE, TaskPlane,
};
use devabi::DevInfoRecord;
use std::boxed::Box;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::vec::Vec;

// ---------------------------------------------------------------------------
// The fakes: a file-content tree FS, the empty dev registry, a fixed
// clock, the no-op sleeper, the null console, the library's own fake
// task plane — and the round's own: the shared `FakeMem` door.
// ---------------------------------------------------------------------------

/// The file-content tree FS: "/" the dir, every other path a file
/// whose bytes the battery seeds at birth (the file-backed mmap's own
/// read word — positioned reads answer the file's own bytes).
struct FilesVfs {
    files: BTreeMap<String, Vec<u8>>,
}

impl FilesVfs {
    fn new() -> Self {
        let mut files = BTreeMap::new();
        files.insert("/data".to_string(), b"0123456789".to_vec());
        FilesVfs { files }
    }

    fn handle(&self, path: &str) -> Option<u64> {
        self.files
            .keys()
            .position(|p| p == path)
            .map(|i| 100 + i as u64)
    }

    fn by_handle(&self, h: u64) -> Option<&Vec<u8>> {
        self.files.values().nth((h - 100) as usize)
    }
}

impl Vfs for FilesVfs {
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        if path == "/" {
            return Ok((1, NodeStat { kind: 1, size: 0, mtime_ms: 0, ino: 1 }));
        }
        match self.handle(path) {
            Some(h) => {
                let size = self.by_handle(h).map_or(0, |v| v.len()) as u64;
                Ok((h, NodeStat { kind: 0, size, mtime_ms: 0, ino: h }))
            }
            None => Err(VfsError::Fs(1)),
        }
    }
    fn openat(&mut self, _d: u64, p: &str) -> Result<(u64, NodeStat), VfsError> {
        self.open_abs(p)
    }
    fn walk(&mut self, _d: u64, _n: &str) -> Result<(u64, NodeStat), VfsError> {
        Ok((2, NodeStat { kind: 0, size: 16, mtime_ms: 0, ino: 3 }))
    }
    fn read(&mut self, h: u64, o: u64, out: &mut [u8]) -> Result<u32, VfsError> {
        let Some(data) = self.by_handle(h) else {
            return Err(VfsError::Fs(5));
        };
        let off = (o as usize).min(data.len());
        let n = (data.len() - off).min(out.len());
        out[..n].copy_from_slice(&data[off..off + n]);
        Ok(n as u32)
    }
    fn write(&mut self, _h: u64, _o: u64, data: &[u8]) -> Result<u32, VfsError> {
        Ok(data.len() as u32)
    }
    fn close(&mut self, _h: u64) -> Result<(), VfsError> {
        Ok(())
    }
    fn create(&mut self, _d: u64, _n: &str, _k: u8) -> Result<u64, VfsError> {
        Ok(9)
    }
    fn symlink(&mut self, _d: u64, _n: &str, _t: &str) -> Result<u64, VfsError> {
        Err(VfsError::Fs(13))
    }
    fn remove(&mut self, _h: u64) -> Result<(), VfsError> {
        Ok(())
    }
    fn rename(&mut self, _a: u64, _b: &str, _c: u64, _d: &str) -> Result<(), VfsError> {
        Ok(())
    }
    fn truncate(&mut self, _h: u64, _l: u64) -> Result<(), VfsError> {
        Ok(())
    }
    fn dup(&mut self, h: u64) -> Result<u64, VfsError> {
        Ok(h)
    }
    fn stat(&mut self, h: u64) -> Result<NodeStat, VfsError> {
        let size = self.by_handle(h).map_or(0, |v| v.len()) as u64;
        Ok(NodeStat { kind: 0, size, mtime_ms: 0, ino: h })
    }
    fn readdir(&mut self, _h: u64, _c: u64) -> Result<(Vec<DirEntry>, u64), VfsError> {
        Ok((Vec::new(), READDIR_END))
    }
    fn readlink(&mut self, _h: u64) -> Result<String, VfsError> {
        Err(VfsError::Fs(13))
    }
}

/// The empty dev registry.
struct EmptyDev;
impl DevRegistry for EmptyDev {
    fn enumerate(&mut self) -> Result<Vec<DevInfoRecord>, Errno> {
        Ok(Vec::new())
    }
    fn claim(&mut self, _id: u64) -> Result<u64, Errno> {
        Err(Errno::Io)
    }
    fn claim_class(&mut self, _c: u32) -> Result<u64, Errno> {
        Err(Errno::Io)
    }
}

/// The fixed clock.
struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ns(&self) -> Result<u64, Errno> {
        Ok(self.0)
    }
}

/// The no-op sleeper.
struct NullSleeper;
impl mimoza_libposix::Sleeper for NullSleeper {
    fn sleep_ms(&mut self, _ms: u64) -> Result<(), Errno> {
        Ok(())
    }
}

/// The null console (write captures, read dry).
#[derive(Default)]
struct NullConsole {
    out: Vec<u8>,
}
impl Console for NullConsole {
    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        self.out.extend_from_slice(data);
        Ok(data.len())
    }
    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::Again)
    }
}

/// The shared fake memory plane — the `Rc` door the battery reads the
/// ledgers through (pages drawn, pages returned, mapped spans).
struct SharedMem {
    inner: Rc<RefCell<FakeMem>>,
}

impl MemPlane for SharedMem {
    fn anon(&mut self, va: usize, len: usize, rights: MemRights) -> Result<(), Errno> {
        self.inner.borrow_mut().anon(va, len, rights)
    }
    fn unmap(&mut self, va: usize, len: usize) -> Result<(), Errno> {
        self.inner.borrow_mut().unmap(va, len)
    }
    fn protect(&mut self, va: usize, len: usize, rights: MemRights) -> Result<(), Errno> {
        self.inner.borrow_mut().protect(va, len, rights)
    }
    fn write_page(&mut self, va: usize, data: &[u8]) {
        self.inner.borrow_mut().write_page(va, data)
    }
    fn reserve(&mut self, va: usize, len: usize, rights: MemRights) -> Result<(), Errno> {
        self.inner.borrow_mut().reserve(va, len, rights)
    }
    fn unreserve(&mut self, va: usize, len: usize) -> Result<(), Errno> {
        self.inner.borrow_mut().unreserve(va, len)
    }
}

/// The battery's planes bundle.
struct MemPlanes {
    dev: EmptyDev,
    clock: FixedClock,
    sleeper: NullSleeper,
    task: FakeTaskPlane,
    mem: SharedMem,
    thread: mimoza_libposix::thread::FakeThread,
}

impl Planes for MemPlanes {
    fn dev(&mut self) -> &mut dyn DevRegistry {
        &mut self.dev
    }
    fn stream(&mut self, _cap: u64) -> Result<Box<dyn mimoza_libposix::StreamSession>, Errno> {
        Err(Errno::Io)
    }
    fn clock(&mut self) -> &mut dyn Clock {
        &mut self.clock
    }
    fn sleeper(&mut self) -> &mut dyn mimoza_libposix::Sleeper {
        &mut self.sleeper
    }
    fn net(&mut self) -> Option<&mut dyn mimoza_libposix::NetPlane> {
        None
    }
    fn task(&mut self) -> &mut dyn TaskPlane {
        &mut self.task
    }
    fn mem(&mut self) -> &mut dyn MemPlane {
        &mut self.mem
    }

    fn thread(&mut self) -> &mut dyn mimoza_libposix::ThreadPlane {
        &mut self.thread
    }
}

/// The rig: the POSIX state, the memory door, the arena buffer it
/// rides — and the FS. **The arena is a real host buffer**: the
/// malloc core's chunk words and the tests' patterns ride the same
/// raw addresses (the target's world, played on the host — the VA
/// is real here, the fake's frames/rights ride the ledger).
struct Rig {
    p: Posix<FilesVfs, NullConsole, MemPlanes>,
    mem: Rc<RefCell<FakeMem>>,
    _arena: Vec<u8>,
}

const ARENA_BYTES: usize = 8 * 1024 * 1024;

fn rig() -> Rig {
    rig_with(1 << 20)
}

fn rig_with(pages: usize) -> Rig {
    let mem = Rc::new(RefCell::new(FakeMem::new(pages)));
    let planes = MemPlanes {
        dev: EmptyDev,
        clock: FixedClock(7),
        sleeper: NullSleeper,
        task: FakeTaskPlane::new(31),
        mem: SharedMem { inner: Rc::clone(&mem) },
        thread: mimoza_libposix::thread::FakeThread::new(),
    };
    let mut p = Posix::with_planes(FilesVfs::new(), NullConsole::default(), planes);
    // The real arena: a page-aligned window inside a real host buffer
    // (the raw-address world the malloc core and the pattern words
    // ride — exactly the target's own discipline).
    let arena: Vec<u8> = vec![0u8; ARENA_BYTES + 8192];
    let base = (arena.as_ptr() as usize + 4095) & !4095;
    p.set_mem_arena(base, base + ARENA_BYTES);
    Rig { p, mem, _arena: arena }
}

/// Writes `n` pattern bytes at the VA (the arena's own real word).
fn w(va: usize, n: usize, byte: u8) {
    unsafe {
        std::ptr::write_bytes(va as *mut u8, byte, n);
    }
}

/// Reads the byte at `va` (the arena's own real word).
fn r(va: usize) -> u8 {
    unsafe { (va as *const u8).read() }
}

// ---------------------------------------------------------------------------

/// The anonymous mmap row: the placement, the pattern, the distinct
/// VAs, the whole release, the hole-stays-success word.
#[test]
fn the_anonymous_mmap_row() {
    let mut rig = rig();
    let a = rig
        .p
        .mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)
        .unwrap();
    w(a, 64, 0xCD);
    assert_eq!(r(a), 0xCD);
    assert_eq!(r(a + 63), 0xCD);
    // The second wordless ask lands BELOW (the top-down cursor).
    let b = rig
        .p
        .mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)
        .unwrap();
    assert!(b < a, "the top-down cursor");
    assert_ne!(b, a);
    // The refusal row.
    assert_eq!(
        rig.p.mmap(0, 0, PROT_READ, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0),
        Err(Errno::InVal)
    );
    assert_eq!(
        rig.p.mmap(0, PAGE, PROT_READ | 8, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0),
        Err(Errno::InVal)
    );
    assert_eq!(
        rig.p.mmap(0, PAGE, PROT_READ, MAP_SHARED, -1, 0),
        Err(Errno::NoSys)
    );
    assert_eq!(
        rig.p.mmap(0, PAGE, PROT_READ, 0, -1, 0),
        Err(Errno::InVal) // neither mapping word
    );
    // The C+ word: `MAP_SHARED|MAP_ANONYMOUS` rides whole (one
    // address space — every thread shares the frames; the
    // cross-process conveyance is the plan's own gap row).
    let sh = rig
        .p
        .mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0)
        .unwrap();
    rig.p.munmap(sh, PAGE).unwrap();
    // The whole release: every drawn frame goes home.
    let drawn = rig.mem.borrow().pages_drawn();
    rig.p.munmap(a, 2 * PAGE).unwrap();
    rig.p.munmap(b, PAGE).unwrap();
    assert_eq!(rig.mem.borrow().pages_released(), drawn);
    assert_eq!(rig.mem.borrow().fully_released(), true);
    // The hole-stays-success word (munmap over a hole is POSIX's own).
    rig.p.munmap(a, PAGE).unwrap();
    // The geometry words.
    assert_eq!(rig.p.munmap(a + 1, PAGE), Err(Errno::InVal));
    assert_eq!(rig.p.munmap(a, 0), Err(Errno::InVal));
}

/// The guard and the rights row: `PROT_NONE` never maps, the refill
/// takes fresh frames, W^X refuses twice (mmap and mprotect), the
/// unmapped span's `ENOMEM`.
#[test]
fn the_guard_and_protect_row() {
    let mut rig = rig();
    let a = rig
        .p
        .mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)
        .unwrap();
    // RW → R: the rights word lands in the fake's table.
    assert_eq!(rig.mem.borrow().rights_at(a), Some(MemRights::READ.union(MemRights::WRITE)));
    rig.p.mprotect(a, 2 * PAGE, PROT_READ).unwrap();
    assert_eq!(rig.mem.borrow().rights_at(a), Some(MemRights::READ));
    // The guard word: the pages unmap, the ledger keeps the region.
    let drawn_before = rig.mem.borrow().pages_drawn();
    rig.p.mprotect(a, 2 * PAGE, PROT_NONE).unwrap();
    assert_eq!(rig.mem.borrow().mapped_spans().iter().any(|(va, _, _)| *va == a), false);
    // The refill: fresh frames at the asked rights (the zero word).
    rig.p.mprotect(a, 2 * PAGE, PROT_READ).unwrap();
    assert_eq!(rig.mem.borrow().pages_drawn(), drawn_before + 2);
    assert_eq!(rig.mem.borrow().rights_at(a), Some(MemRights::READ));
    assert_eq!(r(a), 0, "the refill's zero word");
    // W^X: the kernel's own refusal, both rows.
    assert_eq!(
        rig.p.mprotect(a, 2 * PAGE, PROT_READ | PROT_WRITE | PROT_EXEC),
        Err(Errno::Acces)
    );
    assert_eq!(
        rig.p.mmap(0, PAGE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0),
        Err(Errno::Acces)
    );
    // The unmapped span.
    assert_eq!(rig.p.mprotect(a + 0x10000_0000, PAGE, PROT_READ), Err(Errno::NoMem));
    // The EXEC-only word: RX maps (the W^X row's legal half).
    let x = rig
        .p
        .mmap(0, PAGE, PROT_READ | PROT_EXEC, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)
        .unwrap();
    assert_eq!(rig.mem.borrow().rights_at(x), Some(MemRights::READ.union(MemRights::EXEC)));
    // The C+ msync words: a live mapping syncs the plain success (the
    // anonymous frames ARE the mapping — nothing to flush), an
    // unmapped span answers ENOMEM.
    assert_eq!(rig.p.msync(a, PAGE, 0), Ok(()));
    assert_eq!(rig.p.msync(a + 0x10000_0000, PAGE, 0), Err(Errno::NoMem));
}

#[test]
fn posix_mapping_spans_round_partial_lengths() {
    use mimoza_libposix::MAP_NORESERVE;

    let mut rig = rig();
    for extra_flags in [0, MAP_NORESERVE] {
        for len in [1, PAGE + 1] {
            let flags = MAP_ANONYMOUS | MAP_PRIVATE | extra_flags;
            let addr = rig.p.mmap(0, len, PROT_READ, flags, -1, 0).unwrap();
            assert_eq!(rig.p.munmap(addr + 1, len), Err(Errno::InVal));
            assert_eq!(rig.p.munmap(addr, usize::MAX), Err(Errno::InVal));
            assert_eq!(rig.p.mprotect(addr, usize::MAX, PROT_READ), Err(Errno::InVal));
            let prot = if extra_flags == 0 { PROT_READ | PROT_WRITE } else { PROT_READ };
            rig.p.mprotect(addr, len, prot).unwrap();
            let last = addr + (len - 1) / PAGE * PAGE;
            assert!(rig.mem.borrow_mut().touch(last));
            if extra_flags == 0 {
                assert_eq!(rig.mem.borrow().rights_at(last), Some(MemRights::READ.union(MemRights::WRITE)));
            }
            rig.p.munmap(addr, len).unwrap();
            assert!(!rig.mem.borrow().covers(last));
            assert!(rig.mem.borrow().reserved_spans().is_empty());
            assert!(rig.mem.borrow().fully_released());
        }
    }
}

/// `MAP_FIXED`: the replacement word (unmap-then-map), the brk
/// arena's refusal, the alignment word.
#[test]
fn the_fixed_word() {
    let mut rig = rig();
    let a = rig
        .p
        .mmap(0, 2 * PAGE, PROT_READ, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)
        .unwrap();
    let drawn = rig.mem.borrow().pages_drawn();
    // Replace: the old region's frames go home, the new one's land.
    rig.p
        .mmap(a, PAGE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_FIXED | MAP_PRIVATE, -1, 0)
        .unwrap();
    assert_eq!(rig.mem.borrow().pages_drawn(), drawn + 1);
    assert_eq!(rig.mem.borrow().rights_at(a), Some(MemRights::READ.union(MemRights::WRITE)));
    // The brk arena refuses (the allocator's world).
    let brk = rig.p.brk_word();
    assert_eq!(
        rig.p.mmap(brk, PAGE, PROT_READ, MAP_ANONYMOUS | MAP_FIXED | MAP_PRIVATE, -1, 0),
        Err(Errno::NoMem)
    );
    // The alignment word.
    assert_eq!(
        rig.p.mmap(a + 1, PAGE, PROT_READ, MAP_ANONYMOUS | MAP_FIXED | MAP_PRIVATE, -1, 0),
        Err(Errno::InVal)
    );
}

/// The brk row: `sbrk(0)`'s word, the grow, the shrink, the ceiling.
#[test]
fn the_brk_row() {
    let mut rig = rig();
    let base = rig.p.brk_word();
    // sbrk(0): the standing break.
    assert_eq!(rig.p.sbrk(0).unwrap(), base);
    // The grow: the old break answers.
    let old = rig.p.sbrk(0x1234).unwrap();
    assert_eq!(old, base);
    assert_eq!(rig.p.brk_word(), base + 0x2000, "the page-rounded word");
    // The mapped pages answer the raw word.
    w(base, 32, 0x5A);
    assert_eq!(r(base), 0x5A);
    // The shrink: the whole-chunk release.
    rig.p.brk(base).unwrap();
    assert_eq!(rig.p.brk_word(), base, "the whole-chunk word back to the floor");
    assert!(!rig.mem.borrow().covers(base), "the pages went home");
    // The ceiling word: ENOMEM past it.
    let mem_pages = rig.mem.borrow().capacity_pages;
    assert_eq!(
        rig.p.sbrk(((mem_pages + 16) * PAGE) as isize),
        Err(Errno::NoMem)
    );
    // brk below the floor: EINVAL.
    assert_eq!(rig.p.brk(base - 16), Err(Errno::InVal));
}

/// The file-backed word: the loaded copy, the beyond-EOF zeros, the
/// fd row (the console's ENODEV, the bad fd's EBADF, the unaligned
/// offset's EINVAL).
#[test]
fn the_file_backed_word() {
    let mut rig = rig();
    let fd = rig.p.open("/data", 0).unwrap();
    let a = rig.p.mmap(0, 2 * PAGE, PROT_READ, MAP_PRIVATE, fd, 0).unwrap();
    // The loaded bytes: the file's own, the tail zero — read through
    // the fake's window (the fill word landed them there).
    {
        let mut m = rig.mem.borrow_mut();
        let p0 = m.host_page(a);
        let bytes = unsafe { std::slice::from_raw_parts(p0, PAGE) };
        assert_eq!(&bytes[..10], b"0123456789");
        assert!(bytes[10..].iter().all(|&b| b == 0), "the tail zero");
        // The second page: wholly beyond EOF, wholly zero.
        let p2 = m.host_page(a + PAGE);
        let bytes2 = unsafe { std::slice::from_raw_parts(p2, PAGE) };
        assert!(bytes2.iter().all(|&b| b == 0), "the beyond-EOF zero word");
    }
    // The rights word: R only (the fill window protected down).
    assert_eq!(rig.mem.borrow().rights_at(a), Some(MemRights::READ));
    // The fd row.
    assert_eq!(
        rig.p.mmap(0, PAGE, PROT_READ, MAP_PRIVATE, 0, 0),
        Err(Errno::NoDev)
    );
    assert_eq!(
        rig.p.mmap(0, PAGE, PROT_READ, MAP_PRIVATE, 77, 0),
        Err(Errno::BadF)
    );
    assert_eq!(
        rig.p.mmap(0, PAGE, PROT_READ, MAP_PRIVATE, fd, 1),
        Err(Errno::InVal)
    );
    // A writable file-backed copy: RW stands (the fill window IS the
    // target rights — no protect-down needed).
    let b = rig.p.mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0).unwrap();
    assert_eq!(rig.mem.borrow().rights_at(b), Some(MemRights::READ.union(MemRights::WRITE)));
    w(b, 16, 0xEE);
    assert_eq!(r(b), 0xEE);
    // The private-copy word: the FILE's own bytes stay whole (read
    // back through the fd, not the mapping).
    let mut back = [0u8; 10];
    let n = rig.p.read(fd, &mut back).unwrap();
    assert_eq!((n, &back[..]), (10, b"0123456789".as_slice()));
}


// The malloc row (segment protection, exhaustion, the shadow stress)
// moved to libmalloc's own tests with the heap (2026-12-08).

/// The arena words: a small arena splits half-and-half — the brk
/// refuses past its half, the mmap cursor answers until the floor.
#[test]
fn the_arena_words() {
    let mut rig = rig_with(1 << 20);
    let base = 0x2000_0000;
    let ceiling = 0x2000_0000 + 0x20_0000; // 2 MiB: 1 MiB each side
    rig.p.set_mem_arena(base, ceiling);
    // The brk grows to its half and refuses past it.
    assert_eq!(rig.p.sbrk(0).unwrap(), base);
    assert_eq!(
        rig.p.sbrk(0x11_0000),
        Err(Errno::NoMem) // past the 1 MiB half
    );
    assert!(rig.p.sbrk(0x1000).is_ok());
    // The mmap arena answers until the floor.
    let mut last = usize::MAX;
    for _ in 0..200 {
        let a = rig.p.mmap(0, PAGE, PROT_READ, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        match a {
            Ok(va) => {
                assert!(va < last, "the top-down cursor walks");
                last = va;
            }
            Err(Errno::NoMem) => return, // the floor: the honest word
            Err(e) => panic!("unexpected refusal: {e:?}"),
        }
    }
}

/// PLAN 5.4: `MAP_NORESERVE` is a kernel reserve — a huge span draws
/// nothing, a touch commits one page, `munmap` of a piece unreserves it
/// (the committed pages home), the rest stays reserved; `mprotect` to
/// another prot is the honest `ENOSYS`, `PROT_NONE` with it a plain guard.
#[test]
fn the_noreserve_word() {
    use mimoza_libposix::MAP_NORESERVE;
    let mut rig = rig_with(8);
    // The whole mmap half of the battery's arena — far past the 8-page pool.
    let len = (ARENA_BYTES / 4) & !(PAGE - 1);
    assert!(len / PAGE > 64);
    let a = rig
        .p
        .mmap(0, len, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE, -1, 0)
        .unwrap();
    assert_eq!(rig.mem.borrow().pages_drawn(), 0, "a reserve draws nothing");
    assert_eq!(rig.mem.borrow().reserved_spans(), vec![(a, len / PAGE)]);
    for off in [0, 5 * PAGE, len - PAGE] {
        assert!(rig.mem.borrow_mut().touch(a + off));
    }
    assert_eq!(rig.mem.borrow().pages_drawn(), 3, "three touches, three pages");
    assert!(!rig.mem.borrow_mut().touch(a - PAGE), "off the reserve: the fault");
    // A carve in the middle: the touched page there goes home, the ends stay.
    rig.p.munmap(a + 4 * PAGE, 4 * PAGE).unwrap();
    assert_eq!(rig.mem.borrow().pages_released(), 1);
    assert_eq!(
        rig.mem.borrow().reserved_spans(),
        vec![(a, 4), (a + 8 * PAGE, len / PAGE - 8)]
    );
    assert!(!rig.mem.borrow_mut().touch(a + 5 * PAGE), "the carved piece faults");
    assert_eq!(rig.p.mprotect(a, PAGE, PROT_READ), Err(Errno::NoSys));
    assert_eq!(rig.p.mprotect(a, PAGE, PROT_READ | PROT_WRITE), Ok(()), "the same prot: no-op");
    assert_eq!(rig.p.msync(a, PAGE, 0), Ok(()), "a reserve is a mapping");
    // A wordless map never lands on the reserve.
    let b = rig.p.mmap(0, PAGE, PROT_READ, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0).unwrap();
    assert!(b + PAGE <= a || b >= a + len);
    rig.p.munmap(a, len).unwrap();
    assert!(rig.mem.borrow().reserved_spans().is_empty());
    assert_eq!(rig.mem.borrow().pages_released(), 3, "every committed page home");
    // PROT_NONE + NORESERVE: the plain guard — no reserve, nothing commits.
    let g = rig
        .p
        .mmap(0, 4 * PAGE, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE, -1, 0)
        .unwrap();
    assert!(rig.mem.borrow().reserved_spans().is_empty());
    assert!(!rig.mem.borrow_mut().touch(g));
}
