//! The thread battery — the threads round's own words: the create/join
//! flow (the stack and the TLS block from the mmap arena, the
//! `pthread_t` = the TLS block's own address, the join's retval word
//! read out of the dead thread's block, the cleanup's munmaps), the
//! attribute row (the power-of-two stack words, the detach states),
//! the book's words (detached rows never join, unknown rows ESRCH),
//! the main-thread's `pthread_self` word (the standing zero), the key
//! row (the exit pass runs the destructors), and the synchronization
//! machines over the fake's futex ledger — every seam the library's own
//! fake thread plane drives.

use devabi::DevInfoRecord;
use mimoza_libposix::task::{FakeTaskPlane, TaskPlane};
use mimoza_libposix::thread::{
    self as th, FakeThread, PthreadAttr, ThreadPlane, CREATE_DETACHED, MUTEX_ERRORCHECK,
    MUTEX_NORMAL, MUTEX_RECURSIVE,
};
use mimoza_libposix::vfs::{DirEntry, NodeStat, Vfs, VfsError, READDIR_END};
use mimoza_libposix::{Console, DevRegistry, Errno, FakeMem, MemPlane, Planes, Posix};
use std::sync::atomic::{AtomicU32, Ordering};
use std::vec::Vec;

// ---------------------------------------------------------------------------
// The fakes: a permissive tree FS, the empty dev registry, a fixed
// clock, the no-op sleeper, the null console, the fake task plane, and
// the fake thread plane — the battery's whole world.
// ---------------------------------------------------------------------------

/// The permissive tree FS ("/" the dir, every other path a file).
struct TreeVfs;
impl Vfs for TreeVfs {
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        if path == "/" {
            Ok((1, NodeStat { kind: 1, size: 0, mtime_ms: 0, ino: 1 }))
        } else {
            Ok((2, NodeStat { kind: 0, size: 16, mtime_ms: 0, ino: 2 }))
        }
    }
    fn openat(&mut self, _d: u64, p: &str) -> Result<(u64, NodeStat), VfsError> {
        self.open_abs(p)
    }
    fn walk(&mut self, _d: u64, _n: &str) -> Result<(u64, NodeStat), VfsError> {
        Ok((2, NodeStat { kind: 0, size: 16, mtime_ms: 0, ino: 3 }))
    }
    fn read(&mut self, _h: u64, _o: u64, out: &mut [u8]) -> Result<u32, VfsError> {
        out.fill(b'x');
        Ok(out.len() as u32)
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
    fn stat(&mut self, _h: u64) -> Result<NodeStat, VfsError> {
        Ok(NodeStat { kind: 0, size: 16, mtime_ms: 0, ino: 2 })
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
impl mimoza_libposix::Clock for FixedClock {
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

/// The null console.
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

/// The thread battery's planes bundle.
struct ThPlanes {
    dev: EmptyDev,
    clock: FixedClock,
    sleeper: NullSleeper,
    task: FakeTaskPlane,
    mem: FakeMem,
    thread: mimoza_libposix::thread::FakeThread,
}

impl Planes for ThPlanes {
    fn dev(&mut self) -> &mut dyn DevRegistry {
        &mut self.dev
    }
    fn stream(&mut self, _cap: u64) -> Result<Box<dyn mimoza_libposix::StreamSession>, Errno> {
        Err(Errno::Io)
    }
    fn clock(&mut self) -> &mut dyn mimoza_libposix::Clock {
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
    fn thread(&mut self) -> &mut dyn ThreadPlane {
        &mut self.thread
    }
}

/// FakeMem tracks mappings while this arena backs the actual TLS pointers.
struct World {
    state: Posix<TreeVfs, NullConsole, ThPlanes>,
    _arena: Vec<u8>,
}

fn world(pages: usize) -> World {
    let planes = ThPlanes {
        dev: EmptyDev,
        clock: FixedClock(1_000),
        sleeper: NullSleeper,
        task: FakeTaskPlane::new(64),
        mem: FakeMem::new(pages),
        thread: FakeThread::new(),
    };
    use mimoza_libposix::mem::PAGE;

    let arena_pages = pages.max(64) * 2;
    let arena = vec![0; (arena_pages + 1) * PAGE];
    let base = (arena.as_ptr() as usize).next_multiple_of(PAGE);
    let mut state = Posix::with_planes(TreeVfs, NullConsole::default(), planes);
    state.set_mem_arena(base, base + arena_pages * PAGE);
    World { state, _arena: arena }
}

/// The spawned routine: an `extern "C"` word the TLS block carries.
extern "C" fn routine(_arg: usize) -> usize {
    42
}

extern "C" fn routine2(_arg: usize) -> usize {
    7
}

/// The create/join flow: the `pthread_t` IS the TLS block's address,
/// the join reaps the retval word, the row retires, a second join
/// refuses ESRCH, and the blocks go home (the fake mem's page ledger).
#[test]
fn the_create_join_flow() {
    // A single backed page is enough for TLS and the stack reserves VA only.
    let mut w = world(1);
    let mut t = 0u64;
    w.state
        .pthread_create(&mut t, &PthreadAttr::default(), routine, 0)
        .unwrap();
    assert_ne!(t, 0, "the pthread_t is the TLS block's address");
    let stack = unsafe { core::ptr::read((t as usize + th::tls::STACK_BASE) as *const u64) };
    let stack_size = PthreadAttr::default().stack_size();
    let spec = w.state.planes().thread.specs.last().unwrap();
    assert_eq!(spec.upcall_stack, stack as usize + stack_size);
    assert_eq!(
        w.state.planes().mem.reserved_spans(),
        vec![(stack as usize, (stack_size + 32 * 1024) / mimoza_libposix::mem::PAGE)]
    );
    // The thread's TLS block words: fn/arg/id/stack — the creator's hand.
    assert_eq!(unsafe { core::ptr::read_volatile((t as usize + th::tls::FUNC) as *const usize) as usize }, routine as *const () as usize);
    // The "death": the fake never runs the routine — the test writes
    // the retval word the dying thread would have written, then joins.
    unsafe {
        core::ptr::write_volatile((t as usize + th::tls::RETVAL) as *mut usize, 42);
    }
    w.state.planes_mut().thread.die(t);
    let ret = w.state.pthread_join(t).unwrap();
    assert_eq!(ret, 42);
    assert!(w.state.planes().mem.reserved_spans().is_empty());
    // The row retired: a second join refuses ESRCH.
    assert_eq!(w.state.pthread_join(t), Err(Errno::Srch));
}

/// The attribute row: the default 64 KiB stack, the power-of-two words
/// (the rounding and the clamps), the detach states' closed row.
#[test]
fn the_attribute_row() {
    let w = world(16);
    let a = w.state.pthread_attr();
    assert_eq!(a.stack_size(), 64 * 1024, "the default word");
    let mut a = PthreadAttr { stacksize: 4096, ..PthreadAttr::default() };
    assert_eq!(a.stack_size(), 4096);
    a.stacksize = 5000;
    assert_eq!(a.stack_size(), 8192, "the power-of-two rounding");
    a.stacksize = 0;
    assert!(a.set_stacksize(0).is_err());
    assert!(a.set_stacksize(9 * 1024 * 1024).is_err());
    assert!(a.set_stacksize(64 * 1024).is_ok());
    // The detach states: the closed row.
    assert!(a.set_detach(1).is_ok());
    assert!(a.set_detach(0).is_ok());
    assert!(a.set_detach(2).is_err());
}

/// The book's words: a detached thread never joins (EINVAL), a live
/// joinable row detaches, an unknown row refuses ESRCH.
#[test]
fn the_books_detached_words() {
    let mut w = world(64);
    let mut t = 0u64;
    let mut a = PthreadAttr::default();
    a.set_detach(CREATE_DETACHED).unwrap();
    w.state.pthread_create(&mut t, &a, routine, 0).unwrap();
    assert_eq!(w.state.pthread_join(t), Err(Errno::InVal));
    // A live joinable row detaches — then never joins.
    let mut t2 = 0u64;
    w.state.pthread_create(&mut t2, &PthreadAttr::default(), routine2, 0).unwrap();
    w.state.pthread_detach(t2).unwrap();
    assert_eq!(w.state.pthread_detach(t2), Err(Errno::InVal));
    assert_eq!(w.state.pthread_join(t2), Err(Errno::InVal));
    // Unknown rows refuse ESRCH.
    assert_eq!(w.state.pthread_detach(0xdead), Err(Errno::Srch));
}

/// The main thread's own word: `pthread_self` answers the standing
/// zero (the single-threaded truth) until a thread exists — and the
/// spawned spec reached the plane whole (the TLS VA, the
/// trampoline's entry, and its initial SysV stack pointer).
#[test]
fn the_self_word_and_the_spec() {
    let mut w = world(64);
    assert_eq!(w.state.pthread_self(), 0, "the main thread's zero word");
    let mut t = 0u64;
    let mut a = PthreadAttr::default();
    a.stacksize = 16 * 1024; // 4 reserved stack pages and 1 mapped TLS page
    w.state.pthread_create(&mut t, &a, routine, 5).unwrap();
    // The spec reached the fake whole.
    let spec = w.state.planes().thread.specs.last().copied().unwrap();
    assert_eq!(spec.tls_va, t);
    assert_eq!(spec.entry, mimoza_libposix::real::thread_trampoline_va());
    assert_eq!(spec.prio, a.prio);
    assert_eq!(spec.sp & 0xfff, 4088, "one return-address slot below the stack top");
    // The TLS block's arg word (the routine's argument rode whole).
    assert_eq!(
        unsafe { core::ptr::read_volatile((t as usize + th::tls::ARG) as *const usize) },
        5
    );
}

/// Static TLS (2026-12-07): with a `PT_TLS` template the block is the
/// TCB of a region — `.tdata` copied from the image right below it,
/// `.tbss` zero, the self word at +0 — and the join frees the region
/// whole (the next creation reuses the same pages).
#[test]
fn a_tls_template_lands_below_the_thread_block() {
    // The "image's" .tdata: 12 bytes the region must carry.
    static TDATA: [u8; 12] = *b"tdata-bytes!";
    let mut w = world(64);
    let tmpl = nomad::tls::Template {
        vaddr: TDATA.as_ptr() as u64,
        filesz: TDATA.len() as u64,
        memsz: 0x40,
        align: 16,
    };
    w.state.planes_mut().thread.tls = Some(tmpl);
    let mut t = 0u64;
    w.state.pthread_create(&mut t, &PthreadAttr::default(), routine, 7).unwrap();
    assert_eq!(t & 0xfff, 0, "the TCB is page-aligned");
    let spec = w.state.planes().thread.specs.last().copied().unwrap();
    assert_eq!(spec.tls_va, t, "the FS base is the TCB");
    // SAFETY: the fake's mappings are host memory this test owns.
    let below = unsafe { core::slice::from_raw_parts((t - tmpl.static_size()) as *const u8, 0x40) };
    assert_eq!(&below[..12], &TDATA[..], ".tdata below the thread pointer");
    assert!(below[12..].iter().all(|&b| b == 0), ".tbss zero");
    assert_eq!(unsafe { core::ptr::read_volatile(t as *const u64) }, t, "fs:[0] = the TCB");
    assert_eq!(unsafe { core::ptr::read_volatile((t as usize + th::tls::ARG) as *const usize) }, 7);
    // The join frees the whole region; a new thread fits in it again.
    w.state.planes_mut().thread.die(t);
    w.state.pthread_join(t).unwrap();
    let mut t2 = 0u64;
    w.state.pthread_create(&mut t2, &PthreadAttr::default(), routine, 0).unwrap();
    assert_eq!(t2 & 0xfff, 0);
}

/// The key row: create/delete, the exit pass runs the destructors over
/// the dying thread's own slots.
#[test]
fn the_key_row() {
    static DTOR_RAN: AtomicU32 = AtomicU32::new(0);
    extern "C" fn dtor(_p: *mut core::ffi::c_void) {
        DTOR_RAN.fetch_add(1, Ordering::AcqRel);
    }
    let mut w = world(64);
    let key = w.state.pthread_key_create(Some(dtor)).unwrap();
    // The main thread has no TLS plane: setspecific refuses ESRCH,
    // getspecific answers 0.
    assert_eq!(w.state.pthread_setspecific(key, 7), Err(Errno::Srch));
    assert_eq!(w.state.pthread_getspecific(key), 0);
    // A thread with the slot set: the exit pass runs the destructor.
    let mut t = 0u64;
    w.state.pthread_create(&mut t, &PthreadAttr::default(), routine, 0).unwrap();
    unsafe {
        core::ptr::write_volatile(
            (t as usize + th::tls::KEYS + key * 8) as *mut usize,
            9,
        );
    }
    w.state.pthread_exit_state(t, 0);
    assert_eq!(DTOR_RAN.load(Ordering::Acquire), 1, "the destructor ran");
    assert_eq!(
        unsafe {
            core::ptr::read_volatile((t as usize + th::tls::KEYS + key * 8) as *const usize)
        },
        0,
        "the slot cleared"
    );
    // The key's delete row.
    assert!(w.state.pthread_key_delete(key).is_ok());
    assert!(w.state.pthread_key_delete(999).is_err());
}

/// The synchronization machines over the lock-free seam (the D+ round's
/// word): the mutex errorcheck row, the cond's sequence, the once's
/// single run — the buckets resolved once, the parks holding nothing
/// (a LOCAL fake rides the seam — the state machines touch only the
/// caller's own atomics).
#[test]
fn the_synchronization_row() {
    let mut w = world(16);
    let mut m = core::mem::MaybeUninit::<th::Mutex>::zeroed();
    let m = unsafe { m.assume_init_mut() };
    th::mutex_init(m, MUTEX_ERRORCHECK).unwrap();
    assert_eq!(th::mutex_init(m, MUTEX_RECURSIVE), Err(Errno::NoSys));
    // The seam's own fake — the bucket's resolution, then the
    // LOCK-FREE state machines over the captured handles.
    let mut f = th::FakeThread::new();
    let tid = th::thread_id_of(f.self_tls());
    let bucket = f.futex_bucket(th::lock_addr(m)).unwrap();
    th::mutex_lock(&f, tid, bucket, m).unwrap();
    assert!(th::mutex_trylock(tid, m).is_err());
    assert_eq!(
        th::mutex_lock(&f, tid, bucket, m),
        Err(Errno::InVal),
        "errorcheck: the self-lock word"
    );
    th::mutex_unlock(&f, tid, bucket, m).unwrap();
    // The cond and once rows over the same seam.
    let mut c = th::Cond { seq: AtomicU32::new(0), waiters: AtomicU32::new(0) };
    th::cond_init(&mut c);
    let cb = f.futex_bucket((&c.seq as *const AtomicU32) as usize).unwrap();
    th::mutex_lock(&f, tid, bucket, m).unwrap();
    th::cond_wait(&f, tid, bucket, cb, &c, m).unwrap();
    th::mutex_unlock(&f, tid, bucket, m).unwrap();
    th::cond_signal(&f, cb, &c).unwrap();
    assert_eq!(c.seq.load(Ordering::Acquire), 1);
    c.waiters.store(3, Ordering::Release);
    th::cond_broadcast(&f, cb, &c).unwrap();
    assert_eq!(c.seq.load(Ordering::Acquire), 2);
    assert_eq!(f.wakes.borrow().last().unwrap().1, 3, "the broadcast's count word");
    // The once row: runs once, the second call is the no-op.
    static RUNS: AtomicU32 = AtomicU32::new(0);
    extern "C" fn bump() {
        RUNS.fetch_add(1, Ordering::AcqRel);
    }
    let mut o = th::Once { state: AtomicU32::new(0) };
    let ob = f.futex_bucket((&o.state as *const AtomicU32) as usize).unwrap();
    th::once(&f, ob, &mut o, bump).unwrap();
    th::once(&f, ob, &mut o, bump).unwrap();
    assert_eq!(RUNS.load(Ordering::Acquire), 1);
    let _ = MUTEX_NORMAL;
    let _ = &mut w;
}

#[test]
fn failed_tls_allocation_releases_stack() {
    let mut w = world(0);
    let mut thread = 0;
    assert_eq!(
        w.state.pthread_create(&mut thread, &PthreadAttr::default(), routine, 0),
        Err(Errno::NoMem)
    );
    assert!(w.state.planes().mem.reserved_spans().is_empty());
    assert_eq!(thread, 0);
}

#[test]
fn join_and_detach_keep_mappings_until_kernel_exit() {
    let mut w = world(64);
    let mut t = 0u64;
    let attr = th::PthreadAttr::default();
    extern "C" fn zero(_arg: usize) -> usize {
        0
    }
    w.state.pthread_create(&mut t, &attr, zero, 0).unwrap();
    let handles = w.state.pthread_join_begin(t).unwrap();
    assert_eq!(w.state.pthread_join_begin(t), Err(Errno::InVal));
    assert_eq!(w.state.pthread_detach(t), Err(Errno::InVal));
    // A detached row answers EINVAL at the begin (never a park).
    let mut t2 = 0u64;
    let mut detached = th::PthreadAttr::default();
    detached.detached = th::CREATE_DETACHED;
    w.state.pthread_create(&mut t2, &detached, routine, 0).unwrap();
    assert_eq!(w.state.pthread_join_begin(t2), Err(Errno::InVal));
    w.state.pthread_exit_state(t, 77);
    w.state.pthread_exit_state(t2, 0);
    let waited = w.state.planes_mut().thread.thread_wait(handles);
    assert_eq!(w.state.pthread_join_finish(t, waited), Err(Errno::Again));
    assert!(w.state.planes().mem.covers(t as usize));
    assert!(w.state.planes().mem.covers(t2 as usize));
    assert_eq!(w.state.planes().mem.reserved_spans().len(), 2);

    w.state.planes_mut().thread.die(t);
    w.state.planes_mut().thread.die(t2);
    assert_eq!(w.state.pthread_join(t), Ok(77));
    assert_eq!(w.state.pthread_join(t), Err(Errno::Srch));
    assert_eq!(w.state.pthread_detach(t2), Err(Errno::Srch));
    assert!(w.state.planes().mem.reserved_spans().is_empty());
    assert!(!w.state.planes().mem.covers(t as usize));
    assert!(!w.state.planes().mem.covers(t2 as usize));
}
