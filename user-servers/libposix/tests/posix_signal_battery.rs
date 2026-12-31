//! The signal battery — the v9 round's own words: the broker's
//! poll-point delivery (the `EAGAIN`→`EINTR` swap), the mask and
//! pending sets, `alarm`'s deadline, `pause`'s wait, the waitpid
//! registry with the `W*` encoding, `posix_spawn`'s whole request
//! (the file actions validated and carried), the canonical line
//! discipline through the console seam, the termios/ioctl gates, and
//! the level-0 conf row — every seam a fake twin, the same discipline
//! the full battery rides.

use mimoza_libposix::conf::{
    uname as conf_uname, getrlimit, pathconf, setrlimit, sysconf, Rlimit, Utsname,
    RLIMIT_AS, RLIMIT_NOFILE, RLIMIT_STACK, _PC_NAME_MAX, _PC_PATH_MAX, _PC_PIPE_BUF,
    _SC_OPEN_MAX, _SC_PAGE_SIZE, _SC_VERSION,
};
use mimoza_libposix::fnmatch::{
    fnmatch, FNM_CASEFOLD, FNM_NOMATCH, FNM_PATHNAME, FNM_PERIOD,
};
use mimoza_libposix::netsock::SockaddrIn;
use mimoza_libposix::signal::{SIG_SETMASK, 
    SigHandler, Sigaction, Sigset, SIGALRM, SIGCHLD, SIGHUP, SIGINT, SIGKILL, SIGPIPE,
    SIGUSR1, SIGUSR2,
};
use mimoza_libposix::stat::{Stat, Timespec};
use mimoza_libposix::task::{
    wexitstatus, wifexited, SpawnAction, SpawnRequest, WaitWord,
};
use mimoza_libposix::tty::{Termios, Winsize, TCSAFLUSH, TCSANOW};
use mimoza_libposix::vfs::{DirEntry, NodeStat, Vfs, VfsError, READDIR_END};
use mimoza_libposix::{
    Clock, Console, DevRegistry, Errno, FakeMem, MemPlane, NetPlane, O_RDONLY, O_RDWR, Planes,
    PollFd, POLLIN, Posix, Sleeper, StreamSession, TaskPlane, F_GETFL, F_SETFL, O_NONBLOCK,
};
use std::boxed::Box;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::string::String;
use std::sync::atomic::{AtomicI32, Ordering};
use std::vec::Vec;

// ---------------------------------------------------------------------------
// The fakes: a tree FS, a minimal dev registry, the recorder console
// over a shared pending buffer, a mutable clock, a time-advancing
// sleeper, the scripted task plane.
// ---------------------------------------------------------------------------

/// The tree FS (the full battery's own stand-in, minimal here).
struct TreeVfs;

impl Vfs for TreeVfs {
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        if path == "/" {
            Ok((1, NodeStat { kind: 1, size: 0, mtime_ms: 0, ino: 1 }))
        } else if path == "/log" {
            // The fdmap round's word: an `Open` action resolves in the
            // PARENT now — this one permissive row (the spawn test's
            // own), every other path keeps the refusal realpath pins.
            Ok((2, NodeStat { kind: 0, size: 8, mtime_ms: 0, ino: 2 }))
        } else {
            Err(VfsError::Fs(2)) // FS_E_NOT_FOUND
        }
    }
    fn openat(&mut self, _d: u64, p: &str) -> Result<(u64, NodeStat), VfsError> {
        self.open_abs(p)
    }
    fn walk(&mut self, _d: u64, _n: &str) -> Result<(u64, NodeStat), VfsError> {
        Err(VfsError::Fs(2))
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
        Err(VfsError::Fs(15))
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
        Ok(NodeStat { kind: 0, size: 8, mtime_ms: 0, ino: 1 })
    }
    fn readdir(&mut self, _h: u64, _c: u64) -> Result<(Vec<DirEntry>, u64), VfsError> {
        Ok((Vec::new(), READDIR_END))
    }
    fn readlink(&mut self, _h: u64) -> Result<String, VfsError> {
        Err(VfsError::Fs(13))
    }
}

/// The empty dev registry (no devices this battery needs).
struct EmptyDev;
impl DevRegistry for EmptyDev {
    fn enumerate(&mut self) -> Result<Vec<devabi::DevInfoRecord>, Errno> {
        Ok(Vec::new())
    }
    fn claim(&mut self, _id: u64) -> Result<u64, Errno> {
        Err(Errno::Io)
    }
    fn claim_class(&mut self, _c: u32) -> Result<u64, Errno> {
        Err(Errno::Io)
    }
}

/// The fake net: never a datagram.
#[derive(Default)]
struct DryNet;
impl NetPlane for DryNet {
    fn dial(&mut self, _s: u16, _d: [u8; 4], _p: u16) -> Result<u64, Errno> {
        Ok(1)
    }
    fn listen(&mut self, _p: u16) -> Result<u64, Errno> {
        Ok(1)
    }
    fn send(&mut self, _h: u64, _d: &[u8]) -> Result<usize, Errno> {
        Err(Errno::Again)
    }
    fn send_to(&mut self, _h: u64, _d: [u8; 4], _p: u16, _d2: &[u8]) -> Result<usize, Errno> {
        Err(Errno::Again)
    }
    fn recv(&mut self, _h: u64, _o: &mut [u8]) -> Result<(usize, [u8; 4], u16), Errno> {
        let _ = _o;
        Err(Errno::Again)
    }
    fn poll(&mut self, _h: u64) -> Result<bool, Errno> {
        Ok(false)
    }
    fn close(&mut self, _h: u64) -> Result<(), Errno> {
        Ok(())
    }
}

/// The recorder stream (the claimed-session fake).
struct RecStream;
impl StreamSession for RecStream {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        out.fill(0);
        Ok(0) // dry: the EAGAIN word
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<(), Errno> {
        Ok(())
    }
    fn capacity(&mut self) -> Result<u64, Errno> {
        Ok(64)
    }
}

/// The mutable clock (the alarm's own word — a test advances it).
#[derive(Clone)]
struct AdvClock {
    now: Rc<RefCell<u64>>,
}
impl Clock for AdvClock {
    fn now_ns(&self) -> Result<u64, Errno> {
        Ok(*self.now.borrow())
    }
}

/// The time-advancing sleeper: every sleep moves the clock (the
/// pause loop's own word — time passes when you sleep).
struct AdvSleeper {
    now: Rc<RefCell<u64>>,
    asked: Rc<RefCell<u64>>,
}
impl Sleeper for AdvSleeper {
    fn sleep_ms(&mut self, ms: u64) -> Result<(), Errno> {
        *self.asked.borrow_mut() += 1;
        *self.now.borrow_mut() += ms * 1_000_000;
        Ok(())
    }
    /// Ends early, as a kernel sleep may.
    fn wait_ns(&mut self, ns: u64) -> Result<bool, Errno> {
        *self.asked.borrow_mut() += 1;
        *self.now.borrow_mut() += ns - ns / 4;
        Ok(false)
    }
}

/// The scripted task plane: the last spawn request recorded, the
/// children's deaths armed by the test.
#[derive(Default)]
struct RecTask {
    spawned: Vec<u64>,
    dead: BTreeMap<u64, i32>,
    last_request: Option<SpawnRequest>,
    /// Signals of other processes, not noticed yet.
    door: Rc<RefCell<Vec<u64>>>,
}

impl RecTask {
    /// The battery's own death word (the fake's ledger — `wait` reads
    /// it back the way the real plane's zombie row does).
    fn die(&mut self, pid: u64, status: i32) {
        self.dead.insert(pid, status);
    }
}
impl TaskPlane for RecTask {
    fn pid(&self) -> u64 {
        4242
    }
    fn spawn(&mut self, req: &SpawnRequest) -> Result<u64, Errno> {
        let pid = 100 + self.spawned.len() as u64;
        self.spawned.push(pid);
        self.last_request = Some(SpawnRequest {
            module: req.module.clone(),
            argv: req.argv.clone(),
            envp: req.envp.clone(),
            actions: req.actions.clone(),
            fd_map: req.fd_map.clone(),
            cwd: req.cwd.clone(),
            signals: req.signals,
            image: req.image,
            group: req.group,
        });
        Ok(pid)
    }
    fn respawn(&mut self, _pid: u64, _req: &SpawnRequest) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }
    fn wait(&mut self, pid: u64) -> Result<Option<WaitWord>, Errno> {
        if let Some(&s) = self.dead.get(&pid) {
            return Ok(Some(WaitWord { pid, status: s }));
        }
        if pid == 0 {
            for (p, s) in &self.dead {
                if self.spawned.contains(p) {
                    return Ok(Some(WaitWord { pid: *p, status: *s }));
                }
            }
        }
        Ok(None)
    }
    fn kill(&mut self, pid: u64) -> Result<(), Errno> {
        if self.spawned.contains(&pid) {
            self.dead.insert(pid, 9);
            Ok(())
        } else {
            Err(Errno::Perm)
        }
    }
    fn exit(&self, _status: i32) -> ! {
        unreachable!("the battery never arms a default-terminative delivery")
    }
    fn drain_signals(&mut self, land: &mut dyn FnMut(u64)) {
        self.door.borrow_mut().drain(..).for_each(land);
    }
}

/// The fake planes bundle (the battery's own composition root —
/// the memory plane's fake rides along, unused by the signal words).
struct SigPlanes {
    dev: EmptyDev,
    net: DryNet,
    clock: AdvClock,
    sleeper: AdvSleeper,
    task: RecTask,
    #[allow(dead_code)]
    stream: RecStream,
    mem: FakeMem,
    thread: mimoza_libposix::thread::FakeThread,
}

impl Planes for SigPlanes {
    fn dev(&mut self) -> &mut dyn DevRegistry {
        &mut self.dev
    }
    fn stream(&mut self, _cap: u64) -> Result<Box<dyn StreamSession>, Errno> {
        Ok(Box::new(RecStream))
    }
    fn clock(&mut self) -> &mut dyn Clock {
        &mut self.clock
    }
    fn sleeper(&mut self) -> &mut dyn Sleeper {
        &mut self.sleeper
    }
    fn net(&mut self) -> Option<&mut dyn NetPlane> {
        Some(&mut self.net)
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

/// The recorder console: the shared pending buffer in, the shared
/// capture out (the termios tests read both).
struct RecConsole {
    pending: Rc<RefCell<Vec<u8>>>,
    out: Rc<RefCell<Vec<u8>>>,
    door: Rc<RefCell<Vec<u64>>>,
    hangs_up: Rc<Cell<bool>>,
}
impl Console for RecConsole {
    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        self.out.borrow_mut().extend_from_slice(data);
        Ok(data.len())
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut p = self.pending.borrow_mut();
        let n = p.len().min(buf.len());
        buf[..n].copy_from_slice(&p[..n]);
        p.drain(..n);
        if n == 0 {
            Err(Errno::Again)
        } else {
            Ok(n)
        }
    }
    fn is_tty(&self) -> bool {
        true
    }
    /// Hangs up at the very moment it is asked, its `SIGHUP` first.
    fn hung_up(&mut self) -> bool {
        if self.hangs_up.get() {
            self.door.borrow_mut().push(SIGHUP as u64);
        }
        self.hangs_up.get()
    }
}

/// The battery's birth: the clock cell, the console captures, the
/// POSIX whole.
struct Rig {
    p: Posix<TreeVfs, RecConsole, SigPlanes>,
    now: Rc<RefCell<u64>>,
    asked: Rc<RefCell<u64>>,
    pending: Rc<RefCell<Vec<u8>>>,
    out: Rc<RefCell<Vec<u8>>>,
    hangs_up: Rc<Cell<bool>>,
    /// Held for the test's lifetime: the handlers write one shared
    /// `CAUGHT`, so the battery's tests must not interleave.
    _serial: std::sync::MutexGuard<'static, ()>,
}

/// Serializes the battery (see `Rig::_serial`).
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Rig {
    /// The fake task plane's death word (the battery's private seam,
    /// the planes accessor's own reach).
    fn task_die(&mut self, pid: u64, status: i32) {
        self.p.planes_mut().task.die(pid, status);
    }

    /// The fake's last spawn request (the record word).
    fn last_request(&self) -> Option<SpawnRequest> {
        self.p.planes().task.last_request.clone()
    }
}

fn rig() -> Rig {
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let now = Rc::new(RefCell::new(1_000_000_000u64));
    let asked = Rc::new(RefCell::new(0u64));
    let pending = Rc::new(RefCell::new(Vec::new()));
    let out = Rc::new(RefCell::new(Vec::new()));
    let task = RecTask::default();
    let (door, hangs_up) = (Rc::clone(&task.door), Rc::new(Cell::new(false)));
    let planes = SigPlanes {
        dev: EmptyDev,
        net: DryNet,
        clock: AdvClock { now: Rc::clone(&now) },
        sleeper: AdvSleeper { now: Rc::clone(&now), asked: Rc::clone(&asked) },
        task,
        stream: RecStream,
        mem: FakeMem::new(64),
        thread: mimoza_libposix::thread::FakeThread::new(),
    };
    let console = RecConsole {
        pending: Rc::clone(&pending),
        out: Rc::clone(&out),
        door,
        hangs_up: Rc::clone(&hangs_up),
    };
    let p = Posix::with_cwd_and_planes(TreeVfs, console, planes, "/");
    Rig { p, now, asked, pending, out, hangs_up, _serial: serial }
}

/// The handler's own counter (the C contract's shape).
static CAUGHT: AtomicI32 = AtomicI32::new(-1);
extern "C" fn mark(sig: i32) {
    CAUGHT.store(sig, Ordering::Relaxed);
}

fn catch() -> Sigaction {
    Sigaction { handler: SigHandler::Catch(mark), mask: Sigset::empty(), flags: 0 }
}

// ---------------------------------------------------------------------------
// The words
// ---------------------------------------------------------------------------

/// The broker's words through the api: the action row, the enqueue,
/// the delivery at the poll point.
#[test]
fn the_signal_round_trips_the_broker() {
    let mut r = rig();
    CAUGHT.store(0, Ordering::Relaxed);
    // The action row: query, install, the old word home.
    let old = r.p.sigaction(SIGUSR1, Some(catch())).unwrap();
    assert_eq!(old.handler, SigHandler::Default);
    assert_eq!(r.p.sigaction(SIGUSR1, None).unwrap().handler, SigHandler::Catch(mark));
    // The untouchable pair refuses.
    assert_eq!(r.p.sigaction(SIGKILL, Some(catch())), Err(Errno::InVal));
    // kill(self): the handler does NOT run yet (delivery waits for
    // a poll point).
    r.p.kill(4242, SIGUSR1).unwrap();
    assert_eq!(CAUGHT.load(Ordering::Relaxed), 0);
    // The poll point: the explicit pump runs it.
    assert!(r.p.sigpoll());
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGUSR1);
    assert!(!r.p.sigpoll()); // calm now
    // raise(2): the self-signal word. The 2026-12-06 fix: USR2's
    // handler must be armed BEFORE the raise — USR2's default action
    // terminates (POSIX's own row), and the battery's fake `exit`
    // is the never-armed unreachable.
    r.p.sigaction(SIGUSR2, Some(catch())).unwrap();
    r.p.raise(SIGUSR2).unwrap();
    assert!(r.p.sigpoll());
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGUSR2);
    // Job control (process model Г): a stop to itself is taken, and the
    // continue right behind it discards it before any border stops.
    assert_eq!(r.p.kill(4242, 19), Ok(()));
    assert_eq!(r.p.kill(4242, 18), Ok(()));
    // The range words.
    assert_eq!(r.p.kill(4242, 0), Ok(())); // the probe
    assert_eq!(r.p.kill(4242, 32), Err(Errno::InVal));
    assert_eq!(r.p.kill(-1, SIGUSR1), Err(Errno::Srch)); // groups: no manager here
}

/// The EINTR swap: the dry console's `EAGAIN` becomes `EINTR` when a
/// catch handler ran at the poll point — and only then.
#[test]
fn eintr_swaps_the_dry_console() {
    let mut r = rig();
    let mut buf = [0u8; 8];
    // No handler, dry console: the plain EAGAIN word (v8's own).
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Again));
    // Arm, kill self, read again: the handler ran at the border.
    r.p.sigaction(SIGUSR1, Some(catch())).unwrap();
    r.p.kill(4242, SIGUSR1).unwrap();
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Intr));
    // The same word on the dry socket lane (dialed first — a lazy
    // slot's word is ENOTCONN, the netsock module's own).
    let s = r.p.socket(2, 2, 0).unwrap();
    let dst = SockaddrIn::new([10, 0, 0, 1], 53);
    r.p.connect(s, &dst).unwrap();
    r.p.kill(4242, SIGUSR1).unwrap();
    assert_eq!(r.p.recv_from(s, &mut buf, None), Err(Errno::Intr));
    // And on the empty pipe.
    let (pr, _pw) = r.p.pipe().unwrap();
    r.p.kill(4242, SIGUSR1).unwrap();
    assert_eq!(r.p.read(pr, &mut buf), Err(Errno::Intr));
}

/// A terminal sends `SIGHUP` before it ends the input: the read that
/// finds the end delivers it, also when both came after the call began.
#[test]
fn a_hangup_comes_before_the_end_of_input() {
    let mut r = rig();
    r.p.sigaction(SIGHUP, Some(catch())).unwrap();
    CAUGHT.store(0, Ordering::Relaxed);
    r.hangs_up.set(true);
    assert_eq!(r.p.read(0, &mut [0u8; 8]), Ok(0));
    assert!(mimoza_libposix::api::blocking::deliver(&mut r.p));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGHUP);
}

/// The mask words: a blocked signal stays pending (sigpending names
/// it), the unblock lets it through at the next border.
#[test]
fn blocked_signals_wait() {
    let mut r = rig();
    CAUGHT.store(0, Ordering::Relaxed);
    r.p.sigaction(SIGUSR1, Some(catch())).unwrap();
    let block = Sigset::from_bits(1 << (SIGUSR1 - 1));
    let mut old = Sigset::empty();
    r.p.sigprocmask(0, Some(&block), Some(&mut old)).unwrap(); // SIG_BLOCK
    assert_eq!(old, Sigset::empty());
    r.p.kill(4242, SIGUSR1).unwrap();
    assert!(r.p.sigpending().has(SIGUSR1));
    // The border: blocked, not delivered — the plain EAGAIN.
    let mut buf = [0u8; 8];
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Again));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), 0);
    // Unblocked: the next call answers EINTR, and its border delivers
    // (B.4 4b: the C surface runs `blocking::deliver` as a call ends).
    r.p.sigprocmask(1, Some(&block), None).unwrap(); // SIG_UNBLOCK
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Intr));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), 0, "noticed, not yet delivered");
    assert!(mimoza_libposix::api::blocking::deliver(&mut r.p));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGUSR1);
}

/// `alarm`: the deadline fires at the poll point; the previous
/// remaining seconds come home; `alarm(0)` cancels.
#[test]
fn alarm_fires_at_the_poll_point() {
    let mut r = rig();
    CAUGHT.store(0, Ordering::Relaxed);
    r.p.sigaction(SIGALRM, Some(catch())).unwrap();
    assert_eq!(r.p.alarm(2), 0);
    // The previous word: 2 seconds left (the clock has not moved).
    assert_eq!(r.p.alarm(2), 2);
    // Time passes; the deadline comes due.
    *r.now.borrow_mut() += 3_000_000_000;
    let mut buf = [0u8; 8];
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Intr));
    assert!(mimoza_libposix::api::blocking::deliver(&mut r.p)); // the border
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGALRM);
    // The cancel word.
    r.p.alarm(5);
    assert_eq!(r.p.alarm(0), 5);
    *r.now.borrow_mut() += 10_000_000_000;
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Again)); // calm
}

/// `pause`: the poll-point wait — a raised signal answers `EINTR`,
/// and the alarm's deadline ends it through the advancing sleeper.
#[test]
fn pause_answers_eintr() {
    let mut r = rig();
    CAUGHT.store(0, Ordering::Relaxed);
    // A pre-raised signal: the first border ends the pause.
    r.p.sigaction(SIGUSR1, Some(catch())).unwrap();
    r.p.kill(4242, SIGUSR1).unwrap();
    assert_eq!(r.p.pause(), Err(Errno::Intr));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGUSR1);
    // The alarm's deadline: the sleeper advances the clock, the
    // deadline comes due inside the loop.
    r.p.sigaction(SIGALRM, Some(catch())).unwrap();
    r.p.alarm(1);
    assert_eq!(r.p.pause(), Err(Errno::Intr));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGALRM);
    // The sleeps go to the alarm, not in small steps.
    assert!(*r.asked.borrow() <= 20);
}

/// `sigsuspend`: a signal held back until now ends the wait at once, and
/// is held back again after it; one that `sigsuspend` holds itself waits.
#[test]
fn sigsuspend_lets_in_what_was_held_back() {
    let mut r = rig();
    CAUGHT.store(0, Ordering::Relaxed);
    r.p.sigaction(SIGUSR1, Some(catch())).unwrap();
    r.p.sigaction(SIGALRM, Some(catch())).unwrap();
    let mut held = Sigset::empty();
    held.add(SIGUSR1);
    r.p.sigprocmask(SIG_SETMASK, Some(&held), None).unwrap();
    r.p.kill(4242, SIGUSR1).unwrap();
    assert_eq!(CAUGHT.load(Ordering::Relaxed), 0);
    assert_eq!(r.p.sigsuspend(Sigset::empty()), Err(Errno::Intr));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGUSR1);
    let mut now = Sigset::empty();
    r.p.sigprocmask(SIG_SETMASK, None, Some(&mut now)).unwrap();
    assert_eq!(now, held);
    r.p.kill(4242, SIGUSR1).unwrap();
    r.p.alarm(1);
    assert_eq!(r.p.sigsuspend(held), Err(Errno::Intr));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGALRM);
}

/// A signal ends `nanosleep` early, and it says so: `EINTR` and the time
/// left. One nobody catches does not.
#[test]
fn nanosleep_tells_the_time_left() {
    let mut r = rig();
    let five = Timespec { tv_sec: 5, tv_nsec: 0 };
    let mut rem = Timespec { tv_sec: 9, tv_nsec: 9 };
    r.p.sigaction(SIGALRM, Some(catch())).unwrap();
    r.p.alarm(2);
    assert_eq!(r.p.nanosleep(&five, Some(&mut rem)), Err(Errno::Intr));
    assert_eq!((rem.tv_sec, rem.tv_nsec), (3, 0));
    let before = *r.now.borrow();
    r.p.nanosleep(&five, None).unwrap();
    assert_eq!(*r.now.borrow() - before, 5_000_000_000);
    let bad = Timespec { tv_sec: 0, tv_nsec: 1_000_000_000 };
    assert_eq!(r.p.nanosleep(&bad, None), Err(Errno::InVal));
}

/// Every wait ends by a caught signal: a pipe's reader and its writer, a
/// child's parent, `poll`.
#[test]
fn a_signal_ends_every_wait() {
    let mut r = rig();
    r.p.sigaction(SIGALRM, Some(catch())).unwrap();
    let (pr, pw) = r.p.pipe().unwrap();
    let mut buf = [0u8; 8];
    r.p.alarm(1);
    assert_eq!(r.p.block_on(pr, |p| p.read(pr, &mut buf)), Err(Errno::Intr));
    while r.p.write(pw, &[0; 512]).is_ok() {}
    r.p.alarm(1);
    assert_eq!(r.p.block_on(pw, |p| p.write(pw, b"x")), Err(Errno::Intr));
    let kid = r.p.spawn("prog", &vec![]).unwrap();
    r.p.alarm(1);
    assert_eq!(r.p.waitpid(kid, false), Err(Errno::Intr));
    let (empty, _keep) = r.p.pipe().unwrap();
    let mut rows = [PollFd { fd: empty, events: POLLIN, revents: 0 }];
    r.p.alarm(1);
    assert_eq!(r.p.poll_wait(&mut rows, -1), Err(Errno::Intr));
}

/// An empty pipe of this process is not polled: only a handler or
/// another thread can fill it, and both wake the wait.
#[test]
fn an_empty_pipe_is_not_polled() {
    let mut r = rig();
    r.p.sigaction(SIGALRM, Some(catch())).unwrap();
    let (pr, _pw) = r.p.pipe().unwrap();
    let mut buf = [0u8; 8];
    let before = *r.asked.borrow();
    r.p.alarm(3);
    assert_eq!(r.p.block_on(pr, |p| p.read(pr, &mut buf)), Err(Errno::Intr));
    // The fake sleeper ends each sleep early; polling would take ~1500.
    assert!(*r.asked.borrow() - before <= 40, "{} sleeps", *r.asked.borrow() - before);
}

/// `poll`'s timeout, and `O_NONBLOCK`, which never waits.
#[test]
fn a_wait_ends_by_its_deadline() {
    let mut r = rig();
    let (pr, pw) = r.p.pipe().unwrap();
    let mut rows = [PollFd { fd: pr, events: POLLIN, revents: 0 }];
    let before = *r.now.borrow();
    assert_eq!(r.p.poll_wait(&mut rows, 0), Ok(0));
    assert_eq!(*r.now.borrow(), before);
    assert_eq!(r.p.poll_wait(&mut rows, 50), Ok(0));
    assert_eq!(*r.now.borrow() - before, 50_000_000);
    assert_eq!(r.p.poll_wait(&mut [], 50), Ok(0));
    r.p.write(pw, b"x").unwrap();
    assert_eq!(r.p.poll_wait(&mut rows, -1), Ok(1));
    let mut buf = [0u8; 8];
    r.p.read(pr, &mut buf).unwrap();
    r.p.fcntl(pr, F_SETFL, O_NONBLOCK).unwrap();
    let before = *r.now.borrow();
    assert_eq!(r.p.block_on(pr, |p| p.read(pr, &mut buf)), Err(Errno::Again));
    assert_eq!(*r.now.borrow(), before);
}

/// `SA_RESTART`: the call goes on after the handler.
#[test]
fn a_restarting_handler_does_not_end_the_wait() {
    use mimoza_libposix::{signal::SA_RESTART, wait::OnSignal};
    let mut r = rig();
    let restart = Sigaction { flags: SA_RESTART, ..catch() };
    r.p.sigaction(SIGALRM, Some(restart)).unwrap();
    CAUGHT.store(0, Ordering::Relaxed);
    r.p.alarm(1);
    let ready_at = *r.now.borrow() + 3_000_000_000;
    let now = Rc::clone(&r.now);
    let got = r.p.block(None, OnSignal::Restart, |_, _| {
        if *now.borrow() < ready_at { Err(Errno::Again) } else { Ok(7) }
    });
    assert_eq!(got, Ok(Some(7)));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGALRM);
}

/// The waitpid-lite registry: `ECHILD` for a stranger, the `W*`
/// encoding on the reap, the SIGCHLD enqueue.
#[test]
fn waitpid_lite_registry() {
    let mut r = rig();
    let kid = r.p.spawn("demo", &[String::from("-v")]).unwrap();
    assert_eq!(r.p.spawn("demo", &[]).unwrap(), kid + 1);
    // A stranger: ECHILD.
    assert_eq!(r.p.waitpid(777, true), Err(Errno::Child));
    assert_eq!(r.p.waitpid(kid, true).unwrap(), None);
    // The child dies with 3: the reap encodes it.
    r.task_die(kid, 3);
    let w = r.p.waitpid(kid, true).unwrap().unwrap();
    assert_eq!(w.pid, kid);
    assert!(wifexited(w.status));
    assert_eq!(wexitstatus(w.status), 3);
    // The SIGCHLD came off the reap.
    assert!(r.p.sigpending().has(SIGCHLD));
    // A reaped child is gone: the second wait is ECHILD.
    assert_eq!(r.p.waitpid(kid, true), Err(Errno::Child));
}

/// `posix_spawn`: the whole request reaches the task plane (module,
/// argv, envp, the file actions in order), the Dup validation owns
/// `EBADF`, and the kill routing names every refusal.
#[test]
fn posix_spawn_carries_the_whole_request() {
    let mut r = rig();
    let log = r.p.open("/log", O_RDWR).unwrap();
    let argv = vec![String::from("tool"), String::from("--flag")];
    let envp = vec![String::from("HOME=/")];
    let actions = vec![
        SpawnAction::Dup { fd: log, new: 1 },
        SpawnAction::Open { fd: 3, path: String::from("/log"), flags: O_RDWR, mode: 0o666 },
        SpawnAction::Close { fd: 9 },
    ];
    let kid = r.p.posix_spawn("mod-id", &argv, &envp, &actions).unwrap();
    // The fake's record: the whole request, word for word.
    let req = r.last_request().unwrap();
    assert_eq!(req.module, "mod-id");
    assert_eq!(req.argv, argv);
    assert_eq!(req.envp, envp);
    assert_eq!(req.actions, actions);
    // The Dup validation: a closed fd is EBADF.
    assert_eq!(
        r.p.posix_spawn("x", &[], &[], &[SpawnAction::Dup { fd: 99, new: 5 }]),
        Err(Errno::BadF)
    );
    // The kill routing over the registry.
    assert_eq!(r.p.kill(kid as i64, 0), Ok(())); // the probe
    assert_eq!(r.p.kill(12345, 0), Err(Errno::Srch));
    assert_eq!(r.p.kill(12345, 15), Err(Errno::Srch));
    assert_eq!(r.p.kill(kid as i64, 15), Err(Errno::NoSys)); // the gap
    assert_eq!(r.p.kill(kid as i64, 9), Ok(())); // TASK_KILL's word
}

/// The canonical console: the line editor's words end-to-end through
/// the console seam (echo, the line end, erase, the EOF marker, ISIG).
#[test]
fn the_canonical_console_through_the_seam() {
    let mut r = rig();
    let mut buf = [0u8; 16];
    // The born row: raw — the v8 word rides whole.
    r.pending.borrow_mut().extend_from_slice(b"input");
    assert_eq!(r.p.read(0, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"input");
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Again));
    // The cooked row: ICANON|ECHO|ISIG armed through tcsetattr.
    r.p.tcsetattr(0, TCSANOW, Termios::cooked()).unwrap();
    // Typing: the echo comes back, nothing deliverable yet.
    r.pending.borrow_mut().extend_from_slice(b"hi");
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Again));
    assert_eq!(r.out.borrow().as_slice(), b"hi");
    // The line end: deliverable, the echo's newline rides ONLCR.
    r.pending.borrow_mut().extend_from_slice(b"\n");
    assert_eq!(r.p.read(0, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"hi\n");
    assert_eq!(r.out.borrow().as_slice(), b"hi\r\n");
    // Erase: the backspace triple, the char gone.
    r.pending.borrow_mut().extend_from_slice(b"ab\x7f");
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Again));
    r.pending.borrow_mut().extend_from_slice(b"c\n");
    assert_eq!(r.p.read(0, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"ac\n");
    // The EOF marker: ^D delivers the pending line; a second ^D is
    // the honest EOF (0, once); then EAGAIN again.
    r.pending.borrow_mut().extend_from_slice(b"par");
    r.pending.borrow_mut().extend_from_slice(b"\x04");
    assert_eq!(r.p.read(0, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"par");
    r.pending.borrow_mut().extend_from_slice(b"\x04");
    assert_eq!(r.p.read(0, &mut buf).unwrap(), 0); // EOF
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Again));
    // ISIG: ^C enqueues SIGINT, the read answers EINTR (the classic
    // interrupt, the whole point) and the handler runs at its border.
    r.p.sigaction(SIGINT, Some(catch())).unwrap();
    CAUGHT.store(0, Ordering::Relaxed);
    r.pending.borrow_mut().extend_from_slice(b"\x03");
    assert_eq!(r.p.read(0, &mut buf), Err(Errno::Intr));
    assert!(mimoza_libposix::api::blocking::deliver(&mut r.p));
    assert_eq!(CAUGHT.load(Ordering::Relaxed), SIGINT);
    // TCSAFLUSH: the pending line drops (the next line rides alone).
    r.pending.borrow_mut().extend_from_slice(b"junk");
    r.p.read(0, &mut buf).unwrap_or(0); // feed the editor (EAGAIN)
    r.p.tcsetattr(0, TCSAFLUSH, Termios::cooked()).unwrap();
    r.pending.borrow_mut().extend_from_slice(b"\n");
    assert_eq!(r.p.read(0, &mut buf).unwrap(), 1); // the empty line
    assert_eq!(&buf[..1], b"\n");
    // poll: a whole line is readable wherever it waits (typed and not
    // yet fetched, or left by a short read), an unfinished one is not.
    let cfd = r.p.open("/dev/console", O_RDWR).unwrap();
    let mut rows = [PollFd { fd: cfd, events: POLLIN, revents: 0 }];
    assert_eq!(r.p.poll(&mut rows).unwrap(), 0); // nothing anywhere
    r.pending.borrow_mut().extend_from_slice(b"ab\ncd");
    assert_eq!(r.p.poll(&mut rows).unwrap(), 1);
    assert_eq!(r.p.read(cfd, &mut buf[..4]).unwrap(), 3); // "ab\n"
    assert_eq!(&buf[..3], b"ab\n");
    assert_eq!(r.p.poll(&mut rows).unwrap(), 0); // "cd" still cooking
    r.pending.borrow_mut().extend_from_slice(b"\n");
    assert_eq!(r.p.poll(&mut rows).unwrap(), 1);
    assert_eq!(r.p.read(cfd, &mut buf).unwrap(), 3); // "cd\n"
    assert_eq!(&buf[..3], b"cd\n");
}

/// Raw mode: `poll` says what a read would find, and a handler that ran
/// on a typed ^C interrupts the wait.
#[test]
fn poll_on_a_raw_terminal_is_honest() {
    let mut r = rig();
    r.p.tcsetattr(0, TCSANOW, Termios::raw()).unwrap();
    let mut rows = [PollFd { fd: 0, events: POLLIN, revents: 0 }];
    assert_eq!(r.p.poll(&mut rows).unwrap(), 0);
    r.pending.borrow_mut().extend_from_slice(b"x");
    assert_eq!(r.p.poll(&mut rows).unwrap(), 1);
    let mut buf = [0u8; 4];
    assert_eq!(r.p.read(0, &mut buf).unwrap(), 1);
    r.p.tcsetattr(0, TCSANOW, Termios::cooked()).unwrap();
    r.p.sigaction(SIGINT, Some(catch())).unwrap();
    r.pending.borrow_mut().extend_from_slice(b"\x03");
    assert_eq!(r.p.poll(&mut rows), Err(Errno::Intr));
}

/// Stdio descriptors are open files: they keep their flags, and only
/// the copies of one share them.
#[test]
fn stdio_keeps_its_flags() {
    let mut r = rig();
    assert_eq!(r.p.fcntl(0, F_GETFL, 0).unwrap(), O_RDWR);
    let copy = r.p.dup(0).unwrap();
    r.p.fcntl(0, F_SETFL, O_NONBLOCK).unwrap();
    assert_eq!(r.p.fcntl(copy, F_GETFL, 0).unwrap(), O_RDWR | O_NONBLOCK);
    assert_eq!(r.p.fcntl(1, F_GETFL, 0).unwrap(), O_RDWR);
}

/// The termios gates: a non-tty fd refuses ENOTTY, the winsize stub
/// answers the ioctl word.
#[test]
fn termios_gates_and_the_winsize() {
    let mut r = rig();
    let f = r.p.open("/", O_RDONLY).unwrap();
    assert_eq!(r.p.tcgetattr(f), Err(Errno::NoTTY));
    assert_eq!(r.p.tcsetattr(0, TCSANOW, Termios::raw()), Ok(()));
    assert_eq!(r.p.tcsetattr(0, 3, Termios::raw()), Err(Errno::InVal));
    let t = r.p.tcgetattr(0).unwrap();
    assert_eq!(t.c_lflag, 0); // the raw born row
    let mut w = Winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    r.p.ioctl_winsize(0, &mut w).unwrap();
    assert_eq!((w.ws_row, w.ws_col), (24, 80));
    assert_eq!(r.p.ioctl_winsize(f, &mut w), Err(Errno::NoTTY));
}

/// The conf row: sysconf/pathconf/fpathconf, uname, the rlimits.
#[test]
fn the_conf_row() {
    let mut r = rig();
    assert_eq!(r.p.sysconf(_SC_OPEN_MAX).unwrap(), mimoza_libposix::FD_MAX as i64);
    assert_eq!(r.p.sysconf(_SC_PAGE_SIZE).unwrap(), 4096);
    assert_eq!(r.p.sysconf(_SC_VERSION).unwrap(), 200809);
    assert_eq!(r.p.sysconf(999), Err(Errno::InVal));
    assert_eq!(r.p.pathconf(_PC_NAME_MAX).unwrap(), 255);
    assert_eq!(r.p.pathconf(_PC_PATH_MAX).unwrap(), 4096);
    // fpathconf: the pipe's own budget, a stranger's -1.
    let (pr, pw) = r.p.pipe().unwrap();
    assert_eq!(r.p.fpathconf(pr, _PC_PIPE_BUF).unwrap(), 4096);
    assert_eq!(r.p.fpathconf(pw, _PC_PIPE_BUF).unwrap(), 4096);
    let f = r.p.open("/", O_RDONLY).unwrap();
    assert_eq!(r.p.fpathconf(f, _PC_PIPE_BUF).unwrap(), -1);
    assert_eq!(r.p.fpathconf(99, _PC_PATH_MAX), Err(Errno::BadF));
    // uname.
    let mut u = Utsname::zeroed();
    r.p.uname(&mut u);
    assert_eq!(&u.sysname[..5], b"nomad");
    assert_eq!(&u.machine[..6], b"x86_64");
    // rlimits.
    let mut lim = Rlimit { rlim_cur: 0, rlim_max: 0 };
    r.p.getrlimit(RLIMIT_NOFILE, &mut lim).unwrap();
    assert_eq!(lim.rlim_cur, mimoza_libposix::FD_MAX as u64);
    r.p.getrlimit(RLIMIT_AS, &mut lim).unwrap();
    assert_eq!(lim.rlim_cur, u64::MAX);
    // NOFILE: the hard wall never rises (EPERM), soft above hard is
    // EINVAL, a lowering holds.
    assert_eq!(r.p.setrlimit(RLIMIT_NOFILE, &lim), Err(Errno::Perm));
    assert_eq!(r.p.setrlimit(RLIMIT_NOFILE, &Rlimit { rlim_cur: 64, rlim_max: 32 }), Err(Errno::InVal));
    r.p.setrlimit(RLIMIT_NOFILE, &Rlimit { rlim_cur: 64, rlim_max: 512 }).unwrap();
    r.p.getrlimit(RLIMIT_NOFILE, &mut lim).unwrap();
    assert_eq!((lim.rlim_cur, lim.rlim_max), (64, 512));
    // The pure fnmatch word.
    assert!(fnmatch("*.rs", "lib.rs", 0));
    assert!(!fnmatch("*.rs", "lib.c", 0));
    assert!(fnmatch("a*", "a/b", 0));
    assert!(!fnmatch("a*", "a/b", FNM_PATHNAME));
    assert!(!fnmatch("*c", ".c", FNM_PERIOD));
    assert!(fnmatch("[A-Z]", "m", FNM_CASEFOLD));
    assert_eq!(FNM_NOMATCH, 1);
    // realpath: the resolved word, the refusals.
    let mut buf = [0u8; 64];
    assert_eq!(r.p.realpath("/", &mut buf).unwrap(), 1);
    assert_eq!(&buf[..1], b"/");
    assert_eq!(r.p.realpath("/proc/self", &mut buf).unwrap(), 10);
    assert_eq!(&buf[..10], b"/proc/self");
    assert_eq!(r.p.realpath("/nope", &mut buf), Err(Errno::NoEnt));
    let mut tiny = [0u8; 4];
    assert_eq!(r.p.realpath("/proc/self", &mut tiny), Err(Errno::Range));
    // The module-level conf words (the stateless half).
    assert_eq!(sysconf(_SC_OPEN_MAX).unwrap(), mimoza_libposix::FD_MAX as i64);
    assert_eq!(pathconf(_PC_NAME_MAX).unwrap(), 255);
    let mut lim2 = Rlimit { rlim_cur: 0, rlim_max: 0 };
    getrlimit(RLIMIT_STACK, &mut lim2).unwrap();
    assert_eq!(lim2.rlim_cur, u64::MAX);
    assert!(setrlimit(RLIMIT_AS, &lim2).is_ok());
    let mut u2 = Utsname::zeroed();
    conf_uname(&mut u2);
    assert_eq!(&u2.release[..3], b"2.0");
    let _ = (RLIMIT_NOFILE, RLIMIT_STACK);
}

/// The poll-point clock words keep their v8 shapes (no handler: no
/// EINTR surprises on the standing words).
#[test]
fn the_clock_words_stay_the_v8_shapes() {
    let mut r = rig();
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    r.p.clock_gettime(1, &mut ts).unwrap();
    assert_eq!(ts.tv_sec, 1);
    // nanosleep without a handler: the plain word.
    r.p.nanosleep(&Timespec { tv_sec: 0, tv_nsec: 1_000_000 }, None)
        .unwrap();
    assert!(*r.asked.borrow() >= 1);
    // The fstat row still answers (the router untouched).
    let mut st = Stat::zeroed();
    r.p.fstat(1, &mut st).unwrap();
}

/// SIGPIPE is never GENERATED (the documented discipline): the
/// broken-pipe write answers EPIPE, nothing is enqueued.
#[test]
fn sigpipe_is_never_generated() {
    let mut r = rig();
    let (pr, pw) = r.p.pipe().unwrap();
    r.p.close(pr).unwrap();
    assert_eq!(r.p.write(pw, b"x"), Err(Errno::Pipe));
    assert!(!r.p.sigpending().has(SIGPIPE));
    r.p.close(pw).unwrap();
}

/// The state's owner for [`a_wait_sleeps_through_its_owner`]: it sleeps
/// on its own, as the C surface's owner does with the lock let go.
struct Owner<'a> {
    p: &'a mut Posix<TreeVfs, RecConsole, SigPlanes>,
    now: Rc<RefCell<u64>>,
    parks: u32,
}

impl mimoza_libposix::api::Held<TreeVfs, RecConsole, SigPlanes> for Owner<'_> {
    fn posix(&mut self) -> &mut Posix<TreeVfs, RecConsole, SigPlanes> {
        self.p
    }
    fn park(&mut self, ns: u64) -> Result<bool, Errno> {
        self.parks += 1;
        *self.now.borrow_mut() += ns;
        Ok(false)
    }
}

/// ROADMAP B.4 4a: a wait sleeps through its owner's `park` (there the
/// C surface lets the state's lock go), never through the plane's
/// sleeper behind the owner's back; a signal still ends it.
#[test]
fn a_wait_sleeps_through_its_owner() {
    use mimoza_libposix::api::blocking;
    let mut r = rig();
    let now = Rc::clone(&r.now);
    let five = Timespec { tv_sec: 5, tv_nsec: 0 };
    let before = *r.now.borrow();
    let mut owner = Owner { p: &mut r.p, now: Rc::clone(&now), parks: 0 };
    blocking::nanosleep(&mut owner, &five, None).unwrap();
    assert!(owner.parks > 0);
    assert_eq!(*now.borrow() - before, 5_000_000_000);
    owner.p.sigaction(SIGALRM, Some(catch())).unwrap();
    owner.p.alarm(2);
    let mut rem = Timespec { tv_sec: 9, tv_nsec: 9 };
    assert_eq!(blocking::nanosleep(&mut owner, &five, Some(&mut rem)), Err(Errno::Intr));
    assert_eq!((rem.tv_sec, rem.tv_nsec), (3, 0));
    assert_eq!(*r.asked.borrow(), 0, "the plane's sleeper was never used");
}
