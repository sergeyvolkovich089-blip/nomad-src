//! The spawn battery (was the fork battery until 2026-12-12, when the
//! fork relay left: `fork()` answers `ENOSYS` — no address-space clone
//! exists, and a restart from `argv[0]` is not a fork). What stays is
//! the process plane every POSIX box needs: the pid discipline (the
//! spawn answers the capability-slot index words — unique, dense,
//! never 0), the compiled fd map (every inherited Fs handle DUP'd, the
//! CLOEXEC rows skipped, the in-process pipes skipped), the alias
//! ledger's reap, the execve respawn relay (the exec'd image keeps the
//! ORIGINAL pid), the waitpid row with the SIGCHLD enqueue, and the
//! kill/probe words.

use devabi::DevInfoRecord;
use fs;
use mimoza_libposix::signal::{SIGCHLD, SIGKILL};
use mimoza_libposix::task::{
    w_exit, wexitstatus, wifexited, FakeTaskPlane, FdRow, PLANE_CONSOLE, PLANE_FS, SpawnAction,
    SpawnRequest, TaskPlane, WaitWord,
};use mimoza_libposix::vfs::{DirEntry, NodeStat, Vfs, VfsError, READDIR_END};
use mimoza_libposix::{
    Console, DevRegistry, Errno, FD_CLOEXEC, F_DUPFD_CLOEXEC, F_GETFD, F_SETFD, FakeMem, MemPlane,
    O_CLOEXEC, O_DIRECTORY, O_RDONLY, O_RDWR, Planes, Posix,
};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

// ---------------------------------------------------------------------------
// The fakes: a permissive tree FS, the empty dev registry, a fixed
// clock, the no-op sleeper, the null console — and the spawner seam
// itself: the library's own fake task plane behind an Rc door (the
// battery scripts deaths and reads the recorded words through it).
// ---------------------------------------------------------------------------

/// The permissive tree FS: "/" is the dir, every other path a file.
/// The shared inner carries the fdmap round's own probes: the dup
/// cursor (every `FS_OP_DUP` answers a FRESH handle — the QNX alias
/// word, never the parent's own number) and the close log (the reap
/// and rollback words land there).
#[derive(Default)]
struct TreeInner {
    next: u64,
    closed: Vec<u64>,
    /// The LOCK words sent (handle, record); GET answers `held`.
    locks: Vec<(u64, fs::LockRec)>,
    held: Option<fs::LockRec>,
    /// UNLOCK_ALL's answer: the locks left anywhere.
    left: u64,
}

struct TreeVfs(Rc<RefCell<TreeInner>>);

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
    fn close(&mut self, h: u64) -> Result<(), VfsError> {
        self.0.borrow_mut().closed.push(h);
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
    fn dup(&mut self, _h: u64) -> Result<u64, VfsError> {
        let mut inner = self.0.borrow_mut();
        inner.next += 1;
        Ok(inner.next)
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
    fn lock(&mut self, h: u64, rec: &fs::LockRec) -> Result<fs::LockRec, VfsError> {
        let mut inner = self.0.borrow_mut();
        inner.locks.push((h, *rec));
        if rec.cmd == fs::FS_LOCK_GET {
            return Ok(inner.held.unwrap_or(fs::LockRec { kind: fs::FS_LOCK_UNLOCK, ..*rec }));
        }
        if rec.cmd == fs::FS_LOCK_UNLOCK_ALL {
            return Ok(fs::LockRec { pid: inner.left, ..*rec });
        }
        Ok(*rec)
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

/// The null console (the trio's plane — write captures, read dry).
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

/// The spawner seam: the library's own fake task plane behind an Rc
/// door, with the refusal switches the failure tests flip (the real
/// adapter's honest words until the server round lands).
struct SharedTask {
    inner: Rc<RefCell<FakeTaskPlane>>,
    refuse_respawn: Rc<Cell<bool>>,
    refuse_spawn: Rc<Cell<bool>>,
}

impl TaskPlane for SharedTask {
    fn pid(&self) -> u64 {
        self.inner.borrow().pid()
    }
    fn pipe_share(&mut self) -> Result<mimoza_libposix::task::SharedPipe, Errno> {
        self.inner.borrow_mut().pipe_share()
    }
    fn pipe_close(&mut self, id: u64, ends: u64) {
        self.inner.borrow_mut().pipe_close(id, ends)
    }
    fn pipe_pass(&mut self, id: u64, ends: u64) -> Result<(), Errno> {
        self.inner.borrow_mut().pipe_pass(id, ends)
    }
    fn launch_dropped(&mut self) {
        self.inner.borrow_mut().launch_dropped();
    }
    fn file_pass(&mut self, handle: u64) -> Result<(), Errno> {
        self.inner.borrow_mut().file_pass(handle)
    }
    fn sock_pass(&mut self, handle: u64) -> Result<(), Errno> {
        self.inner.borrow_mut().sock_pass(handle)
    }
    fn memfd_create(&mut self) -> Result<u64, Errno> {
        self.inner.borrow_mut().memfd_create()
    }
    fn memfd_resize(&mut self, id: u64, size: u64) -> Result<(), Errno> {
        self.inner.borrow_mut().memfd_resize(id, size)
    }
    fn memfd_size(&mut self, id: u64) -> Result<u64, Errno> {
        self.inner.borrow_mut().memfd_size(id)
    }
    fn memfd_close(&mut self, id: u64) -> Result<(), Errno> {
        self.inner.borrow_mut().memfd_close(id)
    }
    fn memfd_pass(&mut self, id: u64) -> Result<(), Errno> {
        self.inner.borrow_mut().memfd_pass(id)
    }
    fn spawn(&mut self, req: &SpawnRequest) -> Result<u64, Errno> {
        if self.refuse_spawn.get() {
            return Err(Errno::NoSys); // the plane refused: the rollback's own word
        }
        self.inner.borrow_mut().spawn(req)
    }
    fn respawn(&mut self, pid: u64, req: &SpawnRequest) -> Result<(), Errno> {
        if self.refuse_respawn.get() {
            return Err(Errno::NoSys); // the server word refused: the caller lives
        }
        self.inner.borrow_mut().respawn(pid, req)
    }
    fn wait(&mut self, pid: u64) -> Result<Option<WaitWord>, Errno> {
        self.inner.borrow_mut().wait(pid)
    }
    fn kill(&mut self, pid: u64) -> Result<(), Errno> {
        self.inner.borrow_mut().kill(pid)
    }
    fn exit(&self, _status: i32) -> ! {
        unreachable!("the battery never exits: the relay's success path is the type system's own word")
    }
}

/// The fork battery's planes bundle.
struct ForkPlanes {
    dev: EmptyDev,
    clock: FixedClock,
    sleeper: NullSleeper,
    task: SharedTask,
    mem: FakeMem,
    thread: mimoza_libposix::thread::FakeThread,
}

impl Planes for ForkPlanes {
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

    fn thread(&mut self) -> &mut dyn mimoza_libposix::ThreadPlane {
        &mut self.thread
    }
}

/// The world: the state over the fake spawner, the Rc door to the
/// plane, the refusal switch, the vfs's shared probe ( the dup cursor and
/// close log — `(state, task, refuse, tree)`.
struct World {
    state: Posix<TreeVfs, NullConsole, ForkPlanes>,
    task: Rc<RefCell<FakeTaskPlane>>,
    refuse: Rc<Cell<bool>>,
    refuse_spawn: Rc<Cell<bool>>,
    tree: Rc<RefCell<TreeInner>>,
}

fn world() -> World {
    let task = Rc::new(RefCell::new(FakeTaskPlane::new(4242)));
    let refuse = Rc::new(Cell::new(false));
    let refuse_spawn = Rc::new(Cell::new(false));
    let tree = Rc::new(RefCell::new(TreeInner { next: 100, closed: Vec::new(), locks: Vec::new(), held: None, left: 0 }));
    let planes = ForkPlanes {
        dev: EmptyDev,
        clock: FixedClock(7),
        sleeper: NullSleeper,
        task: SharedTask {
            inner: Rc::clone(&task),
            refuse_respawn: Rc::clone(&refuse),
            refuse_spawn: Rc::clone(&refuse_spawn),
        },
        mem: FakeMem::new(64),
        thread: mimoza_libposix::thread::FakeThread::new(),
    };
    let mut state = Posix::with_planes(TreeVfs(Rc::clone(&tree)), NullConsole::default(), planes);
    state.set_cmdline(b"posixdemo\0");
    World { state, task, refuse, refuse_spawn, tree }
}

/// One child: `posix_spawn` of the module `prog`, no file actions (the
/// inheritable view rides the compiled map — POSIX's default).
fn spawn(w: &mut World) -> u64 {
    w.state.posix_spawn("prog", &vec![String::from("prog")], &vec![], &vec![]).unwrap()
}

// ---------------------------------------------------------------------------

/// The pid discipline: `fork` answers the slot-cursor words —
/// unique, dense, never 0 — and both children sit in the waitpid
/// registry (the `kill(pid, 0)` probe's own word).
#[test]
fn the_pid_is_the_slot_word() {
    let mut w = world();
    let a = spawn(&mut w);
    let b = spawn(&mut w);
    assert_ne!(a, b);
    assert!(a >= 64 && b > a); // the fake's slot cursor: never 0, dense
    // The probe word: both pids are live children.
    assert!(w.state.kill(a as i64, 0).is_ok());
    assert!(w.state.kill(b as i64, 0).is_ok());
    assert_eq!(w.state.kill(999, 0), Err(Errno::Srch));
    // getpid is the state's own word (the doorbell badge — with the
    // pid discipline, the number the parent's fork saw).
    assert_eq!(w.state.getpid(), 4242);
}

/// `fork()` is refused honestly (2026-12-12): `ENOSYS`, and nothing is
/// launched — no restart of `argv[0]` dressed up as a fork. A
/// `LIBPOSIX_FORK_PID` row in the environment is plain user data now.
#[test]
fn fork_refuses_enosys_and_launches_nothing() {
    let mut w = world();
    w.state.seed_environ(b"HOME=/\0LIBPOSIX_FORK_PID=4242\0");
    let frame = mimoza_libposix::task::ForkFrame {
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        rsp: 0,
        mxcsr: 0,
        x87_control: 0,
        reserved: 0,
    };
    for _ in 0..2 {
        let continuation = mimoza_libposix::task::ForkContinuation { frame: &frame, resume: 0 };
        assert_eq!(w.state.fork(continuation), Err(Errno::NoSys));
    }
    assert_eq!(w.state.waitpid(0, true), Err(Errno::Child));
    assert!(w.task.borrow().last_request.is_none(), "nothing launched");
    assert_eq!(w.state.environ().get("LIBPOSIX_FORK_PID"), Some("4242"));
}

/// The whole spawn request: the module, the argv and envp rows as
/// given, no file actions, and the compiled fd map of the inheritable
/// view — the console trio, every CROSSABLE open fd ≥ 3 (the pipes are
/// in-process: the map skips them, never pretends) — every inherited Fs
/// handle DUP'd (a fresh alias, never the parent's own number).
#[test]
fn the_spawn_request_whole() {
    let mut w = world();
    assert_eq!(w.state.open("/", O_RDONLY | O_DIRECTORY).unwrap(), 3);
    let (r, _) = w.state.pipe().unwrap();
    assert_eq!(r, 4);
    let pid = w
        .state
        .posix_spawn(
            "posixdemo",
            &vec![String::from("posixdemo"), String::from("-v")],
            &vec![String::from("HOME=/"), String::from("A=1")],
            &vec![],
        )
        .unwrap();
    let req = w.task.borrow().last_request.clone().unwrap();
    assert_eq!(req.module, "posixdemo");
    assert_eq!(req.argv, vec!["posixdemo", "-v"]);
    assert_eq!(req.envp, vec!["HOME=/", "A=1"]);
    assert!(req.actions.is_empty());
    // The compiled map: the console trio as Console rows, the root
    // dir as an Fs row carrying the DUP'd handle (the tree's fresh
    // alias 101 — never the parent's own 1).
    assert_eq!(
        req.fd_map,
        vec![
            FdRow { fd: 0, handle: 0, flags: O_RDWR, kind: 3, plane: PLANE_CONSOLE, cursor: 0 },
            FdRow { fd: 1, handle: 0, flags: O_RDWR, kind: 3, plane: PLANE_CONSOLE, cursor: 0 },
            FdRow { fd: 2, handle: 0, flags: O_RDWR, kind: 3, plane: PLANE_CONSOLE, cursor: 0 },
            FdRow { fd: 3, handle: 101, flags: O_DIRECTORY, kind: 1, plane: PLANE_FS, cursor: 0 },
        ][..]
    );
    assert!(w.tree.borrow().closed.is_empty(), "no close before the reap");
    assert!(pid >= 64);
}

/// The CLOEXEC filter — both bits live since the exec round: the
/// `F_SETFD` bit, the open-time `O_CLOEXEC`, and `F_DUPFD_CLOEXEC`'s
/// new row all leave the child's map; the trio always rides.
#[test]
fn the_cloexec_filter() {
    let mut w = world();
    let a = w.state.open("/a", O_RDONLY).unwrap();
    let b = w.state.open("/b", O_RDONLY | O_CLOEXEC).unwrap();
    let c = w.state.open("/c", O_RDONLY).unwrap();
    assert_eq!((a, b, c), (3, 4, 5));
    // The fd-flags row: set, read back.
    assert_eq!(w.state.fcntl(a, F_SETFD, FD_CLOEXEC).unwrap(), 0);
    assert_eq!(w.state.fcntl(a, F_GETFD, FD_CLOEXEC).unwrap(), FD_CLOEXEC);
    assert_eq!(w.state.fcntl(c, F_GETFD, 0).unwrap(), 0);
    // A CLOEXEC dup: the new row carries the bit.
    assert_eq!(w.state.fcntl(c, F_DUPFD_CLOEXEC, 9).unwrap(), 9);
    assert_eq!(w.state.fcntl(9, F_GETFD, 0).unwrap(), FD_CLOEXEC);
    spawn(&mut w);
    let req = w.task.borrow().last_request.clone().unwrap();
    // c lives; a (F_SETFD), b (O_CLOEXEC) and the dup 9 (CLOEXEC) skipped.
    // The map's own word: the trio + the one surviving Fs row, its
    // handle the DUP'd alias — never the parent's own 2.
    assert_eq!(req.fd_map.len(), 4);
    let row = req.fd_map.iter().find(|r| r.fd == 5).unwrap();
    assert_eq!((row.plane, row.handle), (PLANE_FS, 101));
    assert!(!req.fd_map.iter().any(|r| r.fd == 3 || r.fd == 4 || r.fd == 9));
}

/// PM v12: the child's own session gets the parent's files under the
/// same numbers — the map names the parent's handles, the manager is
/// told each once, nothing is DUP'd and nothing rides the reap ledger.
#[test]
fn a_manager_that_hands_files_on_gets_the_parents_own_handles() {
    let mut w = world();
    w.task.borrow_mut().files_on = true;
    let a = w.state.open("/a", O_RDONLY).unwrap();
    let b = w.state.open("/b", O_RDONLY | O_CLOEXEC).unwrap();
    assert_eq!(w.state.dup2(a, 7).unwrap(), 7);
    spawn(&mut w);
    let req = w.task.borrow().last_request.clone().unwrap();
    let rows: Vec<_> = req.fd_map.iter().filter(|r| r.plane == PLANE_FS).collect();
    assert_eq!(rows.len(), 2, "{:?}", req.fd_map);
    let own = rows[0].handle;
    assert!(own < 101, "the parent's own handle, not a DUP alias: {own}");
    assert!(rows.iter().all(|r| r.handle == own && (r.fd == a || r.fd == 7)));
    assert!(!req.fd_map.iter().any(|r| r.fd == b));
    assert_eq!(w.task.borrow().file_passes, vec![own], "once per handle");
    // The parent's file is its own still: it reads after the launch.
    let mut buf = [0u8; 4];
    assert!(w.state.read(a, &mut buf).is_ok());
}

/// What went to the manager for a launch that failed is not the next
/// child's.
#[test]
fn a_failed_launch_leaves_nothing_for_the_next_one() {
    let mut w = world();
    w.task.borrow_mut().files_on = true;
    w.task.borrow_mut().refuses = true;
    let a = w.state.open("/a", O_RDONLY).unwrap();
    let words = ["x".to_string()];
    assert_eq!(w.state.spawn("x", &words), Err(Errno::NoEnt));
    assert!(w.task.borrow().file_passes.is_empty());
    w.task.borrow_mut().refuses = false;
    w.state.close(a).unwrap();
    w.state.spawn("x", &words).unwrap();
    assert!(w.task.borrow().file_passes.is_empty());
}

/// The alias ledger's reap word: a reaped child's handles close on
/// the seam (the handles it never closed — a stale close is the
/// safe no-op the monotonic handles make it); a LIVING child's never
/// do.
#[test]
fn the_reaped_child_s_aliases_close() {
    let mut w = world();
    let fd = w.state.open("/a", O_RDONLY).unwrap();
    assert_eq!(fd, 3);
    let kid = spawn(&mut w);
    // The DUP'd alias (101) exists, and nothing has closed yet.
    assert!(w.tree.borrow().closed.is_empty());
    w.task.borrow_mut().die(kid, 4);
    let word = w.state.waitpid(kid, true).unwrap().unwrap();
    assert_eq!(wexitstatus(word.status), 4);
    // The reap closed the child's alias — the parent's own handle (2)
    // NEVER rides the close (the parent's row is still its own).
    assert_eq!(w.tree.borrow().closed, vec![101]);
    // A second reap of the same pid is ECHILD — no double close.
    assert_eq!(w.state.waitpid(kid, true), Err(Errno::Child));
    assert_eq!(w.tree.borrow().closed, vec![101]);
    // The parent's own fd still works (its handle was never the
    // child's alias).
    let mut buf = [0u8; 4];
    let n = w.state.read(fd, &mut buf).unwrap_or(0);
    assert_eq!((n, buf), (4, [b'x'; 4]), "the parent's row lives");
}

/// The execve relay's no-dup word: the respawn passes the CURRENT
/// handles whole (the same process keeps its own session), and a
/// refused relay closes only the rows it freshly opened (the rollback
/// word) — the inherited rows stay the caller's own.
#[test]
fn the_execve_passes_handles_whole_and_rolls_back_opens() {
    let mut w = world();
    let fd = w.state.open("/a", O_RDONLY).unwrap();
    assert_eq!(fd, 3);
    // The refused relay: no Open actions rode, so nothing closes —
    // the inherited rows stay the caller's own (the no-dup word).
    w.refuse.set(true);
    let e = w
        .state
        .execve(
            "other",
            &vec![String::from("other")],
            &vec![String::from("A=1")],
        )
        .unwrap_err();
    assert_eq!(e, Errno::NoSys);
    assert!(w.tree.borrow().closed.is_empty(), "the refused relay closed nothing");
    // An Open action whose plane cannot cross refuses `ENOSYS` whole
    // (the honest boundary word — never a silent drop).
    assert_eq!(
        w.state.posix_spawn(
            "other",
            &vec![String::from("other")],
            &vec![],
            &vec![SpawnAction::Open {
                fd: 4,
                path: String::from("/proc/self/status"),
                flags: O_RDONLY,
                mode: 0o666,
            }],
        ),
        Err(Errno::NoSys)
    );
    // The rollback word on a refused spawn (the plane's own word, after
    // the map compiled and the handles DUP'd): the DUP'd alias closes
    // NOW, the parent's own row never rides the close.
    w.refuse_spawn.set(true);
    let e = w
        .state
        .posix_spawn(
            "other",
            &vec![String::from("other")],
            &vec![],
            &vec![SpawnAction::Dup { fd: 3, new: 1 }],
        )
        .unwrap_err();
    assert_eq!(e, Errno::NoSys, "the spawn seam's own refusal");
    assert_eq!(
        w.tree.borrow().closed,
        vec![101],
        "the dup'd alias closed on the refusal — the parent's own 2 never rode"
    );
    // The parent's fd still works.
    let mut buf = [0u8; 4];
    assert_eq!(w.state.read(fd, &mut buf).unwrap_or(0), 4);
}

/// A spawn refused while its files are being opened gives back the ones
/// already open.
#[test]
fn a_refused_file_action_closes_the_earlier_ones() {
    let mut w = world();
    let open = |fd, path: &str| SpawnAction::Open { fd, path: String::from(path), flags: O_RDONLY, mode: 0o666 };
    let actions = vec![open(4, "/a"), open(5, "/proc/self/status")];
    let r = w.state.posix_spawn("other", &vec![String::from("other")], &vec![], &actions);
    assert_eq!(r, Err(Errno::NoSys));
    assert_eq!(w.tree.borrow().closed, vec![2]);
}

/// The respawn relay: the exec'd image keeps the ORIGINAL pid — the
/// row's status resets, the replacement's death reaps under the
/// same pid the parent's `posix_spawn` answered.
#[test]
fn the_respawn_relay() {
    let mut w = world();
    let kid = spawn(&mut w);
    assert!(w.state.waitpid(kid, true).unwrap().is_none()); // lives
    // The respawn word: the module swap under the SAME pid.
    w.task
        .borrow_mut()
        .respawn(
            kid,
            &SpawnRequest { module: String::from("other"), ..Default::default() },
        )
        .unwrap();
    assert!(w.state.waitpid(kid, true).unwrap().is_none()); // the replacement lives
    // The replacement dies: the death lands under the ORIGINAL pid.
    w.task.borrow_mut().die(kid, 7);
    let word = w.state.waitpid(kid, true).unwrap().unwrap();
    assert_eq!(word.pid, kid);
    assert!(wifexited(word.status));
    assert_eq!(wexitstatus(word.status), 7);
    // The row reaped: a second wait is ECHILD's word.
    assert_eq!(w.state.waitpid(kid, true), Err(Errno::Child));
}

/// The waitpid row with the SIGCHLD enqueue and the W* decode.
#[test]
fn the_waitpid_row_and_sigchld() {
    let mut w = world();
    let a = spawn(&mut w);
    let b = spawn(&mut w);
    w.task.borrow_mut().die(a, 3);
    let word = w.state.waitpid(a, true).unwrap().unwrap();
    assert_eq!(word.status, w_exit(3));
    assert!(wifexited(word.status));
    assert_eq!(wexitstatus(word.status), 3);
    // The generated SIGCHLD sits pending (the one generated signal
    // this plane owns).
    assert!(w.state.sigpending().has(SIGCHLD));
    // The reaped row is gone; the living child is not reapable yet.
    assert_eq!(w.state.waitpid(a, true), Err(Errno::Child));
    assert!(w.state.waitpid(b, true).unwrap().is_none());
    // A foreign pid is ECHILD, never a guess.
    assert_eq!(w.state.waitpid(555, true), Err(Errno::Child));
}

/// The kill words: `SIGKILL` rides the child's lever (the plane's
/// seam), the probe answers the registry, the negative pid is
/// `EINVAL` (no process groups in this world).
#[test]
fn the_kill_words() {
    let mut w = world();
    let kid = spawn(&mut w);
    assert!(w.state.kill(kid as i64, 0).is_ok()); // the probe
    assert!(w.state.kill(kid as i64, SIGKILL).is_ok()); // the lever
    assert_eq!(w.state.kill(-1, 0), Err(Errno::Srch)); // groups: no manager here, nobody to reach
    assert_eq!(w.state.kill(kid as i64, -1), Err(Errno::InVal)); // a bad signal word
    // The self-KILL word exits through the task plane — never here
    // (the battery never arms it: the fake's exit is unreachable).
}

/// The execve refusal path: the server word refused (`ENOSYS` until
/// the server round) — the caller KEEPS RUNNING (POSIX's own execve
/// failure word: only success never returns).
#[test]
fn the_execve_refusal_keeps_running() {
    let mut w = world();
    let before = w.state.getpid();
    w.refuse.set(true);
    let e = w
        .state
        .execve("other", &vec![String::from("other")], &vec![String::from("A=1")])
        .unwrap_err();
    assert_eq!(e, Errno::NoSys);
    // The process is alive and itself (the state still answers).
    assert_eq!(w.state.getpid(), before);
    assert!(w.state.open("/a", O_RDONLY).is_ok());
}

/// The execve validation words: an empty path is `ENOENT`, and the
/// respawn word never launched anything (the battery's plane
/// refuses, the state lives on).
#[test]
fn the_execve_shape_words() {
    let mut w = world();
    w.refuse.set(true);
    assert_eq!(
        w.state.execve("", &vec![], &vec![]).unwrap_err(),
        Errno::NoEnt
    );
}

/// A WNOHANG poll over a dry registry is the None word (never a
/// lie): the blocking wait stays the plane's own word.
#[test]
fn the_wnohang_dry_word() {
    let mut w = world();
    let kid = spawn(&mut w);
    assert!(w.state.waitpid(kid, true).unwrap().is_none());
}

/// B.3: a pipe end handed to a child moves the pipe to the manager's
/// page — the queued bytes along — and the row names it; this process
/// goes on reading through the page, and sees the end once no writer
/// is left (the child's write end passed, ours closed: the fake's child
/// holds its end, so the end comes when the fake drops it).
#[test]
fn a_pipe_end_handed_on_moves_the_pipe_to_the_managers_page() {
    let mut w = world();
    w.task.borrow_mut().pipes_on = true;
    let (r, wr) = w.state.pipe().unwrap();
    assert_eq!(w.state.write(wr, b"abc").unwrap(), 3);
    let pid = spawn(&mut w);
    assert!(pid != 0);
    let req = w.task.borrow().last_request.clone().unwrap();
    let rows: Vec<_> = req.fd_map.iter().filter(|r| r.plane == mimoza_libposix::task::PLANE_PIPE).collect();
    assert_eq!(rows.len(), 2, "both ends crossed: {:?}", req.fd_map);
    assert!(rows.iter().any(|row| row.fd == r && row.handle == 1 << 2 | 1));
    assert!(rows.iter().any(|row| row.fd == wr && row.handle == 1 << 2 | 2));
    assert_eq!(w.task.borrow().passes, vec![(1, 1), (1, 2)]);
    // The bytes queued before the move come through the page.
    let mut buf = [0u8; 8];
    assert_eq!(w.state.read(r, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"abc");
    assert_eq!(w.state.write(wr, b"de").unwrap(), 2);
    assert_eq!(w.state.read(r, &mut buf).unwrap(), 2);
    // Our write end closes: the child still holds one — no end yet.
    w.state.close(wr).unwrap();
    assert_eq!(w.state.read(r, &mut buf), Err(Errno::Again));
    // The child's write end goes too: the end of the data.
    w.task.borrow_mut().passes.retain(|p| p.1 != 2);
    w.task.borrow_mut().pipe_close(1, 0);
    assert_eq!(w.state.read(r, &mut buf).unwrap(), 0);
}

/// socketpair: both directions inside the process, the half-closes,
/// the socket's kind, the refused families and types.
#[test]
fn a_socket_pair_talks_both_ways_and_half_closes() {
    let mut w = world();
    let (a, b) = w.state.socketpair(1, 1, 0).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(w.state.write(a, b"ping").unwrap(), 4);
    assert_eq!(w.state.read(b, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"ping");
    assert_eq!(w.state.write(b, b"pong!").unwrap(), 5);
    assert_eq!(w.state.read(a, &mut buf).unwrap(), 5);
    assert_eq!(w.state.read(a, &mut buf), Err(Errno::Again), "nothing more yet");
    let mut st = mimoza_libposix::stat::Stat::from_synth(0, 0, 0, 0);
    w.state.fstat(a, &mut st).unwrap();
    assert_eq!(st.st_mode & 0o170000, 0o140000, "S_IFSOCK");
    // a stops writing: b reads the end; b still writes to a.
    w.state.shutdown(a, 1).unwrap();
    assert_eq!(w.state.read(b, &mut buf).unwrap(), 0);
    assert_eq!(w.state.write(a, b"x"), Err(Errno::Pipe));
    assert_eq!(w.state.write(b, b"y").unwrap(), 1);
    assert_eq!(w.state.read(a, &mut buf).unwrap(), 1);
    // a stops reading: b's writes break.
    w.state.shutdown(a, 0).unwrap();
    assert_eq!(w.state.read(a, &mut buf).unwrap(), 0);
    assert_eq!(w.state.write(b, b"z"), Err(Errno::Pipe));
    w.state.close(a).unwrap();
    w.state.close(b).unwrap();
    assert_eq!(w.state.socketpair(2, 1, 0).unwrap_err(), Errno::AfNoSup);
    assert_eq!(w.state.socketpair(1, 2, 0).unwrap_err(), Errno::ProtoNoSup);
    assert_eq!(w.state.socketpair(1, 1, 6).unwrap_err(), Errno::ProtoNoSup);
}

/// A socket pair end handed to a child: both rings move to the
/// manager's pages, the row carries both words, bytes queued before
/// the move come along.
#[test]
fn a_socket_pair_end_handed_on_moves_both_rings() {
    let mut w = world();
    w.task.borrow_mut().pipes_on = true;
    let (a, b) = w.state.socketpair(1, 1, 0).unwrap();
    assert_eq!(w.state.write(a, b"to-b").unwrap(), 4);
    assert_eq!(w.state.write(b, b"to-a").unwrap(), 4);
    spawn(&mut w);
    let req = w.task.borrow().last_request.clone().unwrap();
    let rows: Vec<_> =
        req.fd_map.iter().filter(|r| r.plane == mimoza_libposix::task::PLANE_SOCKPAIR).cloned().collect();
    assert_eq!(rows.len(), 2, "both ends crossed: {:?}", req.fd_map);
    let row_a = rows.iter().find(|r| r.fd == a).unwrap();
    let row_b = rows.iter().find(|r| r.fd == b).unwrap();
    // a reads ring X and writes ring Y; b the other way round.
    assert_eq!((row_a.handle >> 2, row_a.cursor >> 2), (row_b.cursor >> 2, row_b.handle >> 2));
    assert_eq!((row_a.handle & 3, row_a.cursor & 3), (1, 2));
    let mut passes = w.task.borrow().passes.clone();
    passes.sort();
    assert_eq!(passes, vec![(1, 1), (1, 2), (2, 1), (2, 2)]);
    let mut buf = [0u8; 8];
    assert_eq!(w.state.read(b, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"to-b");
    assert_eq!(w.state.read(a, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"to-a");
    assert_eq!(w.state.write(a, b"more").unwrap(), 4);
    assert_eq!(w.state.read(b, &mut buf).unwrap(), 4);
}

/// The smoke's shape: the child gets one end at fd 3 (dup2), the other
/// end closed in it.
#[test]
fn a_socket_pair_end_dup2d_to_fd_3_crosses() {
    let mut w = world();
    w.task.borrow_mut().pipes_on = true;
    let (a, b) = w.state.socketpair(1, 1, 0).unwrap();
    // a is fd 3 itself: close it first, then move b there.
    assert_eq!(a, 3);
    let actions = vec![SpawnAction::Close { fd: a }, SpawnAction::Dup { fd: b, new: 3 }];
    w.state.posix_spawn("prog", &vec![String::from("prog")], &vec![], &actions).unwrap();
    let req = w.task.borrow().last_request.clone().unwrap();
    let row3 = req.fd_map.iter().find(|r| r.fd == 3).unwrap_or_else(|| panic!("no fd 3: {:?}", req.fd_map));
    assert_eq!(row3.plane, mimoza_libposix::task::PLANE_SOCKPAIR, "{:?}", req.fd_map);
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod continuation {
    // Run the production entry with a stand-in for srv-exec. The submit
    // routine either returns a parent pid or jumps to the child entry
    // while the saved caller stack is still live.
    core::arch::global_asm!(
        include_str!("../src/fork_x86_64.S"),
        ".text",
        ".global check_fork_branch",
        "check_fork_branch:",
        "push rbx",
        "mov edx, edi",
        "mov ebx, 73",
        "call {entry}",
        "cmp ebx, 73",
        "je 2f",
        "mov rax, -1",
        "2:",
        "pop rbx",
        "ret",
        "test_fork_submit:",
        "test edx, edx",
        "jnz 3f",
        "mov eax, 123",
        "ret",
        "3:",
        "xor ebx, ebx",
        "jmp rsi",
        entry = sym test_fork_entry,
        submit = sym test_fork_submit,
    );

    unsafe extern "C" {
        fn check_fork_branch(child: usize) -> i64;
        fn test_fork_entry();
        fn test_fork_submit();
    }

    #[test]
    fn parent_returns_pid_and_child_resumes_with_zero_and_saved_registers() {
        // SAFETY: the assembly initializes the continuation on the live stack
        // and each path preserves the C calling convention.
        unsafe {
            assert_eq!(check_fork_branch(0), 123);
            assert_eq!(check_fork_branch(1), 0);
        }
    }
}

/// PM v13: a TCP socket crosses to a spawned child as a `PLANE_NET` row
/// (a socket with no lane yet needs no pass); the child adopts it with
/// its state; a socket marked close-on-exec stays behind.
#[test]
fn a_net_socket_rides_the_childs_map() {
    use mimoza_libposix::task::{encode_birth_blob, FdRow, PLANE_NET};
    let mut w = world();
    w.task.borrow_mut().socks_on = true;
    let s = w.state.socket(2, 1, 0).unwrap();
    let hidden = w.state.socket(2, 1 | 0o2000000, 0).unwrap();
    spawn(&mut w);
    let req = w.task.borrow().last_request.clone().unwrap();
    let row = req.fd_map.iter().find(|r| r.fd == s).unwrap_or_else(|| panic!("{:?}", req.fd_map));
    assert_eq!((row.plane, row.handle, row.kind & 1), (PLANE_NET, 0, 1));
    assert!(req.fd_map.iter().all(|r| r.fd != hidden), "close-on-exec stays");
    assert!(w.task.borrow().sock_passes.is_empty(), "no lane, nothing to pass");

    // The child's side: a connected lane with its peer; two rows of one
    // lane share one description.
    let peer = u64::from(u32::from_be_bytes([10, 0, 0, 7]));
    let cursor = 49200 | 80 << 16 | peer << 32;
    let rows = vec![
        FdRow { fd: 5, handle: 33, flags: 2, kind: 1 | 32, plane: PLANE_NET, cursor },
        FdRow { fd: 6, handle: 33, flags: 2, kind: 1 | 32, plane: PLANE_NET, cursor },
    ];
    let mut child = world();
    child.state.adopt_birth_blob(&encode_birth_blob(&[String::from("c")], &[], &rows)).unwrap();
    let mut st = mimoza_libposix::stat::Stat::from_synth(0, 0, 0, 0);
    child.state.fstat(5, &mut st).unwrap();
    assert_eq!(st.st_mode & 0o170000, 0o140000, "a socket");
    let mut st6 = mimoza_libposix::stat::Stat::from_synth(0, 0, 0, 0);
    child.state.fstat(6, &mut st6).unwrap();
    assert_eq!(st.st_ino, st6.st_ino, "one description");
    // No net plane in this child: the socket answers, the birth stood.
    assert!(child.state.write(5, b"x").is_err());
}

/// PM v14: a memfd is an object of the manager's: its size is the
/// manager's, its description holds one reference (given back at the
/// last close), a spawned child gets a `PLANE_MEMFD` row and the object
/// passed; with no manager `memfd_create` refuses `ENOSYS`.
#[test]
fn a_memfd_rides_the_childs_map_and_counts_its_reference() {
    use mimoza_libposix::task::PLANE_MEMFD;
    let mut w = world();
    assert_eq!(w.state.memfd_create(0), Err(Errno::NoSys));
    w.task.borrow_mut().memfds = Some(Default::default());
    let fd = w.state.memfd_create(0).unwrap();
    let hidden = w.state.memfd_create(1).unwrap();
    w.state.ftruncate(fd, 5000).unwrap();
    w.state.fsync(fd).unwrap();
    let mut st = mimoza_libposix::stat::Stat::from_synth(0, 0, 0, 0);
    w.state.fstat(fd, &mut st).unwrap();
    assert_eq!((st.st_size, st.st_mode & 0o170000), (5000, 0o100000));
    assert_eq!(w.state.lseek(fd, 0, 2).unwrap(), 5000, "SEEK_END is the object's size");
    let dup = w.state.dup(fd).unwrap();
    spawn(&mut w);
    let req = w.task.borrow().last_request.clone().unwrap();
    let rows: Vec<_> = req.fd_map.iter().filter(|r| r.plane == PLANE_MEMFD).collect();
    assert_eq!(rows.len(), 2, "fd and its dup; the close-on-exec one stays: {:?}", req.fd_map);
    assert_eq!(w.task.borrow().memfd_passes, [1], "one object, passed once");
    // The description's reference goes at the last close only.
    w.state.close(fd).unwrap();
    assert_eq!(w.task.borrow().memfds.as_ref().unwrap()[&1].1, 1);
    w.state.close(dup).unwrap();
    assert_eq!(w.task.borrow().memfds.as_ref().unwrap()[&1].1, 0);
    let _ = hidden;
}

/// FS v12 record locks: the client resolves the `struct flock` range
/// (SEEK_SET/CUR/END, zero and negative lengths), checks the access
/// direction, maps GET's answer back; once a lock was taken, closing
/// any descriptor of the file drops the process's locks on it — a
/// process that never locked sends nothing.
#[test]
fn record_locks_resolve_ranges_and_any_close_drops_them() {
    use mimoza_libposix::api::{Flock, F_GETLK, F_RDLCK, F_SETLK, F_UNLCK, F_WRLCK};
    use mimoza_libposix::{SEEK_CUR, SEEK_END, SEEK_SET};
    let mut w = world();
    let quiet = w.state.open("/q", O_RDWR).unwrap();
    w.state.close(quiet).unwrap();
    assert!(w.tree.borrow().locks.is_empty(), "no lock taken, no lock word on close");
    let fd = w.state.open("/f", O_RDWR).unwrap();
    let mut fl = Flock { l_type: F_WRLCK, l_whence: SEEK_END as i16, l_start: -6, l_len: 0, l_pid: 0 };
    w.state.fcntl_lock(fd, F_SETLK, &mut fl).unwrap();
    w.state.lseek(fd, 4, SEEK_SET).unwrap();
    let mut fl = Flock { l_type: F_RDLCK, l_whence: SEEK_CUR as i16, l_start: 1, l_len: 2, l_pid: 0 };
    w.state.fcntl_lock(fd, F_SETLK, &mut fl).unwrap();
    let mut fl = Flock { l_type: F_UNLCK, l_whence: SEEK_SET as i16, l_start: 0, l_len: 0, l_pid: 0 };
    w.state.fcntl_lock(fd, F_SETLK, &mut fl).unwrap();
    {
        let t = w.tree.borrow();
        let words: Vec<_> = t.locks.iter().map(|(_, r)| (r.cmd, r.kind, r.start, r.end, r.pid)).collect();
        assert_eq!(words, [
            (fs::FS_LOCK_SET, fs::FS_LOCK_EXCLUSIVE, 10, u64::MAX, 4242),
            (fs::FS_LOCK_SET, fs::FS_LOCK_SHARED, 5, 6, 4242),
            (fs::FS_LOCK_SET, fs::FS_LOCK_UNLOCK, 0, u64::MAX, 4242),
        ]);
    }
    // GET: the holder's range and pid come back; a free range is F_UNLCK.
    let mut probe = Flock { l_type: F_WRLCK, l_whence: SEEK_SET as i16, l_start: 0, l_len: 1, l_pid: 0 };
    w.state.fcntl_lock(fd, F_GETLK, &mut probe).unwrap();
    assert_eq!(probe.l_type, F_UNLCK);
    w.tree.borrow_mut().held = Some(fs::LockRec { cmd: 2, kind: fs::FS_LOCK_EXCLUSIVE, owner_kind: 0, start: 3, end: 12, pid: 77 });
    probe.l_type = F_RDLCK; // the answer overwrote it
    w.state.fcntl_lock(fd, F_GETLK, &mut probe).unwrap();
    assert_eq!((probe.l_type, probe.l_start, probe.l_len, probe.l_pid), (F_WRLCK, 3, 10, 77));
    // The access direction: a shared lock needs a readable descriptor.
    let wo = w.state.open("/f", mimoza_libposix::O_WRONLY).unwrap();
    let mut fl = Flock { l_type: F_RDLCK, ..Default::default() };
    assert_eq!(w.state.fcntl_lock(wo, F_SETLK, &mut fl), Err(Errno::BadF));
    let mut fl = Flock { l_type: F_WRLCK, l_whence: 9, ..Default::default() };
    assert_eq!(w.state.fcntl_lock(fd, F_SETLK, &mut fl), Err(Errno::InVal));
    // Closing a dup (the description lives on) still drops them; while
    // the server says some are left elsewhere, every close asks.
    let dup = w.state.dup(fd).unwrap();
    let dup2 = w.state.dup(fd).unwrap();
    w.tree.borrow_mut().locks.clear();
    w.tree.borrow_mut().left = 1;
    w.state.close(dup).unwrap();
    w.tree.borrow_mut().left = 0;
    w.state.close(dup2).unwrap();
    // None left anywhere: later closes stay quiet.
    w.state.close(fd).unwrap();
    let t = w.tree.borrow();
    assert_eq!(t.locks.iter().map(|(_, r)| r.cmd).collect::<Vec<_>>(), [fs::FS_LOCK_UNLOCK_ALL; 2]);
}
