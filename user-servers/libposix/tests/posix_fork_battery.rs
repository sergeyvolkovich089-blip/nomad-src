//! The fork battery — the v10 round's own words: the pid discipline
//! (the fork answers the capability-slot index words — unique, dense,
//! never 0), the one-shot child latch (the `LIBPOSIX_FORK_PID`
//! marker row: the birth strips it, the first `fork()` answers `0`),
//! the whole fork request (argv from the cmdline blob, envp from the
//! environ store, the fd row as `Dup` actions with the CLOEXEC rows
//! skipped — both bits live since this round), the respawn relay
//! (the exec'd image keeps the ORIGINAL pid: the death watch is
//! keyed on it and survives the swap), the waitpid row with the
//! SIGCHLD enqueue, and the kill/probe words — every seam the
//! library's own fake task plane drives.

use devabi::DevInfoRecord;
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
    fn wait(&mut self, pid: u64, nohang: bool) -> Result<Option<WaitWord>, Errno> {
        self.inner.borrow_mut().wait(pid, nohang)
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
    let tree = Rc::new(RefCell::new(TreeInner { next: 100, closed: Vec::new() }));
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
    // fork's request takes the module word from argv[0] (the composition
    // root's discipline) — a world without a cmdline honestly refuses
    // ENOENT, so the fixture seeds one; the relay tests re-seed their own.
    state.set_cmdline(b"posixdemo\0");
    World { state, task, refuse, refuse_spawn, tree }
}

// ---------------------------------------------------------------------------

/// The pid discipline: `fork` answers the slot-cursor words —
/// unique, dense, never 0 — and both children sit in the waitpid
/// registry (the `kill(pid, 0)` probe's own word).
#[test]
fn the_pid_is_the_slot_word() {
    let mut w = world();
    let a = w.state.fork().unwrap();
    let b = w.state.fork().unwrap();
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

/// The child latch: a fork-child's birth marker arms the one-shot
/// word — the FIRST `fork()` answers `0` (the restart model's child
/// word), the SECOND is the real relay (the request's marker word =
/// this process's own pid).
#[test]
fn the_child_latch_word() {
    let mut w = world();
    w.state.set_cmdline(b"posixdemo\0-v\0"); // the module word the relay needs
    w.state.set_fork_mark(77);
    assert_eq!(w.state.fork().unwrap(), 0); // the child word, once
    // The next fork is the real relay: the pid word and the marker.
    let pid = w.state.fork().unwrap();
    assert!(pid >= 64);
    let req = w.task.borrow().last_request.clone().unwrap();
    assert_eq!(req.fork, Some(4242)); // the parent of the grandchild
}

/// The marker row through the environment: the seeding strips it and
/// arms the latch; the rest of the environment rides untouched.
#[test]
fn the_marker_through_the_environment() {
    let mut w = world();
    w.state.seed_environ(b"HOME=/\0LIBPOSIX_FORK_PID=4242\0PATH=/bin\0");
    assert_eq!(w.state.fork().unwrap(), 0); // the marker armed the latch
    // The protocol row is stripped — never user data.
    assert_eq!(w.state.environ().get("LIBPOSIX_FORK_PID"), None);
    assert_eq!(w.state.environ().get("HOME"), Some("/"));
    assert_eq!(w.state.environ().get("PATH"), Some("/bin"));
}

/// The whole fork request: the module word from argv[0], the argv
/// row from the cmdline blob, the envp rows from the store, the fd
/// row as `Dup` actions — the stdio trio always, every CROSSABLE open
/// fd ≥ 3 (the pipes are in-process: they ride neither word, the
/// fdmap round's honest skip) — and the compiled fd map with the same
/// rows (every inherited Fs handle DUP'd — a fresh alias, never the
/// parent's own number).
#[test]
fn the_fork_request_whole() {
    let mut w = world();
    w.state.set_cmdline(b"posixdemo\0-v\0--x\0");
    w.state.seed_environ(b"HOME=/\0A=1\0");
    assert_eq!(w.state.open("/", O_RDONLY | O_DIRECTORY).unwrap(), 3);
    let (r, _) = w.state.pipe().unwrap();
    assert_eq!(r, 4);
    let pid = w.state.fork().unwrap();
    let req = w.task.borrow().last_request.clone().unwrap();
    assert_eq!(req.module, "posixdemo"); // argv[0] IS the module word
    assert_eq!(req.argv, vec!["posixdemo", "-v", "--x"]);
    assert_eq!(req.envp, vec!["HOME=/", "A=1"]);
    assert_eq!(req.fork, Some(4242));
    assert_eq!(
        req.actions,
        vec![
            SpawnAction::Dup { fd: 0, new: 0 },
            SpawnAction::Dup { fd: 1, new: 1 },
            SpawnAction::Dup { fd: 2, new: 2 },
            SpawnAction::Dup { fd: 3, new: 3 },
            // The pipe rows (4/5) are in-process: no Dup action — the
            // child cannot have them, neither word pretends it can.
        ]
    );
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
/// new row all leave BOTH the fork/exec words; the trio always rides.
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
    w.state.fork().unwrap();
    let req = w.task.borrow().last_request.clone().unwrap();
    assert_eq!(
        req.actions,
        vec![
            SpawnAction::Dup { fd: 0, new: 0 },
            SpawnAction::Dup { fd: 1, new: 1 },
            SpawnAction::Dup { fd: 2, new: 2 },
            SpawnAction::Dup { fd: 5, new: 5 }, // c lives; a (F_SETFD) and b (O_CLOEXEC) skipped
        ]
    );
    // The dup 9 (CLOEXEC) is skipped too — fd 9 was never conveyed.
    assert!(!req.actions.contains(&SpawnAction::Dup { fd: 9, new: 9 }));
    // The map's own word: the trio + the one surviving Fs row, its
    // handle the DUP'd alias — never the parent's own 2.
    assert_eq!(req.fd_map.len(), 4);
    let row = req.fd_map.iter().find(|r| r.fd == 5).unwrap();
    assert_eq!((row.plane, row.handle), (PLANE_FS, 101));
    assert!(!req.fd_map.iter().any(|r| r.fd == 3 || r.fd == 4 || r.fd == 9));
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
    let kid = w.state.fork().unwrap();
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

/// The respawn relay: the exec'd image keeps the ORIGINAL pid — the
/// row's status resets, the replacement's death reaps under the
/// same pid the parent's `fork` answered.
#[test]
fn the_respawn_relay() {
    let mut w = world();
    let kid = w.state.fork().unwrap();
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
    let a = w.state.fork().unwrap();
    let b = w.state.fork().unwrap();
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
    let kid = w.state.fork().unwrap();
    assert!(w.state.kill(kid as i64, 0).is_ok()); // the probe
    assert!(w.state.kill(kid as i64, SIGKILL).is_ok()); // the lever
    assert_eq!(w.state.kill(-1, 0), Err(Errno::InVal)); // no process groups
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
    let kid = w.state.fork().unwrap();
    assert!(w.state.waitpid(kid, true).unwrap().is_none());
}
