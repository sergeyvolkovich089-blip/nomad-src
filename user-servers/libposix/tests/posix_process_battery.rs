//! The process battery — the process round's own client-side words: the
//! **birth blob's adoption** (the `ROLE_ARGV` conveyor's argv/envp/fd
//! rows seed the cmdline, the environment — the fork marker row strips
//! at the seeding, arming the one-shot latch — and the fd rows adopt
//! as open descriptors over the shared session's handles), the
//! **fd map** the fork request builds from the parent's table (the
//! CLOEXEC rows skipped), the **signal-death decode** (the plane's
//! negative-status word renders the `WIFSIGNALED` shape), and the PM
//! **wire contract** from the client side (the new ops' request/reply
//! encodings round trip — the same words the real adapter speaks).

use devabi::DevInfoRecord;
use mimoza_libposix::task::{
    FakeTaskPlane, FdRow, PLANE_CONSOLE, PLANE_FS, PLANE_NULL, SpawnAction, SpawnRequest,
    TaskPlane, WNOHANG,
};
use mimoza_libposix::vfs::{DirEntry, NodeStat, Vfs, VfsError, READDIR_END};
use mimoza_libposix::thread::FakeThread;
use mimoza_libposix::{
    Console, DevRegistry, Errno, FakeMem, MemPlane, O_CLOEXEC, O_CREAT, O_RDWR, O_RDONLY, O_WRONLY,
    Planes, Posix, SEEK_CUR, ThreadPlane,
};
use permabi::{
    Reply, Request, PM_OP_ARGV, PM_OP_KILL, PM_OP_LAUNCH, PM_OP_RESPAWN, PM_OP_SIGNAL,
    PM_OP_STATUS, PM_OP_WAIT, PM_WAIT_FLAG_NOHANG,
};
use std::cell::RefCell;
use std::vec::Vec;

// ---------------------------------------------------------------------------
// The fakes: a permissive tree FS, the empty dev registry, a fixed
// clock, the no-op sleeper, the null console — the recording task plane
// behind an Rc door (the battery reads the conveyed request whole).
// ---------------------------------------------------------------------------

/// The permissive tree FS ("/" the dir, every other path a file) —
/// the shared probe: ONE monotonic handle counter (opens and dups
/// alike — the real server's own discipline: a fresh handle per
/// open, a fresh alias per dup, never a reused number) and the close
/// log (the reap and rollback words).
#[derive(Default)]
struct TreeProbe {
    next: u64,
    closed: Vec<u64>,
}

struct TreeVfs(std::rc::Rc<std::cell::RefCell<TreeProbe>>);
impl TreeVfs {
    fn new() -> Self {
        TreeVfs(std::rc::Rc::new(std::cell::RefCell::new(TreeProbe {
            next: 100,
            closed: Vec::new(),
        })))
    }
}
impl Vfs for TreeVfs {
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        if path == "/" {
            Ok((1, NodeStat { kind: 1, size: 0, mtime_ms: 0, ino: 1 }))
        } else {
            let mut probe = self.0.borrow_mut();
            probe.next += 1;
            let h = probe.next;
            Ok((h, NodeStat { kind: 0, size: 16, mtime_ms: 0, ino: 2 }))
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
        let mut probe = self.0.borrow_mut();
        probe.next += 1;
        Ok(probe.next)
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

/// The recording task plane: the fake behind a shared Rc door (the
/// battery's scripts reach the SAME cell the plane serves), the last
/// request captured whole.
struct RecTask {
    inner: std::rc::Rc<std::cell::RefCell<FakeTaskPlane>>,
    last: std::cell::RefCell<Option<SpawnRequest>>,
}
impl TaskPlane for RecTask {
    fn pid(&self) -> u64 {
        self.inner.borrow().pid()
    }
    fn spawn(&mut self, req: &SpawnRequest) -> Result<u64, Errno> {
        *self.last.borrow_mut() = Some(req.clone());
        self.inner.borrow_mut().spawn(req)
    }
    fn respawn(&mut self, pid: u64, req: &SpawnRequest) -> Result<(), Errno> {
        self.inner.borrow_mut().respawn(pid, req)
    }
    fn wait(&mut self, pid: u64) -> Result<Option<mimoza_libposix::task::WaitWord>, Errno> {
        self.inner.borrow_mut().wait(pid)
    }
    fn kill(&mut self, pid: u64) -> Result<(), Errno> {
        self.inner.borrow_mut().kill(pid)
    }
    fn exit(&self, _status: i32) -> ! {
        unreachable!("the battery never exits")
    }
    /// The door's drain (the F round's rig word): the script's marked
    /// words land as signals — the poll point's own delivery shape.
    fn drain_signals(&mut self, land: &mut dyn FnMut(u64)) {
        self.inner.borrow_mut().drain_signals(land)
    }
    /// The cross-process signal word (the F round's rig word): the
    /// fake's own-scoped registry answer.
    fn signal(&mut self, pid: u64, sig: i32) -> Result<(), Errno> {
        self.inner.borrow_mut().signal(pid, sig)
    }
}

/// The process battery's planes bundle.
struct ProcPlanes {
    dev: EmptyDev,
    clock: FixedClock,
    sleeper: NullSleeper,
    task: RecTask,
    mem: FakeMem,
    thread: FakeThread,
}

impl Planes for ProcPlanes {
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

/// The world: the state over the recording planes, the Rc door to the
/// fake task plane (the death scripts' reach), the vfs's shared probe.
struct World {
    state: Posix<TreeVfs, NullConsole, ProcPlanes>,
    task: std::rc::Rc<RefCell<FakeTaskPlane>>,
    tree: std::rc::Rc<std::cell::RefCell<TreeProbe>>,
}

fn world() -> World {
    // The own pid must not collide with the fake's slot cursor (it hands
    // out 64, 65, …): at 64 the first child IS this process, and kill()
    // takes the self path instead of the plane's signal word.
    let fake = FakeTaskPlane::new(4242);
    let inner = std::rc::Rc::new(RefCell::new(fake));
    let task = RecTask {
        inner: std::rc::Rc::clone(&inner),
        last: RefCell::new(None),
    };
    let task_door = std::rc::Rc::clone(&inner);
    let tree = TreeVfs::new();
    let probe = std::rc::Rc::clone(&tree.0);
    let planes = ProcPlanes {
        dev: EmptyDev,
        clock: FixedClock(1_000),
        sleeper: NullSleeper,
        task,
        mem: FakeMem::new(16),
        thread: FakeThread::new(),
    };
    let mut state = Posix::with_planes(tree, NullConsole::default(), planes);
    state.set_cmdline(b"posixdemo\0");
    World { state, task: task_door, tree: probe }
}

/// The birth blob's adoption: the argv rows seed the cmdline, the envp
/// rows the environment (whole — no protocol rows any more), the fd
/// rows adopt as open descriptors (the read works through the adopted
/// handle).
#[test]
fn the_birth_blob_adoption() {
    let mut w = world();
    // The blob: argv, envp, fd rows — the sections closed by empty rows.
    let blob = b"prog\0-v\0\0HOME=/\0\0fd=3:17:0:0\0fd=4:18:1:0\0\0";
    w.state.adopt_birth_blob(blob).unwrap();
    assert_eq!(w.state.environ().get("HOME"), Some("/"));
    // The fd rows adopted: reads work through the handles.
    let mut buf = [0u8; 4];
    let n = w.state.read(3, &mut buf).unwrap_or(0);
    assert_eq!((n, buf), (4, [b'x'; 4]), "the adopted fd reads");
}

/// The fd map a spawn request builds (the fdmap round's word): the
/// console trio rides as `Console` rows, every crossable open fd ≥ 3
/// as an `Fs` row carrying the **DUP'd** handle (the tree's fresh
/// alias — never the parent's own number), the CLOEXEC rows skip, and
/// the in-process pipe rows never ride.
#[test]
fn the_fd_map_row() {
    let mut w = world();
    let fd_plain = w.state.open("/a.txt", O_RDWR | O_CREAT).unwrap();
    let fd_cloexec = w.state.open("/b.txt", O_RDWR | O_CREAT | O_CLOEXEC).unwrap();
    let (pipe_r, _) = w.state.pipe().unwrap();
    assert_eq!((fd_plain, fd_cloexec, pipe_r), (3, 4, 5));
    let pid = w.state.posix_spawn("prog", &vec![String::from("prog")], &vec![], &vec![]).unwrap();
    assert_ne!(pid, 0);
    let req = w.state.planes().task.last.borrow().clone().unwrap();
    let map = &req.fd_map;
    assert_eq!(map.len(), 4, "trio + one Fs row; CLOEXEC and pipe rows skip");
    assert_eq!(map[0], FdRow { fd: 0, handle: 0, flags: O_RDWR, kind: 3, plane: PLANE_CONSOLE, cursor: 0 });
    assert_eq!(map[3], FdRow { fd: 3, handle: 103, flags: O_RDWR | O_CREAT, kind: 0, plane: PLANE_FS, cursor: 0 });
    assert!(map.iter().all(|r| r.fd != 4), "the CLOEXEC row skipped");
    assert!(map.iter().all(|r| r.fd != 5 && r.fd != 6), "the pipe rows never ride");
    // The parent's own handle (2) never rode the map: the probe's
    // close log is the reap's word, and the parent's fd still works.
    assert!(w.tree.borrow().closed.is_empty());
    let mut buf = [0u8; 4];
    assert_eq!(w.state.read(3, &mut buf).unwrap_or(0), 4);
}

/// The compiled map through the whole conveyor: `posix_spawn` with
/// file actions (an `Open` resolved in the parent, a `Dup` redirect,
/// a `Close`) compiles the child's whole fd table in the request —
/// and the birth blob round trip installs it whole in the child (the
/// marker word: the trio frees, the rows adopt by their plane words,
/// the cursor snapshot restores, the shared handle aliases one
/// description).
#[test]
fn the_compiled_map_and_the_marker_adoption() {
    let mut parent = world();
    let fd = parent.state.open("/log.txt", O_RDWR | O_CREAT).unwrap();
    assert_eq!(fd, 3);
    // Advance the cursor: the child's adopted description resumes from
    // the snapshot.
    let mut buf = [0u8; 8];
    let _ = parent.state.read(3, &mut buf).unwrap();
    let well = parent.state.open("/dev/null", O_WRONLY).unwrap();
    assert_eq!(well, 4);
    let kid = parent
        .state
        .posix_spawn(
            "kid",
            &vec![String::from("kid")],
            &vec![String::from("KID=1")],
            &vec![
                SpawnAction::Dup { fd: 3, new: 1 }, // a redirect
                SpawnAction::Close { fd: 2 },
                SpawnAction::Open {
                    fd: 5,
                    path: String::from("/in.txt"),
                    flags: O_RDONLY,
                    mode: 0o666,
                },
            ],
        )
        .unwrap();
    assert!(kid >= 64);
    let req = parent.state.planes().task.last.borrow().clone().unwrap();
    // The compiled map: 0 console, 1 = fd 3's row (the dup'd redirect),
    // 2 gone (the Close), 3 and 5 = the open rows, 4 = the null well.
    let map = &req.fd_map;
    assert_eq!(map.len(), 5);
    assert_eq!(map[0].plane, PLANE_CONSOLE);
    assert_eq!((map[1].fd, map[1].plane), (1, PLANE_FS));
    assert_eq!(map[1].handle, 103, "the inherited row's DUP'd alias");
    assert_eq!((map[1].cursor, map[1].flags), (8, O_RDWR | O_CREAT));
    assert_eq!((map[2].fd, map[2].handle), (3, 103), "the redirect shares the alias");
    assert_eq!((map[3].fd, map[3].plane, map[3].handle), (4, PLANE_NULL, 0));
    assert_eq!((map[4].fd, map[4].plane), (5, PLANE_FS));
    assert_eq!(map[4].handle, 102, "the freshly opened row rides whole (no dup)");
    assert!(map.iter().all(|r| r.fd != 2));
    // The blob round trip: encode the compiled map, adopt it in a
    // fresh child world.
    let blob = mimoza_libposix::task::encode_birth_blob(&req.argv, &req.envp, &req.fd_map);
    let mut child = world();
    child.state.adopt_birth_blob(&blob).unwrap();
    // The marker's authoritative word: the trio freed, the rows
    // adopted — fd 1 and fd 3 name the SAME description (the alias
    // word), the cursor snapshot restored.
    assert!(child.state.is_console_fd(0));
    assert!(!child.state.is_console_fd(2), "the Close freed it");
    let mut b = [0u8; 4];
    assert_eq!(child.state.read(1, &mut b).unwrap_or(0), 4);
    assert_eq!(child.state.read(3, &mut b).unwrap_or(0), 4, "the alias shares the row");
    // The cursor word: fd 1 resumed from the snapshot (8) and the two
    // reads advanced the ONE shared description through either name
    // (8 + 4 + 4).
    let st = child.state.lseek(1, 0, SEEK_CUR).unwrap();
    assert_eq!(st, 16);
    // The well row adopted: /dev/null's shape at fd 4.
    assert_eq!(child.state.write(4, b"zzz").unwrap_or(0), 3);
}

/// A child starts where its parent stands, whatever `PWD` says; a place it
/// does not have is the root.
#[test]
fn the_working_directory_goes_to_the_child() {
    let mut parent = world();
    parent.state.chdir("/dev").unwrap();
    parent.state.posix_spawn("kid", &vec![String::from("kid")], &vec![String::from("PWD=/else")], &vec![]).unwrap();
    let req = parent.state.planes().task.last.borrow().clone().unwrap();
    assert_eq!(req.cwd, "/dev");
    let born = |cwd: &str| {
        let mut child = world();
        let blob = mimoza_libposix::task::encode_birth_blob_signals(&req.argv, &req.envp, &req.fd_map, cwd, &req.signals);
        child.state.adopt_birth_blob(&blob).unwrap();
        let mut path = [0; 64];
        let n = child.state.getcwd(&mut path).unwrap();
        String::from_utf8(path[..n].to_vec()).unwrap().trim_end_matches('\0').to_string()
    };
    assert_eq!((born(&req.cwd), born("/dev/none")), (String::from("/dev"), String::from("/")));
}

/// The marker's empty word: an authoritative map with no rows is a
/// child with NOTHING open — the born trio frees (the loader's old
/// marker-less blobs keep it, the earlier adoption test's word).
#[test]
fn the_empty_authoritative_map_frees_the_trio() {
    let mut w = world();
    assert!(w.state.is_console_fd(1));
    let blob = mimoza_libposix::task::encode_birth_blob(&[], &[], &[]);
    w.state.adopt_birth_blob(&blob).unwrap();
    assert!(!w.state.is_console_fd(0));
    assert!(!w.state.is_console_fd(1));
    assert!(!w.state.is_console_fd(2));
    // The lowest-free rule answers from 0 now (a slot like any other).
    let fd = w.state.open("/a", O_RDONLY).unwrap();
    assert_eq!(fd, 0);
}

/// The signal-death decode: the plane's negative-status word renders
/// the `WIFSIGNALED` shape (the status IS the signal), an exit death
/// the `WIFEXITED` shape.
#[test]
fn the_signal_death_decode() {
    let mut w = world();
    let kid = w.state.spawn("mod", &["mod".to_string()]).unwrap();
    // A KILL-shaped death word (the manager's raw word, the low bits).
    w.task.borrow_mut().die(kid, -9);
    let word = w.state.waitpid(kid, true).unwrap().unwrap();
    assert!(!mimoza_libposix::task::wifexited(word.status));
    assert!(mimoza_libposix::task::wifsignaled(word.status));
    assert_eq!(mimoza_libposix::task::wtermsig(word.status), 9);
    // An exit death: the W-encoding row.
    let kid2 = w.state.spawn("mod", &["mod".to_string()]).unwrap();
    w.task.borrow_mut().die(kid2, 3);
    let word = w.state.waitpid(kid2, true).unwrap().unwrap();
    assert!(mimoza_libposix::task::wifexited(word.status));
    assert_eq!(mimoza_libposix::task::wexitstatus(word.status), 3);
    let _ = WNOHANG;
}

/// The PM wire contract, client side: the new ops' encodings round trip
/// (the words the real adapter speaks), the WAIT reply's reaped flag
/// and death word, the LAUNCH reply's pid.
#[test]
fn the_pm_wire_contract() {
    // The client's request encodings (the four-word shapes).
    let a = Request { opcode: PM_OP_ARGV, tag: 7, arg: 0xAABB, arg2: 0xCCDD, caps: [permabi::VOID_CAP; 4] };
    let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
    a.encode(&mut data, &mut caps);
    assert_eq!(data, [PM_OP_ARGV, 7, 0xAABB, 0xCCDD]);
    let back = Request::decode(&data, &caps);
    assert_eq!(back, a);
    // The WAIT/RESPAWN/KILL/LAUNCH/STATUS shapes (the known-opcode
    // row whole).
    for op in [PM_OP_WAIT, PM_OP_RESPAWN, PM_OP_KILL, PM_OP_LAUNCH, PM_OP_STATUS] {
        let r = Request { opcode: op, tag: 1, arg: 0x21, arg2: PM_WAIT_FLAG_NOHANG, caps: [permabi::VOID_CAP; 4] };
        assert!(r.known_opcode(), "the opcode row is known: {op}");
    }
    // The replies: the LAUNCH pid word, the WAIT reaped + death word.
    let l = Reply::launched(5, 0x100, 3, 0x99);
    l.encode(&mut data, &mut caps);
    assert_eq!(Reply::decode(&data, &caps), l);
    assert_eq!(data[2], 0x100, "the pid rides word0");
    let w = Reply::waited(6, 1, (1 << 60) | 3);
    w.encode(&mut data, &mut caps);
    assert_eq!(data, [6, permabi::PM_OK, 1, (1 << 60) | 3]);
    assert_eq!(Reply::decode(&data, &caps), w);
    let _ = WNOHANG;
}

/// The F round's client words: the DOOR's drain at the poll points (the
/// manager's marked words land in the broker — the delivery shape
/// `PM_SIGNAL_MARK | sig`), the cross-process `kill` through the task
/// plane's signal seam (the pm row the real adapter speaks — the fake's
/// own-scoped twin), and the PM wire's SIGNAL encoding (the round
/// trip's own pin).
#[test]
fn the_cross_process_signal_words() {
    let mut w = world();
    // The wire's own word: SIGNAL rides its pid and the number, the
    // marked door word packs the high bit + the low 7.
    let s = Request { opcode: PM_OP_SIGNAL, tag: 9, arg: 0x21, arg2: 15, caps: [permabi::VOID_CAP; 4] };
    let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
    s.encode(&mut data, &mut caps);
    assert_eq!(data, [PM_OP_SIGNAL, 9, 0x21, 15]);
    assert!(Request::decode(&data, &caps).known_opcode());
    assert_eq!(permabi::PM_SIGNAL_MARK, 1 << 63);
    assert_eq!(permabi::pm_signal_number(permabi::pm_signal_word(15)), 15);
    // The door's drain: a marked word scripted onto the task plane's
    // door — the poll point (read is one) lands the broker's delivery
    // (a SIGWINCH: the quiet default drops, the read's EAGAIN word
    // rides unchanged — the observable is the script DRAINED).
    w.task.borrow_mut().door_words.push(permabi::PM_SIGNAL_MARK | 28);
    let mut buf = [0u8; 4];
    assert_eq!(w.state.read(0, &mut buf), Err(Errno::Again));
    assert!(w.task.borrow().door_words.is_empty(), "the poll point drained the door");
    // The cross-process kill: the task plane's signal seam (the fake's
    // own-scoped registry — a child's pid answers Ok, a foreign pid
    // ESRCH; the pm row the real adapter speaks).
    let kid = w.state.spawn("mod", &["mod".to_string()]).unwrap();
    w.state.kill(kid as i64, 15).unwrap();
    assert_eq!(w.task.borrow().signalled, vec![(kid, 15)]);
    assert_eq!(w.state.kill(999, 15), Err(Errno::Srch));
}
