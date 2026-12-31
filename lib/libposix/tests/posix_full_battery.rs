//! The full-POSIX battery: the namespace router (`/dev`, `/proc`), the
//! tty plane, the pipe ring, the datagram sockets, the fcntl/poll
//! words, the clock and the environ — the library's every new plane
//! driven through the same fake seam discipline the FS battery rides
//! (a fake registry, a recorder stream, a queued net, a counting
//! clock — the real adapters' shapes, the tests' own twins).

use mimoza_libposix::netsock::{SockaddrIn, AF_UNIX};
use mimoza_libposix::stat::{Stat, S_IFBLK, S_IFCHR, S_IFMT, S_IFREG, S_IFIFO, S_IFSOCK, Timespec};
use mimoza_libposix::task::{SpawnRequest, WaitWord};
use mimoza_libposix::vfs::{DirEntry, NodeStat, Vfs, VfsError, READDIR_END};
use mimoza_libposix::{
    Clock, Console, DevRegistry, Errno, FakeMem, MemPlane, NetPlane, O_APPEND, O_CREAT, O_EXCL, O_NONBLOCK, O_TRUNC,
    O_RDONLY, O_RDWR, O_WRONLY, POLLNVAL, POLLERR, SEEK_SET, Planes, PollFd, POLLIN, POLLOUT, Posix, Sleeper,
    StreamSession, TaskPlane, F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL, FD_CLOEXEC,
};
use std::boxed::Box;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;

// ---------------------------------------------------------------------------
// The fakes: a tiny tree FS, a recording dev registry, a recorder
// stream, a queued net, a counting clock, a recording sleeper, a
// scripted task plane.
// ---------------------------------------------------------------------------

/// The fake FS: a BTreeMap tree behind the `Vfs` seam (the new
/// battery's own stand-in — the gold FS battery drives the real
/// server; this one is enough for the router's cross-plane tests).
struct TreeVfs {
    files: BTreeMap<String, Vec<u8>>,
    #[allow(dead_code)]
    dirs: Vec<String>,
}

impl TreeVfs {
    fn new() -> Self {
        TreeVfs { files: BTreeMap::new(), dirs: vec![String::from("/")] }
    }
    fn node_stat(path: &str) -> NodeStat {
        if path == "/" {
            NodeStat { kind: 1, size: 0, mtime_ms: 0, ino: 1 }
        } else if path.ends_with('/') || path.ends_with("dir") {
            NodeStat { kind: 1, size: 0, mtime_ms: 0, ino: path.len() as u64 }
        } else {
            NodeStat { kind: 0, size: 8, mtime_ms: 0, ino: path.len() as u64 }
        }
    }
}

impl Vfs for TreeVfs {
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        if path == "/" || self.files.contains_key(path) {
            Ok((path.len() as u64, Self::node_stat(path)))
        } else {
            Err(VfsError::Fs(mimoza_fs_status_not_found()))
        }
    }
    fn openat(&mut self, _dir: u64, path: &str) -> Result<(u64, NodeStat), VfsError> {
        self.open_abs(path)
    }
    fn walk(&mut self, _dir: u64, _name: &str) -> Result<(u64, NodeStat), VfsError> {
        Err(VfsError::Fs(mimoza_fs_status_not_found()))
    }
    fn read(&mut self, handle: u64, offset: u64, out: &mut [u8]) -> Result<u32, VfsError> {
        let _ = (handle, offset);
        out.fill(b'x');
        Ok(out.len() as u32)
    }
    fn write(&mut self, _handle: u64, _offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        Ok(data.len() as u32)
    }
    fn close(&mut self, _handle: u64) -> Result<(), VfsError> {
        Ok(())
    }
    fn create(&mut self, _dir: u64, _name: &str, _kind: u8) -> Result<u64, VfsError> {
        Err(VfsError::Fs(15))
    }
    fn symlink(&mut self, _dir: u64, _name: &str, _target: &str) -> Result<u64, VfsError> {
        Err(VFS_E_UNSUPPORTED)
    }
    fn remove(&mut self, _handle: u64) -> Result<(), VfsError> {
        Ok(())
    }
    fn rename(
        &mut self,
        _old_dir: u64,
        _old_name: &str,
        _new_dir: u64,
        _new_name: &str,
    ) -> Result<(), VfsError> {
        Ok(())
    }
    fn truncate(&mut self, _handle: u64, _len: u64) -> Result<(), VfsError> {
        Ok(())
    }
    fn dup(&mut self, handle: u64) -> Result<u64, VfsError> {
        Ok(handle)
    }
    fn stat(&mut self, handle: u64) -> Result<NodeStat, VfsError> {
        Ok(NodeStat { kind: 0, size: 8, mtime_ms: 0, ino: handle })
    }
    fn readdir(&mut self, _handle: u64, cookie: u64) -> Result<(Vec<DirEntry>, u64), VfsError> {
        if cookie == READDIR_END {
            return Ok((Vec::new(), READDIR_END));
        }
        Ok((
            vec![DirEntry { name: String::from("a"), kind: 0, cookie: READDIR_END }],
            READDIR_END,
        ))
    }
    fn readlink(&mut self, _handle: u64) -> Result<String, VfsError> {
        Err(VFS_E_UNSUPPORTED)
    }
}

/// The FS not-found status word (include/abi/fs's own number — the fake's
/// refusal vocabulary).
fn mimoza_fs_status_not_found() -> u64 {
    2 // FS_E_NOT_FOUND
}

/// The unsupported status word (FS_E_UNSUPPORTED).
const VFS_E_UNSUPPORTED: VfsError = VfsError::Fs(13);

/// One recorded claim: the device id and the cap word handed back.
#[derive(Clone, Debug, PartialEq)]
struct Claim {
    device_id: u64,
    class: Option<u32>,
}

/// The fake dev registry: a fixed ENUM snapshot and a claim ledger.
#[derive(Default)]
struct FakeDev {
    claims: Vec<Claim>,
    refuse_claims: bool,
}

impl FakeDev {
    fn records() -> Vec<devabi::DevInfoRecord> {
        // Two identical cards (the collision word) and one block node.
        let serial = |id: u64| devabi::DevInfoRecord {
            device_id: id,
            vendor: 0x1af4,
            device: 0x1001,
            class_code: 0x070000,
            state: 1,
            serving_class: 1, // DEV_CLASS_STREAM
            revision: 0,
            header_type: 0,
            iface_version: 1,
            driver: 1,
        };
        let block = devabi::DevInfoRecord {
            device_id: 0x300,
            vendor: 0x8086,
            device: 0x2922,
            class_code: 0x010600,
            state: 1,
            serving_class: 2, // DEV_CLASS_BLOCK
            revision: 0,
            header_type: 0,
            iface_version: 1,
            driver: 1,
        };
        vec![serial(24), serial(32), block]
    }
}

impl DevRegistry for FakeDev {
    fn enumerate(&mut self) -> Result<Vec<devabi::DevInfoRecord>, Errno> {
        Ok(Self::records())
    }
    fn claim(&mut self, device_id: u64) -> Result<u64, Errno> {
        if self.refuse_claims {
            return Err(Errno::Io);
        }
        self.claims.push(Claim { device_id, class: None });
        Ok(0x1000 + device_id) // the claimed cap word
    }
    fn claim_class(&mut self, class: u32) -> Result<u64, Errno> {
        if self.refuse_claims {
            return Err(Errno::Io);
        }
        self.claims.push(Claim { device_id: 0, class: Some(class) });
        Ok(0x2000 + class as u64)
    }
    fn claim_named(&mut self, name: &str) -> Result<u64, Errno> {
        // The catalog knows two streams by name.
        match name {
            "stream1" | "modem" => {
                self.claims.push(Claim { device_id: 0, class: Some(devabi::DEV_CLASS_STREAM) });
                Ok(0x3000)
            }
            _ => Err(Errno::NoEnt),
        }
    }
}

/// The recorder stream: a pending buffer in, an out capture out (the
/// fake `StreamSession` the tty and the claimed devices ride).
struct RecStream {
    pending: Rc<RefCell<Vec<u8>>>,
    out: Rc<RefCell<Vec<u8>>>,
}

impl StreamSession for RecStream {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        let mut p = self.pending.borrow_mut();
        let n = p.len().min(out.len());
        out[..n].copy_from_slice(&p[..n]);
        p.drain(..n);
        Ok(n)
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        self.out.borrow_mut().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<(), Errno> {
        Ok(())
    }
    fn capacity(&mut self) -> Result<u64, Errno> {
        Ok(64)
    }
}

/// The fake net: a datagram queue in, a send ledger out.
#[derive(Default)]
struct FakeNet {
    pending: Vec<(Vec<u8>, [u8; 4], u16)>,
    sent: Vec<(u64, Vec<u8>)>,
    dialed: usize,
    /// The lanes opened and not closed.
    open: Rc<RefCell<std::collections::BTreeSet<u64>>>,
}

impl FakeNet {
    fn lane(&mut self) -> Result<u64, Errno> {
        self.dialed += 1;
        self.open.borrow_mut().insert(self.dialed as u64);
        Ok(self.dialed as u64)
    }
}

impl NetPlane for FakeNet {
    fn dial(&mut self, _src: u16, _dst: [u8; 4], _dst_port: u16) -> Result<u64, Errno> {
        self.lane()
    }
    fn listen(&mut self, _port: u16) -> Result<u64, Errno> {
        self.lane()
    }
    fn send(&mut self, handle: u64, data: &[u8]) -> Result<usize, Errno> {
        self.sent.push((handle, data.to_vec()));
        Ok(data.len())
    }
    fn send_to(&mut self, handle: u64, _dst: [u8; 4], _p: u16, data: &[u8]) -> Result<usize, Errno> {
        self.sent.push((handle, data.to_vec()));
        Ok(data.len())
    }
    fn recv(&mut self, _handle: u64, out: &mut [u8]) -> Result<(usize, [u8; 4], u16), Errno> {
        match self.pending.pop() {
            Some((d, ip, p)) => {
                let n = d.len().min(out.len());
                out[..n].copy_from_slice(&d[..n]);
                Ok((n, ip, p))
            }
            None => Err(Errno::Again),
        }
    }
    fn poll(&mut self, _handle: u64) -> Result<bool, Errno> {
        Ok(!self.pending.is_empty())
    }
    fn close(&mut self, handle: u64) -> Result<(), Errno> {
        assert!(self.open.borrow_mut().remove(&handle), "closed twice: {handle}");
        Ok(())
    }
    fn stream_dial(&mut self, _src: u16, _dst: [u8; 4], _port: u16) -> Result<u64, Errno> {
        self.lane()
    }
    fn stream_listen(&mut self, _port: u16) -> Result<u64, Errno> {
        self.lane()
    }
    fn stream_accept(&mut self, _handle: u64) -> Result<(u64, [u8; 4], u16), Errno> {
        Ok((self.lane()?, [10, 0, 0, 9], 51000))
    }
    fn stream_state(&mut self, _handle: u64) -> Result<(u8, bool, bool), Errno> {
        Ok((2, false, true))
    }
}

/// The clock: only sleeping moves it.
#[derive(Clone)]
struct FakeClock(std::rc::Rc<std::cell::Cell<u64>>);
impl Clock for FakeClock {
    fn now_ns(&self) -> Result<u64, Errno> {
        Ok(self.0.get())
    }
}

struct FakeSleeper(FakeClock);
impl Sleeper for FakeSleeper {
    fn sleep_ms(&mut self, ms: u64) -> Result<(), Errno> {
        self.0.0.set(self.0.0.get() + ms * 1_000_000);
        Ok(())
    }
}

/// The scripted task plane.
#[derive(Default)]
struct FakeTask {
    spawned: Vec<u64>,
    dead: BTreeMap<u64, i32>,
}
impl TaskPlane for FakeTask {
    fn pid(&self) -> u64 {
        4242
    }
    fn spawn(&mut self, _req: &SpawnRequest) -> Result<u64, Errno> {
        let pid = 100 + self.spawned.len() as u64;
        self.spawned.push(pid);
        Ok(pid)
    }
    fn respawn(&mut self, _pid: u64, _req: &SpawnRequest) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }
    fn wait(&mut self, pid: u64) -> Result<Option<WaitWord>, Errno> {
        if let Some(&s) = self.dead.get(&pid) {
            return Ok(Some(WaitWord { pid, status: s }));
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
        unreachable!()
    }
}

/// The full fake planes bundle: every seam a twin, shared state in
/// `Rc<RefCell>` (the stream factory mints recorders into the same
/// captures).
struct FakePlanes {
    dev: FakeDev,
    pending: Rc<RefCell<Vec<u8>>>,
    console_out: Rc<RefCell<Vec<u8>>>,
    net: FakeNet,
    clock: FakeClock,
    sleeper: FakeSleeper,
    task: FakeTask,
    mem: FakeMem,
    thread: mimoza_libposix::thread::FakeThread,
    /// The kernel generator's stand-in: `None` — no generator (the
    /// api's host well), `Some(false)` — not seeded, `Some(true)` —
    /// seeded (a counter stream).
    rng: Option<bool>,
    rng_ctr: u8,
}

impl FakePlanes {
    fn new() -> Self {
        let clock = FakeClock(std::rc::Rc::new(std::cell::Cell::new(1_234_567_891_234)));
        FakePlanes {
            dev: FakeDev::default(),
            pending: Rc::new(RefCell::new(Vec::new())),
            console_out: Rc::new(RefCell::new(Vec::new())),
            net: FakeNet::default(),
            sleeper: FakeSleeper(clock.clone()),
            clock,
            task: FakeTask::default(),
            mem: FakeMem::new(4096),
        thread: mimoza_libposix::thread::FakeThread::new(),
            rng: None,
            rng_ctr: 0,
        }
    }
}

impl Planes for FakePlanes {
    fn dev(&mut self) -> &mut dyn DevRegistry {
        &mut self.dev
    }
    fn stream(&mut self, _service_cap: u64) -> Result<Box<dyn StreamSession>, Errno> {
        // Every claimed cap becomes its own recorder, every one
        // sharing the pending buffer and its own out capture (the
        // tests feed the shared pending and read the outs back).
        Ok(Box::new(RecStream {
            pending: self.pending.clone(),
            out: Rc::new(RefCell::new(Vec::new())),
        }))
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

    fn random(&mut self, out: &mut [u8]) -> Result<(), Errno> {
        match self.rng {
            None => Err(Errno::NoSys),
            Some(false) => Err(Errno::Again),
            Some(true) => {
                for b in out.iter_mut() {
                    self.rng_ctr = self.rng_ctr.wrapping_add(1);
                    *b = self.rng_ctr;
                }
                Ok(())
            }
        }
    }
}

/// The console: the same recorder shape (a claimed-session console —
/// what `TtyConsole` wraps on the target).
struct RecConsole {
    pending: Rc<RefCell<Vec<u8>>>,
    out: Rc<RefCell<Vec<u8>>>,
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
}

/// The battery's birth: a full POSIX over the fake planes, the
/// recorder console fed from the shared pending buffer.
fn posix() -> (Posix<TreeVfs, RecConsole, FakePlanes>, Rc<RefCell<Vec<u8>>>, Rc<RefCell<Vec<u8>>>) {
    let planes = FakePlanes::new();
    let pending = planes.pending.clone();
    let console_out = planes.console_out.clone();
    let console = RecConsole { pending: pending.clone(), out: console_out.clone() };
    let p = Posix::with_cwd_and_planes(TreeVfs::new(), console, planes, "/");
    (p, pending, console_out)
}

// ---------------------------------------------------------------------------
// The words
// ---------------------------------------------------------------------------

/// The /dev shape: the aliases list, the device walk, the read-only
/// refusals, the EROFS words.
#[test]
fn the_dev_tree_serves_the_snapshot() {
    let (mut p, _pending, _out) = posix();
    p.refresh_dev().unwrap();
    // The root lists the aliases and the device dir.
    let names = p.listdir("/dev").unwrap();
    let got: Vec<String> = names.into_iter().map(|e| e.name).collect();
    assert!(got.contains(&"null".to_string()));
    assert!(got.contains(&"urandom".to_string()));
    assert!(got.contains(&"device".to_string()));
    // The vendor level, the device level, the ECAM leaves (two
    // identical cards — the collision word).
    assert_eq!(
        p.listdir("/dev/device").unwrap().into_iter().map(|e| e.name).collect::<Vec<_>>(),
        vec!["1af4".to_string(), "8086".to_string()]
    );
    let leaves = p.listdir("/dev/device/1af4/1001").unwrap();
    assert_eq!(
        leaves.into_iter().map(|e| e.name).collect::<Vec<_>>(),
        vec!["24".to_string(), "32".to_string()]
    );
    // The stat words: S_IFCHR for the stream, S_IFBLK for the volume.
    let mut st = Stat::zeroed();
    p.stat("/dev/device/1af4/1001/24", &mut st).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFCHR);
    assert_eq!(st.st_rdev, 24);
    p.stat("/dev/device/8086/2922/768", &mut st).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFBLK);
    assert_eq!(st.st_rdev, 0x300);
    // A claimed STREAM node opens: the claim lands in the ledger.
    let fd = p.open("/dev/device/1af4/1001/24", O_RDWR).unwrap();
    assert!(fd >= 3);
    // isatty: the claimed device is a tty.
    assert!(p.isatty(fd).is_ok());
    p.close(fd).unwrap();
    // The volume node refuses the byte plane (srv-disk's own).
    assert_eq!(
        p.open("/dev/device/8086/2922/768", O_RDONLY),
        Err(Errno::NoSys)
    );
    // The read-only words: EROFS everywhere in the synthetic tree.
    assert_eq!(p.mkdir("/dev/x"), Err(Errno::RoFs));
    assert_eq!(p.unlink("/dev/null"), Err(Errno::RoFs));
    assert_eq!(p.open("/dev/nope", O_CREAT | O_WRONLY), Err(Errno::RoFs));
    // What is there opens as `> /dev/null` of a shell asks for it.
    let null = p.open("/dev/null", O_CREAT | O_TRUNC | O_WRONLY).unwrap();
    assert_eq!(p.write(null, b"gone"), Ok(4));
    p.close(null).unwrap();
    assert_eq!(p.open("/dev/null", O_CREAT | O_EXCL | O_WRONLY), Err(Errno::Exist));
    assert_eq!(p.rename("/dev/null", "/dev/x"), Err(Errno::RoFs));
    // An unknown node: ENOENT.
    assert_eq!(p.stat("/dev/whatever", &mut st), Err(Errno::NoEnt));
}

/// A catalog name opens as a stream node: `/dev/<name>` rides the
/// NAME-selector claim; an unknown name stays ENOENT.
#[test]
fn a_catalog_name_opens_as_a_stream() {
    let (mut p, pending, _) = posix();
    let fd = p.open("/dev/modem", O_RDWR).unwrap();
    assert!(p.isatty(fd).is_ok());
    assert_eq!(p.write(fd, b"AT").unwrap(), 2);
    pending.borrow_mut().extend_from_slice(b"OK");
    let mut buf = [0u8; 4];
    assert_eq!(p.read(fd, &mut buf).unwrap(), 2);
    p.close(fd).unwrap();
    assert_eq!(p.open("/dev/nosuch", O_RDWR), Err(Errno::NoEnt));
}

/// The claimed session's bytes: the writes land, the reads answer the
/// pending buffer, EAGAIN never lies EOF.
#[test]
fn the_claimed_stream_reads_and_writes() {
    let (mut p, pending, _) = posix();
    p.refresh_dev().unwrap();
    let fd = p.open("/dev/device/1af4/1001/32", O_RDWR).unwrap();
    assert_eq!(p.write(fd, b"hi device").unwrap(), 9);
    // Pending bytes come home.
    pending.borrow_mut().extend_from_slice(b"reply");
    let mut buf = [0u8; 8];
    assert_eq!(p.read(fd, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"reply");
    // Spent: EAGAIN (never a lying EOF).
    assert_eq!(p.read(fd, &mut buf), Err(Errno::Again));
    // lseek refuses ESPIPE.
    assert_eq!(p.lseek(fd, 0, 0), Err(Errno::SPipe));
    p.close(fd).unwrap();
}

/// The fixed wells: null's sink, zero's fill, urandom's varying bytes.
#[test]
fn the_wells_own_words() {
    let (mut p, _, _) = posix();
    let n = p.open("/dev/null", O_RDWR).unwrap();
    assert_eq!(p.write(n, b"gone").unwrap(), 4);
    assert_eq!(p.read(n, &mut [0u8; 4]).unwrap(), 0); // EOF
    p.close(n).unwrap();
    let z = p.open("/dev/zero", O_RDONLY).unwrap();
    let mut buf = [1u8; 16];
    assert_eq!(p.read(z, &mut buf).unwrap(), 16);
    assert_eq!(buf, [0u8; 16]);
    p.close(z).unwrap();
    let r = p.open("/dev/urandom", O_RDONLY).unwrap();
    let mut a = [0u8; 16];
    let mut b = [0u8; 16];
    p.read(r, &mut a).unwrap();
    p.read(r, &mut b).unwrap();
    assert_ne!(a, b);
    p.close(r).unwrap();
    // The fstat row: a character device.
    let mut st = Stat::zeroed();
    p.fstat(1, &mut st).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFCHR);
}

/// urandom rides the kernel generator: an unseeded one refuses EAGAIN
/// (never a weak stand-in), a seeded one is the source of the bytes.
#[test]
fn urandom_never_falls_back_to_a_weak_well() {
    let (mut p, _, _) = posix();
    p.planes_mut().rng = Some(false);
    let r = p.open("/dev/urandom", O_RDONLY).unwrap();
    let mut a = [0u8; 4];
    assert_eq!(p.read(r, &mut a), Err(Errno::Again));
    assert_eq!(p.random_bytes(&mut a), Err(Errno::Again));
    p.planes_mut().rng = Some(true);
    assert_eq!(p.read(r, &mut a).unwrap(), 4);
    assert_eq!(a, [1, 2, 3, 4], "the bytes are the generator's own");
    p.close(r).unwrap();
}

/// The tty console: writes land in the session, reads answer pending,
/// isatty answers the armed word, /dev/console routes to the same
/// session.
#[test]
fn the_tty_console_rides_the_session() {
    let (mut p, pending, out) = posix();
    // The stdio trio writes to the console's capture.
    assert_eq!(p.write(1, b"hello out").unwrap(), 9);
    assert_eq!(p.write(2, b"err line").unwrap(), 8);
    assert_eq!(out.borrow().as_slice(), b"hello outerr line");
    // Pending stdin bytes come home; spent answers EAGAIN.
    pending.borrow_mut().extend_from_slice(b"input");
    let mut buf = [0u8; 8];
    assert_eq!(p.read(0, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"input");
    assert_eq!(p.read(0, &mut buf), Err(Errno::Again));
    // isatty: the armed console answers true.
    assert!(p.isatty(0).is_ok());
    assert!(p.isatty(1).is_ok());
    // /dev/console routes to the SAME console plane.
    let fd = p.open("/dev/console", O_RDWR).unwrap();
    assert!(p.isatty(fd).is_ok());
    assert_eq!(p.write(fd, b"via dev").unwrap(), 7);
    assert_eq!(out.borrow().as_slice(), b"hello outerr linevia dev");
    p.close(fd).unwrap();
    // An FS fd is not a tty.
    let f = p.open("/", O_RDONLY).unwrap();
    assert_eq!(p.isatty(f), Err(Errno::NoTTY));
}

/// The /proc tree: the self files render the environ, the fixed
/// machine files, the listing, the ENOENT pid gate.
#[test]
fn the_proc_tree_renders_its_facts() {
    let (mut p, _, _) = posix();
    p.environ().set("HOME", "/").unwrap();
    p.environ().set("USER", "nomad").unwrap();
    // The environ renders through the tree.
    let fd = p.open("/proc/self/environ", O_RDONLY).unwrap();
    let mut buf = [0u8; 64];
    let n = p.read(fd, &mut buf).unwrap();
    let row = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(row.contains("HOME=/"));
    assert!(row.contains("USER=nomad"));
    p.close(fd).unwrap();
    // The fixed files.
    let up = p.open("/proc/uptime", O_RDONLY).unwrap();
    let n = p.read(up, &mut buf).unwrap();
    assert_eq!(String::from_utf8_lossy(&buf[..n]).to_string(), "1234.56\n");
    p.close(up).unwrap();
    // The listing rows.
    let names = p.listdir("/proc").unwrap();
    let got: Vec<String> = names.into_iter().map(|e| e.name).collect();
    assert_eq!(got, vec!["self", "uptime", "version", "mounts"]);
    let names = p.listdir("/proc/self").unwrap();
    let got: Vec<String> = names.into_iter().map(|e| e.name).collect::<Vec<String>>();
    assert_eq!(got, vec!["cmdline", "environ", "status"]);
    // The stat row: S_IFREG with the rendered size.
    let mut st = Stat::zeroed();
    p.stat("/proc/self/environ", &mut st).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFREG);
    assert_eq!(st.st_size, p.environ().render().len() as i64);
    // Another pid's subtree: the honest ENOENT.
    assert_eq!(p.stat("/proc/7/cmdline", &mut st), Err(Errno::NoEnt));
    // The read-only words.
    assert_eq!(p.open("/proc/self/environ", O_WRONLY), Err(Errno::RoFs));
    assert_eq!(p.mkdir("/proc/x"), Err(Errno::RoFs));
    assert_eq!(p.unlink("/proc/uptime"), Err(Errno::RoFs));
}

/// The pipe ring through the library's own words.
#[test]
fn the_pipe_ring_through_the_api() {
    let (mut p, _, _) = posix();
    let (r, w) = p.pipe().unwrap();
    assert!(r >= 3 && w == r + 1);
    // Empty with a writer: EAGAIN.
    let mut buf = [0u8; 8];
    assert_eq!(p.read(r, &mut buf), Err(Errno::Again));
    // The write lands and reads back.
    assert_eq!(p.write(w, b"pipe!").unwrap(), 5);
    assert_eq!(p.read(r, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"pipe!");
    // The fstat row: S_IFIFO.
    let mut st = Stat::zeroed();
    p.fstat(w, &mut st).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFIFO);
    // The write end closes: EOF on the read end.
    p.close(w).unwrap();
    assert_eq!(p.read(r, &mut buf).unwrap(), 0);
    p.close(r).unwrap();
    // The read end closes first: EPIPE on the write.
    let (r2, w2) = p.pipe().unwrap();
    p.close(r2).unwrap();
    assert_eq!(p.write(w2, b"x"), Err(Errno::Pipe));
    p.close(w2).unwrap();
}

/// The datagram sockets: the lazy slot, the connect dial, the
/// sendto/recvfrom round trip, the vocabulary gates.
#[test]
fn the_socket_words() {
    let (mut p, _, _) = posix();
    // The vocabulary gates: AF_UNIX refuses EAFNOSUPPORT, SOCK_RAW
    // (the third family word) is nobody's word — SOCK_STREAM now
    // RIDES (srv-net's v3 wing; the net battery owns its row).
    assert_eq!(p.socket(AF_UNIX, 2, 0), Err(Errno::AfNoSup));
    assert_eq!(p.socket(2, 3, 0), Err(Errno::NoSys));
    // The datagram slot: lazy (recv refuses ENOTCONN).
    let s = p.socket(2, 2, 0).unwrap();
    let mut buf = [0u8; 32];
    assert_eq!(p.recv_from(s, &mut buf, None), Err(Errno::NoTConn));
    // sendto dials first, then rides the lane.
    let dst = SockaddrIn::new([10, 0, 0, 1], 53);
    assert_eq!(p.send_to(s, b"query", Some(&dst)).unwrap(), 5);
    // The dry lane answers EAGAIN; the fstat row is S_IFSOCK.
    assert_eq!(p.recv_from(s, &mut buf, None), Err(Errno::Again));
    let mut st = Stat::zeroed();
    p.fstat(s, &mut st).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFSOCK);
    // connect's own word: the dial lands on a fresh slot, send rides
    // the dialed lane.
    let s2 = p.socket(2, 2, 0).unwrap();
    p.connect(s2, &dst).unwrap();
    assert_eq!(p.send_to(s2, b"aimed", None).unwrap(), 5);
    p.close(s2).unwrap();
    p.close(s).unwrap();
}

/// srv-net has few sockets: each one goes back with the last descriptor
/// that names it, however that descriptor goes.
#[test]
fn every_lane_goes_back_to_the_server() {
    let planes = FakePlanes::new();
    let open = planes.net.open.clone();
    let console = RecConsole { pending: planes.pending.clone(), out: planes.console_out.clone() };
    let mut p = Posix::with_cwd_and_planes(TreeVfs::new(), console, planes, "/");
    let lanes = || open.borrow().len();
    let there = SockaddrIn::new([10, 0, 0, 1], 80);

    // `close`, with a `dup` that outlives the first one.
    let tcp = p.socket(2, 1, 0).unwrap();
    p.connect(tcp, &there).unwrap();
    let copy = p.dup(tcp).unwrap();
    p.close(tcp).unwrap();
    assert_eq!(lanes(), 1);
    p.close(copy).unwrap();
    assert_eq!(lanes(), 0);

    // `dup2` over it; a UDP socket aimed twice holds one lane.
    let udp = p.socket(2, 2, 0).unwrap();
    p.connect(udp, &there).unwrap();
    p.connect(udp, &there).unwrap();
    assert_eq!(lanes(), 1);
    p.dup2(0, udp).unwrap();
    assert_eq!(lanes(), 0);
    p.close(udp).unwrap();

    // `accept` with no descriptor to give leaves the connection alone.
    let door = p.socket(2, 1, 0).unwrap();
    p.bind(door, &there).unwrap();
    p.listen(door).unwrap();
    let mut peer = SockaddrIn::unspec();
    let got = p.accept(door, Some(&mut peer)).unwrap();
    assert_eq!((peer.octets(), peer.port()), ([10, 0, 0, 9], 51000));
    assert_eq!(p.getpeername(got).unwrap(), Some(([10, 0, 0, 9], 51000)));
    assert_eq!(lanes(), 2);
    while p.dup(0).is_ok() {}
    assert_eq!(p.accept(door, None), Err(Errno::MFile));
    assert_eq!(lanes(), 2);
    p.close(got).unwrap();
    p.close(door).unwrap();
    assert_eq!(lanes(), 0);

    // Not a socket; not a descriptor.
    assert_eq!(p.connect(0, &there), Err(Errno::NotSock));
    assert_eq!(p.accept(0, None), Err(Errno::NotSock));
    assert_eq!(p.getsockname(4000), Err(Errno::BadF));
}

/// B.2 (2026-12-12): the socket() flag bits, bind port 0's ephemeral
/// assign, shutdown's local half-close, SO_ERROR's take-and-clear.
#[test]
fn the_socket_flag_bits_and_local_words() {
    let (mut p, _, _) = posix();
    // SOCK_NONBLOCK births O_NONBLOCK; SOCK_CLOEXEC the fd flag.
    let s = p.socket(2, 2 | 0o4000 | 0o2000000, 0).unwrap();
    assert_eq!(p.fcntl(s, F_GETFL, 0).unwrap() & O_NONBLOCK, O_NONBLOCK);
    assert_eq!(p.fcntl(s, F_GETFD, 0).unwrap(), FD_CLOEXEC);
    // The bare type word still rides.
    let s2 = p.socket(2, 2, 0).unwrap();
    assert_eq!(p.fcntl(s2, F_GETFL, 0).unwrap() & O_NONBLOCK, 0);
    // bind port 0: the ephemeral assign (getsockname reads it back).
    let any = SockaddrIn::new([0, 0, 0, 0], 0);
    p.bind(s2, &any).unwrap();
    assert!(p.getsockname(s2).unwrap() >= 49152);
    // shutdown: SHUT_WR sends EPIPE, SHUT_RD reads EOF.
    let dst = SockaddrIn::new([10, 0, 0, 1], 53);
    p.connect(s2, &dst).unwrap();
    p.shutdown(s2, 1).unwrap();
    assert_eq!(p.send_to(s2, b"x", Some(&dst)), Err(Errno::Pipe));
    p.shutdown(s2, 0).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(p.recv_from(s2, &mut buf, None).unwrap(), 0);
    assert_eq!(p.shutdown(s2, 9), Err(Errno::InVal));
    // SO_ERROR: a fresh slot has none.
    assert_eq!(p.sock_error(s).unwrap(), 0);
    p.close(s).unwrap();
    p.close(s2).unwrap();
}

/// B.2 (2026-12-12): getaddrinfo's numeric half over the C export —
/// the chain, the sockaddr words, the canonname, the refusal row.
/// (The resolver half rides the target's net door; the numeric path
/// needs no state.)
#[test]
fn getaddrinfo_numeric_chain_and_refusals() {
    use mimoza_libposix::netsock::{AddrInfo, SockaddrIn};
    use mimoza_libposix::real::c::{posix_freeaddrinfo, posix_getaddrinfo};
    let node = b"10.0.2.15\0";
    let serv = b"53\0";
    let mut res: *mut AddrInfo = core::ptr::null_mut();
    // No hints: both socktypes answer (stream first).
    let rc = posix_getaddrinfo(node.as_ptr(), serv.as_ptr(), core::ptr::null(), &mut res);
    assert_eq!(rc, 0);
    assert!(!res.is_null());
    // SAFETY: the chain posix_getaddrinfo just allocated.
    unsafe {
        let first = &*res;
        assert_eq!(first.ai_family, 2);
        assert_eq!(first.ai_socktype, 1);
        assert_eq!(first.ai_protocol, 6);
        assert_eq!(first.ai_addrlen, 16);
        let sa: &SockaddrIn = &*first.ai_addr;
        assert_eq!(sa.octets(), [10, 0, 2, 15]);
        assert_eq!(sa.port(), 53);
        let second = &*first.ai_next;
        assert_eq!(second.ai_socktype, 2);
        assert_eq!(second.ai_protocol, 17);
        assert!(second.ai_next.is_null());
    }
    posix_freeaddrinfo(res);
    // Hints: one socktype, AI_PASSIVE + AI_CANONNAME.
    let hints = AddrInfo {
        ai_flags: 0x01 | 0x02,
        ai_family: 0,
        ai_socktype: 2,
        ai_protocol: 0,
        ai_addrlen: 0,
        ai_addr: core::ptr::null_mut(),
        ai_canonname: core::ptr::null_mut(),
        ai_next: core::ptr::null_mut(),
    };
    let mut res2: *mut AddrInfo = core::ptr::null_mut();
    assert_eq!(posix_getaddrinfo(node.as_ptr(), serv.as_ptr(), &hints, &mut res2), 0);
    // SAFETY: the fresh chain.
    unsafe {
        let e = &*res2;
        assert_eq!(e.ai_socktype, 2);
        assert!(e.ai_next.is_null());
        assert!(!e.ai_canonname.is_null());
        assert_eq!(core::ffi::CStr::from_ptr(e.ai_canonname as *const i8).to_bytes(), b"10.0.2.15");
    }
    posix_freeaddrinfo(res2);
    // The refusal row: a bad family, a non-numeric service, a NULL
    // node without AI_PASSIVE, a numeric-host flag on a name.
    let bad_family = AddrInfo { ai_family: 10, ..hints };
    let mut out: *mut AddrInfo = core::ptr::null_mut();
    assert_eq!(posix_getaddrinfo(node.as_ptr(), serv.as_ptr(), &bad_family, &mut out), -6);
    let bad_serv = b"http\0";
    assert_eq!(posix_getaddrinfo(node.as_ptr(), bad_serv.as_ptr(), core::ptr::null(), &mut out), -8);
    assert_eq!(posix_getaddrinfo(core::ptr::null(), serv.as_ptr(), core::ptr::null(), &mut out), -2);
    let numeric = AddrInfo { ai_flags: 0x04, ..hints };
    let name = b"example.test\0";
    assert_eq!(posix_getaddrinfo(name.as_ptr(), serv.as_ptr(), &numeric, &mut out), -2);
    // AI_PASSIVE with a NULL node: the any address.
    let passive = AddrInfo { ai_flags: 0x01, ai_socktype: 2, ..hints };
    assert_eq!(posix_getaddrinfo(core::ptr::null(), serv.as_ptr(), &passive, &mut out), 0);
    // SAFETY: the fresh entry.
    unsafe {
        assert_eq!((&*(&*out).ai_addr).octets(), [0, 0, 0, 0]);
    }
    posix_freeaddrinfo(out);
}

/// The fcntl row: F_DUPFD, F_GETFD/F_SETFD, F_GETFL/F_SETFL.
#[test]
fn the_fcntl_row() {
    let (mut p, _, _) = posix();
    p.refresh_dev().unwrap();
    let fd = p.open("/dev/null", O_RDWR | O_APPEND).unwrap();
    // F_GETFL: the open's own words.
    assert_eq!(p.fcntl(fd, F_GETFL, 0).unwrap(), O_RDWR | O_APPEND);
    // F_SETFL: the append word flips off.
    assert_eq!(p.fcntl(fd, F_SETFL, O_RDWR).unwrap(), 0);
    assert_eq!(p.fcntl(fd, F_GETFL, 0).unwrap(), O_RDWR);
    // F_DUPFD: the lowest free at or above the arg.
    let d2 = p.fcntl(fd, F_DUPFD, 0).unwrap();
    assert!(d2 > fd);
    // F_GETFD: the one fd flag is the inert one.
    assert_eq!(p.fcntl(fd, F_GETFD, 0).unwrap(), 0);
    assert_eq!(p.fcntl(fd, F_SETFD, FD_CLOEXEC).unwrap(), 0);
    // The unknown word refuses EINVAL.
    assert_eq!(p.fcntl(fd, 99, 0), Err(Errno::InVal));
    p.close(fd).unwrap();
    p.close(d2).unwrap();
}

/// The poll snapshot: the pipes' readiness, the wells' always-words,
/// the bad fd's POLLNVAL.
#[test]
fn the_poll_snapshot() {
    let (mut p, _, _) = posix();
    let (r, w) = p.pipe().unwrap();
    let n = p.open("/dev/null", O_RDWR).unwrap();
    let mut rows = [
        PollFd { fd: r, events: POLLIN, revents: 0 },
        PollFd { fd: w, events: POLLOUT, revents: 0 },
        PollFd { fd: n, events: POLLIN | POLLOUT, revents: 0 },
        PollFd { fd: 99, events: POLLIN, revents: 0 },
    ];
    // Empty pipe: the read end not ready, the write end ready.
    assert_eq!(p.poll(&mut rows).unwrap(), 3);
    assert_eq!(rows[0].revents, 0);
    assert_eq!(rows[1].revents, POLLOUT);
    assert_eq!(rows[2].revents, POLLIN | POLLOUT);
    assert_eq!(rows[3].revents, POLLNVAL);
    // A written pipe: the read end becomes readable.
    p.write(w, b"x").unwrap();
    assert_eq!(p.poll(&mut rows).unwrap(), 4);
    assert_eq!(rows[0].revents, POLLIN);
    p.close(r).unwrap();
    p.close(w).unwrap();
    p.close(n).unwrap();
}

/// A pipe end is open as long as any descriptor names it, however the
/// last one goes: `close` or a `dup2` over it.
#[test]
fn a_pipe_end_closes_with_its_last_descriptor() {
    let (mut p, _, _) = posix();
    let mut buf = [0u8; 8];
    let (r, w) = p.pipe().unwrap();
    let w2 = p.dup(w).unwrap();
    p.close(w).unwrap();
    assert_eq!(p.read(r, &mut buf), Err(Errno::Again), "the dup still writes");
    p.write(w2, b"end").unwrap();
    let null = p.open("/dev/null", O_RDWR).unwrap();
    p.dup2(null, w2).unwrap();
    let mut row = [PollFd { fd: r, events: POLLIN, revents: 0 }];
    p.poll(&mut row).unwrap();
    assert_eq!(row[0].revents, POLLIN | mimoza_libposix::api::POLLHUP, "queued bytes outlive the writer");
    assert_eq!(p.read(r, &mut buf).unwrap(), 3);
    assert_eq!(p.read(r, &mut buf).unwrap(), 0, "EOF");

    let (r, w) = p.pipe().unwrap();
    p.close(r).unwrap();
    assert_eq!(p.write(w, b"x"), Err(Errno::Pipe));
    row = [PollFd { fd: w, events: POLLOUT, revents: 0 }];
    p.poll(&mut row).unwrap();
    assert_eq!(row[0].revents, POLLERR);
}

/// The ring takes what fits, then refuses; each end only goes one way.
#[test]
fn a_full_pipe_refuses_and_the_ends_go_one_way() {
    let (mut p, _, _) = posix();
    let (r, w) = p.pipe().unwrap();
    let big = [7u8; 5000];
    assert_eq!(p.write(w, &big).unwrap(), 4096);
    assert_eq!(p.write(w, b"x"), Err(Errno::Again));
    let mut buf = [0u8; 5000];
    assert_eq!(p.read(r, &mut buf).unwrap(), 4096);
    assert!(buf[..4096].iter().all(|&b| b == 7));
    assert_eq!(p.read(w, &mut buf), Err(Errno::BadF));
    assert_eq!(p.write(r, b"x"), Err(Errno::BadF));
    assert_eq!(p.lseek(r, 0, SEEK_SET), Err(Errno::SPipe));
    let mut st = Stat::zeroed();
    p.fstat(r, &mut st).unwrap();
    assert_eq!(st.st_mode & S_IFMT, 0o010000);
}

/// `stat` by path and `fstat` by descriptor see one device.
#[test]
fn a_well_is_the_same_device_by_path_and_by_descriptor() {
    let (mut p, _, _) = posix();
    for (path, ino, rdev) in
        [("/dev/null", 0x6E75_6C6C, 1), ("/dev/zero", 0x7A65_726F, 2), ("/dev/urandom", 0x7572_616E, 3)]
    {
        let fd = p.open(path, O_RDWR).unwrap();
        let (mut a, mut b) = (Stat::zeroed(), Stat::zeroed());
        p.stat(path, &mut a).unwrap();
        p.fstat(fd, &mut b).unwrap();
        for st in [a, b] {
            assert_eq!((st.st_mode & S_IFMT, st.st_ino, st.st_rdev), (S_IFCHR, ino, rdev), "{path}");
        }
        assert_eq!(p.write(fd, b"gone").unwrap(), 4);
        assert_eq!(p.lseek(fd, 0, SEEK_SET), Err(Errno::SPipe));
    }
}

/// The clock and sleep words: the monotonic word, the resolution,
/// the sleeper's asked row.
#[test]
fn the_clock_words() {
    let (mut p, _, _) = posix();
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    p.clock_gettime(1, &mut ts).unwrap(); // CLOCK_MONOTONIC
    assert_eq!(ts.tv_sec, 1234);
    assert_eq!(ts.tv_nsec, 567_891_234);
    assert_eq!(p.clock_gettime(9, &mut ts), Err(Errno::InVal));
    mimoza_libposix::time::clock_getres(1, &mut ts).unwrap();
    assert_eq!((ts.tv_sec, ts.tv_nsec), (0, 1));
    p.nanosleep(&Timespec { tv_sec: 0, tv_nsec: 1_500_000 }, None)
        .unwrap();
    p.nanosleep(&Timespec { tv_sec: 1, tv_nsec: 0 }, None).unwrap();
    p.clock_gettime(1, &mut ts).unwrap();
    assert_eq!(ts.tv_sec, 1235);
}

/// The process and environ words: the pid, the spawn/wait script, the
/// environ store's round trip.
#[test]
fn the_task_and_environ_words() {
    let (mut p, _, _) = posix();
    assert_eq!(p.getpid(), 4242);
    let kid = p.spawn("demo", &[]).unwrap();
    assert!(p.waitpid(kid, true).unwrap().is_none());
    // The environ round trip through the api.
    p.environ().set("A", "1").unwrap();
    assert_eq!(p.environ().get("A"), Some("1"));
    p.environ().unset("A");
    assert_eq!(p.environ().get("A"), None);
    // /proc/self/status renders the pid word.
    let fd = p.open("/proc/self/status", O_RDONLY).unwrap();
    let mut buf = [0u8; 128];
    let n = p.read(fd, &mut buf).unwrap();
    let row = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(row.contains("pid: 4242"));
    assert!(row.contains("cwd: /"));
    p.close(fd).unwrap();
}

/// The directories of `/dev` and `/proc` behave as directories: paged,
/// rewound, the same record by path and by descriptor.
#[test]
fn a_synthetic_directory_is_a_directory() {
    let (mut p, _, _) = posix();
    p.refresh_dev().unwrap();
    for dir in ["/dev", "/dev/device", "/dev/device/1af4", "/proc", "/proc/self"] {
        let want: Vec<String> = p.listdir(dir).unwrap().into_iter().map(|e| e.name).collect();
        let fd = p.open(dir, O_RDONLY).unwrap();
        for _ in 0..2 {
            let mut got = Vec::new();
            loop {
                let mut buf = [0u8; 64];
                let n = p.getdents(fd, &mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend(
                    mimoza_libposix::stat::DirentIter::new(&buf[..n]).map(|(name, ..)| name.to_string()),
                );
            }
            assert_eq!(got, want, "{dir}");
            p.lseek(fd, 0, SEEK_SET).unwrap();
        }
        let (mut a, mut b) = (Stat::zeroed(), Stat::zeroed());
        p.stat(dir, &mut a).unwrap();
        p.fstat(fd, &mut b).unwrap();
        assert_eq!((a.st_mode, a.st_ino, a.st_size), (b.st_mode, b.st_ino, b.st_size), "{dir}");
        assert_eq!(p.read(fd, &mut [0u8; 4]), Err(Errno::IsDir));
        assert_eq!(p.isatty(fd), Err(Errno::NoTTY));
        p.close(fd).unwrap();
    }
    assert_eq!(p.chdir("/dev/device/ffff"), Err(Errno::NoEnt));
    assert_eq!(p.listdir("/proc/7").err(), Some(Errno::NoEnt));
}

/// The router's chdir word: cd into the synthetic tree, the cwd
/// rides home, the file words resolve from it.
#[test]
fn the_router_s_chdir() {
    let (mut p, _, _) = posix();
    p.refresh_dev().unwrap();
    p.chdir("/dev").unwrap();
    assert_eq!(p.cwd(), "/dev");
    let fd = p.open("null", O_RDONLY).unwrap();
    p.close(fd).unwrap();
    p.chdir("/proc/self").unwrap();
    let fd = p.open("cmdline", O_RDONLY).unwrap();
    p.close(fd).unwrap();
    // A file node is not a dir.
    assert_eq!(p.chdir("/dev/null"), Err(Errno::NotDir));
}
