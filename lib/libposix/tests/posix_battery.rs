//! The gold battery: libposix driving the REAL srv-fs `Vfs` (RamFs
//! backing, a full-rights session) through the same [`Vfs`](libposix::vfs::Vfs)
//! seam the target's `RealVfs` implements — every POSIX rule this
//! library owns, tested against the server's own behavior.

use mimoza_libposix::vfs::{DirEntry, NodeStat, Vfs, VfsError};
use mimoza_libposix::{
    Clock, DevRegistry, Errno, FakeMem, MemPlane, NetPlane, Planes, Posix, Sleeper,
    StreamSession, TaskPlane, O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET,
};
use srv_fs::ramfs::RamFs;
use srv_fs::server::{Entry, Vfs as FsServer, R_ALL};
use std::boxed::Box;
use std::string::{String, ToString};
use std::vec::Vec;

/// The brand the test session runs under (the cap's badge stand-in).
const BRAND: u64 = 7;

/// The clock: a stand-in ms word (the server's mutation clock).
const NOW: u64 = 1_700_000_000_000;

/// The fake seam: srv-fs's own `Vfs` behind libposix's trait — the
/// host twin of `RealVfs` (the same ops, the same boundary rules).
struct FakeVfs {
    server: FsServer,
    /// The quota `handle_quota` reports (`None`: an older server).
    quota: Option<u64>,
}

impl FakeVfs {
    fn new() -> Self {
        let mut backends: Vec<Box<dyn srv_fs::backend::FsBackend>> = Vec::new();
        backends.push(Box::new(RamFs::new()));
        let mut server = FsServer::new(backends);
        server.register_session(BRAND, "root", R_ALL);
        FakeVfs { server, quota: None }
    }

    /// The server's record onto the seam's own.
    fn node_stat(e: &Entry) -> NodeStat {
        NodeStat {
            kind: e.stat.kind.as_byte(),
            size: e.stat.size,
            mtime_ms: e.stat.mtime_ms,
            ino: u64::from_le_bytes(e.stat.ident[..8].try_into().unwrap_or([0; 8])),
        }
    }
}

impl Vfs for FakeVfs {
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        let (h, _, _) = self.server.open(BRAND, path).map_err(VfsError::Fs)?;
        let e = self.server.stat(BRAND, h).map_err(VfsError::Fs)?;
        Ok((h, Self::node_stat(&e)))
    }

    fn openat(&mut self, dir: u64, path: &str) -> Result<(u64, NodeStat), VfsError> {
        let (h, _, _) = self.server.openat(BRAND, dir, path).map_err(VfsError::Fs)?;
        let e = self.server.stat(BRAND, h).map_err(VfsError::Fs)?;
        Ok((h, Self::node_stat(&e)))
    }

    fn walk(&mut self, dir: u64, name: &str) -> Result<(u64, NodeStat), VfsError> {
        let (h, _) = self.server.walk(BRAND, dir, name).map_err(VfsError::Fs)?;
        let e = self.server.stat(BRAND, h).map_err(VfsError::Fs)?;
        Ok((h, Self::node_stat(&e)))
    }

    fn read(&mut self, handle: u64, offset: u64, out: &mut [u8]) -> Result<u32, VfsError> {
        self.server.read(BRAND, handle, offset, out).map_err(VfsError::Fs)
    }

    fn write(&mut self, handle: u64, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.server.write(BRAND, handle, offset, data, NOW).map_err(VfsError::Fs)
    }

    fn append(&mut self, handle: u64, data: &[u8]) -> Result<(u32, u64), VfsError> {
        // RealVfs's own bound: one scratch page per call, a short
        // append beyond it.
        let n = data.len().min(4096);
        self.server.append(BRAND, handle, &data[..n], NOW).map_err(VfsError::Fs)
    }

    /// A transport with a data area bigger than a page, as the target's.
    fn io_chunk(&self) -> usize {
        65536
    }

    fn close(&mut self, handle: u64) -> Result<(), VfsError> {
        self.server.close(BRAND, handle).map_err(VfsError::Fs)
    }

    fn create(&mut self, dir: u64, name: &str, kind: u8) -> Result<u64, VfsError> {
        self.server
            .create(BRAND, dir, name, kind as u64, NOW)
            .map(|(h, _)| h)
            .map_err(VfsError::Fs)
    }

    fn symlink(&mut self, dir: u64, name: &str, target: &str) -> Result<u64, VfsError> {
        self.server
            .create_symlink(BRAND, dir, name, target, NOW)
            .map(|(h, _)| h)
            .map_err(VfsError::Fs)
    }

    fn remove(&mut self, handle: u64) -> Result<(), VfsError> {
        self.server.remove(BRAND, handle, NOW).map_err(VfsError::Fs)
    }

    fn rename(
        &mut self,
        old_dir: u64,
        old_name: &str,
        new_dir: u64,
        new_name: &str,
    ) -> Result<(), VfsError> {
        self.server
            .rename(BRAND, old_dir, new_dir, old_name, new_name, NOW)
            .map_err(VfsError::Fs)
    }

    fn link(&mut self, file: u64, dir: u64, name: &str) -> Result<(), VfsError> {
        self.server.link(BRAND, file, dir, name, NOW).map_err(VfsError::Fs)
    }

    fn mount(&mut self, dir: u64, target: &str) -> Result<(), VfsError> {
        self.server.mount(BRAND, dir, target).map_err(VfsError::Fs)
    }

    fn umount(&mut self, target: &str) -> Result<(), VfsError> {
        self.server.umount(BRAND, target).map_err(VfsError::Fs)
    }

    fn fsync(&mut self, handle: u64) -> Result<(), VfsError> {
        self.server.fsync(BRAND, handle).map_err(VfsError::Fs)
    }

    fn truncate(&mut self, handle: u64, len: u64) -> Result<(), VfsError> {
        self.server.truncate(BRAND, handle, len, NOW).map_err(VfsError::Fs)
    }

    fn dup(&mut self, handle: u64) -> Result<u64, VfsError> {
        self.server.dup(BRAND, handle).map_err(VfsError::Fs)
    }

    fn stat(&mut self, handle: u64) -> Result<NodeStat, VfsError> {
        self.server.stat(BRAND, handle).map(|e| Self::node_stat(&e)).map_err(VfsError::Fs)
    }

    fn readdir(&mut self, handle: u64, cookie: u64) -> Result<(Vec<DirEntry>, u64), VfsError> {
        let (entries, next) =
            self.server.readdir(BRAND, handle, cookie, usize::MAX).map_err(VfsError::Fs)?;
        let out = entries
            .iter()
            .map(|e| DirEntry {
                name: e.name.clone(),
                kind: e.stat.kind.as_byte(),
                cookie: mimoza_libposix::real::server_readdir_cookie(&e.name),
            })
            .collect();
        Ok((out, next))
    }

    fn handle_quota(&mut self) -> Option<u64> {
        self.quota
    }

    fn readlink(&mut self, handle: u64) -> Result<String, VfsError> {
        let mut buf = [0u8; 512];
        let n = self.server.read(BRAND, handle, 0, &mut buf).map_err(VfsError::Fs)?;
        let end = buf[..n as usize].iter().position(|&b| b == 0).unwrap_or(n as usize);
        String::from_utf8(buf[..end].to_vec()).map_err(|_| VfsError::Protocol)
    }
}

/// The recorder console (the stdio plane's witness).
#[derive(Default)]
struct Rec {
    out: Vec<u8>,
}

impl mimoza_libposix::Console for Rec {
    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        self.out.extend_from_slice(data);
        Ok(data.len())
    }
    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, Errno> {
        Ok(0)
    }
}

/// The null dev registry (the planes' absent doors — the FS-only
/// battery never reaches for a device).
struct NullDev;
impl DevRegistry for NullDev {
    fn enumerate(&mut self) -> Result<Vec<devabi::DevInfoRecord>, Errno> {
        Err(Errno::Io)
    }
    fn claim(&mut self, _device_id: u64) -> Result<u64, Errno> {
        Err(Errno::Io)
    }
    fn claim_class(&mut self, _class: u32) -> Result<u64, Errno> {
        Err(Errno::Io)
    }
}

/// The null clock: a counting word.
struct NullClock(u64);
impl Clock for NullClock {
    fn now_ns(&self) -> Result<u64, Errno> {
        Ok(self.0)
    }
}

/// The null sleeper: the no-op park.
struct NullSleeper;
impl Sleeper for NullSleeper {
    fn sleep_ms(&mut self, _ms: u64) -> Result<(), Errno> {
        Ok(())
    }
}

/// The null task plane.
struct NullTask;
impl TaskPlane for NullTask {
    fn pid(&self) -> u64 {
        1
    }
    fn spawn(&mut self, _req: &SpawnRequest) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }
    fn respawn(&mut self, _pid: u64, _req: &SpawnRequest) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }
    fn wait(&mut self, _pid: u64) -> Result<Option<WaitWord>, Errno> {
        Err(Errno::NoSys)
    }
    fn kill(&mut self, _pid: u64) -> Result<(), Errno> {
        Err(Errno::Perm)
    }
    fn exit(&self, _status: i32) -> ! {
        unreachable!()
    }
}
use mimoza_libposix::task::{SpawnRequest, WaitWord};

/// The null planes bundle: the FS-only battery's own word (every
/// non-FS seam refuses honestly — the /dev tree's aliases still
/// serve, the device nodes refuse through the null registry; the
/// memory plane's pool is dry — the honest ENOMEM word).
struct NullPlanes {
    dev: NullDev,
    clock: NullClock,
    sleeper: NullSleeper,
    task: NullTask,
    mem: FakeMem,
    thread: mimoza_libposix::thread::FakeThread,
}

impl Planes for NullPlanes {
    fn dev(&mut self) -> &mut dyn DevRegistry {
        &mut self.dev
    }
    fn stream(&mut self, _service_cap: u64) -> Result<Box<dyn StreamSession>, Errno> {
        Err(Errno::Io)
    }
    fn clock(&mut self) -> &mut dyn Clock {
        &mut self.clock
    }
    fn sleeper(&mut self) -> &mut dyn Sleeper {
        &mut self.sleeper
    }
    fn net(&mut self) -> Option<&mut dyn NetPlane> {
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

/// The battery's own birth: a POSIX library over a fresh RamFs.
fn posix() -> Posix<FakeVfs, Rec, NullPlanes> {
    Posix::with_planes(
        FakeVfs::new(),
        Rec::default(),
        NullPlanes {
            dev: NullDev,
            clock: NullClock(0),
            sleeper: NullSleeper,
            task: NullTask,
            mem: FakeMem::new(0),
        thread: mimoza_libposix::thread::FakeThread::new(),
        },
    )
}

/// The seed helper: a file with content, through the library itself.
fn seed(p: &mut Posix<FakeVfs, Rec, NullPlanes>, path: &str, data: &[u8]) {
    let fd = p.open(path, O_WRONLY | O_CREAT).unwrap();
    p.write(fd, data).unwrap();
    p.close(fd).unwrap();
}

#[test]
fn o_append_rides_the_servers_anchor() {
    let mut p = posix();
    seed(&mut p, "/log.txt", b"start;");
    // Два дескриптора с O_APPEND: у каждого СВОЙ кэш размеров (второй
    // ещё не знает о записях первого) — якорь решает сервер (v10).
    let a = p.open("/log.txt", O_WRONLY | O_APPEND).unwrap();
    let b = p.open("/log.txt", O_WRONLY | O_APPEND).unwrap();
    assert_ne!(a, b);
    for i in 0..4 {
        let (fd, piece) = if i % 2 == 0 { (a, "alpha;") } else { (b, "beta;") };
        assert_eq!(p.write(fd, piece.as_bytes()).unwrap(), piece.len());
    }
    let fd = p.open("/log.txt", O_RDONLY).unwrap();
    let mut buf = [0u8; 64];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(
        &buf[..n],
        b"start;alpha;beta;alpha;beta;",
        "записи чередуются, ничего не затёрто"
    );
}

/// `SEEK_END` is the end of the file, not the end this descriptor saw.
#[test]
fn seek_end_sees_another_descriptors_writes() {
    let mut p = posix();
    seed(&mut p, "/log.txt", b"start;");
    let a = p.open("/log.txt", O_RDONLY).unwrap();
    let b = p.open("/log.txt", O_WRONLY | O_APPEND).unwrap();
    p.write(b, b"more;").unwrap();
    assert_eq!(p.lseek(a, 0, SEEK_END).unwrap(), 11);
    assert_eq!(p.lseek(a, -5, SEEK_END).unwrap(), 6);
    let mut buf = [0u8; 8];
    assert_eq!(p.read(a, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"more;");
    p.ftruncate(b, 2).unwrap();
    assert_eq!(p.lseek(a, 0, SEEK_END).unwrap(), 2);
}

/// `EMFILE` comes before the file is created or emptied.
#[test]
fn a_refused_descriptor_leaves_the_file_alone() {
    let mut p = posix();
    seed(&mut p, "/keep", b"data");
    while p.dup(0).is_ok() {}
    assert_eq!(p.open("/keep", O_WRONLY | O_TRUNC), Err(Errno::MFile));
    assert_eq!(p.open("/new", O_WRONLY | O_CREAT), Err(Errno::MFile));
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/keep", &mut st).unwrap();
    assert_eq!(st.st_size, 4);
    assert_eq!(p.stat("/new", &mut st), Err(Errno::NoEnt));
}

#[test]
fn a_long_o_append_write_lands_whole() {
    let mut p = posix();
    seed(&mut p, "/log.txt", b"start;");
    let fd = p.open("/log.txt", O_WRONLY | O_APPEND).unwrap();
    let long: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
    assert_eq!(p.write(fd, &long).unwrap(), long.len());
    assert_eq!(p.lseek(fd, 0, SEEK_END).unwrap(), 6 + 10_000);
    let fd = p.open("/log.txt", O_RDONLY).unwrap();
    let mut back = vec![0u8; 10_006];
    let mut at = 0;
    while at < back.len() {
        let n = p.read(fd, &mut back[at..]).unwrap();
        assert!(n > 0, "short at {at}");
        at += n;
    }
    assert_eq!(&back[6..], &long[..]);
}

#[test]
fn open_read_write_close_round_trip() {
    let mut p = posix();
    let fd = p.open("/hello.txt", O_WRONLY | O_CREAT).unwrap();
    assert_eq!(fd, 3, "the lowest free fd, after the stdio trio");
    let n = p.write(fd, b"hello, posix world\n").unwrap();
    assert_eq!(n, 19);
    p.close(fd).unwrap();
    // close is idempotent at the EBADF word: the second close refuses.
    assert_eq!(p.close(fd).unwrap_err(), Errno::BadF);

    let fd = p.open("/hello.txt", O_RDONLY).unwrap();
    let mut buf = [0u8; 32];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello, posix world\n");
    // EOF: the second read answers 0.
    assert_eq!(p.read(fd, &mut buf).unwrap(), 0);
    p.close(fd).unwrap();
    // ENOENT: the honest word for a path that is not there.
    assert_eq!(p.open("/nope", O_RDONLY).unwrap_err(), Errno::NoEnt);
}

#[test]
fn the_access_modes_are_client_side_enforced() {
    let mut p = posix();
    seed(&mut p, "/f", b"data");
    let fd = p.open("/f", O_RDONLY).unwrap();
    // A write on an O_RDONLY fd: EBADF (POSIX's own word).
    assert_eq!(p.write(fd, b"x").unwrap_err(), Errno::BadF);
    let n = p.read(fd, &mut [0u8; 4]).unwrap();
    assert_eq!(n, 4);
    p.close(fd).unwrap();
    let fd = p.open("/f", O_WRONLY).unwrap();
    // A read on an O_WRONLY fd: EBADF.
    assert_eq!(p.read(fd, &mut [0u8; 4]).unwrap_err(), Errno::BadF);
    p.close(fd).unwrap();
}

#[test]
fn lseek_moves_the_shared_cursor() {
    let mut p = posix();
    seed(&mut p, "/f", b"0123456789");
    let fd = p.open("/f", O_RDONLY).unwrap();
    assert_eq!(p.lseek(fd, 4, SEEK_SET).unwrap(), 4);
    let mut buf = [0u8; 3];
    assert_eq!(p.read(fd, &mut buf).unwrap(), 3);
    assert_eq!(&buf, b"456");
    // SEEK_CUR from the cursor (7): +2 = 9.
    assert_eq!(p.lseek(fd, 2, SEEK_CUR).unwrap(), 9);
    assert_eq!(p.read(fd, &mut buf).unwrap(), 1);
    assert_eq!(&buf[..1], b"9");
    // SEEK_END: -10 = the head.
    assert_eq!(p.lseek(fd, -10, SEEK_END).unwrap(), 0);
    // A negative whence refuses EINVAL; a negative position refuses.
    assert_eq!(p.lseek(fd, 0, 9).unwrap_err(), Errno::InVal);
    assert_eq!(p.lseek(fd, -1, SEEK_SET).unwrap_err(), Errno::InVal);
    p.close(fd).unwrap();
    // The console plane refuses ESPIPE.
    assert_eq!(p.lseek(1, 0, SEEK_SET).unwrap_err(), Errno::SPipe);
}

#[test]
fn fsync_reaches_the_file_server_and_refuses_what_has_no_medium() {
    let mut p = posix();
    seed(&mut p, "/file", b"abcdef");
    let reader = p.open("/file", O_RDONLY).unwrap();
    p.fsync(reader).unwrap();
    let dir = p.open("/", O_RDONLY).unwrap();
    p.fsync(dir).unwrap();
    assert_eq!(p.fsync(1), Err(Errno::InVal), "a terminal");
    assert_eq!(p.fsync(77), Err(Errno::BadF));
}

#[test]
fn ftruncate_resizes_the_file_without_moving_the_shared_cursor() {
    let mut p = posix();
    seed(&mut p, "/file", b"abcdef");
    let fd = p.open("/file", O_WRONLY).unwrap();
    let alias = p.dup(fd).unwrap();
    p.lseek(fd, 5, SEEK_SET).unwrap();

    p.ftruncate(alias, 2).unwrap();
    assert_eq!(p.lseek(fd, 0, SEEK_CUR).unwrap(), 5);
    assert_eq!(p.lseek(alias, 0, SEEK_END).unwrap(), 2);
    let reader = p.open("/file", O_RDONLY).unwrap();
    assert_eq!(p.ftruncate(reader, 0), Err(Errno::InVal));
    assert_eq!(p.ftruncate(fd, -1), Err(Errno::InVal));
    let mut bytes = [0; 6];
    assert_eq!(p.read(reader, &mut bytes).unwrap(), 2);
    assert_eq!(&bytes[..2], b"ab");
}

#[test]
fn dup_shares_one_description() {
    let mut p = posix();
    seed(&mut p, "/f", b"0123456789");
    let a = p.open("/f", O_RDONLY).unwrap();
    let b = p.dup(a).unwrap();
    assert_eq!(b, 4);
    // One cursor: the read through a moves the read through b.
    let mut buf = [0u8; 4];
    assert_eq!(p.read(a, &mut buf).unwrap(), 4);
    assert_eq!(&buf, b"0123");
    assert_eq!(p.read(b, &mut buf).unwrap(), 4);
    assert_eq!(&buf, b"4567");
    // dup2: replaces the target silently.
    let c = p.open("/f", O_RDONLY).unwrap();
    p.dup2(a, c).unwrap();
    let mut buf2 = [0u8; 2];
    assert_eq!(p.read(c, &mut buf2).unwrap(), 2);
    assert_eq!(&buf2, b"89");
    // The cursor is shared with a (which sits at 8).
    p.close(a).unwrap();
    p.close(b).unwrap();
    p.close(c).unwrap();
}

#[test]
fn o_creat_o_excl_o_trunc_o_append() {
    let mut p = posix();
    // O_CREAT|O_EXCL: the second create refuses EEXIST.
    let fd = p.open("/new", O_WRONLY | O_CREAT | O_EXCL).unwrap();
    p.write(fd, b"one").unwrap();
    p.close(fd).unwrap();
    assert_eq!(
        p.open("/new", O_WRONLY | O_CREAT | O_EXCL).unwrap_err(),
        Errno::Exist
    );
    // O_EXCL without O_CREAT: inert (musl passes it through).
    p.open("/new", O_RDONLY).unwrap();
    // O_TRUNC: the open empties the file.
    let fd = p.open("/new", O_WRONLY | O_TRUNC).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(p.read(fd, &mut buf).unwrap_err(), Errno::BadF);
    p.write(fd, b"XX").unwrap();
    p.close(fd).unwrap();
    let fd = p.open("/new", O_RDONLY).unwrap();
    assert_eq!(p.read(fd, &mut buf).unwrap(), 2);
    assert_eq!(&buf[..2], b"XX");
    p.close(fd).unwrap();
    // O_TRUNC on a dir: EINVAL (the follow's own order).
    p.mkdir("/d").unwrap();
    assert_eq!(
        p.open("/d", O_RDONLY | O_TRUNC).unwrap_err(),
        Errno::InVal
    );
    // O_APPEND: every write anchors at the size.
    seed(&mut p, "/log", b"one");
    let fd = p.open("/log", O_WRONLY | O_APPEND).unwrap();
    p.write(fd, b"-two").unwrap();
    // An interleaved seek cannot fool the append (POSIX's own word).
    p.lseek(fd, 0, SEEK_SET).unwrap();
    p.write(fd, b"!").unwrap();
    p.close(fd).unwrap();
    let fd = p.open("/log", O_RDONLY).unwrap();
    let mut buf = [0u8; 16];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"one-two!");
    p.close(fd).unwrap();
}

#[test]
fn mkdir_rmdir_unlink_rename() {
    let mut p = posix();
    p.mkdir("/dir").unwrap();
    // EEXIST on the second mkdir.
    assert_eq!(p.mkdir("/dir").unwrap_err(), Errno::Exist);
    // So do the places nobody makes a directory in: `mkdir -p` asks.
    for there in ["/", "/dev", "/proc", "/dir/."] {
        assert_eq!(p.mkdir(there).unwrap_err(), Errno::Exist, "{there}");
    }
    assert_eq!(p.mkdir("/dev/new").unwrap_err(), Errno::RoFs);
    assert_eq!(p.mkdir("/none/new").unwrap_err(), Errno::NoEnt);
    // O_DIRECTORY opens it; a plain open of a dir reads EISDIR.
    let fd = p.open("/dir", O_RDONLY | O_DIRECTORY).unwrap();
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.fstat(fd, &mut st).unwrap();
    assert_eq!(st.st_mode & 0xF000, mimoza_libposix::stat::S_IFDIR);
    p.close(fd).unwrap();
    // A plain open of a dir succeeds (POSIX's own word); a read on it
    // refuses EISDIR.
    let d = p.open("/dir", O_RDONLY).unwrap();
    assert_eq!(p.read(d, &mut [0u8; 4]).unwrap_err(), Errno::IsDir);
    p.close(d).unwrap();

    // unlink: files and symlinks, never a dir (EISDIR).
    seed(&mut p, "/dir/f", b"x");
    p.unlink("/dir/f").unwrap();
    assert_eq!(p.open("/dir/f", O_RDONLY).unwrap_err(), Errno::NoEnt);
    assert_eq!(p.unlink("/dir").unwrap_err(), Errno::IsDir);
    // rmdir: dirs only (ENOTDIR for files), empty only (ENOTEMPTY).
    p.mkdir("/dir/sub").unwrap();
    assert_eq!(p.rmdir("/dir").unwrap_err(), Errno::NotEmpty);
    p.rmdir("/dir/sub").unwrap();
    seed(&mut p, "/file", b"y");
    assert_eq!(p.rmdir("/file").unwrap_err(), Errno::NotDir);
    // rename: a plain move, a same-dir rename, a replace.
    seed(&mut p, "/file", b"moved");
    p.rename("/file", "/dir/renamed").unwrap();
    let fd = p.open("/dir/renamed", O_RDONLY).unwrap();
    let mut buf = [0u8; 8];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"moved");
    p.close(fd).unwrap();
    assert_eq!(p.open("/file", O_RDONLY).unwrap_err(), Errno::NoEnt);
    p.rename("/dir/renamed", "/dir/r2").unwrap();
    assert_eq!(p.open("/dir/r2", O_RDONLY).unwrap(), 3);
    p.close(3).unwrap();
    p.unlink("/dir/r2").unwrap();
    // rmdir("/") refuses at the split (EINVAL).
    assert_eq!(p.rmdir("/").unwrap_err(), Errno::InVal);
    p.rmdir("/dir").unwrap();
}

#[test]
fn unlink_keeps_the_open_payload() {
    let mut p = posix();
    seed(&mut p, "/ghost", b"still-here");
    let fd = p.open("/ghost", O_RDONLY).unwrap();
    // The unlink detaches the name; the open row keeps the payload
    // (POSIX's own discipline — the server's last-close rule).
    p.unlink("/ghost").unwrap();
    let mut buf = [0u8; 16];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"still-here");
    p.close(fd).unwrap();
    // After the last close the name is gone for good.
    assert_eq!(p.open("/ghost", O_RDONLY).unwrap_err(), Errno::NoEnt);
}

/// The hard link's POSIX row (2026-12-12): the second name reads the
/// same payload, the first name's unlink keeps it, a directory source
/// refuses EPERM (the client's own check), an existing target EEXIST.
#[test]
fn link_adds_a_name_and_the_payload_survives_unlink() {
    let mut p = posix();
    seed(&mut p, "/f", b"data");
    p.link("/f", "/g").unwrap();
    let fd = p.open("/g", O_RDONLY).unwrap();
    let mut buf = [0u8; 8];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"data");
    p.close(fd).unwrap();
    // The first name goes; the payload lives under the second.
    p.unlink("/f").unwrap();
    let fd = p.open("/g", O_RDONLY).unwrap();
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"data");
    p.close(fd).unwrap();
    assert_eq!(p.link("/g", "/g").unwrap_err(), Errno::Exist);
    assert_eq!(p.link("/nope", "/x").unwrap_err(), Errno::NoEnt);
    p.mkdir("/d").unwrap();
    assert_eq!(p.link("/d", "/dl").unwrap_err(), Errno::Perm);
    // The synthetic trees refuse either end.
    assert_eq!(p.link("/g", "/dev/x").unwrap_err(), Errno::RoFs);
}

/// The bind-only mount plane (2026-12-12): the session's own namespace
/// copies on the first mount, the binding shows the source tree,
/// umount refuses EBUSY while a handle lives through it and restores
/// the old view after the last close.
#[test]
fn mount_binds_and_umount_restores_the_session_view() {
    let mut p = posix();
    p.mkdir("/data").unwrap();
    seed(&mut p, "/data/f", b"new");
    p.mkdir("/view").unwrap();
    seed(&mut p, "/view/old", b"old");
    p.mount("/data", "/view").unwrap();
    let fd = p.open("/view/f", O_RDONLY).unwrap();
    let mut buf = [0u8; 8];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"new");
    assert_eq!(p.open("/view/old", O_RDONLY).unwrap_err(), Errno::NoEnt);
    // A handle through the binding holds it: EBUSY.
    assert_eq!(p.umount("/view").unwrap_err(), Errno::Busy);
    p.close(fd).unwrap();
    p.umount("/view").unwrap();
    let fd = p.open("/view/old", O_RDONLY).unwrap();
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"old");
    p.close(fd).unwrap();
    // Not its own binding anymore.
    assert_eq!(p.umount("/view").unwrap_err(), Errno::NoEnt);
    // The root and the synthetic trees refuse.
    assert_eq!(p.mount("/data", "/").unwrap_err(), Errno::Acces);
    assert_eq!(p.mount("/data", "/dev").unwrap_err(), Errno::RoFs);
    // A file source is ENOTDIR.
    assert_eq!(p.mount("/view/old", "/data").unwrap_err(), Errno::NotDir);
}

/// B.1 (2026-12-12): `..` after a symlinked component pops the
/// PHYSICAL stack — the directory the link targets, not the lexical
/// spelling; chdir/realpath reconstruct the physical word; a
/// dot-bearing symlink BODY walks physically on the server too.
#[test]
fn dotdot_after_a_symlink_resolves_physically() {
    let mut p = posix();
    p.mkdir("/a").unwrap();
    p.mkdir("/a/sub").unwrap();
    seed(&mut p, "/a/f", b"physical");
    p.mkdir("/x").unwrap();
    seed(&mut p, "/x/f", b"lexical");
    p.symlink("/x/link", "/a/sub").unwrap();
    // Lexically /x/link/../f is /x/f; physically it is /a/f.
    let fd = p.open("/x/link/../f", O_RDONLY).unwrap();
    let mut buf = [0u8; 16];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"physical");
    p.close(fd).unwrap();
    // realpath reconstructs the physical word.
    let mut out = [0u8; 64];
    let n = p.realpath("/x/link/../f", &mut out).unwrap();
    assert_eq!(&out[..n], b"/a/f");
    // chdir through the link lands in the PHYSICAL dir; a later `..`
    // pops the real stack.
    p.chdir("/x/link").unwrap();
    let mut cwd = [0u8; 64];
    let n = p.getcwd(&mut cwd).unwrap();
    assert_eq!(&cwd[..n], b"/a/sub");
    p.chdir("..").unwrap();
    let n = p.getcwd(&mut cwd).unwrap();
    assert_eq!(&cwd[..n], b"/a");
    // A dot-bearing BODY: the server's intermediate follow climbs.
    p.symlink("/x/up", "../a").unwrap();
    let fd = p.open("/x/up/f", O_RDONLY).unwrap();
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"physical");
    p.close(fd).unwrap();
    // The trailing follow of a .. body: stat sees the target dir.
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/x/up", &mut st).unwrap();
    assert_eq!(st.st_mode & 0xF000, mimoza_libposix::stat::S_IFDIR);
    // What is made through the pair lands there too; a missing directory
    // on the way is still missing.
    p.mkdir("/x/link/../made").unwrap();
    p.chdir("/a/made").unwrap();
    let fd = p.open("../new", O_RDWR | O_CREAT).unwrap();
    p.close(fd).unwrap();
    p.rename("../new", "../made/moved").unwrap();
    p.unlink("/a/made/moved").unwrap();
    assert_eq!(p.open("../none/new", O_RDWR | O_CREAT).unwrap_err(), Errno::NoEnt);
    assert_eq!(p.open("../none", O_RDONLY).unwrap_err(), Errno::NoEnt);
    assert_eq!(p.realpath("../none", &mut out).unwrap_err(), Errno::NoEnt);
    p.chdir("/x").unwrap();
    // unlink through the pair removes the PHYSICAL name only.
    p.unlink("/x/link/../f").unwrap();
    assert_eq!(p.open("/a/f", O_RDONLY).unwrap_err(), Errno::NoEnt);
    let fd = p.open("/x/f", O_RDONLY).unwrap();
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"lexical");
    p.close(fd).unwrap();
}

#[test]
fn symlinks_follow_and_bound() {
    let mut p = posix();
    seed(&mut p, "/real", b"real-data");
    p.symlink("/link", "/real").unwrap();
    // open follows the trailing link.
    let fd = p.open("/link", O_RDONLY).unwrap();
    let mut buf = [0u8; 16];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"real-data");
    p.close(fd).unwrap();
    // readlink names the target; lstat names the link; stat follows.
    let mut out = [0u8; 32];
    let n = p.readlink("/link", &mut out).unwrap();
    assert_eq!(&out[..n], b"/real");
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/link", &mut st).unwrap();
    assert_eq!(st.st_mode & 0xF000, mimoza_libposix::stat::S_IFREG);
    p.lstat("/link", &mut st).unwrap();
    assert_eq!(st.st_mode & 0xF000, mimoza_libposix::stat::S_IFLNK);
    // O_NOFOLLOW on a symlink refuses ELOOP (POSIX open(2)).
    assert_eq!(p.open("/link", O_RDONLY | O_NOFOLLOW).unwrap_err(), Errno::Loop);
    // readlink on a non-link: EINVAL.
    assert_eq!(p.readlink("/real", &mut out).unwrap_err(), Errno::InVal);
    p.unlink("/link").unwrap();
    assert_eq!(p.open("/link", O_RDONLY).unwrap_err(), Errno::NoEnt);
}

#[test]
fn symlink_targets_walk_whole_paths() {
    let mut p = posix();
    // /sub/real holds the payload; /l (an INTERMEDIATE component)
    // targets the whole path absolutely — the server's v4 walk.
    p.mkdir("/sub").unwrap();
    seed(&mut p, "/sub/real", b"deep-payload");
    p.symlink("/l", "/sub/real").unwrap();
    // The final component through the link: open follows the chain.
    let fd = p.open("/l", O_RDONLY).unwrap();
    let mut buf = [0u8; 16];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"deep-payload");
    p.close(fd).unwrap();
    // The link AS a directory (an intermediate step on the wire):
    // /l/../x is lexical; an open THROUGH the link dir shape:
    p.symlink("/d", "/sub").unwrap();
    let fd = p.open("/d/real", O_RDONLY).unwrap();
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"deep-payload");
    p.close(fd).unwrap();
    // A relative multi-component target: against the link's parent.
    p.symlink("/rel", "sub/real").unwrap();
    let fd = p.open("/rel", O_RDONLY).unwrap();
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"deep-payload");
    p.close(fd).unwrap();
    // The target budget: over-long refuses.
    let long = format!("/{}", "a".repeat(5000));
    assert_eq!(p.symlink("/toolong", &long).unwrap_err(), Errno::InVal);
    // B.1 (2026-12-12): a dot-bearing BODY is legal (the resolvers
    // walk it physically); the wire paths still refuse dots.
    p.symlink("/dots", "../up").unwrap();
}

#[test]
fn symlink_loops_refuse_eloop() {
    let mut p = posix();
    p.symlink("/a", "/b").unwrap();
    p.symlink("/b", "/a").unwrap();
    assert_eq!(p.open("/a", O_RDONLY).unwrap_err(), Errno::Loop);
    assert_eq!(p.open("/b", O_RDONLY).unwrap_err(), Errno::Loop);
}

#[test]
fn cwd_and_relative_paths() {
    let mut p = posix();
    p.mkdir("/home").unwrap();
    p.mkdir("/home/user").unwrap();
    seed(&mut p, "/home/user/notes.txt", b"hi");
    // chdir + a relative open.
    p.chdir("/home/user").unwrap();
    let fd = p.open("notes.txt", O_RDONLY).unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(p.read(fd, &mut buf).unwrap(), 2);
    assert_eq!(&buf[..2], b"hi");
    p.close(fd).unwrap();
    // getcwd: the resolved word, NUL-terminated.
    let mut cwd = [0u8; 16];
    let n = p.getcwd(&mut cwd).unwrap();
    assert_eq!(&cwd[..n], b"/home/user");
    assert_eq!(cwd[n], 0);
    // The lexical dots against the cwd.
    p.mkdir("sub").unwrap();
    let fd = p.open("./sub/../notes.txt", O_RDONLY).unwrap();
    p.close(fd).unwrap();
    p.chdir("..").unwrap();
    let mut cwd = [0u8; 16];
    let n = p.getcwd(&mut cwd).unwrap();
    assert_eq!(&cwd[..n], b"/home");
    // chdir to a file: ENOTDIR.
    assert_eq!(p.chdir("/home/user/notes.txt").unwrap_err(), Errno::NotDir);
    // getcwd's too-small buffer: ERANGE.
    assert_eq!(p.getcwd(&mut [0u8; 3]).unwrap_err(), Errno::Range);
}

#[test]
fn readdir_lists_and_paginates() {
    let mut p = posix();
    p.mkdir("/list").unwrap();
    for name in ["a", "b", "c", "d"] {
        seed(&mut p, &format!("/list/{name}"), name.as_bytes());
    }
    let names = |p: &mut Posix<FakeVfs, Rec, NullPlanes>| -> Vec<String> {
        p.listdir("/list").unwrap().into_iter().map(|e| e.name).collect()
    };
    let mut got = names(&mut p);
    got.sort();
    assert_eq!(got, vec!["a", "b", "c", "d"]);
    // The packed getdents plane: iterate by one-page batches.
    let fd = p.open("/list", O_RDONLY | O_DIRECTORY).unwrap();
    let mut all = Vec::new();
    loop {
        let mut buf = [0u8; 128];
        let n = p.getdents(fd, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        for (name, _kind, _off) in mimoza_libposix::stat::DirentIter::new(&buf[..n]) {
            all.push(name.to_string());
        }
    }
    all.sort();
    assert_eq!(all, vec!["a", "b", "c", "d"]);
    // rewinddir: the walk starts over.
    let mut buf = [0u8; 512];
    assert_eq!(p.getdents(fd, &mut buf).unwrap(), 0);
    assert_eq!(p.lseek(fd, 0, SEEK_SET).unwrap(), 0);
    let n = p.getdents(fd, &mut buf).unwrap();
    assert_eq!(mimoza_libposix::stat::DirentIter::new(&buf[..n]).count(), 4);
    p.close(fd).unwrap();
    // A too-small buffer: EINVAL (one record is the floor).
    let fd = p.open("/list", O_RDONLY | O_DIRECTORY).unwrap();
    assert_eq!(p.getdents(fd, &mut [0u8; 4]).unwrap_err(), Errno::InVal);
    p.close(fd).unwrap();
    // getdents on a file: ENOTDIR.
    seed(&mut p, "/list/a", b"a");
    let fd = p.open("/list/a", O_RDONLY).unwrap();
    assert_eq!(p.getdents(fd, &mut [0u8; 64]).unwrap_err(), Errno::NotDir);
    p.close(fd).unwrap();
}

#[test]
fn stat_reports_the_musl_record() {
    let mut p = posix();
    seed(&mut p, "/file", b"0123456789");
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/file", &mut st).unwrap();
    assert_eq!(st.st_mode, mimoza_libposix::stat::S_IFREG | 0o777);
    assert_eq!(st.st_size, 10);
    assert_eq!(st.st_blocks, 1);
    assert_eq!(st.st_nlink, 1);
    assert!(st.st_ino != 0);
    assert_eq!(st.st_blksize, 4096);
    p.mkdir("/dir").unwrap();
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/dir", &mut st).unwrap();
    assert_eq!(st.st_mode, mimoza_libposix::stat::S_IFDIR | 0o777);
    // fstat on the console: the character-device row (the v2 change
    // from v1's EBADF — the 2026-12-06 fix aligns the test with the
    // documented POSIX.md word).
    p.fstat(1, &mut st).unwrap();
    assert_eq!(st.st_mode & mimoza_libposix::stat::S_IFMT, mimoza_libposix::stat::S_IFCHR);
    // stat of a missing path: ENOENT.
    assert_eq!(p.stat("/missing", &mut st).unwrap_err(), Errno::NoEnt);
}

#[test]
fn the_stdio_plane_rides_the_console() {
    let mut p = posix();
    let n = p.write(1, b"to stdout\n").unwrap();
    assert_eq!(n, 10);
    let n = p.write(2, b"to stderr\n").unwrap();
    assert_eq!(n, 10);
    // stdin reads EOF.
    assert_eq!(p.read(0, &mut [0u8; 8]).unwrap(), 0);
    // `2>&1`-style moves keep the console; a dup of a console slot is
    // a console slot.
    let copy = p.dup(1).unwrap();
    assert_eq!(copy, 3);
    assert_eq!(p.write(copy, b"x").unwrap(), 1);
    p.close(copy).unwrap();
    // Closing a stdio slot closes it (POSIX's word, not a no-op): the
    // descriptor is gone, and it is the lowest free index again.
    p.close(0).unwrap();
    p.close(1).unwrap();
    assert_eq!(p.write(1, b"x").unwrap_err(), Errno::BadF);
    assert_eq!(p.close(1).unwrap_err(), Errno::BadF);
    seed(&mut p, "/x", b"x");
    let fd = p.open("/x", O_RDONLY).unwrap();
    assert_eq!(fd, 0, "the lowest free descriptor");
    // `cmd > file`: dup2 into a stdio slot.
    seed(&mut p, "/out", b"");
    let out = p.open("/out", O_WRONLY).unwrap();
    assert_eq!(out, 1);
    p.dup2(out, 2).unwrap();
    assert_eq!(p.write(2, b"err").unwrap(), 3);
    let mut back = [0u8; 8];
    let r = p.open("/out", O_RDONLY).unwrap();
    assert_eq!(p.read(r, &mut back).unwrap(), 3);
    assert_eq!(&back[..3], b"err");
}

#[test]
fn the_budgets_answer_their_own_words() {
    let mut p = posix();
    // A name past NAME_MAX: ENAMETOOLONG.
    let long = format!("/{}", "a".repeat(256));
    assert_eq!(p.open(&long, O_RDONLY).unwrap_err(), Errno::NameTooLong);
    // The fd table's wall: EMFILE.
    let mut fds = Vec::new();
    loop {
        let i = fds.len();
        match p.open(&format!("/budget-{i}"), O_WRONLY | O_CREAT) {
            Ok(fd) => fds.push(fd),
            Err(e) => {
                assert_eq!(e, Errno::MFile);
                break;
            }
        }
    }
    // The wall: every slot above the stdio trio, no less.
    assert_eq!(fds.len(), mimoza_libposix::FD_MAX - 3, "the wall is FD_MAX - 3, exactly");
    // A dup at the wall: EMFILE too.
    assert_eq!(p.dup(fds[0]).unwrap_err(), Errno::MFile);
    for fd in fds {
        p.close(fd).unwrap();
    }
    // EBADF on the out-of-range and the never-opened descriptors.
    assert_eq!(p.read(999, &mut [0u8; 2]).unwrap_err(), Errno::BadF);
    assert_eq!(p.read(-1, &mut [0u8; 2]).unwrap_err(), Errno::BadF);
    assert_eq!(p.close(50).unwrap_err(), Errno::BadF);
}

#[test]
fn the_multi_page_read_and_write() {
    let mut p = posix();
    // 3 pages + a tail, through one read call (the API loops the
    // wire's one-page quantum).
    let payload: Vec<u8> = (0..(4096 * 3 + 100) as u32).map(|i| (i % 251) as u8).collect();
    let fd = p.open("/big", O_WRONLY | O_CREAT).unwrap();
    p.write(fd, &payload).unwrap();
    p.close(fd).unwrap();
    let fd = p.open("/big", O_RDONLY).unwrap();
    let mut buf = vec![0u8; payload.len()];
    let n = p.read(fd, &mut buf).unwrap();
    assert_eq!(n, payload.len());
    assert_eq!(buf, payload);
    // The cursor is honest past a page.
    let mut tail = [0u8; 8];
    assert_eq!(p.read(fd, &mut tail).unwrap(), 0);
    p.close(fd).unwrap();
}

/// A small session quota: the library's wall comes first (EMFILE, the
/// process's own word), sysconf and getrlimit say the same number.
#[test]
fn a_small_handle_quota_is_the_processs_own_wall() {
    let mut vfs = FakeVfs::new();
    vfs.quota = Some(mimoza_libposix::table::HANDLE_RESERVE + 10);
    let mut p = Posix::with_planes(
        vfs,
        Rec::default(),
        NullPlanes {
            dev: NullDev,
            clock: NullClock(0),
            sleeper: NullSleeper,
            task: NullTask,
            mem: FakeMem::new(0),
            thread: mimoza_libposix::thread::FakeThread::new(),
        },
    );
    assert_eq!(p.sysconf(mimoza_libposix::conf::_SC_OPEN_MAX).unwrap(), 10);
    let mut r = mimoza_libposix::conf::Rlimit { rlim_cur: 0, rlim_max: 0 };
    p.getrlimit(mimoza_libposix::conf::RLIMIT_NOFILE, &mut r).unwrap();
    assert_eq!((r.rlim_cur, r.rlim_max), (10, 10));
    let mut n = 0;
    loop {
        match p.open(&format!("/q-{n}"), O_WRONLY | O_CREAT) {
            Ok(_) => n += 1,
            Err(e) => {
                assert_eq!(e, Errno::MFile);
                break;
            }
        }
    }
    assert_eq!(n, 7, "10 less the stdio trio");
}

/// A PTY inside one process (no manager: the state page is the
/// process's own): a cooked line from the master reaches the slave
/// whole, its echo comes back CR LF, the slave's output reaches the
/// master; raw mode passes bytes at once; the slave opens only after
/// `unlockpt`, the master answers `ptsname`.
#[test]
fn a_pty_carries_a_cooked_line_and_its_echo() {
    let mut p = posix();
    let m = p.open("/dev/ptmx", O_RDWR).unwrap();
    let name = p.ptsname(m).unwrap();
    assert!(name.starts_with("/dev/pts/"));
    assert!(p.open(&name, O_RDWR).is_err(), "locked until unlockpt");
    p.grantpt(m).unwrap();
    p.unlockpt(m).unwrap();
    let s = p.open(&name, O_RDWR).unwrap();
    assert!(p.isatty(s).is_ok() && p.isatty(m).is_ok());

    let mut buf = [0u8; 32];
    // Half a line: nothing for the slave yet.
    assert_eq!(p.write(m, b"ab").unwrap(), 2);
    assert!(p.read(s, &mut buf).is_err());
    assert_eq!(p.write(m, b"c\r").unwrap(), 2);
    assert_eq!(p.read(s, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"abc\n", "ICRNL: Enter's CR reads as NL");
    let n = p.read(m, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"abc\r\n", "the echo, NL as CR LF");
    assert_eq!(p.write(s, b"out\n").unwrap(), 4);
    let n = p.read(m, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"out\r\n");

    // Raw: bytes at once, no echo.
    let mut t = p.tcgetattr(s).unwrap();
    t.c_lflag = 0;
    t.c_oflag = 0;
    p.tcsetattr(s, 0, t).unwrap();
    assert_eq!(p.tcgetattr(m).unwrap().c_lflag, 0, "one termios for both sides");
    p.write(m, b"x").unwrap();
    assert_eq!(p.read(s, &mut buf).unwrap(), 1);
    assert!(p.read(m, &mut buf).is_err(), "no echo");

    // The master gone: the slave reads the end.
    p.close(m).unwrap();
    assert_eq!(p.read(s, &mut buf).unwrap(), 0);
    p.close(s).unwrap();
}
