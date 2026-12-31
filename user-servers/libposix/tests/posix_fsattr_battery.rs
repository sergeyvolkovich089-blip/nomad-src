//! The attribute battery: libposix's v4 metadata plane (chmod/chown/
//! umask/utimensat/xattr, the full stat row) driving the REAL srv-fs
//! `Vfs` (RamFs backing, a full-rights session) through the same
//! [`Vfs`](mimoza_libposix::vfs::Vfs) seam the target's `RealVfs`
//! implements — every POSIX rule the plane owns, tested against the
//! server's own behavior.

use mimoza_libposix::vfs::{AttrRow, AttrSet, DirEntry, NodeStat, TimeSet, Vfs, VfsError};
use mimoza_libposix::{
    AT_SYMLINK_NOFOLLOW, Clock, Console, DevRegistry, Errno, FakeMem, MemPlane, NetPlane, O_CREAT, O_WRONLY, Planes, Posix, Sleeper, StreamSession, TaskPlane, UTIME_OMIT,
    XATTR_CREATE, XATTR_REPLACE,
};
use srv_fs::ramfs::RamFs;
use srv_fs::server::{Entry, Vfs as FsServer, R_ALL};
use std::boxed::Box;
use std::string::String;
use std::vec::Vec;

/// The brand the test session runs under (the cap's badge stand-in).
const BRAND: u64 = 7;

/// The clock: a stand-in ms word (the server's mutation clock) — the
/// birth stamp and the write stamp differ, so the times' words can be
/// told apart.
const BORN: u64 = 1_700_000_000_000;
const WRITTEN: u64 = 1_700_000_002_000;

/// The fake seam: srv-fs's own `Vfs` behind libposix's trait — the
/// host twin of `RealVfs` (the same ops, the same boundary rules).
struct FakeVfs {
    server: FsServer,
    /// It keeps no modes, as HLFS and FAT.
    modeless: bool,
}

impl FakeVfs {
    fn new() -> Self {
        let mut backends: Vec<Box<dyn srv_fs::backend::FsBackend>> = Vec::new();
        backends.push(Box::new(RamFs::new()));
        let mut server = FsServer::new(backends);
        server.register_session(BRAND, "root", R_ALL);
        FakeVfs { server, modeless: false }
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
        self.server.write(BRAND, handle, offset, data, WRITTEN).map_err(VfsError::Fs)
    }

    fn append(&mut self, handle: u64, data: &[u8]) -> Result<(u32, u64), VfsError> {
        self.server.append(BRAND, handle, data, WRITTEN).map_err(VfsError::Fs)
    }

    fn close(&mut self, handle: u64) -> Result<(), VfsError> {
        self.server.close(BRAND, handle).map_err(VfsError::Fs)
    }

    fn create(&mut self, dir: u64, name: &str, kind: u8) -> Result<u64, VfsError> {
        self.server
            .create(BRAND, dir, name, kind as u64, BORN)
            .map(|(h, _)| h)
            .map_err(VfsError::Fs)
    }

    fn symlink(&mut self, dir: u64, name: &str, target: &str) -> Result<u64, VfsError> {
        self.server
            .create_symlink(BRAND, dir, name, target, BORN)
            .map(|(h, _)| h)
            .map_err(VfsError::Fs)
    }

    fn remove(&mut self, handle: u64) -> Result<(), VfsError> {
        self.server.remove(BRAND, handle, WRITTEN).map_err(VfsError::Fs)
    }

    fn rename(
        &mut self,
        old_dir: u64,
        old_name: &str,
        new_dir: u64,
        new_name: &str,
    ) -> Result<(), VfsError> {
        self.server
            .rename(BRAND, old_dir, new_dir, old_name, new_name, WRITTEN)
            .map_err(VfsError::Fs)
    }

    fn truncate(&mut self, handle: u64, len: u64) -> Result<(), VfsError> {
        self.server.truncate(BRAND, handle, len, WRITTEN).map_err(VfsError::Fs)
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

    fn readlink(&mut self, handle: u64) -> Result<String, VfsError> {
        let mut buf = [0u8; 512];
        let n = self.server.read(BRAND, handle, 0, &mut buf).map_err(VfsError::Fs)?;
        let end = buf[..n as usize].iter().position(|&b| b == 0).unwrap_or(n as usize);
        String::from_utf8(buf[..end].to_vec()).map_err(|_| VfsError::Protocol)
    }

    // -- v4: the attribute plane, delegated to the same real server ----

    fn attrs(&mut self, handle: u64) -> Result<AttrRow, VfsError> {
        self.server.attr_row(BRAND, handle).map_err(VfsError::Fs)
    }

    fn set_attrs(
        &mut self,
        handle: u64,
        mode: Option<u64>,
        uid: Option<u64>,
        gid: Option<u64>,
    ) -> Result<(), VfsError> {
        if self.modeless {
            return Err(VfsError::Fs(fs::FS_E_READ_ONLY));
        }
        let set = AttrSet { mode, uid, gid };
        self.server.setattr(BRAND, handle, &set, WRITTEN).map_err(VfsError::Fs)
    }

    fn set_times(
        &mut self,
        handle: u64,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        let omit = mimoza_libposix::UTIME_OMIT as u64;
        let times = TimeSet {
            atime_sec: atime.map(|t| t.0).unwrap_or(0),
            atime_nsec: atime.map(|t| t.1).unwrap_or(omit),
            mtime_sec: mtime.map(|t| t.0).unwrap_or(omit),
            mtime_nsec: mtime.map(|t| t.1).unwrap_or(omit),
        };
        self.server.set_times(BRAND, handle, &times, WRITTEN).map_err(VfsError::Fs)
    }

    fn xattr_get(&mut self, handle: u64, name: &str) -> Result<Vec<u8>, VfsError> {
        self.server.xattr_get(BRAND, handle, name).map_err(VfsError::Fs)
    }

    fn xattr_set(
        &mut self,
        handle: u64,
        name: &str,
        value: &[u8],
        flags: u64,
    ) -> Result<(), VfsError> {
        self.server
            .xattr_set(BRAND, handle, name, value, flags, WRITTEN)
            .map_err(VfsError::Fs)
    }

    fn xattr_list(&mut self, handle: u64) -> Result<Vec<String>, VfsError> {
        self.server.xattr_list(BRAND, handle).map_err(VfsError::Fs)
    }

    fn xattr_remove(&mut self, handle: u64, name: &str) -> Result<(), VfsError> {
        self.server.xattr_remove(BRAND, handle, name, WRITTEN).map_err(VfsError::Fs)
    }
}

/// The recorder console (the stdio plane's witness).
#[derive(Default)]
struct Rec {
    out: Vec<u8>,
}

impl Console for Rec {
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

/// The null clock: a fixed word (the NULL-times stamp and UTIME_NOW's
/// own source).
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

/// The null planes bundle: the FS-only battery's own word.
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
    fn stream(&mut self, _cap: u64) -> Result<Box<dyn StreamSession>, Errno> {
        Err(Errno::Io)
    }
    fn net(&mut self) -> Option<&mut dyn NetPlane> {
        None
    }
    fn clock(&mut self) -> &mut dyn Clock {
        &mut self.clock
    }
    fn sleeper(&mut self) -> &mut dyn Sleeper {
        &mut self.sleeper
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

/// The battery's own birth: a POSIX library over a fresh RamFs. The
/// clock is the write stamp's own word (the NULL-times and UTIME_NOW
/// rows stamp it — the tests can tell them from the birth stamp).
fn planes() -> NullPlanes {
    NullPlanes {
        dev: NullDev,
        clock: NullClock(WRITTEN * 1_000_000),
        sleeper: NullSleeper,
        task: NullTask,
        mem: FakeMem::new(0),
        thread: mimoza_libposix::thread::FakeThread::new(),
    }
}

fn posix() -> Posix<FakeVfs, Rec, NullPlanes> {
    Posix::with_planes(
        FakeVfs::new(),
        Rec::default(),
        planes(),
    )
}

/// The v3-only seam: a wrapper that delegates everything but leaves
/// the attribute plane at the trait's honest default — the old-server
/// word the stat path's own negotiation runs against.
struct OldVfs {
    inner: FakeVfs,
}

impl Vfs for OldVfs {
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        self.inner.open_abs(path)
    }
    fn openat(&mut self, dir: u64, path: &str) -> Result<(u64, NodeStat), VfsError> {
        self.inner.openat(dir, path)
    }
    fn walk(&mut self, dir: u64, name: &str) -> Result<(u64, NodeStat), VfsError> {
        self.inner.walk(dir, name)
    }
    fn read(&mut self, handle: u64, offset: u64, out: &mut [u8]) -> Result<u32, VfsError> {
        self.inner.read(handle, offset, out)
    }
    fn write(&mut self, handle: u64, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.inner.write(handle, offset, data)
    }
    fn close(&mut self, handle: u64) -> Result<(), VfsError> {
        self.inner.close(handle)
    }
    fn create(&mut self, dir: u64, name: &str, kind: u8) -> Result<u64, VfsError> {
        self.inner.create(dir, name, kind)
    }
    fn symlink(&mut self, dir: u64, name: &str, target: &str) -> Result<u64, VfsError> {
        self.inner.symlink(dir, name, target)
    }
    fn remove(&mut self, handle: u64) -> Result<(), VfsError> {
        self.inner.remove(handle)
    }
    fn rename(
        &mut self,
        old_dir: u64,
        old_name: &str,
        new_dir: u64,
        new_name: &str,
    ) -> Result<(), VfsError> {
        self.inner.rename(old_dir, old_name, new_dir, new_name)
    }
    fn truncate(&mut self, handle: u64, len: u64) -> Result<(), VfsError> {
        self.inner.truncate(handle, len)
    }
    fn dup(&mut self, handle: u64) -> Result<u64, VfsError> {
        self.inner.dup(handle)
    }
    fn stat(&mut self, handle: u64) -> Result<NodeStat, VfsError> {
        self.inner.stat(handle)
    }
    fn readdir(&mut self, handle: u64, cookie: u64) -> Result<(Vec<DirEntry>, u64), VfsError> {
        self.inner.readdir(handle, cookie)
    }
    fn readlink(&mut self, handle: u64) -> Result<String, VfsError> {
        self.inner.readlink(handle)
    }
    // The attribute plane: the trait's own v3-only defaults — the
    // negotiation's old-server word.
}

/// The v3-only battery's birth.
fn posix_old() -> Posix<OldVfs, Rec, NullPlanes> {
    Posix::with_planes(
        OldVfs { inner: FakeVfs::new() },
        Rec::default(),
        planes(),
    )
}

#[test]
fn the_full_stat_row() {
    let mut p = posix();
    let fd = p.open("/a.txt", O_WRONLY | O_CREAT).unwrap();
    p.write(fd, b"hello").unwrap();

    // The born row: 0666 narrowed by the default umask 022 → 0644,
    // uid/gid 0, nlink 1, the times stamped at the creation (the
    // write's own mtime/ctime words move past them).
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o644, "0666 & ~022");
    assert_eq!(st.st_mode & 0xF000, 0x8000, "S_IFREG");
    assert_eq!((st.st_uid, st.st_gid), (0, 0));
    assert_eq!(st.st_nlink, 1);
    assert_eq!(st.st_mtim.tv_sec, WRITTEN as i64 / 1000, "the write's mtime");
    assert_eq!(st.st_atim.tv_sec, BORN as i64 / 1000, "atime stays the birth's");

    // fstat answers the same row off the open descriptor.
    let mut fst = mimoza_libposix::stat::Stat::zeroed();
    p.fstat(fd, &mut fst).unwrap();
    assert_eq!(fst.st_mode, st.st_mode);
    assert_eq!(fst.st_mtim.tv_sec, st.st_mtim.tv_sec);

    // The dir row: nlink 2 + the immediate subdirs.
    p.mkdir("/d").unwrap();
    p.mkdir("/d/e1").unwrap();
    let mut dst = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/d", &mut dst).unwrap();
    assert_eq!(dst.st_mode & 0o7777, 0o755, "0777 & ~022");
    assert_eq!(dst.st_mode & 0xF000, 0x4000, "S_IFDIR");
    assert_eq!(dst.st_nlink, 3, "the parent's own two plus the subdir's ..");
    p.close(fd).unwrap();
}

/// `chmod` where no mode is kept: what is so already is done, as `cp` and
/// `tar` ask of every file they made; a file cannot be taken from writing.
#[test]
fn a_file_system_without_modes_takes_the_mode_it_shows() {
    let mut vfs = FakeVfs::new();
    vfs.modeless = true;
    let mut p = Posix::with_planes(vfs, Rec::default(), planes());
    let fd = p.open("/a.txt", O_WRONLY | O_CREAT).unwrap();
    for mode in [0o644, 0o755, 0o600, 0o4711] {
        assert_eq!((p.chmod("/a.txt", mode), p.fchmod(fd, mode)), (Ok(()), Ok(())), "{mode:o}");
    }
    for mode in [0o444, 0o200, 0] {
        assert_eq!((p.chmod("/a.txt", mode), p.fchmod(fd, mode)), (Err(Errno::RoFs), Err(Errno::RoFs)), "{mode:o}");
    }
}

#[test]
fn the_chmod_row_and_its_variants() {
    let mut p = posix();
    let fd = p.open("/a.txt", O_WRONLY | O_CREAT).unwrap();

    // chmod through the path.
    p.chmod("/a.txt", 0o600).unwrap();
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o600);

    // fchmod through the descriptor.
    p.fchmod(fd, 0o640).unwrap();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o640);

    // fchmodat with the no-follow bit: the symlink itself, never the
    // target (the server hands the trailing link back unfollowed —
    // lstat reads the link's own row).
    p.symlink("/lnk", "a.txt").unwrap();
    p.fchmodat("/lnk", 0o755, AT_SYMLINK_NOFOLLOW).unwrap();
    p.lstat("/lnk", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o755, "the link's own mode word");
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o640, "the target's word never moved");

    // The chmod word on a missing path: ENOENT, the honest word.
    assert_eq!(p.chmod("/nope", 0o600).unwrap_err(), Errno::NoEnt);
    // The synthetic trees refuse the setter: EROFS.
    assert_eq!(p.chmod("/dev/null", 0o600).unwrap_err(), Errno::RoFs);
    // The console trio has no server node: ENOSYS.
    assert_eq!(p.fchmod(1, 0o600).unwrap_err(), Errno::NoSys);
    p.close(fd).unwrap();
}

#[test]
fn umask_applies_at_creation_only() {
    let mut p = posix();
    // The born 022: 0666 → 0644, 0777 → 0755.
    p.open("/one.txt", O_WRONLY | O_CREAT).unwrap();
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/one.txt", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o644);
    p.mkdir("/one.d").unwrap();
    p.stat("/one.d", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o755);

    // umask(0o077): 0666 → 0600, and the answer is the OLD mask.
    assert_eq!(p.umask(0o077), 0o022);
    p.open_mode("/two.txt", O_WRONLY | O_CREAT, 0o666).unwrap();
    p.stat("/two.txt", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o600);
    p.mkdir_mode("/two.d", 0o777).unwrap();
    p.stat("/two.d", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o700);

    // umask(0): the whole words stand.
    p.umask(0);
    p.open_mode("/three.txt", O_WRONLY | O_CREAT, 0o664).unwrap();
    p.stat("/three.txt", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o664);

    // Creation only: reopening an existing file never re-narrows it.
    p.umask(0o077);
    p.open_mode("/three.txt", O_WRONLY | O_CREAT, 0o600).unwrap();
    p.stat("/three.txt", &mut st).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o664, "an existing file keeps its mode");
}

#[test]
fn the_chown_row_and_its_variants() {
    let mut p = posix();
    let fd = p.open("/a.txt", O_WRONLY | O_CREAT).unwrap();

    // chown through the path: both words.
    p.chown("/a.txt", 1000, 1000).unwrap();
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!((st.st_uid, st.st_gid), (1000, 1000));

    // The -1 rows: each field unchanged (POSIX's own word).
    p.chown("/a.txt", -1, 0).unwrap();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!((st.st_uid, st.st_gid), (1000, 0));
    p.fchown(fd, -1, -1).unwrap();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!((st.st_uid, st.st_gid), (1000, 0));

    // lchown: the link's own owner pair, the target's never moves.
    p.symlink("/lnk", "a.txt").unwrap();
    p.lchown("/lnk", 7, 8).unwrap();
    p.lstat("/lnk", &mut st).unwrap();
    assert_eq!((st.st_uid, st.st_gid), (7, 8));
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!((st.st_uid, st.st_gid), (1000, 0));
    p.close(fd).unwrap();
}

#[test]
fn the_utimens_row_and_its_variants() {
    let mut p = posix();
    let fd = p.open("/a.txt", O_WRONLY | O_CREAT).unwrap();

    // utimensat with the explicit pair.
    p.utimensat("/a.txt", Some([(111, 1), (222, 2)]), 0).unwrap();
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!((st.st_atim.tv_sec, st.st_atim.tv_nsec), (111, 1));
    assert_eq!((st.st_mtim.tv_sec, st.st_mtim.tv_nsec), (222, 2));

    // The omit sentinel leaves its own field.
    p.utimensat("/a.txt", Some([(UTIME_OMIT, UTIME_OMIT), (333, 0)]), 0).unwrap();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!(st.st_atim.tv_sec, 111, "UTIME_OMIT leaves atime");
    assert_eq!(st.st_mtim.tv_sec, 333);

    // futimens off the descriptor; the NULL-times word stamps the
    // clock (the battery's own fixed word).
    p.futimens(fd, None).unwrap();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!(st.st_atim.tv_sec, WRITTEN as i64 / 1000);
    assert_eq!(st.st_mtim.tv_sec, WRITTEN as i64 / 1000);

    // A missing path: ENOENT; the synthetic trees: EROFS.
    assert_eq!(p.utimensat("/nope", None, 0).unwrap_err(), Errno::NoEnt);
    assert_eq!(p.utimensat("/dev", None, 0).unwrap_err(), Errno::RoFs);
    p.close(fd).unwrap();
}

#[test]
fn the_xattr_row_round_trips_every_variant() {
    let mut p = posix();
    let fd = p.open("/a.txt", O_WRONLY | O_CREAT).unwrap();

    // The path/fd/l triple: set through the path, read off the fd.
    // The 2026-12-06 fix: `llistxattr` is the NOFOLLOW word — the
    // LINK's own list (empty here: the xattrs live on the target),
    // while `listxattr` follows and answers the target's full row.
    p.setxattr("/a.txt", "user.note", b"v1", 0).unwrap();
    p.symlink("/lnk", "a.txt").unwrap();
    assert_eq!(p.fgetxattr(fd, "user.note").unwrap(), b"v1");
    p.setxattr("/a.txt", "user.mime", b"text/plain", 0).unwrap();
    assert_eq!(p.llistxattr("/lnk").unwrap(), Vec::<String>::new());
    assert_eq!(p.listxattr("/lnk").unwrap(), vec!["user.mime", "user.note"]);

    // The flags row: create-only on a present name, replace-only on a
    // missing one — the POSIX words.
    assert_eq!(
        p.setxattr("/a.txt", "user.note", b"v2", XATTR_CREATE).unwrap_err(),
        Errno::Exist
    );
    assert_eq!(
        p.setxattr("/a.txt", "user.late", b"x", XATTR_REPLACE).unwrap_err(),
        Errno::NoData
    );
    // The plain word replaces.
    p.setxattr("/a.txt", "user.note", b"v2", 0).unwrap();
    assert_eq!(p.getxattr("/a.txt", "user.note").unwrap(), b"v2");

    // The missing words: ENODATA for get and remove, the empty list
    // for a bare node.
    assert_eq!(p.getxattr("/a.txt", "absent").unwrap_err(), Errno::NoData);
    assert_eq!(p.removexattr("/a.txt", "absent").unwrap_err(), Errno::NoData);
    p.open("/bare.txt", O_WRONLY | O_CREAT).unwrap();
    assert_eq!(p.listxattr("/bare.txt").unwrap(), Vec::<String>::new());

    // Remove through the fd form; the list shrinks.
    p.fremovexattr(fd, "user.note").unwrap();
    assert_eq!(p.listxattr("/a.txt").unwrap(), vec!["user.mime"]);

    // lsetxattr/lgetxattr: the link's own namespace — a fresh link
    // carries the row it was given, the target's never sees it.
    p.lsetxattr("/lnk", "user.kind", b"link", 0).unwrap();
    assert_eq!(p.lgetxattr("/lnk", "user.kind").unwrap(), b"link");
    assert_eq!(p.getxattr("/a.txt", "user.kind").unwrap_err(), Errno::NoData);
    p.close(fd).unwrap();
}

#[test]
fn the_xattr_budgets_and_the_errors_row() {
    let mut p = posix();
    p.open("/a.txt", O_WRONLY | O_CREAT).unwrap();

    // A value that cannot ride one frame: the wire's bounds word
    // (EINVAL on the errno side).
    let huge = vec![0u8; 4097];
    assert_eq!(
        p.setxattr("/a.txt", "user.huge", &huge, 0).unwrap_err(),
        Errno::InVal
    );
    // A missing path: ENOENT, the honest word.
    assert_eq!(p.getxattr("/nope", "user.x").unwrap_err(), Errno::NoEnt);
    // The synthetic planes: the getters' own empty words.
    assert_eq!(p.getxattr("/dev/null", "user.x").unwrap_err(), Errno::NoData);
    assert_eq!(p.listxattr("/dev").unwrap(), Vec::<String>::new());
    assert_eq!(p.setxattr("/dev/null", "user.x", b"v", 0).unwrap_err(), Errno::RoFs);
}

#[test]
fn the_old_server_falls_back_to_the_v3_row() {
    let mut p = posix_old();
    p.open("/a.txt", O_WRONLY | O_CREAT).unwrap();

    // The v3-only seam: stat's negotiation answers the NodeStat row
    // (0777, nlink 1, the three times one word) — never a guess.
    let mut st = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/a.txt", &mut st).unwrap();
    assert_eq!(st.st_mode, 0x8000 | 0o777, "the v3 fallback row");
    assert_eq!(st.st_nlink, 1);
    assert_eq!(st.st_atim.tv_sec, st.st_mtim.tv_sec);

    // The create's mode word degrades honestly: the fallback row
    // answers the v3 STAT's own word (0777) — the old server never
    // carried the mode, and stat never guesses past what it answers.
    assert_eq!(p.umask(0), 0o022);
    p.open_mode("/b.txt", O_WRONLY | O_CREAT, 0o600).unwrap();
    let mut st2 = mimoza_libposix::stat::Stat::zeroed();
    p.stat("/b.txt", &mut st2).unwrap();
    assert_eq!(st2.st_mode, 0x8000 | 0o777, "the v3 fallback row");

    // chmod on the old seam: the v3-only refusal, the honest word
    // (the plane's own ENOSYS-shaped answer).
    assert_eq!(p.chmod("/a.txt", 0o600).unwrap_err(), Errno::Io);
    assert_eq!(p.getxattr("/a.txt", "user.x").unwrap_err(), Errno::NoData);
}
