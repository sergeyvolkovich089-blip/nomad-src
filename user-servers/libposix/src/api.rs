//! The POSIX API — `Posix<V, C, P>`: the fd table, the O_* plane,
//! the cursor, the CWD, **the namespace router** (`/dev` and `/proc`
//! are THIS library's own synthetic trees — no server holds them,
//! nothing exists on any disk), the pipe ring, the datagram sockets,
//! the clock and the process words. This is the layer a program
//! links: `open`/`read`/`write`/`lseek`/`dup`/`stat`/`pipe`/
//! `socket`/`clock_gettime`/…, each with POSIX's own refusal words
//! (musl's errno row).
//!
//! ## The namespace router (the round's own architecture)
//!
//! ```text
//! resolve(path, cwd) — the lexical half (path.rs)
//!   └─ "/dev/..."  → devfs (the DEV_OP_ENUM snapshot + the claims)
//!   └─ "/proc/..." → procfs (the generated self/machine facts)
//!   └─ everything else → the Vfs seam (srv-fs, the FS plane)
//! ```
//!
//! The split is the same one srv-fs's own namespace.rs runs server
//! side — longest-prefix mount points — except HERE, client side:
//! `/dev` and `/proc` are mounted inside libposix, read-only, born
//! fixed. The mutating words (`mkdir`/`unlink`/`rename`/`symlink`/
//! `O_CREAT`) inside the synthetic trees refuse `EROFS` (POSIX's own
//! word for a read-only filesystem).
//!
//! ## The descriptor planes
//!
//! One fd table, every kind of file ([`crate::file::FileOps`]): the FS
//! handles, the claimed device streams, the generated proc nodes, the
//! pipe ends, the socket slots, the fixed wells (`/dev/null`,
//! `/dev/zero`, `/dev/urandom`) and the console alias. `read`/
//! `write`/`close`/`lseek`/`fstat`/`getdents`/`fcntl`/`poll` route
//! by the plane word — one table, one discipline, seven backends.
//!
//! ## The signal round (v9): the poll points
//!
//! The broker ([`SignalBroker`]) rides inside this struct, and its
//! delivery happens at the poll points — the borders of
//! `read`/`recv_from`/`poll`/`nanosleep`/`pause` (and the explicit
//! `sigpoll`): the call arms, the pending unblocked signals deliver,
//! and an answer that would be `EAGAIN` becomes `EINTR` when a
//! catch handler ran — the honest narrowing, never pretended wider.
//! The same round grew the termios half (the born row stays the raw
//! v8 word; `ICANON` is opt-in through `tcsetattr`), the waitpid
//! registry (`ECHILD`, the `W*` encoding, the SIGCHLD enqueue), the
//! `posix_spawn` request with its file actions, and the level-0
//! conf words (`sysconf`/`pathconf`/`uname`/rlimits) — each with
//! its own honest refusals spelled in the module that owns it.
//! The task plane implements `fork` by asking the process manager
//! to start a snapshot at the calling continuation. Its `execve`
//! relay starts the new image under the SAME pid,
//! then exits the old image; the death watch keyed on the pid survives the
//! swap. The pid word itself is the capability-slot index (the
//! task module's own discipline — one number, the spawner's and the
//! caller's tables both).
//! The v11 round grew the **memory plane** (the `mem`/`malloc`
//! modules' own round): `mmap`/`munmap`/`mprotect`/`brk`/`sbrk` over
//! the kernel's own MEM verbs (`MEM_ALLOC`/`MEM_MAP`/`MEM_UNMAP`/
//! `MEM_PROTECT` — they were never a kernel gap, only a POSIX shape
//! nobody had worn), the arena ledger (brk grows up, mmap grows
//! down), and the malloc row over the dlmalloc core — every
//! honest refusal (`MAP_SHARED` → `ENOSYS`, `PROT_WRITE|PROT_EXEC` →
//! `EACCES`, the guard word, the loaded-private-copy divergence)
//! spelled in the `mem` module's own doc.
//!
//! The shapes follow musl's x86-64 fcntl.h: the `O_*` bits, `SEEK_*`,
//! `AT_FDCWD`, the `F_*`/`FD_CLOEXEC` row, `POLLIN`/`POLLOUT`. The
//! divergences this v2 owns (each documented in its module): per-fd
//! access modes are enforced client-side; the permission plane
//! reports 0777 with `EACCES` staying the session's word; `..`
//! resolves lexically (§3 of POSIX.md); the stdio plane rides the
//! claimed STREAM session or the kernel log; the blocking words
//! (tty read, dry socket recv, empty pipe read, poll's timeout) all
//! answer `EAGAIN` — the park-point round is the next one.

use crate::mem::{MemCore, PAGE, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE};
use crate::devfs::{DevFs, DevStream, Well};
use crate::environ::Environ;
use crate::errno::Errno;
use crate::file::Cx;
use crate::fsfile::{full_row, FsFile};
use crate::netsock::Socket;
use crate::path::{self, SYMLOOP_MAX};
use crate::planes::Planes;
use crate::procfs::{ProcFile, ProcFs};
use crate::signal::{Sigaction, Sigset};
use crate::stdio::{Console, Tty};
use crate::stat::{
    pack_dirent, Stat, S_IFBLK, S_IFCHR, S_IFDIR, S_IFMT, UTIME_NOW,
    UTIME_OMIT,
};
use crate::synth::SynthDir;
use crate::table::{FdTable, OpenFile};
use crate::task::{ForkContinuation, SpawnAction, SpawnRequest};
use crate::tty::{LineEditor, Termios, Winsize, STUB_COLS, STUB_ROWS};
use crate::vfs::{DirEntry, NodeStat, Vfs, VfsError, READDIR_END};
use crate::wait::{OnSignal, Wakes, CHECK_NS, POLL_NS};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// `O_RDONLY` (musl: 0).
pub const O_RDONLY: i32 = 0;
/// `O_WRONLY` (musl: 1).
pub const O_WRONLY: i32 = 1;
/// `O_RDWR` (musl: 2).
pub const O_RDWR: i32 = 2;
/// The access-mode mask (musl: 3).
pub const O_ACCMODE: i32 = 3;
/// `O_CREAT` (musl: 0o100).
pub const O_CREAT: i32 = 0o100;
/// `O_EXCL` (musl: 0o200).
pub const O_EXCL: i32 = 0o200;
/// `O_TRUNC` (musl: 0o1000).
pub const O_TRUNC: i32 = 0o1000;
/// `O_APPEND` (musl: 0o2000).
pub const O_APPEND: i32 = 0o2000;
/// `O_NONBLOCK` (musl: 0o4000) — accepted and always-on for the
/// stream planes (the v2's own word: the device planes are born
/// non-blocking, `EAGAIN` the "nothing yet" answer; the blocking
/// round is the park-point one).
pub const O_NONBLOCK: i32 = 0o4000;
/// `O_NOCTTY` (musl: 0o400): opening a terminal does not make it the
/// controlling one.
pub const O_NOCTTY: i32 = 0o400;
/// `O_DIRECTORY` (musl: 0o200000).
pub const O_DIRECTORY: i32 = 0o200000;
/// `O_NOFOLLOW` (musl: 0o400000).
pub const O_NOFOLLOW: i32 = 0o400000;
/// `O_CLOEXEC` (musl: 0o2000000) sets the descriptor's `FD_CLOEXEC`
/// flag. Fork inherits the descriptor and its flag, and exec closes it.
pub const O_CLOEXEC: i32 = 0o2000000;

/// `SEEK_SET` (musl: 0).
pub const SEEK_SET: i32 = 0;
/// `SEEK_CUR` (musl: 1).
pub const SEEK_CUR: i32 = 1;
/// `SEEK_END` (musl: 2).
pub const SEEK_END: i32 = 2;

/// `AT_FDCWD` (musl: -100) — the openat plane's CWD word (accepted
/// by the future `posix_openat`; the v1 API resolves against the CWD
/// itself, so the word rides the vocabulary only).
pub const AT_FDCWD: i32 = -100;

/// `AT_SYMLINK_NOFOLLOW` (musl: 0x100) — the fchmodat/chownat/
/// utimensat word that names the symlink itself instead of following
/// the trailing link (the l-variants' own flag, one word).
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;

// -- the fcntl row (musl's fcntl.h) --------------------------------------

/// `F_DUPFD` (musl: 0).
pub const F_DUPFD: i32 = 0;
/// `F_GETFD` (musl: 1).
pub const F_GETFD: i32 = 1;
/// `F_SETFD` (musl: 2).
pub const F_SETFD: i32 = 2;
/// `F_GETFL` (musl: 3).
pub const F_GETFL: i32 = 3;
/// `F_SETFL` (musl: 4).
pub const F_SETFL: i32 = 4;
/// `F_DUPFD_CLOEXEC` (musl: 1030).
pub const F_DUPFD_CLOEXEC: i32 = 1030;
/// `F_GETLK`/`F_SETLK`/`F_SETLKW` (musl x86-64: 5, 6, 7): the
/// advisory record locks (srv-fs v12).
pub const F_GETLK: i32 = 5;
pub const F_SETLK: i32 = 6;
pub const F_SETLKW: i32 = 7;
/// `struct flock`'s `l_type` words (musl: 0, 1, 2).
pub const F_RDLCK: i16 = 0;
pub const F_WRLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;

/// musl's x86-64 `struct flock`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flock {
    pub l_type: i16,
    pub l_whence: i16,
    pub l_start: i64,
    pub l_len: i64,
    pub l_pid: i32,
}

/// `FD_CLOEXEC` (musl: 1) — the one fd flag this vocabulary owns:
/// stored via `F_SETFD` and honored since the v10 exec round (the
/// spawn/exec fd-actions builders skip the rows that carry it).
pub const FD_CLOEXEC: i32 = 1;

// -- the poll row (musl's poll.h) ----------------------------------------

/// `POLLIN` (musl: 0x001).
pub const POLLIN: i16 = 0x001;
/// `POLLOUT` (musl: 0x004).
pub const POLLOUT: i16 = 0x004;
/// `POLLERR` (musl: 0x008).
pub const POLLERR: i16 = 0x008;
/// `POLLHUP` (musl: 0x010).
pub const POLLHUP: i16 = 0x010;
/// `POLLNVAL` (musl: 0x020) — a bad descriptor's own word.
pub const POLLNVAL: i16 = 0x020;

/// `struct pollfd` — musl's own row.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

/// One POSIX process state: the fd table, the CWD, the namespace
/// router's own tables (the devfs snapshot, the procfs renderer, the
/// pipe ring, the socket slots, the environ store, the claimed
/// stream sessions, the synthetic-path registry), over one [`Vfs`]
/// seam, one [`Console`] plane and one [`Planes`] bundle.
pub struct Posix<V: Vfs, C: Console, P: Planes> {
    vfs: V,
    console: C,
    planes: P,
    table: FdTable,
    cwd: String,
    /// The /dev tree (the ENUM snapshot + the console arm word).
    devfs: DevFs,
    /// [`Posix::salt_ports`].
    port_salt: u64,
    /// The process's own environment block.
    environ: Environ,
    /// The process's own cmdline blob (NUL-separated argv — the
    /// composition root seeds it; `/proc/self/cmdline` renders it).
    cmdline: Vec<u8>,
    /// The weak entropy well (`/dev/urandom`'s own core).
    entropy: crate::devfs::WeakEntropy,
    /// The next id of an object without a server (a pipe's `st_ino`).
    next_row: u64,
    /// The signal broker (the v9's own plane — pending set, action
    /// row, block mask; delivery at the poll points).
    /// The signals, under their own lock ([`crate::signal::Signals`]).
    signals: &'static crate::signal::Signals,
    /// The process's termios row (the born word: raw — the v8
    /// discipline; `ICANON` is the opt-in).
    termios: Termios,
    /// The console's line editor (ONE per process — the console is
    /// one session; every console-alias fd shares it).
    editor: LineEditor,
    /// The child registry (spawn's own words — the waitpid gate).
    children: BTreeSet<u64>,
    /// The PTYs this process holds, by `/dev/pts` number (`crate::pty`).
    ptys: BTreeMap<u64, alloc::rc::Weak<crate::pty::PtyCore>>,
    /// The controlling terminal when it is a PTY's slave (`/dev/tty`);
    /// `None` — the console.
    ctty: Option<alloc::rc::Weak<crate::pty::PtyCore>>,
    /// The child alias ledger (the fdmap round's word): every FS
    /// handle this process DUP'd or opened FOR a child, keyed by the
    /// child's pid — closed at the reap (the child's own closes
    /// already freed the ones it used: the server's handles are
    /// monotonic, so a stale close is a safe no-op) and on a spawn
    /// refusal (the rollback word: the child never adopted them).
    child_aliases: BTreeMap<u64, Vec<u64>>,
    /// The alarm's deadline (nanoseconds on the clock's own scale;
    /// `None` = disarmed).
    alarm_at: Option<u64>,
    /// The process's umask (the v4 attribute plane's own word): the
    /// bits the create paths clear off the mode word — musl's born
    /// 0o022, `umask(2)`'s own home.
    umask: u32,
    /// The process may hold advisory locks (it took one, or was born
    /// with files an `execve` may have kept locks on): every close of
    /// a file then drops the process's locks on it first (POSIX: any
    /// close of the file releases them all).
    locks_used: bool,
    /// The memory plane's client ledger (the v11 word): the arenas,
    /// the region table, the brk chunk row.
    mem: MemCore,
    /// The thread book (the threads round's word): the created rows,
    /// the key table — the pthread words' own state, under the C
    /// module's global lock.
    threads: crate::thread::ThreadBook,
}

impl<V: Vfs, C: Console, P: Planes> Posix<V, C, P> {
    /// The born state with the planes: the table's stdio trio, the
    /// CWD at `/`, the id cursor at 1.
    pub fn with_planes(vfs: V, console: C, planes: P) -> Self {
        Self::with_cwd_and_planes(vfs, console, planes, "/")
    }

    /// The born state with a named CWD (Init's spawn word).
    pub fn with_cwd_and_planes(mut vfs: V, console: C, mut planes: P, cwd: &str) -> Self {
        let mut table = FdTable::new();
        if let Some(quota) = vfs.handle_quota() {
            table.fit_handle_quota(quota);
        }
        // The entropy well's seed: the clock's own ticks (the weak
        // word the devfs module documents).
        let seed = planes.clock().now_ns().unwrap_or(0x1) ^ (cwd.as_ptr() as u64);
        Posix {
            vfs,
            console,
            planes,
            table,
            cwd: cwd.to_string(),
            devfs: DevFs::new(),
            port_salt: 0,
            environ: Environ::new(),
            cmdline: b"\0".to_vec(),
            entropy: crate::devfs::WeakEntropy::new(seed),
            next_row: 1,
            signals: crate::signal::Signals::leak(),
            termios: Termios::raw(),
            editor: LineEditor::new(),
            children: BTreeSet::new(),
            ptys: BTreeMap::new(),
            ctty: None,
            child_aliases: BTreeMap::new(),
            alarm_at: None,
            umask: 0o022,
            locks_used: false,
            mem: MemCore::default_arena(),
            threads: crate::thread::ThreadBook::new(),
        }
    }

    #[cfg(target_os = "none")]
    pub(crate) fn attach_terminal(&mut self, console: C) {
        self.console = console;
        // A shared terminal (ROADMAP Г3) keeps one termios for its
        // session: the first opener sets the cooked one, the others
        // take what is there.
        self.termios = match self.console.shared_termios() {
            Some(Some(t)) => t,
            _ => Termios::cooked(),
        };
        if let Some(None) = self.console.shared_termios() {
            self.console.set_shared_termios(&self.termios);
        }
        // The session's first process names it and makes its group the
        // foreground one.
        if let Some((0, _)) = self.console.job_words() {
            if let (Ok(sid), Ok(group)) = (self.getpgid(0, true), self.getpgid(0, false)) {
                let _ = self.console.set_job_words(sid, group);
            }
        }
    }

    /// The seam back out (the caller that needs the raw row again).
    pub fn into_parts(self) -> (V, C, P) {
        (self.vfs, self.console, self.planes)
    }

    /// The planes bundle back out (the maintenance seam — the
    /// batteries' own reach and the composition root's).
    pub fn planes(&self) -> &P {
        &self.planes
    }

    /// The mutable planes seam.
    pub fn planes_mut(&mut self) -> &mut P {
        &mut self.planes
    }

    /// The mutable VFS seam.
    pub fn vfs_mut(&mut self) -> &mut V {
        &mut self.vfs
    }

    /// The CWD (a copy — the string is the process's own).
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// The devfs refresh word: re-takes the ENUM snapshot through the
    /// registry (the hotplug ledger's arrival/departure events land
    /// here; the existing claims keep their sessions).
    pub fn refresh_dev(&mut self) -> Result<(), Errno> {
        self.devfs.refresh(self.planes.dev()).map_err(|e| e)
    }

    /// The environ store (the `getenv`/`setenv` row's own home).
    pub fn environ(&mut self) -> &mut Environ {
        &mut self.environ
    }

    /// Seeds the cmdline blob (the composition root's argv word —
    /// NUL-separated, exactly the `/proc/self/cmdline` shape).
    pub fn set_cmdline(&mut self, blob: &[u8]) {
        let mut v = blob.to_vec();
        if !v.ends_with(b"\0") {
            v.push(0);
        }
        self.cmdline = v;
    }

    /// Seeds the environment block from a C-style blob (the
    /// composition root's envp word — NUL-separated `NAME=VALUE`
    /// pairs), whole.
    pub fn seed_environ(&mut self, blob: &[u8]) {
        self.environ = Environ::from_blob(blob);
    }

    // -- the namespace router -------------------------------------------

    /// Whether an absolute path is the /dev tree's.
    fn is_dev(abs: &str) -> bool {
        abs == "/dev" || abs.starts_with("/dev/")
    }

    /// Whether an absolute path is the /proc tree's.
    fn is_proc(abs: &str) -> bool {
        crate::procfs::ProcFs::under(abs)
    }

    /// One fresh id ([`Posix::next_row`]).
    fn next_row_id(&mut self) -> u64 {
        let id = self.next_row;
        self.next_row += 1;
        id
    }

    /// The /dev open: the router's own half (the synthetic tree's
    /// walk — segments from `/dev` on).
    fn open_dev(&mut self, abs: &str, flags: i32) -> Result<i32, Errno> {
        // What is there opens, as with any O_CREAT; nothing new is made.
        if flags & O_CREAT != 0 {
            if flags & O_EXCL != 0 && self.stat_dev(abs, &mut Stat::zeroed()).is_ok() {
                return Err(Errno::Exist);
            }
            return self.open_dev(abs, flags & !(O_CREAT | O_EXCL)).map_err(|e| if e == Errno::NoEnt { Errno::RoFs } else { e });
        }
        if crate::synth::listing(abs, &self.devfs).is_some() {
            return self.open_synth_dir(abs, flags);
        }
        let rest = abs.strip_prefix("/dev").unwrap_or("");
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        match segs.as_slice() {
            ["ptmx"] => self.posix_openpt(flags),
            ["pts", n] => {
                let n: u64 = n.parse().map_err(|_| Errno::NoEnt)?;
                self.open_pts(n, flags)
            }
            ["tty"] if self.ctty.as_ref().and_then(|w| w.upgrade()).is_some() => {
                let n = self.ctty.as_ref().and_then(|w| w.upgrade()).map(|c| c.n).unwrap_or(0);
                self.open_pts(n, flags)
            }
            ["device", vendor, device, ecam] => {
                let Some(r) = self.devfs.find(vendor, device, ecam).copied() else {
                    return Err(Errno::NoEnt);
                };
                if flags & O_DIRECTORY != 0 {
                    return Err(Errno::NotDir);
                }
                match r.serving_class {
                    devabi::DEV_CLASS_STREAM => {
                        // The claim: the registry's door, then the
                        // stream factory (sequential borrows — the
                        // planes bundle's own two halves).
                        let cap = self.planes.dev().claim(r.device_id)?;
                        self.open_claimed_stream(cap, r.device_id, flags)
                    }
                    // The volume/packet planes are srv-disk's and
                    // srv-net's own: the node stats, the byte plane
                    // refuses the honest word.
                    _ => Err(Errno::NoSys),
                }
            }
            [alias] => match *alias {
                "null" | "zero" | "urandom" | "console" | "tty" => {
                    if flags & O_DIRECTORY != 0 {
                        return Err(Errno::NotDir);
                    }
                    let file = match Well::named(alias) {
                        Some(well) => well.open(flags),
                        None => Tty::open(flags),
                    };
                    let fd = self.table.alloc(file)?;
                    Ok(fd as i32)
                }
                // A catalog name (`stream1`, a configured alias): the
                // NAME-selector claim of a stream instance.
                name => {
                    if flags & O_DIRECTORY != 0 {
                        return Err(Errno::NotDir);
                    }
                    let cap = self.planes.dev().claim_named(name)?;
                    let rdev = devabi::dev_name_hash(name.as_bytes());
                    self.open_claimed_stream(cap, rdev, flags)
                }
            },
            _ => Err(Errno::NoEnt),
        }
    }

    // -- PTYs (`crate::pty`) -----------------------------------------------

    /// `posix_openpt(3)`, `open("/dev/ptmx")`: a new PTY's master.
    pub fn posix_openpt(&mut self, flags: i32) -> Result<i32, Errno> {
        let core = crate::pty::PtyCore::create(&mut self.cx(false))?;
        let file = OpenFile::new(crate::pty::Master(core.clone()), crate::devfs::NODE_CHAR, flags & !O_CLOEXEC);
        let fd = match self.table.alloc(file) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = crate::file::FileOps::release(&crate::pty::Master(core.clone()), &mut self.cx(false));
                return Err(e);
            }
        };
        if flags & O_CLOEXEC != 0 {
            self.table.set_cloexec(fd, true)?;
        }
        self.ptys.insert(core.n, alloc::rc::Rc::downgrade(&core));
        Ok(fd as i32)
    }

    /// `open("/dev/pts/N")`: the slave of a PTY this process holds,
    /// unlocked (`unlockpt`).
    fn open_pts(&mut self, n: u64, flags: i32) -> Result<i32, Errno> {
        let core = self.ptys.get(&n).and_then(|w| w.upgrade()).ok_or(Errno::NoEnt)?;
        if !core.holds(false) {
            return Err(Errno::NoEnt);
        }
        if !core.unlocked() {
            return Err(Errno::Io);
        }
        core.opened(false);
        let file = OpenFile::new(crate::pty::Slave(core.clone()), crate::devfs::NODE_CHAR, flags & !O_CLOEXEC);
        let fd = match self.table.alloc(file) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = crate::file::FileOps::release(&crate::pty::Slave(core), &mut self.cx(false));
                return Err(e);
            }
        };
        if flags & O_CLOEXEC != 0 {
            self.table.set_cloexec(fd, true)?;
        }
        // POSIX: a session leader without a terminal that opens one gets
        // it (unless O_NOCTTY).
        if flags & O_NOCTTY == 0 {
            let _ = self.take_ctty(fd as i32, false);
        }
        Ok(fd as i32)
    }

    /// The PTY behind `fd`, and whether `fd` is its master.
    fn pty_of(&self, fd: i32) -> Result<(alloc::rc::Rc<crate::pty::PtyCore>, bool), Errno> {
        let d = self.table.get(fd as usize)?;
        d.ops.pty().map(|(c, m)| (c.clone(), m)).ok_or(Errno::NoTTY)
    }

    /// `grantpt(3)`: nothing to grant (the slave belongs to whoever
    /// holds the master).
    pub fn grantpt(&mut self, fd: i32) -> Result<(), Errno> {
        match self.pty_of(fd)? {
            (_, true) => Ok(()),
            _ => Err(Errno::InVal),
        }
    }

    /// `unlockpt(3)`.
    pub fn unlockpt(&mut self, fd: i32) -> Result<(), Errno> {
        match self.pty_of(fd)? {
            (core, true) => {
                core.unlock();
                Ok(())
            }
            _ => Err(Errno::InVal),
        }
    }

    /// `ptsname(3)`.
    pub fn ptsname(&mut self, fd: i32) -> Result<String, Errno> {
        match self.pty_of(fd)? {
            (core, true) => Ok(crate::pty::ptsname(core.n)),
            _ => Err(Errno::NoTTY),
        }
    }

    /// `TIOCSCTTY` (and an open of a slave without `O_NOCTTY`, and the
    /// birth): `fd`'s PTY becomes the controlling terminal of this
    /// process's session — if it is a session leader and no session has
    /// that PTY. A terminal its session already has is taken as it is.
    /// `quiet`: no error, the answer only.
    pub fn take_ctty(&mut self, fd: i32, quiet: bool) -> Result<(), Errno> {
        let (core, master) = self.pty_of(fd)?;
        if master {
            return Err(Errno::NoTTY);
        }
        let sid = self.getpgid(0, true)?;
        let (held, _) = core.job_words();
        if held == sid {
            self.ctty = Some(alloc::rc::Rc::downgrade(&core));
            return Ok(());
        }
        let me = self.planes.task().pid();
        if held != 0 || sid != me || self.ctty.as_ref().is_some_and(|w| w.upgrade().is_some()) {
            return if quiet { Ok(()) } else { Err(Errno::Perm) };
        }
        let group = self.getpgid(0, false)?;
        if !core.claim(sid, group) {
            return Err(Errno::Perm);
        }
        self.ctty = Some(alloc::rc::Rc::downgrade(&core));
        Ok(())
    }

    /// `TIOCSWINSZ`.
    pub fn ioctl_set_winsize(&mut self, fd: i32, ws: &Winsize) -> Result<(), Errno> {
        match self.pty_of(fd) {
            Ok((core, _)) => {
                core.set_winsize(&mut self.cx(false), ws.ws_col, ws.ws_row);
                Ok(())
            }
            Err(_) if self.is_tty_fd(fd) => Err(Errno::NoSys),
            Err(e) => Err(e),
        }
    }

    /// `TIOCGPTN`: the master's slave number.
    pub fn ioctl_ptn(&mut self, fd: i32) -> Result<u64, Errno> {
        match self.pty_of(fd)? {
            (core, true) => Ok(core.n),
            _ => Err(Errno::NoTTY),
        }
    }

    /// `TIOCSPTLCK` with 0: `unlockpt`.
    pub fn ioctl_ptlck(&mut self, fd: i32, lock: bool) -> Result<(), Errno> {
        if lock {
            return self.pty_of(fd).map(|_| ());
        }
        self.unlockpt(fd)
    }

    /// A claimed stream's fd: the session over the claimed cap, the
    /// character node's row.
    fn open_claimed_stream(&mut self, cap: u64, rdev: u64, flags: i32) -> Result<i32, Errno> {
        let session = self.planes.stream(cap)?;
        Ok(self.table.alloc(DevStream::open(session, rdev, flags))? as i32)
    }

    /// One directory of `/dev` or `/proc`.
    fn open_synth_dir(&mut self, abs: &str, flags: i32) -> Result<i32, Errno> {
        Ok(self.table.alloc(SynthDir::open(abs, flags))? as i32)
    }

    /// The /proc open: the router's other half.
    fn open_proc(&mut self, abs: &str, flags: i32) -> Result<i32, Errno> {
        if flags & O_CREAT != 0 {
            return Err(Errno::RoFs);
        }
        if ProcFs::dir(abs).is_some() {
            return self.open_synth_dir(abs, flags);
        }
        // Another process's `/proc/<pid>` is not here either.
        if !ProcFs::is_file(abs) {
            return Err(Errno::NoEnt);
        }
        if flags & (O_WRONLY | O_RDWR) != 0 {
            return Err(Errno::RoFs);
        }
        let file = ProcFile::open(abs, flags, &mut self.cx(false));
        Ok(self.table.alloc(file)? as i32)
    }

    // -- open ----------------------------------------------------------

    /// `open(2)`: resolve, follow the trailing symlink (unless
    /// `O_NOFOLLOW`), honor the `O_*` plane, hand back the descriptor.
    /// The router's half: `/dev` and `/proc` never reach the FS seam.
    /// The open-time `O_CLOEXEC` bit lands on the descriptor (POSIX's
    /// own word: the flag is the descriptor's, not the
    /// description's — the exec relay's filter reads it). The create
    /// mode is the POSIX default 0o666 (see [`open_mode`]).
    pub fn open(&mut self, path: &str, flags: i32) -> Result<i32, Errno> {
        self.open_mode(path, flags, 0o666)
    }

    /// `open(2)` with the create mode word: `mode` applies only when
    /// `O_CREAT` actually creates (POSIX's own rule — an existing
    /// file keeps its mode), narrowed by the process's umask —
    /// [`umask`](Self::umask)'s own word. The narrowing rides one
    /// SETATTR after the create; a v3-only server ignores the word
    /// honestly (the born 0o666 stands).
    pub fn open_mode(&mut self, path: &str, flags: i32, mode: u32) -> Result<i32, Errno> {
        let fd = self.open_routed(path, flags, mode)?;
        if flags & O_CLOEXEC != 0 {
            self.table.set_cloexec(fd as usize, true)?;
        }
        Ok(fd)
    }

    /// The router's own half (the wrapper above carries the CLOEXEC
    /// bit to the descriptor).
    fn open_routed(&mut self, path: &str, flags: i32, creat_mode: u32) -> Result<i32, Errno> {
        // With no descriptor to give, nothing is created or truncated.
        self.table.room()?;
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) {
            return self.open_dev(&resolved.abs, flags);
        }
        if Self::is_proc(&resolved.abs) {
            return self.open_proc(&resolved.abs, flags);
        }
        let (handle, mut st) = self.open_core(&resolved.abs, flags, 0, creat_mode)?;
        // O_NOFOLLOW on a symlink refuses ELOOP (open_core keeps the
        // symlink handle for lstat/readlink, never for open(2)).
        if st.kind == fs::FS_KIND_SYMLINK {
            let _ = self.vfs.close(handle);
            return Err(Errno::Loop);
        }
        // O_DIRECTORY: the followed node must be a dir.
        if flags & O_DIRECTORY != 0 && st.kind != fs::FS_KIND_DIR {
            let _ = self.vfs.close(handle);
            return Err(Errno::NotDir);
        }
        // O_TRUNC: files only, after the follow (POSIX's own order).
        if flags & O_TRUNC != 0 {
            if st.kind != fs::FS_KIND_FILE {
                let _ = self.vfs.close(handle);
                return Err(Errno::InVal);
            }
            if let Err(e) = self.vfs.truncate(handle, 0) {
                let _ = self.vfs.close(handle);
                return Err(e.errno());
            }
            st.size = 0;
        }
        let mut file = FsFile::open(handle, st.kind, st.size, flags);
        file.origin = Some(resolved.abs);
        Ok(self.table.alloc(file)? as i32)
    }

    /// The path `fd` was opened by (`fexecve`): `EBADF` when it is not
    /// open, `ENOENT` when it is no file of the file system.
    pub fn fd_origin(&self, fd: i32) -> Result<String, Errno> {
        let file = usize::try_from(fd).ok().and_then(|fd| self.table.slot(fd)).ok_or(Errno::BadF)?;
        file.origin.clone().ok_or(Errno::NoEnt)
    }

    /// The image path a launch names: a relative path with a `/` is
    /// taken from the working directory (a bare name stays a module
    /// name, as the boot pack spells them).
    fn image_path(&self, path: &str) -> Result<String, Errno> {
        if path.is_empty() {
            return Err(Errno::NoEnt);
        }
        if path.starts_with('/') || !path.contains('/') {
            return Ok(path.to_string());
        }
        Ok(path::resolve(path, &self.cwd)?.abs)
    }

    /// The open's core: absolute path in, `(handle, stat)` out — the
    /// trailing-symlink follow (bounded by [`SYMLOOP_MAX`] → `ELOOP`)
    /// and the `O_CREAT` fallback (create under the opened parent,
    /// `EEXIST` racing a concurrent creator back through the open).
    fn open_core(
        &mut self,
        abs: &str,
        flags: i32,
        hops: usize,
        creat_mode: u32,
    ) -> Result<(u64, NodeStat), Errno> {
        match self.vfs.open_abs(abs) {
            Ok((handle, st)) => {
                // The node EXISTS: `O_CREAT|O_EXCL` refuses right here
                // (POSIX's own verdict — the check fires on the
                // existing target, never on the create below).
                if flags & O_EXCL != 0 && flags & O_CREAT != 0 {
                    let _ = self.vfs.close(handle);
                    return Err(Errno::Exist);
                }
                // The server hands the FINAL component unfollowed
                // (its own boundary rule): the follow is ours — the
                // link's target resolves against the link's parent.
                if st.kind == fs::FS_KIND_SYMLINK && flags & O_NOFOLLOW == 0 {
                    if hops >= SYMLOOP_MAX {
                        let _ = self.vfs.close(handle);
                        return Err(Errno::Loop);
                    }
                    let target = match self.vfs.readlink(handle) {
                        Ok(t) => t,
                        Err(e) => {
                            let _ = self.vfs.close(handle);
                            return Err(e.errno());
                        }
                    };
                    let _ = self.vfs.close(handle);
                    let (parent, _) = path::split_parent(abs)?;
                    // A `..`-bearing body pops the PHYSICAL stack: the
                    // link's parent must be walked to its real word
                    // first (a lexical parent could hide links).
                    let base = if target.starts_with('/') {
                        "/".to_string()
                    } else if target.split('/').any(|c| c == "..") {
                        self.resolve_physical(&parent, "/", true)?.abs
                    } else {
                        parent
                    };
                    let resolved = self.resolve_from(&target, &base, false)?;
                    return self.open_core(&resolved.abs, flags, hops + 1, creat_mode);
                }
                Ok((handle, st))
            }
            Err(VfsError::Fs(fs::FS_E_NOT_FOUND)) if flags & O_CREAT != 0 => {
                // The EXCL word rides the create too: a lost race
                // (a concurrent creator won) stays `EEXIST` — the
                // reopen below is the plain-O_CREAT word only.
                self.create_path(abs, flags & O_EXCL != 0, creat_mode)
            }
            Err(e) => Err(e.errno()),
        }
    }

    /// The `O_CREAT` fallback: split the parent, open it as a dir,
    /// create the name, stat the born-open handle. `excl` — the
    /// `O_EXCL` word (a lost create race stays `EEXIST`); `mode` —
    /// the create's mode word, narrowed by the umask through one
    /// SETATTR (the v4 attribute plane; a v3-only server ignores
    /// the word — the born mode stands, POSIX never promised more).
    fn create_path(&mut self, abs: &str, excl: bool, mode: u32) -> Result<(u64, NodeStat), Errno> {
        let (parent, name) = path::split_parent(abs)?;
        // The parent follows symlinks itself (POSIX: only the FINAL
        // component defers the follow to O_NOFOLLOW).
        let (dir, _) = self.open_core(&parent, O_RDONLY | O_DIRECTORY, 0, 0)?;
        match self.vfs.create(dir, &name, fs::FS_KIND_FILE) {
            Ok(h) => {
                let _ = self.vfs.close(dir);
                // The mode word: POSIX's own rule — applied only at
                // creation, narrowed by the umask, the kind bits the
                // node's own (SETATTR's permission half).
                let narrowed = (mode as u64) & !(self.umask as u64) & 0o7777;
                let _ = self.vfs.set_attrs(h, Some(narrowed), None, None);
                let st = match self.vfs.stat(h) {
                    Ok(st) => st,
                    Err(e) => {
                        let _ = self.vfs.close(h);
                        return Err(e.errno());
                    }
                };
                Ok((h, st))
            }
            // A concurrent creator won the race: the plain-O_CREAT
            // word reopens (POSIX: open(O_CREAT) on an existing file
            // opens it); the O_EXCL word answers `EEXIST`.
            Err(VfsError::Fs(fs::FS_E_EXISTS)) => {
                let _ = self.vfs.close(dir);
                if excl {
                    Err(Errno::Exist)
                } else {
                    self.open_core(abs, O_RDONLY, 0, 0)
                }
            }
            Err(e) => {
                let _ = self.vfs.close(dir);
                Err(e.errno())
            }
        }
    }

    // -- the physical path resolution (B.1, 2026-12-12) -----------------

    /// The path resolution's POSIX half: the dispatcher every path
    /// entry rides. The lexical rule is exact whenever the path
    /// carries no `..` (the server follows intermediate links inside
    /// one step), and it owns the router's trees (`/dev`, `/proc`) and
    /// remote authorities outright; a `..` after a symlinked component
    /// needs the PHYSICAL walk — `..` must pop the directory the walk
    /// actually stands in, not the lexical spelling.
    fn resolve(&mut self, path: &str, follow_final: bool) -> Result<path::Resolved, Errno> {
        let cwd = self.cwd.clone();
        self.resolve_from(path, &cwd, follow_final)
    }

    /// [`resolve`](Self::resolve) against an explicit base (the
    /// trailing-symlink follow's own word: the link's parent).
    fn resolve_from(
        &mut self,
        path: &str,
        base: &str,
        follow_final: bool,
    ) -> Result<path::Resolved, Errno> {
        let lex = path::resolve(path, base)?;
        let dotdot = path.split('/').any(|c| c == "..");
        let first = lex.abs.split('/').find(|c| !c.is_empty()).unwrap_or("");
        if !dotdot || Self::is_dev(&lex.abs) || Self::is_proc(&lex.abs) || first.contains(':') {
            return Ok(lex);
        }
        self.resolve_physical(path, base, follow_final)
    }

    /// The component-by-component physical resolver: every step rides
    /// `vfs.walk`, intermediate symlinks follow their bodies (bounded
    /// by [`SYMLOOP_MAX`] → `ELOOP`), `..` pops the PHYSICAL stack.
    /// `follow_final` — the trailing symlink follows (chdir/realpath)
    /// or stays named (open/unlink/link's own rule; the caller's
    /// open-time follow owns it) and need not be there yet. A link INTO
    /// the router's trees or a remote authority falls back to the lexical
    /// rule for the whole remaining tail (those trees are the client's
    /// own, exact there).
    fn resolve_physical(
        &mut self,
        path: &str,
        base: &str,
        follow_final: bool,
    ) -> Result<path::Resolved, Errno> {
        if path.is_empty() {
            return Err(Errno::InVal);
        }
        if path.len() >= path::PATH_MAX || base.len() >= path::PATH_MAX {
            return Err(Errno::NameTooLong);
        }
        let absolute = path.starts_with('/');
        let anchor = if absolute { path } else { base };
        let double_slash = anchor.starts_with("//") && !anchor.starts_with("///");
        let mut stack: Vec<String> = if absolute {
            Vec::new()
        } else {
            base.split('/').filter(|c| !c.is_empty()).map(|c| c.to_string()).collect()
        };
        let mut work: Vec<String> =
            path.split('/').filter(|c| !c.is_empty()).map(|c| c.to_string()).collect();
        let joined = |stack: &Vec<String>| -> String {
            let mut s = if double_slash { String::from("/") } else { String::new() };
            for c in stack {
                s.push('/');
                s.push_str(c);
            }
            if stack.is_empty() {
                s.push('/');
            }
            s
        };
        let (mut dir, _) = self.open_core(&joined(&stack), O_RDONLY | O_DIRECTORY, 0, 0)?;
        let mut follows = 0usize;
        let mut i = 0usize;
        // A lexical-tail override (the link into the router's trees).
        let mut override_abs: Option<String> = None;
        let verdict: Result<(), Errno> = 'walk: loop {
            if i >= work.len() {
                break 'walk Ok(());
            }
            let comp = work[i].clone();
            let last = i == work.len() - 1;
            if comp == "." {
                i += 1;
                continue;
            }
            if comp == ".." {
                // A remote authority is the floor of its path (the
                // lexical rule's own guard).
                if stack.len() != 1 || !stack[0].contains(':') {
                    stack.pop();
                }
                let _ = self.vfs.close(dir);
                match self.open_core(&joined(&stack), O_RDONLY | O_DIRECTORY, 0, 0) {
                    Ok((h, _)) => dir = h,
                    Err(e) => break 'walk Err(e),
                }
                i += 1;
                continue;
            }
            if comp.len() > path::NAME_MAX {
                break 'walk Err(Errno::NameTooLong);
            }
            let (h, st) = match self.vfs.walk(dir, &comp) {
                Ok(v) => v,
                // A name to be: `mkdir ../new` asks for its place.
                Err(VfsError::Fs(fs::FS_E_NOT_FOUND)) if last && !follow_final => {
                    stack.push(comp);
                    break 'walk Ok(());
                }
                Err(e) => break 'walk Err(e.errno()),
            };
            if st.kind == fs::FS_KIND_SYMLINK && (!last || follow_final) {
                follows += 1;
                if follows > SYMLOOP_MAX {
                    let _ = self.vfs.close(h);
                    break 'walk Err(Errno::Loop);
                }
                let target = match self.vfs.readlink(h) {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = self.vfs.close(h);
                        break 'walk Err(e.errno());
                    }
                };
                let _ = self.vfs.close(h);
                let rest = work[i + 1..].join("/");
                let tail =
                    if rest.is_empty() { target.clone() } else { format!("{target}/{rest}") };
                let joined_tail = if target.starts_with('/') {
                    tail
                } else {
                    path::join(&joined(&stack), &tail)
                };
                if let Ok(lex) = path::resolve(&joined_tail, "/") {
                    let first = lex.abs.split('/').find(|c| !c.is_empty()).unwrap_or("");
                    if Self::is_dev(&lex.abs) || Self::is_proc(&lex.abs) || first.contains(':') {
                        override_abs = Some(lex.abs);
                        break 'walk Ok(());
                    }
                }
                let mut comps: Vec<String> = target
                    .split('/')
                    .filter(|c| !c.is_empty())
                    .map(|c| c.to_string())
                    .collect();
                if target.starts_with('/') {
                    let _ = self.vfs.close(dir);
                    stack.clear();
                    match self.open_core("/", O_RDONLY | O_DIRECTORY, 0, 0) {
                        Ok((h2, _)) => dir = h2,
                        Err(e) => break 'walk Err(e),
                    }
                }
                comps.extend(work[i + 1..].iter().cloned());
                work = comps;
                i = 0;
                continue;
            }
            if st.kind == fs::FS_KIND_DIR {
                let _ = self.vfs.close(dir);
                dir = h;
                stack.push(comp);
                i += 1;
                continue;
            }
            // A file (or the named final link): the walk ends here —
            // through a file there is no step.
            let _ = self.vfs.close(h);
            if !last {
                break 'walk Err(Errno::NotDir);
            }
            stack.push(comp);
            i += 1;
        };
        let _ = self.vfs.close(dir);
        verdict?;
        let abs = override_abs.unwrap_or_else(|| joined(&stack));
        if abs.len() >= path::PATH_MAX {
            return Err(Errno::NameTooLong);
        }
        Ok(path::Resolved { abs })
    }

    // -- close ----------------------------------------------------------

    /// `close(2)`: free the descriptor; the LAST one of a `dup`'d row
    /// retires the backend's own word too (the server handle, the
    /// claimed session, the pipe's standing, the socket lane). The
    /// console plane's close is a plain success (POSIX's own word
    /// for the stdio trio).
    pub fn close(&mut self, fd: i32) -> Result<(), Errno> {
        self.drop_locks_of(fd);
        // `None`: the console, or a `dup`'d sibling keeps the
        // description — the backend hears nothing.
        match self.table.free(fd as usize)? {
            Some(file) => file.ops.release(&mut self.cx(false)),
            None => Ok(()),
        }
    }

    // -- read/write -----------------------------------------------------

    /// [`Cx::poll_gate`] on the way into a call; `true` — a signal came
    /// due that interrupts the call (it is delivered at the call's
    /// border, [`blocking::deliver`]).
    fn poll_gate(&mut self) -> bool {
        let mut cx = self.cx(false);
        cx.poll_gate();
        cx.interrupted
    }

    /// The EINTR swap word: `EAGAIN` becomes `EINTR` when a catch
    /// handler ran at the poll point (POSIX's own word, honestly
    /// narrowed to the seam); every other refusal rides unchanged.
    fn eintr_word(&self, e: Errno, intr: bool) -> Errno {
        if intr && e == Errno::Again {
            Errno::Intr
        } else {
            e
        }
    }

    /// What an open file's operation sees of the process
    /// ([`crate::file`]).
    fn cx(&mut self, interrupted: bool) -> Cx<'_> {
        Cx {
            vfs: &mut self.vfs,
            planes: &mut self.planes,
            entropy: &mut self.entropy,
            devfs: &self.devfs,
            cmdline: &self.cmdline,
            environ: &self.environ,
            cwd: &self.cwd,
            table: &self.table,
            console: &mut self.console,
            editor: &mut self.editor,
            termios: &mut self.termios,
            signals: self.signals,
            alarm_at: &mut self.alarm_at,
            interrupted,
        }
    }

    /// `getrandom(2)`'s core ([`Cx::random`]).
    pub fn random_bytes(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
        self.cx(false).random(buf)
    }

    // -- waiting --------------------------------------------------------

    /// [`blocking::block`] for a caller that owns the state.
    pub fn block<T>(
        &mut self,
        until: Option<u64>,
        on_signal: OnSignal,
        op: impl FnMut(&mut Self, &mut Wakes) -> Result<T, Errno>,
    ) -> Result<Option<T>, Errno> {
        blocking::block(self, until, on_signal, op)
    }

    /// [`blocking::block_on`] for a caller that owns the state.
    pub fn block_on<T>(
        &mut self,
        fd: i32,
        op: impl FnMut(&mut Self) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        blocking::block_on(self, fd, op)
    }

    /// [`crate::file::FileOps::rings`] of `fd`.
    fn rings(&mut self, fd: i32) -> bool {
        let Ok(file) = self.table.get(fd as usize) else {
            return false;
        };
        file.ops.rings(&mut self.cx(false))
    }

    fn nonblocking(&self, fd: i32) -> bool {
        self.table.get(fd as usize).is_ok_and(|f| f.flags.get() & O_NONBLOCK != 0)
    }

    /// [`blocking::connect_wait`] for a caller that owns the state.
    pub fn connect_wait(&mut self, fd: i32, addr: &crate::netsock::SockaddrIn) -> Result<(), Errno> {
        blocking::connect_wait(self, fd, addr)
    }

    /// [`blocking::resolve4`] for a caller that owns the state.
    pub fn resolve4(&mut self, name: &str) -> Result<[u8; 4], Errno> {
        blocking::resolve4(self, name)
    }

    /// [`blocking::poll_wait`] for a caller that owns the state.
    pub fn poll_wait(&mut self, fds: &mut [PollFd], timeout: i32) -> Result<usize, Errno> {
        blocking::poll_wait(self, fds, timeout)
    }

    /// `read(2)` at the cursor; `0` is the end. Signals are delivered
    /// first: a caught one turns "nothing yet" into `EINTR`.
    pub fn read(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, Errno> {
        let intr = self.poll_gate();
        let d = self.table.get(fd as usize)?;
        if !d.readable {
            return Err(Errno::BadF);
        }
        self.cx(intr).with_description(&d, |cx| d.ops.read(&d, cx, buf))
    }

    /// `write(2)` at the cursor, or at the end with `O_APPEND`.
    pub fn write(&mut self, fd: i32, data: &[u8]) -> Result<usize, Errno> {
        let d = self.table.get(fd as usize)?;
        if !d.writable {
            return Err(Errno::BadF);
        }
        self.cx(false).with_description(&d, |cx| d.ops.write(&d, cx, data))
    }

    // -- lseek ----------------------------------------------------------

    /// `lseek(2)`: `SEEK_SET`/`SEEK_CUR`/`SEEK_END` against the row's
    /// own cursor (the `dup`'d row — both descriptors share it). The
    /// device/pipe/socket words refuse `ESPIPE` (musl's non-seekable
    /// word); the proc files seek their generated bytes.
    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> Result<u64, Errno> {
        let fd = fd as usize;
        let d = self.table.get(fd)?;
        if !d.ops.seekable() {
            return Err(Errno::SPipe);
        }
        self.cx(false).with_description(&d, |cx| {
            if d.kind == fs::FS_KIND_DIR {
                // A directory's position is its readdir cookie (a record's
                // `d_off`); `rewinddir` is 0.
                if whence != SEEK_SET || offset < 0 {
                    return Err(Errno::InVal);
                }
                d.cookie.set(offset as u64);
                return Ok(offset as u64);
            }
            let base = match whence {
                SEEK_SET => 0,
                SEEK_CUR => d.cursor.get() as i64,
                SEEK_END => d.ops.end(&d, cx)? as i64,
                _ => return Err(Errno::InVal),
            };
            let pos = base.checked_add(offset).ok_or(Errno::InVal)?;
            if pos < 0 {
                return Err(Errno::InVal);
            }
            d.cursor.set(pos as u64);
            Ok(pos as u64)
        })
    }

    /// Resize the file through its existing handle without moving its cursor.
    pub fn ftruncate(&mut self, fd: i32, len: i64) -> Result<(), Errno> {
        if len < 0 {
            return Err(Errno::InVal);
        }
        let fd = fd as usize;
        let d = self.table.get(fd)?;
        if let Some(m) = d.ops.memfd() {
            if !d.writable {
                return Err(Errno::InVal);
            }
            let id = m.id;
            let old = self.planes.task().memfd_size(id)?;
            if (len as u64) < old {
                crate::memfd::Memfd::new(id).zero(&mut self.cx(false), len as u64, old)?;
            }
            return self.planes.task().memfd_resize(id, len as u64);
        }
        let Some(handle) = d.ops.fs_handle().filter(|_| d.writable) else {
            return Err(Errno::InVal);
        };
        if d.kind != fs::FS_KIND_FILE {
            return Err(Errno::IsDir);
        }
        self.vfs.truncate(handle, len as u64).map_err(|e| e.errno())?;
        d.size.set(len as u64);
        Ok(())
    }

    /// `fsync(2)`: files and directories of srv-fs; a memfd is memory and
    /// has nothing to wait for; the rest cannot (`EINVAL`, as on Linux).
    /// Closing a file is not a fence: without this call the last seconds
    /// before a power cut may be lost.
    pub fn fsync(&mut self, fd: i32) -> Result<(), Errno> {
        let d = self.table.get(fd as usize)?;
        if d.ops.memfd().is_some() {
            return Ok(());
        }
        let handle = d.ops.fs_handle().ok_or(Errno::InVal)?;
        self.vfs.fsync(handle).map_err(|e| e.errno())
    }

    // -- dup ------------------------------------------------------------

    /// `dup(2)`: the lowest free descriptor sharing the row (the
    /// cursor, the append flag, the access mode — one description).
    /// The new descriptor's CLOEXEC flag is CLEAR (POSIX's own word:
    /// `dup` does not carry the flag; `F_DUPFD_CLOEXEC` is the one
    /// that sets it).
    pub fn dup(&mut self, fd: i32) -> Result<i32, Errno> {
        if fd < 0 {
            return Err(Errno::BadF);
        }
        Ok(self.table.dup(fd as usize)? as i32)
    }

    /// `dup2(2)`: `new` names `fd`'s row, the old target closing
    /// silently (even `new == fd`, a plain success). The new
    /// descriptor's CLOEXEC flag is clear — the same `dup` word (the
    /// `F_DUPFD_CLOEXEC` row sets it after the fact).
    pub fn dup2(&mut self, fd: i32, new: i32) -> Result<i32, Errno> {
        if fd < 0 || new < 0 {
            return Err(Errno::BadF);
        }
        // Into or out of a console slot alike: the table moves the
        // slot whole (`cmd > file` is `dup2(file, 1)`, `2>&1` is
        // `dup2(1, 2)`).
        if fd != new && self.fd_exists(fd) {
            self.drop_locks_of(new);
        }
        let retired = self.table.dup2(fd as usize, new as usize)?;
        if let Some(file) = retired {
            let _ = file.ops.release(&mut self.cx(false));
        }
        Ok(new)
    }

    // -- stat -----------------------------------------------------------

    /// `stat(2)`: the path's record (musl's x86-64 layout), routed —
    /// the synthetic trees answer their own rows. The trailing
    /// symlink is followed (POSIX's own stat word).
    pub fn stat(&mut self, path: &str, out: &mut Stat) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) {
            return self.stat_dev(&resolved.abs, out);
        }
        if Self::is_proc(&resolved.abs) {
            *out = match crate::synth::dir_stat(&resolved.abs, &self.devfs) {
                Some(dir) => dir,
                None => ProcFs::file_stat(&resolved.abs, &self.cx(false).facts())?,
            };
            return Ok(());
        }
        let (handle, node) = self.open_core(&resolved.abs, O_RDONLY, 0, 0)?;
        // The full v4 row when the server speaks the attribute plane
        // (one GETATTR for the whole metadata half); the v3 STAT row
        // otherwise — the version negotiation stat itself runs, never
        // a guess between them.
        let st = full_row(&mut self.vfs, handle, node);
        let _ = self.vfs.close(handle);
        *out = st;
        Ok(())
    }

    /// The /dev stat row (the synthetic device words).
    fn stat_dev(&mut self, abs: &str, out: &mut Stat) -> Result<(), Errno> {
        if let Some(dir) = crate::synth::dir_stat(abs, &self.devfs) {
            *out = dir;
            return Ok(());
        }
        let rest = abs.strip_prefix("/dev").unwrap_or("");
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        match segs.as_slice() {
            ["device", v, d, e] => {
                let Some(r) = self.devfs.find(v, d, e) else {
                    return Err(Errno::NoEnt);
                };
                let bits = if r.serving_class == devabi::DEV_CLASS_BLOCK {
                    S_IFBLK
                } else {
                    S_IFCHR
                };
                *out = Stat::from_synth(bits, r.device_id, r.device_id, 0);
                Ok(())
            }
            [alias] => match *alias {
                "console" | "tty" => {
                    *out = Tty::node();
                    Ok(())
                }
                name => {
                    *out = Well::named(name).ok_or(Errno::NoEnt)?.node();
                    Ok(())
                }
            },
            _ => Err(Errno::NoEnt),
        }
    }

    /// `fstat(2)`.
    pub fn fstat(&mut self, fd: i32, out: &mut Stat) -> Result<(), Errno> {
        let d = self.table.get(fd as usize)?;
        *out = d.ops.stat(&d, &mut self.cx(false))?;
        Ok(())
    }

    // -- mkdir/unlink/rmdir/rename ---------------------------------------

    /// `mkdir(2)`: create a dir under the opened parent, mode 0o777
    /// narrowed by the umask (see [`mkdir_mode`]). The
    /// synthetic trees refuse `EROFS` first (the router's own word —
    /// the read-only namespace's honest refusal).
    pub fn mkdir(&mut self, path: &str) -> Result<(), Errno> {
        self.mkdir_mode(path, 0o777)
    }

    /// `mkdir(2)` with the mode word: the dir is born 0o777 server-side,
    /// then one SETATTR narrows `mode & ~umask` (POSIX's own rule —
    /// the umask is the client's word, the server never sees it).
    pub fn mkdir_mode(&mut self, path: &str, mode: u32) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        self.mkdir_at(&resolved.abs, mode).map_err(|refused| {
            // What is there already is EEXIST, whatever else forbids it:
            // the root, a mounted volume, a directory of the system.
            // `mkdir -p` goes through them all.
            if self.lstat(&resolved.abs, &mut Stat::zeroed()).is_ok() { Errno::Exist } else { refused }
        })
    }

    fn mkdir_at(&mut self, abs: &str, mode: u32) -> Result<(), Errno> {
        if Self::is_dev(abs) || Self::is_proc(abs) {
            return Err(Errno::RoFs);
        }
        let (parent, name) = path::split_parent(abs)?;
        let (dir, _) = self.open_core(&parent, O_RDONLY | O_DIRECTORY, 0, 0)?;
        let r = self.vfs.create(dir, &name, fs::FS_KIND_DIR).map(|h| {
            // The mode word: applied at creation only, the umask's
            // own narrowing (a v3-only server ignores it — the born
            // 0o777 stands).
            let narrowed = (mode as u64) & !(self.umask as u64) & 0o7777;
            let _ = self.vfs.set_attrs(h, Some(narrowed), None, None);
            let _ = self.vfs.close(h);
        });
        let _ = self.vfs.close(dir);
        r.map_err(|e| e.errno())
    }

    /// The unlink/rmdir core: walk the FINAL component from the opened
    /// parent (the final never follows — a symlink unlinks itself,
    /// a dir rmdir's itself), hand the caller the node's verdict.
    fn node_of(&mut self, abs: &str) -> Result<(u64, u8), Errno> {
        let (parent, name) = path::split_parent(abs)?;
        let (dir, _) = self.open_core(&parent, O_RDONLY | O_DIRECTORY, 0, 0)?;
        let r = self.vfs.walk(dir, &name);
        let _ = self.vfs.close(dir);
        let (handle, st) = r.map_err(|e| e.errno())?;
        Ok((handle, st.kind))
    }

    /// `unlink(2)`: remove the final component's node — a file or a
    /// symlink (a dir refuses `EISDIR`, musl's own word). The payload
    /// survives every open handle (the server's unlink discipline).
    /// The synthetic trees refuse `EROFS`.
    pub fn unlink(&mut self, path: &str) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(Errno::RoFs);
        }
        let (handle, kind) = self.node_of(&resolved.abs)?;
        if kind == fs::FS_KIND_DIR {
            let _ = self.vfs.close(handle);
            return Err(Errno::IsDir);
        }
        // REMOVE clunks the handle itself (the server's own word).
        self.vfs.remove(handle).map_err(|e| e.errno())
    }

    /// `rmdir(2)`: remove an EMPTY dir (a non-dir refuses `ENOTDIR`,
    /// a full one `ENOTEMPTY`, the root `EINVAL` at the split). The
    /// synthetic trees refuse `EROFS`.
    pub fn rmdir(&mut self, path: &str) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(Errno::RoFs);
        }
        let (handle, kind) = self.node_of(&resolved.abs)?;
        if kind != fs::FS_KIND_DIR {
            let _ = self.vfs.close(handle);
            return Err(Errno::NotDir);
        }
        self.vfs.remove(handle).map_err(|e| e.errno())
    }

    /// `rename(2)`: move the final component (the parents are opened
    /// as dirs; the target may be replaced — the server's own row
    /// answers the POSIX corner cases). The synthetic trees refuse
    /// `EROFS` on either end.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        let old_resolved = self.resolve(old, false)?;
        let new_resolved = self.resolve(new, false)?;
        if Self::is_dev(&old_resolved.abs)
            || Self::is_proc(&old_resolved.abs)
            || Self::is_dev(&new_resolved.abs)
            || Self::is_proc(&new_resolved.abs)
        {
            return Err(Errno::RoFs);
        }
        let (old_parent, old_name) = path::split_parent(&old_resolved.abs)?;
        let (new_parent, new_name) = path::split_parent(&new_resolved.abs)?;
        let (old_dir, _) = self.open_core(&old_parent, O_RDONLY | O_DIRECTORY, 0, 0)?;
        let new_dir_r = self.open_core(&new_parent, O_RDONLY | O_DIRECTORY, 0, 0);
        let r = match new_dir_r {
            Ok((new_dir, _)) => {
                let r = self
                    .vfs
                    .rename(old_dir, &old_name, new_dir, &new_name)
                    .map_err(|e| e.errno());
                let _ = self.vfs.close(new_dir);
                r
            }
            Err(e) => Err(e),
        };
        let _ = self.vfs.close(old_dir);
        r
    }

    /// `link(2)` (2026-12-12): a hard link. The source's final
    /// component is named, not followed (Linux's own rule: a symlink
    /// links itself); a directory source refuses `EPERM` (the client's
    /// own check — the server's `FS_E_NOT_FILE` reads `EISDIR`), a
    /// cross-volume pair `EXDEV` (the server's `FS_E_XDEV`), a backing
    /// without links `ENOSYS`. The synthetic trees refuse `EROFS` on
    /// either end.
    pub fn link(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        let old_resolved = self.resolve(old, false)?;
        let new_resolved = self.resolve(new, false)?;
        if Self::is_dev(&old_resolved.abs)
            || Self::is_proc(&old_resolved.abs)
            || Self::is_dev(&new_resolved.abs)
            || Self::is_proc(&new_resolved.abs)
        {
            return Err(Errno::RoFs);
        }
        let (file, kind) = self.node_of(&old_resolved.abs)?;
        if kind == fs::FS_KIND_DIR {
            let _ = self.vfs.close(file);
            return Err(Errno::Perm);
        }
        let (parent, name) = path::split_parent(&new_resolved.abs)?;
        let dir_r = self.open_core(&parent, O_RDONLY | O_DIRECTORY, 0, 0);
        let r = match dir_r {
            Ok((dir, _)) => {
                let r = self.vfs.link(file, dir, &name).map_err(|e| e.errno());
                let _ = self.vfs.close(dir);
                r
            }
            Err(e) => Err(e),
        };
        let _ = self.vfs.close(file);
        r
    }

    /// `mount(2)`'s bind half (2026-12-12): the directory `source`
    /// binds over the existing directory `target` in the session's own
    /// namespace (the box model's per-session tree — the first mount
    /// copies it). The C shim speaks only `MS_BIND`; the synthetic
    /// trees refuse `EROFS` as targets.
    pub fn mount(&mut self, source: &str, target: &str) -> Result<(), Errno> {
        let src = self.resolve(source, false)?;
        let dst = self.resolve(target, true)?;
        if Self::is_dev(&dst.abs) || Self::is_proc(&dst.abs) {
            return Err(Errno::RoFs);
        }
        let (handle, st) = self.open_core(&src.abs, O_RDONLY | O_DIRECTORY, 0, 0)?;
        let r = if st.kind != fs::FS_KIND_DIR {
            Err(Errno::NotDir)
        } else {
            self.vfs.mount(handle, &dst.abs).map_err(|e| e.errno())
        };
        let _ = self.vfs.close(handle);
        r
    }

    /// `umount(2)`: undo a bind of this session (`ENOENT` for a binding
    /// it did not make, `EBUSY` while a handle lives through it).
    pub fn umount(&mut self, target: &str) -> Result<(), Errno> {
        let dst = self.resolve(target, false)?;
        self.vfs.umount(&dst.abs).map_err(|e| e.errno())
    }

    // -- v4: the attribute plane's POSIX row ----------------------------
    // chmod/chown/umask/utimensat/xattr — the whole metadata plane
    // POSIX.1-2017 names, over the seam's seven verbs. The synthetic
    // trees refuse the setters EROFS (the router's own word, the
    // read-only namespace's honest refusal) and answer the getters
    // their own empty words.

    /// The shared path half: open the node (the trailing link followed
    /// or named, per `follow`), one seam verb on the handle, close. The
    /// synthetic trees (`/dev`, `/proc`) never reach the seam — they
    /// answer `syn`, the verb's own word for them (the setters `EROFS`,
    /// the getters `ENODATA`).
    fn attr_on_node_syn<R>(
        &mut self,
        path: &str,
        follow: bool,
        syn: Errno,
        f: impl FnOnce(&mut V, u64) -> Result<R, VfsError>,
    ) -> Result<R, Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(syn);
        }
        let flags = if follow { O_RDONLY } else { O_RDONLY | O_NOFOLLOW };
        let (handle, _) = self.open_core(&resolved.abs, flags, 0, 0)?;
        let r = f(&mut self.vfs, handle);
        let _ = self.vfs.close(handle);
        r.map_err(|e| e.errno())
    }

    /// POSIX's close rule for record locks: closing any descriptor of a
    /// file drops every lock the process holds on it (even when a dup
    /// keeps the description). Only once the process took a lock.
    fn drop_locks_of(&mut self, fd: i32) {
        if !self.locks_used || fd < 0 {
            return;
        }
        let Some(handle) = self.table.get(fd as usize).ok().and_then(|d| d.ops.fs_handle()) else { return };
        let rec = fs::LockRec { cmd: fs::FS_LOCK_UNLOCK_ALL, kind: fs::FS_LOCK_UNLOCK, ..Default::default() };
        // The answer counts what the process still holds anywhere: none,
        // and later closes need not ask (a new lock sets the word again).
        if let Ok(left) = self.vfs.lock(handle, &rec) {
            if left.pid == 0 {
                self.locks_used = false;
            }
        }
    }

    /// `fcntl(F_GETLK | F_SETLK)`: the advisory record lock words
    /// (`F_SETLKW` is [`blocking::setlkw`]). The range is the client's
    /// to resolve: `SEEK_CUR` is the descriptor's cursor, `SEEK_END` the
    /// file's size; a zero length runs to the end of any size, a
    /// negative one ends before `l_start`.
    pub fn fcntl_lock(&mut self, fd: i32, cmd: i32, fl: &mut Flock) -> Result<(), Errno> {
        if fd < 0 {
            return Err(Errno::BadF);
        }
        let d = self.table.get(fd as usize)?;
        let handle = d.ops.fs_handle().ok_or(Errno::InVal)?;
        let (readable, writable) = (d.readable, d.writable);
        let kind = match fl.l_type {
            F_RDLCK => fs::FS_LOCK_SHARED,
            F_WRLCK => fs::FS_LOCK_EXCLUSIVE,
            F_UNLCK if cmd == F_SETLK => fs::FS_LOCK_UNLOCK,
            _ => return Err(Errno::InVal),
        };
        if cmd == F_SETLK && ((kind == fs::FS_LOCK_SHARED && !readable) || (kind == fs::FS_LOCK_EXCLUSIVE && !writable)) {
            return Err(Errno::BadF);
        }
        let base: i64 = match fl.l_whence as i32 {
            SEEK_SET => 0,
            SEEK_CUR => self.lseek(fd, 0, SEEK_CUR)? as i64,
            SEEK_END => {
                let mut st = crate::stat::Stat::from_synth(0, 0, 0, 0);
                self.fstat(fd, &mut st)?;
                st.st_size
            }
            _ => return Err(Errno::InVal),
        };
        let (start, end) = lock_range(base, fl.l_start, fl.l_len)?;
        let pid = self.planes.task().pid();
        let cmd_word = if cmd == F_GETLK { fs::FS_LOCK_GET } else { fs::FS_LOCK_SET };
        let rec = fs::LockRec { cmd: cmd_word, kind, owner_kind: fs::FS_LOCK_OWNER_SESSION, start, end, pid };
        if cmd_word == fs::FS_LOCK_SET && kind != fs::FS_LOCK_UNLOCK {
            self.locks_used = true;
        }
        let out = self.vfs.lock(handle, &rec).map_err(|e| e.errno())?;
        if cmd == F_GETLK {
            if out.kind == fs::FS_LOCK_UNLOCK {
                fl.l_type = F_UNLCK;
            } else {
                fl.l_type = if out.kind == fs::FS_LOCK_EXCLUSIVE { F_WRLCK } else { F_RDLCK };
                fl.l_whence = SEEK_SET as i16;
                fl.l_start = out.start as i64;
                fl.l_len = if out.end == u64::MAX { 0 } else { (out.end - out.start + 1) as i64 };
                fl.l_pid = out.pid as i32;
            }
        }
        Ok(())
    }

    /// The server's handle behind `fd` (`ENOSYS`: only srv-fs's files
    /// have attributes to set).
    fn fs_handle_of(&mut self, fd: i32) -> Result<u64, Errno> {
        self.table.get(fd as usize)?.ops.fs_handle().ok_or(Errno::NoSys)
    }

    /// `umask(2)`: set the mask, answer the old one. The mask is the
    /// process's own word — applied at every create (see
    /// [`open_mode`](Self::open_mode) and
    /// [`mkdir_mode`](Self::mkdir_mode)), never conveyed to the server.
    pub fn umask(&mut self, mask: u32) -> u32 {
        let old = self.umask;
        self.umask = mask & 0o7777;
        old
    }

    /// The current umask word (the C world's `mode_t` read).
    pub fn umask_of(&self) -> u32 {
        self.umask
    }

    /// `chmod(2)`: set the permission half of the mode word (the kind
    /// half is the node's own). The trailing link is followed.
    pub fn chmod(&mut self, path: &str, mode: u32) -> Result<(), Errno> {
        self.fchmodat(path, mode, 0)
    }

    /// `lchmod`'s own half (the BSD row POSIX.1-2017 dropped; the
    /// name-the-link word still serves): the trailing link itself.
    pub fn lchmod(&mut self, path: &str, mode: u32) -> Result<(), Errno> {
        self.fchmodat(path, mode, AT_SYMLINK_NOFOLLOW)
    }

    /// `fchmod(2)`: the descriptor's own node.
    pub fn fchmod(&mut self, fd: i32, mode: u32) -> Result<(), Errno> {
        let handle = self.fs_handle_of(fd)?;
        self.set_mode(handle, mode)
    }

    /// A file system without modes takes one that says what is so already:
    /// whether the owner reads and writes. The rest means nothing there.
    fn set_mode(&mut self, handle: u64, mode: u32) -> Result<(), Errno> {
        self.vfs.set_attrs(handle, Some(u64::from(mode) & 0o7777), None, None).or_else(|error| {
            match self.vfs.attrs(handle) {
                Ok(row) if error.errno() == Errno::RoFs && (row.mode as u32 ^ mode) & 0o600 == 0 => Ok(()),
                _ => Err(error.errno()),
            }
        })
    }

    /// `fchmodat(2)`: the path relative to the CWD (the fd-argument
    /// form accepts `AT_FDCWD` — the CWD is the resolution's own
    /// world; an fd argument resolves against its dir, a row the
    /// openat plane carries). `flag`'s one defined bit:
    /// `AT_SYMLINK_NOFOLLOW`.
    pub fn fchmodat(&mut self, path: &str, mode: u32, flag: i32) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(Errno::RoFs);
        }
        let follow = flag & AT_SYMLINK_NOFOLLOW == 0;
        let flags = if follow { O_RDONLY } else { O_RDONLY | O_NOFOLLOW };
        let (handle, _) = self.open_core(&resolved.abs, flags, 0, 0)?;
        let r = self.set_mode(handle, mode);
        let _ = self.vfs.close(handle);
        r
    }

    /// `chown(2)`: set the owner pair (each `-1` — unchanged, POSIX's
    /// own word). The trailing link is followed.
    pub fn chown(&mut self, path: &str, uid: i32, gid: i32) -> Result<(), Errno> {
        self.fchownat(path, uid, gid, 0)
    }

    /// `lchown(2)`: the link itself.
    pub fn lchown(&mut self, path: &str, uid: i32, gid: i32) -> Result<(), Errno> {
        self.fchownat(path, uid, gid, AT_SYMLINK_NOFOLLOW)
    }

    /// `fchown(2)`: the descriptor's own node.
    pub fn fchown(&mut self, fd: i32, uid: i32, gid: i32) -> Result<(), Errno> {
        let handle = self.fs_handle_of(fd)?;
        let (u, g) = owner_pair(uid, gid);
        self.vfs.set_attrs(handle, None, u, g).map_err(|e| e.errno())
    }

    /// `fchownat(2)`: the owner pair on the named node (`AT_FDCWD` is
    /// the CWD's own world; the fd-argument form rides the openat
    /// plane's row). `flag`'s one defined bit: `AT_SYMLINK_NOFOLLOW`.
    pub fn fchownat(&mut self, path: &str, uid: i32, gid: i32, flag: i32) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(Errno::RoFs);
        }
        let follow = flag & AT_SYMLINK_NOFOLLOW == 0;
        let flags = if follow { O_RDONLY } else { O_RDONLY | O_NOFOLLOW };
        let (handle, _) = self.open_core(&resolved.abs, flags, 0, 0)?;
        let (u, g) = owner_pair(uid, gid);
        let r = self.vfs.set_attrs(handle, None, u, g);
        let _ = self.vfs.close(handle);
        r.map_err(|e| e.errno())
    }

    /// `utimensat(2)`: set the access and modification times — `times`
    /// is the `[(tv_sec, tv_nsec); 2]` row (atime, mtime); `None` is
    /// the NULL-times word (both stamp the current clock); each field's
    /// `UTIME_NOW`/`UTIME_OMIT` carries its own POSIX rule.
    /// `AT_SYMLINK_NOFOLLOW` names the link itself.
    pub fn utimensat(
        &mut self,
        path: &str,
        times: Option<[(i64, i64); 2]>,
        flag: i32,
    ) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(Errno::RoFs);
        }
        let follow = flag & AT_SYMLINK_NOFOLLOW == 0;
        let flags = if follow { O_RDONLY } else { O_RDONLY | O_NOFOLLOW };
        let pair = self.times_pair(times)?;
        let (handle, _) = self.open_core(&resolved.abs, flags, 0, 0)?;
        let r = self.vfs.set_times(handle, pair.0, pair.1);
        let _ = self.vfs.close(handle);
        r.map_err(|e| e.errno())
    }

    /// `futimens(2)`: the descriptor's own node.
    pub fn futimens(&mut self, fd: i32, times: Option<[(i64, i64); 2]>) -> Result<(), Errno> {
        let pair = self.times_pair(times)?;
        let handle = self.fs_handle_of(fd)?;
        self.vfs.set_times(handle, pair.0, pair.1).map_err(|e| e.errno())
    }

    /// The times row onto the seam's pair: `None` — both fields the
    /// current clock; `UTIME_NOW` — that field the clock's own word;
    /// `UTIME_OMIT` — that field untouched.
    fn times_pair(
        &mut self,
        times: Option<[(i64, i64); 2]>,
    ) -> Result<(Option<(u64, u64)>, Option<(u64, u64)>), Errno> {
        let now = self
            .planes
            .clock()
            .realtime_ns()
            .or_else(|_| self.planes.clock().now_ns())
            .unwrap_or(0);
        let now_pair = (now / 1_000_000_000, now % 1_000_000_000);
        let field = |t: (i64, i64)| -> Result<Option<(u64, u64)>, Errno> {
            let (sec, nsec) = (t.0 as i128, t.1 as i128);
            // The sentinels: the musl words, the clock's own stamps.
            if nsec == UTIME_OMIT as i128 {
                return Ok(None);
            }
            if nsec == UTIME_NOW as i128 {
                return Ok(Some(now_pair));
            }
            if !(0..1_000_000_000).contains(&nsec) {
                return Err(Errno::InVal);
            }
            Ok(Some((sec.max(0) as u64, nsec as u64)))
        };
        match times {
            None => Ok((Some(now_pair), Some(now_pair))),
            Some([a, m]) => Ok((field(a)?, field(m)?)),
        }
    }

    /// `setxattr(2)`: set the named attribute (flags 0
    /// create-or-replace, [`XATTR_CREATE`](crate::stat::XATTR_CREATE)
    /// 1, [`XATTR_REPLACE`](crate::stat::XATTR_REPLACE) 2). The
    /// trailing link is followed.
    pub fn setxattr(
        &mut self,
        path: &str,
        name: &str,
        value: &[u8],
        flags: i32,
    ) -> Result<(), Errno> {
        self.attr_on_node_syn(path, true, Errno::RoFs, |v, h| {
            v.xattr_set(h, name, value, flags as u64)
        })
    }

    /// `lsetxattr(2)`: the link itself.
    pub fn lsetxattr(
        &mut self,
        path: &str,
        name: &str,
        value: &[u8],
        flags: i32,
    ) -> Result<(), Errno> {
        self.attr_on_node_syn(path, false, Errno::RoFs, |v, h| {
            v.xattr_set(h, name, value, flags as u64)
        })
    }

    /// `fsetxattr(2)`: the descriptor's own node.
    pub fn fsetxattr(
        &mut self,
        fd: i32,
        name: &str,
        value: &[u8],
        flags: i32,
    ) -> Result<(), Errno> {
        let handle = self.fs_handle_of(fd)?;
        self.vfs
            .xattr_set(handle, name, value, flags as u64)
            .map_err(|e| e.errno())
    }

    /// `getxattr(2)`: the named attribute's value (missing —
    /// `ENODATA`). The trailing link is followed.
    pub fn getxattr(&mut self, path: &str, name: &str) -> Result<Vec<u8>, Errno> {
        self.attr_on_node_syn(path, true, Errno::NoData, |v, h| v.xattr_get(h, name))
    }

    /// `lgetxattr(2)`: the link itself.
    pub fn lgetxattr(&mut self, path: &str, name: &str) -> Result<Vec<u8>, Errno> {
        self.attr_on_node_syn(path, false, Errno::NoData, |v, h| v.xattr_get(h, name))
    }

    /// `fgetxattr(2)`: the descriptor's own node.
    pub fn fgetxattr(&mut self, fd: i32, name: &str) -> Result<Vec<u8>, Errno> {
        let handle = self.fs_handle_of(fd)?;
        self.vfs.xattr_get(handle, name).map_err(|e| e.errno())
    }

    /// `listxattr(2)`: the node's attribute names (the backing's sorted
    /// row; the synthetic trees' own answer — the empty list, the
    /// getter's word for a tree that carries none).
    pub fn listxattr(&mut self, path: &str) -> Result<Vec<String>, Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Ok(Vec::new());
        }
        self.attr_on_node_syn(path, true, Errno::RoFs, |v, h| v.xattr_list(h))
    }

    /// `llistxattr(2)`: the link itself.
    pub fn llistxattr(&mut self, path: &str) -> Result<Vec<String>, Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Ok(Vec::new());
        }
        self.attr_on_node_syn(path, false, Errno::RoFs, |v, h| v.xattr_list(h))
    }

    /// `flistxattr(2)`: the descriptor's own node.
    pub fn flistxattr(&mut self, fd: i32) -> Result<Vec<String>, Errno> {
        let handle = self.fs_handle_of(fd)?;
        self.vfs.xattr_list(handle).map_err(|e| e.errno())
    }

    /// `removexattr(2)`: remove the named attribute (missing —
    /// `ENODATA`). The trailing link is followed.
    pub fn removexattr(&mut self, path: &str, name: &str) -> Result<(), Errno> {
        self.attr_on_node_syn(path, true, Errno::RoFs, |v, h| v.xattr_remove(h, name))
    }

    /// `lremovexattr(2)`: the link itself.
    pub fn lremovexattr(&mut self, path: &str, name: &str) -> Result<(), Errno> {
        self.attr_on_node_syn(path, false, Errno::RoFs, |v, h| v.xattr_remove(h, name))
    }

    /// `fremovexattr(2)`: the descriptor's own node.
    pub fn fremovexattr(&mut self, fd: i32, name: &str) -> Result<(), Errno> {
        let handle = self.fs_handle_of(fd)?;
        self.vfs.xattr_remove(handle, name).map_err(|e| e.errno())
    }

    // -- readdir ----------------------------------------------------------

    /// `getdents(2)`-shaped: one batch of packed
    /// [`crate::stat::Dirent`] records into `buf` from the row's own
    /// cookie on. `Ok(0)` = the end (POSIX getdents' own word).
    pub fn getdents(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, Errno> {
        let fd = fd as usize;
        let d = self.table.get(fd)?;
        if d.kind != fs::FS_KIND_DIR {
            return Err(Errno::NotDir);
        }
        self.cx(false).with_description(&d, |cx| {
            // A spent listing answers 0 (the resume cookie IS the end
            // word — re-asking would re-serve the head, an endless loop).
            if d.cookie.get() == READDIR_END {
                return Ok(0);
            }
            let (entries, next) = d.ops.readdir(&d, cx)?;
            let mut pos = 0;
            let mut packed = 0;
            for e in &entries {
                match pack_dirent(buf, pos, dirent_ino(e), e.cookie, e.kind, e.name.as_bytes()) {
                    Some(total) => {
                        pos += total;
                        packed += 1;
                    }
                    // A buffer too small for even one record: POSIX's
                    // getdents EINVAL (the caller retries with a bigger
                    // one — one record is the floor).
                    None if pos == 0 => return Err(Errno::InVal),
                    None => break,
                }
            }
            // The resume point: the LAST packed entry's own cookie (the
            // next readdir resumes right after it — an unpacked entry is
            // NOT skipped); the whole page packed resumes at the server's
            // own next word.
            d.cookie.set(if packed == entries.len() { next } else { entries[packed - 1].cookie });
            Ok(pos)
        })
    }

    /// `lstat(2)`: the path's record WITHOUT following the trailing
    /// symlink (the link itself is the record — `S_IFLNK`).
    pub fn lstat(&mut self, path: &str, out: &mut Stat) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            // No symlinks in the synthetic trees: lstat = stat.
            return self.stat(path, out);
        }
        let (handle, st) = self.open_core(&resolved.abs, O_RDONLY | O_NOFOLLOW, 0, 0)?;
        // The 2026-12-06 fix: the link's own row rides the same
        // full v4 word stat uses — the old `Stat::from_node` answered
        // a CONSTANT mode (kind | 0o777) and uid/gid 0, so chmod/
        // lchown on the link itself never showed (the lstat row was
        // born stale).
        *out = full_row(&mut self.vfs, handle, st);
        let _ = self.vfs.close(handle);
        Ok(())
    }

    /// `symlink(2)`: create a link at `path` naming `target` (the
    /// intuitive order — the C shim spells the POSIX order itself).
    /// The synthetic trees refuse `EROFS`.
    pub fn symlink(&mut self, path: &str, target: &str) -> Result<(), Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(Errno::RoFs);
        }
        let (parent, name) = path::split_parent(&resolved.abs)?;
        let (dir, _) = self.open_core(&parent, O_RDONLY | O_DIRECTORY, 0, 0)?;
        let r = self.vfs.symlink(dir, &name, target).map(|h| {
            let _ = self.vfs.close(h);
        });
        let _ = self.vfs.close(dir);
        r.map_err(|e| e.errno())
    }

    // -- chdir/getcwd -----------------------------------------------------

    /// `chdir(2)`: open the dir (the trailing symlink followed), set
    /// the CWD to the PHYSICAL word — a later `..` from it pops the
    /// real stack, never a symlink's lexical spelling (B.1). The
    /// synthetic dirs are dirs — the router's trees are walkable,
    /// `cd /dev` is a word.
    pub fn chdir(&mut self, path: &str) -> Result<(), Errno> {
        let lex = path::resolve(path, &self.cwd)?;
        if Self::is_dev(&lex.abs) || Self::is_proc(&lex.abs) {
            let mut st = Stat::zeroed();
            self.stat(&lex.abs, &mut st)?;
            if st.st_mode & S_IFMT != S_IFDIR {
                return Err(Errno::NotDir);
            }
            self.cwd = lex.abs;
            return Ok(());
        }
        let cwd = self.cwd.clone();
        let resolved = self.resolve_physical(path, &cwd, true)?;
        let (handle, st) = self.open_core(&resolved.abs, O_RDONLY | O_DIRECTORY, 0, 0)?;
        let _ = self.vfs.close(handle);
        if st.kind != fs::FS_KIND_DIR {
            return Err(Errno::NotDir);
        }
        self.cwd = resolved.abs;
        Ok(())
    }

    /// `getcwd(2)`: the CWD into `buf` (NUL-terminated); `Err(ERANGE)`
    /// when the buffer cannot hold it (musl's own word).
    pub fn getcwd(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.len() < self.cwd.len() + 1 {
            return Err(Errno::Range);
        }
        buf[..self.cwd.len()].copy_from_slice(self.cwd.as_bytes());
        buf[self.cwd.len()] = 0;
        Ok(self.cwd.len())
    }

    // -- readlink ---------------------------------------------------------

    /// `readlink(2)`: the link's target, truncated to the buffer
    /// (POSIX's own word — the return is the copied count, never
    /// NUL-terminated). A non-link path refuses `EINVAL`.
    pub fn readlink(&mut self, path: &str, buf: &mut [u8]) -> Result<usize, Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(Errno::InVal);
        }
        // The final component does NOT follow (O_NOFOLLOW's own
        // word — the link itself is the target).
        let (handle, st) = self.open_core(&resolved.abs, O_RDONLY | O_NOFOLLOW, 0, 0)?;
        if st.kind != fs::FS_KIND_SYMLINK {
            let _ = self.vfs.close(handle);
            return Err(Errno::InVal);
        }
        let target = self.vfs.readlink(handle).map_err(|e| e.errno())?;
        let _ = self.vfs.close(handle);
        let n = target.len().min(buf.len());
        buf[..n].copy_from_slice(&target.as_bytes()[..n]);
        Ok(n)
    }

    // -- the new planes ----------------------------------------------------

    /// `pipe(2)`: `(read_fd, write_fd)` — the ring's own pair (the
    /// pipe module's words: EAGAIN/EPIPE/EOF the discipline).
    pub fn pipe(&mut self) -> Result<(i32, i32), Errno> {
        let (r, w) = crate::pipe::pipe(self.next_row_id());
        let rf = self.table.alloc(OpenFile::new(r, fs::FS_KIND_FILE, O_RDONLY))? as i32;
        let wf = match self.table.alloc(OpenFile::new(w, fs::FS_KIND_FILE, O_WRONLY)) {
            Ok(fd) => fd as i32,
            Err(e) => {
                let _ = self.close(rf);
                return Err(e);
            }
        };
        Ok((rf, wf))
    }

    /// `socketpair(2)`: `AF_UNIX`, `SOCK_STREAM` only
    /// ([`crate::sockpair`]); `SOCK_NONBLOCK`/`SOCK_CLOEXEC` apply to
    /// both ends.
    pub fn socketpair(&mut self, domain: i32, ty: i32, proto: i32) -> Result<(i32, i32), Errno> {
        use crate::netsock::{AF_UNIX, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM};
        if domain != AF_UNIX {
            return Err(Errno::AfNoSup);
        }
        if ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != SOCK_STREAM || proto != 0 {
            return Err(Errno::ProtoNoSup);
        }
        let nonblock = if ty & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 };
        let (a, b) = crate::sockpair::pair(self.next_row_id());
        let fa = self.table.alloc(OpenFile::new(a, fs::FS_KIND_FILE, O_RDWR | nonblock))?;
        let fb = match self.table.alloc(OpenFile::new(b, fs::FS_KIND_FILE, O_RDWR | nonblock)) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = self.close(fa as i32);
                return Err(e);
            }
        };
        let cloexec = ty & SOCK_CLOEXEC != 0;
        self.table.set_cloexec(fa, cloexec)?;
        self.table.set_cloexec(fb, cloexec)?;
        Ok((fa as i32, fb as i32))
    }

    /// `socket(2)`: IPv4, UDP or TCP ([`Socket`]).
    pub fn socket(&mut self, domain: i32, ty: i32, _proto: i32) -> Result<i32, Errno> {
        use crate::netsock::{AF_INET, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM};
        if domain != AF_INET {
            return Err(Errno::AfNoSup);
        }
        let stream = match ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC) {
            SOCK_STREAM => true,
            SOCK_DGRAM => false,
            _ => return Err(Errno::NoSys),
        };
        let nonblock = if ty & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 };
        let socket = Socket::new(self.next_row_id(), self.port_salt, stream);
        let fd = self.table.alloc(OpenFile::new(socket, fs::FS_KIND_FILE, O_RDWR | nonblock))?;
        self.table.set_cloexec(fd, ty & SOCK_CLOEXEC != 0)?;
        Ok(fd as i32)
    }

    /// Runs `call` on the socket behind `fd`.
    fn on_socket<R>(&self, fd: i32, call: impl FnOnce(&Socket) -> R) -> Result<R, Errno> {
        let file = self.table.get(fd as usize)?;
        file.ops.socket().map(call).ok_or(Errno::NotSock)
    }

    /// Runs `call` on the socket behind `fd` and the network (`EIO`: the
    /// process was not granted one).
    fn on_net<R>(
        &mut self,
        fd: i32,
        call: impl FnOnce(&Socket, &mut dyn crate::netsock::NetPlane) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        let file = self.table.get(fd as usize)?;
        let socket = file.ops.socket().ok_or(Errno::NotSock)?;
        call(socket, self.planes.net().ok_or(Errno::Io)?)
    }

    /// Whether `fd` is a TCP socket: the C `connect` waits only for one.
    pub fn sock_is_stream(&self, fd: i32) -> Result<bool, Errno> {
        self.on_socket(fd, Socket::is_stream)
    }

    /// `shutdown(2)` ([`Socket::shutdown`]).
    pub fn shutdown(&mut self, fd: i32, how: i32) -> Result<(), Errno> {
        let file = self.table.get(fd as usize)?;
        if let Some(end) = file.ops.sock_pair() {
            return end.shutdown(how, &mut self.cx(false));
        }
        self.on_socket(fd, |s| s.shutdown(how))?
    }

    /// `getsockopt(SO_ERROR)`: takes the pending error.
    pub fn sock_error(&mut self, fd: i32) -> Result<i32, Errno> {
        let file = self.table.get(fd as usize)?;
        let socket = file.ops.socket().ok_or(Errno::NotSock)?;
        Ok(socket.take_error(self.planes.net()))
    }

    /// Starts an A lookup over the network service.
    pub fn dns_start(&mut self, name: &str) -> Result<u64, Errno> {
        self.planes.net().ok_or(Errno::Io)?.dns_start(name)
    }

    /// The lookup's answer (`EAGAIN` while pending).
    pub fn dns_poll(&mut self, query: u64) -> Result<[u8; 4], Errno> {
        self.planes.net().ok_or(Errno::Io)?.dns_poll(query)
    }

    /// Shifts this process's ephemeral ports.
    pub fn salt_ports(&mut self, salt: u64) {
        self.port_salt = salt;
    }

    /// `connect(2)`. TCP only begins the handshake: ask
    /// [`Posix::stream_connect_pending`] until it is over.
    pub fn connect(&mut self, fd: i32, addr: &crate::netsock::SockaddrIn) -> Result<(), Errno> {
        self.on_net(fd, |s, net| s.connect(addr.octets(), addr.port(), net))
    }

    /// How a TCP `connect` goes: `true` — connected, `false` — still
    /// under way, `ECONNREFUSED` — failed, `EINTR` — still under way and
    /// a signal handler ran.
    pub fn stream_connect_pending(&mut self, fd: i32) -> Result<bool, Errno> {
        let intr = self.poll_gate();
        match self.on_net(fd, |s, net| s.connected(net)) {
            Ok(false) if intr => Err(Errno::Intr),
            r => r,
        }
    }

    /// `listen(2)`: TCP only. The backlog is srv-net's own.
    pub fn listen(&mut self, fd: i32) -> Result<(), Errno> {
        self.on_net(fd, |s, net| s.listen(net))
    }

    /// `accept(2)`: `EAGAIN` while no connection waits.
    pub fn accept(&mut self, fd: i32, addr: Option<&mut crate::netsock::SockaddrIn>) -> Result<i32, Errno> {
        let intr = self.poll_gate();
        let id = self.next_row_id();
        // No descriptor for it: the connection stays in the queue.
        self.on_socket(fd, |_| ())?;
        self.table.room()?;
        let socket = self.on_net(fd, |s, net| s.accept(id, net)).map_err(|e| self.eintr_word(e, intr))?;
        if let (Some(out), Some((ip, port))) = (addr, socket.peer()) {
            *out = crate::netsock::SockaddrIn::new(ip, port);
        }
        Ok(self.table.alloc(OpenFile::new(socket, fs::FS_KIND_FILE, O_RDWR))? as i32)
    }

    /// `getpeername(2)`; `None` — not connected.
    pub fn getpeername(&self, fd: i32) -> Result<Option<([u8; 4], u16)>, Errno> {
        self.on_socket(fd, Socket::peer)
    }

    /// `getsockname(2)`: the local port, 0 before there is one.
    pub fn getsockname(&self, fd: i32) -> Result<u16, Errno> {
        self.on_socket(fd, Socket::port)
    }

    /// `bind(2)`: the port; the address is always this machine's.
    pub fn bind(&mut self, fd: i32, addr: &crate::netsock::SockaddrIn) -> Result<(), Errno> {
        self.on_net(fd, |s, net| s.bind(addr.port(), net))
    }

    /// `sendto(2)`; without `addr` it is `send(2)`.
    pub fn send_to(
        &mut self,
        fd: i32,
        data: &[u8],
        addr: Option<&crate::netsock::SockaddrIn>,
    ) -> Result<usize, Errno> {
        self.on_net(fd, |s, net| s.send(data, addr.map(|a| (a.octets(), a.port())), net))
    }

    /// `recvfrom(2)`; a datagram's sender goes to `addr`.
    pub fn recv_from(
        &mut self,
        fd: i32,
        buf: &mut [u8],
        addr: Option<&mut crate::netsock::SockaddrIn>,
    ) -> Result<usize, Errno> {
        let intr = self.poll_gate();
        let (n, from) =
            self.on_net(fd, |s, net| s.recv(buf, net)).map_err(|e| self.eintr_word(e, intr))?;
        if let (Some(out), Some((ip, port))) = (addr, from) {
            *out = crate::netsock::SockaddrIn::new(ip, port);
        }
        Ok(n)
    }

    /// `fcntl(2)`: the musl row this v2 serves — `F_DUPFD` (the
    /// lowest free ≥ arg), `F_DUPFD_CLOEXEC` (same, the CLOEXEC bit
    /// set on the new descriptor), `F_GETFD`/`F_SETFD` (the one fd
    /// flag, `FD_CLOEXEC` — a **per-descriptor** word in the set,
    /// live since the v10 exec round; the console trio stays
    /// always-inheritable), `F_GETFL`/`F_SETFL` (the description's
    /// own `O_*` row; `O_APPEND` flips the row's append word,
    /// `O_NONBLOCK` is accepted — the stream planes are born
    /// non-blocking anyway). The rest of the vocabulary refuses
    /// `EINVAL` (never a silent success).
    pub fn fcntl(&mut self, fd: i32, cmd: i32, arg: i32) -> Result<i32, Errno> {
        match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                if fd < 0 {
                    return Err(Errno::BadF);
                }
                if arg < 0 || arg as usize >= self.table.rlimit().0 {
                    return Err(Errno::InVal);
                }
                let out = self.table.dup_at(fd as usize, arg as usize)? as i32;
                if cmd == F_DUPFD_CLOEXEC {
                    self.table.set_cloexec(out as usize, true)?;
                }
                Ok(out)
            }
            F_GETFD => {
                if !self.fd_exists(fd) {
                    return Err(Errno::BadF);
                }
                Ok(if self.table.cloexec(fd as usize) { FD_CLOEXEC } else { 0 })
            }
            F_SETFD => {
                self.table.set_cloexec(fd as usize, arg & FD_CLOEXEC != 0)?;
                Ok(0)
            }
            F_GETFL => {
                if fd < 0 {
                    return Err(Errno::BadF);
                }
                let d = self.table.get(fd as usize)?;
                self.cx(false).with_description(&d, |_| {
                    Ok(d.flags.get() & (O_ACCMODE | O_APPEND | O_NONBLOCK))
                })
            }
            F_SETFL => {
                if fd < 0 {
                    return Err(Errno::BadF);
                }
                let fd = fd as usize;
                let d = self.table.get(fd)?;
                self.cx(false).with_description(&d, |cx| {
                    let flags = (d.flags.get() & !(O_APPEND | O_NONBLOCK)) | (arg & (O_APPEND | O_NONBLOCK));
                    if let Some(handle) = d.ops.fs_handle().filter(|_| d.fork_shared.get()) {
                        cx.vfs.description_call(fs::FS_OP_OFD_FLAGS, handle, flags as u32 as u64)
                            .map_err(|error| error.errno())?;
                    }
                    d.flags.set(flags);
                    Ok(0)
                })
            }
            _ => Err(Errno::InVal),
        }
    }

    /// `isatty(3)`: the stdio trio and the console alias answer the
    /// armed word; a claimed STREAM device fd answers true; every
    /// other plane refuses `ENOTTY`.
    pub fn isatty(&mut self, fd: i32) -> Result<(), Errno> {
        let d = self.table.get(fd as usize)?;
        if d.ops.is_tty(&mut self.cx(false)) { Ok(()) } else { Err(Errno::NoTTY) }
    }

    /// `poll(2)`: the readiness snapshot of every plane — POLLIN when
    /// a read has bytes, POLLOUT when a write has room, POLLERR on a
    /// dead pipe end — and a POLL POINT first: a handler that ran
    /// with an empty snapshot answers `EINTR` (POSIX's own word,
    /// narrowed to the seam). **The timeout word is ignored** (the
    /// honest v1: the answer is a snapshot; the caller polls in a
    /// loop when it wants to wait). The canonical console answers
    /// ready only when the editor HAS a deliverable line.
    pub fn poll(&mut self, fds: &mut [PollFd]) -> Result<usize, Errno> {
        let mut intr = self.poll_gate();
        let mut ready = 0;
        for f in fds.iter_mut() {
            f.revents = 0;
            if f.fd < 0 {
                continue;
            }
            let Ok(d) = self.table.get(f.fd as usize) else {
                f.revents = POLLNVAL;
                ready += 1;
                continue;
            };
            let mut cx = self.cx(intr);
            let r = d.ops.poll(&d, &mut cx);
            intr = cx.interrupted;
            if f.events & POLLIN != 0 && r.read {
                f.revents |= POLLIN;
            }
            if f.events & POLLOUT != 0 && r.write {
                f.revents |= POLLOUT;
            }
            if r.hup {
                f.revents |= POLLHUP;
            }
            if r.err {
                f.revents |= POLLERR;
            }
            if f.revents != 0 {
                ready += 1;
            }
        }
        if ready == 0 && intr {
            // Nothing ready and a handler ran: the interrupted word.
            return Err(Errno::Intr);
        }
        Ok(ready)
    }

    /// `clock_gettime(2)` (the time module's words).
    pub fn clock_gettime(&mut self, clock_id: i32, out: &mut crate::stat::Timespec) -> Result<(), Errno> {
        crate::time::clock_gettime(clock_id, self.planes.clock(), out)
    }

    /// [`blocking::nanosleep`] for a caller that owns the state.
    pub fn nanosleep(
        &mut self,
        req: &crate::stat::Timespec,
        rem: Option<&mut crate::stat::Timespec>,
    ) -> Result<(), Errno> {
        blocking::nanosleep(self, req, rem)
    }

    /// `getpid(2)`: the task plane's own identity word.
    pub fn getpid(&mut self) -> u64 {
        self.planes.task().pid()
    }

    // -- the signal plane (v9) --------------------------------------------

    /// The process's signals ([`crate::signal::Signals`]): the C
    /// surface keeps this reference for the paths that take only the
    /// signals' lock.
    pub fn signals_ref(&self) -> &'static crate::signal::Signals {
        self.signals
    }

    /// `sigaction(2)`: install the row (or query it — `None`), the
    /// previous word home.
    pub fn sigaction(
        &mut self,
        sig: i32,
        new: Option<Sigaction>,
    ) -> Result<Sigaction, Errno> {
        match new {
            Some(a) => self.signals.with(|b| b.set_action(sig, a)),
            None => self.signals.with(|b| b.action(sig)),
        }
    }

    /// `sigprocmask(2)`: the mask words (`None` = the pure query).
    pub fn sigprocmask(
        &mut self,
        how: i32,
        new: Option<&Sigset>,
        old: Option<&mut Sigset>,
    ) -> Result<(), Errno> {
        self.signals.with(|b| b.set_mask(how, new, old))
    }

    /// `sigpending(2)`: the pending set (blocked ones included).
    pub fn sigpending(&self) -> Sigset {
        self.signals.with(|b| b.pending())
    }


    /// `SA_RESTART`'s hint (B.3, 2026-12-12): take and clear — the data
    /// rows read it on `EINTR` to decide restart-vs-return.
    pub fn take_restart(&mut self) -> bool {
        self.signals.with(|b| b.take_restart())
    }

    /// `sigsetjmp`'s mask save (B.3): the current blocked word.
    pub fn sigmask_save(&self) -> u32 {
        self.signals.with(|b| b.blocked_set().bits())
    }

    /// `siglongjmp`'s mask restore (B.3): the saved blocked word back
    /// before the jump (a long-jumped handler skipped the broker's own
    /// restore).
    pub fn sigmask_restore(&mut self, bits: u32) {
        self.signals.with(|b| b.restore_mask(bits));
    }

    /// The explicit poll point — a program's own pump word: notices
    /// what came and delivers what is due. `true` = a catch handler ran.
    pub fn sigpoll(&mut self) -> bool {
        self.poll_gate();
        blocking::deliver(self)
    }

    /// A fault's handler taken for delivery (its mask worn), or
    /// `Err(sig)`: the process dies. The caller runs it holding no
    /// borrow of the state, then calls [`Self::signal_finish`].
    pub fn fault_take(&mut self, sig: i32, code: i32, addr: u64) -> Result<crate::signal::Pending, i32> {
        self.signals.with(|b| b.take_fault(sig, code, addr))
    }

    /// A handler taken for delivery has returned: its mask comes off.
    pub fn signal_finish(&mut self, restore: Sigset) {
        self.signals.with(|b| b.finish(restore));
    }

    /// `kill(2)`: the signal round's own split — a self-signal rides
    /// the broker (delivery at the next poll point; a self-`SIGKILL`
    /// exits through the task plane right now, the uncatchable
    /// word), `SIGKILL` to a child rides the kernel's `TASK_KILL`
    /// (the task plane's seam), every OTHER cross-process signal rides
    /// the **task plane's signal seam** (the F round: the manager's
    /// `PM_OP_SIGNAL` — the door-word delivery onto the target's own
    /// front-door channel; the fake world's plain `ENOSYS` is the
    /// honest no-plane word), an unknown pid `ESRCH`, a negative one
    /// `EINVAL` (no process groups in this world).
    pub fn kill(&mut self, pid: i64, sig: i32) -> Result<(), Errno> {
        if sig < 0 || sig > crate::signal::SIG_WALL {
            return Err(Errno::InVal);
        }
        let own = self.planes.task().pid() as i64;
        if pid == own {
            if sig == 0 {
                return Ok(()); // the existence probe
            }
            if sig == crate::signal::SIGKILL {
                self.planes.task().exit(crate::task::signal_exit_word(sig)); // never returns
            }
            self.signals.with(|b| b.enqueue(sig))
        } else if pid <= 0 {
            // Process model C: 0 — the caller's group, -1 — every
            // process it reaches but itself, -pgid — that group. The
            // manager fans out; a group holding the caller sends to its
            // door too, drained here so the caller has it before
            // `kill` returns (POSIX: at least one signal to self).
            let group = match pid {
                0 => 0,
                -1 => crate::task::GROUP_ALL,
                g => g.unsigned_abs(),
            };
            let n = self.planes.task().signal_group(group, sig).map_err(|e| match e {
                Errno::NoSys => Errno::Srch,
                e => e,
            })?;
            let _ = n;
            if sig != 0 && pid != -1 {
                let signals = self.signals;
                self.planes.task().drain_signals(&mut |w| {
                    let _ = signals.with(|b| b.enqueue_word(w));
                });
            }
            Ok(())
        } else if sig == 0 {
            if self.children.contains(&(pid as u64)) {
                Ok(()) // our own child: the probe's plain word
            } else {
                // A foreign pid: the plane's own probe (the manager's
                // registry word — `ESRCH` for a pid nobody owns; no
                // plane armed: no registry, no such process — `ESRCH`
                // again, the honest word).
                match self.planes.task().signal(pid as u64, 0) {
                    Ok(()) => Ok(()),
                    Err(Errno::NoSys) => Err(Errno::Srch),
                    Err(e) => Err(e),
                }
            }
        } else if sig == crate::signal::SIGKILL {
            self.planes.task().kill(pid as u64)
        } else if self.children.contains(&(pid as u64)) {
            // Our own child, a delivery word: the plane's row speaks
            // (the honest `ENOSYS` where no door is armed — the
            // battery's own "the gap" word).
            self.planes.task().signal(pid as u64, sig)
        } else {
            // A FOREIGN pid's delivery word: the same row, but the
            // plane's `ENOSYS` maps to `ESRCH` (no registry armed =
            // nobody owns the pid — the probe branch's own mapping,
            // the 2026-12-06 fix; the battery pins both words).
            match self.planes.task().signal(pid as u64, sig) {
                Err(Errno::NoSys) => Err(Errno::Srch),
                other => other,
            }
        }
    }

    /// Process model C: the signal door is read by this runtime now.
    pub fn declare_runtime(&mut self) {
        self.planes.task().declare_runtime();
    }

    /// `setpgid(2)` (process model C).
    pub fn setpgid(&mut self, pid: i64, pgid: i64) -> Result<(), Errno> {
        if pid < 0 || pgid < 0 {
            return Err(Errno::InVal);
        }
        crate::stdio::forget_group();
        self.planes.task().set_group(pid as u64, pgid as u64).map(|_| ())
    }

    /// `setsid(2)`.
    pub fn setsid(&mut self) -> Result<u64, Errno> {
        crate::stdio::forget_group();
        self.planes.task().new_session()
    }

    /// `getpgid(2)` / `getsid(2)` (`session`); 0 — the caller.
    pub fn getpgid(&mut self, pid: i64, session: bool) -> Result<u64, Errno> {
        if pid < 0 {
            return Err(Errno::Srch);
        }
        match self.planes.task().group_of(pid as u64, session) {
            // No manager: a lone process is its own group and session.
            Err(Errno::NoSys) if pid == 0 || pid as u64 == self.planes.task().pid() => Ok(self.planes.task().pid()),
            other => other,
        }
    }

    /// `raise(2)`: the self-signal word.
    pub fn raise(&mut self, sig: i32) -> Result<(), Errno> {
        let own = self.planes.task().pid() as i64;
        self.kill(own, sig)
    }

    /// `alarm(2)`: the deadline word — every poll point checks it
    /// against the clock and enqueues `SIGALRM` when it came due; the
    /// previous remaining seconds come home (`alarm(0)` cancels,
    /// the classic word).
    pub fn alarm(&mut self, seconds: u32) -> u32 {
        let now = self.planes.clock().now_ns().unwrap_or(0);
        let prev = self
            .alarm_at
            .map(|d| d.saturating_sub(now))
            .map(|ns| (ns + 999_999_999) / 1_000_000_000)
            .unwrap_or(0) as u32;
        self.alarm_at = if seconds == 0 {
            None
        } else {
            now.checked_add(seconds as u64 * 1_000_000_000)
        };
        prev
    }

    /// [`blocking::pause`] for a caller that owns the state.
    pub fn pause(&mut self) -> Result<(), Errno> {
        blocking::pause(self)
    }

    /// `sigsuspend(2)` for a caller that owns the state.
    pub fn sigsuspend(&mut self, mask: crate::signal::Sigset) -> Result<(), Errno> {
        blocking::under_mask(self, mask, blocking::pause)
    }

    // -- the spawn/waitpid plane (v9) ---------------------------------------

    /// Whether an fd is open in this process's table (the spawn
    /// actions' validation word — the console trio counts, the born
    /// stdio is always there).
    fn fd_exists(&self, fd: i32) -> bool {
        fd >= 0 && self.table.slot(fd as usize).is_some()
    }

    /// Whether `fd` is open on the process's terminal.
    pub fn is_console_fd(&self, fd: i32) -> bool {
        let file = usize::try_from(fd).ok().and_then(|fd| self.table.slot(fd));
        file.is_some_and(|f| f.ops.inherit_word() == Some(crate::task::PLANE_CONSOLE))
    }

    /// `posix_spawn`'s convenience word — the module and the argv
    /// alone (the v8 shape, kept whole for the standing callers). The
    /// fd inheritance is POSIX's own default since the fdmap round: no
    /// actions, the inheritable view compiled and DUP'd — the child's
    /// birth adopts the map whole.
    pub fn spawn(&mut self, module: &str, argv: &[String]) -> Result<u64, Errno> {
        let (fd_map, aliases) = self.build_child_map(&[], true)?;
        let req = SpawnRequest {
            module: module.to_string(),
            argv: argv.to_vec(),
            envp: Vec::new(),
            actions: Vec::new(),
            fd_map,
            cwd: self.cwd.clone(),
            signals: self.signals.with(|b| b.birth_signals(false)),
            image: None,
            group: crate::task::SpawnGroup::Inherit,
        };
        self.launch_child(req, aliases)
    }

    /// `posix_spawn(2)`: the whole word — the module image (a
    /// tranche module id in this world, NOT a filesystem path — no
    /// PATH search, no exec of arbitrary files, the honest word),
    /// the argv/envp rows, the file actions (resolved HERE, in the
    /// parent: the Open rows open now, the map compiles whole — see
    /// [`build_child_map`]).
    pub fn posix_spawn(
        &mut self,
        path: &str,
        argv: &[String],
        envp: &[String],
        actions: &[SpawnAction],
    ) -> Result<u64, Errno> {
        self.posix_spawn_attr(path, argv, envp, actions, &crate::task::SpawnAttr::default())
    }

    /// [`Self::posix_spawn`] with the `posix_spawnattr_t` words: the
    /// child keeps the mask and the ignored signals unless `attr` sets
    /// the mask or puts signals back to their default.
    pub fn posix_spawn_attr(
        &mut self,
        path: &str,
        argv: &[String],
        envp: &[String],
        actions: &[SpawnAction],
        attr: &crate::task::SpawnAttr,
    ) -> Result<u64, Errno> {
        let path = &self.image_path(path)?;
        let mut signals = self.signals.with(|b| b.birth_signals(false));
        if let Some(mask) = attr.sigmask {
            signals.mask = mask;
        }
        signals.ignored &= !attr.sigdefault;
        let (fd_map, aliases) = self.build_child_map(actions, true)?;
        let req = SpawnRequest {
            module: path.to_string(),
            argv: argv.to_vec(),
            envp: envp.to_vec(),
            actions: actions.to_vec(),
            fd_map,
            cwd: self.cwd.clone(),
            signals,
            image: None,
            group: attr.group,
        };
        self.launch_child(req, aliases)
    }

    #[cfg(target_os = "none")]
    pub(crate) fn spawn_terminal(
        &mut self, path: &str, argv: Vec<String>, envp: Vec<String>, sender: u64, pad: bool,
    ) -> Result<u64, Errno> {
        let req = SpawnRequest {
            module: path.to_string(),
            argv,
            envp,
            actions: Vec::new(),
            fd_map: (0..3).map(|fd| crate::task::FdRow {
                fd,
                handle: 0,
                flags: O_RDWR,
                kind: fs::FS_KIND_FILE as u8,
                plane: crate::task::PLANE_CONSOLE,
                cursor: 0,
            }).collect(),
            cwd: self.cwd.clone(),
            signals: Default::default(),
            image: None,
            group: crate::task::SpawnGroup::Inherit,
        };
        let pid = self.planes.task().spawn_terminal(&req, sender, pad)?;
        self.children.insert(pid);
        Ok(pid)
    }

    /// The request word: validates the file actions (a `Dup` of a
    /// closed fd is `EBADF` — the one word this process can check
    /// before the request leaves; `Close`/`Open` ride for the
    /// child's spawner to find), routes to the task plane, registers
    /// the child in the waitpid registry.
    pub fn spawn_request(&mut self, req: &SpawnRequest) -> Result<u64, Errno> {
        for a in &req.actions {
            if let SpawnAction::Dup { fd, .. } = a {
                if !self.fd_exists(*fd) {
                    return Err(Errno::BadF);
                }
            }
        }
        let pid = self.planes.task().spawn(req)?;
        self.children.insert(pid);
        Ok(pid)
    }

    /// The launch word (the fdmap round's half): the request to the
    /// task plane, the child's alias ledger under the pid — or the
    /// rollback (the DUP'd and freshly opened handles close NOW: the
    /// child never adopted them).
    fn launch_child(&mut self, req: SpawnRequest, aliases: Vec<u64>) -> Result<u64, Errno> {
        match self.spawn_request(&req) {
            Ok(pid) => {
                self.child_aliases.insert(pid, aliases);
                Ok(pid)
            }
            Err(e) => {
                self.close_child_handles(&aliases);
                self.planes.task().launch_dropped();
                Err(e)
            }
        }
    }

    /// The alias ledger's close word (the reap and the rollback's
    /// one shape): every handle closes on the seam — the child's own
    /// closes already freed the ones it used (the stale close is the
    /// safe no-op the monotonic server handles make it).
    fn close_child_handles(&mut self, handles: &[u64]) {
        for h in handles {
            let _ = self.vfs.close(*h);
        }
    }

    /// The parent's inheritable fd rows (the compile's **view**
    /// word): every open descriptor that can cross a process
    /// boundary — the Fs rows (the server handle + the cursor
    /// snapshot), the console slots, the three wells (their plane
    /// words) — the CLOEXEC rows skipped (the per-fd bit never rides
    /// a row: dup'd siblings don't share it). The `Dev`/`Proc`/
    /// `Pipe`/`Sock` rows cannot cross (in-process planes — the
    /// honest skip, never a silent lie).
    fn inherit_view(&self) -> Vec<crate::task::FdRow> {
        self.view_rows(false)
    }

    /// The close-on-exec descriptors' rows (the file actions' sources).
    fn cloexec_view(&self) -> Vec<crate::task::FdRow> {
        self.view_rows(true)
    }

    /// The rows of the descriptors whose close-on-exec bit is `cloexec`.
    fn view_rows(&self, cloexec: bool) -> Vec<crate::task::FdRow> {
        let mut out = Vec::new();
        for fd in 0..self.table.span() as i32 {
            if self.table.cloexec(fd as usize) != cloexec {
                continue;
            }
            let Some(d) = self.table.slot(fd as usize) else { continue };
            // A file that stays in this process: the row skips.
            let Some(plane) = d.ops.inherit_word() else { continue };
            out.push(crate::task::FdRow {
                fd,
                handle: d.ops.inherit_handle().unwrap_or(0),
                // The CLOEXEC bit is the descriptor's own word — the
                // open-time copy never rides a view row (a dup'd
                // sibling of a cloexec fd inherits clean, POSIX's own
                // rule).
                flags: d.flags.get() & !O_CLOEXEC,
                kind: d.ops.inherit_kind().unwrap_or(d.kind),
                plane,
                cursor: match plane {
                    crate::task::PLANE_FS if d.fork_shared.get() => nomad::birth::SHARED,
                    crate::task::PLANE_FS | crate::task::PLANE_MEMFD => d.cursor.get(),
                    _ => d.ops.inherit_cursor().unwrap_or(0),
                },
            });
        }
        out
    }

    /// Resolves one **Open** file action in the parent (the fdmap
    /// round's word): the ordinary open — the full router (the lexical
    /// resolve, the `/dev` and `/proc` prefixes, the symlink follow,
    /// `O_DIRECTORY`, `O_TRUNC`) — but the row lands in NO slot: the
    /// description detaches whole (the parent's fd numbering never
    /// moves) and rides the child's map as the child's own handle.
    /// The crossable planes only: an open the map cannot carry (a
    /// claimed stream, a `/proc` node, a `/dev` directory) refuses
    /// `ENOSYS` — the honest boundary word, never a silent drop.
    fn open_detached(&mut self, path: &str, flags: i32, mode: u32) -> Result<crate::task::FdRow, Errno> {
        let resolved = self.resolve(path, false)?;
        let abs = resolved.abs;
        // The gate BEFORE the open (a claimed stream's session and a
        // /proc row's registry id are side effects an open-then-refuse
        // would leak): only the wells among /dev's rows cross.
        if Self::is_dev(&abs)
            && !matches!(
                abs.as_str(),
                "/dev/null" | "/dev/zero" | "/dev/urandom" | "/dev/console" | "/dev/tty"
            )
        {
            return Err(Errno::NoSys);
        }
        if Self::is_proc(&abs) {
            return Err(Errno::NoSys);
        }
        let fd = self.open_mode(path, flags, mode)?;
        // The CLOEXEC bit rides the row's flags (the child arms its own
        // descriptor at the adoption).
        let d = self.table.detach(fd as usize)?;
        let plane = d.ops.inherit_word().ok_or(Errno::NoSys)?;
        Ok(crate::task::FdRow {
            fd, // the compile overrides it with the action's own word
            handle: d.ops.inherit_handle().unwrap_or(0),
            flags: d.flags.get(),
            kind: d.ops.inherit_kind().unwrap_or(d.kind),
            plane,
            cursor: if plane == crate::task::PLANE_FS || plane == crate::task::PLANE_MEMFD { d.cursor.get() } else { d.ops.inherit_cursor().unwrap_or(0) },
        })
    }

    /// Builds the child's compiled fd map (the fdmap round's own
    /// half): the inheritable view, the **Open** actions resolved
    /// here as fresh rows, the pure compile fold, and — when `dup` —
    /// the per-row `FS_OP_DUP` (the QNX word: every inherited Fs
    /// handle gets its OWN alias in the shared per-brand table, so
    /// the child's closes never take the parent's and the parent's
    /// never the child's; a `Dup` action's copy rides the SAME alias
    /// — the child aliases it as one description at the birth).
    /// The second answer is the alias ledger: every handle this
    /// process must close at the child's reap — or now, if the spawn
    /// refuses. `dup = false` — the execve relay — passes the current
    /// handles whole (the SAME process keeps its own session: no
    /// alias, no reap-close; only the freshly opened rows ride the
    /// ledger, for the respawn refusal's rollback).
    fn build_child_map(
        &mut self,
        actions: &[SpawnAction],
        dup: bool,
    ) -> Result<(Vec<crate::task::FdRow>, Vec<u64>), Errno> {
        let mut extra = Vec::new();
        let map = self.map_child(actions, dup, &mut extra);
        if map.is_err() {
            for row in extra.iter().filter(|r| r.plane == crate::task::PLANE_FS) {
                let _ = self.vfs.close(row.handle);
            }
            self.planes.task().launch_dropped();
        }
        map
    }

    /// [`Posix::build_child_map`]'s work; the files it opened for the
    /// child are in `extra` even when it fails.
    fn map_child(
        &mut self,
        actions: &[SpawnAction],
        dup: bool,
        extra: &mut Vec<crate::task::FdRow>,
    ) -> Result<(Vec<crate::task::FdRow>, Vec<u64>), Errno> {
        // B.3: a pipe end that crosses moves the pipe to the manager's
        // page first; its row then names it.
        self.share_crossing_pipes(actions)?;
        // The files too: parent and child go on from one place in them.
        // Not for `execve`, where the next image alone goes on.
        for fd in (0..self.table.span()).filter(|_| dup) {
            let copied = |a: &SpawnAction| matches!(a, SpawnAction::Dup { fd: from, .. } if *from == fd as i32);
            if (!self.table.cloexec(fd) || actions.iter().any(copied)) && let Some(file) = self.table.slot(fd).cloned() {
                // A server short of memory: the child starts where we are.
                let _ = self.share_position(&file);
            }
        }
        let view = self.inherit_view();
        // Resolve the Open actions first (POSIX's own word: a refused
        // open refuses the spawn whole).
        for a in actions {
            if let SpawnAction::Open { path, flags, mode, .. } = a {
                extra.push(self.open_detached(path, *flags, *mode)?);
            }
        }
        let hidden: Vec<crate::task::FdRow> = self
            .cloexec_view()
            .into_iter()
            .filter(|r| actions.iter().any(|a| matches!(a, SpawnAction::Dup { fd, .. } if *fd == r.fd)))
            .collect();
        let mut map = crate::task::compile_fd_map_with(&view, &hidden, extra, actions)?;
        // PM v12 (2026-12-17): the child has a session of its own; the
        // manager has srv-fs copy each file the map names into it under
        // the same number before the child runs. Inherited handles stay
        // the parent's (no alias, no reap-close); the files opened for
        // the child ride the ledger and close at the reap (or now, on a
        // refusal). An old manager answers ENOSYS: the DUP word below.
        let mut given: BTreeSet<u64> = BTreeSet::new();
        let mut passing = true;
        for row in map.iter().filter(|r| r.plane == crate::task::PLANE_FS) {
            if !given.insert(row.handle) {
                continue;
            }
            match self.planes.task().file_pass(row.handle) {
                Ok(()) => {}
                Err(Errno::NoSys) if given.len() == 1 => {
                    passing = false;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        if passing {
            let aliases: Vec<u64> = extra
                .iter()
                .filter(|r| r.plane == crate::task::PLANE_FS)
                .map(|r| r.handle)
                .collect();
            self.pass_pipe_rows(&map)?;
            self.pass_net_rows(&mut map)?;
            self.pass_memfd_rows(&mut map)?;
            return Ok((map, aliases));
        }
        // A manager this old hands no sockets or objects on.
        map.retain(|r| {
            (r.plane != crate::task::PLANE_NET || r.handle == 0)
                && r.plane != crate::task::PLANE_MEMFD
                && r.plane != crate::task::PLANE_PTY
        });
        // The alias word: the inherited Fs rows DUP (one alias per
        // HANDLE — a Dup action's copy reuses it), the freshly opened
        // rows already belong to the child (the parent holds them
        // nowhere else).
        let held: BTreeSet<u64> = view
            .iter()
            .filter(|r| r.plane == crate::task::PLANE_FS)
            .map(|r| r.handle)
            .collect();
        let mut aliases: BTreeSet<u64> = extra
            .iter()
            .filter(|r| r.plane == crate::task::PLANE_FS)
            .map(|r| r.handle)
            .collect();
        let mut remap: BTreeMap<u64, u64> = BTreeMap::new();
        let mut made: Vec<u64> = Vec::new();
        for row in map.iter_mut().filter(|r| r.plane == crate::task::PLANE_FS) {
            if held.contains(&row.handle) {
                if !dup {
                    // The execve word: an INHERITED handle is the SAME
                    // process's own — it passes whole and never rides
                    // this ledger (the refused relay would close the
                    // caller's own rows otherwise).
                    continue;
                }
                let h = match remap.get(&row.handle) {
                    Some(h) => *h,
                    None => match self.vfs.dup(row.handle) {
                        Ok(h) => {
                            made.push(h);
                            remap.insert(row.handle, h);
                            h
                        }
                        Err(e) => {
                            // The rollback: the aliases made so far
                            // close NOW (the child never existed).
                            for m in &made {
                                let _ = self.vfs.close(*m);
                            }
                            return Err(e.errno());
                        }
                    },
                };
                row.handle = h;
                aliases.insert(h);
            } else {
                // A freshly opened row: the child's own under BOTH
                // relays — the spawn's reap word and the refused
                // execve's rollback word alike.
                aliases.insert(row.handle);
            }
        }
        // B.3: the manager hands the pipe ends on with the launch.
        self.pass_pipe_rows(&map)?;
        Ok((map, aliases.into_iter().collect()))
    }

    /// Names every pipe end the map's rows carry to the manager, once
    /// each: a pipe row's end, a socket pair row's two rings.
    fn pass_pipe_rows(&mut self, map: &[crate::task::FdRow]) -> Result<(), Errno> {
        let mut passed: BTreeSet<u64> = BTreeSet::new();
        for row in map {
            let words: &[u64] = match row.plane {
                crate::task::PLANE_PIPE => &[row.handle],
                crate::task::PLANE_SOCKPAIR => &[row.handle, row.cursor],
                crate::task::PLANE_PTY => &[row.handle, row.cursor & 0xffff_ffff],
                _ => &[],
            };
            for &word in words {
                if word != 0 && passed.insert(word) {
                    self.planes.task().pipe_pass(word >> 2, word & 3)?;
                }
            }
        }
        Ok(())
    }

    /// PM v13: each srv-net lane the map names is handed on (the child
    /// holds it too). No manager or net plane to do it: the lanes stay
    /// here and their rows go (as before v13); a socket with no lane yet
    /// crosses as it is.
    fn pass_net_rows(&mut self, map: &mut Vec<crate::task::FdRow>) -> Result<(), Errno> {
        let mut passed: BTreeSet<u64> = BTreeSet::new();
        for row in map.iter().filter(|r| r.plane == crate::task::PLANE_NET && r.handle != 0) {
            if !passed.insert(row.handle) {
                continue;
            }
            match self.planes.task().sock_pass(row.handle) {
                Ok(()) => {}
                Err(Errno::NoSys) => {
                    map.retain(|r| r.plane != crate::task::PLANE_NET || r.handle == 0);
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// PM v14: each shared memory object the map names is handed on.
    /// No manager to do it: the rows go.
    fn pass_memfd_rows(&mut self, map: &mut Vec<crate::task::FdRow>) -> Result<(), Errno> {
        let mut passed: BTreeSet<u64> = BTreeSet::new();
        let ids: Vec<u64> = map
            .iter()
            .filter_map(|r| match r.plane {
                crate::task::PLANE_MEMFD => Some(r.handle),
                // A PTY's state object goes along with its side.
                crate::task::PLANE_PTY => Some(r.cursor >> 32),
                _ => None,
            })
            .collect();
        for id in ids {
            if !passed.insert(id) {
                continue;
            }
            match self.planes.task().memfd_pass(id) {
                Ok(()) => {}
                Err(Errno::NoSys) => {
                    map.retain(|r| r.plane != crate::task::PLANE_MEMFD && r.plane != crate::task::PLANE_PTY);
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// PM v14: a fork child maps its shared objects again at the same
    /// addresses (the fork copied only private memory; srv-exec gave
    /// the child the parent's references).
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn rebind_fork_memfds(&mut self) -> Result<(), Errno> {
        for (id, first, va, pages, prot) in self.mem.shared_spans() {
            let flags = permabi::PM_MEMFD_MAP_READ
                | if prot & PROT_WRITE != 0 { permabi::PM_MEMFD_MAP_WRITE } else { 0 };
            self.planes.task().memfd_map(id, flags, first, va, pages as u64)?;
        }
        Ok(())
    }

    /// The pipe ends a launch hands on (every descriptor without
    /// CLOEXEC, and the sources of `Dup` actions) move their pipes to
    /// the manager's page.
    fn share_crossing_pipes(&mut self, actions: &[SpawnAction]) -> Result<(), Errno> {
        for fd in 0..self.table.span() {
            let named = actions.iter().any(|a| matches!(a, SpawnAction::Dup { fd: f, .. } if *f as usize == fd));
            if self.table.cloexec(fd) && !named {
                continue;
            }
            let Some(d) = self.table.slot(fd).cloned() else { continue };
            if d.ops.pipe_end().is_none() {
                continue;
            }
            let mut cx = self.cx(false);
            if let Some(end) = d.ops.pipe_end() {
                // No manager that keeps pipes: the end stays here, the
                // row skips (as before B.3).
                match end.share_for_launch(&mut cx) {
                    Ok(_) | Err(Errno::NoSys) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    pub fn getppid(&mut self) -> u64 {
        self.planes.task().ppid()
    }

    /// Request a snapshot at the native call site. Only the parent passes
    /// through this path after success, so it alone registers the child.
    pub fn fork(&mut self, continuation: ForkContinuation<'_>) -> Result<u64, Errno> {
        let pid = self.planes.task().fork(continuation)?.get();
        self.children.insert(pid);
        Ok(pid)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn shares_terminal(&mut self) -> bool {
        self.console.shared_termios().is_some()
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn prepare_fork_descriptors(&mut self) -> Result<(), Errno> {
        if (0..self.table.span()).filter_map(|fd| self.table.slot(fd)).any(|file| {
            file.ops.inherit_word().is_none() && file.ops.pipe_end().is_none()
        }) {
            return Err(Errno::NoSys);
        }
        for fd in 0..self.table.span() {
            let Some(file) = self.table.slot(fd).cloned() else { continue };
            if let Some(end) = file.ops.pipe_end() {
                end.share_for_launch(&mut self.cx(false))?;
            }
        }
        for fd in 0..self.table.span() {
            let Some(file) = self.table.slot(fd).cloned() else { continue };
            self.share_position(&file)?;
        }
        Ok(())
    }

    /// Hands the position and the flags of an open file to srv-fs, for the
    /// processes that get the file from this one to share them.
    fn share_position(&mut self, file: &OpenFile) -> Result<(), Errno> {
        let Some(handle) = file.ops.fs_handle().filter(|_| !file.fork_shared.get()) else { return Ok(()) };
        let flags = file.flags.get();
        self.vfs.description_call(fs::FS_OP_OFD_INIT, handle, file.position().get())
            .map_err(|error| error.errno())?;
        file.fork_shared.set(true);
        let result = self.cx(false).with_description(file, |cx| {
            cx.vfs.description_call(fs::FS_OP_OFD_FLAGS, handle, flags as u32 as u64)
                .map_err(|error| error.errno())?;
            file.flags.set(flags);
            Ok(())
        });
        if result.is_err() {
            file.fork_shared.set(false);
            file.flags.set(flags);
        }
        result
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn rebind_fork_pipes(&mut self) -> Result<(), Errno> {
        let mut mapped: BTreeMap<u64, crate::task::SharedPipe> = BTreeMap::new();
        let task = self.planes.task();
        let mut adopt = |id: u64| -> Result<crate::task::SharedPipe, Errno> {
            if let Some(p) = mapped.get(&id) {
                return Ok(*p);
            }
            let p = task.pipe_adopt(id)?;
            mapped.insert(id, p);
            Ok(p)
        };
        for fd in 0..self.table.span() {
            let Some(file) = self.table.slot(fd) else { continue };
            let Some(end) = file.ops.pipe_end() else { continue };
            end.rebind_after_fork(&mut adopt)?;
        }
        // PTYs: their rings and their state pages, once a PTY.
        let cores: Vec<_> = self.ptys.values().filter_map(|w| w.upgrade()).collect();
        let mut pages: Vec<(u64, usize)> = Vec::new();
        for core in &cores {
            core.rebind_after_fork(&mut adopt, &mut |id, va| {
                pages.push((id, va));
                Ok(())
            })?;
        }
        for (id, va) in pages {
            let flags = permabi::PM_MEMFD_MAP_READ | permabi::PM_MEMFD_MAP_WRITE;
            self.planes.task().memfd_map(id, flags, 0, va, 1)?;
        }
        Ok(())
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn reconnect_after_fork(&mut self, vfs: V, planes: P, console: Option<C>) {
        self.vfs = vfs;
        self.planes = planes;
        if let Some(console) = console {
            // The copied console's destructor would close the parent's
            // numerical capabilities in the child's fresh cap table.
            core::mem::forget(core::mem::replace(&mut self.console, console));
        }
        // Alias fids for children of the parent are present in the cloned
        // FS session. Only that process's children belong in its wait set.
        let aliases = core::mem::take(&mut self.child_aliases);
        for handles in aliases.values() {
            self.close_child_handles(handles);
        }
        self.children.clear();
        self.alarm_at = None;
        self.signals.with(|broker| broker.reset_after_fork());
        self.threads.reset_after_fork();
    }

    /// The inheritable fd actions: the stdio trio (always — the
    /// child's spawner arms its own console), then every open fd ≥ 3
    /// whose descriptor carries no CLOEXEC bit (its own flag —
    /// `FD_CLOEXEC` from `F_SETFD`/`F_DUPFD_CLOEXEC`, `O_CLOEXEC` from
    /// the open: the exec round's live word, the dup'd descriptors
    /// never sharing it) AND whose plane can cross a process boundary
    /// (the `Dev`/`Proc`/pipe/socket rows are in-process — they ride
    /// neither word, the fdmap round's honest skip). The FAKE world's
    /// own conveyor — the real one rides the compiled fd map
    /// ([`build_child_map`]).
    fn inherit_actions(&self) -> Vec<SpawnAction> {
        let mut out = Vec::new();
        for fd in 0..3 {
            if self.fd_exists(fd) && !self.table.cloexec(fd as usize) {
                out.push(SpawnAction::Dup { fd, new: fd });
            }
        }
        for fd in 3..self.table.span() as i32 {
            if self.table.cloexec(fd as usize) {
                continue;
            }
            if self.table.slot(fd as usize).is_some_and(|d| d.ops.inherit_word().is_some()) {
                out.push(SpawnAction::Dup { fd, new: fd });
            }
        }
        out
    }

    /// `execve(2)` — the respawn relay (the task module's design):
    /// the new module launched under the SAME pid — the death-watch
    /// key survives the image swap — then this task exits
    /// immediately. The parent's `waitpid` after a `fork`+`execve`
    /// pair reaps the *exec'd image's* exit word: the pid is the
    /// badge, not the task. `Err` = the launch refused (the caller
    /// keeps running, POSIX's own execve failure word); success never
    /// returns. The fds conveyed as `Dup` actions minus the CLOEXEC
    /// rows AND as the compiled map — **without DUP** (the fdmap
    /// round's word): the SAME process keeps its own session, so the
    /// handles pass whole (only the freshly opened rows close again
    /// if the relay refuses). The "path" is the module image id (the
    /// same word `posix_spawn` takes — no exec of arbitrary files in
    /// this world).
    pub fn execve(
        &mut self,
        path: &str,
        argv: &[String],
        envp: &[String],
    ) -> Result<(), Errno> {
        let path = self.image_path(path)?;
        self.exec_image(path, None, argv, envp)
    }

    /// `fexecve(2)`: the file open on `fd` is the image — a copy of its
    /// handle goes to the launch, so the very file this process opened
    /// is the one srv-exec checks and loads, whatever its path names
    /// now. `EBADF` when `fd` is not open for reading, `EACCES` when it
    /// is no file of the file system.
    pub fn fexecve(&mut self, fd: i32, argv: &[String], envp: &[String]) -> Result<(), Errno> {
        let file = usize::try_from(fd).ok().and_then(|fd| self.table.slot(fd)).ok_or(Errno::BadF)?;
        if !file.readable {
            return Err(Errno::BadF);
        }
        let handle = file.ops.fs_handle().ok_or(Errno::Acces)?;
        let module = file.origin.clone().unwrap_or_default();
        let image = self.vfs.dup(handle).map_err(|e| e.errno())?;
        self.exec_image(module, Some(image), argv, envp)
    }

    fn exec_image(
        &mut self,
        path: String,
        image: Option<u64>,
        argv: &[String],
        envp: &[String],
    ) -> Result<(), Errno> {
        let path = &path;
        let actions = self.inherit_actions();
        let (fd_map, opened) = match self.build_child_map(&actions, false) {
            Ok(m) => m,
            Err(e) => {
                if let Some(h) = image {
                    let _ = self.vfs.close(h);
                }
                return Err(e);
            }
        };
        let req = SpawnRequest {
            module: path.to_string(),
            argv: argv.to_vec(),
            envp: envp.to_vec(),
            actions,
            fd_map,
            cwd: self.cwd.clone(),
            // POSIX exec: the mask, the ignored and the pending signals
            // stay; caught ones go back to their default.
            signals: self.signals.with(|b| b.birth_signals(true)),
            image,
            group: crate::task::SpawnGroup::Inherit,
        };
        let own = self.planes.task().pid();
        match self.planes.task().respawn(own, &req) {
            Ok(()) => {
                // Armed: the registry row continues under the new image
                // and this task's word ends here — never returns (the
                // server suppresses the relay's own death word; the
                // task module's spec).
                self.planes.task().exit(0)
            }
            Err(e) => {
                // The relay refused: the caller keeps running — the
                // opens made for the image that never launched close
                // now (the inherited handles stay the caller's own).
                self.close_child_handles(&opened);
                self.planes.task().launch_dropped();
                Err(e)
            }
        }
    }

    /// `waitpid(2)`: the registry word — `ECHILD` when no child
    /// matches, the reaped row in the `W*`-encoded shape, and the
    /// `SIGCHLD` enqueue on the reap (the one GENERATED signal this
    /// round owns — `SIG_IGN` drops it at the door). The blocking
    /// wait on a dry registry stays the task plane's own word (the
    /// client polls on the target — the manager's `PM_OP_WAIT` never
    /// parks; the fake parks). A reaped word with a NEGATIVE status
    /// is a signal death (the plane's contract): the status answers
    /// the signal itself (musl's word — `WIFSIGNALED`'s own shape).
    /// The reap closes the child's alias ledger (the fdmap round's
    /// word: the handles the child never closed — the stale close is
    /// the safe no-op the monotonic server handles make it).
    pub fn waitpid(
        &mut self,
        pid: u64,
        nohang: bool,
    ) -> Result<Option<crate::task::WaitWord>, Errno> {
        blocking::waitpid(self, pid, nohang)
    }

    /// The event loop's `waitpid` ([`crate::task::TaskPlane::wait_armed`]):
    /// never blocks; a live child arms a wake on [`Self::wait_handle`].
    pub fn waitpid_armed(&mut self, pid: u64) -> Result<Option<crate::task::WaitWord>, Errno> {
        let pid = if pid == u64::MAX { 0 } else { pid };
        if !self.children.iter().any(|c| *c == pid || pid == 0) {
            return Err(Errno::Child);
        }
        let got = self.planes.task().wait_armed(pid);
        self.reaped(got)
    }

    /// The handle armed waits ring (see [`Self::waitpid_armed`]).
    pub fn wait_handle(&mut self) -> Option<u64> {
        self.planes.task().wait_handle()
    }

    /// The reap's bookkeeping, shared by both waits.
    fn reaped(
        &mut self,
        got: Result<Option<crate::task::WaitWord>, Errno>,
    ) -> Result<Option<crate::task::WaitWord>, Errno> {
        self.reaped_keeping(got, false)
    }

    /// [`Self::reaped`]; `keep` (`WNOWAIT`) leaves the child waitable:
    /// the manager kept it (a `WNOWAIT`), so it is not retired here.
    fn reaped_keeping(
        &mut self,
        got: Result<Option<crate::task::WaitWord>, Errno>,
        keep: bool,
    ) -> Result<Option<crate::task::WaitWord>, Errno> {
        match got {
            // A stop or continue (process model Г): the child has not
            // ended — nothing to retire or keep.
            Ok(Some(w)) if crate::task::is_raw_status(w.status) => {
                Ok(Some(crate::task::WaitWord { pid: w.pid, status: w.status & 0xffff }))
            }
            Ok(Some(w)) => {
                // The manager sends SIGCHLD at the death itself (v10);
                // without one, the reap raises it.
                if !self.planes.task().tells_child_events() {
                    let _ = self.signals.with(|b| b.enqueue(crate::signal::SIGCHLD));
                }
                let status = if w.status < 0 {
                    // A signal death: the status IS the signal word
                    // (musl's own discipline — `WIFSIGNALED` reads it).
                    (-w.status) & 0x7f
                } else {
                    crate::task::w_exit(w.status)
                };
                let w = crate::task::WaitWord { pid: w.pid, status };
                if !keep {
                    self.retire_child(w.pid);
                }
                Ok(Some(w))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// [`Self::reaped_keeping`]; `None` — the manager kept the zombie
    /// (a group `WNOWAIT`): only the status is decoded.
    pub(crate) fn reaped_or_peeked(
        &mut self,
        got: Result<Option<crate::task::WaitWord>, Errno>,
        keep: Option<bool>,
    ) -> Result<Option<crate::task::WaitWord>, Errno> {
        match keep {
            Some(keep) => self.reaped_keeping(got, keep),
            None => Ok(got?.map(|w| crate::task::WaitWord {
                pid: w.pid,
                status: if crate::task::is_raw_status(w.status) {
                    w.status & 0xffff
                } else if w.status < 0 {
                    (-w.status) & 0x7f
                } else {
                    crate::task::w_exit(w.status)
                },
            })),
        }
    }

    /// The child is reported for good: its row and fd aliases go.
    fn retire_child(&mut self, pid: u64) {
        self.children.remove(&pid);
        if let Some(aliases) = self.child_aliases.remove(&pid) {
            self.close_child_handles(&aliases);
        }
    }

    // -- the termios plane (v9) ---------------------------------------------

    /// Whether an fd rides a tty plane (the stdio trio when the
    /// console is armed, a claimed STREAM device, the console alias).
    fn is_tty_fd(&mut self, fd: i32) -> bool {
        self.isatty(fd).is_ok()
    }

    /// `tcgetattr(3)`: the process's own row (ONE row — the console
    /// is one session; every tty fd answers it).
    pub fn tcgetattr(&mut self, fd: i32) -> Result<Termios, Errno> {
        if !self.is_tty_fd(fd) {
            return Err(Errno::NoTTY);
        }
        if let Ok((core, _)) = self.pty_of(fd) {
            return Ok(core.termios());
        }
        if let Some(Some(t)) = self.console.shared_termios() {
            self.termios = t;
        }
        Ok(self.termios)
    }

    /// `tcsetattr(3)`: `TCSANOW`/`TCSADRAIN` accepted (the stream is
    /// synchronous — the change is immediate), `TCSAFLUSH` honored
    /// (the editor's pending line and ready queue dropped), the
    /// other words `EINVAL`. A non-tty fd refuses `ENOTTY`.
    pub fn tcsetattr(&mut self, fd: i32, opt: i32, t: Termios) -> Result<(), Errno> {
        if !self.is_tty_fd(fd) {
            return Err(Errno::NoTTY);
        }
        match opt {
            crate::tty::TCSANOW | crate::tty::TCSADRAIN => {}
            crate::tty::TCSAFLUSH => match self.pty_of(fd) {
                Ok((core, _)) => core.flush_input(),
                Err(_) => self.editor.flush(),
            },
            _ => return Err(Errno::InVal),
        }
        if let Ok((core, _)) = self.pty_of(fd) {
            core.set_termios(&t);
            return Ok(());
        }
        self.termios = t;
        self.console.set_shared_termios(&t);
        Ok(())
    }

    /// The shared terminal's session and foreground group, if `fd` is
    /// this process's controlling terminal (ENOTTY otherwise). A
    /// terminal of one process answers that process's own group.
    fn job_words(&mut self, fd: i32) -> Result<(u64, u64), Errno> {
        if !self.is_tty_fd(fd) {
            return Err(Errno::NoTTY);
        }
        let sid = self.getpgid(0, true)?;
        if let Ok((core, master)) = self.pty_of(fd) {
            // The master answers its slave's words (a terminal emulator
            // asks them); the slave only to its own session.
            let (held, fg) = core.job_words();
            return if master || held == sid { Ok((held, fg)) } else { Err(Errno::NoTTY) };
        }
        match self.console.job_words() {
            Some((held, fg)) if held == sid => Ok((sid, fg)),
            Some(_) => Err(Errno::NoTTY),
            None => Ok((sid, self.getpgid(0, false)?)),
        }
    }

    /// `tcgetpgrp(3)`.
    pub fn tcgetpgrp(&mut self, fd: i32) -> Result<u64, Errno> {
        self.job_words(fd).map(|(_, fg)| fg)
    }

    /// `tcgetsid(3)`.
    pub fn tcgetsid(&mut self, fd: i32) -> Result<u64, Errno> {
        self.job_words(fd).map(|(sid, _)| sid)
    }

    /// `tcsetpgrp(3)`: the group must be of the caller's session; a
    /// caller in the background gets `SIGTTOU` (unless it ignores or
    /// blocks it), as a job-control shell expects.
    pub fn tcsetpgrp(&mut self, fd: i32, group: i64) -> Result<(), Errno> {
        if group <= 0 {
            return Err(Errno::InVal);
        }
        let (sid, _) = self.job_words(fd)?;
        if let Ok((core, master)) = self.pty_of(fd) {
            if master || sid == 0 {
                return Err(Errno::NoTTY);
            }
            match self.getpgid(group, true) {
                Ok(s) if s == sid => {}
                _ => return Err(Errno::Perm),
            }
            core.job_gate(&mut self.cx(false), crate::signal::SIGTTOU)?;
            core.set_foreground(group as u64);
            return Ok(());
        }
        if self.console.job_words().is_none() {
            // A terminal of one process: its own group only.
            return if group as u64 == self.getpgid(0, false)? { Ok(()) } else { Err(Errno::Perm) };
        }
        match self.getpgid(group, true) {
            Ok(s) if s == sid => {}
            _ => return Err(Errno::Perm),
        }
        crate::stdio::Tty::job_gate(&mut self.cx(false), crate::signal::SIGTTOU)?;
        if self.console.set_job_words(sid, group as u64) { Ok(()) } else { Err(Errno::NoTTY) }
    }

    /// `ioctl(TIOCGWINSZ)`: the stub window (24x80 — no display
    /// plane anywhere in nomad, the fixed word, documented; the
    /// display round swaps it).
    pub fn ioctl_winsize(&mut self, fd: i32, out: &mut Winsize) -> Result<(), Errno> {
        if !self.is_tty_fd(fd) {
            return Err(Errno::NoTTY);
        }
        let d = self.table.get(fd as usize)?;
        let (cols, rows) = d.ops.winsize(&mut self.cx(false)).unwrap_or((STUB_COLS, STUB_ROWS));
        *out = Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        Ok(())
    }

    // -- the conf plane (level 0) --------------------------------------------

    /// `sysconf(3)`.
    pub fn sysconf(&mut self, name: i32) -> Result<i64, Errno> {
        if name == crate::conf::_SC_OPEN_MAX {
            return Ok(self.table.rlimit().0 as i64);
        }
        crate::conf::sysconf(name)
    }

    /// `pathconf(3)` — the lexical row (one answer for every path the
    /// router serves; the budgets are the router's own).
    pub fn pathconf(&mut self, name: i32) -> Result<i64, Errno> {
        crate::conf::pathconf(name)
    }

    /// `fpathconf(3)`: the fd gate first (`EBADF`), the pipe planes'
    /// own `_PC_PIPE_BUF` word (the ring's budget; `-1` on every
    /// other fd — POSIX's own indeterminate word).
    pub fn fpathconf(&mut self, fd: i32, name: i32) -> Result<i64, Errno> {
        let pipe_buf = self.table.get(fd as usize)?.ops.pipe_buf();
        if name == crate::conf::_PC_PIPE_BUF {
            return Ok(pipe_buf.map_or(-1, |n| n as i64));
        }
        crate::conf::pathconf(name)
    }

    /// `uname(2)`.
    pub fn uname(&mut self, out: &mut crate::conf::Utsname) {
        crate::conf::uname(out)
    }

    /// `getrlimit(2)`.
    /// `NOFILE` is the fd table's own pair (srv-fs's quota fitted at
    /// birth, `setrlimit` after).
    pub fn getrlimit(&mut self, res: i32, out: &mut crate::conf::Rlimit) -> Result<(), Errno> {
        if res == crate::conf::RLIMIT_NOFILE {
            let (soft, hard) = self.table.rlimit();
            *out = crate::conf::Rlimit { rlim_cur: soft as u64, rlim_max: hard as u64 };
            return Ok(());
        }
        crate::conf::getrlimit(res, out)
    }

    /// `setrlimit(2)`.
    pub fn setrlimit(&mut self, res: i32, new: &crate::conf::Rlimit) -> Result<(), Errno> {
        if res == crate::conf::RLIMIT_NOFILE {
            return self.table.set_rlimit(new.rlim_cur, new.rlim_max);
        }
        crate::conf::setrlimit(res, new)
    }

    /// `realpath(3)`: the PHYSICALLY-resolved absolute word (B.1,
    /// 2026-12-12): every component walked, every symlink followed,
    /// `..` against the real stack — existence verified by the walk
    /// itself. The router's trees answer their lexical word (they are
    /// what they are). `ERANGE` when the buffer cannot hold it.
    pub fn realpath(&mut self, path: &str, out: &mut [u8]) -> Result<usize, Errno> {
        let lex = path::resolve(path, &self.cwd)?;
        let abs = if Self::is_dev(&lex.abs) || Self::is_proc(&lex.abs) {
            lex.abs
        } else {
            let cwd = self.cwd.clone();
            self.resolve_physical(path, &cwd, true)?.abs
        };
        if out.len() < abs.len() + 1 {
            return Err(Errno::Range);
        }
        let n = abs.len();
        out[..n].copy_from_slice(abs.as_bytes());
        out[n] = 0;
        Ok(n)
    }

    // -- the helpers -------------------------------------------------------

    /// One listing, whole (the readdir loop the C world's `readdir`
    /// runs — exposed for the Rust surface and the tests).
    pub fn listdir(&mut self, path: &str) -> Result<Vec<DirEntry>, Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return crate::synth::listing(&resolved.abs, &self.devfs).ok_or(Errno::NoEnt);
        }
        let (handle, st) = self.open_core(&resolved.abs, O_RDONLY | O_DIRECTORY, 0, 0)?;
        if st.kind != fs::FS_KIND_DIR {
            let _ = self.vfs.close(handle);
            return Err(Errno::NotDir);
        }
        let mut out = Vec::new();
        let mut cookie = 0;
        loop {
            let (entries, next) = self.vfs.readdir(handle, cookie).map_err(|e| e.errno())?;
            out.extend(entries);
            if next == READDIR_END {
                break;
            }
            cookie = next;
        }
        let _ = self.vfs.close(handle);
        Ok(out)
    }

    // -- the memory plane (the v11 round) -----------------------------

    /// The arena's own word (the composition root's reach — the C
    /// birth's `mem_va_base`/`mem_va_ceiling` row; the defaults the
    /// `mem` module's own `0x7D00…` layout word).
    pub fn set_mem_arena(&mut self, base: usize, ceiling: usize) {
        self.mem = MemCore::new(base, ceiling);
    }

    /// The brk word (`sbrk(0)`'s own answer).
    pub fn brk_word(&self) -> usize {
        self.mem.brk_current()
    }

    /// `mmap(2)`: `MAP_ANONYMOUS|MAP_PRIVATE` whole (the region ledger,
    /// the buddy chunks, the rights word); file-backed `MAP_PRIVATE`
    /// the **loaded private copy** (read through the `RW` fill window
    /// at map time, then `mprotect`ed down — the loader's
    /// dual-install dance); `MAP_SHARED|MAP_ANONYMOUS` the C+ word
    /// (accepted — the in-process frames, one address space; the
    /// cross-process frame conveyance is the plan's own gap row);
    /// file-backed `MAP_SHARED` → `ENOSYS` (no shared file cache
    /// plane); `PROT_WRITE|PROT_EXEC` → `EACCES` (the kernel's W^X);
    /// `MAP_FIXED` replaces overlapping regions but refuses the brk
    /// arena. The answer is the placed VA.
    pub fn mmap(
        &mut self,
        addr: usize,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        off: u64,
    ) -> Result<usize, Errno> {
        if len == 0 {
            return Err(Errno::InVal);
        }
        if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            return Err(Errno::InVal);
        }
        let shared = flags & MAP_SHARED != 0;
        let privately = flags & MAP_PRIVATE != 0;
        if shared == privately {
            return Err(Errno::InVal); // neither word (or both): EINVAL
        }
        let anon = flags & MAP_ANONYMOUS != 0;
        // PM v14: a shared memory object's pages, shared or copied.
        let object = if anon || fd < 0 {
            None
        } else {
            let d = self.table.get(fd as usize)?;
            d.ops.memfd().map(|m| (m.id, d.readable, d.writable))
        };
        if let Some((id, readable, writable)) = object {
            return self.mmap_object(addr, len, prot, flags, id, readable, writable, off);
        }
        // Shared anonymous memory is an object of its own, so a fork
        // child shares it too (no manager: the in-process word below).
        if shared && anon && prot != PROT_NONE && prot & PROT_EXEC == 0 {
            match self.mmap_shared_anon(addr, len, prot, flags) {
                Err(Errno::NoSys) => {}
                other => return other,
            }
        }
        if shared && !anon {
            // The honest word: no cross-process FILE-sharing plane
            // exists (a shared file cache is the fs server's own
            // round); the file-backed `MAP_SHARED` stays `ENOSYS`.
            return Err(Errno::NoSys);
        }
        // The C+ word: `MAP_SHARED|MAP_ANONYMOUS` — accepted. In THIS
        // process the mapping is the frames themselves (one address
        // space: every thread of the process already shares them —
        // the `fork`/exec relay spawns a fresh image, so a
        // cross-process shared mapping needs the frame-conveyance
        // round the plan's gap list owns; the word accepted here is
        // the honest in-process one, `msync`'s no-op below).
        if shared && prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
            return Err(Errno::Acces); // the W^X row holds for shared words too
        }
        if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
            // The kernel's W^X discipline, POSIX's own refusal word.
            return Err(Errno::Acces);
        }
        let map_len = len.checked_next_multiple_of(PAGE).ok_or(Errno::InVal)?;
        let pages = map_len / PAGE;
        // The fd word: a readable regular file on the FS plane, the
        // offset page-aligned — anything else is its own refusal.
        let fill: Option<(u64, u64)> = if anon {
            None
        } else {
            if fd < 0 {
                return Err(Errno::BadF);
            }
            let d = self.table.get(fd as usize)?;
            if !d.readable {
                return Err(Errno::Acces);
            }
            let Some(handle) = d.ops.fs_handle().filter(|_| d.kind == fs::FS_KIND_FILE) else {
                return Err(Errno::NoDev);
            };
            if off % PAGE as u64 != 0 {
                return Err(Errno::InVal);
            }
            Some((handle, off))
        };
        // The placement: the fixed word carves the overlap first (the
        // Linux replacement discipline); the hint rides when it names
        // a free slot; the wordless ask takes the top-down cursor.
        let va = self.mem.choose_va(addr, flags, pages)?;
        if flags & MAP_FIXED != 0 {
            let plane = self.planes.mem();
            self.mem.unmap_span(plane, va, pages * PAGE)?;
        }
        // The fill window: file-backed non-guard spans map RW first
        // (the bytes ride through), then protect down to the ask.
        let fill_window = fill.is_some() && prot != PROT_NONE;
        let map_prot = if fill_window { PROT_READ | PROT_WRITE } else { prot };
        {
            let plane = self.planes.mem();
            if anon && flags & crate::mem::MAP_NORESERVE != 0 {
                // PLAN 5.4: a kernel reserve — pages commit on first touch.
                self.mem.reserve_region(plane, va, pages, map_prot)?;
            } else {
                self.mem.map_region(plane, va, pages, map_prot, anon)?;
            }
        }
        if let Some((handle, base)) = fill {
            if prot != PROT_NONE {
                // The fill word: every page reads its slice of the
                // file into the scratch and lands it through the
                // plane's own window (the real plane writes through
                // the live mapping; the fake its backing page — the
                // battery's world, the VA a key, not an address).
                let mut scratch: Vec<u8> = alloc::vec![0u8; PAGE];
                let plane = self.planes.mem();
                for i in 0..pages {
                    scratch.fill(0);
                    if let Err(e) =
                        self.vfs.read(handle, base + (i * PAGE) as u64, &mut scratch)
                    {
                        // The rollback word: the placed region leaves
                        // whole, the read's own refusal answers.
                        let _ = self.mem.unmap_span(plane, va, pages * PAGE);
                        return Err(e.errno());
                    }
                    plane.write_page(va + i * PAGE, &scratch);
                }
                if map_prot != prot {
                    if let Err(e) = self.mem.protect_span(plane, va, map_len, prot) {
                        let _ = self.mem.unmap_span(plane, va, map_len);
                        return Err(e);
                    }
                }
            }
        }
        Ok(va)
    }

    /// `munmap(2)`: the span carves out of every region it touches
    /// (holes stay successes — POSIX's own silent word); the brk span
    /// refuses `EINVAL` (the allocator's world). A positive length rounds up
    /// to the next page. The address must be page-aligned.
    pub fn munmap(&mut self, addr: usize, len: usize) -> Result<(), Errno> {
        let len = len.checked_next_multiple_of(PAGE).ok_or(Errno::InVal)?;
        let before = self.mem.shm_ids();
        let plane = self.planes.mem();
        let done = self.mem.unmap_span(plane, addr, len);
        self.settle_shm(&before);
        done
    }

    /// PM v14: the objects whose last mapping went give back the
    /// mapping's reference.
    fn settle_shm(&mut self, before: &BTreeSet<u64>) {
        let after = self.mem.shm_ids();
        for id in before.difference(&after) {
            let _ = self.planes.task().memfd_close(*id);
        }
    }

    /// `memfd_create(2)`: a new empty object (`MFD_CLOEXEC` = 1;
    /// `MFD_ALLOW_SEALING` = 2 is accepted, the seals themselves are
    /// refused at `fcntl`).
    pub fn memfd_create(&mut self, flags: u32) -> Result<i32, Errno> {
        if flags & !3 != 0 {
            return Err(Errno::InVal);
        }
        let id = self.planes.task().memfd_create()?;
        let file = OpenFile::new(crate::memfd::Memfd::new(id), fs::FS_KIND_FILE, O_RDWR);
        let fd = match self.table.alloc(file) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = self.planes.task().memfd_close(id);
                return Err(e);
            }
        };
        self.table.set_cloexec(fd, flags & 1 != 0)?;
        Ok(fd as i32)
    }

    /// `mmap` of a shared memory object: `MAP_SHARED` maps its pages
    /// (srv-exec maps them here), `MAP_PRIVATE` a copy. Executable
    /// mappings refuse (`EACCES`).
    #[allow(clippy::too_many_arguments)]
    fn mmap_object(
        &mut self,
        addr: usize,
        len: usize,
        prot: i32,
        flags: i32,
        id: u64,
        readable: bool,
        writable: bool,
        off: u64,
    ) -> Result<usize, Errno> {
        let shared = flags & MAP_SHARED != 0;
        if !readable || prot & PROT_EXEC != 0 || (shared && prot & PROT_WRITE != 0 && !writable) {
            return Err(Errno::Acces);
        }
        if off % PAGE as u64 != 0 {
            return Err(Errno::InVal);
        }
        let first = off / PAGE as u64;
        let pages = len.checked_next_multiple_of(PAGE).ok_or(Errno::InVal)? / PAGE;
        let va = self.mem.choose_va(addr, flags, pages)?;
        let before = self.mem.shm_ids();
        if flags & MAP_FIXED != 0 {
            let plane = self.planes.mem();
            self.mem.unmap_span(plane, va, pages * PAGE)?;
        }
        let placed = if prot == PROT_NONE {
            let plane = self.planes.mem();
            self.mem.map_region(plane, va, pages, prot, true)
        } else if shared {
            // Before any MAP_FIXED carve: the carved mapping's reference
            // is this one's (settle_shm sees the id on both sides).
            let take = !before.contains(&id);
            self.map_object_at(va, pages, prot, id, first, take)
        } else {
            self.copy_object_at(va, pages, prot, id, first)
        };
        self.settle_shm(&before);
        placed.map(|()| va)
    }

    /// Maps object `id` from page `first` at `va` and registers it;
    /// `take` — this process's first mapping of it (one more reference).
    fn map_object_at(&mut self, va: usize, pages: usize, prot: i32, id: u64, first: u64, take: bool) -> Result<(), Errno> {
        let flags = permabi::PM_MEMFD_MAP_READ
            | if prot & PROT_WRITE != 0 { permabi::PM_MEMFD_MAP_WRITE } else { 0 }
            | if take { permabi::PM_MEMFD_MAP_REF } else { 0 };
        self.planes.task().memfd_map(id, flags, first, va, pages as u64)?;
        // srv-exec maps only the pages the object's size covers; the rest
        // of the span is reserved, not live (a touch faults, an unmap
        // skips it).
        let size = self.planes.task().memfd_size(id).unwrap_or(0);
        let live = (size.div_ceil(PAGE as u64).saturating_sub(first) as usize).min(pages);
        if let Err(e) = self.mem.register_shared(va, pages, live, prot, id, first) {
            let _ = self.planes.mem().unmap(va, pages * PAGE);
            if take {
                let _ = self.planes.task().memfd_close(id);
            }
            return Err(e);
        }
        Ok(())
    }

    /// A private copy of object `id`'s pages from `first` at `va`.
    fn copy_object_at(&mut self, va: usize, pages: usize, prot: i32, id: u64, first: u64) -> Result<(), Errno> {
        let size = self.planes.task().memfd_size(id)?;
        {
            let plane = self.planes.mem();
            self.mem.map_region(plane, va, pages, PROT_READ | PROT_WRITE, true)?;
        }
        let have = size.div_ceil(PAGE as u64).saturating_sub(first).min(pages as u64) as usize;
        let mut done = 0;
        let mut result = Ok(());
        while done < have {
            let n = (have - done).min(crate::memfd::IO_PAGES);
            let at = first + done as u64;
            if let Err(e) = self.planes.task().memfd_map(id, permabi::PM_MEMFD_MAP_READ, at, crate::memfd::IO_VA, n as u64) {
                result = Err(e);
                break;
            }
            // SAFETY: srv-exec mapped `n` pages at the window, and `va`
            // is this region's own fresh mapping.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::memfd::IO_VA as *const u8,
                    (va + done * PAGE) as *mut u8,
                    n * PAGE,
                );
            }
            let _ = self.planes.mem().unmap(crate::memfd::IO_VA, n * PAGE);
            done += n;
        }
        if result.is_ok() && prot != PROT_READ | PROT_WRITE {
            let plane = self.planes.mem();
            result = self.mem.protect_span(plane, va, pages * PAGE, prot);
        }
        if result.is_err() {
            let plane = self.planes.mem();
            let _ = self.mem.unmap_span(plane, va, pages * PAGE);
        }
        result
    }

    /// `MAP_SHARED|MAP_ANONYMOUS` as an object of its own (the
    /// creation's reference is the mapping's). `ENOSYS` — no manager.
    fn mmap_shared_anon(&mut self, addr: usize, len: usize, prot: i32, flags: i32) -> Result<usize, Errno> {
        let pages = len.checked_next_multiple_of(PAGE).ok_or(Errno::InVal)? / PAGE;
        let id = self.planes.task().memfd_create()?;
        let placed = (|| {
            self.planes.task().memfd_resize(id, (pages * PAGE) as u64)?;
            let va = self.mem.choose_va(addr, flags, pages)?;
            let before = self.mem.shm_ids();
            if flags & MAP_FIXED != 0 {
                let plane = self.planes.mem();
                self.mem.unmap_span(plane, va, pages * PAGE)?;
            }
            let r = self.map_object_at(va, pages, prot, id, 0, false);
            self.settle_shm(&before);
            r.map(|()| va)
        })();
        if placed.is_err() {
            let _ = self.planes.task().memfd_close(id);
        }
        placed
    }

    /// `msync(2)` — the C+ word: a span inside a live `MAP_SHARED`
    /// mapping answers the plain success (the frames ARE the mapping —
    /// nothing to flush, the anonymous shared word's own truth); a
    /// span off every mapping answers `ENOMEM` (POSIX's own word); the
    /// `MS_*` flags ride accepted-and-inert (there is no backing
    /// store to sync — the flags' vocabulary is the C caller's).
    pub fn msync(&mut self, addr: usize, len: usize, _flags: i32) -> Result<(), Errno> {
        if self.mem.covers_span(addr, len) {
            Ok(())
        } else {
            Err(Errno::NoMem)
        }
    }

    /// `mprotect(2)`: the rights word over the covered spans; the
    /// guard word (`PROT_NONE`) unmaps; off a guard an anonymous span
    /// refills with fresh zero frames. `PROT_WRITE|PROT_EXEC` →
    /// `EACCES` (the W^X row); an unmapped span → `ENOMEM`.
    /// A positive length rounds up to the next page, and the address
    /// must be page-aligned.
    pub fn mprotect(&mut self, addr: usize, len: usize, prot: i32) -> Result<(), Errno> {
        if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            return Err(Errno::InVal);
        }
        if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
            return Err(Errno::Acces);
        }
        let len = len.checked_next_multiple_of(PAGE).ok_or(Errno::InVal)?;
        let plane = self.planes.mem();
        self.mem.protect_span(plane, addr, len, prot)
    }

    /// `brk(2)`: grow to `addr` (page-rounded up) or shrink to it
    /// (chunk-granular); `ENOMEM` beyond the ceiling, the answer the
    /// EFFECTIVE new break.
    pub fn brk(&mut self, addr: usize) -> Result<usize, Errno> {
        let plane = self.planes.mem();
        self.mem.brk_set(plane, addr)
    }

    /// `sbrk(2)`: the answer is the OLD break on success (`ENOMEM`
    /// the refusal word).
    pub fn sbrk(&mut self, incr: isize) -> Result<usize, Errno> {
        if incr == isize::MIN {
            return Err(Errno::InVal);
        }
        let cur = self.mem.brk_current();
        if incr >= 0 {
            let plane = self.planes.mem();
            self.mem.brk_extend(plane, incr as usize)
        } else {
            let decr = (-incr) as usize;
            let target = cur
                .checked_sub(decr)
                .ok_or(Errno::InVal)?
                .max(self.mem.brk_base);
            let plane = self.planes.mem();
            self.mem.brk_release(plane, target)?;
            Ok(cur)
        }
    }

    // -- the malloc row ------------------------------------------------
    //
    // Moved to libmalloc (2026-12-08): one process heap shared by libc,
    // libposix and Rust code. The C exports in `real.rs` forward to it.

    // -- the thread plane (the threads round, D) -------------------------

    /// `pthread_attr_init`'s born word (the defaults: 64 KiB stacks,
    /// joinable).
    pub fn pthread_attr(&self) -> crate::thread::PthreadAttr {
        crate::thread::PthreadAttr::default()
    }

    /// `pthread_create(3)`: reserve the stack and map the TLS region
    /// from the mmap arena. The kernel commits stack pages on touch.
    /// Write the TLS block (the layout the
    /// thread module spells), the plane's spawn (the ctx under the
    /// process's own TCB, the FS base bound, the trampoline's entry),
    /// the book's row. The answer rides `out` (the `pthread_t` — the
    /// TLS block's own address, musl's discipline).
    /// The process's static TLS template (`nomad::tls`), or the empty
    /// one: a thread's region is then the TCB page alone.
    fn tls_template(&mut self) -> nomad::tls::Template {
        self.planes.thread().tls_template().unwrap_or(nomad::tls::Template::NONE)
    }

    pub fn pthread_create(
        &mut self,
        out: &mut u64,
        attr: &crate::thread::PthreadAttr,
        func: extern "C" fn(usize) -> usize,
        arg: usize,
    ) -> Result<(), Errno> {
        self.reap_detached_threads();
        let stack_size = attr.stack_size();
        // Reserve both stacks together. Only the normal stack counts toward
        // the application's requested stack size.
        let stack_mapping_len = stack_size + crate::thread::UPCALL_STACK_SIZE;
        let tmpl = self.tls_template();
        let loader = nomad::tls::loader();
        let prefix = loader.map_or(0, |l| (l.prefix)());
        let region_len = prefix + tmpl.region_len() as usize;
        let stack = self.mmap(
            0,
            stack_mapping_len,
            crate::mem::PROT_READ | crate::mem::PROT_WRITE,
            crate::mem::MAP_ANONYMOUS | crate::mem::MAP_PRIVATE | crate::mem::MAP_NORESERVE,
            -1,
            0,
        )?;
        let region = match self.mmap(
            0,
            region_len,
            crate::mem::PROT_READ | crate::mem::PROT_WRITE,
            crate::mem::MAP_ANONYMOUS | crate::mem::MAP_PRIVATE,
            -1,
            0,
        ) {
            Ok(region) => region,
            Err(err) => {
                let _ = self.munmap(stack, stack_mapping_len);
                return Err(err);
            }
        };
        // SAFETY: the region is THIS process's own fresh mapping; the
        // template lies inside the image's loaded writable segment.
        let built = unsafe {
            let dst = core::slice::from_raw_parts_mut(region as *mut u8, region_len);
            let init: &[u8] = if tmpl.filesz == 0 {
                &[]
            } else {
                core::slice::from_raw_parts(tmpl.vaddr as usize as *const u8, tmpl.filesz as usize)
            };
            nomad::tls::fill_region(&mut dst[prefix..], (region + prefix) as u64, &tmpl, init)
                .ok()
                .filter(|&tp| loader.is_none_or(|l| (l.lay_out)(region, region_len, tp)))
        };
        let tls = match built {
            Some(tp) => tp as usize,
            None => {
                let _ = self.munmap(region, region_len);
                let _ = self.munmap(stack, stack_mapping_len);
                return Err(Errno::InVal);
            }
        };
        let id = self.threads.fresh_id();
        // SAFETY: the two pages are THIS process's own fresh mappings.
        unsafe {
            core::ptr::write_volatile((tls + crate::thread::tls::SELF) as *mut u64, tls as u64);
            core::ptr::write_volatile((tls + crate::thread::tls::FUNC) as *mut usize, func as usize);
            core::ptr::write_volatile((tls + crate::thread::tls::ARG) as *mut usize, arg);
            core::ptr::write_volatile(
                (tls + crate::thread::tls::FLAGS) as *mut u64,
                u64::from(attr.detached == crate::thread::CREATE_DETACHED),
            );
            core::ptr::write_volatile((tls + crate::thread::tls::ID) as *mut u64, id);
            core::ptr::write_volatile((tls + crate::thread::tls::STACK_BASE) as *mut u64, stack as u64);
            core::ptr::write_volatile(
                (tls + crate::thread::tls::STACK_SIZE) as *mut u64,
                stack_size as u64,
            );
            for k in 0..crate::thread::KEYS_MAX {
                core::ptr::write_volatile((tls + crate::thread::tls::KEYS + k * 8) as *mut usize, 0);
            }
        }
        let spec = crate::thread::ThreadSpec {
            tls_va: tls as u64,
            entry: crate::real::thread_trampoline_va(),
            // TASK_CTX_REGS enters directly. Leave the return-address slot
            // so the C ABI sees rsp % 16 == 8 at the trampoline entry.
            sp: (stack + stack_size - core::mem::size_of::<usize>()) as u64,
            upcall_stack: stack + stack_size,
            prio: attr.prio,
        };
        let handles = match self.planes.thread().thread_spawn(&spec) {
            Ok(handles) => handles,
            Err(e) => {
                let _ = self.munmap(region, region_len);
                let _ = self.munmap(stack, stack_mapping_len);
                return Err(e);
            }
        };
        self.threads.add(crate::thread::ThreadRow {
            id,
            tls: tls as u64,
            stack_base: stack as u64,
            stack_size: stack_mapping_len,
            handles,
            detached: attr.detached == crate::thread::CREATE_DETACHED,
        });
        *out = tls as u64;
        Ok(())
    }

    pub fn pthread_join(&mut self, t: u64) -> Result<usize, Errno> {
        let handles = self.pthread_join_begin(t)?;
        let waited = self.planes.thread().thread_wait(handles);
        self.pthread_join_finish(t, waited)
    }

    /// Reserve the join under the global lock. The caller waits on the
    /// captured handles after releasing the lock.
    pub fn pthread_join_begin(&mut self, t: u64) -> Result<crate::thread::ThreadHandles, Errno> {
        let row = self.threads.by_tls(t).ok_or(Errno::Srch)?;
        if row.detached {
            return Err(Errno::InVal);
        }
        if self.planes.thread().self_tls() == t {
            return Err(Errno::DeadLk);
        }
        if !self.threads.mark_joining(t) {
            return Err(Errno::InVal);
        }
        Ok(row.handles)
    }

    /// Complete the reserved join under the lock. Only a successful kernel
    /// wait allows the retval to be read and the thread's resources freed.
    pub fn pthread_join_finish(&mut self, t: u64, waited: Result<(), Errno>) -> Result<usize, Errno> {
        if !self.threads.is_joining(t) {
            return Err(Errno::InVal);
        }
        if let Err(e) = waited {
            self.threads.clear_joining(t);
            return Err(e);
        }
        let row = self.threads.remove(t).ok_or(Errno::Srch)?;
        let retval = unsafe {
            core::ptr::read_volatile((t as usize + crate::thread::tls::RETVAL) as *const usize)
        };
        self.reap_thread(row);
        self.reap_detached_threads();
        Ok(retval)
    }

    pub fn pthread_detach(&mut self, t: u64) -> Result<(), Errno> {
        if self.threads.is_joining(t) {
            return Err(Errno::InVal);
        }
        let row = self.threads.by_tls_mut(t).ok_or(Errno::Srch)?;
        if row.detached {
            return Err(Errno::InVal);
        }
        row.detached = true;
        self.reap_detached_threads();
        Ok(())
    }

    fn reap_detached_threads(&mut self) {
        let plane = self.planes.thread();
        let finished: Vec<u64> = self.threads.detached()
            .filter(|row| plane.thread_poll_exit(row.handles))
            .map(|row| row.tls)
            .collect();
        for t in finished {
            if let Some(row) = self.threads.remove(t) {
                self.reap_thread(row);
            }
        }
    }

    fn reap_thread(&mut self, row: crate::thread::ThreadRow) {
        self.planes.thread().thread_reap(row.handles);
        let _ = self.munmap(row.stack_base as usize, row.stack_size);
        let tmpl = self.tls_template();
        let mut prefix = 0;
        if let Some(loader) = nomad::tls::loader() {
            // SAFETY: the kernel has said that the thread is gone.
            unsafe { (loader.bury)(row.tls) };
            prefix = (loader.prefix)();
        }
        let start = row.tls as usize - tmpl.tp_offset() as usize - prefix;
        let _ = self.munmap(start, prefix + tmpl.region_len() as usize);
    }

    /// `pthread_self(3)`: the plane's own word (the real reads
    /// `fs:[0]` — the TLS block's self word; the main thread answers
    /// its standing zero).
    pub fn pthread_self(&mut self) -> u64 {
        self.planes.thread().self_tls()
    }

    /// Publish the return value and run TLS destructors before the caller
    /// enters `TASK_EXIT`. The kernel sends a separate exit notification.
    pub fn pthread_exit_state(&mut self, t: u64, retval: usize) {
        unsafe {
            core::ptr::write_volatile(
                (t as usize + crate::thread::tls::RETVAL) as *mut usize,
                retval,
            );
        }
        // POSIX PTHREAD_DESTRUCTOR_ITERATIONS = 4.
        const PTHREAD_DESTRUCTOR_ITERATIONS: usize = 4;
        for _ in 0..PTHREAD_DESTRUCTOR_ITERATIONS {
            let mut ran = 0;
            for k in 0..crate::thread::KEYS_MAX {
                let slot = (t as usize + crate::thread::tls::KEYS + k * 8) as *mut usize;
                let v = unsafe { core::ptr::read_volatile(slot) };
                if v == 0 {
                    continue;
                }
                if let Some(d) = self.threads.key_dtor(k) {
                    unsafe { core::ptr::write_volatile(slot, 0) };
                    (d.0)(v as *mut core::ffi::c_void);
                    ran += 1;
                }
            }
            if ran == 0 {
                break;
            }
        }
        self.reap_detached_threads();
    }

    /// `pthread_key_create(3)` (the book's key table — the global
    /// lock's own row).
    pub fn pthread_key_create(
        &mut self,
        dtor: Option<extern "C" fn(*mut core::ffi::c_void)>,
    ) -> Result<usize, Errno> {
        self.threads.key_create(dtor.map(crate::thread::KeyDtor))
    }

    /// `pthread_key_delete(3)`.
    pub fn pthread_key_delete(&mut self, key: usize) -> Result<(), Errno> {
        self.threads.key_delete(key)
    }

    /// `pthread_setspecific(3)`: the CURRENT thread's own slot (the
    /// block is the plane's `self_tls` word).
    pub fn pthread_setspecific(&mut self, key: usize, value: usize) -> Result<(), Errno> {
        if !self.threads.key_active(key) {
            return Err(Errno::InVal);
        }
        let t = self.planes.thread().self_tls() as usize;
        if t == 0 {
            return Err(Errno::Srch); // no TLS plane on the main thread's word
        }
        unsafe {
            core::ptr::write_volatile(
                (t + crate::thread::tls::KEYS + key * 8) as *mut usize,
                value,
            );
        }
        Ok(())
    }

    /// `pthread_getspecific(3)`.
    pub fn pthread_getspecific(&mut self, key: usize) -> usize {
        let t = self.planes.thread().self_tls() as usize;
        if t == 0 || key >= crate::thread::KEYS_MAX {
            return 0;
        }
        unsafe {
            core::ptr::read_volatile((t + crate::thread::tls::KEYS + key * 8) as *const usize)
        }
    }

    // -- the birth blob's adoption (W2's consumer half) -----------------

    /// The birth blob's parse-and-adopt (the composition root's word,
    /// the C `posix_birth_blob`): the `ROLE_ARGV` window's bytes —
    /// argv rows seed the cmdline, envp rows seed the environment,
    /// and fd rows are adopted by their **plane words** (the fdmap
    /// round's v5): an `Fs` row installs a file description (the
    /// shared session's handle, the cursor snapshot restored), a
    /// `Console` row a console slot, the three well rows their
    /// wells; two rows with one handle alias ONE description (the
    /// `Dup` actions' in-child dup2 shape, the cursor shared). Under
    /// the `map` marker the blob's map IS the child's whole fd
    /// table: the born stdio trio (0/1/2) frees first — a row that
    /// claims a slot replaces whatever was born there, a slot with
    /// no row stays free (a redirected or closed stdio rides the map
    /// as its own word). The loader's old marker-less blobs keep the
    /// born trio and adopt their rows on top.
    pub fn adopt_birth_blob(&mut self, blob: &[u8]) -> Result<(), Errno> {
        let birth = crate::task::parse_birth_blob(blob)?;
        if let Some(sig) = &birth.signals {
            self.signals.with(|b| b.adopt_birth(sig));
        }
        if !birth.argv.is_empty() {
            let mut b = Vec::new();
            for a in &birth.argv {
                b.extend_from_slice(a.as_bytes());
                b.push(0);
            }
            self.set_cmdline(&b);
        }
        if !birth.envp.is_empty() {
            let mut b = Vec::new();
            for e in &birth.envp {
                b.extend_from_slice(e.as_bytes());
                b.push(0);
            }
            self.seed_environ(&b);
        }
        // One it may not see: the root, as without a word.
        if let Some(cwd) = &birth.cwd {
            let _ = self.chdir(cwd);
        }
        // The authoritative word: the born trio frees unless a row
        // claims it (an empty authoritative map is a child with
        // nothing open — the honest word, never a console that was
        // never given).
        if birth.map {
            for fd in 0..3u32 {
                let _ = self.table.free(fd as usize);
            }
        }
        // The shared-cursor word: one handle, one description — rows
        // repeating a handle alias the first adoption's description.
        let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
        let mut pipe_seen: BTreeMap<u64, usize> = BTreeMap::new();
        let mut pair_seen: BTreeMap<(u64, u64), usize> = BTreeMap::new();
        let mut net_seen: BTreeMap<u64, usize> = BTreeMap::new();
        let mut memfd_seen: BTreeMap<u64, usize> = BTreeMap::new();
        let mut pipes: BTreeMap<u64, crate::task::SharedPipe> = BTreeMap::new();
        let mut pty_seen: BTreeMap<(u64, u8), usize> = BTreeMap::new();
        for r in &birth.fds {
            if r.fd < 0 || r.fd >= crate::table::FD_MAX as i32 {
                return Err(Errno::BadF);
            }
            let fd = r.fd as usize;
            match r.plane {
                crate::task::PLANE_CONSOLE => {
                    self.table.install(fd, Tty::open(r.flags))?;
                }
                crate::task::PLANE_PIPE => {
                    // B.3: one end of a pipe the manager owns; rows of the
                    // same pipe end share one description.
                    if let Some(src) = pipe_seen.get(&r.handle).copied() {
                        self.table.alias(src, fd)?;
                    } else {
                        let p = match pipes.get(&(r.handle >> 2)) {
                            Some(p) => *p,
                            None => {
                                let p = self.planes.task().pipe_adopt(r.handle >> 2)?;
                                pipes.insert(r.handle >> 2, p);
                                p
                            }
                        };
                        let ino = 0x7000_0000 | (r.handle >> 2);
                        match crate::pipe::adopted(ino, p, r.handle & 3) {
                            Ok(w) => self.table.install(fd, OpenFile::new(w, fs::FS_KIND_FILE, r.flags))?,
                            Err(rd) => self.table.install(fd, OpenFile::new(rd, fs::FS_KIND_FILE, r.flags))?,
                        }
                        pipe_seen.insert(r.handle, fd);
                    }
                }
                crate::task::PLANE_MEMFD => {
                    // A shared memory object (PM v14): srv-exec made it
                    // ours (one reference: one description).
                    match memfd_seen.get(&r.handle).copied() {
                        Some(src) => self.table.alias(src, fd)?,
                        None => {
                            let file = OpenFile::new(crate::memfd::Memfd::new(r.handle), fs::FS_KIND_FILE, r.flags);
                            file.cursor.set(r.cursor);
                            self.table.install(fd, file)?;
                            memfd_seen.insert(r.handle, fd);
                        }
                    }
                }
                crate::task::PLANE_NET => {
                    // A srv-net socket (PM v13): the lane the manager
                    // made ours too; rows naming one lane share one
                    // description. No net plane here: the socket answers
                    // EIO, the birth goes on.
                    match net_seen.get(&r.handle).copied().filter(|_| r.handle != 0) {
                        Some(src) => self.table.alias(src, fd)?,
                        None => {
                            let id = self.next_row_id();
                            let socket = crate::netsock::Socket::adopted(id, self.port_salt, r.kind, r.handle, r.cursor);
                            self.table.install(fd, OpenFile::new(socket, fs::FS_KIND_FILE, r.flags))?;
                            net_seen.insert(r.handle, fd);
                        }
                    }
                }
                crate::task::PLANE_PTY => {
                    // A PTY's side: its two rings and the state object;
                    // rows naming one side share one description.
                    let id = r.cursor >> 32;
                    let (rw, ww) = (r.handle, r.cursor & 0xffff_ffff);
                    let master = r.kind == crate::pty::KIND_MASTER;
                    if let Some(src) = pty_seen.get(&(id, r.kind)).copied() {
                        self.table.alias(src, fd)?;
                    } else {
                        let mut ring = |word: u64| -> Result<crate::task::SharedPipe, Errno> {
                            if let Some(p) = pipes.get(&(word >> 2)) {
                                return Ok(*p);
                            }
                            let p = self.planes.task().pipe_adopt(word >> 2)?;
                            pipes.insert(word >> 2, p);
                            Ok(p)
                        };
                        let (rx, tx) = (ring(rw)?, ring(ww)?);
                        let core = match self.ptys.get(&id).and_then(|w| w.upgrade()) {
                            Some(core) => {
                                core.join(r.kind, rx, rw & 3, tx, ww & 3)?;
                                core
                            }
                            None => {
                                let core = crate::pty::PtyCore::adopt(&mut self.cx(false), id, r.kind, rx, rw & 3, tx, ww & 3)?;
                                self.ptys.insert(id, alloc::rc::Rc::downgrade(&core));
                                core
                            }
                        };
                        core.opened(master);
                        let file: OpenFile = if master {
                            OpenFile::new(crate::pty::Master(core), crate::devfs::NODE_CHAR, r.flags & !O_CLOEXEC)
                        } else {
                            OpenFile::new(crate::pty::Slave(core), crate::devfs::NODE_CHAR, r.flags & !O_CLOEXEC)
                        };
                        self.table.install(fd, file)?;
                        pty_seen.insert((id, r.kind), fd);
                    }
                }
                crate::task::PLANE_SOCKPAIR => {
                    // One end of a socket pair: its read ring and its
                    // write ring; rows naming the same pair end share one
                    // description.
                    if let Some(src) = pair_seen.get(&(r.handle, r.cursor)).copied() {
                        self.table.alias(src, fd)?;
                    } else {
                        let mut ring = |word: u64| -> Result<Option<crate::task::SharedPipe>, Errno> {
                            if word == 0 {
                                return Ok(None);
                            }
                            if let Some(p) = pipes.get(&(word >> 2)) {
                                return Ok(Some(*p));
                            }
                            let p = self.planes.task().pipe_adopt(word >> 2)?;
                            pipes.insert(word >> 2, p);
                            Ok(Some(p))
                        };
                        let rx = ring(r.handle)?;
                        let tx = ring(r.cursor)?;
                        let ino = 0x7000_0000 | (r.handle.max(r.cursor) >> 2);
                        let rx = rx.and_then(|p| crate::pipe::adopted(ino, p, r.handle & 3).err());
                        let tx = tx.and_then(|p| crate::pipe::adopted(ino, p, r.cursor & 3).ok());
                        let end = crate::sockpair::SockEnd::from_ends(ino, rx, tx);
                        self.table.install(fd, OpenFile::new(end, fs::FS_KIND_FILE, r.flags))?;
                        pair_seen.insert((r.handle, r.cursor), fd);
                    }
                }
                word if let Some(well) = Well::inherited(word) => {
                    self.table.install(fd, well.open(r.flags))?;
                }
                _ => {
                    // PLANE_FS (and the old 4-field rows' default word).
                    if let Some(src) = seen.get(&r.handle).copied() {
                        self.table.alias(src, fd)?;
                    } else {
                        let size = self.vfs.stat(r.handle).map_or(0, |s| s.size);
                        // An execve keeps the process's locks (srv-fs
                        // moved them): closes must drop them.
                        self.locks_used = true;
                        let file = FsFile::open(r.handle, r.kind, size, r.flags);
                        if r.cursor == nomad::birth::SHARED {
                            file.fork_shared.set(true);
                        } else {
                            file.cursor.set(r.cursor);
                        }
                        self.table.install(fd, file)?;
                        seen.insert(r.handle, fd);
                    }
                }
            }
            // The CLOEXEC bit rides only the freshly opened rows (the
            // view strips it — a dup'd sibling never shares it): the
            // child arms its own per-fd word.
            if r.flags & O_CLOEXEC != 0 {
                self.table.set_cloexec(r.fd as usize, true)?;
            }
        }
        // A session leader born on a PTY's slave no session has takes it
        // as its controlling terminal; a process of the session that has
        // it knows it as its own (`crate::pty`'s module word).
        if !pty_seen.is_empty() && self.pty_of(0).is_ok_and(|(_, m)| !m) {
            let _ = self.take_ctty(0, true);
        }
        Ok(())
    }
}

/// The dirent's `d_ino` word: the entry's own identity — the cookie's
/// stable hash serves (the server's ident row rides STAT, not the
/// listing; `d_ino` is the listing's own key).
fn dirent_ino(e: &DirEntry) -> u64 {
    e.cookie
}

/// The chown pair onto the seam's sentinel row: each `-1` (POSIX's
/// `(uid_t)-1` — "leave this field unchanged") maps to the wire's own
/// `FS_ATTR_UNSET` word, every other value to its `Option` word.
fn owner_pair(uid: i32, gid: i32) -> (Option<u64>, Option<u64>) {
    let one = |v: i32| {
        if v == -1 {
            None
        } else {
            Some(v as i64 as u64)
        }
    };
    (one(uid), one(gid))
}

/// Who owns a [`Posix`] while one of its calls waits (ROADMAP B.4 4a).
///
/// The calls that wait ([`blocking`]) try their operation on the state,
/// then sleep through [`Held::park`], holding no borrow of the state
/// meanwhile: the C surface's owner lets the state's lock go for the
/// sleep, so another thread's call goes on. `Posix` itself is an owner
/// (host tests, one thread): its park is the plain sleep.
pub trait Held<V: Vfs, C: Console, P: Planes> {
    /// The state, for one step.
    fn posix(&mut self) -> &mut Posix<V, C, P>;

    /// Sleeps until the process's wake handle rings, at most `ns`;
    /// `false` — the whole time went by.
    fn park(&mut self, ns: u64) -> Result<bool, Errno>;

    /// A stopped process's sleep ([`blocking::stop`]): like
    /// [`Self::park`], but an owner that can keeps the state's lock, so
    /// the other threads' calls stop too.
    fn stop_wait(&mut self, ns: u64) {
        let _ = self.park(ns);
    }
}

impl<V: Vfs, C: Console, P: Planes> Held<V, C, P> for Posix<V, C, P> {
    fn posix(&mut self) -> &mut Self {
        self
    }

    fn park(&mut self, ns: u64) -> Result<bool, Errno> {
        self.planes.sleeper().wait_ns(ns)
    }
}

/// The calls that wait, over any [`Held`] owner of the state.
pub mod blocking {
    use super::*;

    /// Waits for `op` ([`crate::wait`]): tries it until it answers
    /// anything but `EAGAIN`. `None` — the clock passed `until` (ns)
    /// first. Signals are delivered between the tries. The state is
    /// not borrowed while the owner parks.
    pub fn block<V: Vfs, C: Console, P: Planes, T>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        until: Option<u64>,
        on_signal: OnSignal,
        mut op: impl FnMut(&mut Posix<V, C, P>, &mut Wakes) -> Result<T, Errno>,
    ) -> Result<Option<T>, Errno> {
        let mut over = false;
        let mut unrung = false;
        crate::pipe::new_wait_epoch();
        loop {
            let (mut got, all) = {
                let p = h.posix();
                let mut wakes = Wakes::default();
                let mut got = op(p, &mut wakes);
                if matches!(got, Err(Errno::Again)) && p.poll_gate() {
                    got = Err(Errno::Intr);
                }
                (got, wakes.all)
            };
            // Handlers run here, between the tries, with no borrow of
            // the state (ROADMAP B.4 4b).
            if deliver(h) && matches!(got, Err(Errno::Again)) {
                got = Err(Errno::Intr);
            }
            if unrung && !matches!(got, Err(Errno::Again)) {
                nomad::log::log(b"libposix: missed wake");
            }
            unrung = false;
            match got {
                Err(Errno::Again) => {}
                Err(Errno::Intr) => match on_signal {
                    OnSignal::Retry => continue,
                    OnSignal::Restart if h.posix().take_restart() => continue,
                    _ => return Err(Errno::Intr),
                },
                got => return got.map(Some),
            }
            if over {
                return Ok(None);
            }
            let ns = {
                let p = h.posix();
                let now = p.planes.clock().now_ns()?;
                let longest = if all { CHECK_NS } else { POLL_NS };
                let first = [until, p.alarm_at].into_iter().flatten().min();
                first.map_or(longest, |at| at.saturating_sub(now).min(longest))
            };
            let rang = ns > 0 && h.park(ns)?;
            // By the clock: a sleep may end early.
            let after = h.posix().planes.clock().now_ns()?;
            over = until.is_some_and(|at| at <= after);
            unrung = !rang && all && ns == CHECK_NS;
            if unrung {
                crate::pipe::new_wait_epoch();
            }
        }
    }

    /// Delivers the signals that are due, lowest first: each handler
    /// runs with no borrow of the state (the C surface's owner lets the
    /// lock go for it too), one that ends the process exits here
    /// ([`crate::task::signal_exit_word`]). `true` — a handler ran. ROADMAP B.4 4b: the poll
    /// points only notice; this is where delivery happens — between a
    /// wait's tries and when a C call returns.
    pub fn deliver<V: Vfs, C: Console, P: Planes>(h: &mut (impl Held<V, C, P> + ?Sized)) -> bool {
        let signals = h.posix().signals;
        signals.deliver(&mut |fate| match fate {
            crate::signal::Fate::Term(sig) => h.posix().planes.task().exit(crate::task::signal_exit_word(sig)),
            crate::signal::Fate::Stop(sig) => stop(h, sig),
        })
    }

    /// Job control: the process stops on `sig` until a `SIGCONT`. The
    /// manager hears it (the launcher's `WUNTRACED` and `SIGCHLD`); the
    /// caller keeps the state's lock meanwhile, so the process's other
    /// calls wait too, and no handler runs. The door is drained for the
    /// continue; other signals stay pending until then. `SIGKILL` is the
    /// manager's: it ends the task where it stands.
    pub fn stop<V: Vfs, C: Console, P: Planes>(h: &mut (impl Held<V, C, P> + ?Sized), sig: i32) {
        // Every other thread stops too: the hold first, then a kick into
        // each one's upcall, which waits there while held (the main
        // thread, when it is not this one, the manager kicks at the
        // report).
        h.posix().planes.task().hold_threads(true);
        let mut at = 0;
        while let Some(t) = h.posix().threads.handles_at(at) {
            h.posix().planes.thread().kick(t);
            at += 1;
        }
        h.posix().planes.task().report_stopped(sig);
        let signals = h.posix().signals;
        signals.with(|b| b.stopped = true);
        loop {
            h.posix().planes.task().drain_signals(&mut |w| {
                let _ = signals.with(|b| b.enqueue_word(w));
            });
            if signals.with(|b| b.take_continue()) {
                break;
            }
            h.stop_wait(20_000_000);
        }
        signals.with(|b| b.stopped = false);
        h.posix().planes.task().hold_threads(false);
    }

    /// Waits for `op` on `fd`, unless the descriptor is `O_NONBLOCK`:
    /// then its `EAGAIN` is the answer.
    pub fn block_on<V: Vfs, C: Console, P: Planes, T>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        fd: i32,
        mut op: impl FnMut(&mut Posix<V, C, P>) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        if h.posix().nonblocking(fd) {
            loop {
                let got = op(h.posix());
                if matches!(got, Err(Errno::Intr)) {
                    deliver(h);
                    if h.posix().take_restart() {
                        continue;
                    }
                }
                return got;
            }
        }
        let got = block(h, None, OnSignal::Restart, |p, wakes| {
            let got = op(p);
            wakes.all = matches!(got, Err(Errno::Again)) && p.rings(fd);
            got
        })?;
        got.ok_or(Errno::Again)
    }

    /// [`Posix::connect`], waiting for a TCP handshake. A non-blocking
    /// one answers `EINPROGRESS` and goes on.
    pub fn connect_wait<V: Vfs, C: Console, P: Planes>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        fd: i32,
        addr: &crate::netsock::SockaddrIn,
    ) -> Result<(), Errno> {
        let p = h.posix();
        p.connect(fd, addr)?;
        if !p.sock_is_stream(fd)? {
            return Ok(());
        }
        if p.nonblocking(fd) {
            return match p.stream_connect_pending(fd) {
                Ok(true) => Ok(()),
                Ok(false) | Err(Errno::Intr) => Err(Errno::InProgress),
                Err(e) => Err(e),
            };
        }
        block_on(h, fd, |p| match p.stream_connect_pending(fd)? {
            true => Ok(()),
            false => Err(Errno::Again),
        })
    }

    /// The IPv4 address of a host name (`EAGAIN`: no answer in 15 s).
    pub fn resolve4<V: Vfs, C: Console, P: Planes>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        name: &str,
    ) -> Result<[u8; 4], Errno> {
        let p = h.posix();
        let query = p.dns_start(name)?;
        let until = p.planes.clock().now_ns()?.saturating_add(15_000_000_000);
        let got = block(h, Some(until), OnSignal::Retry, |p, wakes| {
            let got = p.dns_poll(query);
            wakes.all = p.planes.net().is_some_and(|net| net.rings());
            got
        })?;
        got.ok_or(Errno::Again)
    }

    /// `poll(2)` with its timeout in milliseconds (negative: none).
    pub fn poll_wait<V: Vfs, C: Console, P: Planes>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        fds: &mut [PollFd],
        timeout: i32,
    ) -> Result<usize, Errno> {
        let until = match u64::try_from(timeout) {
            Ok(ms) => Some(h.posix().planes.clock().now_ns()?.saturating_add(ms * 1_000_000)),
            Err(_) => None,
        };
        let got = block(h, until, OnSignal::Fail, |p, wakes| {
            let got = p.poll(fds)?;
            wakes.all = fds.iter().all(|f| f.fd < 0 || p.rings(f.fd));
            match got {
                0 => Err(Errno::Again),
                n => Ok(n),
            }
        })?;
        Ok(got.unwrap_or(0))
    }

    /// `nanosleep(2)`: a caught signal ends it with `EINTR` and the
    /// time left in `rem`.
    pub fn nanosleep<V: Vfs, C: Console, P: Planes>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        req: &crate::stat::Timespec,
        rem: Option<&mut crate::stat::Timespec>,
    ) -> Result<(), Errno> {
        if req.tv_sec < 0 || !(0..1_000_000_000).contains(&req.tv_nsec) {
            return Err(Errno::InVal);
        }
        let ns = (req.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(req.tv_nsec as u64);
        let until = h.posix().planes.clock().now_ns()?.saturating_add(ns);
        let slept = block(h, Some(until), OnSignal::Fail, |_, wakes| {
            wakes.all = true;
            Err::<(), _>(Errno::Again)
        });
        if let (Err(Errno::Intr), Some(rem)) = (&slept, rem) {
            let left = until.saturating_sub(h.posix().planes.clock().now_ns()?);
            rem.tv_sec = (left / 1_000_000_000) as i64;
            rem.tv_nsec = (left % 1_000_000_000) as i64;
        }
        slept.map(|_| ())
    }

    /// `fcntl(F_SETLKW)`: `F_SETLK` until the range is free. srv-fs has
    /// no waiting queue yet, so this polls (1 ms growing to 50 ms
    /// between tries); a caught signal ends it with `EINTR`. No
    /// fairness and no `EDEADLK` until the server queues the waiters.
    pub fn setlkw<V: Vfs, C: Console, P: Planes>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        fd: i32,
        fl: &mut Flock,
    ) -> Result<(), Errno> {
        let mut pause_ns: i64 = 1_000_000;
        loop {
            match h.posix().fcntl_lock(fd, F_SETLK, fl) {
                Err(Errno::Again) => {}
                done => return done,
            }
            let nap = crate::stat::Timespec { tv_sec: 0, tv_nsec: pause_ns };
            nanosleep(h, &nap, None)?;
            pause_ns = (pause_ns * 2).min(50_000_000);
        }
    }

    /// `pause(2)`: waits for a signal handler to run, then `EINTR`.
    pub fn pause<V: Vfs, C: Console, P: Planes>(h: &mut (impl Held<V, C, P> + ?Sized)) -> Result<(), Errno> {
        block(h, None, OnSignal::Fail, |_, wakes| {
            wakes.all = true;
            Err::<(), _>(Errno::Again)
        })
        .map(|_| ())
    }

    /// `sigsuspend(2)` ([`pause`]) and `ppoll(2)` ([`poll_wait`]): `mask`
    /// blocks and the wait begins in one step, so a signal the caller held
    /// back until now cannot slip in between and leave it waiting. The
    /// former mask is back at the end.
    pub fn under_mask<V: Vfs, C: Console, P: Planes, H: Held<V, C, P> + ?Sized, T>(
        h: &mut H,
        mask: crate::signal::Sigset,
        wait: impl FnOnce(&mut H) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        use crate::signal::{SIG_SETMASK, Sigset};
        let signals = h.posix().signals;
        let mut was = Sigset::empty();
        signals.with(|b| b.set_mask(SIG_SETMASK, Some(&mask), Some(&mut was)))?;
        let waited = wait(h);
        signals.with(|b| b.set_mask(SIG_SETMASK, Some(&was), None))?;
        waited
    }

    /// [`Posix::waitpid`]: the blocking form waits for the child's
    /// death word.
    pub fn waitpid<V: Vfs, C: Console, P: Planes>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        pid: u64,
        nohang: bool,
    ) -> Result<Option<crate::task::WaitWord>, Errno> {
        wait_child(h, pid, nohang, false)
    }

    /// `waitpid`/`waitid` for an ended child: `pid` 0 or `u64::MAX` —
    /// any. `keep` (`WNOWAIT`) answers the child and leaves it
    /// waitable.
    pub fn wait_child<V: Vfs, C: Console, P: Planes>(
        h: &mut (impl Held<V, C, P> + ?Sized),
        pid: u64,
        nohang: bool,
        keep: bool,
    ) -> Result<Option<crate::task::WaitWord>, Errno> {
        let p = h.posix();
        let pid = if pid == u64::MAX { 0 } else { pid };
        // A group wait (process model C): only the manager knows who is
        // in the group — a child may have moved itself. The job-control
        // words (process model Г) ride beside the pid.
        let group = pid & crate::task::WAIT_GROUP != 0;
        let bare = pid & !crate::task::WAIT_FLAGS;
        if p.children.is_empty() || (!group && !p.children.iter().any(|c| *c == bare || bare == 0)) {
            return Err(Errno::Child);
        }
        // `WNOWAIT` is the manager's: it keeps the zombie, or the stop or
        // continue unreported, where every later wait — by pid, any or
        // group — finds it; nothing here retires.
        let (pid, local_keep) = if keep { (pid | crate::task::WAIT_KEEP, None) } else { (pid, Some(false)) };
        if nohang {
            let got = p.planes.task().wait(pid);
            return p.reaped_or_peeked(got, local_keep);
        }
        block(h, None, OnSignal::Restart, |p, wakes| {
            let (got, rings) = p.planes.task().wait_ringing(pid)?;
            wakes.all = rings;
            p.reaped_or_peeked(Ok(got), local_keep)?.ok_or(Errno::Again)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `struct flock` ranges: a length runs forward, zero to the end of
    /// any size, a negative one ends before the start; nothing starts
    /// before byte 0 or runs past `off_t`.
    #[test]
    fn flock_ranges_resolve_to_inclusive_spans() {
        assert_eq!(lock_range(0, 10, 5), Ok((10, 14)));
        assert_eq!(lock_range(100, -10, 0), Ok((90, u64::MAX)));
        assert_eq!(lock_range(100, 0, -10), Ok((90, 99)));
        assert_eq!(lock_range(0, 0, -1), Err(Errno::InVal));
        assert_eq!(lock_range(5, -10, 1), Err(Errno::InVal));
        assert_eq!(lock_range(0, 5, -10), Err(Errno::InVal));
        assert_eq!(lock_range(i64::MAX, 1, 1), Err(Errno::InVal));
        assert_eq!(lock_range(i64::MAX - 1, 0, 2), Ok(((i64::MAX - 1) as u64, i64::MAX as u64)));
        assert_eq!(core::mem::size_of::<Flock>(), 32, "musl x86-64's struct flock");
    }

    /// The musl O_* row, frozen exactly where the tarball spells it.
    #[test]
    fn the_o_row_is_musls_own_bits() {
        assert_eq!(O_RDONLY, 0);
        assert_eq!(O_WRONLY, 1);
        assert_eq!(O_RDWR, 2);
        assert_eq!(O_ACCMODE, 3);
        assert_eq!(O_CREAT, 0o100);
        assert_eq!(O_EXCL, 0o200);
        assert_eq!(O_TRUNC, 0o1000);
        assert_eq!(O_APPEND, 0o2000);
        assert_eq!(O_NONBLOCK, 0o4000);
        assert_eq!(O_DIRECTORY, 0o200000);
        assert_eq!(O_NOFOLLOW, 0o400000);
        assert_eq!(O_CLOEXEC, 0o2000000);
        assert_eq!(AT_FDCWD, -100);
        // The fcntl/poll rows, frozen the same way.
        assert_eq!(F_DUPFD, 0);
        assert_eq!(F_GETFD, 1);
        assert_eq!(F_SETFD, 2);
        assert_eq!(F_GETFL, 3);
        assert_eq!(F_SETFL, 4);
        assert_eq!(F_DUPFD_CLOEXEC, 1030);
        assert_eq!(FD_CLOEXEC, 1);
        assert_eq!(POLLIN, 0x001);
        assert_eq!(POLLOUT, 0x004);
        assert_eq!(POLLERR, 0x008);
        assert_eq!(POLLNVAL, 0x020);
    }
}

/// A `struct flock` range as srv-fs's inclusive `[start, end]`
/// (`end` = `u64::MAX`: to the end of any size). A start before byte 0
/// is `EINVAL`; a range past `off_t` is `EOVERFLOW`'s, answered `EINVAL`
/// here as musl's callers treat both alike.
pub fn lock_range(base: i64, start: i64, len: i64) -> Result<(u64, u64), Errno> {
    let first = base.checked_add(start).ok_or(Errno::InVal)?;
    let (first, end) = if len > 0 {
        (first, first.checked_add(len - 1).ok_or(Errno::InVal)? as u64)
    } else if len == 0 {
        (first, u64::MAX)
    } else {
        let from = first.checked_add(len).ok_or(Errno::InVal)?;
        if first == 0 {
            return Err(Errno::InVal);
        }
        (from, (first - 1) as u64)
    };
    if first < 0 {
        return Err(Errno::InVal);
    }
    Ok((first as u64, end))
}
