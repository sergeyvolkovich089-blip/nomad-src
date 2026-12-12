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
//! One fd table, every plane ([`Plane`] in `table.rs`): the FS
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
//! The v10 round grew the **fork/exec relay** (the task module's own
//! design): `fork` — the spawn of a fork-child of the same module
//! with the fd row conveyed as `Dup` actions (the one-shot
//! child-latch armed from the `LIBPOSIX_FORK_PID` marker row),
//! `execve` — the respawn relay (the new image under the SAME pid,
//! then `_exit(0)`; the death watch keyed on the pid survives the
//! swap), and the pid word itself is the capability-slot index (the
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
use crate::devfs::{DevFs, NODE_CHAR, NODE_BLOCK};
use crate::environ::Environ;
use crate::errno::Errno;
use crate::path::{self, SYMLOOP_MAX};
use crate::planes::Planes;
use crate::procfs::{ProcFacts, ProcFs};
use crate::signal::{Sigaction, Sigset, SignalBroker};
use crate::stdio::Console;
use crate::stat::{
    pack_dirent, Stat, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFREG, S_IFSOCK, UTIME_NOW,
    UTIME_OMIT,
};
use crate::table::{Description, FdTable, Plane};
use crate::task::{SpawnAction, SpawnRequest};
use crate::tty::{LineEditor, StreamSession, Termios, Winsize, STUB_COLS, STUB_ROWS};
use crate::vfs::{DirEntry, NodeStat, Vfs, VfsError, READDIR_END};
use alloc::boxed::Box;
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
/// `O_DIRECTORY` (musl: 0o200000).
pub const O_DIRECTORY: i32 = 0o200000;
/// `O_NOFOLLOW` (musl: 0o400000).
pub const O_NOFOLLOW: i32 = 0o400000;
/// `O_CLOEXEC` (musl: 0o2000000) — stored on the description's own
/// `O_*` row and honored since the v10 exec round: a fork-child's
/// fd-actions builder and `execve`'s respawn relay skip every fd
/// carrying it (`FD_CLOEXEC` is the same word on the fd-flags side).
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
/// `FD_CLOEXEC` (musl: 1) — the one fd flag this vocabulary owns:
/// stored via `F_SETFD` and honored since the v10 exec round (the
/// fork/exec fd-actions builders skip the rows that carry it).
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
    /// The /proc renderer (stateless).
    procfs: ProcFs,
    /// The pipe ring table.
    pipes: crate::pipe::PipeTable,
    /// The socket slot table.
    socks: crate::netsock::SockTable,
    /// The process's own environment block.
    environ: Environ,
    /// The process's own cmdline blob (NUL-separated argv — the
    /// composition root seeds it; `/proc/self/cmdline` renders it).
    cmdline: Vec<u8>,
    /// The weak entropy well (`/dev/urandom`'s own core).
    entropy: crate::devfs::WeakEntropy,
    /// The claimed stream sessions (the fd's `Description.handle`
    /// rows on the `Dev` plane).
    streams: BTreeMap<u64, Box<dyn StreamSession>>,
    /// The synthetic-path registry (the `Dev`/`Proc` dirs' and the
    /// proc files' own paths — the getdents/read rows need them).
    paths: BTreeMap<u64, String>,
    /// The stream/path id cursor.
    next_row: u64,
    /// The signal broker (the v9's own plane — pending set, action
    /// row, block mask; delivery at the poll points).
    signals: SignalBroker,
    /// The process's termios row (the born word: raw — the v8
    /// discipline; `ICANON` is the opt-in).
    termios: Termios,
    /// The console's line editor (ONE per process — the console is
    /// one session; every console-alias fd shares it).
    editor: LineEditor,
    /// The child registry (spawn's own words — the waitpid gate).
    children: BTreeSet<u64>,
    /// The child alias ledger (the fdmap round's word): every FS
    /// handle this process DUP'd or opened FOR a child, keyed by the
    /// child's pid — closed at the reap (the child's own closes
    /// already freed the ones it used: the server's handles are
    /// monotonic, so a stale close is a safe no-op) and on a spawn
    /// refusal (the rollback word: the child never adopted them).
    child_aliases: BTreeMap<u64, Vec<u64>>,
    /// The per-descriptor CLOEXEC set (POSIX's own word: `FD_CLOEXEC`
    /// is a **file-descriptor** flag, never the description's — `dup`
    /// fds do not share it, `close` drops it). The open-time `O_CLOEXEC`
    /// bit lands here too; the fork/exec actions builders read it.
    cloexec: BTreeSet<i32>,
    /// The fork latch: `Some(parent pid)` while THIS process is a
    /// fork-child whose first `fork()` must answer `0` (the restart
    /// model's own word — armed from the envp marker row at birth,
    /// spent once).
    fork_latch: Option<u64>,
    /// The alarm's deadline (nanoseconds on the clock's own scale;
    /// `None` = disarmed).
    alarm_at: Option<u64>,
    /// The process's umask (the v4 attribute plane's own word): the
    /// bits the create paths clear off the mode word — musl's born
    /// 0o022, `umask(2)`'s own home.
    umask: u32,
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
            procfs: ProcFs::new(),
            pipes: crate::pipe::PipeTable::new(),
            socks: crate::netsock::SockTable::new(),
            environ: Environ::new(),
            cmdline: b"\0".to_vec(),
            entropy: crate::devfs::WeakEntropy::new(seed),
            streams: BTreeMap::new(),
            paths: BTreeMap::new(),
            next_row: 1,
            signals: SignalBroker::new(),
            termios: Termios::raw(),
            editor: LineEditor::new(),
            children: BTreeSet::new(),
            child_aliases: BTreeMap::new(),
            cloexec: BTreeSet::new(),
            fork_latch: None,
            alarm_at: None,
            umask: 0o022,
            mem: MemCore::default_arena(),
            threads: crate::thread::ThreadBook::new(),
        }
    }

    #[cfg(target_os = "none")]
    pub(crate) fn attach_terminal(&mut self, console: C) {
        self.console = console;
        self.termios = Termios::cooked();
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
    /// pairs). A fork-child's blob carries the relay's marker row
    /// (`LIBPOSIX_FORK_PID=<parent>`, the task module's protocol
    /// word): the seeding parses and strips it, arming the one-shot
    /// `fork()` latch (a protocol row, never user data).
    pub fn seed_environ(&mut self, blob: &[u8]) {
        self.environ = Environ::from_blob(blob);
        if let Some(parent) = self.environ.take_fork_mark() {
            self.fork_latch = Some(parent);
        }
    }

    /// Arms the fork latch directly (the birth's own word for a
    /// composition root that knows the parent outside the envp blob —
    /// the battery's path). One-shot: the first `fork()` answers `0`.
    pub fn set_fork_mark(&mut self, parent: u64) {
        self.fork_latch = Some(parent);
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

    /// One fresh row id (the streams/paths registry's own cursor).
    fn next_row_id(&mut self) -> u64 {
        let id = self.next_row;
        self.next_row += 1;
        id
    }

    /// Registers a synthetic path (the dir/file read rows need the
    /// path back) and answers its id.
    fn reg_path(&mut self, path: &str) -> u64 {
        let id = self.next_row_id();
        self.paths.insert(id, path.to_string());
        id
    }

    /// The /dev open: the router's own half (the synthetic tree's
    /// walk — segments from `/dev` on).
    fn open_dev(&mut self, abs: &str, flags: i32) -> Result<i32, Errno> {
        // The read-only word: no creating inside the synthetic tree.
        if flags & O_CREAT != 0 {
            return Err(Errno::RoFs);
        }
        let rest = abs.strip_prefix("/dev").unwrap_or("");
        let rest = rest.trim_start_matches('/');
        if rest.is_empty() {
            // /dev itself — the root dir.
            return self.alloc_synth_dir(abs, flags);
        }
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        match segs.as_slice() {
            ["device"] => self.alloc_synth_dir(abs, flags),
            ["device", vendor] => {
                if !self.devfs.vendor_levels().iter().any(|l| l == vendor) {
                    return Err(Errno::NoEnt);
                }
                self.alloc_synth_dir(abs, flags)
            }
            ["device", vendor, device] => {
                let levels = self.devfs.device_levels(vendor);
                if !levels.iter().any(|d| d == &device.to_string()) {
                    return Err(Errno::NoEnt);
                }
                self.alloc_synth_dir(abs, flags)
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
                    let plane = match *alias {
                        "null" => Plane::Null,
                        "zero" => Plane::Zero,
                        "urandom" => Plane::Random,
                        _ => Plane::Console,
                    };
                    let fd = self.table.alloc(well_description(plane, flags))?;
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

    /// A claimed stream's fd: the session over the claimed cap, the
    /// character node's row.
    fn open_claimed_stream(&mut self, cap: u64, rdev: u64, flags: i32) -> Result<i32, Errno> {
        let session = self.planes.stream(cap)?;
        let id = self.next_row_id();
        self.streams.insert(id, session);
        match self.table.alloc(Description {
            handle: id,
            kind: NODE_CHAR,
            plane: Plane::Dev,
            flags,
            rdev,
            cursor: 0,
            size: 0,
            append: false,
            writable: flags & O_ACCMODE != O_RDONLY,
            readable: flags & O_ACCMODE != O_WRONLY,
            cookie: 0,
        }) {
            Ok(fd) => Ok(fd as i32),
            Err(e) => {
                self.streams.remove(&id);
                Err(e)
            }
        }
    }

    /// One synthetic directory fd (the /dev and /proc dirs — the
    /// getdents rows list them).
    fn alloc_synth_dir(&mut self, abs: &str, flags: i32) -> Result<i32, Errno> {
        let plane = if Self::is_dev(abs) { Plane::Dev } else { Plane::Proc };
        let id = self.reg_path(abs);
        let count = self.synth_dir_len(abs);
        match self.table.alloc(Description {
            handle: id,
            kind: fs::FS_KIND_DIR,
            plane,
            flags,
            rdev: 0,
            cursor: 0,
            size: count,
            append: false,
            writable: false,
            readable: true,
            cookie: 0,
        }) {
            Ok(fd) => Ok(fd as i32),
            Err(e) => {
                self.paths.remove(&id);
                Err(e)
            }
        }
    }

    /// The /proc open: the router's other half.
    fn open_proc(&mut self, abs: &str, flags: i32) -> Result<i32, Errno> {
        if flags & O_CREAT != 0 {
            return Err(Errno::RoFs);
        }
        if ProcFs::is_dir(abs) {
            return self.alloc_synth_dir(abs, flags);
        }
        if !ProcFs::is_file(abs) {
            // The pid gate: only `self` (the honest scope).
            if let Some(pid) = abs.strip_prefix("/proc/") {
                if pid.split('/').count() == 1 && !pid.contains('/') && pid != "self" {
                    return Err(Errno::NoEnt);
                }
            }
            return Err(Errno::NoEnt);
        }
        if flags & (O_WRONLY | O_RDWR) != 0 {
            return Err(Errno::RoFs);
        }
        let id = self.reg_path(abs);
        let size = self.proc_size(abs);
        match self.table.alloc(Description {
            handle: id,
            kind: fs::FS_KIND_FILE,
            plane: Plane::Proc,
            flags,
            rdev: 0,
            cursor: 0,
            size,
            append: false,
            writable: false,
            readable: true,
            cookie: 0,
        }) {
            Ok(fd) => Ok(fd as i32),
            Err(e) => {
                self.paths.remove(&id);
                Err(e)
            }
        }
    }

    /// The facts view — the /proc renderer's own source (copies, the
    /// one-query-apart honesty the procfs module documents).
    fn facts_view(&mut self) -> FactsView {
        let ns = self.planes.clock().now_ns().unwrap_or(0);
        let pid = self.planes.task().pid();
        FactsView {
            cmdline: self.cmdline_bytes(),
            env: self.environ.render(),
            uptime_ms: ns / 1_000_000,
            pid,
            cwd: self.cwd.clone(),
            fds: self.table.open_count(),
        }
    }

    /// The cmdline row (the argv the composition root seeded — the
    /// Environ store's twin).
    fn cmdline_bytes(&self) -> Vec<u8> {
        self.cmdline.clone()
    }

    /// One proc node's rendered size (the stat row's own word).
    fn proc_size(&mut self, abs: &str) -> u64 {
        let facts = self.facts_view();
        self.procfs.size_of(abs, &facts).unwrap_or(0)
    }

    // -- open ----------------------------------------------------------

    /// `open(2)`: resolve, follow the trailing symlink (unless
    /// `O_NOFOLLOW`), honor the `O_*` plane, hand back the descriptor.
    /// The router's half: `/dev` and `/proc` never reach the FS seam.
    /// The open-time `O_CLOEXEC` bit rides the per-fd set (POSIX's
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
            self.cloexec.insert(fd);
        }
        Ok(fd)
    }

    /// The router's own half (the wrapper above carries the CLOEXEC
    /// bit to the per-fd set).
    fn open_routed(&mut self, path: &str, flags: i32, creat_mode: u32) -> Result<i32, Errno> {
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
        let fd = match self.table.alloc(Description {
            handle,
            kind: st.kind,
            plane: Plane::Fs,
            flags,
            rdev: 0,
            cursor: 0,
            size: st.size,
            append: flags & O_APPEND != 0,
            writable: flags & O_ACCMODE != O_RDONLY,
            readable: flags & O_ACCMODE != O_WRONLY,
            cookie: 0,
        }) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = self.vfs.close(handle);
                return Err(e);
            }
        };
        Ok(fd as i32)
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
    /// the word — the born 0o666 stands, POSIX never promised more).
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
    /// open-time follow owns it). A link INTO the router's trees or a
    /// remote authority falls back to the lexical rule for the whole
    /// remaining tail (those trees are the client's own, exact there).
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
        if self.is_console_fd(fd) {
            self.cloexec.remove(&fd);
            self.table.free(fd as usize)?;
            return Ok(());
        }
        self.cloexec.remove(&fd); // the per-descriptor flag dies with the fd
        let fd = fd as usize;
        let plane = self.table.get(fd)?.plane;
        // `None` = a `dup`'d sibling keeps the row — NO backend word
        // (the handle's last alias has not gone away). `Some` = the
        // last alias: the plane's own retirement.
        match self.table.free(fd)? {
            Some(handle) => self.retire_description(plane, handle),
            None => Ok(()),
        }
    }

    /// Retire the backend resource of a description whose last fd has
    /// been closed or overwritten by `dup2`.
    fn retire_description(&mut self, plane: Plane, handle: u64) -> Result<(), Errno> {
        match plane {
            Plane::Fs => self.vfs.close(handle).map_err(|e| e.errno()),
            Plane::Dev => {
                if self.streams.remove(&handle).is_none() {
                    self.paths.remove(&handle);
                }
                Ok(())
            }
            Plane::Proc => {
                self.paths.remove(&handle);
                Ok(())
            }
            Plane::PipeRead => {
                self.pipes.close_end(handle, false);
                Ok(())
            }
            Plane::PipeWrite => {
                self.pipes.close_end(handle, true);
                Ok(())
            }
            Plane::Sock => match self.planes.net() {
                Some(net) => self.socks.close(handle, net),
                None => Err(Errno::Io),
            },
            _ => Ok(()),
        }
    }

    // -- read/write -----------------------------------------------------

    /// The poll point — the signal round's own border word: the door's
    /// drain first (the F round: every cross-process signal word the
    /// manager sent onto this process's own front-door channel — the
    /// broker lands them here), the alarm's deadline check, then the
    /// delivery loop (lowest signal first). `true` = a catch handler
    /// ran (the EINTR swap's own trigger); a default-terminative
    /// signal exits through the task plane right here (`exit(128+sig)`
    /// — the honest death, never a silent one).
    fn poll_gate(&mut self) -> bool {
        for sig in self.planes.task().drain_signals() {
            let _ = self.signals.enqueue(sig);
        }
        if let Some(deadline) = self.alarm_at {
            let now = self.planes.clock().now_ns().unwrap_or(0);
            if now >= deadline {
                self.alarm_at = None;
                let _ = self.signals.enqueue(crate::signal::SIGALRM);
            }
        }
        let mut ran = false;
        loop {
            match self.signals.deliver() {
                crate::signal::Outcome::Calm => break,
                crate::signal::Outcome::Ran => ran = true,
                crate::signal::Outcome::Dropped => {}
                crate::signal::Outcome::Term(sig) => self.planes.task().exit(128 + sig),
            }
        }
        ran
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

    /// The console plane's read: through the line editor when the
    /// console is a tty (the raw row bypasses it whole), the log
    /// console's EOF the standing word. The ISIG control characters
    /// enqueue through the broker and deliver RIGHT HERE (the ^C is
    /// the classic interrupt — its EINTR rides this very call); the
    /// echo bytes ride the OPOST writer back.
    fn console_read(&mut self, buf: &mut [u8], mut intr: bool) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.console.is_tty() {
            // The log console: no discipline, the EOF word (v8's own).
            return self.console.read(buf);
        }
        let k = self.editor.take_ready(buf);
        if k > 0 {
            return Ok(k);
        }
        if self.editor.take_eof() {
            return Ok(0);
        }
        match self.pump_console(buf.len(), &mut intr) {
            Ok(0) => return Ok(0),
            Ok(_) => {}
            Err(e) => return Err(self.eintr_word(e, intr)),
        }
        let k = self.editor.take_ready(buf);
        if k > 0 {
            return Ok(k);
        }
        if self.editor.take_eof() {
            return Ok(0);
        }
        Err(self.eintr_word(Errno::Again, intr))
    }

    fn pump_console(&mut self, limit: usize, intr: &mut bool) -> Result<usize, Errno> {
        let mut raw = [0; 256];
        let len = limit.min(raw.len());
        let n = self.console.read(&mut raw[..len])?;
        if n == 0 && !self.console.framed() {
            return Err(Errno::Again);
        }
        let out = self.editor.feed(&raw[..n], &self.termios);
        if let Some(sig) = out.signal {
            let _ = self.signals.enqueue(sig);
            // The ISIG word is immediate: the interrupt rides this
            // very call (the EINTR swap below sees it).
            *intr |= self.poll_gate();
        }
        if !out.echo.is_empty() {
            let _ = self.write_console(&out.echo);
        }
        Ok(n)
    }

    /// The console plane's write: `OPOST|ONLCR` expands the NL row
    /// (CR-NL — the terminal convention); the raw row rides whole.
    fn write_console(&mut self, data: &[u8]) -> Result<usize, Errno> {
        if self.termios.c_oflag & (crate::tty::OPOST | crate::tty::ONLCR)
            == (crate::tty::OPOST | crate::tty::ONLCR)
        {
            let mut out = Vec::new();
            out.reserve(data.len());
            for &b in data {
                if b == b'\n' {
                    out.push(b'\r');
                }
                out.push(b);
            }
            self.console.write(&out).map(|_| data.len())
        } else {
            self.console.write(data)
        }
    }

    /// `read(2)`: the cursor's read (EOF = 0 at the end), routed by
    /// the descriptor's plane — and a POLL POINT first: the signal
    /// delivery arms the `EAGAIN`→`EINTR` swap this round owns. A
    /// dir fd refuses `EISDIR`; a write-only fd refuses `EBADF`; the
    /// console plane answers the editor's word (EOF for the log,
    /// `EAGAIN` for the tty's "nothing yet").
    /// `getrandom(2)`'s core (and `/dev/urandom`'s): the kernel CSPRNG
    /// through the planes. An unseeded generator refuses `EAGAIN` —
    /// never a weaker stand-in. Only a plane with no generator at all
    /// (`NoSys`: the host fakes) uses the deterministic test well.
    pub fn random_bytes(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
        match self.planes.random(buf) {
            Err(Errno::NoSys) => {
                self.entropy.fill(buf);
                Ok(())
            }
            r => r,
        }
    }

    pub fn read(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, Errno> {
        let intr = self.poll_gate();
        if self.is_console_fd(fd) {
            return self.console_read(buf, intr);
        }
        let fd = fd as usize;
        let mut d = self.table.get(fd)?;
        if !d.readable {
            return Err(Errno::BadF);
        }
        match d.plane {
            Plane::Fs => {
                if d.kind != fs::FS_KIND_FILE && d.kind != fs::FS_KIND_SYMLINK {
                    return Err(Errno::IsDir);
                }
                let mut total = 0;
                let chunk = self.vfs.io_chunk();
                while total < buf.len() {
                    let want = (buf.len() - total).min(chunk);
                    match self.vfs.read(d.handle, d.cursor, &mut buf[total..total + want]) {
                        Ok(0) => break,
                        Ok(n) => {
                            d.cursor += n as u64;
                            total += n as usize;
                        }
                        Err(_) if total > 0 => break,
                        Err(e) => return Err(e.errno()),
                    }
                }
                self.table.set(fd, d)?;
                Ok(total)
            }
            Plane::Dev => {
                let Some(session) = self.streams.get_mut(&d.handle) else {
                    return Err(Errno::Io);
                };
                let r = session.read(buf);
                let n = match r {
                    Ok(n) => n,
                    Err(e) => return Err(self.eintr_word(e, intr)),
                };
                if n == 0 {
                    // The stream's "nothing pending" word — EAGAIN,
                    // never a lying EOF (the tty module's own rule);
                    // EINTR when a handler ran at the poll point.
                    return Err(self.eintr_word(Errno::Again, intr));
                }
                d.cursor += n as u64;
                self.table.set(fd, d)?;
                Ok(n)
            }
            Plane::Console => self.console_read(buf, intr),
            Plane::Null => Ok(0),
            Plane::Zero => {
                buf.fill(0);
                Ok(buf.len())
            }
            Plane::Random => self.random_bytes(buf).map(|()| buf.len()),
            Plane::Proc => {
                let Some(path) = self.paths.get(&d.handle).cloned() else {
                    return Err(Errno::Io);
                };
                let facts = self.facts_view();
                let Ok(bytes) = self.procfs.render(&path, &facts) else {
                    return Err(Errno::Io);
                };
                let off = (d.cursor as usize).min(bytes.len());
                let n = (bytes.len() - off).min(buf.len());
                buf[..n].copy_from_slice(&bytes[off..off + n]);
                d.cursor += n as u64;
                self.table.set(fd, d)?;
                Ok(n)
            }
            Plane::PipeWrite => Err(Errno::BadF), // a pipe's write end never reads
            Plane::PipeRead => {
                match self.pipes.read(d.handle, buf) {
                    Ok(n) => {
                        if n > 0 {
                            d.cursor += n as u64;
                            self.table.set(fd, d)?;
                        }
                        Ok(n)
                    }
                    Err(e) => Err(self.eintr_word(e, intr)),
                }
            }
            Plane::Sock => {
                let r = {
                    let Some(net) = self.planes.net() else {
                        return Err(Errno::Io);
                    };
                    if d.kind == crate::netsock::FS_KIND_STREAM {
                        self.socks.stream_recv(d.handle, buf, net)
                    } else {
                        self.socks.recv(d.handle, buf, net).map(|(n, _, _)| n)
                    }
                };
                match r {
                    Ok(n) => {
                        d.cursor += n as u64;
                        self.table.set(fd, d)?;
                        Ok(n)
                    }
                    Err(e) => Err(self.eintr_word(e, intr)),
                }
            }
        }
    }

    /// `write(2)`: the cursor's write (`O_APPEND` anchors at the size
    /// first), routed by the plane. The console plane writes the
    /// session; the synthetic trees refuse `EROFS`; a broken pipe
    /// answers `EPIPE` (no `SIGPIPE` exists to deliver).
    pub fn write(&mut self, fd: i32, data: &[u8]) -> Result<usize, Errno> {
        if self.is_console_fd(fd) {
            if self.console.framed() || self.console.is_tty() {
                return self.write_console(data);
            }
            return self.console.write(data);
        }
        let fd = fd as usize;
        let mut d = self.table.get(fd)?;
        if !d.writable {
            return Err(Errno::BadF);
        }
        match d.plane {
            Plane::Fs => {
                if d.kind != fs::FS_KIND_FILE {
                    return Err(Errno::IsDir);
                }
                if d.append {
                    d.cursor = d.size;
                }
                let mut total = 0;
                let chunk = self.vfs.io_chunk();
                while total < data.len() {
                    let want = (data.len() - total).min(chunk);
                    match self.vfs.write(d.handle, d.cursor, &data[total..total + want]) {
                        Ok(0) => {
                            if total > 0 {
                                break;
                            }
                            return Err(Errno::Io);
                        }
                        Ok(n) => {
                            d.cursor += n as u64;
                            total += n as usize;
                        }
                        Err(_) if total > 0 => break,
                        Err(e) => return Err(e.errno()),
                    }
                }
                if d.cursor > d.size {
                    d.size = d.cursor;
                }
                self.table.set(fd, d)?;
                Ok(total)
            }
            Plane::Dev => {
                let Some(session) = self.streams.get_mut(&d.handle) else {
                    return Err(Errno::Io);
                };
                let mut off = 0;
                while off < data.len() {
                    let n = session.write(&data[off..])?;
                    if n == 0 {
                        return Err(Errno::Io);
                    }
                    off += n;
                }
                d.cursor += data.len() as u64;
                self.table.set(fd, d)?;
                Ok(data.len())
            }
            Plane::Console => self.write_console(data),
            // The wells consume: the sink's own word.
            Plane::Null | Plane::Zero | Plane::Random => Ok(data.len()),
            Plane::Proc => Err(Errno::RoFs),
            Plane::PipeRead => Err(Errno::BadF), // a pipe's read end never writes
            Plane::PipeWrite => self.pipes.write(d.handle, data),
            Plane::Sock => {
                let Some(net) = self.planes.net() else {
                    return Err(Errno::Io);
                };
                let n = if d.kind == crate::netsock::FS_KIND_STREAM {
                    match self.socks.stream_send(d.handle, data, net)? {
                        // The lane's buffer is full: would block.
                        0 if !data.is_empty() => return Err(Errno::Again),
                        n => n,
                    }
                } else {
                    self.socks.send(d.handle, data, net)?
                };
                d.cursor += n as u64;
                self.table.set(fd, d)?;
                Ok(n)
            }
        }
    }

    // -- lseek ----------------------------------------------------------

    /// `lseek(2)`: `SEEK_SET`/`SEEK_CUR`/`SEEK_END` against the row's
    /// own cursor (the `dup`'d row — both descriptors share it). The
    /// device/pipe/socket words refuse `ESPIPE` (musl's non-seekable
    /// word); the proc files seek their generated bytes.
    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> Result<u64, Errno> {
        if self.is_console_fd(fd) {
            return Err(Errno::SPipe);
        }
        let fd = fd as usize;
        let mut d = self.table.get(fd)?;
        match d.plane {
            Plane::Fs | Plane::Proc => {
                let base = match whence {
                    SEEK_SET => 0,
                    SEEK_CUR => d.cursor as i64,
                    SEEK_END => d.size as i64,
                    _ => return Err(Errno::InVal),
                };
                let pos = base.checked_add(offset).ok_or(Errno::InVal)?;
                if pos < 0 {
                    return Err(Errno::InVal);
                }
                d.cursor = pos as u64;
                self.table.set(fd, d)?;
                Ok(d.cursor)
            }
            _ => Err(Errno::SPipe),
        }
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
        let new = self.table.dup(fd as usize)? as i32;
        self.cloexec.remove(&new);
        Ok(new)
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
        let retired = self.table.dup2(fd as usize, new as usize)?;
        if new != fd {
            self.cloexec.remove(&new);
            if let Some(d) = retired {
                let _ = self.retire_description(d.plane, d.handle);
            }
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
            let facts = self.facts_view();
            if ProcFs::is_dir(&resolved.abs) {
                *out = Stat::from_synth(
                    S_IFDIR,
                    ProcFs::ino_of(&resolved.abs),
                    0,
                    self.synth_dir_len(&resolved.abs),
                );
                return Ok(());
            }
            if ProcFs::is_file(&resolved.abs) {
                let size = self.procfs.size_of(&resolved.abs, &facts).unwrap_or(0);
                *out = Stat::from_synth(S_IFREG, ProcFs::ino_of(&resolved.abs), 0, size);
                return Ok(());
            }
            return Err(Errno::NoEnt);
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
        let rest = abs.strip_prefix("/dev").unwrap_or("").trim_start_matches('/');
        if rest.is_empty() {
            *out = Stat::from_synth(S_IFDIR, 0x646576, 0, self.synth_dir_len(abs));
            return Ok(());
        }
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        match segs.as_slice() {
            ["device"] => {
                *out = Stat::from_synth(S_IFDIR, 0x64657631, 0, self.synth_dir_len(abs));
                Ok(())
            }
            ["device", v] => {
                let count = self.devfs.device_levels(v).len() as u64;
                if count == 0 {
                    return Err(Errno::NoEnt);
                }
                *out = Stat::from_synth(S_IFDIR, ProcFs::ino_of(abs), 0, count);
                Ok(())
            }
            ["device", v, d] => {
                let count = self.devfs.ecam_levels(v, d).len() as u64;
                if count == 0 {
                    return Err(Errno::NoEnt);
                }
                *out = Stat::from_synth(S_IFDIR, ProcFs::ino_of(abs), 0, count);
                Ok(())
            }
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
                "null" => {
                    *out = Stat::from_char(0x6E756C6C, 1);
                    Ok(())
                }
                "zero" => {
                    *out = Stat::from_char(0x7A65726F, 2);
                    Ok(())
                }
                "urandom" => {
                    *out = Stat::from_char(0x7572616E, 3);
                    Ok(())
                }
                "console" | "tty" => {
                    *out = Stat::from_char(0x636F6E73, 0);
                    Ok(())
                }
                _ => Err(Errno::NoEnt),
            },
            _ => Err(Errno::NoEnt),
        }
    }

    /// `fstat(2)`: the open row's own record, routed by the plane.
    /// The console trio answers the character-device row (the POSIX
    /// tools' own word for a stdio fd — a deliberate v2 change from
    /// v1's EBADF, documented in POSIX.md).
    pub fn fstat(&mut self, fd: i32, out: &mut Stat) -> Result<(), Errno> {
        if self.is_console_fd(fd) {
            *out = Stat::from_char(0x636F6E73, 0);
            return Ok(());
        }
        let fd = fd as usize;
        let d = self.table.get(fd)?;
        match d.plane {
            Plane::Fs => {
                let node = self.vfs.stat(d.handle).map_err(|e| e.errno())?;
                *out = full_row(&mut self.vfs, d.handle, node);
                Ok(())
            }
            Plane::Dev => {
                if d.kind == fs::FS_KIND_DIR {
                    *out = Stat::from_synth(S_IFDIR, d.handle, 0, d.size);
                } else {
                    let bits = if d.kind == NODE_BLOCK { S_IFBLK } else { S_IFCHR };
                    *out = Stat::from_synth(bits, d.rdev, d.rdev, 0);
                }
                Ok(())
            }
            Plane::Proc => {
                if d.kind == fs::FS_KIND_DIR {
                    *out = Stat::from_synth(S_IFDIR, d.handle, 0, d.size);
                } else {
                    let Some(path) = self.paths.get(&d.handle).cloned() else {
                        return Err(Errno::Io);
                    };
                    let facts = self.facts_view();
                    let size = self.procfs.size_of(&path, &facts).unwrap_or(0);
                    *out = Stat::from_synth(S_IFREG, ProcFs::ino_of(&path), 0, size);
                }
                Ok(())
            }
            Plane::PipeRead | Plane::PipeWrite => {
                *out = Stat::from_synth(S_IFIFO, d.handle, d.handle, 0);
                Ok(())
            }
            Plane::Sock => {
                *out = Stat::from_synth(S_IFSOCK, d.handle, 0, 0);
                Ok(())
            }
            Plane::Null => {
                *out = Stat::from_char(0x6E756C6C, 1);
                Ok(())
            }
            Plane::Zero => {
                *out = Stat::from_char(0x7A65726F, 2);
                Ok(())
            }
            Plane::Random => {
                *out = Stat::from_char(0x7572616E, 3);
                Ok(())
            }
            Plane::Console => {
                *out = Stat::from_char(0x636F6E73, 0);
                Ok(())
            }
        }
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
        if Self::is_dev(&resolved.abs) || Self::is_proc(&resolved.abs) {
            return Err(Errno::RoFs);
        }
        let (parent, name) = path::split_parent(&resolved.abs)?;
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

    /// The shared fd half: the descriptor must live on the FS plane
    /// (the synthetic planes carry no server attributes).
    fn fs_handle_of(&mut self, fd: i32) -> Result<u64, Errno> {
        if self.is_console_fd(fd) {
            return Err(Errno::NoSys);
        }
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Fs {
            return Err(Errno::NoSys);
        }
        Ok(d.handle)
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
        let word = (mode as u64) & 0o7777;
        self.vfs.set_attrs(handle, Some(word), None, None).map_err(|e| e.errno())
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
        let word = (mode as u64) & 0o7777;
        let r = self.vfs.set_attrs(handle, Some(word), None, None);
        let _ = self.vfs.close(handle);
        r.map_err(|e| e.errno())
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
    /// cookie on. `Ok(0)` = the end (POSIX getdents' own word); the
    /// synthetic dirs list their own rows (the /dev tree's walk and
    /// the /proc tree's fixed names).
    pub fn getdents(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, Errno> {
        let fd = fd as usize;
        let mut d = self.table.get(fd)?;
        if d.kind != fs::FS_KIND_DIR {
            return Err(Errno::NotDir);
        }
        // A spent listing answers 0 (the resume cookie IS the end
        // word — re-asking would re-serve the head, an endless loop).
        if d.cookie == READDIR_END {
            return Ok(0);
        }
        // The synthetic dirs: the router's own listing.
        if d.plane == Plane::Dev || d.plane == Plane::Proc {
            let Some(path) = self.paths.get(&d.handle).cloned() else {
                return Err(Errno::Io);
            };
            let entries = self.synth_listing(&path);
            let start = d.cookie as usize;
            let mut pos = 0;
            for (i, e) in entries.iter().enumerate().skip(start) {
                match pack_dirent(buf, pos, dirent_ino(e), i as u64 + 1, e.kind, e.name.as_bytes())
                {
                    Some(total) => {
                        pos += total;
                    }
                    None if pos == 0 => return Err(Errno::InVal),
                    None => break,
                }
                d.cookie = (i + 1) as u64;
                if d.cookie as usize >= entries.len() {
                    d.cookie = READDIR_END;
                }
            }
            self.table.set(fd, d)?;
            return Ok(pos);
        }
        let (entries, next) = self
            .vfs
            .readdir(d.handle, d.cookie)
            .map_err(|e| e.errno())?;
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
        d.cookie = if packed == entries.len() {
            next
        } else {
            entries[packed - 1].cookie
        };
        if next == READDIR_END && packed == entries.len() {
            d.cookie = READDIR_END;
        }
        self.table.set(fd, d)?;
        Ok(pos)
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
            let rest_dev = Self::is_dev(&lex.abs);
            let is_dir_word = if rest_dev {
                let rest = lex.abs.strip_prefix("/dev").unwrap_or("").trim_start_matches('/');
                let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
                // The dirs are the root, `device`, and the vendor/
                // device walk — the leaves and the aliases are nodes.
                segs.is_empty() || (segs[0] == "device" && segs.len() < 4)
            } else {
                ProcFs::is_dir(&lex.abs)
            };
            if !is_dir_word {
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
        let (r, w) = self.pipes.create();
        let rf = match self.table.alloc(Description {
            handle: r,
            kind: fs::FS_KIND_FILE,
            plane: Plane::PipeRead,
            flags: O_RDONLY,
            rdev: 0,
            cursor: 0,
            size: 0,
            append: false,
            writable: false,
            readable: true,
            cookie: 0,
        }) {
            Ok(fd) => fd as i32,
            Err(e) => {
                self.pipes.close_end(r, false);
                self.pipes.close_end(w, true);
                return Err(e);
            }
        };
        let wf = match self.table.alloc(Description {
            handle: w,
            kind: fs::FS_KIND_FILE,
            plane: Plane::PipeWrite,
            flags: O_WRONLY,
            rdev: 0,
            cursor: 0,
            size: 0,
            append: false,
            writable: true,
            readable: false,
            cookie: 0,
        }) {
            Ok(fd) => fd as i32,
            Err(e) => {
                let _ = self.close(rf);
                self.pipes.close_end(w, true);
                return Err(e);
            }
        };
        Ok((rf, wf))
    }

    /// `socket(2)`: AF_INET datagram slots only — the vocabulary gate
    /// (`EAFNOSUPPORT`/`ENOSYS` the honest refusals, the netsock
    /// module's own docs).
    pub fn socket(&mut self, domain: i32, ty: i32, _proto: i32) -> Result<i32, Errno> {
        if domain != crate::netsock::AF_INET {
            return Err(Errno::AfNoSup);
        }
        // B.2 (2026-12-12): the flag bits ride the type word —
        // SOCK_NONBLOCK births the description O_NONBLOCK,
        // SOCK_CLOEXEC the per-fd CLOEXEC set (musl's own values).
        let flags = crate::netsock::SOCK_NONBLOCK | crate::netsock::SOCK_CLOEXEC;
        let base = ty & !flags;
        if base != crate::netsock::SOCK_DGRAM && base != crate::netsock::SOCK_STREAM {
            // The stream round landed: TCP rides srv-net's v3 wing
            // (smoltcp's own sockets — the dial/listen/accept/send/
            // recv row over the same seam). Anything else is still
            // nobody's word.
            return Err(Errno::NoSys);
        }
        let stream = base == crate::netsock::SOCK_STREAM;
        let id = self.socks.alloc();
        match self.table.alloc(Description {
            handle: id,
            kind: if stream { crate::netsock::FS_KIND_STREAM } else { fs::FS_KIND_FILE },
            plane: Plane::Sock,
            flags: O_RDWR | if ty & crate::netsock::SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 },
            rdev: 0,
            cursor: 0,
            size: 0,
            append: false,
            writable: true,
            readable: true,
            cookie: 0,
        }) {
            Ok(fd) => {
                if ty & crate::netsock::SOCK_CLOEXEC != 0 {
                    self.cloexec.insert(fd as i32);
                }
                Ok(fd as i32)
            }
            Err(e) => {
                if let Some(net) = self.planes.net() {
                    let _ = self.socks.close(id, net);
                }
                Err(e)
            }
        }
    }

    /// The fd's lane kind (B.2): `true` = a TCP stream slot. The C
    /// connect row asks BEFORE the probe loop — a datagram dial needs
    /// no handshake wait (the old mix-wall probe is gone).
    pub fn sock_is_stream(&self, fd: i32) -> Result<bool, Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        Ok(d.kind == crate::netsock::FS_KIND_STREAM)
    }

    /// `shutdown(2)` (B.2): the local half-close (the wire has no FIN
    /// word yet — SHUT_RD reads EOF, SHUT_WR sends EPIPE).
    pub fn shutdown(&mut self, fd: i32, how: i32) -> Result<(), Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        self.socks.shutdown(d.handle, how)
    }

    /// `getsockopt(SO_ERROR)` (B.2): take and clear the pending error.
    pub fn sock_error(&mut self, fd: i32) -> Result<i32, Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        self.socks.take_error(d.handle)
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
        self.socks.salt = salt;
    }

    /// `connect(2)`: the dial word — a datagram lane DIALs aimed, a
    /// stream lane DIALs the TCP handshake (ASYNCHRONOUS — the
    /// state word answers its progress; the C row's blocking connect
    /// is the `stream_connect_pending` probe's own loop).
    pub fn connect(&mut self, fd: i32, addr: &crate::netsock::SockaddrIn) -> Result<(), Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        let Some(net) = self.planes.net() else {
            return Err(Errno::Io);
        };
        let stream = d.kind == crate::netsock::FS_KIND_STREAM;
        if stream {
            self.socks.stream_connect(d.handle, addr.octets(), addr.port(), net)
        } else {
            self.socks.connect(d.handle, addr.octets(), addr.port(), net)
        }
    }

    /// The stream connect's own probe: `Ok(true)` = the handshake
    /// landed (ESTABLISHED — the connect's success word),
    /// `Ok(false)` = still connecting, `ECONNREFUSED` = the lane died
    /// (a refused dial). The C row's blocking connect loops this word
    /// with the park slices between the probes.
    pub fn stream_connect_pending(&mut self, fd: i32) -> Result<bool, Errno> {
        let intr = self.poll_gate();
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        let Some(net) = self.planes.net() else {
            return Err(Errno::Io);
        };
        self.socks
            .stream_connected(d.handle, net)
            .map_err(|e| self.eintr_word(e, intr))
    }

    /// `listen(2)`: the stream door's word (the port the bind stored —
    /// POSIX's own flow; the backlog is inert this v1). The datagram
    /// lane's door is `bind`'s own server wing.
    pub fn listen(&mut self, fd: i32) -> Result<(), Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        if d.kind != crate::netsock::FS_KIND_STREAM {
            return Err(Errno::OpNotSup); // a datagram lane listens via bind
        }
        let Some(net) = self.planes.net() else {
            return Err(Errno::Io);
        };
        self.socks.stream_listen(d.handle, net)
    }

    /// `accept(2)`: the single-shot word — a landed connection
    /// answers a fresh stream fd (the peer's address rides home);
    /// nothing landed yet answers `EAGAIN` (the C row's blocking
    /// accept loops the word with the park slices).
    pub fn accept(&mut self, fd: i32, addr: Option<&mut crate::netsock::SockaddrIn>) -> Result<i32, Errno> {
        let intr = self.poll_gate();
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        if d.kind != crate::netsock::FS_KIND_STREAM {
            return Err(Errno::OpNotSup);
        }
        let Some(net) = self.planes.net() else {
            return Err(Errno::Io);
        };
        let r = self.socks.stream_accept(d.handle, net);
        match r {
            Ok((id, ip, port)) => {
                if let Some(a) = addr {
                    *a = crate::netsock::SockaddrIn::new(
                        ip,
                        port as u16,
                    );
                }
                let fd = match self.table.alloc(Description {
                    handle: id,
                    kind: crate::netsock::FS_KIND_STREAM,
                    plane: Plane::Sock,
                    flags: O_RDWR,
                    rdev: 0,
                    cursor: 0,
                    size: 0,
                    append: false,
                    writable: true,
                    readable: true,
                    cookie: 0,
                }) {
                    Ok(fd) => fd as i32,
                    Err(e) => {
                        if let Some(net) = self.planes.net() {
                            let _ = self.socks.close(id, net);
                        }
                        return Err(e);
                    }
                };
                Ok(fd)
            }
            Err(e) => Err(self.eintr_word(e, intr)),
        }
    }

    /// `getpeername(2)`: the lane's peer word — the dial's own row (a
    /// stream connect's aim), `None` on an unaimed lane (`ENOTCONN` at
    /// the C row).
    pub fn getpeername(&self, fd: i32) -> Result<Option<([u8; 4], u16)>, Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        self.socks.peer(d.handle)
    }

    /// `getsockname(2)`: the lane's bound port word (the bind's own
    /// row; 0 when no bind rode).
    pub fn getsockname(&self, fd: i32) -> Result<u16, Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        self.socks.bound(d.handle)
    }

    /// `bind(2)`: the listen word — a datagram lane takes the server's
    /// own door (`NS_OP_LISTEN`); a stream lane takes the LOCAL word
    /// (the port lands in the row — the door's word for the listen).
    pub fn bind(&mut self, fd: i32, addr: &crate::netsock::SockaddrIn) -> Result<(), Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        if d.kind == crate::netsock::FS_KIND_STREAM {
            return self.socks.bind_port(d.handle, addr.port());
        }
        let Some(net) = self.planes.net() else {
            return Err(Errno::Io);
        };
        self.socks.bind(d.handle, addr.port(), net)
    }

    /// `sendto(2)` / `send(2)` (addr `None` rides the dialed lane —
    /// a stream lane takes the stream word: the partial-take count).
    pub fn send_to(
        &mut self,
        fd: i32,
        data: &[u8],
        addr: Option<&crate::netsock::SockaddrIn>,
    ) -> Result<usize, Errno> {
        let d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        let Some(net) = self.planes.net() else {
            return Err(Errno::Io);
        };
        if d.kind == crate::netsock::FS_KIND_STREAM {
            if addr.is_some() {
                return Err(Errno::OpNotSup); // a stream lane is aimed by its dial
            }
            return self.socks.stream_send(d.handle, data, net);
        }
        match addr {
            Some(a) => self.socks.send_to(d.handle, a.octets(), a.port(), data, net),
            None => self.socks.send(d.handle, data, net),
        }
    }

    /// `recvfrom(2)` / `recv(2)`: the datagram and its origin (the
    /// addr out-word filled when the caller wants it) — a POLL POINT
    /// first (the dry lane's `EAGAIN` becomes `EINTR` when a handler
    /// ran). A stream lane takes the stream word (the count — the
    /// `EAGAIN` when nothing landed, the plain `0` at a FIN's end).
    pub fn recv_from(
        &mut self,
        fd: i32,
        buf: &mut [u8],
        addr: Option<&mut crate::netsock::SockaddrIn>,
    ) -> Result<usize, Errno> {
        let intr = self.poll_gate();
        let mut d = self.table.get(fd as usize)?;
        if d.plane != Plane::Sock {
            return Err(Errno::NotSock);
        }
        if d.kind == crate::netsock::FS_KIND_STREAM {
            let Some(net) = self.planes.net() else {
                return Err(Errno::Io);
            };
            let r = self.socks.stream_recv(d.handle, buf, net);
            return match r {
                Ok(n) => {
                    d.cursor += n as u64;
                    self.table.set(fd as usize, d)?;
                    Ok(n)
                }
                Err(e) => Err(self.eintr_word(e, intr)),
            };
        }
        let r = {
            let Some(net) = self.planes.net() else {
                return Err(Errno::Io);
            };
            self.socks.recv(d.handle, buf, net)
        };
        match r {
            Ok((n, ip, port)) => {
                if let Some(a) = addr {
                    *a = crate::netsock::SockaddrIn::new(ip, port);
                }
                Ok(n)
            }
            Err(e) => Err(self.eintr_word(e, intr)),
        }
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
                    self.cloexec.insert(out);
                }
                Ok(out)
            }
            F_GETFD => {
                if fd < 0 || fd as usize >= crate::table::FD_MAX {
                    return Err(Errno::BadF);
                }
                if !self.fd_exists(fd) {
                    return Err(Errno::BadF);
                }
                Ok(if self.cloexec.contains(&fd) { FD_CLOEXEC } else { 0 })
            }
            F_SETFD => {
                if fd < 0 || fd as usize >= crate::table::FD_MAX {
                    return Err(Errno::BadF);
                }
                if !self.fd_exists(fd) {
                    return Err(Errno::BadF);
                }
                if arg & FD_CLOEXEC != 0 {
                    self.cloexec.insert(fd);
                } else {
                    self.cloexec.remove(&fd);
                }
                Ok(0)
            }
            F_GETFL => {
                if self.is_console_fd(fd) {
                    return Ok(O_RDWR);
                }
                if fd < 0 {
                    return Err(Errno::BadF);
                }
                let d = self.table.get(fd as usize)?;
                Ok(d.flags & (O_ACCMODE | O_APPEND | O_NONBLOCK))
            }
            F_SETFL => {
                if self.is_console_fd(fd) {
                    return Ok(0);
                }
                if fd < 0 {
                    return Err(Errno::BadF);
                }
                let fd = fd as usize;
                let mut d = self.table.get(fd)?;
                let keep = d.flags & !(O_APPEND | O_NONBLOCK);
                d.flags = keep | (arg & (O_APPEND | O_NONBLOCK));
                d.append = d.flags & O_APPEND != 0;
                self.table.set(fd, d)?;
                Ok(0)
            }
            _ => Err(Errno::InVal),
        }
    }

    /// `isatty(3)`: the stdio trio and the console alias answer the
    /// armed word; a claimed STREAM device fd answers true; every
    /// other plane refuses `ENOTTY`.
    pub fn isatty(&mut self, fd: i32) -> Result<(), Errno> {
        if self.is_console_fd(fd) {
            return if self.console.is_tty() { Ok(()) } else { Err(Errno::NoTTY) };
        }
        let d = self.table.get(fd as usize)?;
        match d.plane {
            Plane::Dev | Plane::Console => Ok(()),
            _ => Err(Errno::NoTTY),
        }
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
            let console = self.is_console_fd(f.fd).then(|| self.console_description());
            let Some(d) = console.or_else(|| self.table.get(f.fd as usize).ok()) else {
                f.revents = POLLNVAL;
                ready += 1;
                continue;
            };
            let (rin, rout, hup, err) = match d.plane {
                Plane::Fs => (true, d.writable, false, false),
                Plane::Proc => (true, false, false, false),
                Plane::Null | Plane::Zero | Plane::Random => (true, true, false, false),
                Plane::Console => {
                    if self.console.framed() {
                        let eof = f.events & POLLIN != 0 && !self.editor.has_ready()
                            && self.pump_console(256, &mut intr) == Ok(0);
                        (eof || self.editor.has_ready(), true, false, false)
                    } else if self.console.is_tty() {
                        if self.termios.canon() {
                            (self.editor.has_ready(), true, false, false)
                        } else {
                            (true, true, false, false)
                        }
                    } else {
                        (false, false, false, false)
                    }
                }
                Plane::Dev => (true, d.writable, false, false),
                Plane::PipeRead => self.pipes.poll_state(d.handle, false),
                Plane::PipeWrite => self.pipes.poll_state(d.handle, true),
                Plane::Sock => match self.planes.net() {
                    Some(net) if d.kind == crate::netsock::FS_KIND_STREAM => {
                        match self.socks.stream_poll(d.handle, net) {
                            Ok((r, w, h)) => (r, w, h, false),
                            Err(_) => (false, false, false, false),
                        }
                    }
                    Some(net) => match self.socks.poll(d.handle, net) {
                        Ok(true) => (true, true, false, false),
                        Ok(false) => (false, true, false, false),
                        Err(_) => (false, false, false, false),
                    },
                    None => (false, false, false, false),
                },
            };
            if f.events & POLLIN != 0 && rin {
                f.revents |= POLLIN;
            }
            if f.events & POLLOUT != 0 && rout {
                f.revents |= POLLOUT;
            }
            if hup {
                f.revents |= POLLHUP;
            }
            if err {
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

    /// `nanosleep(2)` (the time module's park word) — a POLL POINT
    /// first: a handler that ran answers `EINTR` before the sleep
    /// (a signal arriving DURING the busy sleep waits for the next
    /// border — the kernel gap the park round closes).
    pub fn nanosleep(
        &mut self,
        req: &crate::stat::Timespec,
        rem: Option<&mut crate::stat::Timespec>,
    ) -> Result<(), Errno> {
        if req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1_000_000_000 {
            return Err(Errno::InVal);
        }
        if self.poll_gate() {
            if let Some(r) = rem {
                *r = *req;
            }
            return Err(Errno::Intr);
        }
        crate::time::nanosleep(req, rem, self.planes.sleeper())
    }

    /// `getpid(2)`: the task plane's own identity word.
    pub fn getpid(&mut self) -> u64 {
        self.planes.task().pid()
    }

    // -- the signal plane (v9) --------------------------------------------

    /// `sigaction(2)`: install the row (or query it — `None`), the
    /// previous word home.
    pub fn sigaction(
        &mut self,
        sig: i32,
        new: Option<Sigaction>,
    ) -> Result<Sigaction, Errno> {
        match new {
            Some(a) => self.signals.set_action(sig, a),
            None => self.signals.action(sig),
        }
    }

    /// `sigprocmask(2)`: the mask words (`None` = the pure query).
    pub fn sigprocmask(
        &mut self,
        how: i32,
        new: Option<&Sigset>,
        old: Option<&mut Sigset>,
    ) -> Result<(), Errno> {
        self.signals.set_mask(how, new, old)
    }

    /// `sigpending(2)`: the pending set (blocked ones included).
    pub fn sigpending(&self) -> Sigset {
        self.signals.pending()
    }

    /// A hardware fault as a signal (PLAN 5.3, the thread upcall's own
    /// word): delivered at once through the broker. `code`/`addr` feed
    /// the `SA_SIGINFO` handler's `siginfo_t` (B.3). See
    /// [`crate::signal::FaultOutcome`].
    pub fn fault_signal(&mut self, sig: i32, code: i32, addr: u64) -> crate::signal::FaultOutcome {
        self.signals.deliver_fault(sig, code, addr)
    }

    /// `SA_RESTART`'s hint (B.3, 2026-12-12): take and clear — the data
    /// rows read it on `EINTR` to decide restart-vs-return.
    pub fn take_restart(&mut self) -> bool {
        self.signals.take_restart()
    }

    /// `sigsetjmp`'s mask save (B.3): the current blocked word.
    pub fn sigmask_save(&self) -> u32 {
        self.signals.blocked_set().bits()
    }

    /// `siglongjmp`'s mask restore (B.3): the saved blocked word back
    /// before the jump (a long-jumped handler skipped the broker's own
    /// restore).
    pub fn sigmask_restore(&mut self, bits: u32) {
        self.signals.restore_mask(bits);
    }

    /// The explicit poll point — a program's own pump word (the same
    /// border every blocking-shaped call crosses). `true` = a catch
    /// handler ran.
    pub fn sigpoll(&mut self) -> bool {
        self.poll_gate()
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
                self.planes.task().exit(128 + sig); // never returns
            }
            self.signals.enqueue(sig)
        } else if pid <= 0 {
            // No process groups: EINVAL the honest word.
            Err(Errno::InVal)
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

    /// `pause(2)`: the poll-point wait — sleeps in the park cadence
    /// until a signal is delivered (POSIX's own answer is always
    /// `-1`/`EINTR`). KERNEL GAP: the sleep between polls is the
    /// busy sleeper's word — the real park round replaces it.
    pub fn pause(&mut self) -> Result<(), Errno> {
        loop {
            if self.poll_gate() {
                return Err(Errno::Intr);
            }
            // A default-terminative signal exits inside poll_gate
            // (never returns). B.3 (2026-12-12): the door-aware park —
            // a landing signal wakes it at once; the 20 ms is only the
            // idle re-check cadence, never a busy spin.
            self.planes.sleeper().wait_door_ms(20)?;
        }
    }

    // -- the spawn/waitpid plane (v9) ---------------------------------------

    /// Whether an fd is open in this process's table (the spawn
    /// actions' validation word — the console trio counts, the born
    /// stdio is always there).
    fn fd_exists(&self, fd: i32) -> bool {
        fd >= 0 && self.table.slot(fd as usize) != crate::table::Slot::Free
    }

    /// Whether `fd` holds a console slot (the stdio plane — born on
    /// 0/1/2, movable like any descriptor).
    pub fn is_console_fd(&self, fd: i32) -> bool {
        fd >= 0 && self.table.slot(fd as usize) == crate::table::Slot::Console
    }

    /// The row a console slot reads as (poll's and the inheritance's
    /// view: the console plane, read-write).
    fn console_description(&self) -> Description {
        well_description(Plane::Console, O_RDWR)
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
            fork: None,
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
        let (fd_map, aliases) = self.build_child_map(actions, true)?;
        let req = SpawnRequest {
            module: path.to_string(),
            argv: argv.to_vec(),
            envp: envp.to_vec(),
            actions: actions.to_vec(),
            fd_map,
            fork: None,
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
            fork: None,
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
        let mut out = Vec::new();
        for fd in 0..self.table.span() as i32 {
            if self.cloexec.contains(&fd) {
                continue;
            }
            let row = match self.table.slot(fd as usize) {
                crate::table::Slot::Free => None,
                crate::table::Slot::Console => Some(crate::task::FdRow {
                    fd,
                    handle: 0,
                    flags: O_RDWR,
                    kind: NODE_CHAR,
                    plane: crate::task::PLANE_CONSOLE,
                    cursor: 0,
                }),
                crate::table::Slot::File(_) => {
                    let Ok(d) = self.table.get(fd as usize) else {
                        continue;
                    };
                    let plane = match d.plane {
                        Plane::Fs => crate::task::PLANE_FS,
                        Plane::Console => crate::task::PLANE_CONSOLE,
                        Plane::Null => crate::task::PLANE_NULL,
                        Plane::Zero => crate::task::PLANE_ZERO,
                        Plane::Random => crate::task::PLANE_RANDOM,
                        // The in-process planes never cross: the row
                        // skips, never a half-word about it.
                        _ => continue,
                    };
                    Some(crate::task::FdRow {
                        fd,
                        handle: d.handle,
                        // The CLOEXEC bit is the per-fd set's own
                        // word — the open-time copy never rides a
                        // view row (a dup'd sibling of a cloexec fd
                        // inherits clean, POSIX's own rule).
                        flags: d.flags & !O_CLOEXEC,
                        kind: d.kind,
                        plane,
                        cursor: if plane == crate::task::PLANE_FS { d.cursor } else { 0 },
                    })
                }
            };
            if let Some(r) = row {
                out.push(r);
            }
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
    fn open_detached(&mut self, path: &str, flags: i32) -> Result<crate::task::FdRow, Errno> {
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
        let fd = self.open_mode(path, flags, 0o666)?;
        // The bit rides the row's flags (the child arms its own
        // per-fd word at the adoption); the freed number's set row
        // drops here.
        self.cloexec.remove(&fd);
        let d = self.table.detach(fd as usize)?;
        let plane = plane_word(d.plane).ok_or(Errno::NoSys)?;
        Ok(crate::task::FdRow {
            fd, // the compile overrides it with the action's own word
            handle: d.handle,
            flags: d.flags,
            kind: d.kind,
            plane,
            cursor: if plane == crate::task::PLANE_FS { d.cursor } else { 0 },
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
        let view = self.inherit_view();
        // Resolve the Open actions first (POSIX's own word: a refused
        // open refuses the spawn whole).
        let mut extra = Vec::new();
        for a in actions {
            if let SpawnAction::Open { path, flags, .. } = a {
                extra.push(self.open_detached(path, *flags)?);
            }
        }
        let mut map = crate::task::compile_fd_map(&view, &extra, actions)?;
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
        Ok((map, aliases.into_iter().collect()))
    }

    // -- the fork/exec relay (v10) ---------------------------------------

    /// `fork(2)` — the relay (the task module's design): a
    /// fork-child of the same module image over the spawner's
    /// `PM_OP_LAUNCH` plane, this process's argv/envp preserved, the
    /// open fds conveyed as `Dup` actions for the fake world AND as
    /// the compiled, DUP'd fd map for the real one (the CLOEXEC rows
    /// skipped in both words). The answer is the **pid: the index of
    /// the capability slot the child's TCB-IPC lever landed in** (the
    /// task module's own discipline — the pid table IS the capability
    /// table).
    ///
    /// The child word: THIS process's own first `fork()` (the
    /// one-shot latch the birth marker armed) answers `0` — the
    /// restart model's honest deviation spelled in the task module
    /// (no AS-clone verb exists: the child restarts from the image
    /// entry, never from the fork call site).
    pub fn fork(&mut self) -> Result<u64, Errno> {
        if self.fork_latch.is_some() {
            self.fork_latch = None; // spent — once, the child word
            return Ok(0);
        }
        let (req, aliases) = self.fork_request()?;
        self.launch_child(req, aliases)
    }

    /// The fork request this process builds: the module word from
    /// its own `argv[0]` (the composition root's discipline — argv[0]
    /// IS the module image id), the argv row from the cmdline blob,
    /// the envp rows from the environ store, the fd actions AND the
    /// **compiled fd map** from the table (every crossable open fd,
    /// the CLOEXEC rows skipped — the map is the real adapter's
    /// conveyor: the child's birth adopts the rows whole), and the
    /// fork marker word = this process's own pid. The second answer
    /// is the alias ledger (the reap's close words).
    fn fork_request(&mut self) -> Result<(SpawnRequest, Vec<u64>), Errno> {
        let mut argv = Vec::new();
        for part in self.cmdline.split(|&b| b == 0) {
            if part.is_empty() {
                continue;
            }
            let word = core::str::from_utf8(part).map_err(|_| Errno::InVal)?;
            argv.push(word.to_string());
        }
        let Some(module) = argv.first() else {
            // No argv[0]: this process never learned its own module
            // word — ENOENT, the honest refusal.
            return Err(Errno::NoEnt);
        };
        let module = module.clone();
        let envp = self.environ.rows();
        let actions = self.inherit_actions();
        let (fd_map, aliases) = self.build_child_map(&actions, true)?;
        let parent = self.planes.task().pid();
        Ok((
            SpawnRequest {
                module,
                argv,
                envp,
                actions,
                fd_map,
                fork: Some(parent),
            },
            aliases,
        ))
    }

    /// The inheritable fd actions: the stdio trio (always — the
    /// child's spawner arms its own console), then every open fd ≥ 3
    /// whose descriptor carries no CLOEXEC bit (the per-fd set —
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
            if self.fd_exists(fd) && !self.cloexec.contains(&fd) {
                out.push(SpawnAction::Dup { fd, new: fd });
            }
        }
        for fd in 3..self.table.span() as i32 {
            if self.cloexec.contains(&fd) {
                continue;
            }
            match self.table.slot(fd as usize) {
                // A console slot is a slot like any other (`2>&1` can
                // park one at fd 5): the child's word mirrors it.
                crate::table::Slot::Console => {
                    out.push(SpawnAction::Dup { fd, new: fd });
                }
                crate::table::Slot::File(_) => {
                    if let Ok(d) = self.table.get(fd as usize) {
                        if plane_word(d.plane).is_some() {
                            out.push(SpawnAction::Dup { fd, new: fd });
                        }
                    }
                }
                crate::table::Slot::Free => {}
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
        if path.is_empty() {
            return Err(Errno::NoEnt);
        }
        let actions = self.inherit_actions();
        let (fd_map, opened) = self.build_child_map(&actions, false)?;
        let req = SpawnRequest {
            module: path.to_string(),
            argv: argv.to_vec(),
            envp: envp.to_vec(),
            actions,
            fd_map,
            fork: None,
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
        let pid = if pid == u64::MAX { 0 } else { pid };
        if !self.children.iter().any(|c| *c == pid || pid == 0) {
            return Err(Errno::Child);
        }
        let got = self.planes.task().wait(pid, nohang);
        self.reaped(got)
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
        match got {
            Ok(Some(w)) => {
                self.children.remove(&w.pid);
                if let Some(aliases) = self.child_aliases.remove(&w.pid) {
                    self.close_child_handles(&aliases);
                }
                let _ = self.signals.enqueue(crate::signal::SIGCHLD);
                let status = if w.status < 0 {
                    // A signal death: the status IS the signal word
                    // (musl's own discipline — `WIFSIGNALED` reads it).
                    (-w.status) & 0x7f
                } else {
                    crate::task::w_exit(w.status)
                };
                Ok(Some(crate::task::WaitWord { pid: w.pid, status }))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }

    // -- the termios plane (v9) ---------------------------------------------

    /// Whether an fd rides a tty plane (the stdio trio when the
    /// console is armed, a claimed STREAM device, the console alias).
    fn is_tty_fd(&self, fd: i32) -> bool {
        if self.is_console_fd(fd) {
            return self.console.is_tty();
        }
        self.table
            .get(fd as usize)
            .map(|d| matches!(d.plane, Plane::Dev | Plane::Console))
            .unwrap_or(false)
    }

    /// `tcgetattr(3)`: the process's own row (ONE row — the console
    /// is one session; every tty fd answers it).
    pub fn tcgetattr(&mut self, fd: i32) -> Result<Termios, Errno> {
        if !self.is_tty_fd(fd) {
            return Err(Errno::NoTTY);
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
            crate::tty::TCSAFLUSH => self.editor.flush(),
            _ => return Err(Errno::InVal),
        }
        self.termios = t;
        Ok(())
    }

    /// `ioctl(TIOCGWINSZ)`: the stub window (24x80 — no display
    /// plane anywhere in nomad, the fixed word, documented; the
    /// display round swaps it).
    pub fn ioctl_winsize(&mut self, fd: i32, out: &mut Winsize) -> Result<(), Errno> {
        if !self.is_tty_fd(fd) {
            return Err(Errno::NoTTY);
        }
        let (cols, rows) = if self.is_console_fd(fd) {
            self.console.winsize().unwrap_or((STUB_COLS, STUB_ROWS))
        } else {
            (STUB_COLS, STUB_ROWS)
        };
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
        let plane = if self.is_console_fd(fd) {
            Some(Plane::Console)
        } else {
            self.table.get(fd as usize).ok().map(|d| d.plane)
        };
        let Some(plane) = plane else {
            return Err(Errno::BadF);
        };
        if name == crate::conf::_PC_PIPE_BUF {
            if matches!(plane, Plane::PipeRead | Plane::PipeWrite) {
                return Ok(crate::pipe::PIPE_CAP as i64);
            }
            return Ok(-1); // not a pipe: the indeterminate word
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

    // -- the synthetic listing helpers ------------------------------------

    /// One synthetic dir's entry count (the stat row's own size word
    /// — the srv-fs convention: a dir's size IS its entry count).
    fn synth_dir_len(&self, abs: &str) -> u64 {
        self.synth_listing_static(abs, &self.devfs).len() as u64
    }

    /// One synthetic dir's listing, borrowed (the getdents row).
    fn synth_listing(&self, abs: &str) -> Vec<DirEntry> {
        self.synth_listing_static(abs, &self.devfs)
    }

    /// The static half (both the len and the listing walk it).
    fn synth_listing_static(&self, abs: &str, devfs: &DevFs) -> Vec<DirEntry> {
        let mut out: Vec<DirEntry> = Vec::new();
        let push = |out: &mut Vec<DirEntry>, name: &str, kind: u8| {
            out.push(DirEntry {
                name: name.to_string(),
                kind,
                cookie: 0,
            });
        };
        if Self::is_dev(abs) {
            let rest = abs.strip_prefix("/dev").unwrap_or("").trim_start_matches('/');
            let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            match segs.as_slice() {
                [] => {
                    for a in DevFs::aliases() {
                        push(&mut out, a, NODE_CHAR);
                    }
                    push(&mut out, "device", fs::FS_KIND_DIR);
                }
                ["device"] => {
                    for v in devfs.vendor_levels() {
                        push(&mut out, &v, fs::FS_KIND_DIR);
                    }
                }
                ["device", v] => {
                    for d in devfs.device_levels(v) {
                        push(&mut out, &d, fs::FS_KIND_DIR);
                    }
                }
                ["device", v, d] => {
                    for e in devfs.ecam_levels(v, d) {
                        let rec = devfs.find(v, d, &e.to_string());
                        let kind = rec
                            .map(|r| DevFs::node_kind(r))
                            .unwrap_or(NODE_CHAR);
                        push(&mut out, &e.to_string(), kind);
                    }
                }
                _ => {}
            }
            return out;
        }
        // /proc's own rows.
        if abs == "/proc" || abs == "/proc/" {
            push(&mut out, "self", fs::FS_KIND_DIR);
            push(&mut out, "uptime", fs::FS_KIND_FILE);
            push(&mut out, "version", fs::FS_KIND_FILE);
            push(&mut out, "mounts", fs::FS_KIND_FILE);
            return out;
        }
        if abs == "/proc/self" {
            push(&mut out, "cmdline", fs::FS_KIND_FILE);
            push(&mut out, "environ", fs::FS_KIND_FILE);
            push(&mut out, "status", fs::FS_KIND_FILE);
            return out;
        }
        out
    }

    // -- the helpers -------------------------------------------------------

    /// One listing, whole (the readdir loop the C world's `readdir`
    /// runs — exposed for the Rust surface and the tests).
    pub fn listdir(&mut self, path: &str) -> Result<Vec<DirEntry>, Errno> {
        let resolved = self.resolve(path, false)?;
        if Self::is_dev(&resolved.abs) {
            return Ok(self.synth_listing(&resolved.abs));
        }
        if Self::is_proc(&resolved.abs) {
            return Ok(self.synth_listing(&resolved.abs));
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
        let pages = len.div_ceil(PAGE);
        let map_len = pages.checked_mul(PAGE).ok_or(Errno::InVal)?;
        // The fd word: a readable regular file on the FS plane, the
        // offset page-aligned — anything else is its own refusal.
        let fill: Option<(u64, u64)> = if anon {
            None
        } else {
            if fd < 0 {
                return Err(Errno::BadF);
            }
            if self.is_console_fd(fd) {
                return Err(Errno::NoDev); // the console never maps
            }
            let d = self.table.get(fd as usize)?;
            if !d.readable {
                return Err(Errno::Acces);
            }
            if d.plane != Plane::Fs || d.kind != fs::FS_KIND_FILE {
                return Err(Errno::NoDev);
            }
            if off % PAGE as u64 != 0 {
                return Err(Errno::InVal);
            }
            Some((d.handle, off))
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
            self.mem.map_region(plane, va, pages, map_prot, anon)?;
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
    /// refuses `EINVAL` (the allocator's world).
    pub fn munmap(&mut self, addr: usize, len: usize) -> Result<(), Errno> {
        let plane = self.planes.mem();
        self.mem.unmap_span(plane, addr, len)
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
    pub fn mprotect(&mut self, addr: usize, len: usize, prot: i32) -> Result<(), Errno> {
        if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            return Err(Errno::InVal);
        }
        if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
            return Err(Errno::Acces);
        }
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

    /// `pthread_create(3)`: the whole word — the stack block and the
    /// TLS page from the mmap arena (power-of-two stacks, the mask
    /// discipline's budget), the TLS block written (the layout the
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
        let stack_size = attr.stack_size();
        let tmpl = self.tls_template();
        let region_len = tmpl.region_len() as usize;
        let stack = self.mmap(
            0,
            stack_size,
            crate::mem::PROT_READ | crate::mem::PROT_WRITE,
            crate::mem::MAP_ANONYMOUS | crate::mem::MAP_PRIVATE,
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
                let _ = self.munmap(stack, stack_size);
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
            nomad::tls::fill_region(dst, region as u64, &tmpl, init)
        };
        let tls = match built {
            Ok(tp) => tp as usize,
            Err(_) => {
                let _ = self.munmap(region, region_len);
                let _ = self.munmap(stack, stack_size);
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
            sp: (stack + stack_size) as u64,
            prio: attr.prio,
        };
        if let Err(e) = self.planes.thread().thread_spawn(&spec) {
            // The spawn refused: the two blocks go home whole.
            let _ = self.munmap(region, region_len);
            let _ = self.munmap(stack, stack_size);
            return Err(e);
        }
        self.threads.add(crate::thread::ThreadRow {
            id,
            tls: tls as u64,
            stack_base: stack as u64,
            stack_size,
            detached: attr.detached == crate::thread::CREATE_DETACHED,
            dead: false,
        });
        *out = tls as u64; // the pthread_t: the block's own address
        // The sweep's word: the stacks of dead detached threads free
        // now (their threads are gone — nobody runs on them).
        for row in self.threads.take_sweepable() {
            let _ = self.munmap(row.stack_base as usize, row.stack_size);
            let _ = self.munmap(row.tls as usize - tmpl.tp_offset() as usize, region_len);
        }
        Ok(())
    }

    /// `pthread_join(3)`: the park (the plane's own word — the real
    /// one sleeps on the thread's death bind, the kernel's park),
    /// then the retval word out of the dead thread's TLS block (the
    /// address space is shared), then the cleanup (the two blocks go
    /// home) and the row's retirement.
    pub fn pthread_join(&mut self, t: u64) -> Result<usize, Errno> {
        self.pthread_join_begin(t)?;
        self.pthread_join_finish(t)
    }

    /// `pthread_join`'s **first half** — the book's lookup under the
    /// C module's global lock, NO park inside: `Err` the refusal words
    /// (`ESRCH` no such thread, `EINVAL` a detached row), `Ok(false)`
    /// = the row already dead (the park is the caller's own to skip),
    /// `Ok(true)` = the park is owed (the caller parks OUTSIDE the
    /// lock — the D+ round's own split: a parked joiner holding the
    /// book's lock starves the dying thread's `pthread_exit_state`,
    /// the live-lock this row closed).
    pub fn pthread_join_begin(&mut self, t: u64) -> Result<bool, Errno> {
        let Some(row) = self.threads.by_tls(t) else {
            return Err(Errno::Srch); // ESRCH: no such thread
        };
        if row.detached {
            return Err(Errno::InVal); // a detached thread never joins
        }
        Ok(!row.dead)
    }

    /// `pthread_join`'s **second half** — after the park (or a skipped
    /// one): the retval word out of the dead thread's TLS block, the
    /// cleanup (the two blocks go home), the row's retirement.
    pub fn pthread_join_finish(&mut self, t: u64) -> Result<usize, Errno> {
        let Some(row) = self.threads.by_tls(t) else {
            return Err(Errno::Srch);
        };
        let retval = unsafe {
            core::ptr::read_volatile((t as usize + crate::thread::tls::RETVAL) as *const usize)
        };
        self.threads.remove(t);
        let _ = self.munmap(row.stack_base as usize, row.stack_size);
        let tmpl = self.tls_template();
        let _ = self.munmap(t as usize - tmpl.tp_offset() as usize, tmpl.region_len() as usize);
        Ok(retval)
    }

    /// `pthread_detach(3)`: marks a joinable thread as detached. If it has
    /// already exited, its stack and TLS are reaped immediately.
    pub fn pthread_detach(&mut self, t: u64) -> Result<(), Errno> {
        let Some(row) = self.threads.by_tls(t) else {
            return Err(Errno::Srch);
        };
        if row.detached {
            return Err(Errno::InVal);
        }
        if row.dead {
            self.threads.remove(t);
            let _ = self.munmap(row.stack_base as usize, row.stack_size);
            let tmpl = self.tls_template();
            let _ = self.munmap(t as usize - tmpl.tp_offset() as usize, tmpl.region_len() as usize);
            return Ok(());
        }
        if let Some(r) = self.threads.by_tls_mut(t) {
            r.detached = true;
        }
        Ok(())
    }

    /// `pthread_self(3)`: the plane's own word (the real reads
    /// `fs:[0]` — the TLS block's self word; the main thread answers
    /// its standing zero).
    pub fn pthread_self(&mut self) -> u64 {
        self.planes.thread().self_tls()
    }

    /// `pthread_exit(3)`'s state word (the exit path's own half —
    /// the C word and the trampoline call it under the global lock):
    /// the retval word into the block, the key destructors' pass, the
    /// book's dead word. The thread's own `TASK_EXIT` is the CALLER's
    /// (the plane's) word after.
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
        self.threads.mark_dead(t);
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
    /// argv rows seed the cmdline, envp rows the environment (the
    /// fork marker row strips at the seeding, arming the latch), the
    /// fd rows adopt whole by their **plane words** (the fdmap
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
        for r in &birth.fds {
            if r.fd < 0 || r.fd >= crate::table::FD_MAX as i32 {
                return Err(Errno::BadF);
            }
            let fd = r.fd as usize;
            match r.plane {
                crate::task::PLANE_CONSOLE => {
                    self.table.set_console(fd)?;
                }
                crate::task::PLANE_NULL | crate::task::PLANE_ZERO | crate::task::PLANE_RANDOM => {
                    let plane = match r.plane {
                        crate::task::PLANE_NULL => Plane::Null,
                        crate::task::PLANE_ZERO => Plane::Zero,
                        _ => Plane::Random,
                    };
                    self.table.install(fd, well_description(plane, r.flags))?;
                }
                _ => {
                    // PLANE_FS (and the old 4-field rows' default word).
                    if let Some(src) = seen.get(&r.handle).copied() {
                        self.table.alias(src, fd)?;
                    } else {
                        let writable = r.flags & (O_WRONLY | O_RDWR) != 0;
                        let readable = r.flags & O_WRONLY == 0;
                        let size = self.vfs.stat(r.handle).map(|s| s.size).unwrap_or(0);
                        self.table.install(
                            fd,
                            Description {
                                handle: r.handle,
                                kind: r.kind,
                                plane: Plane::Fs,
                                flags: r.flags,
                                rdev: 0,
                                cursor: r.cursor,
                                size,
                                append: r.flags & O_APPEND != 0,
                                writable,
                                readable,
                                cookie: 0,
                            },
                        )?;
                        seen.insert(r.handle, fd);
                    }
                }
            }
            // The CLOEXEC bit rides only the freshly opened rows (the
            // view strips it — a dup'd sibling never shares it): the
            // child arms its own per-fd word.
            if r.flags & O_CLOEXEC != 0 {
                self.cloexec.insert(r.fd);
            }
        }
        Ok(())
    }
}

/// The facts view — [`ProcFacts`] over the process's own words (the
/// one-query-apart honesty the procfs module documents).
struct FactsView {
    cmdline: Vec<u8>,
    env: Vec<u8>,
    uptime_ms: u64,
    pid: u64,
    cwd: String,
    fds: usize,
}

impl ProcFacts for FactsView {
    fn cmdline(&self) -> Vec<u8> {
        self.cmdline.clone()
    }
    fn environ(&self) -> Vec<u8> {
        self.env.clone()
    }
    fn uptime_ms(&self) -> u64 {
        self.uptime_ms
    }
    fn version(&self) -> String {
        format!("nomad libposix v2 (pid {})\n", self.pid)
    }
    fn mounts(&self) -> String {
        "none on /dev type devfs\nnone on /proc type procfs\n".to_string()
    }
    fn status(&self) -> String {
        format!("pid: {}\ncwd: {}\nfds: {}\n", self.pid, self.cwd, self.fds)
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

/// The handle's full record over any Vfs seam: the attribute row when
/// the seam answers it (the v4 plane), the NodeStat mapping when it
/// answers anything else — the v3-only word and a dead slot's own
/// refusal both take the fallback (the row the handle's own stat
/// already gave; stat never guesses past what the seam answers).
fn full_row<V: Vfs>(vfs: &mut V, handle: u64, node: NodeStat) -> Stat {
    match vfs.attrs(handle) {
        Ok(row) => Stat::from_row(&row),
        Err(_) => Stat::from_node(&node),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

/// The plane's fd-map wire word ([`crate::task`]'s `PLANE_*`
/// constants): which backend a row's adoption installs. The
/// in-process planes (`Dev`, `Proc`, the pipe and socket rows) answer
/// `None` — they cannot cross a process boundary, and the open gate
/// ([`Posix::open_detached`]) refuses them with the honest `ENOSYS`.
const fn plane_word(p: Plane) -> Option<u8> {
    match p {
        Plane::Fs => Some(crate::task::PLANE_FS),
        Plane::Console => Some(crate::task::PLANE_CONSOLE),
        Plane::Null => Some(crate::task::PLANE_NULL),
        Plane::Zero => Some(crate::task::PLANE_ZERO),
        Plane::Random => Some(crate::task::PLANE_RANDOM),
        _ => None,
    }
}

/// The row of a fixed well (`/dev/null`, `/dev/zero`, `/dev/urandom`,
/// the console alias): no handle, the character kind, the access the
/// flags ask — the open's and the birth's one shape.
fn well_description(plane: Plane, flags: i32) -> Description {
    let rdev = match plane {
        Plane::Null => 1,
        Plane::Zero => 2,
        Plane::Random => 3,
        _ => 0,
    };
    Description {
        handle: 0,
        kind: NODE_CHAR,
        plane,
        flags,
        rdev,
        cursor: 0,
        size: 0,
        append: false,
        writable: flags & O_ACCMODE != O_RDONLY,
        readable: flags & O_ACCMODE != O_WRONLY,
        cookie: 0,
    }
}
