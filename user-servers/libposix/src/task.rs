//! The task plane — the process words: `getpid`, `fork`, `execve`,
//! `posix_spawn`, `waitpid`, `kill`, `_exit`. nomad's kernel owns the
//! lifecycle verbs (`TASK_CREATE`/`TASK_START`/`TASK_KILL`/
//! `TASK_EXIT`, `TASK_EXIT_BIND` for the death word), but **there is
//! no pid namespace and no process registry anywhere**: the kernel's
//! ProcessTable is internal, init's keeper table is private, and the
//! only spawner planes are init's boot set, srv-dev's driver spawns
//! and the loader's `PM_OP_LAUNCH` (SRV.Exec since the iter-14 split,
//! the same "psrv" door srv-perm once answered). The spawn semantics
//! those servers
//! already pin (this round's own reading of both):
//!
//! * every spawn mints the child a **doorbell** — `IPC_CHANNEL_CREATE`
//!   lands the owned channel cap in the *spawner's* per-type table at
//!   a fresh **index** (`CapHandle = (kobj << 48) | index`), and the
//!   child's `ROLE_DOORBELL` mint plus the `TASK_EXIT_BIND` badge are
//!   the spawner's own words;
//! * `PM_OP_LAUNCH`'s reply conveys a proc-cap **derivation** that
//!   `IPC_RECV` deposits into the *caller's* table — again a fresh
//!   index; `PM_OP_KILL`/`PM_OP_STATUS` key on it.
//!
//! ## The pid word — the capability index
//!
//! **`pid := CapHandle::index()` of the child's TCB-IPC lever** — the
//! slot the doorbell/proc-cap capability of that task is assigned to.
//! One number, three homes, zero extra protocol:
//!
//! 1. the *spawner's* table: the doorbell channel's own index — the
//!    spawner mints the child's `ROLE_DOORBELL` and binds
//!    `TASK_EXIT_BIND` **both badged with that index**, so the death
//!    word arrives *pre-badged with the pid* and the child's
//!    `getpid()` (already the doorbell badge) answers exactly the
//!    number the parent's `fork()` saw;
//! 2. the *caller's* table: the conveyed proc-cap slot — the reply
//!    deposits the child's lever at a fresh index; `PM_OP_KILL`/
//!    `PM_OP_STATUS` key on it, and a pid of 0 never happens (the
//!    seeded boot set occupies the low slots — the discipline asserts
//!    it).
//!
//! The pid table IS the capability table. A pid is only ever the
//! index of a live cap slot: unique by the kernel's own allocation,
//! dense, and reaped exactly when the cap is destroyed.
//!
//! ## fork
//!
//! The native entry saves a continuation from the calling thread.
//! A task backend must copy this frame at its original virtual address,
//! restore the child's process-local state, and register a waitable pid
//! before the child resumes at the saved entry. SRV.Exec
//! drives the snapshot for initialized POSIX apps with supported resources.
//!
//! ## execve — the respawn relay
//!
//! No image-replace verb either: `execve` asks the spawner to launch
//! the new module **under the same supervision badge — the current
//! pid** — and `TASK_EXIT`s immediately. Because the pid is the badge
//! (not the task), the parent's `waitpid(pid)` still reaps the *exec'd
//! image's* exit word after a `fork+exec` pair: the death watch is
//! keyed on the pid and the pid survives the swap. The server's own
//! row continues under the new ctx (the relay's exit word is the
//! row's continuation, not a death — the respawn word's server-side
//! discipline, spec'd in the plan).
//!
//! ## The rest of the plane (unchanged words)
//!
//! * `getpid` — the tranche's own badge word (`ROLE_DOORBELL`'s
//!   badge: the spawner's identity for THIS process — with the index
//!   discipline above, the same number the parent's fork saw);
//! * `posix_spawn` — the whole-word request ([`SpawnRequest`]) over
//!   the [`TaskPlane`] seam; the real adapter still refuses `ENOSYS`
//!   — the loader lift (the `PM_OP_LAUNCH` plane, SRV.Exec's since
//!   the split) is the
//!   process round's own item, and this seam is exactly where it
//!   lands (the fake in the battery proves the whole surface);
//! * `waitpid` — the [`Posix`](crate::api) layer's own registry
//!   (`ECHILD` when no child matches, the `W*` status encoding, the
//!   `WNOHANG` poll) over this seam's reap word — the honest subset:
//!   the real adapter's blocking wait refuses `ENOSYS` until the
//!   death-relay word exists (the server round's item);
//! * `kill(pid, sig)` — the signal round's own split: `SIGKILL`
//!   rides the child's lever (the task plane's `kill` seam); every
//!   other signal to another process is `ENOSYS` (no cross-process
//!   delivery plane — the doorbell-notify round owns it).
//!
//! `_exit(status)` — `TASK_EXIT` verbatim (libcrt's own exit already
//! rides it).
//!
//! ## The birth blob (the process round's conveyor, W2)
//!
//! The wire between the relaying parent and the child's birth: the
//! argv/envp/fd rows the spawner bakes into the child's `ROLE_ARGV`
//! window (at the loader's `ARGV_VA`, OPAQUE bytes to the
//! server). Three sections, each NUL-separated rows closed by an empty
//! row:
//!
//! ```text
//! argv rows ... \0 \0 envp rows ... \0 \0 map \0 fd rows ... \0 \0
//! ```
//!
//! The fd section's first row is the **`map` marker** (v5): the rows
//! that follow are 6-field rows — `fd:handle:flags:kind:plane:cursor`
//! (decimal) — and the map is **authoritative**: the child's birth
//! frees its born stdio trio (0/1/2) before adopting, so the map IS
//! the child's whole fd table. An fd row names the parent's open
//! descriptor, the FS-session handle (the child shares the parent's
//! per-brand table — the UPM inheritance shape), the description's
//! flags and kind, the **plane word** (which backend the child
//! installs: a srv-fs handle, a console slot, one of the three
//! wells), and the **cursor snapshot** (the parent's client cursor —
//! the server keeps no per-handle offset, every read and write
//! carries its own). A blob WITHOUT the marker is the loader's old
//! word: bare 4-field rows (`fd:handle:flags:kind`, the `fd=` prefix
//! tolerated) decoded as `Fs`-plane rows at cursor 0, the born stdio
//! trio kept — the parser's own backward compatibility. The fork
//! marker row (`LIBPOSIX_FORK_PID=<parent>`) rides inside envp — the
//! relay's own protocol word, stripped at the parse.
//!
//! ## The fd map's compile (the QNX word, v5)
//!
//! The parent — not the child — compiles the map
//! ([`compile_fd_map`]): the inheritable **view** (every open
//! descriptor that can cross a process boundary, the CLOEXEC rows
//! skipped), the **Open** file actions resolved in the parent (the
//! parent opens them, the row detaches from its table — the child's
//! own handle, never the parent's fd number), and the actions applied
//! in order onto the evolving child table (the posix_spawn
//! discipline). The real adapter then DUPs every inherited Fs handle
//! ([`Vfs::dup`](crate::vfs::Vfs::dup) — `FS_OP_DUP`): the child gets
//! its OWN alias in the shared per-brand table, so the child's closes
//! never take the parent's handles and the parent's never the
//! child's; the child's birth adopts the rows whole. The fake world
//! keeps driving the actions its own way (the fake's children are the
//! battery's own word) — the request rides both halves, each world
//! its own conveyor.

use crate::errno::Errno;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// `WNOHANG` (musl: 1) — the waitpid poll bit.
pub const WNOHANG: i32 = 1;
/// `WUNTRACED`/`WSTOPPED` (musl: 2): report stopped children too.
pub const WSTOPPED: i32 = 2;
/// `WEXITED` (musl: 4): `waitid` reports ended children.
pub const WEXITED: i32 = 4;
/// `WCONTINUED` (musl: 8): report continued children.
pub const WCONTINUED: i32 = 8;
/// `WNOWAIT` (musl: 0x1000000): report, leave the child waitable.
pub const WNOWAIT: i32 = 0x100_0000;
/// `waitid`'s `idtype_t` (musl).
pub const P_ALL: i32 = 0;
pub const P_PID: i32 = 1;
pub const P_PGID: i32 = 2;
/// `si_code` of `SIGCHLD` (musl).
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

/// `waitid`'s `siginfo_t` words for an ended child, from its `W*`
/// status: (`si_code`, `si_status`) — the exit code, or the signal.
pub fn child_info(status: i32) -> (i32, i32) {
    if status == 0xffff {
        (CLD_CONTINUED, crate::signal::SIGCONT)
    } else if status & 0xff == 0x7f {
        (CLD_STOPPED, (status >> 8) & 0xff)
    } else if wifexited(status) {
        (CLD_EXITED, wexitstatus(status))
    } else {
        (CLD_KILLED, wtermsig(status))
    }
}

// -- the fd map's wire words (v5) ---------------------------------------

/// The fd map's `Fs` plane word: the row's `handle` is a srv-fs
/// session handle (the child shares the parent's per-brand table); the
/// birth installs a file description (the cursor restored from the
/// row). The old 4-field rows decode as this word.
pub const PLANE_FS: u8 = 0;

/// The fd map's `Console` plane word: no handle — the birth installs
/// a console slot (the child's own stdio plane; see
/// [`crate::stdio`]).
pub const PLANE_CONSOLE: u8 = 1;

/// The fd map's `/dev/null` word: the sink well.
pub const PLANE_NULL: u8 = 2;

/// The fd map's `/dev/zero` word: the zero well.
pub const PLANE_ZERO: u8 = 3;

/// The fd map's `/dev/urandom` word: the kernel CSPRNG
/// well.
pub const PLANE_RANDOM: u8 = 4;

/// The fd map's pipe word (B.3): `handle` = `id << 2 | end` (1 read,
/// 2 write) of a pipe the process manager owns; the child takes the
/// frame and channels from its tranche (`PIPE_ROLE_FD_CAP`).
pub const PLANE_PIPE: u8 = 5;
/// A socket pair's end: `handle` its read ring's `id << 2 | end`,
/// `cursor` its write ring's (0 — that direction is shut).
pub const PLANE_SOCKPAIR: u8 = 6;
/// A srv-net socket (PM v13): `handle` the lane (0 — none yet), `kind`
/// the socket's state bits, `cursor` its ports and peer
/// ([`crate::netsock::Socket::inherit_cursor`]).
pub const PLANE_NET: u8 = 7;
/// A shared memory object (PM v14): `handle` srv-exec's id, `cursor`
/// the description's position.
pub const PLANE_MEMFD: u8 = 8;
/// A PTY's side (`crate::pty`): `handle` its read ring's word, `cursor`
/// its write ring's word with the state object's id above bit 32,
/// `kind` 1 the master, 2 the slave.
pub const PLANE_PTY: u8 = 9;

/// What a process holds of a shared pipe: the manager's pipe id, the
/// references it gave (frame, DATA, ROOM) and where the frame is mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedPipe {
    pub id: u64,
    pub frame: u64,
    pub data: u64,
    pub room: u64,
    pub va: usize,
    pub len: usize,
}

/// The fd section's authoritative-map marker row (v5): when the
/// section's FIRST row, the rows that follow are 6-field rows and the
/// child's birth frees its born stdio trio before adopting them — the
/// map IS the child's whole fd table (an empty authoritative map is a
/// child with nothing open).
pub const BIRTH_MAP_MARK: &str = "map";
/// The row after the marker that names the child's working directory. `PWD`
/// is the environment's and need not be true.
pub const BIRTH_CWD: &str = "cwd=";

// -- the wait status encoding (musl's own row) ---------------------------

/// `W_EXITCODE(code)` — the status word a dying child reports
/// (`(code & 0xff) << 8` — musl's `__W_EXITCODE`).
pub fn w_exit(code: i32) -> i32 {
    (code & 0xff) << 8
}

/// `WIFEXITED` (musl: `(st & 0x7f) == 0`).
pub fn wifexited(status: i32) -> bool {
    status & 0x7f == 0
}

/// `WEXITSTATUS` (musl: `(st >> 8) & 0xff`).
pub fn wexitstatus(status: i32) -> i32 {
    (status >> 8) & 0xff
}

/// `WIFSIGNALED` (musl: `(st & 0x7f) != 0 && != 0x7f`).
pub fn wifsignaled(status: i32) -> bool {
    let t = status & 0x7f;
    t != 0 && t != 0x7f
}

/// `WTERMSIG` (musl: `st & 0x7f`).
pub fn wtermsig(status: i32) -> i32 {
    status & 0x7f
}

/// `WIFSTOPPED` (musl: `(st & 0x7f) == 0x7f`) — always false here
/// (no stop plane), the word rides the row anyway.
pub fn wifstopped(status: i32) -> bool {
    status & 0x7f == 0x7f
}

// -- the spawn request ------------------------------------------------------

/// One `posix_spawn_file_actions` entry, typed (the C shim's
/// `posix_spawn_file_actions_add*` row — applied by the child's
/// spawner in fd order at spawn time; THIS process validates what it
/// can before the request leaves).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpawnAction {
    /// `adddup2`: the child's `new` names this process's `fd` (the
    /// dup2 discipline — `EBADF` when `fd` is not open here).
    Dup { fd: i32, new: i32 },
    /// `addopen`: `path` opened onto the child's `fd` with the `open(2)`
    /// flags and, when it creates the file, `mode` (less the umask).
    Open { fd: i32, path: String, flags: i32, mode: u32 },
    /// `addclose`: the child closes `fd` (closing an unopened fd is
    /// POSIX's own silent non-error — the action rides, the spawner
    /// is the one who finds nothing there).
    Close { fd: i32 },
}

/// The signal state a new image starts with (ROADMAP B.4, process
/// model B): `exec` and `posix_spawn` keep the blocked mask and the
/// ignored signals; caught ones go back to their default; `exec` also
/// keeps the pending set (`posix_spawn`'s child starts with none).
/// The words are [`crate::signal::Sigset`] bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BirthSignals {
    pub mask: u32,
    pub ignored: u32,
    pub pending: u32,
}

/// The first row of the birth blob's optional fourth section.
pub const BIRTH_SIG_MARK: &str = "sig";

/// The group and session a child starts in (process model C).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpawnGroup {
    /// The parent's group and session.
    #[default]
    Inherit,
    /// `POSIX_SPAWN_SETPGROUP`: this group of the parent's session; 0 —
    /// a new group, the child's own pid.
    Join(u64),
    /// `POSIX_SPAWN_SETSID`: a new session and group.
    NewSession,
}

/// `posix_spawnattr_t`'s words libposix applies (the C header's flags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpawnAttr {
    /// `POSIX_SPAWN_SETSIGMASK`: the child's mask is this.
    pub sigmask: Option<u32>,
    /// `POSIX_SPAWN_SETSIGDEF`: these signals start at their default.
    pub sigdefault: u32,
    /// `POSIX_SPAWN_SETPGROUP` / `POSIX_SPAWN_SETSID`.
    pub group: SpawnGroup,
}

/// [`TaskPlane::wait`]'s group word (process model C): `pid` with this
/// bit names a group — `waitpid(0)` or `waitpid(-pgid)`; 0 under it is
/// the caller's own group. Pids never reach it.
pub const WAIT_GROUP: u64 = 1 << 62;
/// [`TaskPlane::wait`]'s keep word beside [`WAIT_GROUP`] (`WNOWAIT`):
/// the manager answers the zombie and keeps it.
pub const WAIT_KEEP: u64 = 1 << 61;
/// [`TaskPlane::wait`]'s job-control words (`WUNTRACED`, `WCONTINUED`,
/// and `waitid` without `WEXITED`).
pub const WAIT_STOPPED: u64 = 1 << 60;
pub const WAIT_CONTINUED: u64 = 1 << 59;
pub const WAIT_NO_EXITED: u64 = 1 << 58;
/// Every flag word a wait's pid may carry.
pub const WAIT_FLAGS: u64 = WAIT_GROUP | WAIT_KEEP | WAIT_STOPPED | WAIT_CONTINUED | WAIT_NO_EXITED;
/// A [`WaitWord::status`] already in the `W*` shape: a stop or continue
/// (the child has not ended).
pub const STATUS_RAW: i32 = 1 << 20;

/// Whether a plane status is a [`STATUS_RAW`] one (a death's is an exit
/// code, or a negative signal).
pub const fn is_raw_status(status: i32) -> bool {
    status > 0 && status & STATUS_RAW != 0
}
/// [`TaskPlane::signal_group`]'s "every process I reach" (`kill(-1)`).
pub const GROUP_ALL: u64 = u64::MAX;

/// The whole spawn request: the module image (a tranche module id in
/// this world — there is no PATH search and no exec of arbitrary
/// files, the honest word the api module spells), the argv and envp
/// rows, the file actions, the **compiled fd map** (the v5 conveyor:
/// the parent folds the view, the resolved Open actions and the file
/// actions into the child's whole fd table — see
/// [`compile_fd_map`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpawnRequest {
    /// The module image id (init's spawn word — NOT a filesystem
    /// path; the composition root resolves what it means).
    pub module: String,
    /// The argv row (NUL-separated on the wire, `String`s here).
    pub argv: Vec<String>,
    /// The envp row (`NAME=VALUE` pairs).
    pub envp: Vec<String>,
    /// The file actions, in order.
    pub actions: Vec<SpawnAction>,
    /// The **fd map** (the process round's word, compiled in the
    /// parent since v5): the child's whole fd table, one [`FdRow`] per
    /// descriptor — the real adapter's conveyor (the birth blob
    /// carries it to the child under the `map` marker); the fake
    /// world ignores it (the actions are its own word).
    pub fd_map: Vec<FdRow>,
    /// The working directory of the new image; empty: not said.
    pub cwd: String,
    /// The signal state of the new image ([`BirthSignals`]).
    pub signals: BirthSignals,
    /// `fexecve`: a srv-fs handle of the caller's own session, the
    /// image itself — launched instead of `module` opened by path
    /// (`module` still names the `.mf` beside it). The launch owns it
    /// and closes it, launched or refused.
    pub image: Option<u64>,
    /// The group and session the child starts in (process model C).
    pub group: SpawnGroup,
}

/// One conveyed descriptor row (the birth blob's fd section word,
/// 6-field since v5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdRow {
    /// The parent's descriptor number (the child adopts the same,
    /// unless a file action moved the row).
    pub fd: i32,
    /// The FS-session handle (the per-brand file id — the child
    /// shares the parent's session, so the DUP'd alias is the same
    /// file on the far side; 0 on the handle-less plane words).
    pub handle: u64,
    /// The description's flags word at the parent (the direction bits
    /// and the row — the child's adoption is verbatim; the CLOEXEC
    /// bit rides only the freshly opened rows).
    pub flags: i32,
    /// The FS kind word (file/directory — the adoption's own).
    pub kind: u8,
    /// The plane word (v5): which backend the child installs for
    /// the row — [`PLANE_FS`] a srv-fs handle, [`PLANE_CONSOLE`] a
    /// console slot, [`PLANE_NULL`]/[`PLANE_ZERO`]/[`PLANE_RANDOM`]
    /// the wells. The old 4-field rows decode as [`PLANE_FS`].
    pub plane: u8,
    /// Where the parent is in the file: the child goes on from there. Or
    /// [`nomad::birth::SHARED`]: srv-fs holds one position for both.
    pub cursor: u64,
}

/// A child whose console is not a terminal gets, for writing, a `pipe` of
/// its parent's (its id; asked once) in the console's place.
pub fn lend_console(map: &mut [FdRow], pipe: impl FnOnce() -> Option<u64>) {
    let mute = |row: &&mut FdRow| row.plane == PLANE_CONSOLE && row.fd != 0;
    if !map.iter_mut().any(|row| mute(&row)) {
        return;
    }
    if let Some(id) = pipe() {
        for row in map.iter_mut().filter(mute) {
            let flags = crate::api::O_WRONLY;
            *row = FdRow { handle: id << 2 | permabi::PM_PIPE_WRITE, flags, kind: 0, plane: PLANE_PIPE, ..*row };
        }
    }
}

/// One reaped child: the pid and the exit word it died with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitWord {
    pub pid: u64,
    /// The wait status word's PLANE contract (the real adapter's
    /// decode of the manager's death word): a POSITIVE word is the
    /// child's exit code (`w_exit` applies on the api side); a
    /// NEGATIVE word is `-signal` (the child died of it — the api
    /// renders the `WIFSIGNALED` shape, the status IS the signal).
    pub status: i32,
}

// -- the birth blob (the W2 conveyor) ------------------------------------

/// Encodes the birth blob: argv rows, envp rows, the `map` marker and
/// the 6-field fd rows — each section closed by an empty row (the
/// parse's own word). The marker rides even with no fd rows: an empty
/// map is an authoritative word too (a child with nothing open).
pub fn encode_birth_blob(argv: &[String], envp: &[String], fds: &[FdRow]) -> Vec<u8> {
    encode_birth_blob_signals(argv, envp, fds, "", &BirthSignals::default())
}

/// [`encode_birth_blob`] with the working directory, a row `cwd=` before
/// the descriptors' unless it is empty, and the signal state: a fourth section
/// (`sig`, then `mask=`, `ign=`, `pend=` in hex) when it is not the
/// born one.
pub fn encode_birth_blob_signals(
    argv: &[String],
    envp: &[String],
    fds: &[FdRow],
    cwd: &str,
    sig: &BirthSignals,
) -> Vec<u8> {
    let mut out = encode_birth_sections(argv, envp, fds, cwd);
    if *sig != BirthSignals::default() {
        for row in [
            String::from(BIRTH_SIG_MARK),
            format!("mask={:x}", sig.mask),
            format!("ign={:x}", sig.ignored),
            format!("pend={:x}", sig.pending),
        ] {
            out.extend_from_slice(row.as_bytes());
            out.push(0);
        }
        out.push(0);
    }
    out
}

fn encode_birth_sections(argv: &[String], envp: &[String], fds: &[FdRow], cwd: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for a in argv {
        out.extend_from_slice(a.as_bytes());
        out.push(0);
    }
    out.push(0); // the empty row closes the section
    for e in envp {
        out.extend_from_slice(e.as_bytes());
        out.push(0);
    }
    out.push(0);
    out.extend_from_slice(BIRTH_MAP_MARK.as_bytes());
    out.push(0);
    if !cwd.is_empty() {
        out.extend_from_slice(BIRTH_CWD.as_bytes());
        out.extend_from_slice(cwd.as_bytes());
        out.push(0);
    }
    for r in fds {
        let row = format!(
            "{}:{}:{}:{}:{}:{}",
            r.fd, r.handle, r.flags, r.kind, r.plane, r.cursor
        );
        out.extend_from_slice(row.as_bytes());
        out.push(0);
    }
    out.push(0);
    out
}

/// The parsed birth blob (the child's birth word).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BirthBlob {
    /// The argv rows.
    pub argv: Vec<String>,
    /// The envp rows (`NAME=VALUE`).
    pub envp: Vec<String>,
    /// The working directory, if the launcher said it.
    pub cwd: Option<String>,
    /// The fd rows to adopt.
    pub fds: Vec<FdRow>,
    /// The authoritative-map word (v5): the fd section led with the
    /// [`BIRTH_MAP_MARK`] marker — the birth frees the born stdio trio
    /// before the adoption (the blob's map IS the child's whole fd
    /// table). The loader's old 4-field blobs answer `false` (the trio
    /// stays).
    pub map: bool,
    /// The signal state ([`BirthSignals`]), when the blob carried it.
    pub signals: Option<BirthSignals>,
}

/// Parses the birth blob (the `ROLE_ARGV` window's bytes): three
/// sections, each NUL-separated and closed by an empty row. A fd row
/// after the [`BIRTH_MAP_MARK`] marker is 6-field
/// `fd:handle:flags:kind:plane:cursor` (decimal); a section without
/// the marker is the loader's old word — 4-field
/// `fd:handle:flags:kind` rows (the `fd=` prefix tolerated) decoded
/// as [`PLANE_FS`] rows at cursor 0. A malformed row refuses whole
/// (the birth is fail-closed — never a half-adopted child).
pub fn parse_birth_blob(blob: &[u8]) -> Result<BirthBlob, Errno> {
    // A native launcher (nomad-rt) names the working directory and the
    // three streams, and no descriptors.
    if let Some((cwd, streams)) = nomad::birth::Birth::parse(blob).ok().and_then(|b| Some((b.context()?, b))) {
        return Ok(native_birth(cwd, &streams));
    }
    let mut sections: Vec<Vec<String>> = Vec::new();
    let mut rows: Vec<String> = Vec::new();
    // The 2026-12-06 fix: the padded tail's zeros ride behind the
    // third close, but a NON-EMPTY part after it ("garbage\0\0") is
    // damage — the old loop broke at the third close and swallowed
    // the tail whole (a forged row past the birth's own words
    // parsed as a valid birth). The flag carries the verdict.
    let mut tail_damage = false;
    for part in blob.split(|&b| b == 0) {
        if sections.len() == 4 {
            if !part.is_empty() {
                tail_damage = true;
            }
            continue;
        }
        if part.is_empty() {
            // The empty row closes the section (the padded tail's
            // extra zeros ride behind the third close — ignored).
            sections.push(rows);
            rows = Vec::new();
        } else if let Ok(s) = core::str::from_utf8(part) {
            rows.push(s.to_string());
        }
    }
    if tail_damage {
        return Err(Errno::InVal);
    }
    if sections.len() < 4 && !rows.is_empty() {
        // The blob's own end closes the last section (no empty row).
        sections.push(rows);
    }
    let signals = match sections.get(3) {
        None => None,
        Some(rows) if rows.is_empty() => None, // the padded tail
        Some(rows) => Some(parse_birth_signals(rows)?),
    };
    let fd_rows = sections.get(2).cloned().unwrap_or_default();
    // The marker word: the section's first row decides the shape and
    // the authority (the loader's old sections carry no marker).
    let map = fd_rows.first().map(|r| r.as_str()) == Some(BIRTH_MAP_MARK);
    let mut body: &[String] = if map { &fd_rows[1..] } else { &fd_rows[..] };
    let mut cwd = None;
    if map && let [row, rest @ ..] = body && let Some(path) = row.strip_prefix(BIRTH_CWD) {
        cwd = Some(path.to_string());
        body = rest;
    }
    // nsh and the C programs have only this to say it with.
    let cwd = cwd.or_else(|| {
        sections.get(1)?.iter().find_map(|row| row.strip_prefix("PWD=")).map(ToString::to_string)
    });
    let mut fds = Vec::new();
    for row in body {
        // The 2026-12-06 fix: the adoption battery's own rows carry
        // the loader's `fd=` prefix (`fd=3:17:0:0`) — the encoder
        // writes the bare `3:17:0:0`. Accept both words (the prefix
        // strips; the bare row rides as it always did).
        let row = row.strip_prefix("fd=").unwrap_or(row);
        let mut it = row.split(':');
        let (Some(fd), Some(handle), Some(flags), Some(kind)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            return Err(Errno::InVal);
        };
        let (plane, cursor): (Option<&str>, Option<&str>) = if map {
            match (it.next(), it.next()) {
                (Some(p), Some(c)) => (Some(p), Some(c)),
                _ => return Err(Errno::InVal), // a 6-field row lost its tail
            }
        } else {
            (None, None)
        };
        if it.next().is_some() {
            return Err(Errno::InVal);
        }
        fds.push(FdRow {
            fd: fd.parse::<i32>().map_err(|_| Errno::InVal)?,
            handle: handle.parse::<u64>().map_err(|_| Errno::InVal)?,
            flags: flags.parse::<i32>().map_err(|_| Errno::InVal)?,
            kind: kind.parse::<u8>().map_err(|_| Errno::InVal)?,
            plane: plane
                .map(|p| p.parse::<u8>().map_err(|_| Errno::InVal))
                .transpose()?
                .unwrap_or(PLANE_FS),
            cursor: cursor
                .map(|c| c.parse::<u64>().map_err(|_| Errno::InVal))
                .transpose()?
                .unwrap_or(0),
        });
    }
    Ok(BirthBlob {
        argv: sections.first().cloned().unwrap_or_default(),
        envp: sections.get(1).cloned().unwrap_or_default(),
        cwd,
        fds,
        map,
        signals,
    })
}

fn native_birth(cwd: &str, birth: &nomad::birth::Birth) -> BirthBlob {
    use nomad::birth::Stdio;
    let text = |row: &[u8]| core::str::from_utf8(row).ok().map(|s| s.to_string());
    let mut envp: Vec<String> = birth.env().filter_map(text).filter(|row| !row.starts_with("PWD=")).collect();
    envp.push(alloc::format!("PWD={cwd}"));
    let row = |(fd, stream)| {
        let fd = fd as i32;
        let (handle, flags, kind, plane) = match stream {
            Stdio::Default => (0, crate::api::O_RDWR, 3, PLANE_CONSOLE),
            Stdio::Null | Stdio::File(_) => (0, crate::api::O_RDWR, 3, PLANE_NULL),
            Stdio::Pipe(id) if fd == 0 => (id << 2 | permabi::PM_PIPE_READ, crate::api::O_RDONLY, 0, PLANE_PIPE),
            Stdio::Pipe(id) => (id << 2 | permabi::PM_PIPE_WRITE, crate::api::O_WRONLY, 0, PLANE_PIPE),
        };
        FdRow { fd, handle, flags, kind, plane, cursor: 0 }
    };
    let fds = birth.stdio().into_iter().enumerate().map(row).collect();
    BirthBlob { argv: birth.args().filter_map(text).collect(), envp, cwd: Some(cwd.into()), fds, map: true, signals: None }
}

/// Compiles the child's fd map (the fdmap round's own pure half): the
/// parent's inheritable rows (`view` — every fd the child may keep,
/// the CLOEXEC rows already skipped, the crossable planes only), the
/// **Open** actions resolved in the parent (`extra` — one row per
/// `Open` action, in action order, the parent's fd numbering already
/// detached), and the file actions applied in order onto the evolving
/// child table — the posix_spawn discipline:
///
/// * `Dup { fd, new }` — the child's `new` names the child's `fd`
///   (dup2's word: the row copies whole; `EBADF` when `fd` is not
///   open in the child at that point — the child's table, not the
///   parent's, is the map);
/// * `Open { fd, .. }` — the next `extra` row lands at `fd` (the
///   row's own fd overridden: the child's slot, the parent-resolved
///   handle); an `Open` without its row is a wiring lie and refuses
///   `EINVAL` whole;
/// * `Close { fd }` — silent on an unopen fd (POSIX's own word).
///
/// The answer is sorted by fd — the child's birth adopts the rows
/// whole under the `map` marker (two rows with one handle alias one
/// description there; the adoption's own shared-cursor word).
pub fn compile_fd_map(
    view: &[FdRow],
    extra: &[FdRow],
    actions: &[SpawnAction],
) -> Result<Vec<FdRow>, Errno> {
    compile_fd_map_with(view, &[], extra, actions)
}

/// [`compile_fd_map`] with the close-on-exec rows: POSIX runs the file
/// actions before the exec, so a close-on-exec descriptor is a `Dup`
/// source (its copy is not close-on-exec) but never reaches the child
/// itself.
pub fn compile_fd_map_with(
    view: &[FdRow],
    cloexec: &[FdRow],
    extra: &[FdRow],
    actions: &[SpawnAction],
) -> Result<Vec<FdRow>, Errno> {
    let mut map: BTreeMap<i32, FdRow> = view.iter().map(|r| (r.fd, *r)).collect();
    let mut hidden: BTreeMap<i32, FdRow> = cloexec.iter().map(|r| (r.fd, *r)).collect();
    let mut extras = extra.iter();
    for a in actions {
        match *a {
            SpawnAction::Dup { fd, new } => {
                let mut row = *map.get(&fd).or(hidden.get(&fd)).ok_or(Errno::BadF)?;
                row.fd = new;
                hidden.remove(&new);
                map.insert(new, row);
            }
            SpawnAction::Open { fd, .. } => {
                let Some(mut row) = extras.next().copied() else {
                    return Err(Errno::InVal); // an Open without its row
                };
                row.fd = fd;
                map.insert(fd, row);
            }
            SpawnAction::Close { fd } => {
                map.remove(&fd);
                hidden.remove(&fd);
            }
        }
    }
    Ok(map.into_values().collect())
}

/// The fourth section's rows: the `sig` marker, then `mask=`, `ign=`
/// and `pend=` in hex, each once. Anything else refuses the birth.
fn parse_birth_signals(rows: &[String]) -> Result<BirthSignals, Errno> {
    if rows.first().map(|r| r.as_str()) != Some(BIRTH_SIG_MARK) {
        return Err(Errno::InVal);
    }
    let mut out = BirthSignals::default();
    let mut seen = [false; 3];
    for row in &rows[1..] {
        let (name, value) = row.split_once('=').ok_or(Errno::InVal)?;
        let v = u32::from_str_radix(value, 16).map_err(|_| Errno::InVal)?;
        let i = match name {
            "mask" => 0,
            "ign" => 1,
            "pend" => 2,
            _ => return Err(Errno::InVal),
        };
        if core::mem::replace(&mut seen[i], true) {
            return Err(Errno::InVal);
        }
        *[&mut out.mask, &mut out.ignored, &mut out.pending][i] = v;
    }
    Ok(out)
}

/// The exit word of a process a signal's default action ends
/// ([`permabi::PM_EXIT_SIGNALED`]): the parent sees `WIFSIGNALED`.
pub fn signal_exit_word(sig: i32) -> i32 {
    permabi::PM_EXIT_SIGNALED as i32 | (sig & 0x7f)
}

/// The signal of a CPU exception that ended a process (x86 vectors):
/// divide error — `SIGFPE`, breakpoint — `SIGTRAP`, invalid opcode —
/// `SIGILL`, x87 and SIMD errors — `SIGFPE`, alignment check —
/// `SIGBUS`, the rest — `SIGSEGV`.
pub fn fault_signal(vector: u64) -> i32 {
    match vector {
        0 | 16 | 19 => 8, // #DE, #MF, #XM
        3 => 5,           // #BP
        6 => 4,           // #UD
        17 => 7,          // #AC
        _ => 11,
    }
}

/// The death word (the manager's `TASK_DEATH_*|payload`) as the wait
/// status above: an exit code, or the negative signal that ended it —
/// a libposix default action ([`signal_exit_word`]), `SIGKILL` for a
/// kill, the exception's signal for a fault.
pub fn death_word_to_status(word: u64) -> i32 {
    if word >> 60 == 0 && word & permabi::PM_STATE_STOPPED != 0 {
        return STATUS_RAW | (((word & 0x7f) as i32) << 8) | 0x7f;
    }
    if word >> 60 == 0 && word & permabi::PM_STATE_CONTINUED != 0 {
        return STATUS_RAW | 0xffff;
    }
    let kind = word >> 60;
    let payload = word & permabi::PM_DEATH_MASK;
    match kind {
        1 if payload & permabi::PM_EXIT_SIGNALED != 0 && payload & 0x7f != 0 => -((payload & 0x7f) as i32),
        2 => -9,
        4 => -fault_signal(payload),
        _ => (payload & 0xff) as i32,
    }
}

/// SysV AMD64 continuation saved by `fork_x86_64.S`, in stack order.
#[repr(C)]
pub struct ForkFrame {
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub mxcsr: u32,
    pub x87_control: u16,
    pub reserved: u16,
}

const _: () = {
    assert!(core::mem::size_of::<ForkFrame>() == 64);
    assert!(core::mem::offset_of!(ForkFrame, rsp) == 48);
    assert!(core::mem::offset_of!(ForkFrame, mxcsr) == 56);
    assert!(core::mem::offset_of!(ForkFrame, x87_control) == 60);
};

/// The borrow keeps the caller's stack frame live until the synchronous
/// snapshot request returns. Its address becomes the child entry argument.
pub struct ForkContinuation<'a> {
    pub frame: &'a ForkFrame,
    pub resume: usize,
}

/// The task plane seam — the process words, typed. The fake drives
/// the battery; the real adapter (below) serves the honest subset.
pub trait TaskPlane {
    /// `getpid(2)`: this process's own identity word (the tranche's
    /// doorbell badge on the target).
    fn pid(&self) -> u64;

    fn ppid(&mut self) -> u64 {
        1
    }

    /// Create a child with a new image.
    fn spawn(&mut self, req: &SpawnRequest) -> Result<u64, Errno>;

    /// Snapshot the calling process and resume its caller in the child.
    /// The backend returns the new waitable pid to the parent.
    fn fork(&mut self, _continuation: ForkContinuation<'_>) -> Result<core::num::NonZeroU64, Errno> {
        Err(Errno::NoSys)
    }

    /// `pad`: the sender is a pad session (`ROLE_PAD`), else a
    /// terminal (`ROLE_TERMINAL`).
    fn spawn_terminal(&mut self, _req: &SpawnRequest, _sender: u64, _pad: bool) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// `execve`'s word — the **respawn relay**: launch the request's
    /// module under the SAME supervision badge (the pid — the
    /// death-watch key survives the swap), rekey the registry row on
    /// the new ctx. The api layer's `execve` words it as
    /// `respawn(pid) + _exit(0)`; the server suppresses the relay's
    /// own exit word (the row's continuation, not a death). `Err`
    /// = the launch refused (the caller keeps running — the honest
    /// execve failure word); `Ok(())` = the caller may exit now.
    fn respawn(&mut self, pid: u64, req: &SpawnRequest) -> Result<(), Errno>;

    /// The word of a child that has died, taken; `None` while it lives.
    /// Never waits.
    fn wait(&mut self, pid: u64) -> Result<Option<WaitWord>, Errno>;

    /// [`TaskPlane::wait`], and for a living child whether its death
    /// will ring the process's wake handle
    /// ([`crate::time::Sleeper::wait_ns`]).
    fn wait_ringing(&mut self, pid: u64) -> Result<(Option<WaitWord>, bool), Errno> {
        self.wait(pid).map(|w| (w, false))
    }

    /// The event loop's wait (2026-12-08): never blocks — a zombie is
    /// reaped like `WNOHANG`, a live child gets a parked wake armed on
    /// [`Self::wait_handle`] (the death wakes that handle, badged with
    /// the pid). The default is the plain `WNOHANG` poll.
    fn wait_armed(&mut self, pid: u64) -> Result<Option<WaitWord>, Errno> {
        self.wait(pid)
    }

    /// The process's own wake handle the armed waits ring (a sleep
    /// handle the caller may also bind its channels to). `None` — no
    /// handle (the fake, or a refused create).
    fn wait_handle(&mut self) -> Option<u64> {
        None
    }

    /// `kill(2)`'s `SIGKILL` half: a child's `TASK_KILL` — only a
    /// child the spawner word owns (this v1's real adapter refuses;
    /// the fake serves).
    fn kill(&mut self, pid: u64) -> Result<(), Errno>;

    /// `_exit`'s word: `TASK_EXIT` verbatim (never returns).
    fn exit(&self, status: i32) -> !;

    /// The **signal door's drain** (the F round's word): every signal
    /// word another process SENT onto this process's own front-door
    /// channel — drained at the poll points, landed in the broker.
    /// The default is the empty word (no door: nothing to drain — the
    /// battery's fakes never see a cross-process signal).
    /// Each word goes to `land`; nothing here allocates (a stop drains
    /// on a thread that may have been interrupted inside `malloc`).
    fn drain_signals(&mut self, _land: &mut dyn FnMut(u64)) {}

    /// Job control: tells the process manager this process stopped on
    /// `sig` (its launcher's `WUNTRACED` and `SIGCHLD`).
    fn report_stopped(&mut self, _sig: i32) {}

    /// A stop holds (`true`) or lets go (`false`) the process's other
    /// threads: a kicked thread waits in its upcall while held.
    fn hold_threads(&mut self, _on: bool) {}

    /// Whether the manager sends the launcher `SIGCHLD` itself, at the
    /// child's death, stop and continue (the real one, v10). Without
    /// it, `waitpid` raises it at the reap.
    fn tells_child_events(&self) -> bool {
        false
    }

    /// The **cross-process signal word** (the F round's other half):
    /// `kill(pid, sig)` to a process that is not this one — the real
    /// adapter serves it through the manager's `PM_OP_SIGNAL` (the
    /// door-word delivery); the default is the honest `ENOSYS` (no
    /// delivery plane — the battery's fake world).
    fn signal(&mut self, _pid: u64, _sig: i32) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// `kill(-pgid)`, `kill(0)`, `kill(-1)` (process model C): the
    /// signal to every process of `group` the caller may reach (0 —
    /// its own group, [`GROUP_ALL`] — all but itself). `Ok` — how many
    /// got it.
    fn signal_group(&mut self, _group: u64, _sig: i32) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// `setpgid(pid, pgid)` (0s — the caller, the pid). `Ok` — the group.
    fn set_group(&mut self, _pid: u64, _group: u64) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// `setsid()`. `Ok` — the new session.
    fn new_session(&mut self) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// `getpgid(pid)`, or with `session` `getsid(pid)` (0 — the caller).
    fn group_of(&mut self, _pid: u64, _session: bool) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// Tells the process manager this runtime reads the signal door
    /// from now on (until then it carries out the default actions).
    fn declare_runtime(&mut self) {}

    /// B.3: a pipe the process manager owns, mapped here; this process
    /// holds both ends.
    fn pipe_share(&mut self) -> Result<SharedPipe, Errno> {
        Err(Errno::NoSys)
    }

    /// B.3: the pipe `id` the launcher handed on (the tranche's
    /// `PIPE_ROLE_FD_CAP` entries), mapped here.
    fn pipe_adopt(&mut self, _id: u64) -> Result<SharedPipe, Errno> {
        Err(Errno::NoSys)
    }

    /// This process no longer holds `ends` of the pipe.
    fn pipe_close(&mut self, _id: u64, _ends: u64) {}

    /// The next launch hands `ends` of the pipe to the child.
    fn pipe_pass(&mut self, _id: u64, _ends: u64) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// Unmaps the pipe and drops the references (both ends gone here).
    fn pipe_forget(&mut self, _pipe: &SharedPipe) {}

    /// The next launch does not happen: what was handed on for it (pipes,
    /// files, sockets, words) is not for the one after it.
    fn launch_dropped(&mut self) {}

    /// PM v12: the next launch hands the child a copy of this FS handle
    /// under the same number in its own session. `ENOSYS` — an old
    /// manager: the child shares the session (the DUP alias word).
    fn file_pass(&mut self, _handle: u64) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// PM v13: the next launch hands the child this srv-net socket (the
    /// same lane, held by both); a respawn keeps it. `ENOSYS` — no
    /// manager or no net plane to hand it on: the row stays behind.
    fn sock_pass(&mut self, _handle: u64) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// PM v14 `MEMFD_CREATE`: a new empty object, held once; its id.
    fn memfd_create(&mut self) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// `MEMFD_RESIZE`.
    fn memfd_resize(&mut self, _id: u64, _size: u64) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// `MEMFD_SIZE`.
    fn memfd_size(&mut self, _id: u64) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// `MEMFD_MAP`: `pages` pages from page `first` at `va` in this
    /// process (`flags`: permabi's `PM_MEMFD_MAP_*`).
    fn memfd_map(&mut self, _id: u64, _flags: u64, _first: u64, _va: usize, _pages: u64) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// `MEMFD_CLOSE`: one reference less.
    fn memfd_close(&mut self, _id: u64) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// `MEMFD_PASS`: the next launch hands the object on. `ENOSYS` — no
    /// manager to do it: the row stays behind.
    fn memfd_pass(&mut self, _id: u64) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// One wake word onto a pipe channel.
    fn pipe_ring(&mut self, _channel: u64) {}

    /// Before a wait: the channel's words drained, the channel bound to
    /// this process's sleep object. `true` — a word will wake the wait.
    fn pipe_arm(&mut self, _channel: u64) -> bool {
        false
    }
}

/// The fake task plane — the battery's own child book, driven by the
/// **slot-cursor pid discipline** (the module doc's own rule): every
/// spawn answers the next slot's index — unique, dense, never 0 (the
/// seeded boot set occupies the low slots, the fake's own cursor
/// starts beyond it). The respawn row keeps the SAME pid (the badge
/// discipline: the death watch keyed on the pid survives the swap).
pub struct FakeTaskPlane {
    own_pid: u64,
    next_slot: u64,
    spawned: Vec<(u64, Option<i32>)>,
    exited: Option<(u64, i32)>,
    /// The last whole request (the battery's own record word).
    pub last_request: Option<SpawnRequest>,
    /// The last respawn pair (the execve relay's own record word).
    pub last_respawn: Option<(u64, SpawnRequest)>,
    /// The door's script (the F round's battery word): the marked
    /// words a poll point drains (the manager's delivery shape —
    /// `PM_SIGNAL_MARK | sig`).
    pub door_words: Vec<u64>,
    /// The signal ledger (the cross-process word's battery record).
    pub signalled: Vec<(u64, i32)>,
    /// B.3: the fake keeps pipes (the manager's half, for one process):
    /// off — `pipe_share` refuses `ENOSYS` like an old manager.
    pub pipes_on: bool,
    /// (id, page, the ends this process holds).
    pub pipes: Vec<(u64, Vec<u64>, u64)>,
    /// The `PIPE_PASS` ledger.
    pub passes: Vec<(u64, u64)>,
    /// v12: the fake hands files on (off — `ENOSYS`, an old manager).
    pub files_on: bool,
    /// The manager hands sockets on (PM v13).
    pub socks_on: bool,
    /// The manager keeps shared memory objects (PM v14): id → (size,
    /// this process's references).
    pub memfds: Option<BTreeMap<u64, (u64, u64)>>,
    /// The objects the launches asked to hand on.
    pub memfd_passes: Vec<u64>,
    /// The socket passes the launches asked for.
    pub sock_passes: Vec<u64>,
    /// The `FILE_PASS` ledger.
    pub file_passes: Vec<u64>,
    /// Every launch is refused.
    pub refuses: bool,
}

impl FakeTaskPlane {
    fn pipe_counts(&mut self, id: u64) {
        if let Some((_, page, mine)) = self.pipes.iter_mut().find(|p| p.0 == id) {
            // The fake's children hold the passed ends for good.
            let passed: u64 = self.passes.iter().filter(|p| p.0 == id).fold(0, |a, p| a | p.1);
            let ends = *mine | passed;
            // SAFETY: the page lives in the fake.
            let r = unsafe { pipeabi::ring::Ring::new(page.as_mut_ptr() as *mut u8, page.len() * 8) };
            r.set_counts((ends & 1) as u32, (ends >> 1 & 1) as u32);
        }
    }

    /// The birth: this fake's own pid word, the slot cursor seeded
    /// past the boot set (the pid discipline's own non-zero word).
    pub fn new(own_pid: u64) -> Self {
        FakeTaskPlane {
            own_pid,
            next_slot: 64, // beyond the seeded boot set — never 0
            spawned: Vec::new(),
            exited: None,
            last_request: None,
            last_respawn: None,
            door_words: Vec::new(),
            signalled: Vec::new(),
            pipes_on: false,
            pipes: Vec::new(),
            passes: Vec::new(),
            files_on: false,
            socks_on: false,
            memfds: None,
            memfd_passes: Vec::new(),
            sock_passes: Vec::new(),
            file_passes: Vec::new(),
            refuses: false,
        }
    }

    /// The test word: a child dies with a status (the wait's row).
    pub fn die(&mut self, pid: u64, status: i32) {
        self.exited = Some((pid, status));
        if let Some(row) = self.spawned.iter_mut().find(|(p, _)| *p == pid) {
            row.1 = Some(status);
        }
    }
}

impl TaskPlane for FakeTaskPlane {
    fn pid(&self) -> u64 {
        self.own_pid
    }

    fn pipe_share(&mut self) -> Result<SharedPipe, Errno> {
        if !self.pipes_on {
            return Err(Errno::NoSys);
        }
        let id = self.pipes.len() as u64 + 1;
        let mut page = alloc::vec![0u64; (pipeabi::PIPE_DATA_OFFSET + 8192) / 8];
        let (va, len) = (page.as_mut_ptr() as usize, page.len() * 8);
        // SAFETY: the page lives in the fake.
        unsafe { pipeabi::ring::Ring::new(va as *mut u8, len) }.init();
        self.pipes.push((id, page, 3));
        self.pipe_counts(id);
        Ok(SharedPipe { id, frame: 0, data: 0, room: 0, va, len })
    }

    fn pipe_close(&mut self, id: u64, ends: u64) {
        if let Some(p) = self.pipes.iter_mut().find(|p| p.0 == id) {
            p.2 &= !ends;
        }
        self.pipe_counts(id);
    }

    fn pipe_pass(&mut self, id: u64, ends: u64) -> Result<(), Errno> {
        self.passes.push((id, ends));
        self.pipe_counts(id);
        Ok(())
    }

    fn memfd_create(&mut self) -> Result<u64, Errno> {
        let objs = self.memfds.as_mut().ok_or(Errno::NoSys)?;
        let id = objs.keys().last().map_or(1, |k| k + 1);
        objs.insert(id, (0, 1));
        Ok(id)
    }

    fn memfd_resize(&mut self, id: u64, size: u64) -> Result<(), Errno> {
        let objs = self.memfds.as_mut().ok_or(Errno::NoSys)?;
        objs.get_mut(&id).filter(|o| o.1 > 0).ok_or(Errno::Perm)?.0 = size;
        Ok(())
    }

    fn memfd_size(&mut self, id: u64) -> Result<u64, Errno> {
        let objs = self.memfds.as_mut().ok_or(Errno::NoSys)?;
        objs.get(&id).filter(|o| o.1 > 0).map(|o| o.0).ok_or(Errno::Perm)
    }

    fn memfd_close(&mut self, id: u64) -> Result<(), Errno> {
        let objs = self.memfds.as_mut().ok_or(Errno::NoSys)?;
        let o = objs.get_mut(&id).filter(|o| o.1 > 0).ok_or(Errno::Perm)?;
        o.1 -= 1;
        Ok(())
    }

    fn memfd_pass(&mut self, id: u64) -> Result<(), Errno> {
        if self.memfds.is_none() {
            return Err(Errno::NoSys);
        }
        self.memfd_passes.push(id);
        Ok(())
    }

    fn sock_pass(&mut self, handle: u64) -> Result<(), Errno> {
        if !self.socks_on {
            return Err(Errno::NoSys);
        }
        self.sock_passes.push(handle);
        Ok(())
    }

    fn file_pass(&mut self, handle: u64) -> Result<(), Errno> {
        if !self.files_on {
            return Err(Errno::NoSys);
        }
        self.file_passes.push(handle);
        Ok(())
    }

    fn launch_dropped(&mut self) {
        self.passes.clear();
        self.memfd_passes.clear();
        self.sock_passes.clear();
        self.file_passes.clear();
    }

    fn spawn(&mut self, req: &SpawnRequest) -> Result<u64, Errno> {
        if self.refuses {
            return Err(Errno::NoEnt);
        }
        let pid = self.next_slot;
        self.next_slot += 1;
        self.spawned.push((pid, None));
        self.last_request = Some(req.clone());
        Ok(pid)
    }

    fn respawn(&mut self, pid: u64, req: &SpawnRequest) -> Result<(), Errno> {
        let Some(row) = self.spawned.iter_mut().find(|(p, _)| *p == pid) else {
            return Err(Errno::Srch); // no such child row: the respawn's refusal
        };
        // The badge discipline: the row keeps the SAME pid — the
        // death watch keyed on it survives the image swap; the
        // pending status resets (the replacement has not died yet).
        row.1 = None;
        self.last_respawn = Some((pid, req.clone()));
        Ok(())
    }

    fn wait(&mut self, pid: u64) -> Result<Option<WaitWord>, Errno> {
        // The fake keeps every word (a KEEP is its plain behaviour); the
        // flag words beside the pid are not its business.
        let pid = pid & !WAIT_FLAGS;
        let target = if pid == 0 { self.exited.map(|(p, _)| p) } else { Some(pid) };
        let Some(_) = target else {
            return Ok(None);
        };
        for (p, st) in &self.spawned {
            if (*p == pid || pid == 0) && let Some(s) = st {
                return Ok(Some(WaitWord { pid: *p, status: *s }));
            }
        }
        Ok(None)
    }

    fn kill(&mut self, pid: u64) -> Result<(), Errno> {
        if self.spawned.iter().any(|(p, _)| *p == pid) {
            Ok(())
        } else {
            Err(Errno::Perm) // EPERM: not ours to kill
        }
    }

    fn exit(&self, status: i32) -> ! {
        // The fake never exits the battery's process — the real word
        // (`TASK_EXIT`) never returns; the fake keeps the type honest
        // with the unreachable word.
        unreachable!("the fake's exit word: {}", status)
    }

    /// The door's drain (the F round's battery word): every marked
    /// word in the script lands as its signal number; the script
    /// empties whole (the poll point's own word).
    fn drain_signals(&mut self, land: &mut dyn FnMut(u64)) {
        for word in self.door_words.drain(..) {
            if (1..=31).contains(&(word & 0x7F)) {
                land(word & !permabi::PM_SIGNAL_MARK);
            }
        }
    }

    /// The cross-process signal word (the fake's record: the pm
    /// round's twin — every pid of its own children answers Ok, the
    /// foreign ones `ESRCH`, mirroring the manager's brand-scoped
    /// registry).
    fn signal(&mut self, pid: u64, sig: i32) -> Result<(), Errno> {
        if self.spawned.iter().any(|(p, _)| *p == pid) || pid == 0 {
            self.signalled.push((pid, sig));
            Ok(())
        } else {
            Err(Errno::Srch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    /// The fake's own words: spawn answers the slot words (the pid
    /// discipline — unique, dense, never 0), respawn keeps the pid and resets the
    /// status, wait reaps a death, kill gates on ownership.
    #[test]
    fn the_fake_s_own_words() {
        let mut t = FakeTaskPlane::new(100);
        assert_eq!(t.pid(), 100);
        let req = SpawnRequest {
            module: "a".to_string(),
            argv: vec!["-v".to_string()],
            envp: vec!["A=1".to_string()],
            actions: vec![
                SpawnAction::Dup { fd: 3, new: 1 },
                SpawnAction::Close { fd: 9 },
            ],
            fd_map: vec![],
            cwd: String::new(),
            signals: Default::default(),
            image: None,
            group: SpawnGroup::Inherit,
        };
        let a = t.spawn(&req).unwrap();
        // The fake records the LAST spawn's request (its own word) —
        // the 2026-12-06 fix: the old assert ran after the second
        // spawn and honestly saw the second request; pin the FIRST
        // spawn's record where it lives.
        assert_eq!(t.last_request.as_ref(), Some(&req));
        let b = t.spawn(&SpawnRequest::default()).unwrap();
        assert_ne!(a, b);
        assert!(a >= 64 && b > a); // the slot cursor's own words
        assert_eq!(t.wait(a).unwrap(), None);
        t.die(a, 3);
        assert_eq!(
            t.wait(a).unwrap(),
            Some(WaitWord { pid: a, status: 3 })
        );
        // The respawn relay: the exec'd image keeps the pid, the
        // status resets, the wait sees the replacement's death
        // under the ORIGINAL pid.
        t.respawn(a, &SpawnRequest { module: "b".to_string(), ..Default::default() })
            .unwrap();
        assert_eq!(t.last_respawn.as_ref().unwrap().0, a);
        assert_eq!(t.wait(a).unwrap(), None); // the replacement lives
        t.die(a, 7);
        assert_eq!(
            t.wait(a).unwrap(),
            Some(WaitWord { pid: a, status: 7 })
        );
        assert!(t.kill(b).is_ok());
        assert_eq!(t.kill(999), Err(Errno::Perm));
        // The respawn of a foreign pid refuses ESRCH.
        assert_eq!(
            t.respawn(999, &SpawnRequest::default()),
            Err(Errno::Srch)
        );
    }

    /// The status encoding row: the W macros on the musl words.
    #[test]
    fn the_status_encoding_row() {
        let st = w_exit(3);
        assert_eq!(st, 0x300);
        assert!(wifexited(st));
        assert_eq!(wexitstatus(st), 3);
        assert!(!wifsignaled(st));
        let sig = 9; // a death by signal: the status IS the signal word
        assert!(!wifexited(sig));
        assert!(wifsignaled(sig));
        assert_eq!(wtermsig(sig), 9);
        // The stop row: the macro works, nothing here ever sets it.
        assert!(wifstopped(0x7f));
        assert!(!wifstopped(0));
        assert_eq!(w_exit(-1) >> 8 & 0xff, 0xff); // the sign word truncates
    }

    /// The death word's decode: the manager's raw kernel word onto
    /// the plane's wait-status contract (positive = exit, negative =
    /// -signal).
    #[test]
    fn the_death_word_decode_row() {
        assert_eq!(death_word_to_status((1 << 60) | 3), 3);
        assert_eq!(death_word_to_status((1 << 60) | 0), 0);
        assert_eq!(death_word_to_status(1 << 61), -9);
        assert_eq!(death_word_to_status((1 << 62) | 14), -11);
        assert_eq!(death_word_to_status((1 << 62) | 0), -8, "#DE is SIGFPE");
        assert_eq!(death_word_to_status((1 << 62) | 6), -4, "#UD is SIGILL");
        let term = signal_exit_word(15) as u64;
        assert_eq!(death_word_to_status((1 << 60) | term), -15, "a default action's death");
        assert_eq!(death_word_to_status((1 << 60) | 143), 143, "a plain exit stays an exit");
    }

    #[test]
    fn a_childs_console_is_a_pipe_of_its_parents() {
        let console = |fd| FdRow { fd, handle: 0, flags: 2, kind: 3, plane: PLANE_CONSOLE, cursor: 0 };
        let file = FdRow { fd: 3, handle: 17, flags: 0, kind: 0, plane: PLANE_FS, cursor: 120 };
        let mut map = [console(0), console(1), console(2), file];
        lend_console(&mut map, || Some(5));
        let pipe = |fd| FdRow { fd, handle: 5 << 2 | 2, flags: 1, kind: 0, plane: PLANE_PIPE, cursor: 0 };
        assert_eq!(map, [console(0), pipe(1), pipe(2), file]);
        // Nothing to give, or nobody to give it to.
        let mut map = [console(1)];
        lend_console(&mut map, || None);
        assert_eq!(map, [console(1)]);
        lend_console(&mut [console(0), file], || panic!());
    }

    #[test]
    fn a_native_launcher_gives_a_directory_and_streams() {
        use nomad::birth::{Stdio, encode_with_stdio};
        let mut blob = [0; 256];
        let streams = [Stdio::Null, Stdio::Pipe(7), Stdio::Default];
        let env: [&[u8]; 2] = [b"A=42", b"PWD=/"];
        let n = encode_with_stdio(&[b"hello", b"-t"], &env, "/home", streams, &mut blob).unwrap();
        let birth = parse_birth_blob(&blob[..n]).unwrap();
        assert_eq!((birth.argv, birth.envp), (vec!["hello".into(), "-t".into()], vec!["A=42".into(), "PWD=/home".into()]));
        let row = |fd, handle, flags, kind, plane| FdRow { fd, handle, flags, kind, plane, cursor: 0 };
        let rows = [row(0, 0, 2, 3, PLANE_NULL), row(1, 7 << 2 | 2, 1, 0, PLANE_PIPE), row(2, 0, 2, 3, PLANE_CONSOLE)];
        assert_eq!((birth.fds.as_slice(), birth.map), (rows.as_slice(), true));
    }

    /// The birth blob's round trip: argv/envp/fd rows whole (the 6-field
    /// v5 word), the `map` marker rides even with no rows, the sections'
    /// empty-row closes, a malformed fd row refuses, and the loader's
    /// old 4-field word still parses (the backward-compatibility row).
    #[test]
    fn the_birth_blob_round_trips() {
        let argv = vec!["prog".to_string(), "-v".to_string()];
        let envp = vec!["HOME=/".to_string(), "A=42".to_string()];
        let fds = vec![
            FdRow { fd: 3, handle: 17, flags: 0, kind: 0, plane: PLANE_FS, cursor: 120 },
            FdRow { fd: 1, handle: 0, flags: 2, kind: 3, plane: PLANE_CONSOLE, cursor: 0 },
            FdRow { fd: 4, handle: 0, flags: 1, kind: 3, plane: PLANE_NULL, cursor: 0 },
        ];
        let blob = encode_birth_blob(&argv, &envp, &fds);
        let parsed = parse_birth_blob(&blob).unwrap();
        assert_eq!(parsed.argv, argv);
        assert_eq!(parsed.envp, envp);
        assert_eq!(parsed.fds, fds);
        assert!(parsed.map, "the encoder's sections are authoritative");
        assert_eq!(parsed.cwd, None);
        // nsh says it in the environment; the row knows better.
        let pwd = vec!["PWD=/old".to_string()];
        assert_eq!(parse_birth_blob(&encode_birth_blob(&argv, &pwd, &fds)).unwrap().cwd.as_deref(), Some("/old"));
        let both = encode_birth_blob_signals(&argv, &pwd, &fds, "/new", &BirthSignals::default());
        assert_eq!(parse_birth_blob(&both).unwrap().cwd.as_deref(), Some("/new"));
        // The empty-section word: no fds rides as the marker alone (an
        // empty authoritative map — a child with nothing open).
        let bare = encode_birth_blob(&argv, &envp, &[]);
        let parsed = parse_birth_blob(&bare).unwrap();
        assert!(parsed.fds.is_empty());
        assert!(parsed.map);
        // The marker is the section's FIRST row: a row named "map"
        // after a body row is a plain (malformed) row, never the
        // marker word (a 6-field row in the old mode refuses).
        let late = b"prog\0-v\0\0HOME=/\0\03:17:0:0:0:0\0map\0\0";
        assert!(parse_birth_blob(late).is_err());
        // A malformed fd row refuses whole.
        let mut evil = encode_birth_blob(&argv, &envp, &[]);
        evil.extend_from_slice(b"garbage\0\0".as_slice());
        assert!(parse_birth_blob(&evil).is_err());
        // Process model B: the signal section rides fourth; the born
        // state writes none, and a zero-padded tail is no section.
        let sig = BirthSignals { mask: 1 << 10, ignored: (1 << 13) | (1 << 2), pending: 1 << 15 };
        let with = encode_birth_blob_signals(&argv, &envp, &fds, "/home/a b", &sig);
        let parsed = parse_birth_blob(&with).unwrap();
        assert_eq!(parsed.cwd.as_deref(), Some("/home/a b"));
        assert_eq!(parsed.signals, Some(sig));
        assert_eq!(parsed.fds, fds);
        let mut padded = encode_birth_blob(&argv, &envp, &fds);
        assert_eq!(parse_birth_blob(&padded).unwrap().signals, None);
        padded.extend_from_slice(&[0; 16]);
        assert_eq!(parse_birth_blob(&padded).unwrap().signals, None);
        let mut padded = with.clone();
        padded.extend_from_slice(&[0; 16]);
        assert_eq!(parse_birth_blob(&padded).unwrap().signals, Some(sig));
        for bad in [&b"sig\0mask=zz\0\0"[..], b"sig\0mask=1\0mask=2\0\0", b"sig\0what=1\0\0", b"sig\0mask=1\0\0junk\0"] {
            let mut b = encode_birth_blob(&argv, &envp, &[]);
            b.extend_from_slice(bad);
            assert!(parse_birth_blob(&b).is_err(), "{:?}", core::str::from_utf8(bad));
        }
        // The loader's old word (no marker): bare 4-field rows decode
        // as Fs-plane rows at cursor 0, the born trio NOT freed.
        let old = b"prog\0-v\0\0HOME=/\0\0fd=3:17:0:0\0fd=4:18:1:1\0\0";
        let parsed = parse_birth_blob(old).unwrap();
        assert!(!parsed.map);
        assert_eq!(
            parsed.fds,
            vec![
                FdRow { fd: 3, handle: 17, flags: 0, kind: 0, plane: PLANE_FS, cursor: 0 },
                FdRow { fd: 4, handle: 18, flags: 1, kind: 1, plane: PLANE_FS, cursor: 0 },
            ]
        );
    }

    /// The compile's own words: the view starts the child's table, the
    /// actions apply in order (a Dup's source is the CHILD's table at
    /// that point), an Open's resolved row lands at the action's fd,
    /// a Close is silent on the unopen, and a Dup of a row the child
    /// never got refuses `EBADF`.
    #[test]
    fn the_compile_s_own_words() {
        let view = vec![
            FdRow { fd: 0, handle: 0, flags: 2, kind: 3, plane: PLANE_CONSOLE, cursor: 0 },
            FdRow { fd: 3, handle: 17, flags: 0, kind: 0, plane: PLANE_FS, cursor: 9 },
            FdRow { fd: 5, handle: 19, flags: 1, kind: 0, plane: PLANE_FS, cursor: 0 },
        ];
        let extra = vec![FdRow { fd: 9, handle: 77, flags: 0, kind: 0, plane: PLANE_FS, cursor: 0 }];
        let actions = vec![
            SpawnAction::Dup { fd: 3, new: 1 }, // a redirect: the child's 1 names the parent's 3
            SpawnAction::Open { fd: 4, path: "log".to_string(), flags: 1, mode: 0o666 },
            SpawnAction::Close { fd: 5 },
            SpawnAction::Close { fd: 9 }, // silent: the child never had it
        ];
        let map = compile_fd_map(&view, &extra, &actions).unwrap();
        assert_eq!(
            map,
            vec![
                FdRow { fd: 0, handle: 0, flags: 2, kind: 3, plane: PLANE_CONSOLE, cursor: 0 },
                FdRow { fd: 1, handle: 17, flags: 0, kind: 0, plane: PLANE_FS, cursor: 9 },
                FdRow { fd: 3, handle: 17, flags: 0, kind: 0, plane: PLANE_FS, cursor: 9 },
                FdRow { fd: 4, handle: 77, flags: 0, kind: 0, plane: PLANE_FS, cursor: 0 },
            ]
        );
        // A Dup of a row the child never inherited: EBADF (the child's
        // table — a pipe in the parent, say — is not the map's word).
        assert_eq!(
            compile_fd_map(
                &view,
                &[],
                &[SpawnAction::Dup { fd: 9, new: 8 }]
            ),
            Err(Errno::BadF)
        );
        // A close-on-exec descriptor is a Dup source, never a row itself.
        let hidden = [FdRow { fd: 9, handle: 99, flags: 2, kind: 0, plane: PLANE_MEMFD, cursor: 0 }];
        let map = compile_fd_map_with(&view, &hidden, &[], &[SpawnAction::Dup { fd: 9, new: 3 }]).unwrap();
        assert!(map.iter().any(|r| r.fd == 3 && r.handle == 99));
        assert!(map.iter().all(|r| r.fd != 9));
        assert_eq!(
            compile_fd_map_with(&view, &hidden, &[], &[SpawnAction::Close { fd: 9 }, SpawnAction::Dup { fd: 9, new: 3 }]),
            Err(Errno::BadF)
        );
        // An Open without its resolved row: the wiring lie refuses.
        assert_eq!(
            compile_fd_map(&view, &[], &[SpawnAction::Open {
                fd: 8, path: "x".to_string(), flags: 0, mode: 0o666
            }]),
            Err(Errno::InVal)
        );
        // The order word: a Close before the Dup of the same fd is the
        // child's own EBADF, a Dup before the Close rides.
        let seq = vec![
            SpawnAction::Close { fd: 3 },
            SpawnAction::Dup { fd: 3, new: 7 },
        ];
        assert_eq!(compile_fd_map(&view, &[], &seq), Err(Errno::BadF));
        let seq = vec![
            SpawnAction::Dup { fd: 3, new: 7 },
            SpawnAction::Close { fd: 3 },
        ];
        let map = compile_fd_map(&view, &[], &seq).unwrap();
        assert_eq!(map[2].fd, 7); // sorted: 0, 5, 7
        assert_eq!(map[2].handle, 17);
    }
}
