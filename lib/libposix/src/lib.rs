//! libposix — the POSIX compatibility library (docs/POSIX.md): the
//! process's own POSIX half over srv-fs's v3 primitive row.
//!
//! ## The split
//!
//! srv-fs speaks a Plan-9-shaped wire (server-allocated handles, no
//! fd numbers, no `.`/`..`, no per-open modes — its own honest
//! design); **this crate is where the POSIX process lives**:
//!
//! * the **fd table** ([`table`]) — Linux fs/file.c's two-level
//!   shape and its `alloc_fd` rule (the lowest free descriptor),
//!   `dup`/`dup2` sharing one file description (one cursor);
//! * the **errno row** ([`errno`]) — musl 1.2.5's numbers verbatim,
//!   the `FS_E_*` row translated onto it;
//! * the **path plane** ([`path`]) — lexical `.`/`..` resolution
//!   against the CWD, `PATH_MAX`/`NAME_MAX` budgets, the trailing-
//!   symlink follow bounded by `SYMLOOP_MAX` → `ELOOP`;
//! * the **O_\* plane** ([`api`]) — `O_CREAT`/`O_EXCL`/`O_TRUNC`/
//!   `O_APPEND`/`O_DIRECTORY`/`O_NOFOLLOW` over the server's
//!   OPEN/CREATE/TRUNCATE, per-fd access modes client-side enforced;
//! * the **record layouts** ([`stat`]) — musl's x86-64 `struct stat`
//!   (144 bytes) and the packed `dirent` records a `getdents`-shaped
//!   buffer carries;
//! * the **stdio plane** ([`stdio`]) — slots 0/1/2 over the kernel
//!   log (write) and EOF (read), the tty round's honest v1.
//!
//! The whole surface hangs off one [`vfs::Vfs`] seam: the host
//! battery drives the REAL `FsServer` (RamFs backing, a full-rights
//! session) through [`FakeVfs`]; the target rides [`RealVfs`] — one
//! `ClientSession` dialogue per call. The C world links the
//! `posix_*` surface ([`c` module re-exports in `api`]'s own file —
//! see `real.rs`'s companion docs and docs/POSIX.md §6).
//!
//! ## Provenance
//!
//! musl 1.2.5 (MIT) is the reference for every constant, layout and
//! rule this crate names: errno numbers (arch/generic/bits/errno.h),
//! `struct stat` (arch/x86_64/bits/stat.h), `struct dirent`
//! (arch/generic/bits/dirent.h), the `O_*`/`SEEK_*` bits
//! (arch/generic/bits/fcntl.h), the limits (include/limits.h). No
//! musl code is compiled in — the numbers and the semantics are the
//! borrowed words, verified against the tarball in the tests.

#![no_std]
extern crate alloc;

pub mod api;
pub mod conf;
pub mod devfs;
pub mod environ;
pub mod errno;
pub mod file;
pub mod fnmatch;
pub mod fsfile;
pub mod ipc;
pub mod lock;
pub mod mem;
pub mod netsock;
pub mod path;
pub mod pipe;
pub mod pty;
pub mod sockpair;
pub mod memfd;
pub mod planes;
pub mod procfs;
pub mod real;
pub mod signal;
pub mod stat;
pub mod stdio;
pub mod synth;
pub mod table;
pub mod task;
pub mod thread;
pub mod time;
mod terminal;
pub use termabi::TERM_ROLE_TERMINAL as TERMINAL_ROLE;
pub mod tty;
pub mod vt;
mod vt_width;
pub mod vfs;
pub mod wait;

pub use api::{
    Posix, O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, F_DUPFD, F_DUPFD_CLOEXEC,
    F_GETFD, F_GETFL, F_SETFD, F_SETFL, FD_CLOEXEC, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY, POLLERR, POLLIN, POLLNVAL, POLLOUT, PollFd, SEEK_CUR, SEEK_END, SEEK_SET,
    AT_FDCWD, AT_SYMLINK_NOFOLLOW,
};
pub use devfs::{DevFs, DevRegistry};
pub use errno::Errno;
pub use mem::{
    FakeMem, MemPlane, MemRights, MAP_ANONYMOUS, MAP_FIXED, MAP_NORESERVE, MAP_PRIVATE, MAP_SHARED, PROT_EXEC,
    PROT_NONE, PROT_READ, PROT_WRITE,
};
pub use netsock::{NetPlane, SockaddrIn, AF_INET, SOCK_DGRAM, SOCK_STREAM};
pub use planes::Planes;
pub use procfs::{ProcFacts, ProcFs};
pub use real::RealVfs;
pub use signal::{SigHandler, Sigaction, SignalBroker, Sigset};
// The v4 attribute plane's own words: the record row the seam
// re-exports, musl's UTIME/XATTR sentinels, the mode bits row.
pub use stat::{XATTR_CREATE, XATTR_REPLACE, UTIME_NOW, UTIME_OMIT};
pub use vfs::{AttrRow, AttrSet, TimeSet};
pub use stdio::{Console, LogConsole, Native, set_native};
pub use table::{FD_MAX, OpenFile};
pub use task::{
    FdRow, PLANE_CONSOLE, PLANE_FS, PLANE_NULL, PLANE_RANDOM, PLANE_ZERO, SpawnAction,
    SpawnRequest, TaskPlane,
};
pub use thread::{ThreadPlane, ThreadSpec};
pub use time::{Clock, Sleeper};
pub use tty::{StreamSession, TtyConsole};

/// The C surface: the `posix_*` names a C program links (see
/// `src/real.rs`'s `c` section — the target-only `extern "C"` row,
/// documented in docs/POSIX.md §6). Re-exported here so the crate's
/// index names the whole surface.
pub use real::c;
