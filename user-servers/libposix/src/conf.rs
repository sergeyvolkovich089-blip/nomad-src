//! The conf plane — POSIX's own declaration discipline: the
//! `sysconf`/`pathconf`/`fpathconf` row, `uname`, the rlimit words.
//! The standard's rule is that an implementation declares what it has
//! — `-1` is the honest "not supported" word, `0` "supported",
//! `EINVAL` "not even a name I know" — and this module says the
//! machine's truth into every one of them.
//!
//! The numbers are musl's own rows (sequential from 0 — verified
//! against the tarball; glibc's big numbers are NOT borrowed): the
//! `_SC_` row in unistd.h, the `_PC_` row beside it. `_POSIX_VERSION`
//! is `200809L` — the POSIX.1-2008 base this library's fd/file/pipe/
//! signal subset serves.
//!
//! ## The feature row (the module's own honesty)
//!
//! The `_POSIX_*` compile-time macros become runtime words here:
//! threads, semaphores, shared memory, timers, AIO, memory
//! protection, asynchronous IO, process spawning's fork half — all
//! `-1`, the honest "no", said ONCE at a place a program can read,
//! instead of a hundred scattered `ENOSYS` surprises. The words this
//! library DOES own (fd table, pipes, sockets-dgram, signals at poll
//! points, timers' alarm subset) answer their values.

use crate::errno::Errno;
use crate::path::{NAME_MAX, PATH_MAX};
use crate::pipe::PIPE_CAP;
use crate::table::FD_MAX;

/// `_POSIX_VERSION` — 200809L (POSIX.1-2008, the base subset).
pub const _POSIX_VERSION: i64 = 200809;

// -- the _SC row (musl's own numbers, unistd.h) ---------------------------

/// `sysconf`: `_SC_ARG_MAX` (musl: 0).
pub const _SC_ARG_MAX: i32 = 0;
/// `sysconf`: `_SC_CHILD_MAX` (musl: 1).
pub const _SC_CHILD_MAX: i32 = 1;
/// `sysconf`: `_SC_CLK_TCK` (musl: 2).
pub const _SC_CLK_TCK: i32 = 2;
/// `sysconf`: `_SC_NGROUPS_MAX` (musl: 3).
pub const _SC_NGROUPS_MAX: i32 = 3;
/// `sysconf`: `_SC_OPEN_MAX` (musl: 4).
pub const _SC_OPEN_MAX: i32 = 4;
/// `sysconf`: `_SC_STREAM_MAX` (musl: 5).
pub const _SC_STREAM_MAX: i32 = 5;
/// `sysconf`: `_SC_TZNAME_MAX` (musl: 6).
pub const _SC_TZNAME_MAX: i32 = 6;
/// `sysconf`: `_SC_JOB_CONTROL` (musl: 7).
pub const _SC_JOB_CONTROL: i32 = 7;
/// `sysconf`: `_SC_SAVED_IDS` (musl: 8).
pub const _SC_SAVED_IDS: i32 = 8;
/// `sysconf`: `_SC_REALTIME_SIGNALS` (musl: 9).
pub const _SC_REALTIME_SIGNALS: i32 = 9;
/// `sysconf`: `_SC_TIMERS` (musl: 11).
pub const _SC_TIMERS: i32 = 11;
/// `sysconf`: `_SC_ASYNCHRONOUS_IO` (musl: 12).
pub const _SC_ASYNCHRONOUS_IO: i32 = 12;
/// `sysconf`: `_SC_MAPPED_FILES` (musl: 16).
pub const _SC_MAPPED_FILES: i32 = 16;
/// `sysconf`: `_SC_MEMLOCK` (musl: 17).
pub const _SC_MEMLOCK: i32 = 17;
/// `sysconf`: `_SC_MEMORY_PROTECTION` (musl: 19).
pub const _SC_MEMORY_PROTECTION: i32 = 19;
/// `sysconf`: `_SC_MESSAGE_PASSING` (musl: 20).
pub const _SC_MESSAGE_PASSING: i32 = 20;
/// `sysconf`: `_SC_NPROCESSORS_CONF` (musl: 83).
pub const _SC_NPROCESSORS_CONF: i32 = 83;
/// `sysconf`: `_SC_NPROCESSORS_ONLN` (musl: 84). The C surface answers
/// both from the kernel's count of started cores.
pub const _SC_NPROCESSORS_ONLN: i32 = 84;
/// `sysconf`: `_SC_SEMAPHORES` (musl: 21).
pub const _SC_SEMAPHORES: i32 = 21;
/// `sysconf`: `_SC_SHARED_MEMORY_OBJECTS` (musl: 22).
pub const _SC_SHARED_MEMORY_OBJECTS: i32 = 22;
/// `sysconf`: `_SC_VERSION` (musl: 29).
pub const _SC_VERSION: i32 = 29;
/// `sysconf`: `_SC_PAGE_SIZE` (musl: 30).
pub const _SC_PAGE_SIZE: i32 = 30;
/// `sysconf`: `_SC_PAGESIZE` (musl: 30, the same number as
/// `_SC_PAGE_SIZE`; 31 is `_SC_RTSIG_MAX`).
pub const _SC_PAGESIZE: i32 = _SC_PAGE_SIZE;
/// `sysconf`: `_SC_THREADS` — **this library's own row number**
/// (musl's late `_SC_` enum tail is not mirrored; the C shim's
/// header defines the same number, so a mismatch cannot cross the
/// boundary — POSIX leaves the numbers implementation-defined).
pub const _SC_THREADS: i32 = 67;

// -- the _PC row (musl's own numbers, unistd.h) -----------------------------

/// `pathconf`: `_PC_LINK_MAX` (musl: 0).
pub const _PC_LINK_MAX: i32 = 0;
/// `pathconf`: `_PC_MAX_CANON` (musl: 1).
pub const _PC_MAX_CANON: i32 = 1;
/// `pathconf`: `_PC_MAX_INPUT` (musl: 2).
pub const _PC_MAX_INPUT: i32 = 2;
/// `pathconf`: `_PC_NAME_MAX` (musl: 3).
pub const _PC_NAME_MAX: i32 = 3;
/// `pathconf`: `_PC_PATH_MAX` (musl: 4).
pub const _PC_PATH_MAX: i32 = 4;
/// `pathconf`: `_PC_PIPE_BUF` (musl: 5).
pub const _PC_PIPE_BUF: i32 = 5;
/// `pathconf`: `_PC_CHOWN_RESTRICTED` (musl: 6).
pub const _PC_CHOWN_RESTRICTED: i32 = 6;
/// `pathconf`: `_PC_NO_TRUNC` (musl: 7).
pub const _PC_NO_TRUNC: i32 = 7;
/// `pathconf`: `_PC_VDISABLE` (musl: 8).
pub const _PC_VDISABLE: i32 = 8;
/// `pathconf`: `_PC_SOCK_MAXBUF` (musl: 12).
pub const _PC_SOCK_MAXBUF: i32 = 12;
/// `pathconf`: `_PC_SYMLINK_MAX` (musl: 19).
pub const _PC_SYMLINK_MAX: i32 = 19;

// -- sysconf -----------------------------------------------------------------

/// `sysconf(3)`: the machine's own word for one `_SC_` name — the
/// value, `-1` (supported-but-absent, the standard's own "no"), or
/// `EINVAL` for a name this row does not carry.
pub fn sysconf(name: i32) -> Result<i64, Errno> {
    match name {
        _SC_ARG_MAX => Ok(0x1000), // the spawn argv budget (init's own blob bound)
        _SC_CHILD_MAX => Ok(64),    // the child registry's own budget
        _SC_CLK_TCK => Ok(100),
        _SC_NGROUPS_MAX => Ok(-1),  // no group plane
        _SC_OPEN_MAX => Ok(FD_MAX as i64),
        _SC_STREAM_MAX => Ok(-1),   // no stdio FILE plane
        _SC_TZNAME_MAX => Ok(-1),   // no TZ plane
        _SC_JOB_CONTROL => Ok(-1),  // no session plane
        _SC_SAVED_IDS => Ok(-1),
        _SC_REALTIME_SIGNALS => Ok(-1), // no RT signal row
        _SC_TIMERS => Ok(-1),       // no timer_create plane
        _SC_ASYNCHRONOUS_IO => Ok(-1),
        _SC_MAPPED_FILES => Ok(-1), // no mmap plane
        _SC_MEMLOCK => Ok(-1),
        _SC_MEMORY_PROTECTION => Ok(-1),
        _SC_MESSAGE_PASSING => Ok(-1), // no SysV/POSIX mq
        _SC_SEMAPHORES => Ok(-1),
        _SC_SHARED_MEMORY_OBJECTS => Ok(-1),
        _SC_VERSION => Ok(_POSIX_VERSION),
        _SC_PAGE_SIZE => Ok(0x1000),
        _SC_THREADS => Ok(-1), // the futex round's own item
        _ => Err(Errno::InVal),
    }
}

// -- pathconf -----------------------------------------------------------------

/// `pathconf(3)` — the lexical row (no symlink walk: the budgets are
/// the router's own, one answer for every path the FS seam serves).
pub fn pathconf(name: i32) -> Result<i64, Errno> {
    match name {
        _PC_LINK_MAX => Ok(8),
        _PC_MAX_CANON => Ok(255), // the editor's line budget
        _PC_MAX_INPUT => Ok(255),
        _PC_NAME_MAX => Ok(NAME_MAX as i64),
        _PC_PATH_MAX => Ok(PATH_MAX as i64),
        _PC_PIPE_BUF => Ok(PIPE_CAP as i64),
        _PC_CHOWN_RESTRICTED => Ok(-1),
        _PC_NO_TRUNC => Ok(-1),
        _PC_VDISABLE => Ok(-1),
        _PC_SOCK_MAXBUF => Ok(-1), // no SO_SNDBUF word yet
        _PC_SYMLINK_MAX => Ok(-1), // the FS seam's own word, not ours
        _ => Err(Errno::InVal),
    }
}

// -- uname ---------------------------------------------------------------------

/// `struct utsname` — musl's own layout: six NUL-terminated fields,
/// 65 bytes each (`_UTSNAMELEN`).
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Utsname {
    /// The OS name ("nomad").
    pub sysname: [u8; 65],
    /// The node name ("" — no hostname plane; the network round owns
    /// it).
    pub nodename: [u8; 65],
    /// The release ("2.0").
    pub release: [u8; 65],
    /// The version ("libposix/9").
    pub version: [u8; 65],
    /// The machine ("x86_64" — the only arch this stand carries).
    pub machine: [u8; 65],
    /// The domain name ("" — no resolver plane).
    pub domainname: [u8; 65],
}

impl Utsname {
    /// The zeroed record.
    pub fn zeroed() -> Self {
        Utsname {
            sysname: [0; 65],
            nodename: [0; 65],
            release: [0; 65],
            version: [0; 65],
            machine: [0; 65],
            domainname: [0; 65],
        }
    }
}

/// `uname(2)`: the machine's own record — every word one this stand
/// can defend, the empty fields the honest absences.
pub fn uname(out: &mut Utsname) {
    let fill = |dst: &mut [u8; 65], word: &str| {
        let n = word.len().min(64);
        dst[..n].copy_from_slice(&word.as_bytes()[..n]);
        dst[n] = 0;
    };
    fill(&mut out.sysname, "nomad");
    fill(&mut out.nodename, "");
    fill(&mut out.release, "2.0");
    fill(&mut out.version, "libposix/9");
    fill(&mut out.machine, "x86_64");
    fill(&mut out.domainname, "");
}

// -- rlimit ---------------------------------------------------------------------

/// `RLIMIT_NOFILE` (musl x86-64: 7) — the one limit this library
/// enforces (the fd table's own wall).
pub const RLIMIT_NOFILE: i32 = 7;
/// `RLIMIT_STACK` (musl x86-64: 3).
pub const RLIMIT_STACK: i32 = 3;
/// `RLIMIT_AS` (musl x86-64: 9).
pub const RLIMIT_AS: i32 = 9;
/// `RLIM_INFINITY` (musl: `~0UL`).
pub const RLIM_INFINITY: u64 = u64::MAX;

/// `struct rlimit` — musl's own row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Rlimit {
    /// The soft limit (the enforced one).
    pub rlim_cur: u64,
    /// The hard limit (the ceiling the soft word may rise to).
    pub rlim_max: u64,
}

/// `getrlimit(2)`: `NOFILE` the table's own budget, `STACK`/`AS` the
/// infinity word (no memory plane to enforce either — the honest
/// unlimited), everything else in musl's row refuses `EINVAL`.
pub fn getrlimit(resource: i32, out: &mut Rlimit) -> Result<(), Errno> {
    match resource {
        RLIMIT_NOFILE => {
            *out = Rlimit { rlim_cur: FD_MAX as u64, rlim_max: FD_MAX as u64 };
            Ok(())
        }
        RLIMIT_STACK | RLIMIT_AS => {
            *out = Rlimit { rlim_cur: RLIM_INFINITY, rlim_max: RLIM_INFINITY };
            Ok(())
        }
        _ => Err(Errno::InVal),
    }
}

/// `setrlimit(2)`, the stateless row: `NOFILE` answers `EINVAL` here —
/// the live pair is the fd table's (`Posix::setrlimit` moves it, fitted
/// to srv-fs's session quota at birth); `STACK`/`AS` accept-and-inert (no memory plane to hand them to —
/// stored never, the unlimited word IS the standing one). Everything
/// else refuses `EINVAL`.
pub fn setrlimit(resource: i32, _new: &Rlimit) -> Result<(), Errno> {
    match resource {
        RLIMIT_NOFILE => Err(Errno::InVal),
        RLIMIT_STACK | RLIMIT_AS => Ok(()),
        _ => Err(Errno::InVal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The conf row: the machine's own words, the unknown name's
    /// refusal, the version word.
    #[test]
    fn the_conf_row_s_own_words() {
        assert_eq!(sysconf(_SC_OPEN_MAX).unwrap(), FD_MAX as i64);
        assert_eq!(sysconf(_SC_PAGE_SIZE).unwrap(), 0x1000);
        assert_eq!(sysconf(_SC_PAGESIZE).unwrap(), 0x1000);
        assert_eq!(sysconf(_SC_CLK_TCK).unwrap(), 100);
        assert_eq!(sysconf(_SC_ARG_MAX).unwrap(), 0x1000);
        assert_eq!(sysconf(_SC_VERSION).unwrap(), 200809);
        // The honest -1 row (each absence named, not silent).
        for name in [
            _SC_THREADS,
            _SC_TIMERS,
            _SC_SEMAPHORES,
            _SC_MAPPED_FILES,
            _SC_REALTIME_SIGNALS,
            _SC_JOB_CONTROL,
        ] {
            assert_eq!(sysconf(name).unwrap(), -1);
        }
        assert_eq!(sysconf(999), Err(Errno::InVal));
        // The path row.
        assert_eq!(pathconf(_PC_NAME_MAX).unwrap(), 255);
        assert_eq!(pathconf(_PC_PATH_MAX).unwrap(), 4096);
        assert_eq!(pathconf(_PC_PIPE_BUF).unwrap(), PIPE_CAP as i64);
        assert_eq!(pathconf(999), Err(Errno::InVal));
    }

    /// The uname record and the rlimit words.
    #[test]
    fn the_uname_and_rlimit_words() {
        let mut u = Utsname::zeroed();
        uname(&mut u);
        assert_eq!(&u.sysname[..5], b"nomad");
        assert_eq!(&u.machine[..6], b"x86_64");
        assert_eq!(u.nodename[0], 0);
        let mut r = Rlimit { rlim_cur: 0, rlim_max: 0 };
        getrlimit(RLIMIT_NOFILE, &mut r).unwrap();
        assert_eq!(r.rlim_cur, FD_MAX as u64);
        getrlimit(RLIMIT_AS, &mut r).unwrap();
        assert_eq!(r.rlim_cur, RLIM_INFINITY);
        assert_eq!(setrlimit(RLIMIT_NOFILE, &r), Err(Errno::InVal));
        assert!(setrlimit(RLIMIT_STACK, &r).is_ok());
        // RLIMIT_CORE: refused (the out word is untouched on EINVAL).
        assert_eq!(getrlimit(4, &mut r), Err(Errno::InVal));
    }
}
