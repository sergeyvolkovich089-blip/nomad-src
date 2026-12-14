//! What an open file does: the interface behind a descriptor, one
//! implementation per kind of file.
//!
//! [`crate::table::OpenFile`] holds what every kind shares (the access
//! mode, the flags, the cursor) and the [`FileOps`] of its own kind. A
//! kind keeps what belongs to it in itself (a pipe end holds its ring);
//! what belongs to the process reaches it through [`Cx`].
//!
//! The kinds move here from [`crate::table::Plane`] one at a time
//! (ROADMAP B.4, step 2b). Still there: srv-fs's files, the sockets and
//! the console.

use crate::devfs::{DevFs, WeakEntropy};
use crate::environ::Environ;
use crate::errno::Errno;
use crate::planes::Planes;
use crate::procfs::Facts;
use crate::stat::Stat;
use crate::table::OpenFile;
use crate::vfs::DirEntry;
use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt::Debug;

/// The process's side of one operation.
pub struct Cx<'a> {
    pub planes: &'a mut dyn Planes,
    /// The host fakes' random well ([`Cx::random`]).
    pub entropy: &'a mut WeakEntropy,
    /// The device table (`/dev`'s tree).
    pub devfs: &'a DevFs,
    /// What `/proc/self` tells of the process ([`Cx::facts`]).
    pub cmdline: &'a [u8],
    pub environ: &'a Environ,
    pub cwd: &'a str,
    pub open_files: usize,
    /// A signal handler ran on the way into this call.
    pub interrupted: bool,
}

impl Cx<'_> {
    /// The refusal of an operation with nothing to do yet: `EINTR` when
    /// a handler ran on the way in, `EAGAIN` otherwise.
    pub fn would_block(&self) -> Errno {
        if self.interrupted { Errno::Intr } else { Errno::Again }
    }

    /// What `/proc` renders, as of now.
    pub fn facts(&mut self) -> Facts {
        Facts {
            cmdline: self.cmdline.to_vec(),
            env: self.environ.render(),
            // From the kernel's start, not the TSC's own zero.
            uptime_ms: self.planes.clock().boot_ns().unwrap_or(0) / 1_000_000,
            pid: self.planes.task().pid(),
            cwd: self.cwd.to_string(),
            fds: self.open_files,
        }
    }

    /// Fills `buf` from the kernel CSPRNG. An unseeded generator
    /// refuses `EAGAIN` — never a weaker stand-in. Only a plane with no
    /// generator at all (`NoSys`: the host fakes) uses the
    /// deterministic test well.
    pub fn random(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
        match self.planes.random(buf) {
            Err(Errno::NoSys) => {
                self.entropy.fill(buf);
                Ok(())
            }
            r => r,
        }
    }
}

/// `poll(2)`'s view of a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ready {
    pub read: bool,
    pub write: bool,
    /// The other side is gone (`POLLHUP`).
    pub hup: bool,
    /// Writing can only fail (`POLLERR`).
    pub err: bool,
}

/// One kind of open file.
///
/// The caller has already checked the descriptor and its access mode.
/// Every method takes `&self`: descriptors share the object. The last
/// descriptor's close drops it.
pub trait FileOps: Debug {
    /// `read(2)`; `0` is the end of the file.
    fn read(&self, file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno>;

    /// `write(2)`; a partial count is legal.
    fn write(&self, file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno>;

    /// `fstat(2)`.
    fn stat(&self, file: &OpenFile, cx: &mut Cx) -> Result<Stat, Errno>;

    /// `poll(2)`: the state right now, without waiting.
    fn poll(&self, file: &OpenFile, cx: &mut Cx) -> Ready;

    /// Whether `lseek(2)` moves the cursor (`ESPIPE` otherwise).
    fn seekable(&self) -> bool {
        false
    }

    /// `isatty(3)`.
    fn is_tty(&self) -> bool {
        false
    }

    /// One page of a directory from [`OpenFile::cookie`] on, and the
    /// cookie of the page after it (`READDIR_END`: none).
    fn readdir(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<(Vec<DirEntry>, u64), Errno> {
        Err(Errno::NotDir)
    }

    /// The `PLANE_*` word ([`crate::task`]) a spawned child reopens
    /// this file by; `None` — it does not leave the process.
    fn inherit_word(&self) -> Option<u8> {
        None
    }

    /// `fpathconf(_PC_PIPE_BUF)`; `None` — not a pipe.
    fn pipe_buf(&self) -> Option<usize> {
        None
    }
}
