//! What an open file does: the interface behind a descriptor, one
//! implementation per kind of file.
//!
//! [`crate::table::OpenFile`] holds what every kind shares (the access
//! mode, the flags, the cursor) and the [`FileOps`] of its own kind. A
//! kind keeps what belongs to it in itself (a pipe end holds its ring);
//! what belongs to the process reaches it through [`Cx`].

use crate::devfs::{DevFs, WeakEntropy};
use crate::environ::Environ;
use crate::errno::Errno;
use crate::netsock::Socket;
use crate::planes::Planes;
use crate::procfs::Facts;
use crate::signal::{Outcome, SIGALRM, SignalBroker};
use crate::stat::Stat;
use crate::stdio::Console;
use crate::table::{FdTable, OpenFile};
use crate::tty::{LineEditor, Termios};
use crate::vfs::{DirEntry, Vfs};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt::Debug;

/// The process's side of one operation.
pub struct Cx<'a> {
    /// srv-fs.
    pub vfs: &'a mut dyn Vfs,
    pub planes: &'a mut dyn Planes,
    /// The host fakes' random well ([`Cx::random`]).
    pub entropy: &'a mut WeakEntropy,
    /// The device table (`/dev`'s tree).
    pub devfs: &'a DevFs,
    /// What `/proc/self` tells of the process ([`Cx::facts`]).
    pub cmdline: &'a [u8],
    pub environ: &'a Environ,
    pub cwd: &'a str,
    pub table: &'a FdTable,
    /// The process's terminal ([`crate::stdio::Tty`]).
    pub console: &'a mut dyn Console,
    pub editor: &'a mut LineEditor,
    pub termios: &'a Termios,
    /// What [`Cx::poll_gate`] delivers from.
    pub signals: &'a mut SignalBroker,
    pub alarm_at: &'a mut Option<u64>,
    /// A signal handler ran on the way into this call, or during it.
    pub interrupted: bool,
}

impl Cx<'_> {
    /// The border where signals are delivered: the ones other processes
    /// sent, the alarm when it is due, then the pending set, lowest
    /// first. A caught one sets [`Cx::interrupted`]; one that
    /// terminates exits right here (`128 + sig`).
    pub fn poll_gate(&mut self) {
        for sig in self.planes.task().drain_signals() {
            let _ = self.signals.enqueue(sig);
        }
        if let Some(deadline) = *self.alarm_at {
            if self.planes.clock().now_ns().unwrap_or(0) >= deadline {
                *self.alarm_at = None;
                let _ = self.signals.enqueue(SIGALRM);
            }
        }
        loop {
            match self.signals.deliver() {
                Outcome::Calm => return,
                Outcome::Ran => self.interrupted = true,
                Outcome::Dropped => {}
                Outcome::Term(sig) => self.planes.task().exit(128 + sig),
            }
        }
    }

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
            fds: self.table.open_count(),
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
/// descriptor's close calls [`FileOps::release`], then drops it.
pub trait FileOps: Debug {
    /// `read(2)`; `0` is the end of the file.
    fn read(&self, file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno>;

    /// `write(2)`; a partial count is legal.
    fn write(&self, file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno>;

    /// `fstat(2)`.
    fn stat(&self, file: &OpenFile, cx: &mut Cx) -> Result<Stat, Errno>;

    /// `poll(2)`: the state right now, without waiting.
    fn poll(&self, file: &OpenFile, cx: &mut Cx) -> Ready;

    /// The last descriptor is closed: give back what a server holds for
    /// the file. What the process itself holds goes with the drop.
    fn release(&self, _cx: &mut Cx) -> Result<(), Errno> {
        Ok(())
    }

    /// The socket calls' way in; `None` — `ENOTSOCK`.
    fn socket(&self) -> Option<&Socket> {
        None
    }

    /// Whether `lseek(2)` moves the cursor (`ESPIPE` otherwise).
    fn seekable(&self) -> bool {
        false
    }

    /// Where `SEEK_END` counts from.
    fn end(&self, file: &OpenFile, _cx: &mut Cx) -> Result<u64, Errno> {
        Ok(file.size.get())
    }

    /// srv-fs's handle, for the calls only its files have (attributes,
    /// `ftruncate`, `mmap`, a spawned child's copy); `None` — not a file
    /// of srv-fs.
    fn fs_handle(&self) -> Option<u64> {
        None
    }

    /// Whether the file's server rings the process's wake handle when
    /// a waiting `read`/`write`/`poll` may go on ([`crate::wait`]);
    /// otherwise the wait polls.
    fn rings(&self, _cx: &mut Cx) -> bool {
        false
    }

    /// `isatty(3)`.
    fn is_tty(&self, _cx: &mut Cx) -> bool {
        false
    }

    /// A terminal's size, `(columns, rows)`; `None` — it has none.
    fn winsize(&self, _cx: &mut Cx) -> Option<(u16, u16)> {
        None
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
