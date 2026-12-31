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
use crate::signal::{SIGALRM, Signals};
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
    pub termios: &'a mut Termios,
    /// What [`Cx::poll_gate`] notices in.
    pub signals: &'a Signals,
    pub alarm_at: &'a mut Option<u64>,
    /// A signal that interrupts the call came due on the way in, or
    /// during it: its handler runs when the call ends.
    pub interrupted: bool,
}

impl Cx<'_> {
    /// Update the position and flags of an open description under srv-fs's
    /// claim. Forked processes have different client locks and FD tables.
    pub(crate) fn with_description<T>(
        &mut self,
        file: &OpenFile,
        run: impl FnOnce(&mut Self) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let Some(handle) = file.ops.fs_handle().filter(|_| file.fork_shared.get()) else {
            return run(self);
        };
        let (position, flags) = loop {
            match self.vfs.description_call(fs::FS_OP_OFD_BEGIN, handle, 0) {
                Ok(words) => break words,
                Err(error) if error.errno() == Errno::Busy => {
                    self.poll_gate();
                    if self.interrupted {
                        return Err(Errno::Intr);
                    }
                    self.planes.sleeper().sleep_ms(1)?;
                }
                Err(error) => return Err(error.errno()),
            }
        };
        file.position().set(position);
        file.flags.set(flags as i32);
        let result = run(self);
        let released = self.vfs.description_call(fs::FS_OP_OFD_END, handle, file.position().get())
            .map_err(|error| error.errno());
        result.and_then(|value| released.map(|_| value))
    }

    /// The point where signals are noticed: the ones other processes
    /// sent and the alarm when it is due join the pending set. One that
    /// would run a handler or end the process sets [`Cx::interrupted`]:
    /// the call answers `EINTR` rather than waiting, and the signal is
    /// delivered at the call's border (`api::blocking::deliver`).
    pub fn poll_gate(&mut self) {
        let signals = self.signals;
        self.planes.task().drain_signals(&mut |word| {
            let _ = signals.with(|b| b.enqueue_word(word));
        });
        if let Some(deadline) = *self.alarm_at {
            if self.planes.clock().now_ns().unwrap_or(0) >= deadline {
                *self.alarm_at = None;
                let _ = self.signals.with(|b| b.enqueue(SIGALRM));
            }
        }
        // ROADMAP B.4 4b: noticed here, delivered at the call's border
        // (`api::blocking::deliver`), where nothing borrows the state.
        if self.signals.with(|b| b.due()) {
            self.interrupted = true;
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

    /// The handle word a spawned child's fd row carries: srv-fs's
    /// handle, or a pipe's `id << 2 | end` (B.3).
    fn inherit_handle(&self) -> Option<u64> {
        self.fs_handle()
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
    /// A pipe end a launch can hand on (B.3).
    fn pipe_end(&self) -> Option<&dyn crate::pipe::PipeEnd> {
        None
    }

    fn pipe_buf(&self) -> Option<usize> {
        None
    }

    /// A spawned child's fd row's second word (the `cursor` field) on a
    /// plane that needs two handles (a socket pair's write ring).
    fn inherit_cursor(&self) -> Option<u64> {
        None
    }

    /// A shared memory object's description (`memfd_create`).
    fn memfd(&self) -> Option<&crate::memfd::Memfd> {
        None
    }

    /// A spawned child's fd row's `kind` word when it is not the
    /// description's (a socket's state bits).
    fn inherit_kind(&self) -> Option<u8> {
        None
    }

    /// A socket pair's end (`socketpair(2)`); `None` — not one.
    /// A PTY's side: its core and whether this is the master.
    fn pty(&self) -> Option<(&alloc::rc::Rc<crate::pty::PtyCore>, bool)> {
        None
    }

    fn sock_pair(&self) -> Option<&crate::sockpair::SockEnd> {
        None
    }
}
