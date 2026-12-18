//! The stdio plane — slots 0/1/2. A framed terminal takes precedence
//! over the serial stream when the tranche provides a session. The original console
//! (docs/POSIX.md §5) was the kernel log and an EOF read — **the
//! tty round replaces it**: the console the target arms is the
//! claimed STREAM device's session
//! ([`TtyConsole`](crate::tty) — see the tty module's own doc for
//! the non-blocking read discipline), and `LogConsole` stays the
//! fallback the headless world rides:
//!
//! * `write(1, …)`/`write(2, …)` ride the **kernel log** — the
//!   boot-protocol log ring every process's `nomad::log` speaks
//!   (a real, readable console for a headless machine — the same
//!   plane the boot log's own lines ride). The full count is
//!   reported (the log never refuses).
//! * `read(0, …)` answers **EOF** (`Ok(0)` — the `/dev/null`-like
//!   word; no console input plane exists to refuse or deliver;
//!   the tty's own "nothing yet" word is `Err(EAGAIN)`, the
//!   trait's `Result` row below).
//! * `lseek` on the trio refuses `ESPIPE`; `fstat` answers the
//!   character-device row (`from_char`); `close` is a plain
//!   success.
//!
//! The descriptors themselves are ordinary ones: open files of the kind
//! [`Tty`], which `/dev/console` and `/dev/tty` open too.
//!
//! Tests inject their own [`Console`] (a recorder); the target
//! rides [`LogConsole`] or a claimed-session [`TtyConsole`](crate::tty).

use crate::devfs::NODE_CHAR;
use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::stat::Stat;
use crate::table::OpenFile;
use crate::tty::{ONLCR, OPOST, TOSTOP};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// This process's group, as a shared terminal compares it with its
/// foreground (0 — ask the manager again: `setpgid`/`setsid` forget it).
static MY_GROUP: AtomicU64 = AtomicU64::new(0);

/// The group changed (or may have): ask again next time.
pub(crate) fn forget_group() {
    MY_GROUP.store(0, Relaxed);
}
use nomad::log as klog;

/// The console plane: the stdio trio's own seam (the claimed
/// STREAM session's console — [`TtyConsole`](crate::tty) — is the
/// real word; `LogConsole` the headless fallback).
pub trait Console {
    /// One write's worth (the count is the caller's — the plane never
    /// refuses).
    fn write(&mut self, data: &[u8]) -> Result<usize, crate::Errno>;

    /// One read's worth: `Ok(0)` = EOF (the log console's own
    /// word), `Err(EAGAIN)` = nothing pending yet (the tty's
    /// non-blocking discipline — the blocking word needs the park
    /// point, the next round's item).
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, crate::Errno>;

    /// Whether the plane is a real tty (`isatty`'s own word: the
    /// claimed STREAM session answers true, the log console false).
    fn is_tty(&self) -> bool {
        false
    }
    fn framed(&self) -> bool {
        false
    }
    fn winsize(&mut self) -> Option<(u16, u16)> {
        None
    }
    /// Whether new input rings the process's wake handle
    /// ([`crate::wait`]); otherwise a waiting read polls.
    fn rings(&mut self) -> bool {
        false
    }
    /// A terminal its session's processes share (term v2, ROADMAP Г3):
    /// `Some` with the session's termios (`None` inside — none set yet);
    /// `None` — the console is this process's own.
    fn shared_termios(&mut self) -> Option<Option<crate::tty::Termios>> {
        None
    }
    fn set_shared_termios(&mut self, _t: &crate::tty::Termios) {}
    /// A shared terminal's session and foreground group (0 — not yet).
    fn job_words(&mut self) -> Option<(u64, u64)> {
        None
    }
    /// Sets the foreground group; the session is taken when there is
    /// none yet, refused when it is another (false).
    fn set_job_words(&mut self, _sid: u64, _fg: u64) -> bool {
        false
    }
    /// The terminal hung up: reads end, writes fail.
    fn hung_up(&mut self) -> bool {
        false
    }
}

impl<C: Console + ?Sized> Console for alloc::boxed::Box<C> {
    fn write(&mut self, data: &[u8]) -> Result<usize, crate::Errno> {
        (**self).write(data)
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, crate::Errno> {
        (**self).read(buf)
    }
    fn is_tty(&self) -> bool {
        (**self).is_tty()
    }
    fn framed(&self) -> bool {
        (**self).framed()
    }
    fn winsize(&mut self) -> Option<(u16, u16)> {
        (**self).winsize()
    }
    fn rings(&mut self) -> bool {
        (**self).rings()
    }
    fn shared_termios(&mut self) -> Option<Option<crate::tty::Termios>> {
        (**self).shared_termios()
    }
    fn set_shared_termios(&mut self, t: &crate::tty::Termios) {
        (**self).set_shared_termios(t)
    }
    fn job_words(&mut self) -> Option<(u64, u64)> {
        (**self).job_words()
    }
    fn set_job_words(&mut self, sid: u64, fg: u64) -> bool {
        (**self).set_job_words(sid, fg)
    }
    fn hung_up(&mut self) -> bool {
        (**self).hung_up()
    }
}

/// An open file over the process's terminal ([`Cx::console`]). Holds
/// nothing: the terminal, its line editor and its settings are one per
/// process.
#[derive(Debug)]
pub struct Tty;

impl Tty {
    /// A fresh description of the terminal.
    pub fn open(flags: i32) -> OpenFile {
        OpenFile::new(Self, NODE_CHAR, flags)
    }

    /// The device's record, by path or by descriptor.
    pub fn node() -> Stat {
        Stat::from_char(0x636F_6E73, 0)
    }

    /// Moves what was typed, up to `limit` bytes, through the line
    /// editor; `Ok(0)` is the end of the input, `EAGAIN` nothing typed.
    /// A signal character is delivered here: its `EINTR` belongs to
    /// this very call.
    fn pump(cx: &mut Cx, limit: usize, gate: bool) -> Result<usize, Errno> {
        Self::refresh(cx);
        if gate {
            Self::job_gate(cx, crate::signal::SIGTTIN)?;
        } else if Self::background(cx) {
            return Err(Errno::Again);
        }
        let mut raw = [0; 256];
        let len = limit.min(raw.len());
        let n = cx.console.read(&mut raw[..len])?;
        if n == 0 && !cx.console.framed() {
            return Err(Errno::Again);
        }
        let out = cx.editor.feed(&raw[..n], cx.termios);
        if let Some(sig) = out.signal {
            // The terminal's signals go to the program's group (its job,
            // process model Г4), this process among them; without a
            // manager, to itself.
            if cx.planes.task().signal_group(0, sig).is_err() {
                let _ = cx.signals.with(|b| b.enqueue(sig));
            }
            cx.poll_gate();
        }
        if !out.echo.is_empty() {
            let _ = Self::put(cx, &out.echo);
        }
        Ok(n)
    }

    /// Writes with the output settings applied: `OPOST | ONLCR` turns a
    /// line feed into CR LF. The count is `data`'s.
    fn put(cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        Self::refresh(cx);
        if cx.termios.c_lflag & TOSTOP != 0 {
            Self::job_gate(cx, crate::signal::SIGTTOU)?;
        }
        let cooked = cx.termios.c_oflag & (OPOST | ONLCR) == (OPOST | ONLCR);
        if !cooked || !cx.console.is_tty() {
            return cx.console.write(data);
        }
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            if b == b'\n' {
                out.push(b'\r');
            }
            out.push(b);
        }
        cx.console.write(&out).map(|_| data.len())
    }
}

impl Tty {
    /// This process is outside the shared terminal's foreground group.
    fn background(cx: &mut Cx) -> bool {
        let Some((_, fg)) = cx.console.job_words() else {
            return false;
        };
        if fg == 0 {
            return false;
        }
        let mut mine = MY_GROUP.load(Relaxed);
        if mine == 0 {
            mine = match cx.planes.task().group_of(0, false) {
                Ok(g) => g,
                Err(_) => return false,
            };
            MY_GROUP.store(mine, Relaxed);
        }
        mine != fg
    }

    /// A shared terminal's settings are its session's: another process
    /// may have changed them.
    fn refresh(cx: &mut Cx) {
        if let Some(Some(t)) = cx.console.shared_termios() {
            *cx.termios = t;
        }
    }

    /// POSIX job control on a shared terminal: a process outside the
    /// foreground group that reads (`SIGTTIN`), or writes under
    /// `TOSTOP` (`SIGTTOU`), stops its group instead — unless it ignores
    /// or blocks the signal: then a read fails `EIO` and a write goes on.
    pub(crate) fn job_gate(cx: &mut Cx, sig: i32) -> Result<(), Errno> {
        if !Self::background(cx) {
            return Ok(());
        }
        let refused = cx.signals.with(|b| b.ignored_set().has(sig) || b.blocked_set().has(sig));
        if refused {
            return if sig == crate::signal::SIGTTIN { Err(Errno::Io) } else { Ok(()) };
        }
        if cx.planes.task().signal_group(0, sig).is_err() {
            let _ = cx.signals.with(|b| b.enqueue(sig));
        }
        cx.poll_gate();
        Err(Errno::Intr)
    }
}

impl FileOps for Tty {
    fn read(&self, _file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !cx.console.is_tty() {
            return cx.console.read(buf);
        }
        if cx.console.hung_up() && !cx.editor.has_ready() {
            return Ok(0);
        }
        if !cx.editor.has_ready() {
            match Self::pump(cx, buf.len(), true) {
                Ok(0) => return Ok(0),
                Err(Errno::Again) => return Err(cx.would_block()),
                r => r?,
            };
        }
        match cx.editor.take_ready(buf) {
            0 if cx.editor.take_eof() => Ok(0),
            0 => Err(cx.would_block()),
            n => Ok(n),
        }
    }

    fn write(&self, _file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        Self::put(cx, data)
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(Self::node())
    }

    fn poll(&self, _file: &OpenFile, cx: &mut Cx) -> Ready {
        // A console that is no terminal reads as the end of the file.
        let end = !cx.console.is_tty()
            || (!cx.editor.has_ready() && Self::pump(cx, usize::MAX, false) == Ok(0));
        Ready { read: end || cx.editor.has_ready(), write: true, ..Ready::default() }
    }

    fn inherit_word(&self) -> Option<u8> {
        Some(crate::task::PLANE_CONSOLE)
    }

    fn is_tty(&self, cx: &mut Cx) -> bool {
        cx.console.is_tty()
    }

    fn winsize(&self, cx: &mut Cx) -> Option<(u16, u16)> {
        cx.console.winsize()
    }

    fn rings(&self, cx: &mut Cx) -> bool {
        cx.console.rings()
    }
}

/// The kernel-log console: the log ring's own 31-byte line budget a
/// chunk at a time (the ring truncates at its own door; the full
/// count rides home regardless — the log is a witness, not a
/// backpressure plane).
pub struct LogConsole;

impl LogConsole {
    /// The ring's per-line budget (log's own LINE-1 word).
    const CHUNK: usize = 31;
}

impl Console for LogConsole {
    fn write(&mut self, data: &[u8]) -> Result<usize, crate::Errno> {
        let mut off = 0;
        while off < data.len() {
            let end = (off + Self::CHUNK).min(data.len());
            klog::log(&data[off..end]);
            off = end;
        }
        Ok(data.len())
    }

    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, crate::Errno> {
        // No console input plane: EOF, the `/dev/null`-like word.
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    

    /// The recorder: what the tests' stdio writes land in.
    #[derive(Default)]
    struct Rec {
        out: alloc::vec::Vec<u8>,
    }

    impl Console for Rec {
        fn write(&mut self, data: &[u8]) -> Result<usize, crate::Errno> {
            self.out.extend_from_slice(data);
            Ok(data.len())
        }
        fn read(&mut self, _buf: &mut [u8]) -> Result<usize, crate::Errno> {
            Ok(0)
        }
    }

    /// The kernel-log console: full count, chunked at the ring's
    /// budget, EOF reads (the recorder proves the trait's shape).
    #[test]
    fn the_console_planes_own_words() {
        let mut c = Rec::default();
        assert_eq!(c.write(b"hello").unwrap(), 5);
        assert_eq!(c.read(&mut [0u8; 4]), Ok(0));
        assert_eq!(c.out, b"hello");
        // The log console's count is honest regardless of the ring.
        let mut l = LogConsole;
        assert_eq!(l.write(&[b'x'; 100]).unwrap(), 100);
        assert_eq!(l.read(&mut [0u8; 8]), Ok(0));
    }
}
