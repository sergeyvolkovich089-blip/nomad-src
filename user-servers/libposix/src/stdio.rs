//! The stdio plane — slots 0/1/2. A framed terminal takes precedence
//! over the serial stream when the tranche provides a session. The original console
//! (docs/POSIX.md §5) was the kernel log and an EOF read — **the
//! tty round replaces it**: the console the target arms is the
//! claimed STREAM device's session
//! ([`TtyConsole`](crate::tty) — see the tty module's own doc for
//! the non-blocking read discipline), and `LogConsole` stays the
//! fallback the headless world rides:
//!
//! * `write(1, …)`/`write(2, …)` go into the program's window in the
//!   shell, which its runtime holds ([`Native`]), and without one ride
//!   the **kernel log** — the boot-protocol log ring every process's
//!   `nomad::log` speaks. The full count is reported (neither refuses).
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
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering::{Acquire, Relaxed, Release}};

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

    /// Whether [`Console::read`] has an answer (the end counts).
    fn ready(&mut self) -> bool {
        true
    }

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
    fn ready(&mut self) -> bool {
        (**self).ready()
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

// -- the terminal line (console and PTY slave alike) -------------------

/// What a terminal line needs from its device: raw bytes in and out,
/// the settings, the job words, the line editor. The console
/// ([`ConsoleLine`]) and a PTY's slave side ([`crate::pty`]) are the two.
pub(crate) trait LineDev {
    /// Typed bytes, up to `buf.len()`: `Ok(0)` the end of the input,
    /// `EAGAIN` nothing yet.
    fn raw_read(&self, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno>;
    /// Output bytes; the count accepted.
    fn raw_write(&self, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno>;
    /// A write may take part of the bytes (a pipe; the console takes all).
    fn partial(&self) -> bool {
        false
    }
    /// The line's settings now (another process may have changed them).
    fn termios(&self, cx: &mut Cx) -> crate::tty::Termios;
    /// The session and the foreground group (`None` — no job control).
    fn job_words(&self, cx: &mut Cx) -> Option<(u64, u64)>;
    /// The line hung up: reads end, writes fail.
    fn hung_up(&self, cx: &mut Cx) -> bool;
    fn feed(&self, cx: &mut Cx, raw: &[u8], t: &crate::tty::Termios) -> crate::tty::FeedOut;
    fn has_ready(&self, cx: &mut Cx) -> bool;
    fn take_ready(&self, cx: &mut Cx, buf: &mut [u8]) -> usize;
    fn take_eof(&self, cx: &mut Cx) -> bool;
}

/// This process's group, asked once.
fn my_group(cx: &mut Cx) -> Option<u64> {
    let mut mine = MY_GROUP.load(Relaxed);
    if mine == 0 {
        mine = cx.planes.task().group_of(0, false).ok()?;
        MY_GROUP.store(mine, Relaxed);
    }
    Some(mine)
}

/// This process is outside the line's foreground group.
fn background(dev: &dyn LineDev, cx: &mut Cx) -> bool {
    let Some((_, fg)) = dev.job_words(cx) else {
        return false;
    };
    fg != 0 && my_group(cx).is_some_and(|mine| mine != fg)
}

/// POSIX job control: a process outside the foreground group that
/// reads (`SIGTTIN`), or writes under `TOSTOP` (`SIGTTOU`), stops its
/// group instead — unless it ignores or blocks the signal: then a read
/// fails `EIO` and a write goes on.
pub(crate) fn job_gate(dev: &dyn LineDev, cx: &mut Cx, sig: i32) -> Result<(), Errno> {
    if !background(dev, cx) {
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

/// Moves what was typed, up to `limit` bytes, through the line editor;
/// `Ok(0)` is the end of the input, `EAGAIN` nothing typed. A signal
/// character the editor finds is delivered here: its `EINTR` belongs to
/// this very call. `gate`: a background reader is stopped (else it only
/// sees nothing).
fn pump(dev: &dyn LineDev, cx: &mut Cx, limit: usize, gate: bool) -> Result<usize, Errno> {
    let t = dev.termios(cx);
    if gate {
        job_gate(dev, cx, crate::signal::SIGTTIN)?;
    } else if background(dev, cx) {
        return Err(Errno::Again);
    }
    let mut raw = [0; 256];
    let len = limit.min(raw.len());
    let n = dev.raw_read(cx, &mut raw[..len])?;
    let out = dev.feed(cx, &raw[..n], &t);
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
        let _ = put(dev, cx, &out.echo);
    }
    Ok(n)
}

/// Writes with the output settings applied: `OPOST | ONLCR` turns a
/// line feed into CR LF. The count is `data`'s.
fn put(dev: &dyn LineDev, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
    let t = dev.termios(cx);
    if t.c_lflag & TOSTOP != 0 {
        job_gate(dev, cx, crate::signal::SIGTTOU)?;
    }
    if t.c_oflag & (OPOST | ONLCR) != (OPOST | ONLCR) {
        return dev.raw_write(cx, data);
    }
    if dev.partial() {
        // A line feed goes as CR LF, whole (two bytes a pipe takes at
        // once); the count is of `data` taken so far.
        let mut done = 0;
        while done < data.len() {
            let rest = &data[done..];
            let step = match rest.iter().position(|&b| b == b'\n') {
                Some(0) => dev.raw_write(cx, b"\r\n").map(|n| (n == 2) as usize),
                at => dev.raw_write(cx, &rest[..at.unwrap_or(rest.len())]),
            };
            match step {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
        }
        return Ok(done);
    }
    let mut out = Vec::with_capacity(data.len() + data.len() / 8);
    for &b in data {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
    dev.raw_write(cx, &out).map(|_| data.len())
}

/// `read(2)` on a terminal line.
pub(crate) fn line_read(dev: &dyn LineDev, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
    if buf.is_empty() {
        return Ok(0);
    }
    if !dev.has_ready(cx) {
        match if dev.hung_up(cx) { Ok(0) } else { pump(dev, cx, buf.len(), true) } {
            // A line that hangs up sends its SIGHUP before it ends: the
            // program sees them in this order too.
            Ok(0) => {
                cx.poll_gate();
                return Ok(0);
            }
            Err(Errno::Again) => return Err(cx.would_block()),
            r => r?,
        };
    }
    match dev.take_ready(cx, buf) {
        0 if dev.take_eof(cx) => Ok(0),
        0 => Err(cx.would_block()),
        n => Ok(n),
    }
}

/// `write(2)` on a terminal line.
pub(crate) fn line_write(dev: &dyn LineDev, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
    put(dev, cx, data)
}

/// `poll(2)` on a terminal line: readable when a line (or the end) is
/// there. A background process polls without being stopped.
pub(crate) fn line_poll(dev: &dyn LineDev, cx: &mut Cx) -> Ready {
    let end = !dev.has_ready(cx) && pump(dev, cx, usize::MAX, false) == Ok(0);
    Ready { read: end || dev.has_ready(cx), write: true, hup: end, ..Ready::default() }
}

/// The process's console as a terminal line: its editor and settings
/// are the process's (a shared terminal's settings its session's).
pub(crate) struct ConsoleLine;

impl LineDev for ConsoleLine {
    fn raw_read(&self, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        let n = cx.console.read(buf)?;
        if n == 0 && !cx.console.framed() {
            return Err(Errno::Again);
        }
        Ok(n)
    }

    fn raw_write(&self, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        cx.console.write(data)
    }

    fn termios(&self, cx: &mut Cx) -> crate::tty::Termios {
        if let Some(Some(t)) = cx.console.shared_termios() {
            *cx.termios = t;
        }
        *cx.termios
    }

    fn job_words(&self, cx: &mut Cx) -> Option<(u64, u64)> {
        cx.console.job_words()
    }

    fn hung_up(&self, cx: &mut Cx) -> bool {
        cx.console.hung_up()
    }

    fn feed(&self, cx: &mut Cx, raw: &[u8], t: &crate::tty::Termios) -> crate::tty::FeedOut {
        cx.editor.feed(raw, t)
    }

    fn has_ready(&self, cx: &mut Cx) -> bool {
        cx.editor.has_ready()
    }

    fn take_ready(&self, cx: &mut Cx, buf: &mut [u8]) -> usize {
        cx.editor.take_ready(buf)
    }

    fn take_eof(&self, cx: &mut Cx) -> bool {
        cx.editor.take_eof()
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

    /// Job control on the console (`tcsetpgrp`'s `SIGTTOU`).
    pub(crate) fn job_gate(cx: &mut Cx, sig: i32) -> Result<(), Errno> {
        job_gate(&ConsoleLine, cx, sig)
    }
}

impl FileOps for Tty {
    fn read(&self, _file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        if !cx.console.is_tty() {
            return if buf.is_empty() { Ok(0) } else { cx.console.read(buf) };
        }
        line_read(&ConsoleLine, cx, buf)
    }

    fn write(&self, _file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        if !cx.console.is_tty() {
            return cx.console.write(data);
        }
        line_write(&ConsoleLine, cx, data)
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(Self::node())
    }

    fn poll(&self, _file: &OpenFile, cx: &mut Cx) -> Ready {
        if !cx.console.is_tty() {
            return Ready { read: cx.console.ready(), write: true, ..Ready::default() };
        }
        let r = line_poll(&ConsoleLine, cx);
        Ready { hup: false, ..r }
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

/// What the program's runtime does for a console that is no terminal
/// (nomad-rt, which every C program has): it holds the shell's window.
pub struct Native {
    /// Shows bytes of a stream in the window, or in the log without one.
    pub print: fn(&[u8]),
    /// The pipe a child writes to for this program to show it.
    pub children: fn() -> Option<u64>,
    /// Waits until what the children wrote is shown.
    pub drain: fn(),
    /// Runs the launch of `execve`, which gets for the next image the
    /// window's door or the pipe this program's words go to, and answers
    /// whether it succeeded.
    pub hand_over: fn(&mut dyn FnMut(Option<nomad::cap::CapHandle>, Option<u64>) -> bool),
    /// Before a fork: leaves the program one thread.
    pub before_fork: fn(),
    /// After it, in the parent, or if there was no fork.
    pub after_fork: fn(),
    /// First thing in the child: the pipe of the parent's that shows its
    /// words, whose reading end it does not need.
    ///
    /// # Safety
    /// The child has one thread and its own tranche in the parent's place.
    pub forked: unsafe fn() -> Option<u64>,
    /// Reads what the user types in the window; `None` — not yet. Without
    /// a window that is the end.
    pub read: fn(&mut [u8]) -> Option<usize>,
    /// Whether `read` has an answer.
    pub ready: fn() -> bool,
    /// What `read` still waits for rings this handle with this badge.
    pub rings: fn(nomad::cap::CapHandle, usize) -> bool,
}

static NATIVE: AtomicPtr<Native> = AtomicPtr::new(core::ptr::null_mut());

/// `libposix.a` says so before the program's birth.
pub fn set_native(native: &'static Native) {
    NATIVE.store(core::ptr::from_ref(native).cast_mut(), Release);
}

pub(crate) fn native() -> Option<&'static Native> {
    // SAFETY: only ever a `&'static`.
    unsafe { NATIVE.load(Acquire).as_ref() }
}

/// The console that is no terminal: the runtime's ([`Native`]), else the
/// kernel's log: the ring's own 31-byte line budget a chunk at a time (it
/// truncates at its own door; the full count rides home regardless — the
/// log is a witness, not a backpressure plane).
pub struct LogConsole;

impl LogConsole {
    /// The ring's per-line budget (log's own LINE-1 word).
    const CHUNK: usize = 31;
}

impl Console for LogConsole {
    fn write(&mut self, data: &[u8]) -> Result<usize, crate::Errno> {
        if let Some(native) = native() {
            (native.print)(data);
            return Ok(data.len());
        }
        let mut off = 0;
        while off < data.len() {
            let end = (off + Self::CHUNK).min(data.len());
            klog::log(&data[off..end]);
            off = end;
        }
        Ok(data.len())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, crate::Errno> {
        // The kernel's log has no input: EOF, the `/dev/null`-like word.
        native().map_or(Ok(0), |native| (native.read)(buf).ok_or(crate::Errno::Again))
    }

    fn ready(&mut self) -> bool {
        native().is_none_or(|native| (native.ready)())
    }

    fn rings(&mut self) -> bool {
        let (Some(native), Some(wake)) = (native(), crate::real::process_wake()) else { return false };
        (native.rings)(wake, crate::real::WAKE_TERMINAL)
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
