//! The tty plane — the stdio trio's own device session, the round
//! that replaces [`LogConsole`](crate::stdio). **There is no tty
//! server in this system and none is planned**: the console is the
//! *claimed STREAM device* (drv-serial's GIO-stream dialect through
//! srv-dev), and the whole tty half — the session, the `isatty`
//! word, the non-blocking read discipline — lives in libposix, right
//! where the /dev and /proc emulations live. One library, one
//! process's own POSIX half, no new servers.
//!
//! ## The session seam
//!
//! A STREAM-class service cap claimed off the registry speaks the
//! **GIO-stream dialect**: `READ`/`WRITE`/`FLUSH` with the byte
//! payload riding the invocation's conveyed frame. The
//! [`StreamSession`] trait is that dialect, typed — the target rides
//! [`crate::real`]'s `RealStream` (one `ClientSession` over the
//! claimed cap, one scratch frame), the host battery a recorder.
//!
//! ## The non-blocking word (v1's own honesty)
//!
//! The serial driver answers a READ with whatever is *pending* —
//! zero is a legal word, and there is no push plane yet (the driver
//! polls on request boundaries; PORT.md's own gap). A POSIX read
//! returning 0 would lie "EOF", so the tty read distinguishes the
//! two words: **0 bytes pending is `EAGAIN`**, never EOF (this v1
//! runs the console in its `O_NONBLOCK` discipline — the blocking
//! word needs the timer's park point, the next round's item). The
//! stdio plane's `Console::read` grew the same shape
//! ([`crate::stdio`]): `Ok(0)` stays the honest EOF, `EAGAIN` the
//! "nothing yet" word.
//!
//! ## What a termios round would own
//!
//! `isatty(0/1/2)` answers the armed word; `tcgetattr`/`tcsetattr`
//! keep a local struct (`ECHO`, `ICANON`, `OPOST` accepted, stored,
//! never sent — there is no line discipline to send them to: the
//! device is a raw byte stream and this library says so).

use crate::errno::Errno;
use crate::signal::{SIGINT, SIGQUIT};
use alloc::vec::Vec;

// -- the termios row (musl's x86-64 bits, the Linux uapi values) ---------

/// `ISIG` (x86-64: 0x1) — the VINTR/VQUIT/VSUSP recognition word.
pub const ISIG: u32 = 0x0001;
/// `ICANON` (x86-64: 0x2) — the line discipline's own bit.
pub const ICANON: u32 = 0x0002;
/// `ECHO` (x86-64: 0x8).
pub const ECHO: u32 = 0x0008;
/// `ECHOE` (x86-64: 0x10) — the erase echo.
pub const ECHOE: u32 = 0x0010;
/// `ECHOK` (x86-64: 0x20) — the kill echo.
pub const ECHOK: u32 = 0x0020;
/// `ECHONL` (x86-64: 0x40).
pub const ECHONL: u32 = 0x0040;
/// `NOFLSH` (x86-64: 0x80) — accepted, inert (the flush word is
/// the editor's own clear, always).
pub const NOFLSH: u32 = 0x0080;
/// `TOSTOP` (x86-64: 0x100) — accepted, inert (no job control).
pub const TOSTOP: u32 = 0x0100;
/// `IEXTEN` (x86-64: 0x8000) — accepted, inert (the VLNEXT/VREPRINT
/// discipline is the next round's own item; the bytes ride the line
/// raw, the module doc says so).
pub const IEXTEN: u32 = 0x8000;

/// `ISTRIP` (x86-64: 0o0040) — strip 8th bit on input.
pub const ISTRIP: u32 = 0o0040;
/// `INLCR` (x86-64: 0o0100) — translate NL to CR on input.
pub const INLCR: u32 = 0o0100;
/// `IGNCR` (x86-64: 0o0200) — ignore CR on input.
pub const IGNCR: u32 = 0o0200;
/// `ICRNL` (x86-64: 0o0400) — translate CR to NL on input.
pub const ICRNL: u32 = 0o0400;

/// `OPOST` (x86-64: 0x1) — the output processing bit.
pub const OPOST: u32 = 0x0001;
/// `ONLCR` (x86-64: 0x4) — NL-to-CRNL on output.
pub const ONLCR: u32 = 0x0004;

/// `VINTR` (x86-64 index: 0).
pub const VINTR: usize = 0;
/// `VQUIT` (x86-64 index: 1).
pub const VQUIT: usize = 1;
/// `VERASE` (x86-64 index: 2).
pub const VERASE: usize = 2;
/// `VKILL` (x86-64 index: 3).
pub const VKILL: usize = 3;
/// `VEOF` (x86-64 index: 4).
pub const VEOF: usize = 4;
/// `VMIN` (x86-64 index: 6).
pub const VMIN: usize = 6;
/// `VSUSP` (x86-64 index: 10).
pub const VSUSP: usize = 10;
/// `VEOL` (x86-64 index: 11) — disabled (0) in the born row.
pub const VEOL: usize = 11;
/// `VWERASE` (x86-64 index: 14).
pub const VWERASE: usize = 14;
/// `VEOL2` (x86-64 index: 16) — disabled (0) in the born row.
pub const VEOL2: usize = 16;
/// `NCCS` (x86-64: 32 control characters).
pub const NCCS: usize = 32;

/// `TCSANOW` (musl: 0).
pub const TCSANOW: i32 = 0;
/// `TCSADRAIN` (musl: 1) — accepted (the change is immediate; there
/// is no output queue to drain — the stream plane is synchronous).
pub const TCSADRAIN: i32 = 1;
/// `TCSAFLUSH` (musl: 2) — accepted AND honored: the pending line
/// and the ready queue are dropped (the input flush word).
pub const TCSAFLUSH: i32 = 2;

/// `struct termios` — musl's x86-64 layout (the flag row, the
/// control characters, the speeds — the speeds inert here: no
/// modem plane to set, stored never sent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Termios {
    /// `c_iflag` — accepted-and-inert row (no input processing a
    /// byte stream does: IGNBRK… IXON stored only).
    pub c_iflag: u32,
    /// `c_oflag` — `OPOST`/`ONLCR` honored on the console's writes.
    pub c_oflag: u32,
    /// `c_cflag` — accepted, inert (no baud/parity plane).
    pub c_cflag: u32,
    /// `c_lflag` — the editor's own bits (`ISIG`, `ICANON`, the
    /// `ECHO` row).
    pub c_lflag: u32,
    /// `c_line` — accepted, inert.
    pub c_line: u8,
    /// `c_cc` — the control characters (the Linux defaults).
    pub c_cc: [u8; NCCS],
    /// `c_ispeed` — inert.
    pub c_ispeed: u32,
    /// `c_ospeed` — inert.
    pub c_ospeed: u32,
}

impl Termios {
    /// The born row — **the raw v8 word**: every flag clear (the
    /// console rides the claimed session raw and non-blocking, the
    /// standing discipline of the last round), the control
    /// characters the Linux defaults. POSIX's classic `ICANON|ECHO`
    /// console is OPT-IN: a program that wants the line discipline
    /// calls `tcsetattr` and says so (the api module's doc spells
    /// this divergence — the library does not impose a discipline
    /// nobody asked for).
    pub fn raw() -> Self {
        let mut cc = [0u8; NCCS];
        cc[VINTR] = 0x03; // ^C
        cc[VQUIT] = 0x1c; // ^\
        cc[VERASE] = 0x7f; // DEL
        cc[VKILL] = 0x15; // ^U
        cc[VEOF] = 0x04; // ^D
        cc[8] = 0x11; // VSTART ^Q
        cc[9] = 0x13; // VSTOP ^S
        cc[VSUSP] = 0x1a; // ^Z
        cc[12] = 0x12; // VREPRINT ^R
        cc[13] = 0x0f; // VDISCARD ^O
        cc[VWERASE] = 0x17; // ^W
        cc[15] = 0x16; // VLNEXT ^V
        cc[VMIN] = 1;
        cc[5] = 0; // VTIME
        Termios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: cc,
            c_ispeed: 0,
            c_ospeed: 0,
        }
    }

    /// The classic cooked row — the opt-in word (`ICANON|ECHO|ECHOE|
    /// ECHOK|ISIG`, output post-processing on).
    pub fn cooked() -> Self {
        let mut t = Self::raw();
        t.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK;
        t.c_oflag = OPOST | ONLCR;
        t
    }

    /// musl's x86-64 layout as bytes (60 of them): what a shared page
    /// keeps.
    pub fn to_bytes(&self) -> [u8; 60] {
        let mut b = [0u8; 60];
        b[0..4].copy_from_slice(&self.c_iflag.to_le_bytes());
        b[4..8].copy_from_slice(&self.c_oflag.to_le_bytes());
        b[8..12].copy_from_slice(&self.c_cflag.to_le_bytes());
        b[12..16].copy_from_slice(&self.c_lflag.to_le_bytes());
        b[16] = self.c_line;
        b[17..49].copy_from_slice(&self.c_cc);
        b[52..56].copy_from_slice(&self.c_ispeed.to_le_bytes());
        b[56..60].copy_from_slice(&self.c_ospeed.to_le_bytes());
        b
    }

    /// [`Termios::to_bytes`] read back.
    pub fn from_bytes(b: &[u8; 60]) -> Self {
        let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mut cc = [0u8; NCCS];
        cc.copy_from_slice(&b[17..49]);
        Termios {
            c_iflag: word(0),
            c_oflag: word(4),
            c_cflag: word(8),
            c_lflag: word(12),
            c_line: b[16],
            c_cc: cc,
            c_ispeed: word(52),
            c_ospeed: word(56),
        }
    }

    /// The canonical word.
    pub fn canon(&self) -> bool {
        self.c_lflag & ICANON != 0
    }

    /// The ISIG word.
    pub fn isig(&self) -> bool {
        self.c_lflag & ISIG != 0
    }
}

/// `struct winsize` (musl's layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Winsize {
    /// Rows.
    pub ws_row: u16,
    /// Columns.
    pub ws_col: u16,
    /// Horizontal pixels.
    pub ws_xpixel: u16,
    /// Vertical pixels.
    pub ws_ypixel: u16,
}

/// `TIOCGWINSZ` (musl x86-64: 0x5413).
pub const TIOCGWINSZ: i64 = 0x5413;
/// `TIOCSWINSZ`: a PTY's new window size (`SIGWINCH` to its foreground).
pub const TIOCSWINSZ: i64 = 0x5414;
/// `TIOCSCTTY`: the terminal becomes the controlling one.
pub const TIOCSCTTY: i64 = 0x540E;
/// `TIOCGPTN`: a PTY master's slave number.
pub const TIOCGPTN: i64 = 0x8004_5430;
/// `TIOCSPTLCK`: lock (non-zero) or unlock a PTY's slave.
pub const TIOCSPTLCK: i64 = 0x4004_5431;
/// The stub window: 24 rows, 80 columns — **no display plane exists**
/// anywhere in nomad, so the size is a fixed word, documented (the
/// display round swaps the stub for a real one).
pub const STUB_ROWS: u16 = 24;
/// The stub columns word.
pub const STUB_COLS: u16 = 80;

// -- the line editor --------------------------------------------------------

/// One feed's side words: the bytes to echo back, the ISIG signal a
/// control character raised, the EOF marker's arm.
#[derive(Default, Debug)]
pub struct FeedOut {
    /// The echo bytes (ECHO/ECHOE/ECHOK/ECHONL's own row — the api
    /// writes them back to the console).
    pub echo: Vec<u8>,
    /// The signal a VINTR/VQUIT raised (the api enqueues it in the
    /// broker; the VSUSP row is consumed and DROPPED — no job plane).
    pub signal: Option<i32>,
    /// Whether VEOF armed the EOF marker (an empty line's own word).
    pub eof: bool,
}

/// The canonical line editor — the whole tty line discipline this
/// library owns (no tty server, the module's own thesis): the
/// pending line, the ready queue, the EOF marker, the erase/kill/
/// word-erase words. ONE editor per process (the console is one
/// session; every console-alias fd shares it — POSIX's own tty
/// reality, miniaturized).
///
/// The unfinished round, said plainly: `VLNEXT`/`VREPRINT`/
/// `VDISCARD` ride the line as plain bytes (no extended discipline);
/// `VMIN`/`VTIME` are stored never timed (the reads are the
/// non-blocking word until the park round).
#[derive(Debug)]
pub struct LineEditor {
    line: Vec<u8>,
    ready: Vec<u8>,
    eof_pending: bool,
}

impl LineEditor {
    /// The born editor (empty everywhere).
    pub fn new() -> Self {
        LineEditor { line: Vec::new(), ready: Vec::new(), eof_pending: false }
    }

    /// Whether anything is deliverable (the console plane's own
    /// poll-readiness word).
    pub fn has_ready(&self) -> bool {
        !self.ready.is_empty() || self.eof_pending
    }

    /// Takes the deliverable bytes (up to `buf.len()`, the remainder
    /// staying queued — the read's own word).
    pub fn take_ready(&mut self, buf: &mut [u8]) -> usize {
        let k = self.ready.len().min(buf.len());
        buf[..k].copy_from_slice(&self.ready[..k]);
        self.ready.drain(..k);
        k
    }

    /// Consumes the EOF marker (the read's Ok(0) word — once).
    pub fn take_eof(&mut self) -> bool {
        let was = self.eof_pending;
        self.eof_pending = false;
        was
    }

    /// `TCSAFLUSH`'s word: the pending line and the ready queue
    /// dropped, the marker cleared.
    pub fn flush(&mut self) {
        self.line.clear();
        self.ready.clear();
        self.eof_pending = false;
    }

    /// Feeds one raw chunk under the termios row.
    pub fn feed(&mut self, raw: &[u8], t: &Termios) -> FeedOut {
        let mut out = FeedOut::default();
        let echo_bit = t.c_lflag & ECHO != 0;
        for &orig in raw {
            let mut b = orig;
            if t.c_iflag & ISTRIP != 0 {
                b &= 0x7f;
            }
            if b == b'\r' {
                if t.c_iflag & IGNCR != 0 {
                    continue;
                }
                if t.c_iflag & ICRNL != 0 {
                    b = b'\n';
                }
            } else if b == b'\n' && t.c_iflag & INLCR != 0 {
                b = b'\r';
            }
            // ISIG: the control trio (0 = _POSIX_VDISABLE, disabled).
            if t.isig() && b != 0 && b == t.c_cc[VINTR] {
                out.signal = Some(SIGINT);
                if t.c_lflag & NOFLSH == 0 {
                    self.line.clear();
                }
                continue;
            }
            if t.isig() && b != 0 && b == t.c_cc[VQUIT] {
                out.signal = Some(SIGQUIT);
                if t.c_lflag & NOFLSH == 0 {
                    self.line.clear();
                }
                continue;
            }
            if t.isig() && b != 0 && b == t.c_cc[VSUSP] {
                // Job control (process model Г4): ^Z stops the job.
                out.signal = Some(crate::signal::SIGTSTP);
                if t.c_lflag & NOFLSH == 0 {
                    self.line.clear();
                }
                continue;
            }
            if !t.canon() {
                // The raw word: the byte rides (ECHO echoes it back
                // only when the caller armed the bit).
                if echo_bit {
                    out.echo.push(b);
                }
                self.ready.push(b);
                continue;
            }
            // The canonical words (0 = _POSIX_VDISABLE, disabled).
            if b != 0 && b == t.c_cc[VERASE] {
                if self.line.pop().is_some() && t.c_lflag & ECHOE != 0 {
                    out.echo.extend_from_slice(b"\x08 \x08");
                }
                continue;
            }
            if b != 0 && b == t.c_cc[VKILL] {
                self.line.clear();
                if t.c_lflag & ECHOK != 0 {
                    out.echo.push(b'\n');
                }
                continue;
            }
            if b != 0 && b == t.c_cc[VWERASE] {
                // The word-erase word (the 2026-12-06 fix): erase
                // the word, the blanks after it AND the blanks before
                // it — the classic WERASE discipline (musl/termios:
                // "erase the preceding word and its blanks"). The
                // old two-step (trailing blanks, word) left the
                // blank BETWEEN the words on the line — "ab cd" + ^W
                // kept "ab " instead of "ab" (the echo and the line
                // both understated by one blank).
                let before = self.line.len();
                while self.line.last() == Some(&b' ') {
                    self.line.pop();
                }
                while !self.line.is_empty() && self.line.last() != Some(&b' ') {
                    self.line.pop();
                }
                while self.line.last() == Some(&b' ') {
                    self.line.pop();
                }
                if t.c_lflag & ECHOE != 0 {
                    for _ in self.line.len()..before {
                        out.echo.extend_from_slice(b"\x08 \x08");
                    }
                }
                continue;
            }
            if b != 0 && b == t.c_cc[VEOF] {
                if !self.line.is_empty() {
                    self.ready.append(&mut self.line);
                } else {
                    self.eof_pending = true;
                    out.eof = true;
                }
                continue;
            }
            let eol = b == b'\n'
                || (t.c_cc[VEOL] != 0 && b == t.c_cc[VEOL])
                || (t.c_cc[VEOL2] != 0 && b == t.c_cc[VEOL2]);
            if eol {
                self.line.push(b);
                self.ready.append(&mut self.line);
                if t.c_lflag & ECHONL != 0 || echo_bit {
                    out.echo.push(b'\n');
                }
                continue;
            }
            // A plain character.
            self.line.push(b);
            if echo_bit {
                out.echo.push(b);
            }
        }
        out
    }
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

/// The GIO-stream dialect, typed — one trait per call the stdio and
/// devfs planes make of a claimed STREAM service cap.
pub trait StreamSession {
    /// `GIO_OP_READ`: the bytes currently pending into `out` (the
    /// count read; the *all-or-nothing* discipline does not bind
    /// here — the stream's own word is "what is pending").
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Errno>;

    /// `GIO_OP_WRITE`: the count the stream accepted (a partial count
    /// is legal — the caller loops).
    fn write(&mut self, data: &[u8]) -> Result<usize, Errno>;

    /// `GIO_OP_FLUSH`: drain the transmit side.
    fn flush(&mut self) -> Result<(), Errno>;

    /// `GIO_OP_INFO`: the receive ring's capacity (the reader's own
    /// sizing word).
    fn capacity(&mut self) -> Result<u64, Errno>;
}

impl StreamSession for alloc::boxed::Box<dyn StreamSession> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        (**self).read(out)
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        (**self).write(data)
    }
    fn flush(&mut self) -> Result<(), Errno> {
        (**self).flush()
    }
    fn capacity(&mut self) -> Result<u64, Errno> {
        (**self).capacity()
    }
}

/// The tty console — the [`Console`](crate::stdio::Console) plane
/// over one claimed session: the honest replacement of
/// `LogConsole` when the tranche granted a dev door. The read word
/// is the non-blocking discipline above (pending 0 → `EAGAIN`); the
/// write word is the session's own (the count accepted, the caller
/// loops on a partial one).
pub struct TtyConsole<S: StreamSession> {
    session: S,
}

impl<S: StreamSession> TtyConsole<S> {
    /// The birth: the claimed session in, the console armed.
    pub fn new(session: S) -> Self {
        TtyConsole { session }
    }

    /// The session back out (the `/dev/console` node's own borrow).
    pub fn into_session(self) -> S {
        self.session
    }
}

impl<S: StreamSession> crate::stdio::Console for TtyConsole<S> {
    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        let mut off = 0;
        while off < data.len() {
            let n = self.session.write(&data[off..])?;
            if n == 0 {
                // The stream's own refusal word — a device that
                // accepts nothing is I/O damage, not a tty word.
                return Err(Errno::Io);
            }
            off += n;
        }
        Ok(data.len())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
        let n = self.session.read(buf)?;
        if n == 0 {
            // Nothing pending: EAGAIN — the honest non-blocking word
            // (the blocking round needs the timer's park point).
            return Err(Errno::Again);
        }
        Ok(n)
    }

    /// The claimed STREAM session IS the tty.
    fn is_tty(&self) -> bool {
        true
    }
}

/// The `isatty(3)` word for one fd: the stdio trio answers armed
/// when the console is a device session; a claimed STREAM device fd
/// answers true; every other plane answers `ENOTTY` (the file
/// server's handles are not a tty, the docs say so plainly).
pub fn isatty_word(console_armed: bool, plane_is_tty: bool) -> Result<(), Errno> {
    if console_armed || plane_is_tty {
        Ok(())
    } else {
        Err(Errno::NoTTY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stdio::Console;
    use alloc::vec::Vec;

    /// The recorder: a pending-buffer stream (the fake the battery
    /// drives — feed it, read it back).
    struct Rec {
        pending: Vec<u8>,
        out: Vec<u8>,
    }

    impl StreamSession for Rec {
        fn read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
            let n = self.pending.len().min(out.len());
            out[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            Ok(n)
        }
        fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
            self.out.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> Result<(), Errno> {
            Ok(())
        }
        fn capacity(&mut self) -> Result<u64, Errno> {
            Ok(64)
        }
    }

    /// The tty discipline: pending bytes come home, zero pending is
    /// EAGAIN (never a lying EOF), writes land whole.
    #[test]
    fn the_tty_consoles_own_words() {
        let mut rec = Rec { pending: Vec::new(), out: Vec::new() };
        rec.pending.extend_from_slice(b"hi");
        let mut tty = TtyConsole::new(rec);
        let mut buf = [0u8; 8];
        assert_eq!(tty.read(&mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"hi");
        // Spent: EAGAIN, the non-blocking word.
        assert_eq!(tty.read(&mut buf), Err(Errno::Again));
        // The write is the session's own word.
        assert_eq!(tty.write(b"hello").unwrap(), 5);
        let Rec { pending: _, out } = tty.into_session();
        assert_eq!(out, b"hello");
    }

    /// The isatty word: armed console or tty plane answer Ok, the
    /// rest ENOTTY.
    #[test]
    fn the_isatty_word() {
        assert!(isatty_word(true, false).is_ok());
        assert!(isatty_word(false, true).is_ok());
        assert_eq!(isatty_word(false, false), Err(Errno::NoTTY));
    }

    /// The born termios row is the raw v8 word; the cooked row arms
    /// the discipline.
    #[test]
    fn the_termios_rows() {
        let raw = Termios::raw();
        assert_eq!(raw.c_lflag, 0);
        assert_eq!(raw.c_cc[VERASE], 0x7f);
        assert_eq!(raw.c_cc[VEOF], 0x04);
        assert_eq!(raw.c_cc[VINTR], 0x03);
        let cooked = Termios::cooked();
        assert!(cooked.canon());
        assert!(cooked.isig());
        assert!(cooked.c_oflag & OPOST != 0);
    }

    /// The canonical editor: line editing (erase/kill/word-erase),
    /// the line end, the EOF marker, the raw bypass.
    #[test]
    fn the_line_editor_s_words() {
        let t = Termios::cooked();
        let mut ed = LineEditor::new();
        // Typing a line: echo comes back, nothing deliverable until
        // the newline.
        let out = ed.feed(b"hi", &t);
        assert_eq!(out.echo, b"hi".to_vec());
        let mut buf = [0u8; 8];
        assert_eq!(ed.take_ready(&mut buf), 0);
        assert!(ed.feed(b"\n", &t).echo.starts_with(&[b'\n']));
        assert_eq!(ed.take_ready(&mut buf), 3);
        assert_eq!(&buf[..3], b"hi\n");
        // Erase: the backspace triple.
        let out = ed.feed(b"ab\x7f", &t);
        assert_eq!(out.echo, b"ab\x08 \x08".to_vec());
        // Kill: the newline echo, the line dropped.
        ed.feed(b"xy", &t);
        let out = ed.feed(b"\x15", &t); // ^U
        assert_eq!(out.echo, b"\n".to_vec());
        // Word erase: "ab cd" + ^W → "ab" (the word AND the blank
        // before it — the 2026-12-06 WERASE fix; the old two-step
        // left the blank, "ab ").
        ed.feed(b"ab cd", &t);
        let out = ed.feed(b"\x17", &t); // ^W
        assert_eq!(out.echo.len(), 3 * 3); // " cd" erased, the triples
        ed.feed(b"!\n", &t);
        assert_eq!(ed.take_ready(&mut buf), 4);
        assert_eq!(&buf[..4], b"ab!\n");
        // EOF with a pending line: the line delivers, the marker NOT
        // armed; a second ^D arms it.
        ed.feed(b"par", &t);
        let out = ed.feed(b"\x04", &t); // ^D
        assert!(!out.eof);
        assert_eq!(ed.take_ready(&mut buf), 3);
        assert_eq!(&buf[..3], b"par");
        let out = ed.feed(b"\x04", &t);
        assert!(out.eof);
        assert!(ed.take_eof());
        assert!(!ed.take_eof()); // once
        // The flush word.
        ed.feed(b"left", &t);
        ed.flush();
        assert_eq!(ed.take_ready(&mut buf), 0);
        // The raw bypass: bytes ride whole, the control chars are
        // only ISIG's.
        let raw = Termios::raw();
        let mut ed2 = LineEditor::new();
        let out = ed2.feed(b"ab", &raw);
        assert!(out.echo.is_empty());
        assert_eq!(out.signal, None);
        assert_eq!(ed2.take_ready(&mut buf), 2);
        assert_eq!(&buf[..2], b"ab");
    }

    /// The ISIG words: ^C raises SIGINT (the line flushed), ^Z SIGTSTP,
    /// ^\\ SIGQUIT.
    #[test]
    fn the_isig_words() {
        let t = Termios::cooked();
        let mut ed = LineEditor::new();
        ed.feed(b"abc", &t);
        let out = ed.feed(b"\x03", &t); // ^C
        assert_eq!(out.signal, Some(SIGINT));
        let mut buf = [0u8; 4];
        assert_eq!(ed.take_ready(&mut buf), 0); // the line was flushed
        let out = ed.feed(b"\x1a", &t); // ^Z
        assert_eq!(out.signal, Some(crate::signal::SIGTSTP));
        let out = ed.feed(b"\x1c", &t); // ^\
        assert_eq!(out.signal, Some(SIGQUIT));
    }
}
