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
//!   success (the console is the process's birthright, not an open
//!   file); `dup` of a console fd answers the fd itself.
//!
//! Tests inject their own [`Console`] (a recorder); the target
//! rides [`LogConsole`] or a claimed-session [`TtyConsole`](crate::tty).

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
