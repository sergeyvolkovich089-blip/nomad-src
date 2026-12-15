//! `pipe(2)`: a page-sized ring shared by two open files of this
//! process. Pipes between processes are ROADMAP B.3.
//!
//! * read: the queued bytes; an empty ring answers `EAGAIN` while the
//!   write end is open and `0` (EOF) once it is closed;
//! * write: the accepted count (a partial count is legal); `EPIPE` once
//!   the read end is closed (no `SIGPIPE` is raised), `EAGAIN` on a full
//!   ring.
//!
//! Nothing waits here: without `O_NONBLOCK` the caller waits in
//! [`crate::Posix::block`]. A pipe of this process can only be filled or
//! emptied by a signal handler (which wakes the wait anyway) or by
//! another thread, so an end rings the process's wake handle when it
//! changes something a waiter of the other end asked about.
//!
//! An end closes when its open file goes: with the last of the `dup`'d
//! descriptors.

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::stat::{S_IFIFO, Stat};
use crate::table::OpenFile;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use core::cell::{Cell, RefCell};

/// The ring's capacity (one page — the machine's own quantum).
pub const PIPE_CAP: usize = 4096;

/// What the two ends share.
#[derive(Debug)]
struct Pipe {
    ino: u64,
    ring: RefCell<VecDeque<u8>>,
    reader_open: Cell<bool>,
    writer_open: Cell<bool>,
    /// A wait for data, or for room, is (about to be) asleep.
    want_data: Cell<bool>,
    want_room: Cell<bool>,
}

impl Pipe {
    /// Wakes the waiter `want` names, if there is one.
    fn ring(want: &Cell<bool>, cx: &mut Cx) {
        if want.replace(false) {
            cx.planes.sleeper().ring();
        }
    }

    fn stat(&self) -> Stat {
        Stat::from_synth(S_IFIFO, self.ino, self.ino, 0)
    }
}

/// The end `read(2)` takes from.
#[derive(Debug)]
pub struct ReadEnd(Rc<Pipe>);

/// The end `write(2)` puts into.
#[derive(Debug)]
pub struct WriteEnd(Rc<Pipe>);

/// A new pipe; `ino` is its `st_ino`.
pub fn pipe(ino: u64) -> (ReadEnd, WriteEnd) {
    let pipe = Rc::new(Pipe {
        ino,
        ring: RefCell::new(VecDeque::new()),
        reader_open: Cell::new(true),
        writer_open: Cell::new(true),
        want_data: Cell::new(false),
        want_room: Cell::new(false),
    });
    (ReadEnd(Rc::clone(&pipe)), WriteEnd(pipe))
}

impl Drop for ReadEnd {
    fn drop(&mut self) {
        self.0.reader_open.set(false);
    }
}

impl Drop for WriteEnd {
    fn drop(&mut self) {
        self.0.writer_open.set(false);
    }
}

impl FileOps for ReadEnd {
    fn read(&self, _file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut ring = self.0.ring.borrow_mut();
        if buf.is_empty() {
            return Ok(0);
        }
        if ring.is_empty() {
            return if self.0.writer_open.get() { Err(cx.would_block()) } else { Ok(0) };
        }
        let n = ring.len().min(buf.len());
        for (to, from) in buf.iter_mut().zip(ring.drain(..n)) {
            *to = from;
        }
        drop(ring);
        Pipe::ring(&self.0.want_room, cx);
        Ok(n)
    }

    fn write(&self, _file: &OpenFile, _cx: &mut Cx, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::BadF)
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(self.0.stat())
    }

    fn poll(&self, _file: &OpenFile, _cx: &mut Cx) -> Ready {
        Ready {
            read: !self.0.ring.borrow().is_empty(),
            hup: !self.0.writer_open.get(),
            ..Ready::default()
        }
    }

    fn pipe_buf(&self) -> Option<usize> {
        Some(PIPE_CAP)
    }

    fn rings(&self, _cx: &mut Cx) -> bool {
        self.0.want_data.set(true);
        true
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        Pipe::ring(&self.0.want_room, cx);
        Ok(())
    }
}

impl FileOps for WriteEnd {
    fn read(&self, _file: &OpenFile, _cx: &mut Cx, _buf: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::BadF)
    }

    fn write(&self, _file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        if data.is_empty() {
            return Ok(0);
        }
        if !self.0.reader_open.get() {
            return Err(Errno::Pipe);
        }
        let mut ring = self.0.ring.borrow_mut();
        let n = data.len().min(PIPE_CAP - ring.len());
        if n == 0 {
            return Err(Errno::Again);
        }
        ring.extend(&data[..n]);
        drop(ring);
        Pipe::ring(&self.0.want_data, cx);
        Ok(n)
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(self.0.stat())
    }

    fn poll(&self, _file: &OpenFile, _cx: &mut Cx) -> Ready {
        let open = self.0.reader_open.get();
        Ready {
            write: open && self.0.ring.borrow().len() < PIPE_CAP,
            err: !open,
            ..Ready::default()
        }
    }

    fn pipe_buf(&self) -> Option<usize> {
        Some(PIPE_CAP)
    }

    fn rings(&self, _cx: &mut Cx) -> bool {
        self.0.want_room.set(true);
        true
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        Pipe::ring(&self.0.want_data, cx);
        Ok(())
    }
}
