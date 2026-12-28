//! `pipe(2)`: two open files that share a byte ring.
//!
//! A pipe starts inside the process: a `VecDeque` the two ends share.
//! When an end is handed to a child (`posix_spawn`, ROADMAP B.3) the
//! pipe moves to a page the process manager owns ([`Pipe::share`]): the
//! queued bytes go along, and from then on every holder — this process,
//! the child, the child's children — moves bytes through
//! `pipeabi::ring`. The manager counts the holders of each end, so a
//! reader sees the end of the data once no writer is left anywhere, and
//! a writer gets `EPIPE` once no reader is.
//!
//! * read: the queued bytes; an empty ring answers `EAGAIN` while a
//!   writer is left and `0` (EOF) once none is;
//! * write: the accepted count; a write of at most `PIPE_BUF` bytes goes
//!   in whole or waits; `EPIPE` once no reader is left (no `SIGPIPE` is
//!   raised), `EAGAIN` on a full ring.
//!
//! Nothing waits here: without `O_NONBLOCK` the caller waits in
//! [`crate::Posix::block`]. Before it sleeps, [`FileOps::rings`] asks
//! for the wake: inside the process the other end rings the process's
//! wake handle; a shared pipe binds its DATA (or ROOM) channel to it,
//! and the other side's holder sends a word there.
//!
//! An end closes when its open file goes: with the last of the `dup`'d
//! descriptors.

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::stat::{S_IFIFO, Stat};
use crate::stdio::{Console, LogConsole};
use crate::table::OpenFile;
use crate::task::SharedPipe;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use core::cell::{Cell, RefCell};
use pipeabi::ring::{Fault, Ring};

/// The ring's capacity inside the process (one page).
pub const PIPE_CAP: usize = 4096;

/// The wait epoch: a new blocking call, or a 1 s glance nobody rang,
/// starts a new one. A shared pipe's channel has one binding for all
/// its waiters (the last binder's); a waiter binds again in each new
/// epoch, so a binding another process took is taken back within one
/// glance at worst.
pub(crate) static WAIT_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// [`WAIT_EPOCH`] moves on.
pub(crate) fn new_wait_epoch() {
    WAIT_EPOCH.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
}

/// A read end (`permabi::PM_PIPE_READ`).
pub const END_READ: u64 = 1;
/// A write end.
pub const END_WRITE: u64 = 2;

#[derive(Debug)]
enum Body {
    /// Both ends in this process.
    Local(VecDeque<u8>),
    /// The manager's page.
    Shared(SharedPipe),
}

/// What the ends share.
#[derive(Debug)]
struct Pipe {
    ino: u64,
    body: RefCell<Body>,
    reader_open: Cell<bool>,
    writer_open: Cell<bool>,
    /// A wait for data, or for room, is (about to be) asleep.
    want_data: Cell<bool>,
    want_room: Cell<bool>,
}

fn ring_of(p: &SharedPipe) -> Ring {
    // SAFETY: the frame stays mapped while the pipe is shared here
    // ([`Pipe::forget`] unmaps it after both ends went).
    unsafe { Ring::new(p.va as *mut u8, p.len) }
}

fn fault(f: Fault, cx: &Cx) -> Errno {
    match f {
        Fault::Busy => cx.would_block(),
        Fault::Broken => Errno::Pipe,
        Fault::Spoiled => Errno::Io,
    }
}

impl Pipe {
    /// Wakes the waiter `want` names, if there is one (inside the process).
    fn ring(want: &Cell<bool>, cx: &mut Cx) {
        if want.replace(false) {
            cx.planes.sleeper().ring();
        }
    }

    fn stat(&self) -> Stat {
        Stat::from_synth(S_IFIFO, self.ino, self.ino, 0)
    }

    fn shared(&self) -> Option<SharedPipe> {
        match &*self.body.borrow() {
            Body::Shared(p) => Some(*p),
            Body::Local(_) => None,
        }
    }

    /// Moves the pipe to the manager's page (once): the queued bytes go
    /// along; an end already closed here is given back at once. The
    /// pipe id.
    fn share(&self, cx: &mut Cx) -> Result<u64, Errno> {
        if let Some(p) = self.shared() {
            return Ok(p.id);
        }
        let p = cx.planes.task().pipe_share()?;
        let me = cx.planes.task().pid() as u32;
        let queued: alloc::vec::Vec<u8> = match &*self.body.borrow() {
            Body::Local(q) => q.iter().copied().collect(),
            Body::Shared(_) => alloc::vec::Vec::new(),
        };
        if !queued.is_empty() && ring_of(&p).write(&queued, me).map(|d| d.bytes) != Ok(queued.len()) {
            cx.planes.task().pipe_close(p.id, END_READ | END_WRITE);
            cx.planes.task().pipe_forget(&p);
            return Err(Errno::Io);
        }
        let gone = (if self.reader_open.get() { 0 } else { END_READ }) | (if self.writer_open.get() { 0 } else { END_WRITE });
        if gone != 0 {
            cx.planes.task().pipe_close(p.id, gone);
        }
        *self.body.borrow_mut() = Body::Shared(p);
        Ok(p.id)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn rebind(&self, shared: SharedPipe) {
        *self.body.borrow_mut() = Body::Shared(shared);
        self.want_data.set(false);
        self.want_room.set(false);
    }

    /// An end closed here: a shared pipe tells the manager, and once no
    /// end is left in this process the page is unmapped.
    fn closed(&self, end: u64, cx: &mut Cx) {
        let Some(p) = self.shared() else {
            return;
        };
        cx.planes.task().pipe_close(p.id, end);
        if !self.reader_open.get() && !self.writer_open.get() {
            cx.planes.task().pipe_forget(&p);
        }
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
        body: RefCell::new(Body::Local(VecDeque::new())),
        reader_open: Cell::new(true),
        writer_open: Cell::new(true),
        want_data: Cell::new(false),
        want_room: Cell::new(false),
    });
    (ReadEnd(Rc::clone(&pipe)), WriteEnd(pipe))
}

/// One end of a pipe the launcher handed on (the fd map's
/// `PLANE_PIPE` row): `Ok(Err(end))` for a read end, `Ok(Ok(end))` for
/// a write end.
pub fn adopted(ino: u64, p: SharedPipe, end: u64) -> Result<WriteEnd, ReadEnd> {
    let pipe = Rc::new(Pipe {
        ino,
        body: RefCell::new(Body::Shared(p)),
        reader_open: Cell::new(end == END_READ),
        writer_open: Cell::new(end == END_WRITE),
        want_data: Cell::new(false),
        want_room: Cell::new(false),
    });
    if end == END_WRITE { Ok(WriteEnd(pipe)) } else { Err(ReadEnd(pipe)) }
}

impl ReadEnd {
    /// For a launch: the pipe moves to the manager's page; the row's
    /// handle word (`id << 2 | end`).
    pub fn share(&self, cx: &mut Cx) -> Result<u64, Errno> {
        Ok(self.0.share(cx)? << 2 | END_READ)
    }
}

impl WriteEnd {
    /// As [`ReadEnd::share`].
    pub fn share(&self, cx: &mut Cx) -> Result<u64, Errno> {
        Ok(self.0.share(cx)? << 2 | END_WRITE)
    }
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
    fn inherit_word(&self) -> Option<u8> {
        self.0.shared().map(|_| crate::task::PLANE_PIPE)
    }

    fn inherit_handle(&self) -> Option<u64> {
        self.0.shared().map(|p| p.id << 2 | END_READ)
    }

    fn read(&self, _file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        self.read_bytes(cx, buf)
    }

    fn write(&self, _file: &OpenFile, _cx: &mut Cx, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::BadF)
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(self.0.stat())
    }

    fn poll(&self, _file: &OpenFile, _cx: &mut Cx) -> Ready {
        self.ready()
    }

    fn pipe_buf(&self) -> Option<usize> {
        Some(PIPE_CAP)
    }

    fn rings(&self, cx: &mut Cx) -> bool {
        self.arm(cx)
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        self.close(cx)
    }

    fn pipe_end(&self) -> Option<&dyn PipeEnd> {
        Some(self)
    }
}

impl ReadEnd {
    /// `read`: the queued bytes; `EAGAIN` (or `EINTR`) while a writer is
    /// left, `Ok(0)` once none is.
    pub(crate) fn read_bytes(&self, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(p) = self.0.shared() {
            let me = cx.planes.task().pid() as u32;
            let done = ring_of(&p).read(buf, me).map_err(|f| fault(f, cx))?;
            if done.ring {
                cx.planes.task().pipe_ring(p.room);
            }
            return Ok(done.bytes);
        }
        let mut body = self.0.body.borrow_mut();
        let Body::Local(ring) = &mut *body else { unreachable!() };
        if ring.is_empty() {
            return if self.0.writer_open.get() { Err(cx.would_block()) } else { Ok(0) };
        }
        let n = ring.len().min(buf.len());
        for (to, from) in buf.iter_mut().zip(ring.drain(..n)) {
            *to = from;
        }
        drop(body);
        Pipe::ring(&self.0.want_room, cx);
        Ok(n)
    }

    pub(crate) fn ready(&self) -> Ready {
        if let Some(p) = self.0.shared() {
            let r = ring_of(&p);
            return Ready { read: r.readable(), hup: !r.writers_alive(), ..Ready::default() };
        }
        let Body::Local(ring) = &*self.0.body.borrow() else { unreachable!() };
        Ready { read: !ring.is_empty(), hup: !self.0.writer_open.get(), ..Ready::default() }
    }

    /// Asks for the wake of new data (see [`FileOps::rings`]).
    pub(crate) fn arm(&self, cx: &mut Cx) -> bool {
        if let Some(p) = self.0.shared() {
            ring_of(&p).want_data();
            return cx.planes.task().pipe_arm(p.data);
        }
        self.0.want_data.set(true);
        true
    }

    /// This holder no longer reads.
    pub(crate) fn close(&self, cx: &mut Cx) -> Result<(), Errno> {
        self.0.reader_open.set(false);
        if self.0.shared().is_some() {
            self.0.closed(END_READ, cx);
        } else {
            Pipe::ring(&self.0.want_room, cx);
        }
        Ok(())
    }
}

impl FileOps for WriteEnd {
    fn inherit_word(&self) -> Option<u8> {
        self.0.shared().map(|_| crate::task::PLANE_PIPE)
    }

    fn inherit_handle(&self) -> Option<u64> {
        self.0.shared().map(|p| p.id << 2 | END_WRITE)
    }

    fn read(&self, _file: &OpenFile, _cx: &mut Cx, _buf: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::BadF)
    }

    fn write(&self, _file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        self.write_bytes(cx, data)
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(self.0.stat())
    }

    fn poll(&self, _file: &OpenFile, _cx: &mut Cx) -> Ready {
        self.ready()
    }

    fn pipe_buf(&self) -> Option<usize> {
        Some(PIPE_CAP)
    }

    fn rings(&self, cx: &mut Cx) -> bool {
        self.arm(cx)
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        self.close(cx)
    }

    fn pipe_end(&self) -> Option<&dyn PipeEnd> {
        Some(self)
    }
}

impl WriteEnd {
    /// `write`: the accepted count; `EAGAIN` on a full ring, `EPIPE`
    /// once no reader is left.
    pub(crate) fn write_bytes(&self, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        if data.is_empty() {
            return Ok(0);
        }
        if let Some(p) = self.0.shared() {
            let me = cx.planes.task().pid() as u32;
            let done = match ring_of(&p).write(data, me) {
                // Whoever showed this program's words is gone.
                Err(Fault::Broken) if ring_of(&p).shown() => return LogConsole.write(data),
                done => done.map_err(|f| fault(f, cx))?,
            };
            if done.ring {
                cx.planes.task().pipe_ring(p.data);
            }
            return Ok(done.bytes);
        }
        if !self.0.reader_open.get() {
            return Err(Errno::Pipe);
        }
        let mut body = self.0.body.borrow_mut();
        let Body::Local(ring) = &mut *body else { unreachable!() };
        let n = data.len().min(PIPE_CAP - ring.len());
        if n == 0 {
            return Err(Errno::Again);
        }
        ring.extend(&data[..n]);
        drop(body);
        Pipe::ring(&self.0.want_data, cx);
        Ok(n)
    }

    pub(crate) fn ready(&self) -> Ready {
        if let Some(p) = self.0.shared() {
            let r = ring_of(&p);
            let broken = !r.readers_alive() && !r.shown();
            return Ready { write: !broken && r.writable(1), err: broken, ..Ready::default() };
        }
        let open = self.0.reader_open.get();
        let Body::Local(ring) = &*self.0.body.borrow() else { unreachable!() };
        Ready { write: open && ring.len() < PIPE_CAP, err: !open, ..Ready::default() }
    }

    /// Asks for the wake of room (see [`FileOps::rings`]).
    pub(crate) fn arm(&self, cx: &mut Cx) -> bool {
        if let Some(p) = self.0.shared() {
            ring_of(&p).want_room();
            return cx.planes.task().pipe_arm(p.room);
        }
        self.0.want_room.set(true);
        true
    }

    /// No other process holds this write end (a shared pipe's count;
    /// a pipe inside the process: this end is the one).
    pub(crate) fn last_writer(&self) -> bool {
        self.0.shared().is_none_or(|p| ring_of(&p).writers() <= 1)
    }

    /// This holder no longer writes.
    pub(crate) fn close(&self, cx: &mut Cx) -> Result<(), Errno> {
        self.0.writer_open.set(false);
        if self.0.shared().is_some() {
            self.0.closed(END_WRITE, cx);
        } else {
            Pipe::ring(&self.0.want_data, cx);
        }
        Ok(())
    }
}

/// A pipe end a launch can hand on ([`FileOps::pipe_end`]).
pub trait PipeEnd {
    /// Moves the pipe to the manager's page; the row's handle word.
    fn share_for_launch(&self, cx: &mut Cx) -> Result<u64, Errno>;
    /// After a fork: the pipe's page in the child, by id (`adopt`
    /// caches one mapping per pipe).
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn rebind_after_fork(&self, adopt: &mut dyn FnMut(u64) -> Result<SharedPipe, Errno>) -> Result<(), Errno>;
}

impl PipeEnd for ReadEnd {
    fn share_for_launch(&self, cx: &mut Cx) -> Result<u64, Errno> {
        self.share(cx)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn rebind_after_fork(&self, adopt: &mut dyn FnMut(u64) -> Result<SharedPipe, Errno>) -> Result<(), Errno> {
        let id = self.0.shared().ok_or(Errno::BadF)?.id;
        self.0.rebind(adopt(id)?);
        Ok(())
    }
}

impl PipeEnd for WriteEnd {
    fn share_for_launch(&self, cx: &mut Cx) -> Result<u64, Errno> {
        self.share(cx)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn rebind_after_fork(&self, adopt: &mut dyn FnMut(u64) -> Result<SharedPipe, Errno>) -> Result<(), Errno> {
        let id = self.0.shared().ok_or(Errno::BadF)?.id;
        self.0.rebind(adopt(id)?);
        Ok(())
    }
}
