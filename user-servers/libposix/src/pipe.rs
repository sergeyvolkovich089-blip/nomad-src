//! The pipe plane — `pipe(2)`'s own ring, in-process. A pipe here is
//! a **page-sized ring buffer shared by two descriptors of this one
//! process** (alloc's `VecDeque` under a ref-counted cell), the
//! honest v1: until the fork/exec round mints a second process to
//! share a pipe with, every pipe the C world opens is a pipe to
//! itself (the libc self-tests' own shape), and the ring serves that
//! word exactly.
//!
//! The discipline is the POSIX one:
//!
//! * read: the queued bytes; an **empty ring with writers standing**
//!   answers `EAGAIN` (the non-blocking v1 — the blocking word needs
//!   the park point, the same next round the tty's does); an empty
//!   ring with **no writers** answers `0` (EOF);
//! * write: the accepted count (a partial count is legal); a ring
//!   with **no readers** answers `EPIPE` (no `SIGPIPE` exists to
//!   deliver — no signal plane in nomad, the refusal is the word);
//! * a **full ring** answers `EAGAIN`;
//! * `close` on the last descriptor of an end drops that end's
//!   standing (`dup`'d siblings keep it — the fd table's own
//!   shared-row rule).
//!
//! `socketpair(AF_UNIX, …)` rides this same ring pair-wise and says
//! so in the docs: there is no AF_UNIX server, the pair is the ring.

use crate::errno::Errno;
use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use core::cell::RefCell;

/// The ring's capacity (one page — the machine's own quantum).
pub const PIPE_CAP: usize = 4096;

/// One pipe: the ring and its two standings.
struct Pipe {
    buf: VecDeque<u8>,
    readers: u32,
    writers: u32,
}

/// The pipe table: one row per `pipe(2)`, keyed by the id the
/// fd table's `Description.handle` carries.
pub struct PipeTable {
    pipes: BTreeMap<u64, Rc<RefCell<Pipe>>>,
    next: u64,
}

impl Default for PipeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PipeTable {
    /// The born table.
    pub fn new() -> Self {
        PipeTable { pipes: BTreeMap::new(), next: 1 }
    }

    /// `pipe(2)`: `(read_id, write_id)` — the two ids the api layer
    /// turns into the two descriptors (the ring shared, the standings
    /// one each).
    pub fn create(&mut self) -> (u64, u64) {
        let id = self.next;
        self.next += 1;
        let pipe = Rc::new(RefCell::new(Pipe {
            buf: VecDeque::new(),
            readers: 1,
            writers: 1,
        }));
        self.pipes.insert(id, pipe);
        (id, id)
    }

    /// The row for one id (both ends carry the same id — the plane
    /// in the Description tells read from write).
    fn row(&self, id: u64) -> Result<Rc<RefCell<Pipe>>, Errno> {
        self.pipes.get(&id).cloned().ok_or(Errno::BadF)
    }

    /// `read(2)` on the read end: the queued bytes, the EOF/EAGAIN
    /// words above.
    pub fn read(&self, id: u64, out: &mut [u8]) -> Result<usize, Errno> {
        let pipe = self.row(id)?;
        if out.is_empty() {
            return Ok(0);
        }
        let mut p = pipe.borrow_mut();
        if p.buf.is_empty() {
            // Empty: EOF when no writers stand, EAGAIN when they do
            // (the non-blocking v1's own words).
            return if p.writers == 0 { Ok(0) } else { Err(Errno::Again) };
        }
        let n = p.buf.len().min(out.len());
        for slot in out.iter_mut().take(n) {
            *slot = p.buf.pop_front().unwrap_or(0);
        }
        Ok(n)
    }

    /// `write(2)` on the write end: the accepted count (the ring's
    /// room, all-or-what-fits — a partial count is legal).
    pub fn write(&self, id: u64, data: &[u8]) -> Result<usize, Errno> {
        let pipe = self.row(id)?;
        if data.is_empty() {
            return Ok(0);
        }
        let mut p = pipe.borrow_mut();
        if p.readers == 0 {
            return Err(Errno::Pipe);
        }
        if p.buf.len() >= PIPE_CAP {
            return Err(Errno::Again);
        }
        let room = PIPE_CAP - p.buf.len();
        let n = room.min(data.len());
        for b in &data[..n] {
            p.buf.push_back(*b);
        }
        Ok(n)
    }

    /// `poll(2)`'s readiness word for one end: `(readable, writable)`.
    pub fn poll_ready(&self, id: u64, writer: bool) -> (bool, bool) {
        let (rin, rout, _, _) = self.poll_state(id, writer);
        (rin, rout)
    }

    /// `poll(2)`'s full state for one end: `(readable, writable, hup, err)`.
    /// Read end sets `hup` (`POLLHUP`) when all writers have closed;
    /// write end sets `err` (`POLLERR`) when all readers have closed.
    pub fn poll_state(&self, id: u64, writer: bool) -> (bool, bool, bool, bool) {
        let Ok(pipe) = self.row(id) else {
            return (false, false, false, false);
        };
        let p = pipe.borrow();
        if writer {
            (false, p.readers > 0 && p.buf.len() < PIPE_CAP, false, p.readers == 0)
        } else {
            (!p.buf.is_empty(), false, p.writers == 0, false)
        }
    }

    /// One end's standing drop (`close(2)` on the last descriptor of
    /// that end): when the last alias of an END goes, the end's word
    /// is dropped; when both standings are zero, the row dies.
    pub fn close_end(&mut self, id: u64, writer: bool) {
        let dead = {
            let Some(pipe) = self.pipes.get(&id) else { return };
            let mut p = pipe.borrow_mut();
            if writer {
                p.writers = p.writers.saturating_sub(1);
            } else {
                p.readers = p.readers.saturating_sub(1);
            }
            p.readers == 0 && p.writers == 0
        };
        if dead {
            self.pipes.remove(&id);
        }
    }

    /// `socketpair(AF_UNIX, …)`: two rings cross-wired — the v1's
    /// honest word (a pair of pipes, `[r1, w1]` and `[r2, w2]`, the
    /// caller cross-links them); the api layer documents it.
    pub fn create_pair(&mut self) -> ((u64, u64), (u64, u64)) {
        (self.create(), self.create())
    }
}

/// The standing count a `dup` bumps: the fd table's shared-row rule
/// (every alias of the read end keeps the reader standing).
///
/// The v1's own honesty: the fd table's `dup` shares the
/// description, and the pipe's standing is per *end*, not per fd —
/// so a dup does NOT bump it (the close of the last alias is the
/// end's word). The function stays for the round that grows
/// cross-process pipes, where standings ARE per alias.
#[allow(dead_code)]
pub fn dup_standing(table: &mut PipeTable, id: u64, writer: bool) {
    if let Some(pipe) = table.pipes.get(&id) {
        let mut p = pipe.borrow_mut();
        if writer {
            p.writers = p.writers.saturating_add(1);
        } else {
            p.readers = p.readers.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ring's own words: write, read back, EOF after the write
    /// end closes, EPIPE after the read end closes, EAGAIN when full.
    #[test]
    fn the_rings_own_words() {
        let mut t = PipeTable::new();
        let (r, w) = t.create();
        // Empty with writers: EAGAIN (non-blocking v1).
        assert_eq!(t.read(r, &mut [0u8; 4]), Err(Errno::Again));
        // A write lands and reads back.
        assert_eq!(t.write(w, b"hello").unwrap(), 5);
        let mut buf = [0u8; 8];
        assert_eq!(t.read(r, &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        // The write end closes: EOF.
        t.close_end(w, true);
        assert_eq!(t.read(r, &mut buf).unwrap(), 0);
        t.close_end(r, false);

        // The read end closes first: EPIPE on the write.
        let mut t2 = PipeTable::new();
        let (r2, w2) = t2.create();
        t2.close_end(r2, false);
        assert_eq!(t2.write(w2, b"x"), Err(Errno::Pipe));
        t2.close_end(w2, true);
    }

    /// The full ring answers EAGAIN; a partial write fits what it can.
    #[test]
    fn the_full_ring_and_the_partial_word() {
        let mut t = PipeTable::new();
        let (r, w) = t.create();
        let mut total = 0usize;
        while let Ok(n) = t.write(w, &[b'x'; 1024]) {
            total += n;
            if n == 0 {
                break;
            }
        }
        assert_eq!(total, PIPE_CAP);
        assert_eq!(t.write(w, b"x"), Err(Errno::Again));
        // The reader drains a slice at a time.
        let mut drained = 0usize;
        let mut buf = [0u8; 512];
        while let Ok(n) = t.read(r, &mut buf) {
            drained += n;
            if n == 0 || drained >= PIPE_CAP {
                break;
            }
        }
        assert_eq!(drained, PIPE_CAP);
    }

    /// The poll word: an empty read end is not readable, a written
    /// one is; the write end is writable until the ring fills or the
    /// reader goes.
    #[test]
    fn the_poll_words() {
        let mut t = PipeTable::new();
        let (r, w) = t.create();
        assert_eq!(t.poll_ready(r, false), (false, false));
        t.write(w, b"x").unwrap();
        assert_eq!(t.poll_ready(r, false), (true, false));
        assert_eq!(t.poll_ready(w, true), (false, true));
        t.close_end(r, false);
        assert_eq!(t.poll_ready(w, true), (false, false));
    }
}
