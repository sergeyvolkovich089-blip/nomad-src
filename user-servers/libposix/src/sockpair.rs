//! `socketpair(AF_UNIX, SOCK_STREAM)`: two connected ends over two pipe
//! rings. End A reads ring 1 and writes ring 2; end B the other way.
//!
//! Everything the pipes do carries over: inside the process the rings
//! are local queues; once an end goes to a child (`posix_spawn`,
//! `execve`, `fork`) both its rings move to the manager's pages and the
//! holder counts give EOF and `EPIPE` across processes. `shutdown`
//! closes one direction (or both) while the descriptor stays open.
//!
//! Absent: `SOCK_DGRAM`/`SOCK_SEQPACKET` pairs, named `AF_UNIX`
//! sockets, passing descriptors (`SCM_RIGHTS`), `MSG_PEEK`.

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::pipe::{PipeEnd, ReadEnd, WriteEnd};
use crate::stat::{S_IFSOCK, Stat};
use crate::table::OpenFile;
use core::cell::RefCell;

/// One end of a socket pair.
#[derive(Debug)]
pub struct SockEnd {
    ino: u64,
    rx: RefCell<Option<ReadEnd>>,
    tx: RefCell<Option<WriteEnd>>,
}

/// A connected pair; `ino` is their `st_ino`.
pub fn pair(ino: u64) -> (SockEnd, SockEnd) {
    let (r1, w1) = crate::pipe::pipe(ino);
    let (r2, w2) = crate::pipe::pipe(ino);
    (SockEnd::from_ends(ino, Some(r1), Some(w2)), SockEnd::from_ends(ino, Some(r2), Some(w1)))
}

impl SockEnd {
    /// An end from its two pipe ends (either may be shut already).
    pub fn from_ends(ino: u64, rx: Option<ReadEnd>, tx: Option<WriteEnd>) -> Self {
        Self { ino, rx: RefCell::new(rx), tx: RefCell::new(tx) }
    }

    /// `shutdown(2)`: `SHUT_RD` (0) closes reading, `SHUT_WR` (1)
    /// writing — the peer reads EOF —, `SHUT_RDWR` (2) both.
    pub fn shutdown(&self, how: i32, cx: &mut Cx) -> Result<(), Errno> {
        let (rd, wr) = match how {
            0 => (true, false),
            1 => (false, true),
            2 => (true, true),
            _ => return Err(Errno::InVal),
        };
        if rd && let Some(end) = self.rx.borrow_mut().take() {
            end.release(cx)?;
        }
        if wr && let Some(end) = self.tx.borrow_mut().take() {
            end.release(cx)?;
        }
        Ok(())
    }

    /// The fd row's two handle words: the read ring's and the write
    /// ring's (`id << 2 | end`; 0 for a direction already shut).
    pub fn handles(&self) -> Option<(u64, u64)> {
        let rx = self.rx.borrow();
        let tx = self.tx.borrow();
        let r = match rx.as_ref() {
            Some(end) => end.inherit_handle()?,
            None => 0,
        };
        let w = match tx.as_ref() {
            Some(end) => end.inherit_handle()?,
            None => 0,
        };
        Some((r, w))
    }
}

impl FileOps for SockEnd {
    fn read(&self, file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        match self.rx.borrow().as_ref() {
            Some(end) => end.read(file, cx, buf),
            None => Ok(0),
        }
    }

    fn write(&self, file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        match self.tx.borrow().as_ref() {
            Some(end) => end.write(file, cx, data),
            None => Err(Errno::Pipe),
        }
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(Stat::from_synth(S_IFSOCK, self.ino, self.ino, 0))
    }

    fn poll(&self, file: &OpenFile, cx: &mut Cx) -> Ready {
        let read = match self.rx.borrow().as_ref() {
            Some(end) => end.poll(file, cx),
            // A shut reading side reads EOF at once.
            None => Ready { read: true, ..Ready::default() },
        };
        let write = match self.tx.borrow().as_ref() {
            Some(end) => end.poll(file, cx),
            None => Ready { write: true, err: true, ..Ready::default() },
        };
        Ready { read: read.read, write: write.write, hup: read.hup, err: write.err }
    }

    fn rings(&self, cx: &mut Cx) -> bool {
        // A waiter may wait for either direction: both rings are armed;
        // a wake for the other one only makes it look again.
        let r = self.rx.borrow().as_ref().is_none_or(|end| end.rings(cx));
        let w = self.tx.borrow().as_ref().is_none_or(|end| end.rings(cx));
        r && w
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        self.shutdown(2, cx)
    }

    fn inherit_word(&self) -> Option<u8> {
        self.handles().map(|_| crate::task::PLANE_SOCKPAIR)
    }

    fn inherit_handle(&self) -> Option<u64> {
        self.handles().map(|(r, _)| r)
    }

    fn inherit_cursor(&self) -> Option<u64> {
        self.handles().map(|(_, w)| w)
    }

    fn pipe_end(&self) -> Option<&dyn PipeEnd> {
        Some(self)
    }

    fn sock_pair(&self) -> Option<&SockEnd> {
        Some(self)
    }
}

impl PipeEnd for SockEnd {
    /// Both rings move to the manager's pages; the read ring's word.
    fn share_for_launch(&self, cx: &mut Cx) -> Result<u64, Errno> {
        if let Some(end) = self.tx.borrow().as_ref() {
            end.share(cx)?;
        }
        match self.rx.borrow().as_ref() {
            Some(end) => end.share(cx),
            None => Ok(0),
        }
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn rebind_after_fork(
        &self,
        adopt: &mut dyn FnMut(u64) -> Result<crate::task::SharedPipe, Errno>,
    ) -> Result<(), Errno> {
        if let Some(end) = self.rx.borrow().as_ref() {
            end.rebind_after_fork(adopt)?;
        }
        if let Some(end) = self.tx.borrow().as_ref() {
            end.rebind_after_fork(adopt)?;
        }
        Ok(())
    }
}
