//! Shared memory objects (`memfd_create`, PM v14). srv-exec owns the
//! object's frames and maps them into this process on request
//! ([`crate::task::TaskPlane::memfd_map`]); the process never holds a
//! frame. It holds the object by references srv-exec counts: one per
//! open description (taken at creation or adoption, dropped at the
//! description's release) and one while the process maps the object
//! (taken by its first mapping, dropped when its last mapping is gone —
//! [`crate::mem::MemCore::shm_ids`] tells which objects are mapped).
//!
//! `read`/`write` go through a small window of this process mapped and
//! unmapped around each call; `mmap` maps the object's pages straight.

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::stat::{S_IFREG, Stat};
use crate::table::OpenFile;

/// Where `read`/`write` map the object's pages for a moment.
pub const IO_VA: usize = 0x0000_3FB0_0000_0000;
/// The window's pages.
pub const IO_PAGES: usize = 16;
const PAGE: usize = 4096;

/// One open description of an object.
#[derive(Debug)]
pub struct Memfd {
    /// srv-exec's id.
    pub id: u64,
    /// `st_ino`.
    ino: u64,
}

impl Memfd {
    pub fn new(id: u64) -> Self {
        Self { id, ino: 0x6000_0000 | id }
    }

    /// Copies between the object at `off` and `buf` through the window;
    /// `into_object` — a write. Stops at the object's size.
    fn copy(&self, cx: &mut Cx, off: u64, buf: &mut [u8], into_object: bool) -> Result<usize, Errno> {
        let size = cx.planes.task().memfd_size(self.id)?;
        if off >= size {
            return Ok(0);
        }
        let want = buf.len().min((size - off) as usize);
        let mut done = 0;
        while done < want {
            let at = off + done as u64;
            let first = at / PAGE as u64;
            let skip = (at % PAGE as u64) as usize;
            let n = (want - done).min(IO_PAGES * PAGE - skip);
            let pages = (skip + n).div_ceil(PAGE) as u64;
            let flags = permabi::PM_MEMFD_MAP_READ | if into_object { permabi::PM_MEMFD_MAP_WRITE } else { 0 };
            cx.planes.task().memfd_map(self.id, flags, first, IO_VA, pages)?;
            // SAFETY: srv-exec just mapped `pages` pages at IO_VA, and
            // nothing else uses the window (one call at a time: the
            // libposix lock).
            unsafe {
                let win = (IO_VA as *mut u8).add(skip);
                if into_object {
                    core::ptr::copy_nonoverlapping(buf[done..].as_ptr(), win, n);
                } else {
                    core::ptr::copy_nonoverlapping(win, buf[done..].as_mut_ptr(), n);
                }
            }
            let _ = cx.planes.mem().unmap(IO_VA, pages as usize * PAGE);
            done += n;
        }
        Ok(done)
    }
}

impl Memfd {
    /// Zeroes `[from, to)` (before a shrink: a later growth must read
    /// zeros, and the manager keeps the frames).
    pub(crate) fn zero(&self, cx: &mut Cx, from: u64, to: u64) -> Result<(), Errno> {
        let mut zeros = alloc::vec![0u8; IO_PAGES * PAGE];
        let mut at = from;
        while at < to {
            let n = ((to - at) as usize).min(zeros.len());
            let done = self.copy(cx, at, &mut zeros[..n], true)?;
            if done == 0 {
                break;
            }
            at += done as u64;
        }
        Ok(())
    }
}

impl FileOps for Memfd {
    fn read(&self, file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        let n = self.copy(cx, file.cursor.get(), buf, false)?;
        file.advance(n as u64);
        Ok(n)
    }

    fn write(&self, file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        let at = if file.append() { cx.planes.task().memfd_size(self.id)? } else { file.cursor.get() };
        let end = at.checked_add(data.len() as u64).ok_or(Errno::FBig)?;
        if end > cx.planes.task().memfd_size(self.id)? {
            cx.planes.task().memfd_resize(self.id, end)?;
        }
        // The copy takes `&mut [u8]`; the data is only read from.
        let mut tmp = alloc::vec::Vec::from(data);
        let n = self.copy(cx, at, &mut tmp, true)?;
        file.cursor.set(at + n as u64);
        Ok(n)
    }

    fn stat(&self, _file: &OpenFile, cx: &mut Cx) -> Result<Stat, Errno> {
        let size = cx.planes.task().memfd_size(self.id)?;
        Ok(Stat::from_synth(S_IFREG, self.ino, 0, size))
    }

    fn poll(&self, _file: &OpenFile, _cx: &mut Cx) -> Ready {
        Ready { read: true, write: true, ..Ready::default() }
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        cx.planes.task().memfd_close(self.id)
    }

    fn seekable(&self) -> bool {
        true
    }

    fn end(&self, _file: &OpenFile, cx: &mut Cx) -> Result<u64, Errno> {
        cx.planes.task().memfd_size(self.id)
    }

    fn inherit_word(&self) -> Option<u8> {
        Some(crate::task::PLANE_MEMFD)
    }

    fn inherit_handle(&self) -> Option<u64> {
        Some(self.id)
    }

    fn memfd(&self) -> Option<&Memfd> {
        Some(self)
    }
}
