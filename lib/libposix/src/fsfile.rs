//! srv-fs's open files and directories: the one kind whose contents a
//! server keeps.
//!
//! The server holds a handle for each of them, and the last descriptor's
//! close gives it back ([`FileOps::release`]).

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::stat::Stat;
use crate::table::OpenFile;
use crate::vfs::{DirEntry, NodeStat, Vfs};
use alloc::vec::Vec;

/// A file or a directory of srv-fs, by the handle the server gave.
#[derive(Debug)]
pub struct FsFile {
    handle: u64,
}

impl FsFile {
    /// The description over `handle`, a node of `kind` (`FS_KIND_*`).
    pub fn open(handle: u64, kind: u8, size: u64, flags: i32) -> OpenFile {
        let file = OpenFile::new(FsFile { handle }, kind, flags);
        file.size.set(size);
        file
    }
}

impl FileOps for FsFile {
    fn read(&self, file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        if file.kind == fs::FS_KIND_DIR {
            return Err(Errno::IsDir);
        }
        let mut total = 0;
        let chunk = cx.vfs.io_chunk();
        while total < buf.len() {
            let want = (buf.len() - total).min(chunk);
            match cx.vfs.read(self.handle, file.cursor.get(), &mut buf[total..total + want]) {
                Ok(0) => break,
                Ok(n) => {
                    file.advance(u64::from(n));
                    total += n as usize;
                }
                Err(_) if total > 0 => break,
                Err(e) => return Err(e.errno()),
            }
        }
        Ok(total)
    }

    /// `O_APPEND` goes to the end the server knows, not to the size
    /// this description remembers: other writers move the end.
    fn write(&self, file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        if file.kind != fs::FS_KIND_FILE {
            return Err(Errno::IsDir);
        }
        let mut total = 0;
        let chunk = cx.vfs.io_chunk();
        while total < data.len() {
            let want = (data.len() - total).min(chunk);
            let piece = &data[total..total + want];
            let at = file.cursor.get();
            let outcome = if file.append() {
                cx.vfs.append(self.handle, piece)
            } else {
                cx.vfs.write(self.handle, at, piece).map(|n| (n, at + u64::from(n)))
            };
            match outcome {
                Ok((0, _)) if total > 0 => break,
                Ok((0, _)) => return Err(Errno::Io),
                Ok((n, end)) => {
                    file.cursor.set(end);
                    file.size.set(file.size.get().max(end));
                    total += n as usize;
                }
                Err(_) if total > 0 => break,
                Err(e) => return Err(e.errno()),
            }
        }
        Ok(total)
    }

    fn stat(&self, _file: &OpenFile, cx: &mut Cx) -> Result<Stat, Errno> {
        let node = cx.vfs.stat(self.handle).map_err(|e| e.errno())?;
        Ok(full_row(cx.vfs, self.handle, node))
    }

    /// A file never makes its reader or writer wait.
    fn poll(&self, file: &OpenFile, _cx: &mut Cx) -> Ready {
        Ready { read: true, write: file.writable, ..Ready::default() }
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        cx.vfs.close(self.handle).map_err(|e| e.errno())
    }

    fn seekable(&self) -> bool {
        true
    }

    /// Asked of the server: another description may have moved the end.
    fn end(&self, file: &OpenFile, cx: &mut Cx) -> Result<u64, Errno> {
        let size = cx.vfs.stat(self.handle).map_err(|e| e.errno())?.size;
        file.size.set(size);
        Ok(size)
    }

    fn readdir(&self, file: &OpenFile, cx: &mut Cx) -> Result<(Vec<DirEntry>, u64), Errno> {
        cx.vfs.readdir(self.handle, file.cookie.get()).map_err(|e| e.errno())
    }

    fn inherit_word(&self) -> Option<u8> {
        Some(crate::task::PLANE_FS)
    }

    fn fs_handle(&self) -> Option<u64> {
        Some(self.handle)
    }
}

/// The whole `struct stat` of a node: the server's attribute record, or
/// what `node` alone tells when the server has none for it.
pub(crate) fn full_row(vfs: &mut dyn Vfs, handle: u64, node: NodeStat) -> Stat {
    match vfs.attrs(handle) {
        Ok(row) => Stat::from_row(&row),
        Err(_) => Stat::from_node(&node),
    }
}
