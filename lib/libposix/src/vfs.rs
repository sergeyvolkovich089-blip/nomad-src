//! The Vfs seam — srv-fs's v3 primitive row, typed: every op libposix
//! needs of the file server, one trait. The host tests drive the REAL
//! `FsServer` (RamFs backing, a full-rights session) through
//! [`FakeVfs`](crate::FakeVfs); the target rides
//! [`RealVfs`](crate::RealVfs) — one `ClientSession` dialogue per call,
//! the Request/Reply frames of `include/abi/fs` underneath.
//!
//! The seam's contract mirrors the server's own boundary rules:
//! absolute paths carry no `.`/`**`..`** components (libposix resolves
//! them lexically — its own POSIX half), the trailing component of an
//! open is NOT a followed symlink (the server hands the link node
//! back; libposix follows it itself, bounded by
//! [`SYMLOOP_MAX`](crate::SYMLOOP_MAX)).

use crate::Errno;
use alloc::string::String;
use alloc::vec::Vec;

/// The v4 attribute row, re-exported as the seam's own record (the
/// ABI's [`fs::AttrRow`] verbatim — mode/uid/gid/nlink/three
/// times/size/ino, the whole `struct stat` metadata half in one
/// GETATTR call).
pub use fs::{AttrRow, AttrSet, TimeSet};

/// One stat record, the wire's own fields (the layout onto musl's
/// `struct stat` lives in [`crate::stat`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeStat {
    /// `0` file, `1` dir, `2` symlink (`FS_KIND_*`).
    pub kind: u8,
    /// File: the byte size. Directory: the entry count.
    pub size: u64,
    /// The last mutation, ms since boot (the server's own word).
    pub mtime_ms: u64,
    /// The content identity's first 8 bytes — the `st_ino` half.
    pub ino: u64,
}

/// One directory entry, the wire's own fields (the `dirent` layout
/// lives in [`crate::stat`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// The entry's name (a single component, no `/`).
    pub name: String,
    /// `0` file, `1` dir, `2` symlink.
    pub kind: u8,
    /// The readdir cookie — the next listing page's anchor.
    pub cookie: u64,
}

/// Why a seam call refused: the FS row's status (translated by the
/// caller), or transport damage (`EIO`), or a reply that failed its
/// own shape check (`EIO` — protocol damage reads as I/O damage, the
/// same word a lying disk would get).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsError {
    /// The server's own `FS_E_*` word.
    Fs(u64),
    /// The transport refused (the channel died, the dialogue broke).
    Transport,
    /// A reply lied about its shape (the tag mismatched, the frame
    /// short — protocol damage).
    Protocol,
}

impl VfsError {
    /// The errno translation (the seam's two damage words read as
    /// `EIO`, musl's own answer for a broken channel).
    pub fn errno(self) -> Errno {
        match self {
            VfsError::Fs(e) => Errno::from_fs(e),
            VfsError::Transport | VfsError::Protocol => Errno::Io,
        }
    }
}

/// The primitive row (srv-fs's own op surface, typed). One method per
/// wire op libposix speaks — the trait is the whole boundary, so the
/// host battery exercises exactly the calls the target will make.
pub trait Vfs {
    /// `OPEN`/`OPEN_BUF`: resolve an absolute path (no `.`/`..`
    /// components — the caller's lexical half). The trailing symlink
    /// is NOT followed (the server's rule); the reply's kind says what
    /// the final component is. Returns the born-open handle.
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError>;

    /// `OPENAT`: resolve a relative path under a dir handle (no `.`/
    /// `..` components, no leading `/` — the same lexical rule).
    fn openat(&mut self, dir: u64, path: &str) -> Result<(u64, NodeStat), VfsError>;

    /// `WALK`: one component down from a handle (mount crossings the
    /// namespace's own) — the openat plane's stepper. `..` refuses
    /// client-side before the wire (the server's boundary rule).
    fn walk(&mut self, dir: u64, name: &str) -> Result<(u64, NodeStat), VfsError>;

    /// `READ`: `out`'s worth at `offset`; the count read (0 = EOF).
    fn read(&mut self, handle: u64, offset: u64, out: &mut [u8]) -> Result<u32, VfsError>;
    /// The largest piece one `read`/`write` moves (the posix layer's
    /// loop step): a page by default; a transport with a bigger shared
    /// data area answers its size.
    fn io_chunk(&self) -> usize {
        fs::FS_PAGE_SIZE as usize
    }

    /// `WRITE` (mode-2 files): `data` at `offset` (sparse growth
    /// zero-fills); the count written.
    fn write(&mut self, handle: u64, offset: u64, data: &[u8]) -> Result<u32, VfsError>;

    /// `APPEND` (v10): WRITE at the SERVER-anchored file end — two
    /// descriptors (or processes) appending one log interleave instead
    /// of racing each other's cached sizes. Returns (written, new_end).
    /// The default is the old client-side anchor (stat + write at the
    /// live end) — honest for older servers and the test seams;
    /// [`RealVfs`](crate::RealVfs) rides the server's own word.
    fn append(&mut self, handle: u64, data: &[u8]) -> Result<(u32, u64), VfsError> {
        let st = self.stat(handle)?;
        let n = self.write(handle, st.size, data)?;
        Ok((n, st.size + u64::from(n)))
    }

    /// `CLOSE`: retire the handle (the server-side fid dies).
    fn close(&mut self, handle: u64) -> Result<(), VfsError>;

    /// `CREATE` a file/dir under the dir-handle (the new handle born
    /// open). `kind`: `FS_KIND_FILE`/`FS_KIND_DIR`.
    fn create(&mut self, dir: u64, name: &str, kind: u8) -> Result<u64, VfsError>;

    /// `CREATE` a symlink (the frame's `name NUL target NUL` shape).
    fn symlink(&mut self, dir: u64, name: &str, target: &str) -> Result<u64, VfsError>;

    /// `REMOVE`: unlink the handle's node (the POSIX discipline: the
    /// payload survives until the last aliasing handle closes).
    fn remove(&mut self, handle: u64) -> Result<(), VfsError>;

    /// `RENAME`: `old_name` under `old_dir` becomes `new_name` under
    /// `new_dir` (the target may be replaced).
    fn rename(
        &mut self,
        old_dir: u64,
        old_name: &str,
        new_dir: u64,
        new_name: &str,
    ) -> Result<(), VfsError>;

    /// `LINK` (2026-12-12): a hard link — `file`'s node gains `name`
    /// under `dir`. Same backing only (`FS_E_XDEV` across volumes,
    /// `FS_E_UNSUPPORTED` on a backing without links); a directory
    /// source is `FS_E_NOT_FILE`. The default is the honest no-links
    /// word for a seam whose server never spoke the op.
    fn link(&mut self, file: u64, dir: u64, name: &str) -> Result<(), VfsError> {
        let _ = (file, dir, name);
        Err(VfsError::Fs(fs::FS_E_UNSUPPORTED))
    }

    /// `MOUNT`: bind the open directory `dir` over the absolute path
    /// `target` in the session's own namespace (the first mount gives
    /// the session a private copy of the tree).
    fn mount(&mut self, dir: u64, target: &str) -> Result<(), VfsError> {
        let _ = (dir, target);
        Err(VfsError::Fs(fs::FS_E_UNSUPPORTED))
    }

    /// `UMOUNT`: undo a MOUNT of this session (`FS_E_NOT_FOUND` for a
    /// binding it did not make, `FS_E_BUSY` while a handle lives
    /// through it).
    fn umount(&mut self, target: &str) -> Result<(), VfsError> {
        let _ = target;
        Err(VfsError::Fs(fs::FS_E_UNSUPPORTED))
    }

    /// `FSYNC`: what the volume was told so far is on its medium.
    fn fsync(&mut self, handle: u64) -> Result<(), VfsError> {
        let _ = handle;
        Err(VfsError::Fs(fs::FS_E_UNSUPPORTED))
    }

    /// `TRUNCATE`: resize to `len` bytes (growth zero-fills).
    fn truncate(&mut self, handle: u64, len: u64) -> Result<(), VfsError>;

    /// `DUP`: a second handle aliasing the same node (the unlink
    /// ledger's own word).
    fn description_call(&mut self, _op: u64, _handle: u64, _value: u64) -> Result<(u64, u64), VfsError> {
        Err(VfsError::Fs(fs::FS_E_UNSUPPORTED))
    }

    /// `LOCK` (FS v12): the advisory lock word; GET's answer comes back.
    fn lock(&mut self, _handle: u64, _rec: &fs::LockRec) -> Result<fs::LockRec, VfsError> {
        Err(VfsError::Fs(fs::FS_E_UNSUPPORTED))
    }

    fn dup(&mut self, handle: u64) -> Result<u64, VfsError>;

    /// `STAT`: the handle's own record.
    fn stat(&mut self, handle: u64) -> Result<NodeStat, VfsError>;

    /// `READDIR`: one page of entries from `cookie` on; the reply
    /// carries the next cookie ([`FS_READDIR_END`] at the end).
    fn readdir(&mut self, handle: u64, cookie: u64)
        -> Result<(Vec<DirEntry>, u64), VfsError>;

    /// `READ` on a link handle: the target's bytes (the server's
    /// readlink).
    fn readlink(&mut self, handle: u64) -> Result<String, VfsError>;

    /// The session's handle quota (`FS_OP_SESSION_LIMITS`): how many
    /// server handles this process may hold at once. `None`: the
    /// server does not say (an older one), `FD_MAX` stands.
    fn handle_quota(&mut self) -> Option<u64> {
        None
    }

    // -- v4: the attribute plane (HLFS-spec ЗВ-5) --------------------
    // The default row is the honest v3-only word: a seam whose server
    // never spoke the plane answers `FS_E_BAD_OPCODE`, which is the
    // version negotiation the stat path itself runs (the attrs call,
    // then the NodeStat fallback). RealVfs and the v4-speaking fakes
    // override the whole row.

    /// `GETATTR`: the handle's whole fixed-attribute row (one call for
    /// the full `struct stat` metadata — mode/uid/gid/nlink/the three
    /// times).
    fn attrs(&mut self, handle: u64) -> Result<AttrRow, VfsError> {
        let _ = handle;
        Err(VfsError::Fs(fs::FS_E_BAD_OPCODE))
    }

    /// `SETATTR`: the mode/uid/gid row (each `None` — unchanged);
    /// chmod and chown's one verb.
    fn set_attrs(
        &mut self,
        handle: u64,
        mode: Option<u64>,
        uid: Option<u64>,
        gid: Option<u64>,
    ) -> Result<(), VfsError> {
        let _ = (handle, mode, uid, gid);
        Err(VfsError::Fs(fs::FS_E_BAD_OPCODE))
    }

    /// `SETTIME`: the atime/mtime pair (each `None` — that field's
    /// `UTIME_OMIT`); utimensat and futimens's one verb.
    fn set_times(
        &mut self,
        handle: u64,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        let _ = (handle, atime, mtime);
        Err(VfsError::Fs(fs::FS_E_BAD_OPCODE))
    }

    /// `XGET`: the named attribute's value (a missing name — the
    /// server's `FS_E_NOATTR`, the errno side's `ENODATA`).
    fn xattr_get(&mut self, handle: u64, name: &str) -> Result<Vec<u8>, VfsError> {
        let _ = (handle, name);
        Err(VfsError::Fs(fs::FS_E_NOATTR))
    }

    /// `XSET`: set the named attribute — flags 0 create-or-replace,
    /// 1 create-only (`EEXIST`), 2 replace-only (`ENODATA`).
    fn xattr_set(
        &mut self,
        handle: u64,
        name: &str,
        value: &[u8],
        flags: u64,
    ) -> Result<(), VfsError> {
        let _ = (handle, name, value, flags);
        Err(VfsError::Fs(fs::FS_E_BAD_OPCODE))
    }

    /// `XLIST`: the node's attribute names (the backing's sorted row).
    fn xattr_list(&mut self, handle: u64) -> Result<Vec<String>, VfsError> {
        let _ = handle;
        Ok(Vec::new())
    }

    /// `XREMOVE`: remove the named attribute (missing — `ENODATA`).
    fn xattr_remove(&mut self, handle: u64, name: &str) -> Result<(), VfsError> {
        let _ = (handle, name);
        Err(VfsError::Fs(fs::FS_E_NOATTR))
    }
}

/// The readdir end cookie — the listing's last page marker (include/abi/fs's
/// own word; re-exported so the API's callers never name `fs::`
/// themselves).
pub const READDIR_END: u64 = fs::FS_READDIR_END;
