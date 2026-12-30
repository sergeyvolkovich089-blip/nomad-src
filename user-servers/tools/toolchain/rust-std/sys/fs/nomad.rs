// Native FS PAL. No host descriptors or POSIX runtime.
use crate::collections::VecDeque;
use crate::ffi::OsString;
use crate::fmt;
use crate::fs::TryLockError;
use crate::io::{self, BorrowedCursor, ErrorKind, IoSlice, IoSliceMut, SeekFrom};
use crate::path::{Path, PathBuf};
use crate::sync::{Arc, Mutex};
pub use crate::sys::fs::common::{Dir, exists, remove_dir_all};
use crate::sys::time::{SystemTime, UNIX_EPOCH};
use crate::time::Duration;
use nomad_rt::fs::{self as native, Client, PAGE, wire as w};

pub(crate) fn error(status: u64) -> io::Error {
    let kind = match status {
        native::E_LOOP => ErrorKind::FilesystemLoop,
        w::FS_E_NOT_FOUND => ErrorKind::NotFound,
        w::FS_E_EXISTS => ErrorKind::AlreadyExists,
        w::FS_E_PERM => ErrorKind::PermissionDenied,
        w::FS_E_READ_ONLY => ErrorKind::ReadOnlyFilesystem,
        w::FS_E_BAD_PATH | w::FS_E_BOUNDS => ErrorKind::InvalidInput,
        w::FS_E_NAME_TOO_LONG => ErrorKind::InvalidFilename,
        w::FS_E_NOT_DIR => ErrorKind::NotADirectory,
        w::FS_E_NOT_FILE => ErrorKind::IsADirectory,
        w::FS_E_DIR_NOT_EMPTY => ErrorKind::DirectoryNotEmpty,
        w::FS_E_UNSUPPORTED | w::FS_E_BAD_OPCODE => ErrorKind::Unsupported,
        w::FS_E_NOSPC => ErrorKind::StorageFull,
        w::FS_E_XDEV => ErrorKind::CrossesDevices,
        _ => ErrorKind::Other,
    };
    io::Error::new(kind, format!("Nomad FS status {status}"))
}
fn other(kind: ErrorKind) -> io::Error {
    kind.into()
}
fn unsupported<T>() -> io::Result<T> {
    Err(other(ErrorKind::Unsupported))
}

fn with<T>(f: impl FnOnce(&mut Client) -> Result<T, u64>) -> io::Result<T> {
    native::with(f).map_err(error)
}
fn call(op: u64, h: u64, off: u64) -> io::Result<w::Reply> {
    with(|c| c.call(op, h, off, false))
}

#[derive(Debug)]
struct Handle(u64);
impl Drop for Handle {
    fn drop(&mut self) {
        let _ = call(w::FS_OP_CLOSE, self.0, 0);
    }
}
impl Handle {
    fn attr(&self) -> io::Result<FileAttr> {
        with(|c| {
            c.call(w::FS_OP_GETATTR, self.0, 0, true)?;
            w::AttrRow::decode(c.page())
                .map(|(row, _)| FileAttr(row))
                .ok_or(w::FS_E_IO)
        })
    }
    fn mode(&self, perm: FilePermissions) -> io::Result<()> {
        with(|c| {
            let row = w::AttrSet {
                mode: Some(perm.0),
                uid: None,
                gid: None,
            };
            row.encode_into(c.page_mut()).ok_or(w::FS_E_IO)?;
            c.call(w::FS_OP_SETATTR, self.0, 0, true).map(|_| ())
        })
    }
    fn times(&self, times: FileTimes) -> io::Result<()> {
        fn parts(t: Option<SystemTime>) -> io::Result<(u64, u64)> {
            match t {
                Some(t) => t
                    .sub_time(&UNIX_EPOCH)
                    .map(|d| (d.as_secs(), d.subsec_nanos() as u64))
                    .map_err(|_| other(ErrorKind::InvalidInput)),
                None => Ok((0, w::FS_UTIME_OMIT)),
            }
        }
        let (atime_sec, atime_nsec) = parts(times.accessed)?;
        let (mtime_sec, mtime_nsec) = parts(times.modified)?;
        with(|c| {
            w::TimeSet {
                atime_sec,
                atime_nsec,
                mtime_sec,
                mtime_nsec,
            }
            .encode_into(c.page_mut())
            .ok_or(w::FS_E_IO)?;
            c.call(w::FS_OP_SETTIME, self.0, 0, true).map(|_| ())
        })
    }
    fn target(&self) -> io::Result<String> {
        let mut buf = [0; PAGE];
        let n = with(|c| c.read(self.0, 0, &mut buf))?;
        let end = buf[..n].iter().position(|b| *b == 0).unwrap_or(n);
        String::from_utf8(buf[..end].to_vec()).map_err(|_| other(ErrorKind::InvalidData))
    }
}

fn path_text(path: &Path) -> io::Result<&str> {
    let s = path.to_str().ok_or_else(|| other(ErrorKind::InvalidFilename))?;
    if s.contains('\0') || s.is_empty() { return Err(other(ErrorKind::InvalidInput)); }
    Ok(s)
}

fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    let mut abs = [0u8; PAGE];
    let len = nomad_rt::process::absolute(path_text(path)?, &mut abs).map_err(error)?;
    Ok(PathBuf::from(crate::str::from_utf8(&abs[..len]).map_err(|_| other(ErrorKind::InvalidData))?))
}

fn resolve_with_missing(path: &Path, follow: bool, missing_path: &mut Option<PathBuf>) -> io::Result<(Handle, PathBuf)> {
    let path = absolute_path(path)?;
    let mut out = [0u8; PAGE];
    let mut missing = false;
    let r = native::resolve(path_text(&path)?, follow, &mut out, &mut missing);
    if r.is_ok() || missing {
        let len = out.iter().position(|b| *b == 0).ok_or_else(|| other(ErrorKind::InvalidData))?;
        let canonical = PathBuf::from(crate::str::from_utf8(&out[..len]).map_err(|_| other(ErrorKind::InvalidData))?);
        if missing {
            *missing_path = Some(canonical);
        } else {
            return Ok((Handle(r.unwrap().handle), canonical));
        }
    }
    Err(error(r.unwrap_err()))
}

fn resolve(path: &Path, follow: bool) -> io::Result<(Handle, PathBuf)> {
    resolve_with_missing(path, follow, &mut None)
}

pub(crate) fn change_dir(path: &Path) -> io::Result<()> {
    native::chdir(path_text(path)?).map_err(error)
}

fn parent(path: &Path) -> io::Result<(Handle, String)> {
    let path = absolute_path(path)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| other(ErrorKind::InvalidInput))?;
    let dir = path
        .parent()
        .ok_or_else(|| other(ErrorKind::InvalidInput))?;
    let (h, _) = resolve(dir, true)?;
    if !h.attr()?.file_type().is_dir() {
        return Err(other(ErrorKind::NotADirectory));
    }
    Ok((h, name.to_owned()))
}
fn create(path: &Path, kind: u8, target: Option<&str>) -> io::Result<Handle> {
    if kind != w::FS_KIND_DIR && path_text(path)?.ends_with('/') {
        return Err(other(ErrorKind::NotADirectory));
    }
    let (dir, name) = parent(path)?;
    with(|c| {
        c.strings(&name, target)?;
        c.call(w::FS_OP_CREATE, dir.0, kind as u64, true)
            .map(|r| Handle(r.result0))
    })
}

#[derive(Clone)]
pub struct FileAttr(w::AttrRow);
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePermissions(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileType(u64);
impl FileType {
    pub fn is_dir(&self) -> bool {
        self.0 == 0o040000
    }
    pub fn is_file(&self) -> bool {
        self.0 == 0o100000
    }
    pub fn is_symlink(&self) -> bool {
        self.0 == 0o120000
    }
}
fn timestamp(s: u64, ns: u64) -> io::Result<SystemTime> {
    if ns >= 1_000_000_000 {
        return Err(other(ErrorKind::InvalidData));
    }
    UNIX_EPOCH
        .checked_add_duration(&Duration::new(s, ns as u32))
        .ok_or_else(|| other(ErrorKind::InvalidData))
}
impl FileAttr {
    pub fn size(&self) -> u64 {
        self.0.size
    }
    pub fn perm(&self) -> FilePermissions {
        FilePermissions(self.0.mode & 0o7777)
    }
    pub fn file_type(&self) -> FileType {
        FileType(self.0.mode & 0o170000)
    }
    pub fn modified(&self) -> io::Result<SystemTime> {
        timestamp(self.0.mtime_sec, self.0.mtime_nsec)
    }
    pub fn accessed(&self) -> io::Result<SystemTime> {
        timestamp(self.0.atime_sec, self.0.atime_nsec)
    }
    pub fn created(&self) -> io::Result<SystemTime> {
        unsupported()
    }
}
impl FilePermissions {
    pub fn readonly(&self) -> bool {
        self.0 & 0o222 == 0
    }
    pub fn set_readonly(&mut self, readonly: bool) {
        if readonly {
            self.0 &= !0o222
        } else {
            self.0 |= 0o222
        }
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct FileTimes {
    accessed: Option<SystemTime>,
    modified: Option<SystemTime>,
}
impl FileTimes {
    pub fn set_accessed(&mut self, t: SystemTime) {
        self.accessed = Some(t)
    }
    pub fn set_modified(&mut self, t: SystemTime) {
        self.modified = Some(t)
    }
}

#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
}
impl OpenOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn read(&mut self, v: bool) {
        self.read = v
    }
    pub fn write(&mut self, v: bool) {
        self.write = v
    }
    pub fn append(&mut self, v: bool) {
        self.append = v
    }
    pub fn truncate(&mut self, v: bool) {
        self.truncate = v
    }
    pub fn create(&mut self, v: bool) {
        self.create = v
    }
    pub fn create_new(&mut self, v: bool) {
        self.create_new = v
    }
}
#[derive(Debug)]
struct Description {
    handle: Handle,
    cursor: Mutex<u64>,
    read: bool,
    write: bool,
    append: bool,
}
#[derive(Debug)]
pub struct File(Arc<Description>);
impl File {
    pub fn open(path: &Path, opts: &OpenOptions) -> io::Result<Self> {
        let write = opts.write || opts.append;
        if (!opts.read && !write)
            || (!write && (opts.truncate || opts.create || opts.create_new))
            || (opts.append && opts.truncate && !opts.create_new)
        {
            return Err(other(ErrorKind::InvalidInput));
        }
        let path = absolute_path(path)?;
        let h = if opts.create_new {
            create(&path, w::FS_KIND_FILE, None)?
        } else {
            let mut missing = None;
            match resolve_with_missing(&path, true, &mut missing) {
                Ok((h, _)) => h,
                Err(e) if opts.create && missing.is_some() => {
                    match create(&missing.unwrap(), w::FS_KIND_FILE, None) {
                        Ok(h) => h,
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => resolve(&path, true)?.0,
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            }
        };
        if h.attr()?.file_type().is_dir() {
            return Err(other(ErrorKind::IsADirectory));
        }
        let f = Self(Arc::new(Description {
            handle: h,
            cursor: Mutex::new(0),
            read: opts.read,
            write,
            append: opts.append,
        }));
        if opts.truncate && !opts.create_new {
            f.truncate(0)?;
        }
        Ok(f)
    }
    fn id(&self) -> u64 {
        self.0.handle.0
    }
    pub fn file_attr(&self) -> io::Result<FileAttr> {
        self.0.handle.attr()
    }
    pub fn fsync(&self) -> io::Result<()> {
        call(w::FS_OP_FSYNC, self.id(), 0).map(|_| ())
    }
    pub fn datasync(&self) -> io::Result<()> {
        self.fsync()
    }
    // The lock is the handle's: the last clone of this file ends it.
    fn set_lock(&self, kind: u32) -> Result<(), u64> {
        native::with(|c| {
            w::LockRec {
                cmd: w::FS_LOCK_SET,
                kind,
                owner_kind: w::FS_LOCK_OWNER_HANDLE,
                start: 0,
                end: u64::MAX,
                pid: 0,
            }
            .encode_into(c.page_mut())
            .ok_or(w::FS_E_IO)?;
            c.call(w::FS_OP_LOCK, self.id(), 0, true).map(|_| ())
        })
    }
    fn try_set_lock(&self, kind: u32) -> Result<(), TryLockError> {
        self.set_lock(kind).map_err(|e| match e {
            w::FS_E_LOCKED => TryLockError::WouldBlock,
            e => TryLockError::Error(error(e)),
        })
    }
    // The server keeps no queue: ask again, ever less often.
    fn wait_lock(&self, kind: u32) -> io::Result<()> {
        let mut pause = Duration::from_millis(1);
        loop {
            match self.set_lock(kind) {
                Err(w::FS_E_LOCKED) => crate::thread::sleep(pause),
                done => return done.map_err(error),
            }
            pause = (pause * 2).min(Duration::from_millis(50));
        }
    }
    pub fn lock(&self) -> io::Result<()> {
        self.wait_lock(w::FS_LOCK_EXCLUSIVE)
    }
    pub fn lock_shared(&self) -> io::Result<()> {
        self.wait_lock(w::FS_LOCK_SHARED)
    }
    pub fn try_lock(&self) -> Result<(), TryLockError> {
        self.try_set_lock(w::FS_LOCK_EXCLUSIVE)
    }
    pub fn try_lock_shared(&self) -> Result<(), TryLockError> {
        self.try_set_lock(w::FS_LOCK_SHARED)
    }
    pub fn unlock(&self) -> io::Result<()> {
        self.set_lock(w::FS_LOCK_UNLOCK).map_err(error)
    }
    pub fn truncate(&self, size: u64) -> io::Result<()> {
        if !self.0.write {
            return Err(other(ErrorKind::PermissionDenied));
        }
        call(w::FS_OP_TRUNCATE, self.id(), size).map(|_| ())
    }
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.0.read {
            return Err(other(ErrorKind::PermissionDenied));
        }
        let mut at = self.0.cursor.lock().unwrap();
        let n = with(|c| c.read(self.id(), *at, buf))?;
        *at = at
            .checked_add(n as u64)
            .ok_or_else(|| other(ErrorKind::InvalidInput))?;
        Ok(n)
    }
    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        match bufs.iter_mut().find(|b| !b.is_empty()) {
            Some(b) => self.read(b),
            None => Ok(0),
        }
    }
    pub fn is_read_vectored(&self) -> bool {
        false
    }
    pub fn read_buf(&self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        io::default_read_buf(|b| self.read(b), cursor)
    }
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if !self.0.write {
            return Err(other(ErrorKind::PermissionDenied));
        }
        let mut at = self.0.cursor.lock().unwrap();
        let (n, end) = with(|c| c.write(self.id(), *at, buf, self.0.append))?;
        *at = end;
        Ok(n)
    }
    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match bufs.iter().find(|b| !b.is_empty()) {
            Some(b) => self.write(b),
            None => Ok(0),
        }
    }
    pub fn is_write_vectored(&self) -> bool {
        false
    }
    pub fn flush(&self) -> io::Result<()> {
        Ok(())
    }
    pub fn seek(&self, pos: SeekFrom) -> io::Result<u64> {
        let mut at = self.0.cursor.lock().unwrap();
        let n = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => at.checked_add_signed(n),
            SeekFrom::End(n) => self.file_attr()?.size().checked_add_signed(n),
        };
        *at = n.ok_or_else(|| other(ErrorKind::InvalidInput))?;
        Ok(*at)
    }
    pub fn size(&self) -> Option<io::Result<u64>> {
        Some(self.file_attr().map(|a| a.size()))
    }
    pub fn tell(&self) -> io::Result<u64> {
        Ok(*self.0.cursor.lock().unwrap())
    }
    pub fn duplicate(&self) -> io::Result<Self> {
        Ok(Self(self.0.clone()))
    }
    pub fn set_permissions(&self, perm: FilePermissions) -> io::Result<()> {
        self.0.handle.mode(perm)
    }
    pub fn set_times(&self, times: FileTimes) -> io::Result<()> {
        self.0.handle.times(times)
    }
}

#[derive(Debug)]
pub struct DirBuilder;
impl DirBuilder {
    pub fn new() -> Self {
        Self
    }
    pub fn mkdir(&self, p: &Path) -> io::Result<()> {
        create(p, w::FS_KIND_DIR, None).map(drop).map_err(|refused| {
            // What is there already says so, whatever else forbids it: the
            // root, a mounted volume, a folder of the system.
            // `create_dir_all` goes through them all.
            match refused.kind() {
                ErrorKind::NotFound | ErrorKind::AlreadyExists => refused,
                _ if lstat(p).is_ok() => other(ErrorKind::AlreadyExists),
                _ => refused,
            }
        })
    }
}
pub struct ReadDir {
    handle: Handle,
    path: PathBuf,
    resolved: PathBuf,
    cookie: u64,
    entries: VecDeque<DirEntry>,
}
impl fmt::Debug for ReadDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadDir").field("path", &self.path).finish()
    }
}
pub struct DirEntry {
    path: PathBuf,
    resolved: PathBuf,
    kind: FileType,
}
impl DirEntry {
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }
    pub fn file_name(&self) -> OsString {
        self.path.file_name().unwrap().to_owned()
    }
    pub fn metadata(&self) -> io::Result<FileAttr> {
        lstat(&self.resolved)
    }
    pub fn file_type(&self) -> io::Result<FileType> {
        Ok(self.kind)
    }
}
impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(entry) = self.entries.pop_front() {
                return Some(Ok(entry));
            }
            if self.cookie == w::FS_READDIR_END {
                return None;
            }
            let result = with(|c| {
                let r = c.call(w::FS_OP_READDIR, self.handle.0, self.cookie, true)?;
                let mut page = c.page().get(..r.result0 as usize).ok_or(w::FS_E_IO)?;
                while !page.is_empty() {
                    let (st, n) = w::Stat::decode(page).ok_or(w::FS_E_IO)?;
                    if st.name == "." || st.name == ".." || st.name.contains('/') {
                        return Err(w::FS_E_IO);
                    }
                    let kind = FileType(match st.kind {
                        w::FS_KIND_DIR => 0o040000,
                        w::FS_KIND_FILE => 0o100000,
                        _ => 0o120000,
                    });
                    self.entries.push_back(DirEntry {
                        path: self.path.join(st.name),
                        resolved: self.resolved.join(st.name),
                        kind,
                    });
                    page = &page[n..];
                }
                if r.result1 == self.cookie {
                    return Err(w::FS_E_IO);
                }
                Ok(r.result1)
            });
            match result {
                Ok(cookie) => self.cookie = cookie,
                Err(e) => {
                    self.cookie = w::FS_READDIR_END;
                    self.entries.clear();
                    return Some(Err(e));
                }
            }
        }
    }
}
pub fn readdir(p: &Path) -> io::Result<ReadDir> {
    let (handle, resolved) = resolve(p, true)?;
    if !handle.attr()?.file_type().is_dir() {
        return Err(other(ErrorKind::NotADirectory));
    }
    Ok(ReadDir {
        handle,
        path: p.to_owned(),
        resolved,
        cookie: 0,
        entries: VecDeque::new(),
    })
}
fn remove(p: &Path, dir: bool) -> io::Result<()> {
    let raw = path_text(p)?;
    let trimmed = raw.trim_end_matches('/');
    // Removing /link/ must not unlink the directory to which link points.
    let path = Path::new(if trimmed.is_empty() { "/" } else { trimmed });
    let (h, _) = resolve(path, false)?;
    if h.attr()?.file_type().is_dir() != dir || (!dir && raw.ends_with('/')) {
        return Err(other(if dir {
            ErrorKind::NotADirectory
        } else {
            ErrorKind::IsADirectory
        }));
    }
    call(w::FS_OP_REMOVE, h.0, 0)?;
    crate::mem::forget(h); // REMOVE consumes the server handle.
    Ok(())
}
pub fn unlink(p: &Path) -> io::Result<()> {
    remove(p, false)
}
pub fn rmdir(p: &Path) -> io::Result<()> {
    remove(p, true)
}
pub fn rename(old: &Path, new: &Path) -> io::Result<()> {
    let (a, an) = parent(old)?;
    let (b, bn) = parent(new)?;
    with(|c| {
        c.strings(&an, Some(&bn))?;
        c.call(w::FS_OP_RENAME, a.0, b.0, true).map(|_| ())
    })
}
/// The server moves the bytes, and the forks with them: a copied program
/// keeps its manifest.
pub fn copy(from: &Path, to: &Path) -> io::Result<u64> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    let reader = File::open(from, &opts)?;
    let attr = reader.file_attr()?;
    if !attr.file_type().is_file() {
        return Err(other(ErrorKind::InvalidInput));
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    opts.create(true);
    opts.truncate(true);
    let writer = File::open(to, &opts)?;
    let both = w::copy_arg(reader.id(), writer.id()).ok_or_else(|| other(ErrorKind::InvalidInput))?;
    let mut done = 0;
    loop {
        match call(w::FS_OP_COPY, both, done)?.result0 {
            0 => break,
            n => done += n,
        }
    }
    // The mode too, if the volume keeps modes at all.
    match writer.set_permissions(attr.perm()) {
        Err(e) if e.kind() != ErrorKind::ReadOnlyFilesystem => Err(e),
        _ => Ok(done),
    }
}
pub fn link(src: &Path, dst: &Path) -> io::Result<()> {
    let (a, _) = resolve(src, false)?;
    let (b, name) = parent(dst)?;
    with(|c| {
        c.strings(&name, None)?;
        c.call(w::FS_OP_LINK, a.0, b.0, true).map(|_| ())
    })
}
pub fn symlink(original: &Path, link: &Path) -> io::Result<()> {
    let target = original
        .to_str()
        .ok_or_else(|| other(ErrorKind::InvalidFilename))?;
    if target.is_empty() {
        return Err(other(ErrorKind::InvalidInput));
    }
    create(link, w::FS_KIND_SYMLINK, Some(target)).map(drop)
}
pub fn readlink(p: &Path) -> io::Result<PathBuf> {
    let (h, _) = resolve(p, false)?;
    if !h.attr()?.file_type().is_symlink() {
        return Err(other(ErrorKind::InvalidInput));
    }
    h.target().map(PathBuf::from)
}
pub fn stat(p: &Path) -> io::Result<FileAttr> {
    resolve(p, true)?.0.attr()
}
pub fn lstat(p: &Path) -> io::Result<FileAttr> {
    resolve(p, false)?.0.attr()
}
pub fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    resolve(p, true).map(|(_, p)| p)
}
pub fn set_perm(p: &Path, v: FilePermissions) -> io::Result<()> {
    resolve(p, true)?.0.mode(v)
}
pub fn set_perm_nofollow(p: &Path, v: FilePermissions) -> io::Result<()> {
    resolve(p, false)?.0.mode(v)
}
pub fn set_times(p: &Path, v: FileTimes) -> io::Result<()> {
    resolve(p, true)?.0.times(v)
}
pub fn set_times_nofollow(p: &Path, v: FileTimes) -> io::Result<()> {
    resolve(p, false)?.0.times(v)
}
