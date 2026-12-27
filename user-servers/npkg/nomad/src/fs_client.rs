//! `PkgFs` over the `srv-fs` protocol (`mimoza-fs`).
//!
//! The protocol half only: every request goes through [`FsWire`], one call with
//! at most one page conveyed. `real::PageConn` is that wire on Nomad; the host
//! tests put the server's own `Vfs` behind it.
//!
//! No symlinks and no hard links are created; `/apps/<app>/lib` is put at `/lib`
//! with [`FsClient::mount`] in the child's own namespace.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use fsabi as fs;
use npkg_store::{FsError, PkgFs};

/// The page every request and reply record lives in.
pub const PAGE: usize = 4096;

/// One FS_ABI round trip. The page belongs to the wire and is conveyed with the
/// request when `with_page` is set.
pub trait FsWire {
    /// The decoded reply, whatever its status; `Err` only when no reply came.
    fn call(&mut self, op: u64, handle: u64, offset: u64, with_page: bool) -> Result<fs::Reply, FsError>;
    fn page(&self) -> &[u8];
    fn page_mut(&mut self) -> &mut [u8];
}

pub struct FsClient<W: FsWire> {
    conn: RefCell<Conn<W>>,
}

struct Conn<W> {
    wire: W,
}

struct Child {
    name: String,
    is_dir: bool,
}

fn io(msg: &str) -> FsError {
    FsError::Io(String::from(msg))
}

fn status_error(status: u64) -> FsError {
    match status {
        fs::FS_E_NOT_FOUND => FsError::NotFound,
        fs::FS_E_EXISTS => FsError::AlreadyExists,
        fs::FS_E_NOT_DIR => FsError::NotDir,
        fs::FS_E_NOT_FILE => FsError::NotFile,
        fs::FS_E_NOATTR => FsError::NoFork,
        fs::FS_E_BAD_PATH | fs::FS_E_NAME_TOO_LONG => FsError::InvalidPath,
        other => FsError::Io(format!("srv-fs status {other}")),
    }
}

/// `/a/b` → (`/a`, `b`).
fn split_parent(path: &str) -> Result<(&str, &str), FsError> {
    let at = path.rfind('/').ok_or(FsError::InvalidPath)?;
    let name = &path[at + 1..];
    if name.is_empty() {
        return Err(FsError::InvalidPath);
    }
    Ok((if at == 0 { "/" } else { &path[..at] }, name))
}

impl<W: FsWire> Conn<W> {
    fn op(&mut self, op: u64, handle: u64, offset: u64, with_page: bool) -> Result<(u64, u64), FsError> {
        let reply = self.wire.call(op, handle, offset, with_page)?;
        match reply.status {
            fs::FS_OK => Ok((reply.result0, reply.result1)),
            status => Err(status_error(status)),
        }
    }

    /// Writes `parts` to the page, each closed by a NUL.
    fn put_names(&mut self, parts: &[&str]) -> Result<(), FsError> {
        let need: usize = parts.iter().map(|p| p.len() + 1).sum();
        if need > PAGE || parts.iter().any(|p| p.bytes().any(|b| b == 0)) {
            return Err(FsError::InvalidPath);
        }
        let page = self.wire.page_mut();
        let mut at = 0;
        for part in parts {
            page[at..at + part.len()].copy_from_slice(part.as_bytes());
            page[at + part.len()] = 0;
            at += part.len() + 1;
        }
        Ok(())
    }

    fn open(&mut self, path: &str) -> Result<u64, FsError> {
        self.put_names(&[path])?;
        Ok(self.op(fs::FS_OP_OPEN_BUF, 0, 0, true)?.0)
    }

    fn close(&mut self, handle: u64) {
        let _ = self.op(fs::FS_OP_CLOSE, handle, 0, false);
    }

    /// Runs `f` over an open handle and closes it whatever `f` answers.
    fn with_open<T>(
        &mut self,
        path: &str,
        f: impl FnOnce(&mut Self, u64) -> Result<T, FsError>,
    ) -> Result<T, FsError> {
        let handle = self.open(path)?;
        let result = f(self, handle);
        self.close(handle);
        result
    }

    /// Creates `path` and answers its open handle.
    fn create(&mut self, path: &str, kind: u8) -> Result<u64, FsError> {
        let (parent, name) = split_parent(path)?;
        self.with_open(parent, |c, dir| {
            c.put_names(&[name])?;
            Ok(c.op(fs::FS_OP_CREATE, dir, u64::from(kind), true)?.0)
        })
    }

    /// (is a directory, byte size or entry count)
    fn stat(&mut self, handle: u64) -> Result<(bool, u64), FsError> {
        let (len, _) = self.op(fs::FS_OP_STAT, handle, 0, true)?;
        let page = self.wire.page();
        let (stat, _) = fs::Stat::decode(&page[..(len as usize).min(PAGE)]).ok_or_else(|| io("bad stat record"))?;
        Ok((stat.kind == fs::FS_KIND_DIR, stat.size))
    }

    /// Whether `path` is a directory; `None` when nothing is there.
    fn kind_of(&mut self, path: &str) -> Result<Option<bool>, FsError> {
        match self.with_open(path, |c, h| c.stat(h)) {
            Ok((is_dir, _)) => Ok(Some(is_dir)),
            Err(FsError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn read_all(&mut self, handle: u64, max: usize) -> Result<Vec<u8>, FsError> {
        self.read_steps(handle, max, &mut |_| true)
    }

    /// Reads a file; `step` hears after every page how much is there, and
    /// answers whether to go on.
    fn read_steps(
        &mut self,
        handle: u64,
        max: usize,
        step: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Vec<u8>, FsError> {
        let (is_dir, size) = self.stat(handle)?;
        if is_dir {
            return Err(FsError::NotFile);
        }
        if size > max as u64 {
            return Err(io("file is too large"));
        }
        let mut out = Vec::new();
        out.try_reserve_exact(size as usize).map_err(|_| io("out of memory"))?;
        loop {
            let (n, _) = self.op(fs::FS_OP_READ, handle, out.len() as u64, true)?;
            let n = n as usize;
            if n == 0 {
                return Ok(out);
            }
            // The file may grow while it is read.
            if n > PAGE || out.len() + n > max {
                return Err(io("file is too large"));
            }
            out.try_reserve(n).map_err(|_| io("out of memory"))?;
            out.extend_from_slice(&self.wire.page()[..n]);
            if !step(out.len() as u64) {
                return Err(io("stopped"));
            }
        }
    }

    fn write_all(&mut self, handle: u64, data: &[u8]) -> Result<(), FsError> {
        const HEAD: usize = fs::FS_WRITE_BUF_HEADER;
        let mut done = 0;
        while done < data.len() {
            let chunk = (data.len() - done).min(PAGE - HEAD);
            let page = self.wire.page_mut();
            page[..HEAD].copy_from_slice(&(chunk as u64).to_le_bytes());
            page[HEAD..HEAD + chunk].copy_from_slice(&data[done..done + chunk]);
            match self.op(fs::FS_OP_WRITE_BUF, handle, done as u64, true)?.0 as usize {
                n if n == 0 || n > chunk => return Err(io("short write")),
                n => done += n,
            }
        }
        Ok(())
    }

    fn remove(&mut self, path: &str) -> Result<(), FsError> {
        self.with_open(path, |c, h| c.op(fs::FS_OP_REMOVE, h, 0, false).map(|_| ()))
    }

    /// Removes what is at `path`, if anything is.
    fn clear(&mut self, path: &str) -> Result<(), FsError> {
        match self.remove(path) {
            Err(FsError::NotFound) => Ok(()),
            other => other,
        }
    }

    fn children(&mut self, path: &str) -> Result<Vec<Child>, FsError> {
        self.with_open(path, |c, dir| {
            if !c.stat(dir)?.0 {
                return Err(FsError::NotDir);
            }
            let mut out = Vec::new();
            let mut cookie = 0;
            loop {
                let (len, next) = c.op(fs::FS_OP_READDIR, dir, cookie, true)?;
                let page = c.wire.page();
                let mut rest = &page[..(len as usize).min(PAGE)];
                while !rest.is_empty() {
                    let (stat, used) = fs::Stat::decode(rest).ok_or_else(|| io("bad directory record"))?;
                    out.push(Child { name: String::from(stat.name), is_dir: stat.kind == fs::FS_KIND_DIR });
                    rest = &rest[used..];
                }
                if len == 0 || next == fs::FS_READDIR_END {
                    return Ok(out);
                }
                cookie = next;
            }
        })
    }

    fn remove_tree(&mut self, path: &str) -> Result<(), FsError> {
        for child in self.children(path)? {
            let full = format!("{path}/{}", child.name);
            if child.is_dir {
                self.remove_tree(&full)?;
            } else {
                self.remove(&full)?;
            }
        }
        self.remove(path)
    }
}

impl<W: FsWire> FsClient<W> {
    pub fn new(wire: W) -> Self {
        Self { conn: RefCell::new(Conn { wire }) }
    }

    pub fn open(&self, path: &str) -> Result<u64, FsError> {
        self.conn.borrow_mut().open(path)
    }

    pub fn close(&self, handle: u64) {
        self.conn.borrow_mut().close(handle);
    }

    /// Reads a file through a handle this session already holds.
    pub fn read_handle(
        &self,
        handle: u64,
        max: usize,
        step: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Vec<u8>, FsError> {
        self.conn.borrow_mut().read_steps(handle, max, step)
    }

    pub fn handle_size(&self, handle: u64) -> Result<u64, FsError> {
        self.conn.borrow_mut().stat(handle).map(|(_, size)| size)
    }

    /// Binds the directory `dir` over the existing directory `at`, in this
    /// session's namespace only.
    pub fn mount(&self, dir: &str, at: &str) -> Result<(), FsError> {
        self.conn.borrow_mut().with_open(dir, |c, h| {
            c.put_names(&[at])?;
            c.op(fs::FS_OP_MOUNT, h, 0, true).map(|_| ())
        })
    }

    /// The wire itself, for the words that move capabilities.
    pub fn with_wire<T>(&self, f: impl FnOnce(&mut W) -> T) -> T {
        f(&mut self.conn.borrow_mut().wire)
    }
}

impl<W: FsWire> PkgFs for FsClient<W> {
    fn mkdir_p(&mut self, path: &str) -> Result<(), FsError> {
        if !path.starts_with('/') {
            return Err(FsError::InvalidPath);
        }
        let conn = self.conn.get_mut();
        let mut cur = String::new();
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            cur.push('/');
            cur.push_str(comp);
            match conn.kind_of(&cur)? {
                Some(true) => {}
                Some(false) => return Err(FsError::NotDir),
                None => {
                    let h = conn.create(&cur, fs::FS_KIND_DIR)?;
                    conn.close(h);
                }
            }
        }
        Ok(())
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        self.conn.borrow_mut().with_open(path, |c, h| c.read_all(h, usize::MAX))
    }

    fn file_size(&self, path: &str) -> Result<u64, FsError> {
        self.conn.borrow_mut().with_open(path, |c, h| c.stat(h).map(|(_, size)| size))
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let conn = self.conn.get_mut();
        if conn.kind_of(path)? == Some(true) {
            return Err(FsError::NotFile);
        }
        conn.clear(path)?;
        let h = conn.create(path, fs::FS_KIND_FILE)?;
        let result = conn.write_all(h, data);
        conn.close(h);
        result
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> Result<(), FsError> {
        let conn = self.conn.get_mut();
        conn.with_open(src, |c, from| {
            if c.stat(from)?.0 || c.kind_of(dst)? == Some(true) {
                return Err(FsError::NotFile);
            }
            c.clear(dst)?;
            let to = c.create(dst, fs::FS_KIND_FILE)?;
            let result = (|| {
                let pair = fs::copy_arg(from, to).ok_or(FsError::InvalidPath)?;
                let mut done = 0;
                loop {
                    match c.op(fs::FS_OP_COPY, pair, done, false)?.0 {
                        0 => return Ok(()),
                        n => done += n,
                    }
                }
            })();
            c.close(to);
            result
        })
    }

    fn remove_file(&mut self, path: &str) -> Result<(), FsError> {
        let conn = self.conn.get_mut();
        match conn.kind_of(path)? {
            Some(false) => conn.remove(path),
            Some(true) => Err(FsError::NotFile),
            None => Err(FsError::NotFound),
        }
    }

    fn remove_dir_all(&mut self, path: &str) -> Result<(), FsError> {
        let conn = self.conn.get_mut();
        match conn.kind_of(path)? {
            Some(true) => conn.remove_tree(path),
            Some(false) => conn.remove(path),
            None => Err(FsError::NotFound),
        }
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        let (from_dir, from_name) = split_parent(from)?;
        let (to_dir, to_name) = split_parent(to)?;
        self.conn.get_mut().with_open(from_dir, |c, old| {
            c.with_open(to_dir, |c, new| {
                c.put_names(&[from_name, to_name])?;
                c.op(fs::FS_OP_RENAME, old, new, true).map(|_| ())
            })
        })
    }

    fn list_dir(&self, path: &str) -> Result<Vec<String>, FsError> {
        let mut names: Vec<String> =
            self.conn.borrow_mut().children(path)?.into_iter().map(|c| c.name).collect();
        names.sort();
        Ok(names)
    }

    fn exists(&self, path: &str) -> bool {
        matches!(self.conn.borrow_mut().kind_of(path), Ok(Some(_)))
    }

    fn is_dir(&self, path: &str) -> bool {
        matches!(self.conn.borrow_mut().kind_of(path), Ok(Some(true)))
    }

    fn fsync(&mut self, path: &str) -> Result<(), FsError> {
        self.conn.get_mut().with_open(path, |c, h| c.op(fs::FS_OP_FSYNC, h, 0, false).map(|_| ()))
    }

    fn xset(&mut self, path: &str, name: &str, data: &[u8]) -> Result<(), FsError> {
        if !npkg_format::fork_fits(name, data.len()) {
            return Err(FsError::ForkTooLarge);
        }
        self.conn.get_mut().with_open(path, |c, h| {
            c.put_names(&[name])?;
            let at = name.len() + 1;
            c.wire.page_mut()[at..at + data.len()].copy_from_slice(data);
            c.op(fs::FS_OP_XSET, h, fs::xattr_offset(0, data.len()), true).map(|_| ())
        })
    }

    fn xget(&self, path: &str, name: &str) -> Result<Vec<u8>, FsError> {
        self.conn.borrow_mut().with_open(path, |c, h| {
            c.put_names(&[name])?;
            let (len, _) = c.op(fs::FS_OP_XGET, h, 0, true)?;
            Ok(c.wire.page().get(..len as usize).ok_or_else(|| io("bad fork length"))?.to_vec())
        })
    }

    fn xlist(&self, path: &str) -> Result<Vec<String>, FsError> {
        self.conn.borrow_mut().with_open(path, |c, h| {
            let (len, _) = c.op(fs::FS_OP_XLIST, h, 0, true)?;
            let names = c.wire.page().get(..len as usize).ok_or_else(|| io("bad fork list"))?;
            let mut out = names
                .split(|b| *b == 0)
                .filter(|n| !n.is_empty())
                .map(|n| core::str::from_utf8(n).map(String::from).map_err(|_| io("bad fork name")))
                .collect::<Result<Vec<_>, _>>()?;
            out.sort();
            Ok(out)
        })
    }

    fn xremove(&mut self, path: &str, name: &str) -> Result<(), FsError> {
        self.conn.get_mut().with_open(path, |c, h| {
            c.put_names(&[name])?;
            c.op(fs::FS_OP_XREMOVE, h, 0, true).map(|_| ())
        })
    }
}
