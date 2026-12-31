//! `FsBackend` over a `hadris_fs` filesystem (FAT12/16/32, exFAT).
//!
//! hadris speaks the FUSE low-level shape: `lookup` pins a node, `forget`
//! drops pins, files are `open`ed before `read`/`write` and `close`
//! publishes their size. The VFS above holds node ids without telling the
//! backend when it stops, except through `release` (the last open handle
//! closed). So the adapter keeps exactly one pin per node id it handed
//! out, drops it in `release`, and bumps the id's generation then: a
//! stale handle to a recycled id reads dead instead of aliasing.
//!
//! Files stay open in hadris between calls; `flush` (fsync, eject)
//! closes them all, publishing sizes, and syncs the volume.
//!
//! FAT keeps no orphan inodes: `remove` of an open file closes it first,
//! and the VFS handle then reads dead rather than the old bytes.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicU64, Ordering};

use fs::{StatVfs, TimeSet};
use hadris_fs::sync::FileSystem;
use hadris_fs::{
    Clock, DateTime, DirCursor, ErrorKind, FileType, Metadata, Name, NodeId as HNode, OpenMode,
    RenameMode, SetAttr,
};

use crate::backend::{FsBackend, FsError, Kind, NodeId, NodeStat};
use crate::contents::Contents;

/// The wall clock FAT stamps times with: the latest `now_ms` a mutation
/// carried (hadris asks a `'static` clock, the VFS hands time per call).
pub struct MutationClock;

#[cfg(not(test))]
static NOW_MS: AtomicU64 = AtomicU64::new(0);

// Host tests run in parallel threads, each its own "server": one shared
// clock word let a neighbour's mutation stamp this test's file (the
// flaky mtime assert, 2026-12-09). Per-thread there. NOTE: once srv-fs
// runs per-volume workers, the target needs the same (a per-lane word).
#[cfg(test)]
extern crate std;
#[cfg(test)]
std::thread_local! {
    static NOW_MS: AtomicU64 = const { AtomicU64::new(0) };
}

fn now_store(ms: u64) {
    #[cfg(not(test))]
    NOW_MS.store(ms, Ordering::Relaxed);
    #[cfg(test)]
    NOW_MS.with(|w| w.store(ms, Ordering::Relaxed));
}

fn now_load() -> u64 {
    #[cfg(not(test))]
    return NOW_MS.load(Ordering::Relaxed);
    #[cfg(test)]
    return NOW_MS.with(|w| w.load(Ordering::Relaxed));
}

impl MutationClock {
    pub fn set(now_ms: u64) {
        now_store(now_ms);
    }
}

impl Clock for MutationClock {
    fn now(&self) -> DateTime {
        let ms = now_load();
        DateTime::new((ms / 1000) as i64, (ms % 1000) as u32 * 1_000_000)
            .unwrap_or_else(|_| DateTime::from_unix_seconds(0).unwrap())
    }
}

pub static CLOCK: MutationClock = MutationClock;

struct Inner<F> {
    fs: F,
    /// Node ids holding the adapter's one pin.
    pinned: BTreeSet<u64>,
    /// Files open in hadris, and whether for writing.
    open: BTreeMap<u64, bool>,
    /// Mutation counters (the qid version) and retirement generations.
    versions: BTreeMap<u64, u64>,
    generations: BTreeMap<u64, u64>,
    contents: Contents,
}

pub struct HadrisBackend<F: FileSystem> {
    inner: RefCell<Inner<F>>,
    read_only: bool,
}

fn error(kind: ErrorKind) -> FsError {
    match kind {
        ErrorKind::NotFound => FsError::NoFile,
        ErrorKind::AlreadyExists => FsError::Exists,
        ErrorKind::NotADirectory => FsError::NotDir,
        ErrorKind::IsADirectory => FsError::NotFile,
        ErrorKind::DirectoryNotEmpty => FsError::DirNotEmpty,
        ErrorKind::NoSpace | ErrorKind::FileTooLarge => FsError::NoSpace,
        ErrorKind::ReadOnly => FsError::ReadOnly,
        ErrorKind::InvalidInput | ErrorKind::NameTooLong => FsError::BadPath,
        ErrorKind::Unsupported | ErrorKind::Symlink => FsError::Unsupported,
        ErrorKind::Busy | ErrorKind::LimitExceeded => FsError::Busy,
        _ => FsError::Io,
    }
}

/// A directory's entry count as clients see it: the VFS's hidden fork
/// home is not one.
fn visible_count(entries: &[hadris_fs::DirEntry]) -> u64 {
    entries.iter().filter(|e| e.name().as_bytes() != crate::server::FORK_DIR.as_bytes()).count() as u64
}

fn node(id: NodeId) -> Result<HNode, FsError> {
    HNode::new(id as u64).ok_or(FsError::NoFile)
}

fn name(text: &str) -> Result<&Name, FsError> {
    if !fs::valid_component(text) {
        return Err(FsError::BadPath);
    }
    Ok(Name::new(text))
}

fn kind_of(file_type: FileType) -> Option<Kind> {
    match file_type {
        FileType::File => Some(Kind::File),
        FileType::Dir => Some(Kind::Dir),
        FileType::Symlink => Some(Kind::Symlink),
        _ => None,
    }
}

fn millis(time: Option<DateTime>) -> u64 {
    time.map_or(0, |t| {
        (t.unix_seconds().max(0) as u64).saturating_mul(1000) + u64::from(t.nanoseconds() / 1_000_000)
    })
}

impl<F: FileSystem> Inner<F> {
    /// Keeps exactly one adapter pin on `id`, which hadris just pinned.
    fn adopt(&mut self, id: HNode) -> NodeId {
        if id == self.fs.root() || !self.pinned.insert(id.get()) {
            if id != self.fs.root() {
                self.fs.forget(id, 1);
            }
        }
        id.get() as NodeId
    }

    fn bump(&mut self, id: u64) {
        *self.versions.entry(id).or_insert(0) += 1;
    }

    fn known(&self, id: u64) -> bool {
        id == self.fs.root().get() || self.pinned.contains(&id)
    }

    fn row(&mut self, id: u64, meta: &Metadata) -> Option<NodeStat> {
        Some(NodeStat {
            kind: kind_of(meta.file_type())?,
            version: self.versions.get(&id).copied().unwrap_or(0),
            ident: [0; fs::FS_IDENT_SIZE],
            size: meta.len(),
            mtime_ms: millis(meta.modified()),
        })
    }

    fn entries(&mut self, dir: HNode) -> Result<Vec<hadris_fs::DirEntry>, FsError> {
        let mut out = Vec::new();
        let mut cursor = DirCursor::START;
        while let Some(entry) = self.fs.readdir(dir, cursor).map_err(|e| error(e.kind()))? {
            cursor = entry.next_cursor();
            if !matches!(entry.name().as_bytes(), b"." | b"..") {
                out.push(entry);
            }
        }
        Ok(out)
    }

    fn ensure_open(&mut self, id: HNode, write: bool) -> Result<(), FsError> {
        match self.open.get(&id.get()) {
            Some(&open_write) if open_write || !write => return Ok(()),
            Some(_) => {
                self.fs.close(id).map_err(|e| error(e.kind()))?;
                self.open.remove(&id.get());
            }
            None => {}
        }
        let mode = if write { OpenMode::Write } else { OpenMode::Read };
        self.fs.open(id, mode).map_err(|e| error(e.kind()))?;
        self.open.insert(id.get(), write);
        Ok(())
    }

    fn close(&mut self, id: u64) -> Result<(), FsError> {
        if self.open.remove(&id).is_some() {
            self.fs.close(node(id as NodeId)?).map_err(|e| error(e.kind()))?;
        }
        Ok(())
    }

    fn retire(&mut self, id: u64) {
        let _ = self.close(id);
        if self.pinned.remove(&id) {
            if let Some(n) = HNode::new(id) {
                self.fs.forget(n, 1);
            }
            *self.generations.entry(id).or_insert(0) += 1;
            self.versions.remove(&id);
        }
        // The number may be another file's from now on.
        self.contents.changed(id as NodeId);
    }
}

impl<F: FileSystem> HadrisBackend<F> {
    pub fn new(fs: F) -> Self {
        let read_only = !fs.capabilities().writable();
        Self {
            inner: RefCell::new(Inner {
                fs,
                pinned: BTreeSet::new(),
                open: BTreeMap::new(),
                versions: BTreeMap::new(),
                generations: BTreeMap::new(),
                contents: Contents::new(),
            }),
            read_only,
        }
    }

    fn writable(&self, now_ms: u64) -> Result<core::cell::RefMut<'_, Inner<F>>, FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        MutationClock::set(now_ms);
        Ok(self.inner.borrow_mut())
    }
}

impl<F: FileSystem> FsBackend for HadrisBackend<F> {
    fn root(&self) -> NodeId {
        self.inner.borrow().fs.root().get() as NodeId
    }

    fn lookup(&self, dir: NodeId, text: &str) -> Result<NodeId, FsError> {
        let mut inner = self.inner.borrow_mut();
        let id = inner.fs.lookup(node(dir)?, name(text)?).map_err(|e| error(e.kind()))?;
        Ok(inner.adopt(id))
    }

    fn stat(&self, id: NodeId) -> Option<NodeStat> {
        let mut inner = self.inner.borrow_mut();
        if !inner.known(id as u64) {
            return None;
        }
        let n = node(id).ok()?;
        let meta = inner.fs.stat(n).ok()?;
        let mut row = inner.row(id as u64, &meta)?;
        if row.kind == Kind::Dir {
            row.size = visible_count(&inner.entries(n).ok()?);
        }
        Some(row)
    }

    fn node_gen(&self, id: NodeId) -> Option<u64> {
        let inner = self.inner.borrow();
        inner.known(id as u64).then(|| inner.generations.get(&(id as u64)).copied().unwrap_or(0))
    }

    fn content(&mut self, id: NodeId) -> Option<u64> {
        let inner = self.inner.get_mut();
        inner.known(id as u64).then(|| inner.contents.of(id))
    }

    fn readdir(&self, dir: NodeId) -> Result<Vec<(String, NodeStat)>, FsError> {
        let mut inner = self.inner.borrow_mut();
        let entries = inner.entries(node(dir)?)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let id = entry.node().get();
            let meta = if entry.has_complete_metadata() {
                *entry.metadata()
            } else {
                inner.fs.stat(entry.node()).map_err(|e| error(e.kind()))?
            };
            if let Some(mut row) = inner.row(id, &meta) {
                if row.kind == Kind::Dir {
                    // The entry count the VFS used to fetch per subdir
                    // with a parent re-scan (2026-12-09); unreadable
                    // reads as empty, as before.
                    row.size = inner.entries(entry.node()).map_or(0, |e| visible_count(&e));
                }
                out.push((String::from_utf8_lossy(entry.name().as_bytes()).into_owned(), row));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn read(&self, id: NodeId, off: u64, out: &mut [u8]) -> Result<u32, FsError> {
        let mut inner = self.inner.borrow_mut();
        let n = node(id)?;
        inner.ensure_open(n, false)?;
        let mut done = 0;
        while done < out.len() {
            let got = inner.fs.read(n, off + done as u64, &mut out[done..]).map_err(|e| error(e.kind()))?;
            if got == 0 {
                break;
            }
            done += got;
        }
        Ok(done as u32)
    }

    fn write(&mut self, id: NodeId, off: u64, data: &[u8], now_ms: u64) -> Result<u32, FsError> {
        let mut inner = self.writable(now_ms)?;
        let n = node(id)?;
        inner.ensure_open(n, true)?;
        // First: a write that fails half way has changed the file too.
        inner.contents.changed(id);
        inner.bump(id as u64);
        let mut done = 0;
        while done < data.len() {
            let put = inner.fs.write(n, off + done as u64, &data[done..]).map_err(|e| error(e.kind()))?;
            if put == 0 {
                return Err(FsError::NoSpace);
            }
            done += put;
        }
        Ok(done as u32)
    }

    fn create(&mut self, dir: NodeId, text: &str, kind: Kind, _owner: &str, now_ms: u64) -> Result<NodeId, FsError> {
        let mut inner = self.writable(now_ms)?;
        let (d, n) = (node(dir)?, name(text)?);
        let attrs = SetAttr::new();
        let id = match kind {
            Kind::File => inner.fs.create(d, n, &attrs),
            Kind::Dir => inner.fs.mkdir(d, n, &attrs),
            Kind::Symlink => return Err(FsError::Unsupported),
        }
        .map_err(|e| error(e.kind()))?;
        inner.bump(dir as u64);
        Ok(inner.adopt(id))
    }

    fn remove(&mut self, dir: NodeId, text: &str, now_ms: u64) -> Result<NodeId, FsError> {
        let mut inner = self.writable(now_ms)?;
        let (d, n) = (node(dir)?, name(text)?);
        let id = inner.fs.lookup(d, n).map_err(|e| error(e.kind()))?;
        let id = inner.adopt(id);
        let is_dir = inner.fs.stat(node(id)?).map_err(|e| error(e.kind()))?.file_type().is_dir();
        inner.close(id as u64)?;
        if is_dir { inner.fs.rmdir(d, n) } else { inner.fs.unlink(d, n) }.map_err(|e| error(e.kind()))?;
        inner.retire(id as u64);
        inner.bump(dir as u64);
        Ok(id)
    }

    fn release(&mut self, id: NodeId) {
        self.inner.borrow_mut().retire(id as u64);
    }

    fn truncate(&mut self, id: NodeId, new_size: u64, now_ms: u64) -> Result<(), FsError> {
        let mut inner = self.writable(now_ms)?;
        let n = node(id)?;
        inner.ensure_open(n, true)?;
        inner.contents.changed(id);
        inner.bump(id as u64);
        inner.fs.truncate(n, new_size).map_err(|e| error(e.kind()))?;
        Ok(())
    }

    fn rename(&mut self, old_dir: NodeId, old: &str, new_dir: NodeId, new: &str, now_ms: u64) -> Result<NodeId, FsError> {
        let mut inner = self.writable(now_ms)?;
        let (from, to) = (node(old_dir)?, node(new_dir)?);
        let id = inner.fs.lookup(from, name(old)?).map_err(|e| error(e.kind()))?;
        let id = inner.adopt(id);
        if let Ok(target) = inner.fs.lookup(to, name(new)?) {
            let target = inner.adopt(target);
            if target != id {
                inner.close(target as u64)?;
                inner.contents.changed(target);
            }
        }
        inner.close(id as u64)?;
        inner.fs.rename(from, name(old)?, to, name(new)?, RenameMode::Replace).map_err(|e| error(e.kind()))?;
        inner.bump(old_dir as u64);
        inner.bump(new_dir as u64);
        Ok(id)
    }

    fn statvfs(&self) -> Result<StatVfs, FsError> {
        let stats = self.inner.borrow_mut().fs.statfs().map_err(|e| error(e.kind()))?;
        Ok(StatVfs {
            block_size: u64::from(stats.block_size()),
            blocks_total: stats.total_blocks(),
            blocks_free: stats.free_blocks(),
            nodes_total: stats.file_count().unwrap_or(0),
            nodes_free: 0,
        })
    }

    fn flush(&mut self) -> Result<(), FsError> {
        let mut inner = self.inner.borrow_mut();
        let open: Vec<u64> = inner.open.keys().copied().collect();
        for id in open {
            inner.close(id)?;
        }
        inner.fs.sync().map_err(|e| error(e.kind()))
    }

    fn attr_row(&self, id: NodeId) -> Option<fs::AttrRow> {
        let st = self.stat(id)?;
        let (kind_bits, perms) = match st.kind {
            Kind::Dir => (0x4000, 0o755),
            Kind::Symlink => (0xA000, 0o777),
            Kind::File => (0x8000, 0o755),
        };
        let perms = if self.read_only { perms & 0o555 } else { perms };
        let (sec, ms) = (st.mtime_ms / 1000, st.mtime_ms % 1000);
        Some(fs::AttrRow {
            mode: kind_bits | perms,
            uid: 0,
            gid: 0,
            nlink: if st.kind == Kind::Dir { 2 } else { 1 },
            atime_sec: sec,
            atime_nsec: ms * 1_000_000,
            mtime_sec: sec,
            mtime_nsec: ms * 1_000_000,
            ctime_sec: sec,
            ctime_nsec: ms * 1_000_000,
            size: st.size,
            ino: id as u64,
        })
    }

    fn set_times(&mut self, id: NodeId, times: &TimeSet, now_ms: u64) -> Result<(), FsError> {
        let mut inner = self.writable(now_ms)?;
        let at = |sec: u64, nsec: u64| DateTime::new(sec as i64, nsec as u32).map_err(|_| FsError::BadPath);
        let attrs = SetAttr::new()
            .with_accessed(at(times.atime_sec, times.atime_nsec)?)
            .with_modified(at(times.mtime_sec, times.mtime_nsec)?);
        inner.fs.setattr(node(id)?, &attrs).map_err(|e| error(e.kind()))?;
        inner.bump(id as u64);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::{MemDisk, Slice, shared};
    use hadris_fat::sync::{FatFs, format};
    use hadris_fat::FatOptions;
    use hadris_fs::MountOptions;

    fn fat() -> HadrisBackend<FatFs<Slice>> {
        let mut slice = Slice::whole(shared(MemDisk::new(16 * 2048, 512)), false);
        format(&mut slice, &FatOptions::new()).unwrap();
        let fs = FatFs::mount(slice, MountOptions::new().with_clock(&CLOCK)).ok().unwrap();
        HadrisBackend::new(fs)
    }

    #[test]
    fn fat_files_round_trip_through_the_backend_seam() {
        const T: u64 = 1_700_000_000_000; // FAT dates start in 1980.
        let mut b = fat();
        let root = b.root();
        let docs = b.create(root, "docs", Kind::Dir, "", 1_000).unwrap();
        let file = b.create(docs, "Readme.txt", Kind::File, "", 2_000).unwrap();
        assert_eq!(b.write(file, 0, b"hello fat", 3_000).unwrap(), 9);
        assert_eq!(b.write(file, 6, b"FAT!", T + 3_000).unwrap(), 4);
        let mut buf = [0; 32];
        assert_eq!(b.read(file, 0, &mut buf).unwrap(), 10);
        assert_eq!(&buf[..10], b"hello FAT!");
        b.flush().unwrap();

        assert_eq!(b.lookup(docs, "Readme.txt").unwrap(), file);
        let st = b.stat(file).unwrap();
        assert_eq!((st.kind, st.size), (Kind::File, 10));
        assert!((T + 1_000..=T + 3_000).contains(&st.mtime_ms), "{}", st.mtime_ms); // two-second FAT mtimes
        assert_eq!(b.stat(docs).unwrap().size, 1);
        let rows = b.readdir(root).unwrap();
        assert_eq!(rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(), ["docs"]);
        assert_eq!(b.create(docs, "Readme.txt", Kind::File, "", 0), Err(FsError::Exists));

        b.truncate(file, 5, 5_000).unwrap();
        assert_eq!(b.stat(file).unwrap().size, 5);
        let moved = b.rename(docs, "Readme.txt", root, "moved.txt", 6_000).unwrap();
        assert_eq!(b.lookup(root, "moved.txt").unwrap(), moved);
        assert_eq!(b.lookup(docs, "Readme.txt"), Err(FsError::NoFile));
        assert_eq!(b.remove(root, "docs", 7_000).unwrap(), docs);
        assert_eq!(b.node_gen(docs), None);
        b.remove(root, "moved.txt", 8_000).unwrap();
        assert!(b.readdir(root).unwrap().is_empty());
    }

    #[test]
    fn a_non_empty_directory_refuses_removal() {
        let mut b = fat();
        let root = b.root();
        let dir = b.create(root, "d", Kind::Dir, "", 0).unwrap();
        b.create(dir, "f", Kind::File, "", 0).unwrap();
        assert_eq!(b.remove(root, "d", 0), Err(FsError::DirNotEmpty));
        assert_eq!(b.lookup(root, "d").unwrap(), dir);
    }
}
