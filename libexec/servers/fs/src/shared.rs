//! A backend reachable from more than one thread.
//!
//! A medium's volume is served by two threads: the front (the VFS:
//! lookups, metadata, everything that touches sessions and handles) and
//! the medium's worker (the data plane: reads and writes into memory
//! the front mapped, `serve::Lanes`). The volume sits in one
//! [`Lock`]; the VFS holds a [`SharedBackend`], which takes the lock for
//! each trait call, and the worker holds a clone of the same
//! [`BackendCell`]. No call holds the lock across another, so the VFS
//! code above the seam stays as it was.
//!
//! A third thread makes the changes durable. The disk's flush takes as long
//! as it takes, so [`Engine::fence`] waits for it with the volume's lock
//! free: what is in memory is read and changed meanwhile. What needs the
//! disk waits too, but outside the lock ([`Engine::read_now`],
//! [`Engine::lock_idle`]). One rule keeps it so: the flush is announced
//! before the volume's lock is let go, so whoever gets the volume sees it.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use fs::{AttrRow, AttrSet, StatVfs, TimeSet};

use crate::backend::{Fence, FsBackend, FsError, Gone, Kind, NodeId, NodeStat, State, WindowFacts};
use crate::disk::Slice;
use crate::sync::{Guard, Lock};

type Backend = Box<dyn FsBackend + Send>;

/// A volume shared by the front and its medium's threads.
pub struct Engine {
    backend: Lock<Backend>,
    /// The slice under a medium's volume.
    disk: Option<Slice>,
    /// Its fence goes in steps ([`FsBackend::tend`]).
    stepped: bool,
    /// Unmounted: what the disk holds now is not this volume's to touch.
    closed: AtomicBool,
}

pub type BackendCell = Arc<Engine>;

pub fn cell(backend: Backend) -> BackendCell {
    engine(backend, None, false)
}

/// The volume on `disk`, which it may share with others.
pub fn cell_on(mut backend: Backend, disk: Slice) -> BackendCell {
    let stepped = backend.tend();
    engine(backend, Some(disk), stepped)
}

fn engine(backend: Backend, disk: Option<Slice>, stepped: bool) -> BackendCell {
    Arc::new(Engine { backend: Lock::new(backend), disk, stepped, closed: AtomicBool::new(false) })
}

impl Engine {
    pub fn lock(&self) -> Guard<'_, Backend> {
        self.patient(self.backend.lock())
    }

    pub fn try_lock(&self) -> Option<Guard<'_, Backend>> {
        Some(self.patient(self.backend.try_lock()?))
    }

    fn patient<'a>(&self, guard: Guard<'a, Backend>) -> Guard<'a, Backend> {
        if let Some(disk) = &self.disk {
            disk.haste().set(false);
        }
        guard
    }

    /// The disk is flushing, for this volume or for another one on it.
    pub fn flushing(&self) -> bool {
        self.disk.as_ref().is_some_and(|slice| slice.disk().flushing())
    }

    /// The lock, for a call that will need the disk. `None`: it is
    /// flushing, try again.
    pub fn lock_idle(&self) -> Option<Guard<'_, Backend>> {
        let guard = self.patient(self.backend.lock_unless(&|| self.flushing())?);
        (!self.flushing()).then_some(guard)
    }

    /// Its writes flush the disk themselves and hold the volume meanwhile:
    /// the FAT engines order what they write so that a power cut leaves the
    /// volume sound.
    pub fn writes_flush(&self) -> bool {
        self.disk.is_some() && !self.stepped
    }

    /// The slice of a volume whose fence goes in steps.
    fn steps(&self) -> Option<&Slice> {
        self.disk.as_ref().filter(|_| self.stepped)
    }

    /// A read that does not wait for a flush: `None` — it would have to.
    pub fn read_now(&self, node: NodeId, off: u64, out: &mut [u8]) -> Option<Result<u32, FsError>> {
        let Some(disk) = self.steps() else { return Some(self.lock_idle()?.read(node, off, out)) };
        let engine = self.lock();
        disk.haste().set(true);
        let read = engine.read(node, off, out);
        disk.haste().set(false);
        (!disk.haste().refused()).then_some(read)
    }

    /// Makes what was written before this call durable. `Ok(false)`: not
    /// now, a group of changes is open.
    pub fn fence(&self) -> Result<bool, FsError> {
        self.courtesy();
        let mut engine = self.lock();
        if self.closed.load(Ordering::Relaxed) {
            return Ok(true);
        }
        let Some(slice) = self.steps() else { return engine.flush().map(|()| true) };
        let mut fence = engine.fence()?;
        loop {
            let step = match fence {
                Fence::Done => return Ok(true),
                Fence::Later => return Ok(false),
                Fence::Flush(step) => step,
            };
            let flushed = slice.disk().flush(|| drop(engine)).map_err(|_| FsError::Io);
            engine = self.lock();
            fence = engine.fence_passed(step, flushed)?;
        }
    }

    /// A piece of [`FsBackend::tidy`]; `None`: the disk is flushing.
    pub fn tidy(&self) -> Option<Result<(), FsError>> {
        let mut engine = self.lock_idle()?;
        if self.closed.load(Ordering::Relaxed) {
            return Some(Ok(()));
        }
        Some(engine.tidy())
    }

    /// See [`Disk::courtesy`](crate::disk::Disk::courtesy): for a call that
    /// will flush, before it locks the volume.
    pub fn courtesy(&self) {
        if let Some(slice) = &self.disk {
            slice.disk().courtesy();
        }
    }

    /// A job starts or stops waiting for a flush to end.
    pub fn wait(&self, waits: bool) {
        if let Some(slice) = &self.disk {
            slice.disk().wait(waits);
        }
    }
}

/// The VFS's face of a [`BackendCell`]: every call locks, forwards and
/// unlocks.
pub struct SharedBackend(pub BackendCell);

impl FsBackend for SharedBackend {
    fn root(&self) -> NodeId {
        self.0.lock().root()
    }
    fn window(&self, node: NodeId) -> Option<WindowFacts> {
        self.0.lock().window(node)
    }
    fn lookup(&self, dir: NodeId, name: &str) -> Result<NodeId, FsError> {
        self.0.lock().lookup(dir, name)
    }
    fn stat(&self, node: NodeId) -> Option<NodeStat> {
        self.0.lock().stat(node)
    }
    fn stat_brief(&self, node: NodeId) -> Option<NodeStat> {
        self.0.lock().stat_brief(node)
    }
    fn readdir(&self, dir: NodeId) -> Result<Vec<(String, NodeStat)>, FsError> {
        self.0.lock().readdir(dir)
    }
    fn read(&self, node: NodeId, off: u64, out: &mut [u8]) -> Result<u32, FsError> {
        self.0.lock().read(node, off, out)
    }
    fn write(&mut self, node: NodeId, off: u64, data: &[u8], now_ms: u64) -> Result<u32, FsError> {
        self.0.lock().write(node, off, data, now_ms)
    }
    fn create(&mut self, dir: NodeId, name: &str, kind: Kind, owner: &str, now_ms: u64) -> Result<NodeId, FsError> {
        self.0.lock().create(dir, name, kind, owner, now_ms)
    }
    fn create_symlink(
        &mut self,
        dir: NodeId,
        name: &str,
        target: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError> {
        self.0.lock().create_symlink(dir, name, target, owner, now_ms)
    }
    fn remove(&mut self, dir: NodeId, name: &str, now_ms: u64) -> Result<NodeId, FsError> {
        self.0.lock().remove(dir, name, now_ms)
    }
    fn release(&mut self, node: NodeId) {
        // No reason to wait for a flush ([`FsBackend::tend`]).
        let engine = if self.0.stepped { self.0.lock_idle() } else { Some(self.0.lock()) };
        match engine {
            Some(mut engine) => engine.release(node),
            None => self.0.lock().closed(node),
        }
    }
    fn closed(&mut self, node: NodeId) {
        self.0.lock().closed(node)
    }
    fn node_gen(&self, node: NodeId) -> Option<u64> {
        self.0.lock().node_gen(node)
    }
    fn content(&mut self, node: NodeId) -> Option<u64> {
        self.0.lock().content(node)
    }
    fn validate(&self, node: NodeId, generation: u64) -> bool {
        self.0.lock().validate(node, generation)
    }
    fn truncate(&mut self, node: NodeId, new_size: u64, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().truncate(node, new_size, now_ms)
    }
    fn rename(
        &mut self,
        old_dir: NodeId,
        old_name: &str,
        new_dir: NodeId,
        new_name: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError> {
        self.0.lock().rename(old_dir, old_name, new_dir, new_name, now_ms)
    }
    fn link(&mut self, dir: NodeId, name: &str, target: NodeId, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().link(dir, name, target, now_ms)
    }
    fn linked(&self, node: NodeId) -> bool {
        self.0.lock().linked(node)
    }
    fn statvfs(&self) -> Result<StatVfs, FsError> {
        self.0.lock().statvfs()
    }
    fn flush(&mut self) -> Result<(), FsError> {
        self.0.lock().flush()
    }
    fn unmount(&mut self) -> Result<(), FsError> {
        let mut engine = self.0.lock();
        engine.unmount()?;
        self.0.closed.store(true, Ordering::Relaxed);
        Ok(())
    }
    fn unsynced(&self) -> Option<u64> {
        self.0.lock().unsynced()
    }
    fn lost(&mut self, node: NodeId) -> Result<(), FsError> {
        self.0.lock().lost(node)
    }
    fn losses(&self) -> u64 {
        self.0.lock().losses()
    }
    fn tidy_due(&mut self, now_ms: Option<u64>) -> Option<u64> {
        self.0.lock().tidy_due(now_ms)
    }
    fn tidy(&mut self) -> Result<(), FsError> {
        self.0.lock().tidy()
    }
    fn unkept(&self) -> u64 {
        self.0.lock().unkept()
    }
    fn group_begin(&mut self) -> Result<bool, FsError> {
        self.0.lock().group_begin()
    }
    fn group_commit(&mut self) -> Result<(), FsError> {
        self.0.lock().group_commit()
    }
    fn group_abort(&mut self) {
        self.0.lock().group_abort()
    }
    fn writable(&self, node: NodeId) -> bool {
        self.0.lock().writable(node)
    }
    fn attr_row(&self, node: NodeId) -> Option<AttrRow> {
        self.0.lock().attr_row(node)
    }
    fn setattr(&mut self, node: NodeId, set: &AttrSet, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().setattr(node, set, now_ms)
    }
    fn set_times(&mut self, node: NodeId, times: &TimeSet, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().set_times(node, times, now_ms)
    }
    fn native_forks(&self) -> bool {
        self.0.lock().native_forks()
    }
    fn carries_forks(&self) -> bool {
        self.0.lock().carries_forks()
    }
    fn xattr_get(&self, node: NodeId, name: &str) -> Result<Vec<u8>, FsError> {
        self.0.lock().xattr_get(node, name)
    }
    fn xattr_set(&mut self, node: NodeId, name: &str, value: &[u8], flags: u64, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().xattr_set(node, name, value, flags, now_ms)
    }
    fn xattr_list(&self, node: NodeId) -> Result<Vec<String>, FsError> {
        self.0.lock().xattr_list(node)
    }
    fn xattr_remove(&mut self, node: NodeId, name: &str, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().xattr_remove(node, name, now_ms)
    }
    fn view(&mut self, node: NodeId, named: &str) -> Result<NodeId, FsError> {
        self.0.lock().view(node, named)
    }
    fn states(&self, node: NodeId) -> Result<Vec<State>, FsError> {
        self.0.lock().states(node)
    }
    fn keep(&mut self, node: NodeId, label: &str, now_ms: u64) -> Result<u32, FsError> {
        self.0.lock().keep(node, label, now_ms)
    }
    fn unkeep(&mut self, node: NodeId, no: u32, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().unkeep(node, no, now_ms)
    }
    fn drop_state(&mut self, node: NodeId, no: u32, now_ms: u64) -> Result<u64, FsError> {
        self.0.lock().drop_state(node, no, now_ms)
    }
    fn trash(&self, dir: NodeId) -> Result<Vec<Gone>, FsError> {
        self.0.lock().trash(dir)
    }
    fn restore(&mut self, dir: NodeId, id: u64, to: NodeId, name: &str, now_ms: u64) -> Result<NodeId, FsError> {
        self.0.lock().restore(dir, id, to, name, now_ms)
    }
    fn purge(&mut self, dir: NodeId, id: u64, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().purge(dir, id, now_ms)
    }
    fn history(&self, node: NodeId) -> Result<(Option<bool>, bool), FsError> {
        self.0.lock().history(node)
    }
    fn set_history(&mut self, node: NodeId, rule: Option<bool>, now_ms: u64) -> Result<(), FsError> {
        self.0.lock().set_history(node, rule, now_ms)
    }
    fn remove_tree(&mut self, dir: NodeId, name: &str, now_ms: u64) -> Result<NodeId, FsError> {
        self.0.lock().remove_tree(dir, name, now_ms)
    }
    fn forks_under(&self, top: u64, fork: &str) -> Result<Vec<Vec<u8>>, FsError> {
        self.0.lock().forks_under(top, fork)
    }
    fn is_under(&self, node: NodeId, top: NodeId) -> bool {
        self.0.lock().is_under(node, top)
    }
    fn search(
        &self,
        query: &str,
        names_only: bool,
        root: &str,
        cursor: &mut usize,
        limit: usize,
    ) -> Result<(Vec<crate::backend::SearchHit>, u64), FsError> {
        self.0.lock().search(query, names_only, root, cursor, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every trait method must forward: a default left in place would
    /// answer for the wrapped backend (a read-only `rename`, no forks).
    #[test]
    fn the_wrapper_forwards_what_defaults_would_hide() {
        let ram = crate::ramfs::RamFs::new();
        let native = ram.native_forks();
        let mut shared = SharedBackend(cell(Box::new(ram)));
        assert_eq!(shared.native_forks(), native);
        let root = shared.root();
        let a = shared.create(root, "a", Kind::File, "t", 1).unwrap();
        assert_eq!(shared.write(a, 0, b"xyz", 2).unwrap(), 3);
        shared.rename(root, "a", root, "b", 3).unwrap();
        assert!(shared.lookup(root, "b").is_ok());
        shared.truncate(a, 1, 4).unwrap();
        assert_eq!(shared.stat(a).unwrap().size, 1);
        // v10: SEARCH forwards too — and the wrapper must not paper
        // over the default (a backing without an index answers the
        // honest word, not the wrapper's own guess).
        assert_eq!(shared.search("anything", false, "", &mut 0, 8), Err(FsError::Unsupported));
    }
}
