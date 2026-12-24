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

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use fs::{AttrRow, AttrSet, StatVfs, TimeSet};

use crate::backend::{FsBackend, FsError, Kind, NodeId, NodeStat, WindowFacts};
use crate::sync::Lock;

/// A volume shared by the front and its medium's worker.
pub type BackendCell = Arc<Lock<Box<dyn FsBackend + Send>>>;

pub fn cell(backend: Box<dyn FsBackend + Send>) -> BackendCell {
    Arc::new(Lock::new(backend))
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
        self.0.lock().release(node)
    }
    fn node_gen(&self, node: NodeId) -> Option<u64> {
        self.0.lock().node_gen(node)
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
        self.0.lock().unmount()
    }
    fn unsynced(&self) -> Option<u64> {
        self.0.lock().unsynced()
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
