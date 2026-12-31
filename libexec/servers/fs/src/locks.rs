//! Advisory byte-range locks (FS v12, POSIX `fcntl` record locks).
//!
//! The table is keyed by node `(backend, node)`, never by path or
//! handle: every session numbers its handles itself, one file is seen
//! through many bindings, a path changes under RENAME. The owner is the
//! session's brand (a POSIX process: its threads share the session, a
//! `fork` child has a session of its own and so no locks), or one open
//! handle of a session (v15, Rust's `File::lock`): that one ends with
//! the handle, and two handles of one program do exclude each other.
//!
//! The rules are POSIX's: an owner's own locks never conflict with
//! each other — a new range replaces what the owner held under it
//! (splitting the rest, merging touching ranges of one kind); two
//! owners conflict when their ranges overlap and either is exclusive.
//! Entries are bounded per owner and in all, so no session can grow
//! the server's heap by locking byte after byte.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::backend::NodeId;

/// The entries one owner may hold.
pub const LOCKS_PER_OWNER: usize = 256;
/// The entries the server holds in all.
pub const LOCKS_MAX: usize = 4096;

/// Who holds a lock: a session, or one open handle of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub brand: u64,
    pub handle: Option<u64>,
}

/// The session itself.
impl From<u64> for Owner {
    fn from(brand: u64) -> Self {
        Owner { brand, handle: None }
    }
}

/// One held range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    pub owner: Owner,
    pub start: u64,
    /// Inclusive; `u64::MAX` — to the end of any size.
    pub end: u64,
    pub exclusive: bool,
    /// The owner's process id (GET's `l_pid`).
    pub pid: u64,
}

impl Lock {
    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start <= end && start <= self.end
    }
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockRefusal {
    /// Another owner's lock is in the way (POSIX `EAGAIN`).
    Conflict,
    /// The owner's share or the whole table is full (POSIX `ENOLCK`).
    Full,
}

pub type NodeKey = (usize, NodeId);

#[derive(Default)]
pub struct LockTable {
    nodes: BTreeMap<NodeKey, Vec<Lock>>,
    count: usize,
}

impl LockTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// All entries held now.
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The entries session `brand` holds on every node, its handles' too.
    pub fn held_by(&self, brand: u64) -> usize {
        self.nodes.values().flatten().filter(|l| l.owner.brand == brand).count()
    }

    /// The first other owner's lock that refuses `[start, end]` taken
    /// as `exclusive` (shared ranges refuse only exclusive ones).
    pub fn conflict(
        &self,
        key: NodeKey,
        owner: impl Into<Owner>,
        start: u64,
        end: u64,
        exclusive: bool,
    ) -> Option<Lock> {
        let owner = owner.into();
        self.nodes
            .get(&key)?
            .iter()
            .find(|l| l.owner != owner && l.overlaps(start, end) && (l.exclusive || exclusive))
            .copied()
    }

    /// Takes (`Some(exclusive)`) or drops (`None`) `[start, end]` for
    /// `owner`. All or nothing.
    pub fn set(
        &mut self,
        key: NodeKey,
        owner: impl Into<Owner>,
        pid: u64,
        start: u64,
        end: u64,
        kind: Option<bool>,
    ) -> Result<(), LockRefusal> {
        let owner = owner.into();
        if let Some(exclusive) = kind {
            if self.conflict(key, owner, start, end, exclusive).is_some() {
                return Err(LockRefusal::Conflict);
            }
        }
        let list = self.nodes.get(&key).map(Vec::as_slice).unwrap_or(&[]);
        let mut mine: Vec<Lock> = Vec::new();
        let mut before = 0;
        for l in list.iter().filter(|l| l.owner == owner) {
            before += 1;
            if !l.overlaps(start, end) {
                mine.push(*l);
                continue;
            }
            if l.start < start {
                mine.push(Lock { end: start - 1, ..*l });
            }
            if l.end > end {
                mine.push(Lock { start: end + 1, ..*l });
            }
        }
        if let Some(exclusive) = kind {
            mine.push(Lock { owner, start, end, exclusive, pid });
        }
        mine.sort_by_key(|l| l.start);
        let mut merged: Vec<Lock> = Vec::with_capacity(mine.len());
        for l in mine {
            match merged.last_mut() {
                Some(m) if m.exclusive == l.exclusive && m.end != u64::MAX && m.end + 1 >= l.start => {
                    m.end = m.end.max(l.end);
                    m.pid = pid;
                }
                _ => merged.push(l),
            }
        }
        let after = merged.len();
        if after > before {
            let grow = after - before;
            if self.held_by(owner.brand) + grow > LOCKS_PER_OWNER || self.count + grow > LOCKS_MAX {
                return Err(LockRefusal::Full);
            }
        }
        let list = self.nodes.entry(key).or_default();
        list.retain(|l| l.owner != owner);
        list.extend(merged);
        if list.is_empty() {
            self.nodes.remove(&key);
        }
        self.count = self.count + after - before;
        Ok(())
    }

    /// Drops every lock `owner` holds on the node.
    pub fn unlock_all(&mut self, key: NodeKey, owner: impl Into<Owner>) {
        let owner = owner.into();
        self.retain(|k, l| k != key || l.owner != owner);
    }

    /// Drops what this one handle holds (it closed).
    pub fn drop_handle(&mut self, brand: u64, handle: u64) {
        if self.count != 0 {
            self.retain(|_, l| l.owner != Owner { brand, handle: Some(handle) });
        }
    }

    /// Drops every lock of the session's and of its handles (it ended).
    pub fn drop_session(&mut self, brand: u64) {
        self.retain(|_, l| l.owner.brand != brand);
    }

    /// Drops the node's locks (its last open reference went: a node
    /// number the backend reuses never inherits a stale lock).
    pub fn drop_node(&mut self, key: NodeKey) {
        if let Some(list) = self.nodes.remove(&key) {
            self.count -= list.len();
        }
    }

    /// Drops every lock on a backend that left.
    pub fn drop_backend(&mut self, backend: usize) {
        self.retain(|k, _| k.0 != backend);
    }

    /// `from`'s locks on the nodes `keep` names become `to`'s (an
    /// `execve`'s new session). Those of its handles stay theirs.
    pub fn move_owner(&mut self, from: u64, to: u64, keep: impl Fn(NodeKey) -> bool) {
        for (&key, list) in self.nodes.iter_mut() {
            if !keep(key) {
                continue;
            }
            for l in list.iter_mut().filter(|l| l.owner == from.into()) {
                l.owner = to.into();
            }
        }
    }

    fn retain(&mut self, mut keep: impl FnMut(NodeKey, &Lock) -> bool) {
        let mut count = 0;
        self.nodes.retain(|&k, list| {
            list.retain(|l| keep(k, l));
            count += list.len();
            !list.is_empty()
        });
        self.count = count;
    }

    /// The node's locks (tests).
    pub fn on(&self, key: NodeKey) -> &[Lock] {
        self.nodes.get(&key).map(Vec::as_slice).unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: NodeKey = (0, 7);
    const ALL: u64 = u64::MAX;

    fn ranges(t: &LockTable, owner: u64) -> Vec<(u64, u64, bool)> {
        let mut v: Vec<_> = t.on(N).iter().filter(|l| l.owner == owner.into()).map(|l| (l.start, l.end, l.exclusive)).collect();
        v.sort();
        v
    }

    #[test]
    fn own_ranges_split_merge_and_change_kind() {
        let mut t = LockTable::new();
        t.set(N, 1, 10, 0, 99, Some(true)).unwrap();
        // A hole in the middle splits it.
        t.set(N, 1, 10, 40, 49, None).unwrap();
        assert_eq!(ranges(&t, 1), [(0, 39, true), (50, 99, true)]);
        // The hole filled with a shared range: three pieces, two kinds.
        t.set(N, 1, 10, 40, 49, Some(false)).unwrap();
        assert_eq!(ranges(&t, 1), [(0, 39, true), (40, 49, false), (50, 99, true)]);
        // Exclusive again over the lot: one range.
        t.set(N, 1, 10, 30, 60, Some(true)).unwrap();
        assert_eq!(ranges(&t, 1), [(0, 99, true)]);
        // Touching ranges merge, to the end of any size too.
        t.set(N, 1, 10, 100, ALL, Some(true)).unwrap();
        assert_eq!(ranges(&t, 1), [(0, ALL, true)]);
        assert_eq!(t.len(), 1);
        t.set(N, 1, 10, 0, ALL, None).unwrap();
        assert!(t.is_empty() && t.on(N).is_empty());
    }

    #[test]
    fn two_owners_conflict_only_with_an_exclusive_side() {
        let mut t = LockTable::new();
        t.set(N, 1, 10, 0, 9, Some(false)).unwrap();
        t.set(N, 2, 20, 5, 14, Some(false)).unwrap();
        assert_eq!(t.set(N, 2, 20, 0, 0, Some(true)), Err(LockRefusal::Conflict));
        assert_eq!(t.conflict(N, 2, 0, 3, true).map(|l| l.pid), Some(10));
        assert_eq!(t.conflict(N, 2, 0, 3, false), None);
        // Past the other's range: free.
        t.set(N, 2, 20, 10, 20, Some(true)).unwrap();
        assert_eq!(t.set(N, 1, 10, 0, ALL, Some(true)), Err(LockRefusal::Conflict));
        // A refused set changed nothing.
        assert_eq!(ranges(&t, 1), [(0, 9, false)]);
        // Another node is another file.
        t.set((0, 8), 1, 10, 0, ALL, Some(true)).unwrap();
        t.drop_session(2);
        t.set(N, 1, 10, 0, ALL, Some(true)).unwrap();
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn the_releases_and_the_move() {
        let mut t = LockTable::new();
        t.set(N, 1, 10, 0, 9, Some(true)).unwrap();
        t.set(N, 1, 10, 20, 29, Some(true)).unwrap();
        t.set((1, 3), 1, 10, 0, 9, Some(true)).unwrap();
        t.set(N, 2, 20, 10, 19, Some(true)).unwrap();
        t.unlock_all(N, 1);
        assert_eq!(t.len(), 2);
        t.move_owner(2, 5, |k| k == N);
        assert_eq!(t.conflict(N, 1, 0, ALL, false).map(|l| (l.owner, l.pid)), Some((5.into(), 20)));
        t.drop_backend(1);
        assert_eq!(t.len(), 1);
        t.drop_node(N);
        assert!(t.is_empty());
    }

    /// Two handles of one session are two owners, and neither is the
    /// session; the session's end takes all of them, its move none.
    #[test]
    fn a_handle_owns_its_locks_alone() {
        let mut t = LockTable::new();
        let handle = |h| Owner { brand: 1, handle: Some(h) };
        t.set(N, handle(5), 10, 0, ALL, Some(false)).unwrap();
        t.set(N, handle(6), 10, 0, ALL, Some(false)).unwrap();
        assert_eq!(t.set(N, handle(5), 10, 0, ALL, Some(true)), Err(LockRefusal::Conflict));
        t.unlock_all(N, handle(6));
        t.set(N, handle(5), 10, 0, ALL, Some(true)).unwrap();
        assert_eq!(t.set(N, 1, 10, 0, 0, Some(false)), Err(LockRefusal::Conflict));
        t.unlock_all(N, 1);
        t.move_owner(1, 2, |_| true);
        assert_eq!((t.held_by(1), t.held_by(2)), (1, 0));
        t.drop_session(1);
        assert!(t.is_empty());
    }

    #[test]
    fn the_budgets_refuse_full() {
        let mut t = LockTable::new();
        for i in 0..LOCKS_PER_OWNER as u64 {
            t.set(N, 1, 10, i * 2, i * 2, Some(true)).unwrap();
        }
        let next = LOCKS_PER_OWNER as u64 * 2;
        assert_eq!(t.set(N, 1, 10, next, next, Some(true)), Err(LockRefusal::Full));
        // A split of a held range grows the count: refused the same way.
        assert_eq!(t.set(N, 1, 10, 0, 0, None), Ok(()), "a shrink never refuses");
        t.set(N, 1, 10, next, next + 5, Some(true)).unwrap();
        assert_eq!(t.set(N, 1, 10, next + 2, next + 2, None), Err(LockRefusal::Full));
        // Touching the neighbour merges: no growth, allowed.
        t.set(N, 1, 10, 1, 1, Some(true)).unwrap();
        assert_eq!(t.len(), LOCKS_PER_OWNER);
    }
}
