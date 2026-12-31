//! Names for what files hold. A name stands for the bytes of one file as they
//! are now: while they stay, it stays, and once they change it never comes
//! back, neither for this file nor for another, on any volume, for as long as
//! the server lives. So whoever kept the bytes under their name need not read
//! them again ([`fs::FS_OP_CONTENT`], the server's own page caches).
//!
//! The volume itself keeps them, where the bytes change and under the same
//! lock. A version counter would not do: one starts anew with the next stick
//! in the same port, another steps back when a change is taken back.
//!
//! A name that goes too early costs a reading, one that stays too long runs
//! an old program. In doubt it goes.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::backend::NodeId;

static NEXT: AtomicU64 = AtomicU64::new(1);
static SEEDED: AtomicU64 = AtomicU64::new(0);

/// Where this server's names start. A server started anew behind the same
/// door must not give out the old one's, so the start is random. Without it
/// no name leaves the server.
pub fn seed(random: u64) {
    NEXT.store(random, Ordering::Relaxed);
    SEEDED.store(1, Ordering::Relaxed);
}

pub fn seeded() -> bool {
    SEEDED.load(Ordering::Relaxed) != 0
}

/// Names one volume keeps. Each is asked for by a launch or a library's page.
const MOST: usize = 4096;

/// The names of one volume's files.
#[derive(Default)]
pub struct Contents(BTreeMap<NodeId, u64>);

impl Contents {
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// The name of what `node` holds.
    pub fn of(&mut self, node: NodeId) -> u64 {
        if self.0.len() >= MOST && !self.0.contains_key(&node) {
            self.0.clear();
        }
        *self.0.entry(node).or_insert_with(|| NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// The bytes of `node` change, or may have, or it is another file now.
    pub fn changed(&mut self, node: NodeId) {
        self.0.remove(&node);
    }

    /// Any of them may have changed.
    pub fn all_changed(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_never_comes_back() {
        let (mut one, mut two) = (Contents::new(), Contents::new());
        let a = one.of(1);
        assert_eq!(one.of(1), a);
        assert_ne!(two.of(1), a, "the same number on another volume");
        one.changed(1);
        let b = one.of(1);
        assert_ne!(b, a);
        let c = one.of(2);
        one.all_changed();
        assert!(![a, b, c].contains(&one.of(1)) && ![a, b, c].contains(&one.of(2)));
    }

    #[test]
    fn the_table_does_not_grow_for_ever() {
        let mut names = Contents::new();
        for node in 0..3 * MOST {
            names.of(node);
        }
        assert!(names.0.len() <= MOST);
        let last = names.of(3 * MOST - 1);
        assert_eq!(names.of(3 * MOST - 1), last);
    }
}
