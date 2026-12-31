//! Striped per-object locks (2026-12-09): the replacement for the one
//! global derivation lock.
//!
//! # What they serialize
//!
//! A lock is keyed by a kernel object id (frame range, address space,
//! channel, ...). Operations that must not interleave on the SAME
//! object take that object's lock:
//!
//! * "resolve cap → map → record in the unmap registry" (`MEM_MAP`)
//!   against the owner's end of the range (revoke, destroy, death):
//!   both hold the frame range's lock, so a mapping is either recorded
//!   before the sweep or its cap no longer resolves;
//! * "increment the source → insert the reference" (cross-process
//!   mint, `CAP_MINT_INTO`) against revoke's "take owner record →
//!   remove references everywhere": both hold the object's lock;
//! * "map → record" against "unmap → forget" and `MEM_PROTECT` in the
//!   same address space: both hold the address space's lock.
//!
//! Operations on different objects do not wait for each other, except
//! when two ids share a stripe (a hash collision: extra waiting, never
//! a missed exclusion).
//!
//! The scheme does not assume a star-shaped derivation: whatever the
//! delegation depth, every reference to an object carries the object's
//! id, and the owner's end of the object takes that id's lock.
//!
//! # Rules
//!
//! * Taken at the top of a syscall (or the kill path) before any
//!   process cell: order "object locks → process cells → unmap
//!   registry → leaf locks".
//! * At most one [`ObjectGuard`] per CPU at a time; two objects are
//!   taken together by [`ObjectLocks::lock_two`] (ascending stripe
//!   order, so two CPUs locking the same pair cannot deadlock).
//! * No TLB barrier under a guard: syscall bodies run with IF=0. Waiting
//!   on a [`ksync::Mutex`] services shootdowns, so this is not a
//!   deadlock condition any more, but a holder must not delay others
//!   for the length of a barrier.
//! * An object id is usually learned by resolving a handle under the
//!   caller's cell. That resolution is repeated under the guard and
//!   compared: a handle slot reused by another thread of the caller in
//!   between must not make the operation run under the wrong lock.

use ksync::{Mutex, MutexGuard};

/// Number of stripes (power of two).
pub const STRIPES: usize = 256;

/// One stripe on its own cache line: CPUs taking different stripes do
/// not bounce a shared line.
#[repr(align(64))]
struct Stripe(Mutex<()>);

/// The stripe table (see the module docs).
pub struct ObjectLocks {
    stripes: [Stripe; STRIPES],
}

/// Held object lock(s); released on drop.
#[must_use = "the object lock is released when the guard is dropped"]
pub struct ObjectGuard<'a> {
    _first: MutexGuard<'a, ()>,
    _second: Option<MutexGuard<'a, ()>>,
}

impl ObjectLocks {
    /// All stripes free.
    pub const fn new() -> Self {
        #[allow(clippy::declare_interior_mutable_const)]
        const FREE: Stripe = Stripe(Mutex::new(()));
        Self { stripes: [FREE; STRIPES] }
    }

    /// The stripe of an object id (Fibonacci hashing: ids differ mostly
    /// in their low index bits and in the type in the high bits).
    #[inline]
    pub fn stripe_of(object_id: usize) -> usize {
        let h = (object_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (h >> (64 - STRIPES.trailing_zeros())) as usize
    }

    /// Lock one object.
    pub fn lock(&self, object_id: usize) -> ObjectGuard<'_> {
        ObjectGuard {
            _first: self.stripes[Self::stripe_of(object_id)].0.lock(),
            _second: None,
        }
    }

    /// Lock two objects at once (ascending stripe order; one stripe when
    /// both hash to it).
    pub fn lock_two(&self, a: usize, b: usize) -> ObjectGuard<'_> {
        let (mut x, mut y) = (Self::stripe_of(a), Self::stripe_of(b));
        if x > y {
            core::mem::swap(&mut x, &mut y);
        }
        let first = self.stripes[x].0.lock();
        let second = (x != y).then(|| self.stripes[y].0.lock());
        ObjectGuard { _first: first, _second: second }
    }

    /// Is the object's stripe held right now (tests, diagnostics)?
    pub fn is_locked(&self, object_id: usize) -> bool {
        self.stripes[Self::stripe_of(object_id)].0.is_locked()
    }
}

impl Default for ObjectLocks {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn stripes_spread_consecutive_ids() {
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..64usize {
            seen.insert(ObjectLocks::stripe_of((7 << 48) | i));
        }
        assert!(seen.len() > 48, "consecutive ids hit {} stripes", seen.len());
    }

    #[test]
    fn same_object_excludes_and_releases() {
        let locks = ObjectLocks::new();
        let g = locks.lock(42);
        assert!(locks.is_locked(42));
        drop(g);
        assert!(!locks.is_locked(42));
        let g = locks.lock_two(42, 42);
        assert!(locks.is_locked(42));
        drop(g);
        assert!(!locks.is_locked(42));
    }

    /// Many threads lock random pairs in both argument orders: no
    /// deadlock, and a counter per object guarded by its lock stays
    /// exact (no lost update = mutual exclusion holds).
    #[test]
    fn pairs_in_any_order_neither_deadlock_nor_race() {
        const OBJECTS: usize = 16;
        const THREADS: usize = 8;
        const ROUNDS: usize = 20_000;
        let locks = Arc::new(ObjectLocks::new());
        let counters: Arc<Vec<AtomicUsize>> =
            Arc::new((0..OBJECTS).map(|_| AtomicUsize::new(0)).collect());
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let locks = Arc::clone(&locks);
                let counters = Arc::clone(&counters);
                std::thread::spawn(move || {
                    let mut x = t as u64 * 7919 + 1;
                    for _ in 0..ROUNDS {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        let a = (x as usize) % OBJECTS;
                        let b = (x as usize >> 8) % OBJECTS;
                        let _g = locks.lock_two(a, b);
                        // Non-atomic read-modify-write under the lock.
                        for o in [a, b] {
                            let v = counters[o].load(Ordering::Relaxed);
                            std::hint::spin_loop();
                            counters[o].store(v + 1, Ordering::Relaxed);
                            if a == b {
                                break;
                            }
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let total: usize = counters.iter().map(|c| c.load(Ordering::Relaxed)).sum();
        // Each round adds 2 (a != b) or 1 (a == b); recount the same
        // sequence to know the exact expectation.
        let mut expect = 0;
        for t in 0..THREADS {
            let mut x = t as u64 * 7919 + 1;
            for _ in 0..ROUNDS {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let a = (x as usize) % OBJECTS;
                let b = (x as usize >> 8) % OBJECTS;
                expect += if a == b { 1 } else { 2 };
            }
        }
        assert_eq!(total, expect);
    }

    /// Different objects (different stripes) do not wait for each other.
    #[test]
    fn unrelated_objects_do_not_wait() {
        let locks = ObjectLocks::new();
        let a = 1usize;
        let b = (1..1000).find(|&b| ObjectLocks::stripe_of(b) != ObjectLocks::stripe_of(a)).unwrap();
        let _ga = locks.lock(a);
        // Would spin forever if `b` shared the global lock.
        let _gb = locks.lock(b);
        assert!(locks.is_locked(a) && locks.is_locked(b));
    }
}
