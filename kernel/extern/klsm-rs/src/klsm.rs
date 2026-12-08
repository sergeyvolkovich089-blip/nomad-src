//! The combined k-LSM priority queue (Listing 5) and its per-thread handle.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use crate::dist::DistLsm;
use crate::ebr::Registration;
use crate::item::{Item, Key};
use crate::shared::SharedKlsm;

fn empty_victims<T, K: Key>() -> [AtomicPtr<DistLsm<T, K>>; crate::ebr::MAX_PARTICIPANTS] {
    [(); crate::ebr::MAX_PARTICIPANTS].map(|_| AtomicPtr::new(core::ptr::null_mut()))
}

/// A k-LSM relaxed priority queue (§4.3), carrying a payload of type `T`
/// alongside an integer key `K` (defaults: `T = ()`, `K = u64`).
///
/// Create one `Klsm`, then one [`Handle`] per thread.  The relaxation
/// parameter `k` is fixed at construction time (the paper allows changing
/// it per key; fixing it keeps the pivots stable, see paper §4.1).
pub struct Klsm<T = (), K: Key = u64> {
    shared: SharedKlsm<T, K>,
    /// Registry of victim DistLSMs for spying: raw pointers to the owners'
    /// heap-allocated DistLsm structs; owners deregister on handle drop and
    /// the freed slot is reused, so the limit applies to *concurrent*
    /// handles, not to the number of handles ever created.
    victims: [AtomicPtr<DistLsm<T, K>>; crate::ebr::MAX_PARTICIPANTS],
    /// High-water mark of occupied victim slots.  Spying threads draw a
    /// random slot in `0..victim_count` and skip null (dropped) entries.
    victim_count: AtomicUsize,
    /// Relaxation parameter k.
    k: usize,
}

impl<T, K: Key> Klsm<T, K> {
    /// Create a queue with relaxation parameter `k` (ρ = T·k).
    pub fn new(k: usize) -> Self {
        Klsm {
            shared: SharedKlsm::new(),
            victims: empty_victims(),
            victim_count: AtomicUsize::new(0),
            k,
        }
    }

    /// Relaxation parameter k of this queue.
    pub fn k(&self) -> usize {
        self.k
    }

    /// Register a handle's DistLsm as a spying victim.  The DistLsm must
    /// live behind a stable address (the Handle owns it in a `Box` and
    /// hands it to EBR on drop).  Slots are reused after unregister, so
    /// creating and dropping handles in a loop does not exhaust the
    /// registry: only `MAX_PARTICIPANTS` *simultaneously live* handles are
    /// supported.
    fn register_victim(&self, d: &DistLsm<T, K>) -> usize {
        let ptr = d as *const DistLsm<T, K> as *mut DistLsm<T, K>;
        for i in 0..crate::ebr::MAX_PARTICIPANTS {
            if self.victims[i]
                .compare_exchange(
                    core::ptr::null_mut(),
                    ptr,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                // Raise the high-water mark so the spy loop's range covers
                // this slot.
                let cur = self.victim_count.load(Ordering::Acquire);
                if cur <= i {
                    self.victim_count.store(i + 1, Ordering::Release);
                }
                return i;
            }
        }
        panic!(
            "klsm: too many concurrent handles (max {})",
            crate::ebr::MAX_PARTICIPANTS
        );
    }

    fn unregister_victim(&self, idx: usize) {
        self.victims[idx].store(core::ptr::null_mut(), Ordering::Release);
    }

    /// Access to the shared k-LSM (used by tests).
    pub fn shared(&self) -> &SharedKlsm<T, K> {
        &self.shared
    }
}

/// Per-thread handle.  Owns the thread-local DistLSM (heap-allocated so
/// its address is stable — other threads spy on it through the victim
/// registry), the EBR registration and a fast splitmix RNG for the
/// randomized `find_min` and victim choice.
pub struct Handle<'q, T = (), K: Key = u64> {
    queue: &'q Klsm<T, K>,
    /// Owned DistLsm as a raw pointer: created via `Box::into_raw` in
    /// [`Handle::new`], handed to EBR in [`Handle::drop`].  Raw (not
    /// `Box`/`ManuallyDrop`) on purpose: moving or reading a `Box` value
    /// re-tags the pointed-to allocation with write permission, which is
    /// a data race against spying threads' atomic reads of that same
    /// allocation.  A raw pointer can be moved freely and every use
    /// re-derives a shared reference.
    dist: *mut DistLsm<T, K>,
    ebr: Box<Registration>,
    victim_idx: usize,
    rng_state: u64,
}

// SAFETY: the Handle owns its DistLsm exclusively (until EBR reclaims it
// after `drop`); the owner-only discipline of the DistLsm internals
// transfers to the receiving thread together with the pointer.  `T: Send`
// because the owned items' payloads transfer with it.
unsafe impl<T: Send, K: Key> Send for Handle<'_, T, K> {}

impl<'q, T, K: Key> Handle<'q, T, K> {
    /// Shared view of the owned DistLsm.
    #[inline]
    fn dist(&self) -> &DistLsm<T, K> {
        // SAFETY: `self.dist` is a valid allocation owned by this handle
        // from `new` until `drop` hands it to EBR; other threads only
        // reach it through the victim registry and only read the atomic
        // fields, so a shared reference is sound.
        unsafe { &*self.dist }
    }

    /// Attach to a queue.  One handle per thread.
    ///
    /// The handle itself may be moved freely; only dropping it
    /// unregisters the victim.
    pub fn new(queue: &'q Klsm<T, K>) -> Self {
        let ebr = Box::new(Registration::new());
        // Convert to a raw pointer right away: the allocation is settled
        // before it is published to the victim registry, and moving the
        // Handle afterwards only ever copies this raw value.
        let dist = Box::into_raw(Box::new(DistLsm::new(queue.k)));
        let mut handle = Handle {
            queue,
            dist,
            ebr,
            victim_idx: 0,
            rng_state: 0,
        };
        // SAFETY: `dist` points to the settled allocation owned by `handle`.
        handle.victim_idx = queue.register_victim(unsafe { &*dist });
        // Seed the RNG from ASLR + the victim slot (no_std friendly).
        let seed = (&*handle.ebr as *const Registration as usize as u64)
            .rotate_left(17)
            ^ (handle.victim_idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        handle.rng_state = seed | 1;
        handle
    }

    /// splitmix64 step on a local RNG state copy (the guard borrows `self`,
    /// so `delete_min` advances a local variable and writes it back).
    #[inline]
    fn step_rng(rng_state: &mut u64) -> u64 {
        *rng_state = rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Insert a key with payload (paper `insert`).  Always succeeds; may
    /// batch locally and/or publish a merged block to the shared k-LSM.
    pub fn insert_with(&mut self, key: K, value: T) {
        let item = Item::new(key, value);
        let guard = self.ebr.participant().pin();
        self.dist()
            .insert(&item, self.ebr.id(), &self.queue.shared, self.queue.k, &guard);
        self.dist().flush_retires(&guard);
    }

    /// Insert and return the created item, so applications can check
    /// `is_taken()` later (lazy deletion support, §4.5) or logically
    /// delete it themselves via `take()`.  Once another thread deletes
    /// the item through `delete_min_with`, the payload has been moved out
    /// and only `key`/`is_taken` remain meaningful.
    pub fn insert_item_with(&mut self, key: K, value: T) -> Arc<Item<T, K>> {
        let item = Item::new(key, value);
        let guard = self.ebr.participant().pin();
        self.dist()
            .insert(&item, self.ebr.id(), &self.queue.shared, self.queue.k, &guard);
        self.dist().flush_retires(&guard);
        item
    }

    /// Publish everything currently buffered in this handle's local
    /// DistLsm to the shared k-LSM (consolidate, then insert every
    /// remaining local block).  After this call, all keys inserted
    /// through this handle before it are visible to other threads'
    /// `delete_min` (they no longer wait for the local LSM to outgrow
    /// `max_level`).  Intended for the scheduler's L1 hand-off points
    /// (shed/wake boundaries), where a bounded hand-off latency is more
    /// important than the batching throughput the paper's modified
    /// insert optimizes for.
    pub fn force_publish(&mut self) {
        let guard = self.ebr.participant().pin();
        self.dist()
            .consolidate(&self.queue.shared, self.queue.k, &guard);
        for i in 0..self.dist().len_slots() {
            if let Some(b) = self.dist().slot_public(i) {
                if b.len() > 0 {
                    self.queue.shared.insert(b, self.queue.k, &guard);
                }
            }
        }
        self.dist().flush_retires(&guard);
    }

    /// Relaxed delete-min (paper `try_delete_min`, Listing 5).
    ///
    /// Returns `Some((key, value))` where the key is one of the
    /// ρ+1 = T·k+1 smallest (with local ordering semantics: a thread's own
    /// keys come back in order up to the relaxation window), or `None` if
    /// the queue is (observably) empty.  May retry internally on races
    /// with other delete-min operations.
    pub fn delete_min_with(&mut self) -> Option<(K, T)> {
        self.delete_extreme_with(false)
    }

    /// Relaxed delete-min under the deque-style name; see
    /// [`Handle::delete_min_with`].
    pub fn pop_front_with(&mut self) -> Option<(K, T)> {
        self.delete_min_with()
    }

    /// Relaxed delete-max: mirror of [`Handle::delete_min_with`] for the
    /// largest end.  Returns `Some((key, value))` where the key is one of
    /// the ρ+1 largest, or `None` if the queue is (observably) empty.
    /// Local ordering applies to the min end only; mixing `pop_front` and
    /// `pop_tail` gives no own-key order guarantee.  Costlier than
    /// `pop_front`: blocks are min-optimized, so taken garbage at block
    /// fronts is only cleaned by the periodic consolidating republish.
    pub fn pop_tail_with(&mut self) -> Option<(K, T)> {
        self.delete_extreme_with(true)
    }

    /// Shared delete-extreme loop (Listing 5): local + shared candidate,
    /// take-CAS with consolidate-and-retry on lost races, victim spy when
    /// both parts are empty.  `want_max` selects the end.
    fn delete_extreme_with(&mut self, want_max: bool) -> Option<(K, T)> {
        loop {
            // Snapshot the RNG state locally so the closure does not
            // borrow `self` while the EBR guard is alive.
            let mut rng_state = self.rng_state;
            let guard = self.ebr.participant().pin();
            let taken: Option<(K, T)> = loop {
                // Local extreme first (local ordering semantics, min end).
                let mut item = if want_max {
                    self.dist().find_max()
                } else {
                    self.dist().find_min()
                };
                let shared_extreme = {
                    let k = self.queue.k;
                    let mut rng = || Self::step_rng(&mut rng_state);
                    if want_max {
                        self.queue.shared.find_max(&mut rng, k, &guard)
                    } else {
                        let me = Some(self.ebr.id());
                        self.queue.shared.find_min(me, k, &mut rng, &guard)
                    }
                };
                match (&item, &shared_extreme) {
                    (Some(loc), Some(sh)) => {
                        let sh_wins = if want_max { sh.key > loc.key } else { sh.key < loc.key };
                        if sh_wins {
                            item = Some(sh.clone());
                        }
                    }
                    (None, Some(sh)) => item = Some(sh.clone()),
                    _ => {}
                }
                match item {
                    Some(it) => match it.take_value() {
                        Some(value) => break Some((it.key, value)),
                        None => {
                            // Lost the race to delete it; consolidate and retry.
                            self.dist()
                                .consolidate(&self.queue.shared, self.queue.k, &guard);
                            self.dist().flush_retires(&guard);
                            continue;
                        }
                    },
                    None => break None,
                }
            };
            self.rng_state = rng_state;
            // Both parts empty → spy a random victim (paper Listing 5).
            let marker_missing = taken.is_none();
            if marker_missing {
                let n = self.queue.victim_count.load(Ordering::Acquire);
                let mut spied = false;
                if n > 0 {
                    // Try a few random victims before giving up: a victim
                    // may be mid-update (slot temporarily null) or may
                    // hold nothing we are allowed to copy (paper §4.1 spy
                    // precondition: only strictly smaller keys).
                    for _ in 0..n.min(4) {
                        // Advance the RNG via the local copy (the guard
                        // still borrows `self.ebr`).
                        let r = Self::step_rng(&mut rng_state);
                        self.rng_state = rng_state;
                        let vi = (r % n as u64) as usize;
                        // Never spy on ourselves: `self.dist().spy(self, …)`
                        // with `victim == self.dist` would alias one object
                        // as both receiver and victim.
                        if vi == self.victim_idx {
                            continue;
                        }
                        let vp = self.queue.victims[vi].load(Ordering::Acquire);
                        if !vp.is_null() {
                            // SAFETY: the victim's handle stays pinned from
                            // before this load until after unregistration,
                            // and the DistLsm box is *retired through EBR*
                            // at handle drop, so the memory stays valid
                            // for at least the remainder of this pin.
                            let victim = unsafe { &*vp };
                            let me = self.ebr.id();
                            if self.dist().spy(
                                me,
                                victim,
                                &self.queue.shared,
                                self.queue.k,
                                &guard,
                            ) {
                                self.dist().flush_retires(&guard);
                                spied = true;
                                break;
                            }
                        }
                    }
                }
                if spied {
                    drop(guard);
                    continue;
                }
                drop(guard);
                return None;
            }
            self.dist().flush_retires(&guard);
            return taken;
        }
    }
}

/// Key-only convenience API (the paper's interface) for `T = ()`.
impl<K: Key> Handle<'_, (), K> {
    /// Insert a key without payload.
    pub fn insert(&mut self, key: K) {
        self.insert_with(key, ());
    }

    /// Insert and return the created item (lazy deletion support, §4.5).
    pub fn insert_item(&mut self, key: K) -> Arc<Item<(), K>> {
        self.insert_item_with(key, ())
    }

    /// Relaxed delete-min, returning just the key.
    pub fn delete_min(&mut self) -> Option<K> {
        self.delete_min_with().map(|(key, ())| key)
    }

    /// Relaxed delete-min, returning just the key (deque-style name).
    pub fn pop_front(&mut self) -> Option<K> {
        self.delete_min()
    }

    /// Relaxed delete-max, returning just the key.
    pub fn pop_tail(&mut self) -> Option<K> {
        self.pop_tail_with().map(|(key, ())| key)
    }
}

impl<T, K: Key> Drop for Handle<'_, T, K> {
    fn drop(&mut self) {
        // Publish whatever is left in the local LSM so nothing is lost.
        let guard = self.ebr.participant().pin();
        self.dist().consolidate(&self.queue.shared, self.queue.k, &guard);
        // Move all local blocks to the shared queue.
        for i in 0..self.dist().len_slots() {
            if let Some(b) = self.dist().slot_public(i) {
                self.queue.shared.insert(b, self.queue.k, &guard);
            }
        }
        self.dist().flush_retires(&guard);
        // Unregister first: no NEW spy can pick us after this.
        self.queue.unregister_victim(self.victim_idx);
        // Retire all block stakes through EBR (the grace period covers any
        // in-flight spy that already loaded a slot pointer).
        self.dist().retire_all(&guard);
        // Retire the DistLsm itself: a spy that loaded our victim pointer
        // before the unregistration above is still pinned for the rest of
        // its `spy` call, so the allocation must not be freed until it
        // unpins — exactly what EBR retirement guarantees.  Retiring the
        // raw pointer directly (instead of dropping a Box field) also
        // avoids re-tagging the shared allocation with write permission.
        // SAFETY: we own `self.dist` exclusively and hand that ownership
        // to EBR; the reclaimer reconstructs the Box and drops it after
        // the grace period.
        unsafe { guard.retire(self.dist) };
        drop(guard);
    }
}
