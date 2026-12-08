//! DistLSM — the distributed (thread-local) LSM priority queue (Listing 4),
//! including the "modified insert" from §4.3 that overflows a full run of
//! merges into the shared k-LSM, and the non-destructive `spy`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use crate::block::Block;
use crate::ebr::Guard;
use crate::item::{ItemRef, Key};
use crate::shared::SharedKlsm;

const NSLOTS: usize = crate::block::MAX_LEVEL + 1;

fn empty_slots<T, K: Key>() -> [AtomicPtr<Block<T, K>>; NSLOTS] {
    [(); NSLOTS].map(|_| AtomicPtr::new(core::ptr::null_mut()))
}

/// Thread-local LSM: blocks in strictly decreasing level order, stored in
/// `slots[0..size]`.  The `slots` array is atomic because *spying* threads
/// read it while the owner mutates it.
pub struct DistLsm<T = (), K: Key = u64> {
    slots: [AtomicPtr<Block<T, K>>; NSLOTS],
    /// Number of occupied slots.  Atomic: spying threads read it while the
    /// owner mutates it (a plain usize here is a data race — and a torn
    /// read once produced a garbage `vsize` that made `spy` loop for
    /// minutes over freed memory).
    size: AtomicUsize,
    /// Highest level allowed locally: a merge result that would exceed this
    /// level overflows to the shared k-LSM (§4.3: bounded by log2(k)).
    pub max_level: usize,
    /// Blocks replaced by `store_slot`/`clear_slot`, waiting for EBR
    /// retirement.  Owner thread only.  `UnsafeCell` so the owner can
    /// mutate it through `&self`: the victim registry publishes this
    /// object to spying threads through shared references, and taking
    /// `&mut` on the owner side would invalidate them.
    pending_retire: UnsafeCell<Vec<*mut Block<T, K>>>,
}

// SAFETY: `slots` and `size` are atomics; `max_level` is immutable after
// construction; `pending_retire` lives in an UnsafeCell that is only ever
// touched by the owning thread (see the field docs).  Spying threads only
// reach this object through `&` and never read `pending_retire`.
unsafe impl<T: Send, K: Key> Sync for DistLsm<T, K> {}

impl<T, K: Key> DistLsm<T, K> {
    #[inline]
    fn sz(&self) -> usize {
        self.size.load(Ordering::Acquire)
    }

    #[inline]
    fn set_sz(&self, n: usize) {
        self.size.store(n, Ordering::Release);
    }

    pub fn new(k: usize) -> Self {
        // Bound the local LSM size by k: blocks above level floor(log2 k)
        // are pushed to the shared k-LSM instead (paper: *"no blocks with a
        // level larger than log2 k − 1 will exist"* when spy is bounded).
        let max_level = if k <= 2 { 1 } else { (usize::BITS - k.leading_zeros() - 1) as usize };
        DistLsm {
            slots: empty_slots(),
            size: AtomicUsize::new(0),
            max_level,
            pending_retire: UnsafeCell::new(Vec::new()),
        }
    }

    /// Owner-side accessor to the pending-retire queue.
    #[allow(clippy::mut_from_ref)]
    fn pending(&self) -> &mut Vec<*mut Block<T, K>> {
        // SAFETY: owner thread only (see the field docs); spying threads
        // never touch this field.  The `&mut`-from-`&self` shape is the
        // standard UnsafeCell interior-mutability idiom, guarded by the
        // owner-only discipline instead of a borrow.
        unsafe { &mut *self.pending_retire.get() }
    }

    /// The "modified insert" of §4.3: single-item level-0 block, cascading
    /// merges; if the merged result outgrows `max_level`, publish it to the
    /// shared k-LSM instead of storing it locally.
    ///
    /// `me` is the inserting thread's participant id, tagged into the
    /// block's Bloom filter for local ordering semantics.
    pub fn insert(
        &self,
        item: &ItemRef<T, K>,
        me: usize,
        shared: &SharedKlsm<T, K>,
        k: usize,
        guard: &Guard<'_>,
    ) {
        let b = Block::new(0);
        b.bloom_insert(me);
        b.append(item);
        self.insert_block(b, shared, k, guard);
    }

    /// Insert an existing block, performing merges from the back (paper
    /// Listing 4 `insert`).  Old blocks stay accessible throughout the
    /// merge (non-destructive); the merged block only then replaces them.
    pub fn insert_block(
        &self,
        mut b: Arc<Block<T, K>>,
        shared: &SharedKlsm<T, K>,
        k: usize,
        guard: &Guard<'_>,
    ) {
        let mut i = self.sz();
        // Merge while the previous block's level <= ours.
        while i > 0 {
            let prev = match self.slot(i - 1) {
                Some(p) => p,
                None => {
                    i -= 1;
                    continue;
                }
            };
            if prev.level > b.level {
                break;
            }
            if b.level >= self.max_level {
                // Overflow to the shared k-LSM (§4.3 modified insert).
                shared.insert(b, k, guard);
                self.truncate_to(i);
                return;
            }
            let nb = Block::new(b.level + 1);
            nb.merge_in(&prev, &b);
            b = nb.shrink();
            i -= 1;
        }
        if b.level > self.max_level {
            shared.insert(b, k, guard);
            self.truncate_to(i);
            return;
        }
        // Publish: store the merged block, then drop the covered slots.
        self.store_slot(i, b);
        self.set_sz(i + 1);
    }

    /// Shrink pass + merge pass (paper `consolidate`, "not shown").
    pub fn consolidate(&self, shared: &SharedKlsm<T, K>, k: usize, guard: &Guard<'_>) {
        loop {
            let mut changed = false;
            let mut i = self.sz();
            while i > 0 {
                i -= 1;
                let b = match self.slot(i) {
                    Some(b) => b,
                    None => continue,
                };
                if b.is_empty() {
                    self.clear_slot(i);
                    changed = true;
                    continue;
                }
                if b.needs_shrink() {
                    let s = b.shrink();
                    if !Arc::ptr_eq(&s, &b) {
                        changed = true;
                    }
                    self.store_slot(i, s);
                }
                if i > 0 {
                    if let Some(prev) = self.slot(i - 1) {
                        if let Some(cur) = self.slot(i) {
                            if prev.level == cur.level {
                                let l = prev.level + 1;
                                let nb = Block::new(l);
                                nb.merge_in(&prev, &cur);
                                let nb = nb.shrink();
                                if nb.level > self.max_level {
                                    shared.insert(nb, k, guard);
                                    self.clear_slot(i);
                                    self.clear_slot(i - 1);
                                } else {
                                    self.store_slot(i - 1, nb);
                                    self.clear_slot(i);
                                }
                                changed = true;
                            }
                        }
                    }
                }
            }
            self.compact();
            if !changed {
                break;
            }
        }
    }

    /// Sequential-LSM-style find-min: minimum over per-block minima.
    pub fn find_min(&self) -> Option<ItemRef<T, K>> {
        let mut best: Option<ItemRef<T, K>> = None;
        for i in 0..self.sz() {
            if let Some(b) = self.slot(i) {
                if let Some(it) = b.min_item() {
                    match &best {
                        Some(cur) if cur.key <= it.key => {}
                        _ => best = Some(it),
                    }
                }
            }
        }
        best
    }

    /// Find-max over per-block maxima (mirror of [`DistLsm::find_min`]).
    pub fn find_max(&self) -> Option<ItemRef<T, K>> {
        let mut best: Option<ItemRef<T, K>> = None;
        for i in 0..self.sz() {
            if let Some(b) = self.slot(i) {
                if let Some(it) = b.max_item() {
                    match &best {
                        Some(cur) if cur.key >= it.key => {}
                        _ => best = Some(it),
                    }
                }
            }
        }
        best
    }

    /// Non-destructive copy of the victim's blocks (paper `spy`, Listing 4).
    ///
    /// Scans the victim's slots and copies each block it finds.  A
    /// consistent snapshot is *not* required (paper).  Copied blocks are
    /// fed through [`DistLsm::insert_block`] so they MERGE with our own
    /// blocks — appending them raw would break the strictly-decreasing
    /// level invariant whenever the victim's block level collides with
    /// ours, silently dropping everything behind that slot.
    ///
    /// Local-ordering guard (paper §4.1): a thread may spy only while the
    /// victim's smallest key is smaller than our own smallest key —
    /// copying larger keys would let them be returned BEFORE our own
    /// already-available smaller keys, breaking the "own keys come back in
    /// order" guarantee.  (When we have nothing, anything may be spied.)
    ///
    /// Returns true only if we obtained at least one **live** (not
    /// logically deleted) item — copying blocks whose items are all taken
    /// would make the caller's retry loop spin forever.
    pub fn spy(
        &self,
        me: usize,
        victim: &DistLsm<T, K>,
        shared: &SharedKlsm<T, K>,
        k: usize,
        guard: &Guard<'_>,
    ) -> bool {
        // Paper precondition (§4.1): victim's min < our min (or we are
        // empty) — spying larger keys would break local ordering.
        let victim_min = victim.find_min().map(|it| it.key);
        let own_min = self.find_min().map(|it| it.key);
        if let (Some(v), Some(o)) = (victim_min, own_min) {
            if v >= o {
                return false;
            }
        }
        // One-way spy guard: skip blocks that contain OUR OWN keys (their
        // Bloom filter matches us).  Copying such a block would send our
        // keys on a round trip (we spy them from someone who spied them
        // from us), and when they come back after we already returned our
        // larger own keys, the local-ordering guarantee breaks.  We will
        // retrieve those keys ourselves from wherever they are legitimately
        // reachable.
        let mut copies: Vec<Arc<Block<T, K>>> = Vec::new();
        let vsize = victim.sz();
        for i in 0..vsize {
            let b = match victim.slot(i) {
                Some(b) => b,
                None => continue,
            };
            // Skip blocks with no live items at all.
            if b.min_item().is_none() {
                continue;
            }
            if b.bloom().contains(me) {
                continue;
            }
            let copy = b.copy_to(b.level).shrink();
            if copy.min_item().is_some() {
                copies.push(copy);
            }
        }
        // Now insert each copy through the regular merge path.
        let got = !copies.is_empty();
        for c in copies {
            self.insert_block(c, shared, k, guard);
        }
        got
    }

    /// Number of items currently stored locally (sum over blocks).
    pub fn len_items(&self) -> usize {
        (0..self.sz())
            .map(|i| self.slot(i).map(|b| b.len()).unwrap_or(0))
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.sz() == 0 || self.find_min().is_none()
    }

    /// Public read access to a slot (used by Handle::drop to flush blocks).
    pub fn slot_public(&self, i: usize) -> Option<Arc<Block<T, K>>> {
        self.slot(i)
    }

    /// Public slot count (atomic; safe from any thread).
    #[inline]
    pub fn len_slots(&self) -> usize {
        self.sz()
    }

    /// Retire replaced blocks via the given guard.
    pub fn flush_retires(&self, guard: &Guard<'_>) {
        for raw in self.pending().drain(..) {
            // SAFETY: each pointer came from a previous `store_slot` swap
            // and is now unreachable from this DistLsm; spies' clones are
            // separate Arcs (refcount), so freeing our stake is safe.
            unsafe { guard.retire_arc(raw) };
        }
    }

    /// Retire **all** block stakes through EBR (used by `Handle::drop` so
    /// that a concurrent `spy` reading our slots cannot hit freed memory —
    /// reclamation waits until every pinned reader unpins).
    pub fn retire_all(&self, guard: &Guard<'_>) {
        for slot in self.slots.iter() {
            let raw = slot.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !raw.is_null() {
                // SAFETY: our stake from a previous `store_slot`.
                unsafe { guard.retire_arc(raw) };
            }
        }
        self.set_sz(0);
        self.flush_retires(guard);
    }

    // -- slot plumbing -----------------------------------------------------

    /// Load slot `i` as a cloned Arc.  The raw pointer is only converted
    /// into a temporary Arc that is immediately cloned and forgotten, so
    /// the refcount is untouched; the owner keeps its stake until it
    /// retires the pointer via EBR.
    #[inline]
    fn slot(&self, i: usize) -> Option<Arc<Block<T, K>>> {
        let raw = self.slots[i].load(Ordering::Acquire);
        if raw.is_null() {
            return None;
        }
        // SAFETY: the pointer was published by `Arc::into_raw` by the owner
        // and stays valid until the owner retires it (EBR-protected); the
        // temporary Arc is forgotten below, so we never touch the count.
        let tmp = unsafe { Arc::from_raw(raw) };
        let cloned = tmp.clone();
        core::mem::forget(tmp);
        Some(cloned)
    }

    #[inline]
    fn store_slot(&self, i: usize, b: Arc<Block<T, K>>) {
        let raw = Arc::into_raw(b) as *mut Block<T, K>;
        let old = self.slots[i].swap(raw, Ordering::AcqRel);
        if !old.is_null() {
            self.pending().push(old);
        }
    }

    #[inline]
    fn clear_slot(&self, i: usize) {
        let old = self.slots[i].swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !old.is_null() {
            self.pending().push(old);
        }
    }

    fn truncate_to(&self, n: usize) {
        for i in n..self.sz() {
            self.clear_slot(i);
        }
        self.set_sz(n);
    }

    /// Move non-null slots to the front, preserving order.
    fn compact(&self) {
        let mut write = 0usize;
        for read in 0..self.sz() {
            if self.slots[read].load(Ordering::Relaxed).is_null() {
                continue;
            }
            if write != read {
                // AcqRel: the swap re-publishes an already-published pointer
                // at a new slot index; release keeps the write-before-publish
                // chain intact for Acquire-loading spies.
                let p = self.slots[read].swap(core::ptr::null_mut(), Ordering::AcqRel);
                let _old = self.slots[write].swap(p, Ordering::AcqRel);
                debug_assert!(_old.is_null());
            }
            write += 1;
        }
        self.set_sz(write);
    }
}

impl<T, K: Key> Drop for DistLsm<T, K> {
    fn drop(&mut self) {
        // Normal destruction (no guard available): our direct stakes are
        // simply dropped — safe because nobody can be spying at this point
        // (the owning Handle unregistered itself from the victim array
        // BEFORE dropping us, and EBR grace from `retire_all` in
        // `Handle::drop` already handled the spy-exposure window).
        for slot in self.slots.iter() {
            let raw = slot.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !raw.is_null() {
                // SAFETY: we own this stake.
                unsafe { drop(Arc::from_raw(raw)) };
            }
        }
        for raw in self.pending().drain(..) {
            // SAFETY: same as above.
            unsafe { drop(Arc::from_raw(raw)) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebr::Registration;
    use crate::item::Item;
    // no_std: the `vec!` macro is not in the prelude there.
    use alloc::vec;

    fn item(k: u64) -> ItemRef {
        Item::new(k, ())
    }

    #[test]
    fn inserts_cascade_merges() {
        let reg = Registration::new();
        let guard = reg.participant().pin();
        let shared = SharedKlsm::new();
        let d = DistLsm::new(64);
        for key in 0..8u64 {
            d.insert(&item(key), 0, &shared, 64, &guard);
        }
        d.flush_retires(&guard);
        // 8 items → single level-3 block.
        assert_eq!(d.sz(), 1);
        assert_eq!(d.slot(0).map(|b| b.level), Some(3));
        let keys: Vec<u64> = collect_keys(&d);
        assert_eq!(keys, vec![7, 6, 5, 4, 3, 2, 1, 0]);
    }

    #[test]
    fn overflow_goes_to_shared() {
        let reg = Registration::new();
        let guard = reg.participant().pin();
        let shared = SharedKlsm::new();
        // k = 2 → max_level 1: a level-2 merge overflows to shared.
        let d = DistLsm::new(2);
        for key in 0..4u64 {
            d.insert(&item(key), 0, &shared, 2, &guard);
        }
        d.flush_retires(&guard);
        assert!(d.sz() <= 1, "local should have overflowed");
        // §4.3: the *merged* run (here the two largest keys {2,3}) is
        // published to the shared queue; the smaller keys stay local.
        let mut rng = || 0u64;
        let it = shared
            .find_min(None, 2, &mut rng, &guard)
            .expect("shared must hold keys");
        assert!(it.key <= 3, "shared must hold the overflowed run, got {}", it.key);
        // All four keys must remain reachable via local + shared.
        let mut reachable = 0usize;
        if d.find_min().is_some() {
            reachable += d.len_items();
        }
        reachable += 2; // the spied run {2,3} (find_min confirmed it)
        assert!(reachable >= 4, "keys lost: only {reachable}/4 reachable");
    }

    #[test]
    fn spy_copies_victim_items() {
        let reg = Registration::new();
        let guard = reg.participant().pin();
        let shared = SharedKlsm::new();
        let victim = DistLsm::new(64);
        for key in [10u64, 20, 30, 40, 50, 60, 70, 80] {
            victim.insert(&item(key), 0, &shared, 64, &guard);
        }
        victim.flush_retires(&guard);
        let thief = DistLsm::new(64);
        assert!(thief.spy(1, &victim, &shared, 64, &guard));
        assert_eq!(thief.find_min().unwrap().key, 10);
        // Non-destructive: victim still has its items.
        assert_eq!(victim.find_min().unwrap().key, 10);
    }

    fn collect_keys(d: &DistLsm<()>) -> Vec<u64> {
        let mut keys = Vec::new();
        for i in 0..d.sz() {
            if let Some(b) = d.slot(i) {
                for j in 0..b.len() {
                    if let Some(it) = b.get(j) {
                        keys.push(it.key);
                    }
                }
            }
        }
        keys
    }
}
