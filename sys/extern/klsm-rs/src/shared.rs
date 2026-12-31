//! SharedKLSM — the shared k-LSM priority queue (Listing 3 + §4.1 prose).
//!
//! One globally published `BlockArray` behind an atomic pointer; each thread
//! keeps `observed` (the published version it based its snapshot on) and a
//! private `snapshot` (a shallow copy it can mutate as a staging area).
//! Updates are copy-on-write: mutate the private snapshot, then CAS
//! `shared` from `observed` to the snapshot.  Failure means another thread
//! won the race — take a fresh snapshot and retry (lock-freedom, Lemma 3).

use alloc::sync::Arc;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use crate::block::Block;
use crate::block_array::BlockArray;
use crate::ebr::Guard;
use crate::item::{ItemRef, Key};

/// Republish (consolidate + CAS) after this many delete observations —
/// amortizes cleanup so taken garbage at block tails stays short.
const CLEANUP_INTERVAL: usize = 64;

/// The shared k-LSM (Listing 3).  The `shared` pointer swaps atomically;
/// old arrays are retired through EBR once no reader can still hold them.
pub struct SharedKlsm<T = (), K: Key = u64> {
    shared: AtomicPtr<BlockArray<T, K>>,
    ops_since_cleanup: AtomicUsize,
    /// Gates auto Send/Sync on `T: Send` (the raw pointer alone would not):
    /// payloads move to whichever thread wins the deletion CAS.
    _marker: PhantomData<BlockArray<T, K>>,
}

impl<T, K: Key> SharedKlsm<T, K> {
    pub fn new() -> Self {
        SharedKlsm {
            shared: AtomicPtr::new(core::ptr::null_mut()),
            ops_since_cleanup: AtomicUsize::new(0),
            _marker: PhantomData,
        }
    }

    #[inline]
    fn load_shared(&self, _guard: &Guard<'_>) -> Option<Arc<BlockArray<T, K>>> {
        let raw = self.shared.load(Ordering::Acquire);
        if raw.is_null() {
            return None;
        }
        // SAFETY: the pointer was published by a successful CAS of a Box
        // into this slot and is only retired via `guard`, so it cannot be
        // freed while we are pinned.
        let arc = unsafe { Arc::from_raw(raw) };
        // We must NOT drop this temporary Arc (would decrement the count we
        // do not own); clone it for ourselves and forget the temporary.
        let cloned = arc.clone();
        core::mem::forget(arc);
        Some(cloned)
    }

    /// Publish `snapshot` if `shared` still equals `observed` (paper
    /// `push_snapshot`).  Returns the new observed pointer on success.
    ///
    /// Stake accounting: the CAS winner inherits the slot's stake on the
    /// old (`observed`) array and must retire it here — EBR delays the
    /// actual free until in-flight readers unpinned.  The loser touches
    /// nothing: `observed` is still the published array owned by the slot
    /// (the winner retires it).
    fn try_publish(
        &self,
        observed: *mut BlockArray<T, K>,
        snapshot: Arc<BlockArray<T, K>>,
        guard: &Guard<'_>,
    ) -> Result<*mut BlockArray<T, K>, Arc<BlockArray<T, K>>> {
        let raw = Arc::into_raw(snapshot) as *mut _;
        match self
            .shared
            .compare_exchange(observed, raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                // We replaced the published array: retire the slot's stake
                // on the old one (readers' clones drop via their own Arcs).
                if !observed.is_null() {
                    // SAFETY: `observed` came from a previous successful
                    // publish (Arc::into_raw); the slot no longer
                    // references it and we hand its stake to EBR.
                    unsafe { guard.retire_arc(observed) };
                }
                Ok(raw)
            }
            Err(_) => {
                // Lost the race: take our unpublished pointer back (the
                // slot never owned it).  The old array remains published —
                // the winner is responsible for retiring it.
                // SAFETY: we still own `raw` (the CAS failed, so nobody
                // else took it).
                Err(unsafe { Arc::from_raw(raw) })
            }
        }
    }

    /// Insert a block into the shared k-LSM (paper `insert`, prose: insert
    /// → consolidate → push, retry on CAS failure).
    pub fn insert(&self, block: Arc<Block<T, K>>, k: usize, guard: &Guard<'_>) {
        // Fast path: no shared array yet — try to install ours.
        if self.shared.load(Ordering::Acquire).is_null() {
            let mut fresh = BlockArray::new();
            fresh.insert(block);
            fresh.calculate_pivots(k);
            let raw = Arc::into_raw(Arc::new(fresh)) as *mut _;
            if self
                .shared
                .compare_exchange(
                    core::ptr::null_mut(),
                    raw,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return;
            }
            // Lost: take back and fall through to the retry loop.
            // SAFETY: we still own `raw` (CAS failed).
            let snapshot = unsafe { Arc::from_raw(raw) };
            return self.retry_insert(snapshot, guard, k);
        }

        // Slow path: read the current array, copy, insert, publish.
        loop {
            let cur = match self.load_shared(guard) {
                Some(a) => a,
                None => continue, // vanished between load and copy — retry
            };
            let mut snap = cur.copy();
            snap.insert(block.clone());
            snap.calculate_pivots(k);
            let observed = Arc::as_ptr(&cur) as *mut _;
            match self.try_publish(observed, Arc::new(snap), guard) {
                Ok(_) => return,
                // Someone else published; retry with a fresher base.
                Err(_lost) => continue,
            }
        }
    }

    /// Helper for the lost fast-path race above.
    fn retry_insert(&self, mut snapshot: Arc<BlockArray<T, K>>, guard: &Guard<'_>, k: usize) {
        // `snapshot` is our prepared array (without the block, but fresh);
        // rebuild from the current shared state instead.
        loop {
            let cur = match self.load_shared(guard) {
                Some(a) => a,
                None => {
                    // Shared became null (emptied): try to install snapshot.
                    let raw = Arc::into_raw(snapshot) as *mut _;
                    if self
                        .shared
                        .compare_exchange(
                            core::ptr::null_mut(),
                            raw,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        return;
                    }
                    // SAFETY: we still own `raw`.
                    snapshot = unsafe { Arc::from_raw(raw) };
                    continue;
                }
            };
            let mut snap = cur.copy();
            // Our block is already inside `snapshot`'s first block?  No —
            // simplest correct approach: merge our snapshot's blocks into
            // the fresh copy.
            for b in snapshot.blocks.iter().take(snapshot.size).flatten() {
                snap.insert(b.clone());
            }
            snap.calculate_pivots(k);
            let observed = Arc::as_ptr(&cur) as *mut _;
            match self.try_publish(observed, Arc::new(snap), guard) {
                Ok(_) => return,
                Err(_lost) => continue,
            }
        }
    }

    /// Relaxed find-min over the current published array (paper `find_min`
    /// in Listing 3, incl. the consolidate-and-push on taken items).
    ///
    /// Fast path: operate on the published array IN PLACE (read-only) —
    /// copying the array per call made delete_min O(array size).  Taken
    /// items are skipped during selection (they are filtered out by the
    /// next insert's consolidate+publish, keeping this path allocation- and
    /// CAS-free).
    ///
    /// Returns `None` if the shared queue is (observably) empty.
    pub fn find_min(
        &self,
        me: Option<usize>,
        k: usize,
        rng: &mut impl FnMut() -> u64,
        guard: &Guard<'_>,
    ) -> Option<ItemRef<T, K>> {
        let cur = self.load_shared(guard)?;
        let item = cur.find_min_skip_taken(me, rng, k);
        // Periodic consolidating republish: keeps taken garbage at block
        // tails bounded so tail scans stay short (paper consolidates on
        // delete; doing it every delete was O(queue), every 64th is
        // amortized O(1) per delete with the same asymptotic cleanup).
        let n = self.ops_since_cleanup.fetch_add(1, Ordering::Relaxed) + 1;
        if n % CLEANUP_INTERVAL == 0 {
            let mut snap = cur.copy();
            snap.consolidate();
            snap.calculate_pivots(k);
            let observed = Arc::as_ptr(&cur) as *mut _;
            let _ = self.try_publish(observed, Arc::new(snap), guard);
        }
        item
    }

    /// Relaxed find-max over the current published array (mirror of
    /// [`SharedKlsm::find_min`], incl. the periodic consolidating republish
    /// that also cleans taken garbage from block fronts).
    pub fn find_max(
        &self,
        rng: &mut impl FnMut() -> u64,
        k: usize,
        guard: &Guard<'_>,
    ) -> Option<ItemRef<T, K>> {
        let cur = self.load_shared(guard)?;
        let item = cur.find_max_skip_taken(rng, k);
        let n = self.ops_since_cleanup.fetch_add(1, Ordering::Relaxed) + 1;
        if n % CLEANUP_INTERVAL == 0 {
            let mut snap = cur.copy();
            snap.consolidate();
            snap.calculate_pivots(k);
            let observed = Arc::as_ptr(&cur) as *mut _;
            let _ = self.try_publish(observed, Arc::new(snap), guard);
        }
        item
    }
}

impl<T, K: Key> Default for SharedKlsm<T, K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, K: Key> Drop for SharedKlsm<T, K> {
    fn drop(&mut self) {
        // The slot's stake on the last published array is never retired by
        // a later publish (there is none), so release it here.  This is
        // safe without EBR: every Handle borrows the owning Klsm, so none
        // can be alive — and therefore no reader can be pinned — when the
        // queue itself is dropped.
        let raw = *self.shared.get_mut();
        if !raw.is_null() {
            // SAFETY: the pointer came from a successful `Arc::into_raw`
            // publish (try_publish); the slot's stake is exclusively ours.
            unsafe { drop(Arc::from_raw(raw)) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebr::Registration;
    use crate::item::Item;

    fn item(k: u64) -> ItemRef {
        Item::new(k, ())
    }

    #[test]
    fn insert_then_find_min_roundtrip() {
        let reg = Registration::new();
        let shared = SharedKlsm::new();
        let guard = reg.participant().pin();
        let b = Block::new(2);
        for key in [10u64, 5, 3] {
            b.append(&item(key));
        }
        shared.insert(b, 0, &guard);
        let mut rng = || 42u64;
        let it = shared.find_min(None, 0, &mut rng, &guard).unwrap();
        assert_eq!(it.key, 3); // k = 0 → exact minimum
    }

    #[test]
    fn relaxed_find_returns_small_key() {
        let reg = Registration::new();
        let shared = SharedKlsm::new();
        let guard = reg.participant().pin();
        let b = Block::new(4);
        // Blocks store keys in DECREASING order (largest first).
        for key in [100u64, 90, 50, 40, 30, 20, 10, 5] {
            b.append(&item(key));
        }
        shared.insert(b, 4, &guard);
        // k = 4 → selection among the k+1 = 5 smallest: {5,10,20,30,40}.
        for seed in 0..100u64 {
            let mut rng = move || seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let it = shared.find_min(None, 4, &mut rng, &guard).unwrap();
            assert!(it.key <= 40, "seed {seed} returned {}", it.key);
        }
    }
}
