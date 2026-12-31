//! Blocks — sorted arrays of items (Listing 1 of the paper).
//!
//! A block of level `l` stores up to `2^l` items in *decreasing* key order:
//! index 0 holds the largest key of the block, index `filled-1` the smallest
//! (the paper stores "items in decreasing key order" so the minimum sits at
//! the end of the array and `shrink` can trim it in O(1) amortized).
//!
//! Blocks follow a write-before-publish discipline: `items` and `bloom` are
//! only written while the block is private to its creating thread; the
//! publish (making the block reachable for other threads) synchronizes via
//! an atomic swap with release semantics.  After publication the only
//! mutation is `filled`, an atomic that the owner may only *decrease*
//! (§4.1: a stale-larger value is always safe for readers — they re-check
//! `is_taken`).  This is expressed with `UnsafeCell` + an `unsafe impl
//! Sync` documenting exactly that protocol.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::ebr::MAX_PARTICIPANTS;
use crate::item::{ItemRef, Key};

/// Maximum block level: a block of level `l` holds up to `2^l` items.
///
/// 63 ⇒ capacity 2^63; in practice the level is bounded by the number of
/// queued keys, and `DistLsm` caps levels by `log2(k)`.
pub const MAX_LEVEL: usize = 63;

/// 64-bit Bloom filter recording which participant ids contributed items to
/// a block.  Used for local ordering semantics (§4.1, "Local ordering
/// semantics"): `find_min` prefers items from blocks the current thread
/// contributed to.
///
/// Bits are chosen by tabular-style hashing of the id (the paper uses
/// tabular hashing with two hash values; a fixed 2-bit splitmix scheme
/// keeps it branch-free and `no_std`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Bloom(u64);

fn mix64(mut x: u64) -> u64 {
    // splitmix64 finalizer — cheap, good avalanche.
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

impl Bloom {
    /// Insert `id` (2 bits chosen by hashing).
    ///
    /// Write-before-publish only (private blocks).
    #[inline]
    pub fn insert(&mut self, id: usize) {
        if id >= MAX_PARTICIPANTS {
            return;
        }
        let h = mix64(id as u64);
        self.0 |= 1 << (h % 64);
        self.0 |= 1 << ((h >> 16) % 64);
    }

    /// Membership test (may return false positives, never false negatives).
    #[inline]
    pub fn contains(&self, id: usize) -> bool {
        if id >= MAX_PARTICIPANTS {
            return false;
        }
        let h = mix64(id as u64);
        (self.0 >> (h % 64)) & 1 == 1 && (self.0 >> ((h >> 16) % 64)) & 1 == 1
    }
}

/// Item storage of a block: a boxed, fixed-capacity array of optional item
/// references (empty slots are `None`).
pub type BlockItems<T, K> = Box<[Option<ItemRef<T, K>>]>;

/// A sorted array of item references (Listing 1).
pub struct Block<T = (), K: Key = u64> {
    /// Number of live slots (paper: `atomic<int> filled`).  Only decreases
    /// after publication; readers may see a stale (larger) value, which is
    /// always safe because they re-check `is_taken`.
    pub filled: AtomicUsize,
    /// Base-2 logarithm of the capacity.
    pub level: usize,
    /// Item storage, decreasing key order.  Written only before publish.
    items: UnsafeCell<BlockItems<T, K>>,
    /// Participants that contributed items (local ordering).  Written only
    /// before publish, combined when blocks merge.
    bloom: UnsafeCell<Bloom>,
}

// SAFETY: `items` and `bloom` are written exclusively by the creating
// thread before the block is published (publication synchronizes through an
// atomic release store / Arc clone, giving happens-before to all readers).
// After publication they are read-only; the only post-publication mutation
// is the atomic `filled` (strictly decreasing writes, benign per §4.1).
unsafe impl<T: Send, K: Key> Sync for Block<T, K> {}

impl<T, K: Key> Block<T, K> {
    /// Allocate a block of level `l` (capacity `2^l`).
    pub fn new(level: usize) -> Arc<Self> {
        debug_assert!(level <= MAX_LEVEL, "level {level} > MAX_LEVEL");
        let cap = 1usize << level;
        let mut v = Vec::with_capacity(cap);
        v.resize_with(cap, || None);
        Arc::new(Block {
            filled: AtomicUsize::new(0),
            level,
            items: UnsafeCell::new(v.into_boxed_slice()),
            bloom: UnsafeCell::new(Bloom::default()),
        })
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        1usize << self.level
    }

    /// Number of slots in use.  May be stale-larger on shared blocks; the
    /// caller must tolerate duplicate/taken items in that range.
    #[inline]
    pub fn len(&self) -> usize {
        self.filled.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Raw read access to slot `i` (write-before-publish discipline makes
    /// this safe; see the `Sync` impl comment).
    #[inline]
    fn slot_at(&self, i: usize) -> &Option<ItemRef<T, K>> {
        // SAFETY: reads only; concurrent writers are excluded by the
        // publish protocol (writes happen strictly before publication).
        unsafe { &(*self.items.get())[i] }
    }

    /// Item at `i` (None if out of the currently visible range).
    #[inline]
    pub fn get(&self, i: usize) -> Option<&ItemRef<T, K>> {
        if i >= self.len() {
            return None;
        }
        self.slot_at(i).as_ref()
    }

    /// Append an item if it is not logically deleted (paper `append`).
    /// Returns `true` if the item was stored.  Private blocks only.
    #[inline]
    pub fn append(&self, item: &ItemRef<T, K>) -> bool {
        if item.is_taken() {
            return false;
        }
        let i = self.filled.fetch_add(1, Ordering::Relaxed);
        // Private blocks are pre-sized so this cannot overflow; the assert
        // documents that invariant.
        assert!(
            i < self.capacity(),
            "block of level {} overflowed",
            self.level
        );
        // SAFETY: private (unpublished) block, single writer.
        unsafe {
            (*self.items.get())[i] = Some(item.clone());
        }
        true
    }

    /// Tag this block with a contributor id (local ordering).  Private
    /// blocks only.
    #[inline]
    pub fn bloom_insert(&self, id: usize) {
        // SAFETY: private (unpublished) block, single writer.
        unsafe {
            (*self.bloom.get()).insert(id);
        }
    }

    /// The merged Bloom filter of this block's contributors.
    #[inline]
    pub fn bloom(&self) -> Bloom {
        // SAFETY: read-only after publication.
        unsafe { *self.bloom.get() }
    }

    /// Copy (and filter) into a new block of level `l` (paper `copy`).
    /// The new block inherits the source's Bloom filter.
    pub fn copy_to(&self, level: usize) -> Arc<Self> {
        let nb = Block::new(level);
        let n = self.len().min(self.capacity());
        for i in 0..n {
            if let Some(it) = self.slot_at(i) {
                nb.append(it);
            }
        }
        // SAFETY: `nb` is private (just created).
        unsafe {
            *nb.bloom.get() = self.bloom();
        }
        nb
    }

    /// Two-way merge of `b1` and `b2` into `self` via `append` (paper
    /// `merge_in`, code not shown there).  Requires `self` to be empty and
    /// private.  Merges the sources' Bloom filters.
    pub fn merge_in(&self, b1: &Block<T, K>, b2: &Block<T, K>) {
        debug_assert_eq!(self.len(), 0, "merge_in requires empty target");
        let (mut i, mut j) = (0usize, 0usize);
        let (n1, n2) = (b1.len(), b2.len());
        // Both blocks sorted in decreasing key order: emit the larger key
        // first, i.e. a standard two-way merge from the front.
        while i < n1 || j < n2 {
            let pick_b1 = if i >= n1 {
                false
            } else if j >= n2 {
                true
            } else {
                match (b1.slot_at(i), b2.slot_at(j)) {
                    (Some(a), Some(b)) => a.key >= b.key,
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => true,
                }
            };
            if pick_b1 {
                if let Some(it) = b1.slot_at(i) {
                    self.append(it);
                }
                i += 1;
            } else {
                if let Some(it) = b2.slot_at(j) {
                    self.append(it);
                }
                j += 1;
            }
        }
        // SAFETY: `self` is private (merge target).
        unsafe {
            *self.bloom.get() = Bloom(b1.bloom().0 | b2.bloom().0);
        }
    }

    /// Drop logically deleted items from the end and shrink the level if
    /// the block under-fills (paper `shrink`).  Returns either `self` or a
    /// fresh, smaller copy.
    pub fn shrink(self: &Arc<Self>) -> Arc<Self> {
        let mut f = self.len();
        // Trim taken items from the end (smallest keys live at the end).
        while f > 0 {
            match self.slot_at(f - 1) {
                Some(it) if !it.is_taken() => break,
                _ => f -= 1,
            }
        }
        // Find the smallest level that still fits `f` items.
        let mut l = self.level;
        while l > 0 && f <= (1usize << (l - 1)) {
            l -= 1;
        }
        if l < self.level {
            // Recurse: copying may clean out further taken items (paper).
            self.copy_to(l).shrink()
        } else {
            // Paper returns `this` after storing the trimmed count.  The
            // store is the only post-publication mutation and is benign:
            // `filled` only decreases (§4.1).
            self.filled.store(f, Ordering::Release);
            self.clone()
        }
    }

    /// Key of the minimal live item (scanning from the end), or sentinel.
    pub fn min_key(&self) -> K {
        match self.min_item() {
            Some(it) => it.key,
            None => K::MAX,
        }
    }

    /// Minimal live item of the block, scanning from the end.
    pub fn min_item(&self) -> Option<ItemRef<T, K>> {
        let n = self.len();
        for i in (0..n).rev() {
            if let Some(it) = self.slot_at(i) {
                if !it.is_taken() {
                    return Some(it.clone());
                }
            }
        }
        None
    }

    /// Maximal live item of the block, scanning from the front (index 0
    /// holds the largest key).  Taken items at the front are skipped; the
    /// next consolidating copy cleans them out.
    pub fn max_item(&self) -> Option<ItemRef<T, K>> {
        let n = self.len();
        for i in 0..n {
            if let Some(it) = self.slot_at(i) {
                if !it.is_taken() {
                    return Some(it.clone());
                }
            }
        }
        None
    }

    /// Atomically drop a run of taken items from the END of the block.
    ///
    /// This is the paper's `shrink` trimming step applied incrementally on
    /// the published block: `filled` only ever DECREASES (§4.1 states a
    /// stale-larger value is safe for concurrent readers), so no copy or
    /// republication is needed — the trim is immediately visible to every
    /// reader.  Returns the new length.
    #[inline]
    pub fn trim_taken_tail(&self) -> usize {
        let mut f = self.len();
        while f > 0 {
            match self.slot_at(f - 1) {
                Some(it) if !it.is_taken() => break,
                _ => f -= 1,
            }
        }
        if f < self.len() {
            self.filled.store(f, Ordering::Release);
        }
        f
    }

    /// Does the block under-fill its level (helper for consolidation)?
    /// True exactly when [`Block::shrink`] would produce a smaller copy,
    /// i.e. when the live prefix fits in half the current capacity.
    pub fn needs_shrink(&self) -> bool {
        let mut f = self.len();
        while f > 0 {
            match self.slot_at(f - 1) {
                Some(it) if !it.is_taken() => break,
                _ => f -= 1,
            }
        }
        let l = self.level;
        l > 0 && f <= (1usize << (l - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::Item;
    // no_std: the `vec!` macro is not in the prelude there.
    use alloc::vec;

    fn item(k: u64) -> ItemRef {
        Item::new(k, ())
    }

    #[test]
    fn append_stores_decreasing_order() {
        let b = Block::new(3);
        for k in [9u64, 5, 3, 1] {
            b.append(&item(k));
        }
        assert_eq!(b.len(), 4);
        assert_eq!(b.get(0).unwrap().key, 9);
        assert_eq!(b.get(3).unwrap().key, 1);
        assert_eq!(b.min_key(), 1);
    }

    #[test]
    fn max_item_skips_taken_front() {
        let b = Block::new(2);
        let items: Vec<_> = [9u64, 5, 3, 1].iter().map(|k| item(*k)).collect();
        for it in &items {
            b.append(it);
        }
        assert_eq!(b.max_item().unwrap().key, 9);
        items[0].take();
        assert_eq!(b.max_item().unwrap().key, 5);
        for it in &items[1..] {
            it.take();
        }
        assert!(b.max_item().is_none());
    }

    #[test]
    fn append_skips_taken() {
        let it = item(7);
        it.take();
        let b = Block::new(2);
        assert!(!b.append(&it));
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn merge_in_produces_sorted_union() {
        let b1 = Block::new(2);
        for k in [10u64, 8, 2] {
            b1.append(&item(k));
        }
        let b2 = Block::new(2);
        for k in [9u64, 3] {
            b2.append(&item(k));
        }
        let m = Block::new(3);
        m.merge_in(&b1, &b2);
        let keys: Vec<u64> = (0..m.len()).filter_map(|i| m.get(i).map(|x| x.key)).collect();
        assert_eq!(keys, vec![10, 9, 8, 3, 2]);
    }

    #[test]
    fn merge_in_combines_blooms() {
        let b1 = Block::new(1);
        b1.append(&item(5));
        b1.bloom_insert(3);
        let b2 = Block::new(1);
        b2.append(&item(4));
        b2.bloom_insert(9);
        let m = Block::new(2);
        m.merge_in(&b1, &b2);
        assert!(m.bloom().contains(3));
        assert!(m.bloom().contains(9));
    }

    #[test]
    fn shrink_drops_taken_and_downsizes() {
        let b = Block::new(3);
        let items: Vec<_> = [16u64, 12, 9, 4, 2].iter().map(|k| item(*k)).collect();
        for it in &items {
            b.append(it);
        }
        items[3].take(); // key 4
        items[4].take(); // key 2
        let s = b.shrink();
        // Live items: 16, 12, 9 → needs level 2.
        assert_eq!(s.level, 2);
        assert_eq!(s.len(), 3);
        assert_eq!(s.min_key(), 9);
    }

    #[test]
    fn shrink_no_downsize_returns_self() {
        let b = Block::new(2);
        for k in [8u64, 6, 4, 2] {
            b.append(&item(k));
        }
        let s = b.shrink();
        assert!(Arc::ptr_eq(&b, &s), "no-op shrink must return the same block");
        assert_eq!(s.len(), 4);
    }

    #[test]
    fn bloom_roundtrip() {
        let mut b = Bloom::default();
        for id in [0usize, 1, 5, 63, 100, 127] {
            b.insert(id);
        }
        for id in [0usize, 1, 5, 63, 100, 127] {
            assert!(b.contains(id), "id {id} must be present");
        }
        // False negatives are impossible; false positives possible.
    }
}
