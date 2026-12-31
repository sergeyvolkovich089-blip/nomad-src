//! BlockArray — the copy-on-write array of blocks of the shared k-LSM
//! (Listing 2 of the paper), plus the randomized `find_min` that selects
//! uniformly among the `k+1` smallest keys.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::block::Block;
use crate::item::{ItemRef, Key};

/// A snapshot-friendly array of blocks, one slot per level (strictly
/// decreasing levels stored from `0..size`).
///
/// Invariant (paper): blocks stored in strictly decreasing level order,
/// at most one block per level.  `insert`/`consolidate`/`calculate_pivots`
/// may only be called while the array is **not** visible to other threads
/// (i.e. on the private snapshot); `find_min` is read-only and works on any
/// consistent snapshot.
pub struct BlockArray<T = (), K: Key = u64> {
    /// `blocks[i]` is `Some` for `i < size`; stored levels strictly decrease.
    pub blocks: Vec<Option<Arc<Block<T, K>>>>,
    /// Pivot offsets: `k_pivots[i]` is the first index in `blocks[i]` whose
    /// key is ≤ the global pivot (one of the k+1 smallest keys).
    pub k_pivots: Vec<usize>,
    pub size: usize,
}

impl<T, K: Key> BlockArray<T, K> {
    pub fn new() -> Self {
        BlockArray {
            blocks: Vec::new(),
            k_pivots: Vec::new(),
            size: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Insert a block at its correct level position (paper `insert`).
    /// Private arrays only.
    pub fn insert(&mut self, block: Arc<Block<T, K>>) {
        let l = block.level;
        // Find first index whose level is < l (levels strictly decrease).
        let mut pos = 0;
        while pos < self.size {
            match &self.blocks[pos] {
                Some(b) if b.level >= l => pos += 1,
                _ => break,
            }
        }
        self.blocks.insert(pos, Some(block));
        self.k_pivots.insert(pos, 0);
        self.size += 1;
        self.consolidate();
    }

    /// Shrink blocks and merge same-level blocks (paper `consolidate`).
    /// Returns `true` if a merge occurred.  Merging cascades: a merge can
    /// produce a block whose level collides with the next predecessor, so
    /// passes repeat until a fixpoint (at most one block per level, §4.1).
    pub fn consolidate(&mut self) -> bool {
        let mut any_merged = false;
        loop {
            let mut merged = false;
            // Pass 1 (back to front): shrink, and merge a block into its
            // predecessor when levels collide.
            let mut i = self.size;
            while i > 0 {
                i -= 1;
                let b = match &self.blocks[i] {
                    Some(b) => b.clone(),
                    None => continue,
                };
                if b.is_empty() {
                    self.blocks[i] = None;
                    continue;
                }
                let shrunk = if b.needs_shrink() { b.shrink() } else { b };
                if shrunk.is_empty() {
                    self.blocks[i] = None;
                    continue;
                }
                self.blocks[i] = Some(shrunk.clone());
                // If equal level with the predecessor, merge.
                if i > 0 {
                    if let Some(prev) = self.blocks[i - 1].clone() {
                        if prev.level == shrunk.level {
                            let l = prev.level + 1;
                            let nb = Block::new(l);
                            nb.merge_in(&prev, &shrunk);
                            let nb = nb.shrink();
                            self.blocks[i - 1] = Some(nb);
                            self.blocks[i] = None;
                            merged = true;
                        }
                    }
                }
            }
            // Pass 2: compact (drop None / empty entries).
            if merged || self.blocks.iter().any(|s| s.is_none()) {
                let mut nb: Vec<Option<Arc<Block<T, K>>>> = Vec::with_capacity(self.size);
                let mut np: Vec<usize> = Vec::with_capacity(self.size);
                let mut out_size = 0;
                for s in self.blocks.drain(..) {
                    match s {
                        Some(b) if !b.is_empty() => {
                            nb.push(Some(b));
                            np.push(0);
                            out_size += 1;
                        }
                        _ => {}
                    }
                }
                self.blocks = nb;
                self.k_pivots = np;
                self.size = out_size;
            }
            any_merged |= merged;
            if !merged {
                break;
            }
        }
        any_merged
    }

    /// Compute pivot offsets delimiting the `k+1` smallest keys (paper
    /// `calculate_pivots`).  The pivot key is the `(k+1)`-th smallest key
    /// (or the global minimum if the array holds fewer keys); in each
    /// block, `k_pivots[i]` is the offset of the first item whose key is
    /// ≤ pivot.  Items at offsets `k_pivots[i] .. filled[i]` are among the
    /// k+1 smallest.
    pub fn calculate_pivots(&mut self, k: usize) {
        if self.size == 0 {
            return;
        }
        // Collect the (up to k+1) smallest keys over all blocks.
        // Blocks store keys in decreasing order, so the smallest keys of a
        // block are at its END.  Gather each block's tail into a buffer,
        // then select the (k+1)-th smallest overall via sorting.
        let mut tail: Vec<K> = Vec::with_capacity(k + 1);
        let mut remaining = k + 1;
        // Iterate blocks; each block contributes its `remaining` smallest.
        for b in self.blocks.iter().take(self.size).flatten() {
            let n = b.len();
            let take = remaining.min(n);
            // keys at indices n-take .. n-1
            for i in (n - take)..n {
                if let Some(it) = b.get(i) {
                    if !it.is_taken() {
                        tail.push(it.key);
                    }
                }
            }
            // `remaining` decreases only by actually-live keys; keep it
            // simple and count live keys only.
            let live = (n.saturating_sub(take)..n)
                .filter(|&i| b.get(i).map(|x| !x.is_taken()).unwrap_or(false))
                .count();
            remaining = remaining.saturating_sub(live);
            if remaining == 0 {
                break;
            }
        }
        if tail.is_empty() {
            for p in self.k_pivots.iter_mut().take(self.size) {
                *p = usize::MAX;
            }
            return;
        }
        tail.sort_unstable();
        // The pivot is the (k+1)-th smallest live key (index k), clamped.
        let idx = k.min(tail.len() - 1);
        let pivot = tail[idx];
        for i in 0..self.size {
            let b = match &self.blocks[i] {
                Some(b) => b,
                None => {
                    self.k_pivots[i] = usize::MAX;
                    continue;
                }
            };
            // First offset (from the end) with key <= pivot.  Since keys
            // decrease with the index, the live keys ≤ pivot form a suffix
            // of the block: find the start of that suffix.
            let n = b.len();
            let mut lo = 0usize;
            let mut hi = n;
            while lo < hi {
                let mid = (lo + hi) / 2;
                let key = b.get(mid).map(|x| x.key).unwrap_or(K::MAX);
                if key > pivot {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            self.k_pivots[i] = lo;
        }
    }

    /// The randomized relaxed minimum (paper `BlockArray::find_min`).
    ///
    /// Picks uniformly at random one item among the union of the ranges
    /// `k_pivots[i]..filled[i]` (the k+1 smallest keys); falls back to the
    /// block's minimal item if the selected item is taken.  Local ordering
    /// (paper §4.1): if `me` is given and any block's Bloom filter contains
    /// `me`, the smallest key among such blocks is preferred if it would
    /// otherwise be skipped by the random choice.
    pub fn find_min(&self, me: Option<usize>, rng: &mut impl FnMut() -> u64) -> Option<ItemRef<T, K>> {
        if self.size == 0 {
            return None;
        }
        // Local ordering: minimal live key from blocks this thread
        // contributed to.
        let mut local_min: Option<ItemRef<T, K>> = None;
        if let Some(me) = me {
            for b in self.blocks.iter().take(self.size).flatten() {
                if b.bloom().contains(me) {
                    if let Some(it) = b.min_item() {
                        match &local_min {
                            Some(cur) if cur.key <= it.key => {}
                            _ => local_min = Some(it),
                        }
                    }
                }
            }
        }

        // Count selectable live items (excluding taken ones in range).
        let mut total = 0usize;
        for i in 0..self.size {
            if let Some(b) = &self.blocks[i] {
                let p = self.k_pivots.get(i).copied().unwrap_or(usize::MAX);
                if p == usize::MAX {
                    continue;
                }
                let n = b.len();
                if p >= n {
                    continue;
                }
                for j in p..n {
                    if let Some(it) = b.get(j) {
                        if !it.is_taken() {
                            total += 1;
                        }
                    }
                }
            }
        }
        if total == 0 {
            // Fall back to the global minimum (e.g. all taken).
            return self
                .blocks
                .iter()
                .take(self.size)
                .filter_map(|s| s.as_ref())
                .filter_map(|b| b.min_item())
                .min_by_key(|it| it.key)
                .or(local_min);
        }

        // Uniform random choice among the selectable items.
        //
        // NOTE: `total` was counted in a previous pass; concurrent
        // delete-mins may take items in between, so the second pass can
        // find fewer live items than `total`.  The loop below tolerates
        // that (it falls through instead of panicking) and retries once
        // with the strict fallback.
        let r = (rng() % total as u64) as usize;
        let mut skipped = 0usize;
        for i in 0..self.size {
            if let Some(b) = &self.blocks[i] {
                let p = self.k_pivots.get(i).copied().unwrap_or(usize::MAX);
                if p == usize::MAX {
                    continue;
                }
                let n = b.len();
                if p >= n {
                    continue;
                }
                let live: Vec<usize> = (p..n).filter(|&j| b.get(j).map(|x| !x.is_taken()).unwrap_or(false)).collect();
                if r < skipped + live.len() {
                    let sel = live[r - skipped];
                    let item = b.get(sel).unwrap().clone();
                    if !item.is_taken() {
                        // Local ordering: prefer our own minimal key when
                        // the random pick would skip it.
                        if let Some(loc) = &local_min {
                            if loc.key < item.key {
                                return Some(loc.clone());
                            }
                        }
                        return Some(item);
                    }
                    // Taken between counting and selection: fall back to the
                    // block's minimal LIVE item (paper behaviour) — never
                    // back to the taken `item` itself.
                    return b.min_item().or(local_min);
                }
                skipped += live.len();
            }
        }
        // Fewer live items than counted (a concurrent take shrank the
        // selectable set): fall back to the global minimum — still a
        // legal k-relaxed answer.
        self.blocks
            .iter()
            .take(self.size)
            .filter_map(|s| s.as_ref())
            .filter_map(|b| b.min_item())
            .min_by_key(|it| it.key)
            .or(local_min)
    }

    /// Read-path variant of [`BlockArray::find_min`] used by
    /// [`crate::shared::SharedKlsm::find_min`]: identical selection rules,
    /// but taken items are excluded from the draw (they are trimmed from
    /// block tails in place — `filled` only decreases, §4.1 — so tails
    /// stay clean without any republication).
    ///
    /// Performance: each block contributes only its tail of at most `k+1`
    /// smallest live items; the local-ordering check touches only blocks
    /// whose Bloom filter matches.  Cost is O(blocks · (k + garbage)),
    /// amortized O(blocks · k) thanks to the incremental trim.
    pub fn find_min_skip_taken(
        &self,
        me: Option<usize>,
        rng: &mut impl FnMut() -> u64,
        k: usize,
    ) -> Option<ItemRef<T, K>> {
        if self.size == 0 {
            return None;
        }
        let budget = k + 1;

        // Pass 1: trim dirty tails (cheap, keeps later scans short).
        for b in self.blocks.iter().take(self.size).flatten() {
            b.trim_taken_tail();
        }

        // Pass 2: collect per-block live tails of ≤ budget items.  Two
        // flat arrays avoid per-call Vec allocations.
        let mut tail_start = [0usize; 64];
        let mut tail_len = [0usize; 64];
        let nblocks = self.size.min(64);
        let mut total = 0usize;
        for (i, slot) in self.blocks.iter().enumerate().take(nblocks) {
            let b = match slot {
                Some(b) => b,
                None => continue,
            };
            let n = b.len();
            if n == 0 {
                continue;
            }
            // Live items at the very end (keys decrease with the index):
            // indices n-s..n-1 hold the s smallest live candidates.
            let mut s = 0usize;
            let mut j = n;
            while j > 0 && s < budget {
                j -= 1;
                if b.get(j).map(|x| !x.is_taken()).unwrap_or(false) {
                    s += 1;
                } else {
                    break;
                }
            }
            if s > 0 {
                // The scan stopped at index `j`; if the loop exited via
                // the budget (not the `break`), `j` holds the LAST live
                // item consumed — the tail covers indices j..j+s.  If it
                // exited via break, j points at a taken item and the tail
                // starts at j+1.
                let start = if b.get(j).map(|x| !x.is_taken()).unwrap_or(false) {
                    j
                } else {
                    j + 1
                };
                tail_start[i] = start;
                tail_len[i] = s;
                total += s;
            }
        }
        if total == 0 {
            // Everything taken / empty: report empty.
            return None;
        }

        // Local ordering preference (paper §4.1): return our own smallest
        // live key among Bloom-matching blocks, but only when it is not
        // larger than the smallest selectable key.  Unconditional
        // preference + a Bloom false positive would return a large
        // "seemingly-own" key while our own smaller key sits in a
        // non-matching block, breaking the own-key order; the ≤ guard
        // keeps every returned key within the k+1 smallest (the rank
        // bound), which the absolute version violated.
        if let Some(me) = me {
            let mut local_min: Option<ItemRef<T, K>> = None;
            // Global smallest live key over ALL blocks (not just tail
            // blocks): with tail-only sampling, an empty-tail round left
            // selectable_min at MAX and the preference returned an
            // arbitrarily large "own" key, bypassing the rank bound.
            let mut selectable_min = K::MAX;
            for slot in self.blocks.iter().take(nblocks) {
                let b = match slot {
                    Some(b) => b,
                    None => continue,
                };
                if let Some(it) = b.min_item() {
                    if !it.is_taken() && it.key < selectable_min {
                        selectable_min = it.key;
                    }
                }
                if b.bloom().contains(me) {
                    if let Some(it) = b.min_item() {
                        if !it.is_taken() {
                            match &local_min {
                                Some(cur) if cur.key <= it.key => {}
                                _ => local_min = Some(it),
                            }
                        }
                    }
                }
            }
            if let Some(loc) = &local_min {
                if loc.key <= selectable_min {
                    return Some(loc.clone());
                }
            }
        }
        // Rank-bounded uniform draw (paper): the selectable set is the
        // k+1 SMALLEST live keys of the whole array, not the union of
        // per-block tails.  Each block's tail holds its budget=k+1
        // smallest live items, so the global k+1 smallest are a subset of
        // the tail union; select the (k+1)-th smallest key as a pivot and
        // draw uniformly only among keys ≤ pivot.
        let mut tail_keys: Vec<K> = Vec::with_capacity(total);
        for i in 0..nblocks {
            if tail_len[i] == 0 {
                continue;
            }
            let b = self.blocks[i].as_ref().unwrap();
            for j in tail_start[i]..tail_start[i] + tail_len[i] {
                if let Some(it) = b.get(j) {
                    if !it.is_taken() {
                        tail_keys.push(it.key);
                    }
                }
            }
        }
        tail_keys.sort_unstable();
        tail_keys.dedup();
        if tail_keys.is_empty() {
            return None;
        }
        let pivot = tail_keys[(budget - 1).min(tail_keys.len() - 1)];
        // Count selectable (≤ pivot) and draw.
        let mut selectable = 0usize;
        for i in 0..nblocks {
            if tail_len[i] == 0 {
                continue;
            }
            let b = self.blocks[i].as_ref().unwrap();
            for j in tail_start[i]..tail_start[i] + tail_len[i] {
                if let Some(it) = b.get(j) {
                    if !it.is_taken() && it.key <= pivot {
                        selectable += 1;
                    }
                }
            }
        }
        if selectable == 0 {
            return None;
        }
        let r = (rng() % selectable as u64) as usize;
        let mut skipped = 0usize;
        for i in 0..nblocks {
            if tail_len[i] == 0 {
                continue;
            }
            let b = self.blocks[i].as_ref().unwrap();
            for j in tail_start[i]..tail_start[i] + tail_len[i] {
                if let Some(it) = b.get(j) {
                    if !it.is_taken() && it.key <= pivot {
                        if skipped == r {
                            return Some(it.clone());
                        }
                        skipped += 1;
                    }
                }
            }
        }
        // Rare drift (concurrent take): global live minimum.
        self.blocks
            .iter()
            .take(self.size)
            .filter_map(|s| s.as_ref())
            .filter_map(|b| b.min_item())
            .min_by_key(|it| it.key)
    }

    /// Relaxed find-max: uniform draw among the `k+1` LARGEST live keys
    /// (mirror of [`BlockArray::find_min_skip_taken`]).  Blocks store keys
    /// in decreasing order, so each block's candidates sit at its FRONT;
    /// taken items there are skipped during the scan and cleaned out by
    /// the next consolidating republish.  No local-ordering preference:
    /// the own-key order guarantee applies to the min end only.
    pub fn find_max_skip_taken(
        &self,
        rng: &mut impl FnMut() -> u64,
        k: usize,
    ) -> Option<ItemRef<T, K>> {
        if self.size == 0 {
            return None;
        }
        let budget = k + 1;
        // Each block contributes its ≤ budget largest live items; the
        // global k+1 largest keys are a subset of this union.
        let mut cand: Vec<ItemRef<T, K>> = Vec::new();
        for b in self.blocks.iter().take(self.size).flatten() {
            let n = b.len();
            let mut got = 0usize;
            for j in 0..n {
                if got == budget {
                    break;
                }
                if let Some(it) = b.get(j) {
                    if !it.is_taken() {
                        cand.push(it.clone());
                        got += 1;
                    }
                }
            }
        }
        if cand.is_empty() {
            return None;
        }
        // Pivot = (k+1)-th largest distinct key; draw only among keys ≥ it.
        let mut keys: Vec<K> = cand.iter().map(|it| it.key).collect();
        keys.sort_unstable_by(|a, b| b.cmp(a));
        keys.dedup();
        let pivot = keys[(budget - 1).min(keys.len() - 1)];
        let mut selectable = 0usize;
        for it in &cand {
            if !it.is_taken() && it.key >= pivot {
                selectable += 1;
            }
        }
        if selectable == 0 {
            return None;
        }
        let r = (rng() % selectable as u64) as usize;
        let mut skipped = 0usize;
        for it in &cand {
            if !it.is_taken() && it.key >= pivot {
                if skipped == r {
                    return Some(it.clone());
                }
                skipped += 1;
            }
        }
        // Rare drift (concurrent take): global live maximum.
        self.blocks
            .iter()
            .take(self.size)
            .flatten()
            .filter_map(|b| b.max_item())
            .max_by_key(|it| it.key)
    }

    /// Deep copy sharing the blocks (paper `copy`).
    pub fn copy(&self) -> BlockArray<T, K> {
        let mut blocks = Vec::with_capacity(self.blocks.len());
        let mut k_pivots = Vec::with_capacity(self.k_pivots.len());
        for i in 0..self.size {
            blocks.push(self.blocks[i].clone());
            k_pivots.push(self.k_pivots.get(i).copied().unwrap_or(usize::MAX));
        }
        BlockArray {
            blocks,
            k_pivots,
            size: self.size,
        }
    }
}

impl<T, K: Key> Default for BlockArray<T, K> {
    fn default() -> Self {
        Self::new()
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

    fn fixed_rng(seq: Vec<u64>) -> impl FnMut() -> u64 {
        let mut i = 0usize;
        move || {
            let v = seq[i % seq.len()];
            i += 1;
            v
        }
    }

    #[test]
    fn insert_keeps_strictly_decreasing_levels() {
        let mut ba = BlockArray::new();
        let b0 = Block::new(0);
        b0.append(&item(5));
        ba.insert(b0);
        let b0b = Block::new(0);
        b0b.append(&item(3));
        ba.insert(b0b); // must merge into level 1
        assert_eq!(ba.size, 1);
        assert_eq!(ba.blocks[0].as_ref().unwrap().level, 1);
        let keys: Vec<u64> = (0..ba.blocks[0].as_ref().unwrap().len())
            .filter_map(|i| ba.blocks[0].as_ref().unwrap().get(i).map(|x| x.key))
            .collect();
        assert_eq!(keys, vec![5, 3]);
    }

    #[test]
    fn pivots_select_k1_smallest() {
        let mut ba = BlockArray::new();
        let b = Block::new(3);
        for k in [50u64, 40, 30, 20, 10] {
            b.append(&item(k));
        }
        ba.insert(b);
        ba.calculate_pivots(2); // k+1 = 3 smallest: 10, 20, 30
        let p = ba.k_pivots[0];
        // suffix with keys <= 30 starts at index 2
        assert_eq!(p, 2);
    }

    #[test]
    fn find_min_returns_only_small_keys() {
        let mut ba = BlockArray::new();
        let b = Block::new(3);
        for k in [50u64, 40, 30, 20, 10] {
            b.append(&item(k));
        }
        ba.insert(b);
        ba.calculate_pivots(2);
        for seed in 0..50u64 {
            let mut rng = fixed_rng(vec![seed, seed * 7 + 1]);
            let it = ba.find_min(None, &mut rng).expect("non-empty");
            assert!(
                it.key <= 30,
                "returned key {} outside k+1 smallest (seed {seed})",
                it.key
            );
        }
    }

    #[test]
    fn find_max_returns_only_large_keys() {
        let mut ba = BlockArray::new();
        let b = Block::new(3);
        for k in [50u64, 40, 30, 20, 10] {
            b.append(&item(k));
        }
        ba.insert(b);
        // k = 2 → selection among the k+1 = 3 largest: {50, 40, 30}.
        for seed in 0..50u64 {
            let mut rng = fixed_rng(vec![seed, seed * 7 + 1]);
            let it = ba.find_max_skip_taken(&mut rng, 2).expect("non-empty");
            assert!(
                it.key >= 30,
                "returned key {} outside k+1 largest (seed {seed})",
                it.key
            );
        }
    }

    #[test]
    fn find_max_k0_exact_and_skips_taken_head() {
        let mut ba = BlockArray::new();
        let b = Block::new(3);
        let items: Vec<_> = [50u64, 40, 30, 20, 10].iter().map(|k| item(*k)).collect();
        for it in &items {
            b.append(it);
        }
        ba.insert(b);
        let mut rng = fixed_rng(vec![0, 1, 2]);
        assert_eq!(ba.find_max_skip_taken(&mut rng, 0).unwrap().key, 50);
        // Take the two largest: the taken front must be skipped.
        items[0].take();
        items[1].take();
        assert_eq!(ba.find_max_skip_taken(&mut rng, 0).unwrap().key, 30);
    }

    #[test]
    fn find_min_prefers_own_items() {
        let mut ba = BlockArray::new();
        let b = Block::new(3);
        for k in [50u64, 40, 30, 20, 10] {
            b.append(&item(k));
        }
        // Pretend thread 7 contributed this block.
        b.bloom_insert(7);
        ba.insert(b.clone());
        ba.calculate_pivots(4);
        for seed in 0..50u64 {
            let mut rng = fixed_rng(vec![seed, seed * 7 + 1]);
            let it = ba.find_min(Some(7), &mut rng).expect("non-empty");
            // Thread 7's own minimum is 10; nothing smaller exists.
            assert_eq!(it.key, 10);
        }
    }
}
