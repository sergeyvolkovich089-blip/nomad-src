//! The adaptive readahead policy — the VFS data plane's prefetch brain.
//!
//! # The idea (and its honest lineage)
//!
//! A filesystem's read traffic is dominated by sequential walks (a
//! file's pages, a directory's blocks, HLFS's metadata clusters), and
//! the disk server pays one virtio queue slot per device read — the
//! cache's own economy note. Readahead trades a little bandwidth for
//! slots and latency: when a miss looks sequential, fetch a **window**
//! of blocks past the miss, in the same single device read the miss
//! already needed. The next block of the walk then answers from the
//! cache: no syscall into the device at all.
//!
//! The policy is the classic adaptive window (Linux's readahead, the
//! textbooks' doubling discipline), kept honest and tiny:
//!
//! * a miss run at exactly the previous request's end — **sequential** —
//!   doubles the window (2 → 4 → 8 → 16, the [`Readahead::MAX`] cap);
//! * a miss anywhere else — **random** — resets the window to
//!   [`Readahead::MIN`] (a random workload's prefetch is pure waste,
//!   so it gets the smallest speculative bite);
//! * the *served* range's end is what the detector remembers — the
//!   prefetched tail does not count as "consumed" until a request
//!   actually reads it (a walk that stops at the file's end leaves the
//!   window cold, not falsely warm).
//!
//! # What the policy deliberately does not know
//!
//! Device geometry, cache capacity, live lines — the clamps live in
//! the cache's integration ([`crate::cache`]), which owns those facts;
//! the policy only answers "how many extra blocks would be worth
//! fetching for a miss here" and remembers where the last request
//! ended. Pure state, host-testable, zero kernel contact.

/// The adaptive readahead window policy.
///
/// One instance per cache; the misses are observed in LBA order as the
/// read path finds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Readahead {
    /// The end (exclusive, one past the last block) of the last
    /// *served* range; `None` before the first miss.
    last_end: Option<u64>,
    /// The current window, in blocks — always in
    /// `[MIN, MAX]`, a power of two.
    window: u64,
}

impl Readahead {
    /// The smallest window (the random-miss floor): one lookahead
    /// block plus the miss itself amortizes the common "read one
    /// block, walk forward" shape at minimal waste.
    pub const MIN: u64 = 2;
    /// The largest window: 16 blocks = 8 KiB of 512-byte blocks — the
    /// point where a speculative miss starts costing more than the
    /// queue slots it saves on this hardware (QEMU's virtio-blk depth
    /// is 32; a 16-block window is half a queue, one slot).
    pub const MAX: u64 = 16;

    /// A cold policy (window at the floor, no history).
    pub const fn new() -> Self {
        Self {
            last_end: None,
            window: Self::MIN,
        }
    }

    /// The current window, in blocks.
    pub const fn window(&self) -> u64 {
        self.window
    }

    /// Observes a miss run at `[lba, lba + count)` and answers how
    /// many **extra** blocks beyond the run are worth fetching.
    ///
    /// The adaptive step happens here: sequential continuation doubles
    /// the window *for this very miss* (the client already proved the
    /// walk — it gets the bigger fetch immediately), a random miss
    /// resets to the floor and answers with the floor.
    pub fn miss(&mut self, lba: u64, count: u64) -> u64 {
        let sequential = self.last_end == Some(lba);
        if sequential {
            self.window = (self.window * 2).min(Self::MAX);
        } else {
            self.window = Self::MIN;
        }
        // The detector remembers the SERVED range's end — the client's
        // own walk, not the speculative tail.
        self.last_end = Some(lba.saturating_add(count));
        self.window
    }

    /// Observes a **hit** at `[lba, lba + count)`: when the hit
    /// continues the remembered walk, the walk's end advances — a
    /// sequential walk served out of the prefetched tail still looks
    /// sequential at its first post-tail miss (without this, the
    /// prefetch that *worked* would read as a random jump one block
    /// later — the policy would cool exactly when it was right).
    ///
    /// Hits never grow the window (the miss path's doubling is the
    /// only growth: a hit proves the old window right, the next miss
    /// cashes the proof in).
    pub fn observe_hit(&mut self, lba: u64, count: u64) {
        if self.last_end == Some(lba) {
            self.last_end = Some(lba.saturating_add(count));
        }
    }

    /// An explicit cooldown (a write barrier, a flush — the walk's
    /// rhythm is broken; the window cools **and** the history is
    /// forgotten, so the next miss re-proves its sequentiality from
    /// scratch).
    pub fn reset(&mut self) {
        self.window = Self::MIN;
        self.last_end = None;
    }
}

impl Default for Readahead {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_policy_answers_the_floor() {
        let mut ra = Readahead::new();
        assert_eq!(ra.window(), Readahead::MIN);
        // The very first miss has no history: floor.
        assert_eq!(ra.miss(100, 1), Readahead::MIN);
        assert_eq!(ra.window(), Readahead::MIN);
    }

    #[test]
    fn sequential_misses_double_up_to_the_cap() {
        let mut ra = Readahead::new();
        // Cold: the floor, whatever the lba.
        assert_eq!(ra.miss(100, 1), Readahead::MIN); // last_end = 101
        // Sequential continuation (101 == last_end): double to 4.
        assert_eq!(ra.miss(101, 1), 4); // last_end = 102
        // And again: 8.
        assert_eq!(ra.miss(102, 1), 8); // last_end = 103
        // → 16, then capped (MAX).
        assert_eq!(ra.miss(103, 1), 16); // last_end = 104
        assert_eq!(ra.miss(104, 1), 16); // last_end = 105
        assert_eq!(ra.window(), Readahead::MAX);
        // A multi-block run counts as one step: served [105,107) is
        // the continuation → window stays at the cap, last_end = 107.
        assert_eq!(ra.miss(105, 2), 16);
        assert_eq!(ra.window(), Readahead::MAX);
    }

    #[test]
    fn a_random_miss_resets_to_the_floor() {
        let mut ra = Readahead::new();
        ra.miss(100, 1);
        ra.miss(101, 1); // window 4
        // A jump: not the continuation — floor.
        assert_eq!(ra.miss(500, 1), Readahead::MIN);
        assert_eq!(ra.window(), Readahead::MIN);
        // And the walk restarts from there.
        assert_eq!(ra.miss(501, 1), 4);
    }

    #[test]
    fn the_detector_remembers_the_served_end_not_the_tail() {
        let mut ra = Readahead::new();
        // miss(100, 1) answers window 2 → prefetch tail at 102, but
        // last_end is 101.
        ra.miss(100, 1);
        // Reading the PREFETCHED tail (102) is NOT sequential service:
        // a miss there (e.g. after an eviction) starts a new walk.
        assert_ne!(ra.miss(102, 1), 8);
        assert_eq!(ra.window(), Readahead::MIN);
    }

    #[test]
    fn a_walk_through_the_prefetched_tail_stays_sequential() {
        let mut ra = Readahead::new();
        ra.miss(100, 1); // floor, last_end = 101; the window covered 101..102
        // Both prefetched blocks hit, advancing the walk:
        ra.observe_hit(101, 1); // last_end 101 -> 102
        ra.observe_hit(102, 1); // last_end 102 -> 103
        // The miss past the tail is the walk's continuation: the
        // window doubles (the prefetch was right — cash it in).
        assert_eq!(ra.miss(103, 1), 4);
        // A hit that does NOT continue the walk moves nothing:
        let before = ra.window();
        ra.observe_hit(500, 1);
        assert_eq!(ra.window(), before);
        // (and a subsequent miss at 104 is still sequential)
        assert_eq!(ra.miss(104, 1), 8);
    }

    #[test]
    fn reset_cools_the_window_and_forgets_the_walk() {
        let mut ra = Readahead::new();
        ra.miss(100, 1);
        ra.miss(101, 1);
        assert_eq!(ra.window(), 4);
        ra.reset();
        assert_eq!(ra.window(), Readahead::MIN);
        // The reset forgot the history: even the perfect continuation
        // (102 == the old last_end) starts cold at the floor.
        assert_eq!(ra.miss(102, 1), Readahead::MIN);
    }
}
