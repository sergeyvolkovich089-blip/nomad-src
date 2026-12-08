//! The heap's page source over the kernel's anonymous memory.
//!
//! The arena owns one VA range. A request becomes:
//!
//! 1. **VA**: first fit in the hole list (ranges given back earlier),
//!    otherwise a bump of the cursor.
//! 2. **Pages**: one `MEM_ANON` over the whole range (any page count,
//!    no capability — the kernel books the pages against the address
//!    space).
//!
//! Giving a range back is one `MEM_UNMAP`: the pages go back to the pool
//! there and then, at any page granularity (dlmalloc's trims of a tail
//! or a hole in the middle all succeed).
//!
//! Before 2026-12-08 every chunk was a `MEM_ALLOC(order)` frame-range
//! cap: at most 1024 chunks, 4 MiB each, and a trim through a chunk was
//! refused. Anonymous memory has none of those limits.
//!
//! The tables are fixed arrays: the arena runs underneath the
//! allocator and must not allocate itself.

use crate::{PageSource, PAGE};

/// The memory verbs the arena needs.
pub trait Frames {
    /// `MEM_ANON`: `len` bytes of zeroed read-write pages at `va`.
    fn anon(&mut self, va: usize, len: usize) -> bool;
    /// `MEM_UNMAP` `[va, va + len)`: the pages go back to the pool.
    fn unmap(&mut self, va: usize, len: usize) -> bool;
}

/// How many separate free VA ranges are remembered. When full, a
/// given-back range's VA is dropped (the pages are still returned).
pub const HOLES_MAX: usize = 128;

/// The page source over [`Frames`].
pub struct Arena<F: Frames> {
    frames: F,
    base: usize,
    ceiling: usize,
    cursor: usize,
    holes: [(usize, usize); HOLES_MAX],
    nholes: usize,
    /// Bytes currently mapped.
    mapped: usize,
    /// VA dropped because the hole list was full (bytes).
    lost_va: usize,
}

impl<F: Frames> Arena<F> {
    /// An arena over `[base, ceiling)` (both page-aligned).
    pub const fn new(frames: F, base: usize, ceiling: usize) -> Self {
        Arena {
            frames,
            base,
            ceiling,
            cursor: base,
            holes: [(0, 0); HOLES_MAX],
            nholes: 0,
            mapped: 0,
            lost_va: 0,
        }
    }

    /// The memory verbs (to arm caps after a `const` start).
    pub fn frames(&mut self) -> &mut F {
        &mut self.frames
    }

    /// Re-aim an arena that has not mapped anything yet.
    pub fn set_range(&mut self, base: usize, ceiling: usize) -> bool {
        if self.mapped != 0 || self.cursor != self.base {
            return false;
        }
        self.base = base;
        self.ceiling = ceiling;
        self.cursor = base;
        true
    }

    /// Bytes currently mapped.
    pub fn mapped_bytes(&self) -> usize {
        self.mapped
    }

    /// VA dropped because the hole list overflowed.
    pub fn lost_va(&self) -> usize {
        self.lost_va
    }

    fn take_va(&mut self, size: usize) -> Option<usize> {
        // Best fit keeps big holes whole for big requests.
        let mut best: Option<usize> = None;
        for i in 0..self.nholes {
            let len = self.holes[i].1;
            if len >= size && best.is_none_or(|b| len < self.holes[b].1) {
                best = Some(i);
            }
        }
        if let Some(i) = best {
            let (start, len) = self.holes[i];
            self.remove_hole(i);
            if len > size {
                self.add_hole(start + size, len - size);
            }
            return Some(start);
        }
        let at = self.cursor;
        let end = at.checked_add(size)?;
        if end > self.ceiling {
            return None;
        }
        self.cursor = end;
        Some(at)
    }

    fn remove_hole(&mut self, i: usize) {
        self.nholes -= 1;
        self.holes[i] = self.holes[self.nholes];
    }

    /// Give VA back: merge with neighbours, pull the cursor back when
    /// the range touches it.
    fn add_hole(&mut self, mut start: usize, mut len: usize) {
        let mut i = 0;
        while i < self.nholes {
            let (s, l) = self.holes[i];
            if s + l == start {
                start = s;
                len += l;
                self.remove_hole(i);
                continue;
            }
            if start + len == s {
                len += l;
                self.remove_hole(i);
                continue;
            }
            i += 1;
        }
        if start + len == self.cursor {
            self.cursor = start;
            return;
        }
        if self.nholes == HOLES_MAX {
            self.lost_va += len;
            return;
        }
        self.holes[self.nholes] = (start, len);
        self.nholes += 1;
    }
}

impl<F: Frames> PageSource for Arena<F> {
    fn map(&mut self, size: usize) -> usize {
        let Some(size) = size.checked_next_multiple_of(PAGE) else {
            return 0;
        };
        if size == 0 {
            return 0;
        }
        let Some(va) = self.take_va(size) else {
            return 0;
        };
        if !self.frames.anon(va, size) {
            // The kernel leaves no trace on a refusal; the VA goes back.
            self.add_hole(va, size);
            return 0;
        }
        self.mapped += size;
        va
    }

    fn unmap(&mut self, addr: usize, size: usize) -> bool {
        let size = size.next_multiple_of(PAGE);
        let Some(end) = addr.checked_add(size) else {
            return false;
        };
        if addr % PAGE != 0 || addr < self.base || end > self.cursor || size == 0 {
            return false;
        }
        if !self.frames.unmap(addr, size) {
            return false;
        }
        self.mapped -= size;
        self.add_hole(addr, size);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::vec::Vec;

    /// Pool and page table fake: a page budget and the mapped pages.
    #[derive(Default)]
    struct FakeFrames {
        mapped: BTreeSet<usize>,
        budget_pages: usize,
        fail_anon_at: Option<usize>,
        calls: usize,
    }

    impl FakeFrames {
        fn new(budget_pages: usize) -> Self {
            FakeFrames { budget_pages, ..Default::default() }
        }
        fn pages_out(&self) -> usize {
            self.mapped.len()
        }
    }

    impl Frames for FakeFrames {
        fn anon(&mut self, va: usize, len: usize) -> bool {
            self.calls += 1;
            if self.fail_anon_at == Some(va) || self.pages_out() + len / PAGE > self.budget_pages {
                return false;
            }
            for p in 0..len / PAGE {
                assert!(self.mapped.insert(va + p * PAGE), "double map");
            }
            true
        }
        fn unmap(&mut self, va: usize, len: usize) -> bool {
            // The kernel refuses a range with an unmapped page in it.
            if !(0..len / PAGE).all(|p| self.mapped.contains(&(va + p * PAGE))) {
                return false;
            }
            for p in 0..len / PAGE {
                self.mapped.remove(&(va + p * PAGE));
            }
            true
        }
    }

    const BASE: usize = 0x7E00_0000_0000;

    fn arena(budget: usize) -> Arena<FakeFrames> {
        Arena::new(FakeFrames::new(budget), BASE, BASE + (1 << 30))
    }

    #[test]
    fn any_request_is_one_kernel_call() {
        let mut a = arena(1 << 20);
        let p = a.map(5 * PAGE);
        assert_ne!(p, 0);
        let q = a.map(40 << 20); // 40 MiB: past the old 4 MiB chunk ceiling
        assert_ne!(q, 0);
        assert_eq!(a.frames().calls, 2);
        assert_eq!(a.mapped_bytes(), 5 * PAGE + (40 << 20));
        assert!(a.unmap(p, 5 * PAGE));
        assert!(a.unmap(q, 40 << 20));
        assert_eq!(a.frames().pages_out(), 0, "pages back in the pool");
    }

    #[test]
    fn any_page_granular_trim_succeeds() {
        let mut a = arena(4096);
        let p = a.map(6 * PAGE);
        assert!(a.unmap(p + PAGE, PAGE), "a page out of the middle");
        assert!(a.unmap(p + 4 * PAGE, 2 * PAGE), "the tail");
        assert_eq!(a.frames().pages_out(), 3);
        assert!(!a.unmap(p + PAGE, PAGE), "already given back");
        assert!(!a.unmap(0x1000, PAGE), "outside the arena");
    }

    #[test]
    fn a_refusal_gives_the_va_back() {
        let mut a = arena(4096);
        let first = a.map(PAGE);
        a.frames().fail_anon_at = Some(first + PAGE);
        assert_eq!(a.map(7 * PAGE), 0);
        assert_eq!(a.frames().pages_out(), 1);
        a.frames().fail_anon_at = None;
        assert_eq!(a.map(7 * PAGE), first + PAGE, "the VA was given back");
    }

    #[test]
    fn the_pool_running_dry_is_a_clean_refusal() {
        let mut a = arena(16);
        assert_ne!(a.map(16 * PAGE), 0);
        assert_eq!(a.map(PAGE), 0);
        assert_eq!(a.frames().pages_out(), 16);
    }

    #[test]
    fn freed_va_is_reused_and_merged() {
        let mut a = arena(1 << 16);
        let ps: Vec<usize> = (0..4).map(|_| a.map(16 * PAGE)).collect();
        assert!(a.unmap(ps[0], 16 * PAGE));
        assert!(a.unmap(ps[1], 16 * PAGE));
        // The two holes merged into one 32-page range.
        let q = a.map(32 * PAGE);
        assert_eq!(q, ps[0]);
        // Giving back the last range pulls the cursor back.
        assert!(a.unmap(ps[3], 16 * PAGE));
        assert!(a.unmap(ps[2], 16 * PAGE));
        assert!(a.unmap(q, 32 * PAGE));
        assert_eq!(a.cursor, BASE);
        assert_eq!(a.nholes, 0);
    }

    #[test]
    fn the_ceiling_holds() {
        let mut a = Arena::new(FakeFrames::new(1 << 20), BASE, BASE + 64 * PAGE);
        assert_ne!(a.map(64 * PAGE), 0);
        assert_eq!(a.map(PAGE), 0);
    }
}
