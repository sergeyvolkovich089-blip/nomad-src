//! The pool-backed heap — the growing bump over the birthright pool
//! (the dev server's `heap` module's twin over this crate's seam):
//! pages are drawn from the pool and mapped on demand, the VA frontier
//! walks forward, and the server's arena is bounded by the pool's own
//! quota instead of a compiled-in constant.
//!
//! The pages are anonymous (`MEM_ANON`, 2026-12-08): one kernel call
//! per growth step, any page count, no frame cap (a cap per chunk hit
//! `CAP_LIMIT` on the stand). The heap never shrinks; the pool's quota
//! is the budget. The allocation path is
//! single-threaded (the server's documented world — one run loop, no
//! re-entrancy), so the cursor is a plain word, not an atomic dance.
//!
//! **Runs only on the nomad target** over the real kernel seam; the
//! host tests drive the same logic over the recording fake.

use core::alloc::Layout;
use core::ffi::c_void;

use crate::transport::KernelSeam;

/// The heap's VA base — above the frame window's `0x0000_5…` bump,
/// far below the userspace stacks (the per-server VA discipline).
pub const HEAP_VA_BASE: u64 = 0x0000_7D00_0000_0000;

/// The heap's smallest growth step in pages (64 KiB).
pub const CHUNK_PAGES: usize = 16;

/// The mapping granularity (the frame allocator's own).
const PAGE: usize = 4096;

/// The growing bump over the birthright pool.
pub struct MappingBump {
    /// The bytes handed out (the bump cursor).
    cursor: usize,
    /// The bytes with kernel mappings behind them (the frontier;
    /// `cursor <= mapped`, both page-granular at the frontier).
    mapped: usize,
}

impl MappingBump {
    /// An empty heap (the pages draw through the seam the composition
    /// root arms it with — the real adapter's own proc and pool caps).
    pub fn new() -> Self {
        Self { cursor: 0, mapped: 0 }
    }

    /// How many pool pages the heap has drawn (the diagnostics word:
    /// the pool's own quota is the ceiling).
    pub fn pages_drawn(&self) -> usize {
        self.mapped / PAGE
    }

    /// One allocation: reserve under the layout, map the pages the
    /// reservation newly crosses (one `MEM_ANON` of at least
    /// [`CHUNK_PAGES`] pages), and answer the VA. A kernel that refuses
    /// (the pool drawn empty, a mapping refused) answers null — the
    /// cursor and the frontier do not move (the kernel leaves no trace).
    pub fn alloc<K: KernelSeam>(&mut self, kernel: &mut K, layout: Layout) -> *mut c_void {
        let align = layout.align().max(1);
        let Some(aligned) = self.cursor.checked_add(align - 1).map(|a| a & !(align - 1)) else {
            return core::ptr::null_mut();
        };
        let Some(end) = aligned.checked_add(layout.size()) else {
            return core::ptr::null_mut();
        };
        if self.mapped < end {
            let pages = (end - self.mapped).div_ceil(PAGE).max(CHUNK_PAGES);
            if kernel
                .heap_anon(HEAP_VA_BASE + self.mapped as u64, pages as u64)
                .is_err()
            {
                return core::ptr::null_mut();
            }
            self.mapped += pages * PAGE;
        }
        self.cursor = end;
        (HEAP_VA_BASE + aligned as u64) as *mut c_void
    }
}

impl Default for MappingBump {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::transport::fake::FakeKernel;

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn the_heap_grows_a_chunk_per_frontier_crossing_never_per_alloc() {
        let mut kernel = FakeKernel::new();
        let mut heap = MappingBump::new();

        // A small allocation: one chunk maps, the cursor bumps inside
        // it — the second small allocation draws nothing.
        let a = heap.alloc(&mut kernel, layout(64, 8)) as u64;
        assert_eq!(a, HEAP_VA_BASE);
        let b = heap.alloc(&mut kernel, layout(64, 8)) as u64;
        assert_eq!(b, HEAP_VA_BASE + 64);
        assert_eq!(heap.pages_drawn(), CHUNK_PAGES, "one chunk for both");

        // Filling the chunk and crossing it: one more draw, mapped at
        // the frontier's next VA.
        let c = heap.alloc(&mut kernel, layout(CHUNK_PAGES * PAGE, 16)) as u64;
        assert_eq!(c, HEAP_VA_BASE + 128, "the 16-alignment of the cursor");
        assert_eq!(heap.pages_drawn(), 2 * CHUNK_PAGES);
        assert!(kernel.calls.iter().any(|k| matches!(
            k,
            crate::transport::fake::Call::HeapAnon { virt, .. }
                if *virt == HEAP_VA_BASE + (CHUNK_PAGES * PAGE) as u64
        )));
        let heap_maps = kernel.calls.iter().filter(|k| matches!(k, crate::transport::fake::Call::HeapAnon { .. })).count();
        assert_eq!(heap_maps, 2, "one kernel call per step, not per page");
    }

    #[test]
    fn a_large_reservation_draws_exactly_its_pages() {
        let mut kernel = FakeKernel::new();
        let mut heap = MappingBump::new();
        let a = heap.alloc(&mut kernel, layout(40 * PAGE, 8));
        assert!(!a.is_null());
        assert_eq!(heap.pages_drawn(), 40, "no power-of-two rounding");
    }

    #[test]
    fn a_refusing_kernel_answers_null_and_never_moves_the_cursor() {
        let mut kernel = FakeKernel::new();
        let mut heap = MappingBump::new();
        // The first step passes (the fake refuses once more effects
        // than `fail_after` are recorded), every later one refuses.
        kernel.fail_after(0);
        let a = heap.alloc(&mut kernel, layout(64, 8));
        assert!(!a.is_null(), "the first chunk maps");
        // The frontier now refuses every draw: the crossing
        // reservation answers null, the cursor unmoved — and the
        // *mapped* frontier still serves what fits inside it.
        let b = heap.alloc(&mut kernel, layout(PAGE * CHUNK_PAGES, 8));
        assert!(b.is_null());
        let c = heap.alloc(&mut kernel, layout(16, 8)) as u64;
        assert_eq!(c, HEAP_VA_BASE + 64, "the cursor never moved past the refusal");
        // A crossing reservation still refuses: the pool is dry.
        let d = heap.alloc(&mut kernel, layout(PAGE * CHUNK_PAGES, 8));
        assert!(d.is_null());
    }
}
