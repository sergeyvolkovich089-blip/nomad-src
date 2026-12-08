//! The pool-backed heap — the bump that **grows**: pages are drawn
//! from the birthright pool and mapped on demand, the VA frontier
//! walks forward, and the server's arena is bounded by the pool's own
//! quota instead of a compiled-in constant (the 256 KiB static bump
//! was a silent ceiling: a registry outgrowing it meant a ud2 in the
//! middle of the boot, and the supervision respawn paths are exactly
//! the growth the ceiling had no room for).
//!
//! The pages are anonymous (`MEM_ANON`, 2026-12-08): one kernel call per
//! growth step, any page count, no frame cap — the heap no longer
//! spends the cap table (srv-fs and srv-dev hit `CAP_LIMIT` on the stand
//! with a cap per chunk). The heap never shrinks; the pool's quota is
//! the budget. The allocation path is single-threaded (the server's
//! documented world — one run loop, no re-entrancy), so the cursor is a
//! plain word, not an atomic dance.
//!
//! **Runs only in Mimoza ring 3** over the real kernel seam; the host
//! tests drive the same logic over the recording fake — the growth
//! (a step per frontier crossing, never per allocation), the refusal
//! (a kernel that stops drawing answers null), and the alignment
//! (the cursor honors every layout, the frontier stays page-straight).

use crate::transport::{map_flags, KernelSeam};
use core::alloc::Layout;
use core::ffi::c_void;

/// The heap's VA base — above every server window (the FS, table,
/// quiesce, ECAM and ledger pages all live in `0x0000_4…`), far below
/// the userspace stacks.
pub const HEAP_VA_BASE: u64 = 0x0000_7D00_0000_0000;

/// The mapping granularity (the frame allocator's own).
const PAGE: usize = 4096;

/// The heap's smallest growth step in pages (64 KiB).
pub const CHUNK_PAGES: usize = 16;

/// The growing bump over the birthright pool.
pub struct MappingBump {
    proc: u64,
    pool: u64,
    /// The bytes handed out (the bump cursor).
    cursor: usize,
    /// The bytes with kernel mappings behind them (the frontier;
    /// `cursor <= mapped`, both page-granular at the frontier).
    mapped: usize,
}

impl MappingBump {
    /// An empty heap armed with the birthright authorities (the
    /// server's own proc cap — the mappings land in its space — and
    /// the pool cap the pages draw from).
    pub fn new(proc: u64, pool: u64) -> Self {
        Self { proc, pool, cursor: 0, mapped: 0 }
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
                .anon(
                    self.pool,
                    self.proc,
                    HEAP_VA_BASE + self.mapped as u64,
                    pages as u64,
                    map_flags::READ | map_flags::WRITE,
                )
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

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::transport::fake::{Call as KCall, FakeKernel};

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn the_heap_grows_a_chunk_per_frontier_crossing_never_per_alloc() {
        let mut kernel = FakeKernel::new();
        let mut heap = MappingBump::new(0x50, 0x888);

        // A small allocation: one step maps, the cursor bumps inside
        // it — the second small allocation draws nothing.
        let a = heap.alloc(&mut kernel, layout(64, 8)) as u64;
        assert_eq!(a, HEAP_VA_BASE);
        let b = heap.alloc(&mut kernel, layout(64, 8)) as u64;
        assert_eq!(b, HEAP_VA_BASE + 64);
        assert_eq!(heap.pages_drawn(), CHUNK_PAGES, "one chunk for both");
        let draws = kernel.calls.iter().filter(|c| matches!(c, KCall::Anon { .. })).count();
        assert_eq!(draws, 1);

        // Crossing the chunk: one more draw, mapped at the next VA.
        let c = heap.alloc(&mut kernel, layout(CHUNK_PAGES * PAGE, 16)) as u64;
        assert_eq!(c, HEAP_VA_BASE + 128, "the 16-alignment of the cursor");
        assert_eq!(heap.pages_drawn(), 2 * CHUNK_PAGES);
        assert!(kernel.calls.iter().any(|k| matches!(
            k,
            KCall::Anon { proc: 0x50, pool: 0x888, virt, .. }
                if *virt == HEAP_VA_BASE + (CHUNK_PAGES * PAGE) as u64
        )));
        let draws = kernel.calls.iter().filter(|c| matches!(c, KCall::Anon { .. })).count();
        assert_eq!(draws, 2);
        assert!(
            !kernel.calls.iter().any(|c| matches!(c, KCall::PoolAlloc { .. } | KCall::Map { .. })),
            "no frame caps behind the heap"
        );
    }

    #[test]
    fn a_large_allocation_is_one_step_of_its_own_size() {
        let mut kernel = FakeKernel::new();
        let mut heap = MappingBump::new(0x50, 0x888);
        let big = 300 * PAGE + 1; // not a power of two, past the old 4 MiB order ceiling is fine too
        assert!(!heap.alloc(&mut kernel, layout(big, 8)).is_null());
        assert_eq!(heap.pages_drawn(), 301);
        assert!(kernel.calls.iter().any(|k| matches!(k, KCall::Anon { pages: 301, .. })));
    }

    #[test]
    fn alignment_honors_the_layout_and_the_frontier_stays_straight() {
        let mut kernel = FakeKernel::new();
        let mut heap = MappingBump::new(0x50, 0x888);
        let _ = heap.alloc(&mut kernel, layout(100, 1));
        let at = heap.alloc(&mut kernel, layout(8, 4096)) as u64;
        assert_eq!(at % 4096, 0, "the returned VA honors the layout");
        assert_eq!(at, HEAP_VA_BASE + 4096, "the first free aligned slot");
        // Both fit the first chunk.
        assert_eq!(heap.pages_drawn(), CHUNK_PAGES);
    }

    #[test]
    fn a_refusing_kernel_answers_null_and_never_moves_the_cursor() {
        let mut kernel = FakeKernel::new();
        let mut heap = MappingBump::new(0x50, 0x888);
        // The first step passes (the fake refuses once more effects
        // than `fail_after` are recorded), every later one refuses.
        kernel.fail_after(0);
        let a = heap.alloc(&mut kernel, layout(64, 8));
        assert!(!a.is_null(), "the first chunk maps");
        let b = heap.alloc(&mut kernel, layout(PAGE * CHUNK_PAGES, 8));
        assert!(b.is_null());
        let c = heap.alloc(&mut kernel, layout(16, 8)) as u64;
        assert_eq!(c, HEAP_VA_BASE + 64, "the cursor never moved past the refusal");
        let d = heap.alloc(&mut kernel, layout(PAGE * CHUNK_PAGES, 8));
        assert!(d.is_null());
    }
}
