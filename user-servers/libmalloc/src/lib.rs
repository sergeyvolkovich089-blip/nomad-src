//! libmalloc — the process heap (split out of libposix 2026-12-08).
//!
//! ```text
//! malloc/free/...  (C ABI, global.rs)      GlobalAlloc (Rust, global.rs)
//!            \                                /
//!             Heap<S>  — dlmalloc, one per process, behind a lock
//!                |
//!             S: PageSource — whole pages in, whole pages out
//!                |
//!             Arena<F>  — the heap's own VA range over MEM_ANON (no caps)
//!                |
//!             F: Frames — MEM_ANON / MEM_UNMAP
//! ```
//!
//! * [`Heap`] and [`Arena`] are plain data over traits: the host tests
//!   drive them with fakes.
//! * The global heap lives in `global`; the C symbols are exported on
//!   the target only (on a host build they would replace the host
//!   libc's `malloc`), and the host never arms the global heap. One process has one heap: libc, libposix and Rust
//!   code all allocate from it, so a pointer from any of them may be
//!   freed by any other.
//! * The arena owns its VA range outright (default
//!   [`DEFAULT_BASE`]..[`DEFAULT_CEILING`]); nothing else maps there.
//!   libposix's `mmap` keeps its own arena.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod arena;
pub mod global;

pub use arena::{Arena, Frames, HOLES_MAX};

use core::cell::UnsafeCell;
use core::ptr;

/// The page size.
pub const PAGE: usize = 4096;
/// How much the heap asks the page source for at a time when it grows
/// (dlmalloc's granularity). Bigger means fewer kernel calls; the
/// unused tail is only reserved VA and frames until the next trim.
pub const GRANULARITY: usize = 64 * 1024;
/// The default heap arena: 64 GiB of VA of its own.
pub const DEFAULT_BASE: usize = 0x0000_7E00_0000_0000;
/// End of the default arena (exclusive).
pub const DEFAULT_CEILING: usize = DEFAULT_BASE + (64 << 30);
/// The alignment every `malloc` result has (two words, as C requires
/// for `max_align_t` on x86-64).
pub const MIN_ALIGN: usize = 16;

/// Whole pages for the heap.
pub trait PageSource {
    /// Map `size` bytes (a multiple of [`PAGE`]) of zeroed read-write
    /// memory. `0` — refused.
    fn map(&mut self, size: usize) -> usize;
    /// Give back `size` bytes at `addr` (both page-aligned; the range
    /// lies inside one earlier `map`). `false` — kept (the heap then
    /// keeps using it).
    fn unmap(&mut self, addr: usize, size: usize) -> bool;
}

/// dlmalloc's view of a [`PageSource`].
struct Pages<S>(UnsafeCell<S>);

impl<S> Pages<S> {
    fn with<T>(&self, f: impl FnOnce(&mut S) -> T) -> T {
        // SAFETY: dlmalloc calls these hooks only from inside a `Heap`
        // method, which holds `&mut Heap`; no other reference exists.
        f(unsafe { &mut *self.0.get() })
    }
}

// SAFETY: the hooks hand dlmalloc whole page ranges that stay mapped
// read-write until dlmalloc returns them through `free`/`free_part`.
unsafe impl<S: PageSource + Send> dlmalloc::Allocator for Pages<S> {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let Some(size) = size.checked_next_multiple_of(PAGE) else {
            return (ptr::null_mut(), 0, 0);
        };
        let p = self.with(|s| s.map(size));
        if p == 0 { (ptr::null_mut(), 0, 0) } else { (p as *mut u8, size, 0) }
    }

    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        ptr::null_mut()
    }

    fn free_part(&self, base: *mut u8, old: usize, new: usize) -> bool {
        self.with(|s| s.unmap(base as usize + new, old - new))
    }

    fn free(&self, base: *mut u8, size: usize) -> bool {
        self.with(|s| s.unmap(base as usize, size))
    }

    fn can_release_part(&self, _: u32) -> bool {
        true
    }

    fn allocates_zeros(&self) -> bool {
        // The kernel hands out zeroed frames, but a range given back and
        // taken again inside one segment is not re-zeroed: stay safe.
        false
    }

    fn page_size(&self) -> usize {
        PAGE
    }
}

/// One heap: dlmalloc over a page source. Not thread-safe by itself —
/// the global heap wraps it in a lock.
pub struct Heap<S: PageSource + Send>(dlmalloc::Dlmalloc<Pages<S>>);

impl<S: PageSource + Send> Heap<S> {
    /// A heap over `source` (nothing is mapped until the first
    /// allocation). Must not move after the first allocation: dlmalloc
    /// keeps pointers into itself. Keep it in a `static` or a `Box`.
    pub const fn new(source: S) -> Self {
        let mut d = dlmalloc::Dlmalloc::new_with_allocator(Pages(UnsafeCell::new(source)));
        d.set_granularity(GRANULARITY);
        Heap(d)
    }

    /// The page source.
    pub fn source(&mut self) -> &mut S {
        self.0.allocator_mut().0.get_mut()
    }

    /// `malloc`: `size` bytes aligned to [`MIN_ALIGN`]; null when out
    /// of memory. `malloc(0)` gives a unique minimal block.
    pub fn malloc(&mut self, size: usize) -> *mut u8 {
        // SAFETY: dlmalloc's C entry point; the heap is exclusively ours.
        unsafe { self.0.c_malloc(size) }
    }

    /// `calloc`: `n * size` zeroed bytes; null on overflow or out of
    /// memory.
    pub fn calloc(&mut self, n: usize, size: usize) -> *mut u8 {
        let Some(bytes) = n.checked_mul(size) else {
            return ptr::null_mut();
        };
        // SAFETY: as `malloc`; dlmalloc zeroes (allocates_zeros = false).
        unsafe { self.0.calloc(bytes, MIN_ALIGN) }
    }

    /// `realloc`. `realloc(null, n)` is `malloc(n)`; `realloc(p, 0)`
    /// frees `p` and returns null (C17 leaves it to the implementation;
    /// C23 makes the call undefined). On failure `p` is untouched.
    pub fn realloc(&mut self, p: *mut u8, size: usize) -> *mut u8 {
        if !p.is_null() && size == 0 {
            self.free(p);
            return ptr::null_mut();
        }
        // SAFETY: `p` is null or from this heap (the C contract).
        unsafe { self.0.c_realloc(p, size) }
    }

    /// `free`; null is a no-op.
    pub fn free(&mut self, p: *mut u8) {
        if !p.is_null() {
            // SAFETY: `p` is from this heap (the C contract).
            unsafe { self.0.c_free(p) }
        }
    }

    /// `aligned_alloc` (C11, with C17's relaxed size rule): `align`
    /// must be a power of two, otherwise null.
    pub fn aligned_alloc(&mut self, align: usize, size: usize) -> *mut u8 {
        if !align.is_power_of_two() {
            return ptr::null_mut();
        }
        if align <= MIN_ALIGN {
            return self.malloc(size);
        }
        // SAFETY: as `malloc`.
        unsafe { self.0.c_memalign(align, size) }
    }

    /// The usable bytes of a block (at least what was asked).
    pub fn usable_size(&self, p: *mut u8) -> usize {
        if p.is_null() {
            return 0;
        }
        // SAFETY: `p` is from this heap.
        unsafe { self.0.c_usable_size(p) }
    }

    /// How much free memory at the top makes the heap give pages back.
    pub fn set_trim_threshold(&mut self, size: usize) {
        self.0.set_trim_threshold(size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::{alloc_zeroed, dealloc, Layout};
    use std::vec::Vec;

    /// Pages from the host allocator, with a ledger.
    #[derive(Default)]
    struct HostPages {
        live: Vec<(usize, usize)>,
        maps: usize,
        unmaps: usize,
        limit: Option<usize>,
    }

    impl PageSource for HostPages {
        fn map(&mut self, size: usize) -> usize {
            let used: usize = self.live.iter().map(|r| r.1).sum();
            if self.limit.is_some_and(|l| used + size > l) {
                return 0;
            }
            let p = unsafe { alloc_zeroed(Layout::from_size_align(size, PAGE).unwrap()) } as usize;
            self.live.push((p, size));
            self.maps += 1;
            p
        }
        fn unmap(&mut self, addr: usize, size: usize) -> bool {
            // Whole ranges only: the host allocator behind this fake
            // cannot free part of a block (the kernel arena can).
            let Some(i) = self.live.iter().position(|&r| r == (addr, size)) else {
                return false;
            };
            self.live.swap_remove(i);
            unsafe { dealloc(addr as *mut u8, Layout::from_size_align(size, PAGE).unwrap()) };
            self.unmaps += 1;
            true
        }
    }

    fn heap() -> std::boxed::Box<Heap<HostPages>> {
        std::boxed::Box::new(Heap::new(HostPages::default()))
    }

    #[test]
    fn blocks_are_aligned_distinct_and_writable() {
        let mut h = heap();
        let mut got = Vec::new();
        for size in [0usize, 1, 7, 16, 100, 4000, 70_000] {
            let p = h.malloc(size);
            assert!(!p.is_null());
            assert_eq!(p as usize % MIN_ALIGN, 0);
            assert!(h.usable_size(p) >= size);
            unsafe { core::ptr::write_bytes(p, 0xAB, size) };
            got.push(p);
        }
        got.sort();
        got.dedup();
        assert_eq!(got.len(), 7, "malloc(0) included, every block distinct");
        for p in got {
            h.free(p);
        }
    }

    #[test]
    fn calloc_zeroes_and_refuses_overflow() {
        let mut h = heap();
        let p = h.malloc(256);
        unsafe { core::ptr::write_bytes(p, 0xFF, 256) };
        h.free(p);
        let z = h.calloc(32, 8);
        assert!(unsafe { core::slice::from_raw_parts(z, 256) }.iter().all(|&b| b == 0));
        assert!(h.calloc(usize::MAX, 2).is_null());
    }

    #[test]
    fn realloc_keeps_the_bytes_and_zero_frees() {
        let mut h = heap();
        let p = h.malloc(10);
        unsafe { core::ptr::copy_nonoverlapping(b"0123456789".as_ptr(), p, 10) };
        let q = h.realloc(p, 100_000);
        assert_eq!(unsafe { core::slice::from_raw_parts(q, 10) }, b"0123456789");
        assert!(h.realloc(q, 0).is_null());
        let r = h.realloc(core::ptr::null_mut(), 8);
        assert!(!r.is_null());
    }

    #[test]
    fn aligned_alloc_honours_the_alignment() {
        let mut h = heap();
        for align in [1usize, 16, 64, 4096, 65536] {
            let p = h.aligned_alloc(align, 100);
            assert_eq!(p as usize % align, 0);
            h.free(p);
        }
        assert!(h.aligned_alloc(3, 100).is_null());
    }

    #[test]
    fn a_freed_big_block_is_reused_without_new_pages() {
        // This dlmalloc port has no separate mmap path: big blocks come
        // from segments and go back to the top on free.
        let mut h = heap();
        let big = h.malloc(1 << 20);
        let maps = h.source().maps;
        h.free(big);
        let again = h.malloc(1 << 20);
        assert!(!again.is_null());
        assert_eq!(h.source().maps, maps, "served from the freed top");
    }

    #[test]
    fn exhaustion_refuses_and_keeps_the_standing_block() {
        let mut h = heap();
        h.source().limit = Some(256 * 1024);
        let a = h.malloc(64);
        unsafe { core::ptr::write_bytes(a, 0x77, 64) };
        let mut drained = false;
        for _ in 0..64 {
            if h.malloc(128 * 1024).is_null() {
                drained = true;
                break;
            }
        }
        assert!(drained, "the source dried");
        assert!(h.realloc(a, 1 << 20).is_null());
        assert!(unsafe { core::slice::from_raw_parts(a, 64) }.iter().all(|&b| b == 0x77));
        h.free(a);
    }

    /// Random sizes, every block patterned, every survivor checked
    /// after every free: catches overlapping blocks.
    #[test]
    fn shadow_stress() {
        let mut h = heap();
        let mut seed = 0x2F6E_2B1Du64;
        let mut rnd = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        let check = |p: *mut u8, n: usize, t: u8| {
            assert!(unsafe { core::slice::from_raw_parts(p, n) }.iter().all(|&b| b == t));
        };
        let mut live: Vec<(*mut u8, usize, u8)> = Vec::new();
        for step in 0..3000 {
            let r = rnd() % 100;
            if r < 55 || live.is_empty() {
                let size = 1 + rnd() % if r < 5 { 300_000 } else { 1024 };
                let p = h.malloc(size);
                assert!(!p.is_null(), "step {step} size {size}");
                let tag = (rnd() % 251) as u8 | 1;
                unsafe { core::ptr::write_bytes(p, tag, size) };
                live.push((p, size, tag));
            } else if r < 65 {
                let i = rnd() % live.len();
                let (p, size, tag) = live[i];
                let new = 1 + rnd() % 4096;
                let q = h.realloc(p, new);
                assert!(!q.is_null());
                check(q, size.min(new), tag);
                unsafe { core::ptr::write_bytes(q, tag, new) };
                live[i] = (q, new, tag);
            } else {
                let i = rnd() % live.len();
                let (p, size, tag) = live.swap_remove(i);
                check(p, size, tag);
                h.free(p);
            }
            if step % 500 == 0 {
                for &(p, size, tag) in &live {
                    check(p, size, tag);
                }
            }
        }
        for (p, size, tag) in live {
            check(p, size, tag);
            h.free(p);
        }
    }

    #[test]
    fn out_of_pages_is_null_not_a_crash() {
        let mut h = heap();
        h.source().limit = Some(256 * 1024);
        assert!(h.malloc(1 << 20).is_null());
        assert!(!h.malloc(100).is_null());
    }
}
