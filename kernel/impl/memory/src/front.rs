//! Per-CPU front for the kernel heap (2026-12-09).
//!
//! Small blocks (≤ [`MAX_SMALL`] bytes, alignment ≤ [`SMALL_ALIGN`])
//! are cached per CPU in magazines, one per size class: an allocation
//! pops a block its CPU freed earlier, a free pushes it back, and the
//! shared back allocator (talc behind one lock) is only reached on a
//! miss or an overflow. Everything else goes straight to the back.
//!
//! # Correctness
//!
//! * A small block always has the layout of its class
//!   ([`class_layout`]), whichever path made it: the back allocates and
//!   frees it with that layout, so a block freed into any CPU's
//!   magazine, or handed back from one, matches the back's records.
//! * A CPU's cache is guarded by a `try_lock` flag, not by "this CPU
//!   only": an IRQ that allocates while its CPU is inside the cache
//!   (or a thread moved to another CPU midway) finds the flag taken
//!   and uses the back. Nothing ever spins on it.
//! * Until [`FrontHeap::enable`] installs the CPU-id hook (after every
//!   CPU's per-CPU block is live), every request goes to the back.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Largest cached block.
pub const MAX_SMALL: usize = 1024;
/// Largest cached alignment.
pub const SMALL_ALIGN: usize = 16;
/// Size classes: 16, 32, ..., 1024.
const CLASSES: usize = 7;
/// Blocks per magazine.
const MAG: usize = 32;
/// CPUs with a cache (more fall through to the back).
pub const MAX_CPUS: usize = 64;

/// Class index of a small layout, `None` for a large one.
#[inline]
fn class_of(layout: Layout) -> Option<usize> {
    if layout.size() > MAX_SMALL || layout.align() > SMALL_ALIGN {
        return None;
    }
    let size = layout.size().max(16).next_power_of_two();
    Some(size.trailing_zeros() as usize - 4)
}

/// The layout every block of class `c` has towards the back.
#[inline]
fn class_layout(c: usize) -> Layout {
    // SAFETY: power-of-two size ≥ align 16, far below isize::MAX.
    unsafe { Layout::from_size_align_unchecked(16 << c, SMALL_ALIGN) }
}

struct Magazine {
    len: usize,
    slots: [*mut u8; MAG],
}

#[repr(align(64))]
struct CpuCache {
    busy: AtomicBool,
    mags: UnsafeCell<[Magazine; CLASSES]>,
}

impl CpuCache {
    #[allow(clippy::declare_interior_mutable_const)]
    const EMPTY: CpuCache = CpuCache {
        busy: AtomicBool::new(false),
        mags: UnsafeCell::new(
            [const {
                Magazine {
                    len: 0,
                    slots: [ptr::null_mut(); MAG],
                }
            }; CLASSES],
        ),
    };

    /// The magazines, if nobody (this CPU's interrupted self included)
    /// is inside; released by [`Self::leave`].
    #[inline]
    fn enter(&self) -> Option<&mut [Magazine; CLASSES]> {
        if self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return None;
        }
        // SAFETY: the busy flag gives exclusive access until leave.
        Some(unsafe { &mut *self.mags.get() })
    }

    #[inline]
    fn leave(&self) {
        self.busy.store(false, Ordering::Release);
    }
}

/// The heap: per-CPU magazines in front of `B`.
pub struct FrontHeap<B> {
    back: B,
    /// `fn() -> usize` returning the current CPU, 0 = not enabled.
    cpu_hook: AtomicUsize,
    cpus: [CpuCache; MAX_CPUS],
}

// SAFETY: a cache is only touched under its busy flag; the magazines
// hold raw block pointers owned by the heap.
unsafe impl<B: Sync> Sync for FrontHeap<B> {}
// SAFETY: as above; the blocks belong to the heap, not to a thread.
unsafe impl<B: Send> Send for FrontHeap<B> {}

impl<B> FrontHeap<B> {
    pub const fn new(back: B) -> Self {
        Self {
            back,
            cpu_hook: AtomicUsize::new(0),
            cpus: [CpuCache::EMPTY; MAX_CPUS],
        }
    }

    /// Turns the per-CPU front on. `cpu` must work on every CPU that may
    /// allocate from now on.
    pub fn enable(&self, cpu: fn() -> usize) {
        self.cpu_hook.store(cpu as usize, Ordering::Release);
    }

    /// The back allocator.
    pub fn back(&self) -> &B {
        &self.back
    }

    #[inline]
    fn cache(&self) -> Option<&CpuCache> {
        let hook = self.cpu_hook.load(Ordering::Acquire);
        if hook == 0 {
            return None;
        }
        // SAFETY: only `enable` stores a non-zero value, a `fn() -> usize`.
        let cpu: fn() -> usize = unsafe { core::mem::transmute(hook) };
        self.cpus.get(cpu())
    }
}

unsafe impl<B: GlobalAlloc> GlobalAlloc for FrontHeap<B> {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(c) = class_of(layout) else {
            // SAFETY: forwarded contract.
            return unsafe { self.back.alloc(layout) };
        };
        if let Some(cache) = self.cache()
            && let Some(mags) = cache.enter()
        {
            let m = &mut mags[c];
            let hit = if m.len > 0 {
                m.len -= 1;
                m.slots[m.len]
            } else {
                ptr::null_mut()
            };
            cache.leave();
            if !hit.is_null() {
                return hit;
            }
        }
        // SAFETY: class layout, non-zero size.
        unsafe { self.back.alloc(class_layout(c)) }
    }

    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let Some(c) = class_of(layout) else {
            // SAFETY: forwarded contract.
            return unsafe { self.back.dealloc(p, layout) };
        };
        if let Some(cache) = self.cache()
            && let Some(mags) = cache.enter()
        {
            let m = &mut mags[c];
            let kept = m.len < MAG;
            if kept {
                m.slots[m.len] = p;
                m.len += 1;
            }
            cache.leave();
            if kept {
                return;
            }
        }
        // SAFETY: the block was made with its class layout.
        unsafe { self.back.dealloc(p, class_layout(c)) }
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: caller contract; new_size fits isize per GlobalAlloc.
        let new = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        match (class_of(layout), class_of(new)) {
            // Both large: the back may grow in place.
            // SAFETY: forwarded contract.
            (None, None) => unsafe { self.back.realloc(p, layout, new_size) },
            // Same class: the block already has room.
            (Some(a), Some(b)) if a == b => p,
            _ => {
                // SAFETY: new layout valid; copy the smaller length.
                unsafe {
                    let q = self.alloc(new);
                    if !q.is_null() {
                        ptr::copy_nonoverlapping(p, q, layout.size().min(new_size));
                        self.dealloc(p, layout);
                    }
                    q
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::System;
    use std::cell::Cell;
    use std::sync::atomic::AtomicUsize as Counter;
    use std::vec::Vec;

    /// Counts back calls; checks the class discipline.
    struct Back {
        allocs: Counter,
        frees: Counter,
    }

    unsafe impl GlobalAlloc for Back {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            self.allocs.fetch_add(1, Ordering::Relaxed);
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            self.frees.fetch_add(1, Ordering::Relaxed);
            unsafe { System.dealloc(p, l) }
        }
    }

    fn heap() -> FrontHeap<Back> {
        FrontHeap::new(Back { allocs: Counter::new(0), frees: Counter::new(0) })
    }

    std::thread_local! {
        static CPU: Cell<usize> = const { Cell::new(0) };
    }

    fn this_cpu() -> usize {
        CPU.with(|c| c.get())
    }

    #[test]
    fn classes() {
        let l = |s, a| Layout::from_size_align(s, a).unwrap();
        assert_eq!(class_of(l(1, 1)), Some(0));
        assert_eq!(class_of(l(16, 16)), Some(0));
        assert_eq!(class_of(l(17, 8)), Some(1));
        assert_eq!(class_of(l(1024, 8)), Some(6));
        assert_eq!(class_of(l(1025, 8)), None);
        assert_eq!(class_of(l(64, 32)), None);
    }

    #[test]
    fn disabled_front_forwards_everything() {
        let h = heap();
        let l = Layout::from_size_align(24, 8).unwrap();
        unsafe {
            let p = h.alloc(l);
            h.dealloc(p, l);
        }
        assert_eq!(h.back.allocs.load(Ordering::Relaxed), 1);
        assert_eq!(h.back.frees.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_freed_block_is_reused_without_the_back() {
        let h = heap();
        h.enable(this_cpu);
        let l = Layout::from_size_align(100, 8).unwrap();
        unsafe {
            let p = h.alloc(l);
            h.dealloc(p, l);
            let q = h.alloc(l);
            assert_eq!(p, q);
            h.dealloc(q, l);
        }
        assert_eq!(h.back.allocs.load(Ordering::Relaxed), 1);
        assert_eq!(h.back.frees.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_busy_cache_falls_back() {
        let h = heap();
        h.enable(this_cpu);
        let l = Layout::from_size_align(8, 8).unwrap();
        let cache = h.cache().unwrap();
        let _held = cache.enter().unwrap();
        unsafe {
            let p = h.alloc(l);
            h.dealloc(p, l);
        }
        cache.leave();
        assert_eq!(h.back.allocs.load(Ordering::Relaxed), 1);
        assert_eq!(h.back.frees.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn overflow_and_realloc_keep_class_layouts() {
        let h = heap();
        h.enable(this_cpu);
        let l = Layout::from_size_align(40, 8).unwrap();
        unsafe {
            let ps: Vec<*mut u8> = (0..MAG + 8).map(|_| h.alloc(l)).collect();
            for &p in &ps {
                h.dealloc(p, l);
            }
            // 8 overflowed to the back.
            assert_eq!(h.back.frees.load(Ordering::Relaxed), 8);
            let p = h.alloc(l);
            p.write_bytes(0xab, 40);
            let p = h.realloc(p, l, 60); // same class (64)
            assert_eq!(*p.add(39), 0xab);
            let big = h.realloc(p, Layout::from_size_align(60, 8).unwrap(), 4000);
            assert_eq!(*big.add(39), 0xab);
            h.dealloc(big, Layout::from_size_align(4000, 8).unwrap());
        }
    }

    /// Threads stand in for CPUs (several per "CPU" to exercise the
    /// busy flag); blocks are freed on other threads than made them.
    #[test]
    fn concurrent_alloc_free_across_cpus() {
        static H: std::sync::OnceLock<FrontHeap<Back>> = std::sync::OnceLock::new();
        let h = H.get_or_init(heap);
        h.enable(this_cpu);
        let (tx, rx) = std::sync::mpsc::channel::<Vec<(usize, usize)>>();
        let rx = std::sync::Mutex::new(rx);
        std::thread::scope(|s| {
            for t in 0..8usize {
                let tx = tx.clone();
                let rx = &rx;
                s.spawn(move || {
                    CPU.with(|c| c.set(t % 3));
                    for round in 0..200usize {
                        let mut mine = Vec::new();
                        for i in 0..64usize {
                            let size = 1 + (i * 37 + round + t) % 1100;
                            let l = Layout::from_size_align(size, 8).unwrap();
                            let p = unsafe { h.alloc(l) };
                            assert!(!p.is_null());
                            unsafe { p.write_bytes(t as u8, size) };
                            mine.push((p as usize, size));
                        }
                        // Check and free half here, send half away.
                        let away = mine.split_off(32);
                        for (p, size) in mine {
                            let p = p as *mut u8;
                            for k in 0..size {
                                assert_eq!(unsafe { *p.add(k) }, t as u8, "block overwritten");
                            }
                            unsafe { h.dealloc(p, Layout::from_size_align(size, 8).unwrap()) };
                        }
                        tx.send(away).unwrap();
                        if let Ok(batch) = rx.lock().unwrap().try_recv() {
                            for (p, size) in batch {
                                unsafe { h.dealloc(p as *mut u8, Layout::from_size_align(size, 8).unwrap()) };
                            }
                        }
                    }
                });
            }
            drop(tx);
        });
        for batch in rx.into_inner().unwrap() {
            for (p, size) in batch {
                unsafe { h.dealloc(p as *mut u8, Layout::from_size_align(size, 8).unwrap()) };
            }
        }
    }
}
