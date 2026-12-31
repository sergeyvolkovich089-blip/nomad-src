//! The process heap: one [`Heap`] over an [`Arena`] over
//! the kernel's anonymous memory (`MEM_ANON`/`MEM_UNMAP`), behind a lock; the C symbols and the Rust
//! `GlobalAlloc`.
//!
//! ## Arming
//!
//! The heap needs two caps: the memory pool and the process's own
//! address space. The C runtime (libcrt) calls [`init`] with the
//! tranche's `ROLE_POOL` and `ROLE_SELF_AS` before `main`. Until then
//! every allocation returns null.
//!
//! ## The lock
//!
//! A test-and-set word; a waiter yields the CPU (`TASK_YIELD`) instead
//! of spinning hot. dlmalloc's critical sections are short; kernel calls
//! happen only when the heap grows or trims.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::host::{OneOf, Part};
use nomad::SysResult;

use crate::arena::{Arena, Frames};
use crate::{Heap, DEFAULT_BASE, DEFAULT_CEILING, MIN_ALIGN};

/// The kernel frame verbs over the pool and self-AS caps.
pub struct KernelFrames {
    pool: CapHandle,
    pool_kind: CapKind,
    aspace: CapHandle,
    as_kind: CapKind,
}

impl Frames for KernelFrames {
    fn anon(&mut self, va: usize, len: usize) -> bool {
        matches!(
            nomad::mem::mem_anon(
                self.pool,
                self.pool_kind,
                self.aspace,
                self.as_kind,
                va,
                len,
                Rights::READ.union(Rights::WRITE),
            ),
            SysResult::Ok(_)
        )
    }

    fn unmap(&mut self, va: usize, len: usize) -> bool {
        matches!(nomad::mem::mem_unmap_kind(self.aspace, self.as_kind, va, len), SysResult::Ok(_))
    }
}

type ProcessHeap = Heap<Arena<KernelFrames>>;

struct Global {
    lock: AtomicU32,
    armed: AtomicBool,
    heap: UnsafeCell<ProcessHeap>,
}

// SAFETY: every access to `heap` holds `lock`.
unsafe impl Sync for Global {}

/// `init_range` chose the arena: no random slide.
static CUSTOM_RANGE: AtomicBool = AtomicBool::new(false);

/// The arena's random slide: 64 KiB steps, the 64 GiB arena kept below
/// `DEFAULT_BASE + 1 TiB` (2^24 slots minus the arena's own span).
pub const fn heap_shift(word: u64) -> usize {
    const STEP: usize = crate::GRANULARITY;
    const SLOTS: usize = ((1 << 40) - (DEFAULT_CEILING - DEFAULT_BASE)) / STEP;
    (word as usize % SLOTS) * STEP
}

static GLOBAL: OneOf<Global> = OneOf::new(Global {
    lock: AtomicU32::new(0),
    armed: AtomicBool::new(false),
    heap: UnsafeCell::new(Heap::new(Arena::new(
        KernelFrames {
            pool: CapHandle(0),
            pool_kind: CapKind::Ref,
            aspace: CapHandle(0),
            as_kind: CapKind::Ref,
        },
        DEFAULT_BASE,
        DEFAULT_CEILING,
    ))),
});

/// The heap as a part of the process: a library uses the program's.
pub const fn part() -> &'static dyn Part {
    &GLOBAL
}

fn with_heap<T>(unarmed: T, f: impl FnOnce(&mut ProcessHeap) -> T) -> T {
    if !GLOBAL.armed.load(Ordering::Acquire) {
        return unarmed;
    }
    while GLOBAL
        .lock
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        let _ = nomad::task::task_yield();
    }
    // SAFETY: the lock is held.
    let r = f(unsafe { &mut *GLOBAL.heap.get() });
    GLOBAL.lock.store(0, Ordering::Release);
    r
}

/// Arm the heap with the pool and self-AS caps (their kinds as the
/// tranche conveys them: `Ref` for every spawned process). Once only:
/// a second call answers `false` and changes nothing.
pub fn init(pool: CapHandle, pool_kind: CapKind, aspace: CapHandle, as_kind: CapKind) -> bool {
    if GLOBAL.armed.load(Ordering::Acquire) {
        return false;
    }
    // SAFETY: not armed yet, so no allocation can run concurrently;
    // the runtime arms once, before any thread exists.
    let heap = unsafe { &mut *GLOBAL.heap.get() };
    *heap.source().frames() = KernelFrames { pool, pool_kind, aspace, as_kind };
    // ASLR (2026-12-10): the default arena slides by a random multiple
    // of its granularity inside [DEFAULT_BASE, DEFAULT_BASE + 1 TiB)
    // (nothing else maps there); a custom range stays as set, and an
    // unseeded kernel generator leaves the arena where it was.
    if !CUSTOM_RANGE.load(Ordering::Acquire)
        && let Ok(word) = nomad::random::u64()
    {
        let shift = heap_shift(word);
        let _ = heap.source().set_range(DEFAULT_BASE + shift, DEFAULT_CEILING + shift);
    }
    GLOBAL.armed.store(true, Ordering::Release);
    true
}

/// Replace the copied heap's kernel authorities before the child allocates.
pub fn rebind_after_fork(pool: CapHandle, aspace: CapHandle) -> bool {
    with_heap(false, |heap| {
        *heap.source().frames() = KernelFrames {
            pool, pool_kind: CapKind::Ref, aspace, as_kind: CapKind::Ref,
        };
        true
    })
}

pub fn fork_ready() -> bool {
    GLOBAL.armed.load(Ordering::Acquire) && GLOBAL.lock.load(Ordering::Acquire) == 0
}

/// Arm from the loader's tranche page (`arg0` of every spawned server):
/// its `ROLE_POOL` and `ROLE_SELF_AS` entries, conveyed references. The
/// servers' first word at `_start`, before anything allocates.
///
/// # Safety
/// `tranche` is the read-only tranche page the loader mapped for the
/// process's life.
pub unsafe fn init_from_tranche(tranche: usize) -> bool {
    // SAFETY: the caller's contract.
    let page = unsafe { core::slice::from_raw_parts(tranche as *const u8, 4096) };
    let Some(t) = nomad::tranche::Tranche::parse(page) else {
        return false;
    };
    match (t.heap_pool(), t.first(nomad::tranche::ROLE_SELF_AS)) {
        (Some(pool), Some(aspace)) => init(
            nomad::caps::handle_of(pool.handle),
            nomad::caps::kind_of(pool.handle),
            nomad::caps::handle_of(aspace.handle),
            nomad::caps::kind_of(aspace.handle),
        ),
        _ => false,
    }
}

/// Arm with a custom arena range (before the first allocation).
pub fn init_range(base: usize, ceiling: usize) -> bool {
    if GLOBAL.armed.load(Ordering::Acquire) {
        return false;
    }
    CUSTOM_RANGE.store(true, Ordering::Release);
    // SAFETY: as in `init`.
    unsafe { &mut *GLOBAL.heap.get() }.source().set_range(base, ceiling)
}

pub fn malloc(size: usize) -> *mut u8 {
    with_heap(core::ptr::null_mut(), |h| h.malloc(size))
}

pub fn calloc(n: usize, size: usize) -> *mut u8 {
    with_heap(core::ptr::null_mut(), |h| h.calloc(n, size))
}

pub fn realloc(p: *mut u8, size: usize) -> *mut u8 {
    with_heap(core::ptr::null_mut(), |h| h.realloc(p, size))
}

pub fn free(p: *mut u8) {
    if !p.is_null() {
        with_heap((), |h| h.free(p))
    }
}

pub fn aligned_alloc(align: usize, size: usize) -> *mut u8 {
    with_heap(core::ptr::null_mut(), |h| h.aligned_alloc(align, size))
}

pub fn usable_size(p: *mut u8) -> usize {
    with_heap(0, |h| h.usable_size(p))
}

pub fn set_trim_threshold(size: usize) {
    with_heap((), |h| h.set_trim_threshold(size))
}

/// The Rust allocator over the process heap:
/// `#[global_allocator] static A: libmalloc::global::System = libmalloc::global::System;`
pub struct System;

unsafe impl core::alloc::GlobalAlloc for System {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        if layout.align() <= MIN_ALIGN {
            malloc(layout.size())
        } else {
            aligned_alloc(layout.align(), layout.size())
        }
    }

    unsafe fn alloc_zeroed(&self, layout: core::alloc::Layout) -> *mut u8 {
        if layout.align() <= MIN_ALIGN {
            calloc(1, layout.size())
        } else {
            let p = aligned_alloc(layout.align(), layout.size());
            if !p.is_null() {
                // SAFETY: a fresh block of `size` bytes.
                unsafe { core::ptr::write_bytes(p, 0, layout.size()) };
            }
            p
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, _layout: core::alloc::Layout) {
        free(p)
    }

    unsafe fn realloc(&self, p: *mut u8, layout: core::alloc::Layout, new: usize) -> *mut u8 {
        if layout.align() <= MIN_ALIGN {
            return realloc(p, new);
        }
        let q = aligned_alloc(layout.align(), new);
        if !q.is_null() {
            // SAFETY: both blocks hold at least min(old, new) bytes.
            unsafe { core::ptr::copy_nonoverlapping(p, q, layout.size().min(new)) };
            free(p);
        }
        q
    }
}

/// The C symbols (ISO C: C11 + C23's sized frees) and the runtime's
/// arming entry.
#[cfg(all(feature = "c-abi", target_os = "none"))]
mod c {
    use super::*;

    #[unsafe(no_mangle)]
    pub extern "C" fn malloc(size: usize) -> *mut u8 {
        super::malloc(size)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn calloc(n: usize, size: usize) -> *mut u8 {
        super::calloc(n, size)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn realloc(p: *mut u8, size: usize) -> *mut u8 {
        super::realloc(p, size)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn free(p: *mut u8) {
        super::free(p)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn aligned_alloc(align: usize, size: usize) -> *mut u8 {
        super::aligned_alloc(align, size)
    }

    /// C23: the size is a hint the heap does not need.
    #[unsafe(no_mangle)]
    pub extern "C" fn free_sized(p: *mut u8, _size: usize) {
        super::free(p)
    }

    /// C23.
    #[unsafe(no_mangle)]
    pub extern "C" fn free_aligned_sized(p: *mut u8, _align: usize, _size: usize) {
        super::free(p)
    }

    /// The runtime's arming entry (libcrt, or a C program's own start):
    /// the pool and self-AS caps as the tranche conveys them (`Ref`).
    #[unsafe(no_mangle)]
    pub extern "C" fn __nomad_malloc_init(pool: u64, aspace: u64) -> i32 {
        if super::init(
            CapHandle(pool as usize),
            CapKind::Ref,
            CapHandle(aspace as usize),
            CapKind::Ref,
        ) {
            0
        } else {
            -1
        }
    }

    /// The usable size of a block (libposix's `malloc_usable_size`).
    #[unsafe(no_mangle)]
    pub extern "C" fn __nomad_malloc_usable_size(p: *mut u8) -> usize {
        super::usable_size(p)
    }

    /// The trim threshold (libposix's `mallopt`).
    #[unsafe(no_mangle)]
    pub extern "C" fn __nomad_malloc_trim_threshold(size: usize) {
        super::set_trim_threshold(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_heap_slide_keeps_the_arena_inside_its_terabyte() {
        for w in [0u64, 1, u64::MAX, 0xdead_beef_cafe_f00d] {
            let s = heap_shift(w);
            assert_eq!(s % crate::GRANULARITY, 0);
            assert!(DEFAULT_CEILING + s <= DEFAULT_BASE + (1 << 40));
        }
        assert_ne!(heap_shift(1), heap_shift(2));
    }
}
