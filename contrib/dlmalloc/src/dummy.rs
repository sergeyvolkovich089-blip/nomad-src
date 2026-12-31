//! The port's own System: the dummy that answers nothing — the target
//! supplies its real [`crate::Allocator`] through
//! `Dlmalloc::new_with_allocator` (libposix maps segments through the
//! userspace memory APIs), so the DEFAULT `System` carries no platform
//! code at all.
//!
//! The host-test backing (the `#[cfg(test)]` half below): the upstream
//! allocator tests exercise real malloc/free traffic against
//! `System::new()`, and the null dummy honestly fails every allocation
//! they make — so the test build backs the same type with the host's
//! own allocator (a `Layout`-exact alloc/dealloc pair; a 4 KiB page
//! word — the granularity tests read `page_size()` as their base). The
//! target (`--target` builds, cfg(test) off) keeps the null dummy
//! verbatim.

use crate::Allocator;
use core::ptr;

pub struct System {
    _priv: (),
}

impl System {
    pub const fn new() -> System {
        System { _priv: () }
    }
}

#[cfg(not(test))]
unsafe impl Allocator for System {
    fn alloc(&self, _size: usize) -> (*mut u8, usize, u32) {
        (ptr::null_mut(), 0, 0)
    }

    fn remap(&self, _ptr: *mut u8, _oldsize: usize, _newsize: usize, _can_move: bool) -> *mut u8 {
        ptr::null_mut()
    }

    fn free_part(&self, _ptr: *mut u8, _oldsize: usize, _newsize: usize) -> bool {
        false
    }

    fn free(&self, _ptr: *mut u8, _size: usize) -> bool {
        false
    }

    fn can_release_part(&self, _flags: u32) -> bool {
        false
    }

    fn allocates_zeros(&self) -> bool {
        false
    }

    fn page_size(&self) -> usize {
        1
    }
}

/// The host-test backing: one segment = one host allocation, rounded
/// to the malloc alignment (the size THIS half answers is the size the
/// allocator passes back to `free` — an exact `Layout` pair).
#[cfg(test)]
unsafe impl Allocator for System {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        use std::alloc::{Layout, alloc};
        let size = (size + 15) & !15;
        let Ok(layout) = Layout::from_size_align(size, 16) else {
            return (ptr::null_mut(), 0, 0);
        };
        // SAFETY: the layout is non-zero (the caller asked for a
        // segment) and 16-aligned — the malloc alignment word.
        let p = unsafe { alloc(layout) };
        if p.is_null() {
            return (ptr::null_mut(), 0, 0);
        }
        (p, size, 0)
    }

    fn remap(&self, ptr: *mut u8, oldsize: usize, newsize: usize, _can_move: bool) -> *mut u8 {
        use std::alloc::{Layout, alloc, dealloc};
        let (oldsize, newsize) = ((oldsize + 15) & !15, (newsize + 15) & !15);
        if newsize == 0 {
            return ptr::null_mut();
        }
        let (Ok(old), Ok(new)) = (
            Layout::from_size_align(oldsize, 16),
            Layout::from_size_align(newsize, 16),
        ) else {
            return ptr::null_mut();
        };
        // SAFETY: the moving remap — a fresh segment, the bytes copied,
        // the old one released with the exact layout it answered.
        let p = unsafe { alloc(new) };
        if p.is_null() {
            return ptr::null_mut();
        }
        unsafe {
            core::ptr::copy_nonoverlapping(ptr, p, oldsize.min(newsize));
            dealloc(ptr, old);
        }
        p
    }

    fn free_part(&self, _ptr: *mut u8, _oldsize: usize, _newsize: usize) -> bool {
        false // segments never shrink (the trim path tolerates a no)
    }

    fn free(&self, ptr: *mut u8, size: usize) -> bool {
        use std::alloc::{Layout, dealloc};
        if ptr.is_null() {
            return false;
        }
        let size = (size + 15) & !15;
        let Ok(layout) = Layout::from_size_align(size, 16) else {
            return false;
        };
        // SAFETY: the exact layout `alloc` answered for this pointer.
        unsafe { dealloc(ptr, layout) };
        true
    }

    fn can_release_part(&self, _flags: u32) -> bool {
        false
    }

    fn allocates_zeros(&self) -> bool {
        false // the host allocator makes no zero promise
    }

    fn page_size(&self) -> usize {
        4096 // a power of two — the tests' granularity base
    }
}
