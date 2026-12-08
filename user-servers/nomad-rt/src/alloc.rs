use core::alloc::{GlobalAlloc, Layout};

use crate::System;

/// # Safety
/// The caller must satisfy the contract of [`GlobalAlloc::alloc`].
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    unsafe { System.alloc(layout) }
}

/// # Safety
/// The caller must satisfy the contract of [`GlobalAlloc::alloc_zeroed`].
pub unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
    unsafe { System.alloc_zeroed(layout) }
}

/// # Safety
/// The caller must satisfy the contract of [`GlobalAlloc::dealloc`].
pub unsafe fn dealloc(ptr: *mut u8, layout: Layout) {
    unsafe { System.dealloc(ptr, layout) }
}

/// # Safety
/// The caller must satisfy the contract of [`GlobalAlloc::realloc`].
pub unsafe fn realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    unsafe { System.realloc(ptr, layout, new_size) }
}
