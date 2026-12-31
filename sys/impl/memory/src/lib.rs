#![no_std]

#[cfg(test)]
extern crate std;

use core::{alloc::Layout, ptr::NonNull};

use attachable_slab_allocator::{Result, SlabError, define_allocation_hooks};

use crate::page_manager::ALLOCATOR;

pub mod front;
pub mod gallocator;
pub mod page_manager;
pub mod reserve;
pub mod user_frames;

fn slab_hook_alloc(layout: Layout) -> Option<NonNull<u8>> {
    ALLOCATOR
        .get()
        .expect("Page allocator uninitialized")
        .alloc_layout_ptr(layout)
}

fn slab_hook_dealloc(ptr: NonNull<u8>, layout: Layout) -> Result<()> {
    ALLOCATOR
        .get()
        .expect("Page allocator uninitialized")
        .free_layout_ptr(ptr, layout)
        .map_err(|_| SlabError::InvalidPointer)
}

define_allocation_hooks!(slab_hook_alloc, slab_hook_dealloc);
