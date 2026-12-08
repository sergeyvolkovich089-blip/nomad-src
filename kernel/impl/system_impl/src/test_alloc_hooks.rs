//! Тестовые хуки slab-аллокатора.
//!
//! `attachable-slab-allocator` объявляет два символа как обязательные для
//! линковки, а определяет их ровно один бинарник (`define_allocation_hooks!`).
//! В прод-сборке это `memory_allocator` (`impl/memory/src/lib.rs`), но
//! `system_impl` линкует `task_manager`, который использует slab, а `cfg(test)`
//! на зависимости не распространяется — поэтому хуки `task_manager` в наш
//! тестовый бинарник не попадают и его приходится обеспечивать самому.
//!
//! Если какой-то тестовый бинарник однажды слинкует и `system_impl`, и
//! `memory_allocator`, символы задвоятся — тогда этот модуль надо удалить и
//! полагаться на хуки `memory_allocator`.
#![cfg(test)]

use alloc::alloc::{alloc, dealloc};
use attachable_slab_allocator::{Result, define_allocation_hooks};
use core::{alloc::Layout, ptr::NonNull};

/// Функции обязаны быть safe: макрос вызывает их внутри `unsafe extern fn`
/// без своего unsafe-блока (edition 2024 снял неявный блок).
fn slab_raw_alloc(layout: Layout) -> Option<NonNull<u8>> {
    // `alloc` с нулевым размером — UB по контракту аллокатора.
    if layout.size() == 0 {
        return None;
    }
    // SAFETY: layout ненулевого размера; `alloc` возвращает указатель,
    // выровненный по `layout.align()`, либо null.
    NonNull::new(unsafe { alloc(layout) })
}

fn slab_raw_dealloc(ptr: NonNull<u8>, layout: Layout) -> Result<()> {
    // SAFETY: ptr выдан `slab_raw_alloc` с этим же layout.
    unsafe { dealloc(ptr.as_ptr(), layout) };
    Ok(())
}

define_allocation_hooks!(slab_raw_alloc, slab_raw_dealloc);
