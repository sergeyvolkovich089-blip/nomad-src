//! `libmalloc.a`: the C symbols of [`libmalloc`] (`malloc`, `free`, …,
//! `__nomad_malloc_init`) packaged for a C link. Rust programs take the
//! heap through the rlib; this crate only adds what a static library
//! needs on its own — a panic handler.

#![no_std]

#[cfg(target_os = "none")]
extern crate alloc;

pub use libmalloc::global;
// libwayland's C ABI rides in the same archive (one Rust core per link).
pub use wayland_c;

#[cfg(target_os = "none")]
unsafe extern "C" {
    static __stack_chk_guard: usize;
    fn __stack_chk_fail() -> !;
}

/// A heap invariant broke: end the process with the abort status
/// (128 + SIGABRT), as abort() would.
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    nomad::task::task_exit(134)
}

#[cfg(target_os = "none")]
#[global_allocator]
static ALLOCATOR: libmalloc::global::System = libmalloc::global::System;

/// The C crt calls this after arming libmalloc and before running constructors.
///
/// # Safety
/// The pointer must name the process's spawner-supplied boot tranche page.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_link_startup(tranche: u64) -> i32 {
    if tranche == 0 || tranche & 0xfff != 0 {
        return 0;
    }
    let page = unsafe { core::slice::from_raw_parts(tranche as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else { return 0 };
    wayland_c::startup(&tranche);
    let exports = alloc::boxed::Box::leak(alloc::boxed::Box::new([
        ("__stack_chk_guard", core::ptr::addr_of!(__stack_chk_guard) as u64),
        ("__stack_chk_fail", __stack_chk_fail as *const () as u64),
    ]));
    if unsafe { libshared::entry::link(&tranche, exports, false) }.is_err() {
        return 127;
    }
    unsafe { libshared::entry::run_startup_inits() };
    0
}
