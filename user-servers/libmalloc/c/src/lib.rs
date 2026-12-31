//! `libmalloc.a`: the C symbols of [`libmalloc`] (`malloc`, `free`, …,
//! `__nomad_malloc_init`) packaged for a C link. Rust programs take the
//! heap through the rlib; this crate only adds what a static library
//! needs on its own — a panic handler.

#![no_std]

#[cfg(target_os = "none")]
extern crate alloc;

pub use libmalloc::global;
#[cfg(target_os = "none")]
pub use nomad_rt::c as native_threads;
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
    let status = unsafe { __nomad_link_startup_deferred(tranche) };
    if status == 0 {
        unsafe { __nomad_run_startup_inits() };
    }
    status
}

/// The shared CRT adopts the birth record before running DSO constructors.
/// # Safety
/// Same startup contract as __nomad_link_startup.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_link_startup_deferred(tranche: u64) -> i32 {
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
    let host = nomad_rt::shared::host();
    // SAFETY: this program's own runtime, before its first library.
    unsafe { libshared::entry::set_runtime(host.id, host.process) };
    if let Err(error) = unsafe { libshared::entry::link(&tranche, exports, false) } {
        nomad_rt::console_write(alloc::format!("shared startup: {error:?}").as_bytes());
        return 127;
    }
    0
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_run_startup_inits() {
    unsafe { libshared::entry::run_startup_inits() };
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_visit_startup_phdrs(
    visit: unsafe extern "C" fn(*mut libshared::entry::PhdrInfo, usize, *mut core::ffi::c_void) -> i32,
    data: *mut core::ffi::c_void,
    result: *mut i32,
) -> bool {
    if let Some(value) = unsafe { libshared::entry::visit_startup_phdrs(visit, data) } {
        unsafe { result.write(value) };
        true
    } else {
        false
    }
}
