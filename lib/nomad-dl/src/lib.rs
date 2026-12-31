//! Loading of libraries into a running Rust program. Most programs want
//! `libloading` (contrib/libloading), which stands on this.
//!
//! What may be loaded is said by the program's manifest: the files of the
//! folders in `<plugin dir="…"/>`. A library stays in memory until the
//! program ends, whoever closes it: its code may be a thread's or a
//! destructor's.
//!
//! A Rust library (`crate-type = ["cdylib"]`) has a `std` of its own, but
//! the heap, the files, the standard streams and the threads are the
//! program's. For that both must come from the same version of the system
//! and of the compiler; the loader refuses any other library.
#![no_std]
#![cfg(target_os = "nomad")]
extern crate alloc;

use alloc::{borrow::ToOwned, string::String};
use core::{ffi::c_void, mem::MaybeUninit, sync::atomic::Ordering};
use nomad::{host::{Dl, Host}, tranche::Tranche};

unsafe extern "C" {
    /// Of std.
    fn __nomad_rt_host(out: *mut Host);
    static __stack_chk_guard: usize;
    fn __stack_chk_fail() -> !;
}

/// The process's loader. A static program has none before the first call;
/// a library finds the program's.
fn loader() -> Result<&'static Dl, String> {
    let mut host = MaybeUninit::uninit();
    // SAFETY: it fills the place.
    let host: Host = unsafe {
        __nomad_rt_host(host.as_mut_ptr());
        host.assume_init()
    };
    // SAFETY: only ever a `&'static`.
    if let Some(dl) = unsafe { host.loader.load(Ordering::Acquire).as_ref() } {
        return Ok(dl);
    }
    // SAFETY: the launcher's page, mapped to read for the process's life.
    let page = unsafe { core::slice::from_raw_parts(host.tranche as *const u8, 4096) };
    let tranche = Tranche::parse(page).ok_or("the program has no birth record")?;
    // For libraries in C.
    static EXPORTS: Exports = Exports([
        ("__stack_chk_guard", &raw const __stack_chk_guard as *const c_void),
        ("__stack_chk_fail", __stack_chk_fail as *const c_void),
    ]);
    let exports = alloc::boxed::Box::leak(alloc::boxed::Box::new(EXPORTS.0.map(|(name, at)| (name, at as u64))));
    // SAFETY: the process's own runtime and tranche.
    unsafe {
        libshared::entry::set_runtime(host.id, host.process);
        libshared::entry::host(&tranche, exports, || Some((host.files)()).filter(|&door| door != u64::MAX))
    }
    .map_err(text)?;
    (host.set_threads)(libshared::entry::threads());
    let dl = &libshared::entry::DL;
    host.loader.store(core::ptr::from_ref(dl).cast_mut(), Ordering::Release);
    Ok(dl)
}

struct Exports([(&'static str, *const c_void); 2]);
// SAFETY: addresses, never followed here.
unsafe impl Sync for Exports {}

fn text(error: libshared::SharedError) -> String {
    match error {
        libshared::SharedError::Format(text) => text.to_owned(),
        other => alloc::format!("{other:?}"),
    }
}

/// Loads a library and runs its constructors. `path` is absolute, or a bare
/// name to look for in the manifest's folders. The handle is not 0.
///
/// # Safety
/// The library's code runs with all the rights of the program.
pub unsafe fn open(path: &str, global: bool) -> Result<u64, String> {
    let dl = loader()?;
    let mut why = [0u8; 256];
    // SAFETY: both places are as long as said.
    let handle = unsafe { (dl.open)(path.as_ptr(), path.len(), global, why.as_mut_ptr(), why.len()) };
    if handle != 0 {
        return Ok(handle);
    }
    let len = why.iter().position(|&b| b == 0).unwrap_or(why.len());
    Err(String::from_utf8_lossy(&why[..len]).into_owned())
}

/// The address of a symbol of a library, or, with the handle 0, of the
/// program and of what was opened `global`.
pub fn symbol(handle: u64, name: &str) -> Option<*mut c_void> {
    // SAFETY: the name is as long as said.
    let at = unsafe { (loader().ok()?.symbol)(handle, name.as_ptr(), name.len()) };
    (at != 0).then_some(at as *mut c_void)
}

/// Gives a handle back. `false`: there was none.
pub fn close(handle: u64) -> bool {
    loader().is_ok_and(|dl| (dl.close)(handle))
}
