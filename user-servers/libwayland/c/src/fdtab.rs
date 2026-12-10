//! `h` (fd) arguments in C: a capability behind a descriptor.
//!
//! Wayland passes file descriptors; nomad passes capabilities. Until
//! libposix's descriptor table carries capabilities (memfd, `mmap` of a
//! frame), wayland-c keeps its own small table. Its descriptors start at
//! [`FD_BASE`], far from libposix's, so the two can never be confused.
//!
//! * An `h` argument the library receives becomes a new descriptor; the
//!   program owns it and closes it with `wl_nomad_fd_close` (or takes
//!   the capability out with `wl_nomad_fd_take`).
//! * An `h` argument the program sends names a descriptor from
//!   `wl_nomad_fd_from_cap`; the program keeps it (the `SCM_RIGHTS`
//!   rule: the peer gets a copy).

use alloc::vec::Vec;
use core::ffi::c_int;
use nomad::caps::Cap;

use crate::Global;

/// The first descriptor of the table.
pub const FD_BASE: c_int = 0x4000_0000;

static TABLE: Global<Vec<Option<Cap>>> = Global::new(Vec::new());

fn table() -> &'static mut Vec<Option<Cap>> {
    // SAFETY: single-threaded use (see the crate docs); no borrow is
    // held across calls.
    unsafe { TABLE.get() }
}

/// Files a capability; returns its descriptor.
pub fn insert(cap: Cap) -> c_int {
    let t = table();
    let slot = match t.iter().position(Option::is_none) {
        Some(i) => {
            t[i] = Some(cap);
            i
        }
        None => {
            t.push(Some(cap));
            t.len() - 1
        }
    };
    FD_BASE + slot as c_int
}

fn slot(fd: c_int) -> Option<usize> {
    (fd >= FD_BASE).then(|| (fd - FD_BASE) as usize)
}

/// The capability behind a descriptor (it stays filed).
pub fn get(fd: c_int) -> Option<Cap> {
    table().get(slot(fd)?).copied().flatten()
}

/// Removes a descriptor; the capability is the caller's.
pub fn take(fd: c_int) -> Option<Cap> {
    table().get_mut(slot(fd)?)?.take()
}

/// Files a capability the program owns (a frame for `wl_shm`, …) and
/// returns a descriptor for `h` arguments, or -1 for the void cap.
#[unsafe(no_mangle)]
pub extern "C" fn wl_nomad_fd_from_cap(cap: u64) -> c_int {
    let cap = Cap::from_word(cap);
    if cap.is_void() { -1 } else { insert(cap) }
}

/// The capability behind a descriptor, still filed; the void cap
/// (`UINT64_MAX`) for an unknown descriptor.
#[unsafe(no_mangle)]
pub extern "C" fn wl_nomad_fd_cap(fd: c_int) -> u64 {
    get(fd).map_or(nomad::caps::VOID, Cap::word)
}

/// Unfiles a descriptor and hands its capability to the caller.
#[unsafe(no_mangle)]
pub extern "C" fn wl_nomad_fd_take(fd: c_int) -> u64 {
    take(fd).map_or(nomad::caps::VOID, Cap::word)
}

/// Closes a descriptor and drops its capability. 0, or -1 for an
/// unknown descriptor.
#[unsafe(no_mangle)]
pub extern "C" fn wl_nomad_fd_close(fd: c_int) -> c_int {
    match take(fd) {
        Some(cap) => {
            crate::release_cap(cap);
            0
        }
        None => -1,
    }
}
