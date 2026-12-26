//! The C ABI of libwayland on nomad.
//!
//! C programs compile against the stock headers (`include/`, wayland
//! 1.26, MIT) and `wayland-scanner` output; this crate exports the
//! functions those headers declare, over the Rust core (`libwayland`):
//!
//! * [`client`] — `wl_display_*` (client), `wl_proxy_*`, `wl_event_queue_*`;
//! * [`server`] — `wl_display_*` (server), `wl_client_*`, `wl_resource_*`,
//!   `wl_global_*`, `wl_event_loop_*`, `wl_shm_*`;
//! * `wayland-c.c` — the variadic entry points (`wl_proxy_marshal_flags`,
//!   `wl_resource_post_event`, …), `wl_list_*`, `wl_array_*` and
//!   `wl_signal_emit_mutable`, in C as upstream has them.
//!
//! The protocol tables (`wl_surface_interface`, …) are the Rust core's,
//! exported under their C names (`libwayland`'s `c-abi` feature), so C
//! and Rust share one table per interface.
//!
//! What differs from Linux, and the nomad extensions, are declared in
//! `include/wayland-nomad.h`: a `wl_display` has no file descriptor, an
//! `h` (fd) argument is a capability behind a small descriptor table,
//! and the public door replaces the socket.
//!
//! One display (client or server) is used from one thread at a time,
//! which is how libwayland is used without its internal locks.

// Host builds (tests, the host kernel model) use std; nomad is no_std.
#![cfg_attr(target_os = "none", no_std)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

mod args;
pub mod client;
pub mod fdtab;
pub mod server;
mod util;

#[cfg(not(target_arch = "x86_64"))]
compile_error!("wayland-c calls listeners through the x86-64 SysV integer convention (args.rs)");

/// The kernel link a C display uses: the real kernel on nomad, the
/// host model in host builds (tests).
#[cfg(target_os = "none")]
pub type CLink = wayland::link::nomad_link::NomadLink;
#[cfg(not(target_os = "none"))]
pub type CLink = wayland::link::host::HostLink;

/// The errno values libwayland reports (Linux numbering, as musl,
/// llvm-libc and libposix use).
pub mod errno {
    pub const ENOENT: i32 = 2;
    pub const EBADF: i32 = 9;
    pub const EAGAIN: i32 = 11;
    pub const ENOMEM: i32 = 12;
    pub const EINVAL: i32 = 22;
    pub const EPIPE: i32 = 32;
    pub const ENOSYS: i32 = 38;
    pub const EPROTO: i32 = 71;
    pub const ETIMEDOUT: i32 = 110;
}

/// A process-wide value for single-threaded C state (the startup
/// tranche words, the descriptor table, the log handlers).
pub(crate) struct Global<T>(core::cell::UnsafeCell<T>);

// SAFETY: wayland-c's globals are written at startup and by API calls
// that libwayland itself documents as not thread-safe across one
// display; every access is a short, non-reentrant borrow.
unsafe impl<T> Sync for Global<T> {}

impl<T> Global<T> {
    pub(crate) const fn new(v: T) -> Self {
        Global(core::cell::UnsafeCell::new(v))
    }

    /// # Safety
    ///
    /// No other borrow of the same global may be live.
    #[allow(clippy::mut_from_ref)]
    pub(crate) unsafe fn get(&self) -> &mut T {
        // SAFETY: the caller's contract.
        unsafe { &mut *self.0.get() }
    }
}

/// What the process's boot tranche gives wayland-c on nomad.
#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "none"), allow(dead_code))]
pub(crate) struct Boot {
    pub pool: nomad::caps::Cap,
    pub aspace: nomad::caps::Cap,
    /// The compositor's public door, if the spawner granted one
    /// (`ROLE_SERVICE` with [`PUBLIC_DOOR_BRAND`]).
    pub door: Option<nomad::caps::Cap>,
}

pub(crate) static BOOT: Global<Option<Boot>> = Global::new(None);

/// The brand a spawner grants a compositor's public door under: the
/// nomad counterpart of `WAYLAND_DISPLAY` (`"wayl"`).
pub const PUBLIC_DOOR_BRAND: u64 = u32::from_le_bytes(*b"wayl") as u64;
/// The tag of the badge srv-exec gives each app at that door
/// (`permabi::WAYLAND_APP_TAG`, the pid below it).
pub const PUBLIC_DOOR_TAG: u16 = u16::from_le_bytes(*b"wl");

/// Records the tranche's pool, address space and public door. The C
/// runtime's startup hook (`__nomad_link_startup` in libposix.a and
/// libmalloc.a) calls it before `main`.
pub fn startup(tranche: &nomad::tranche::Tranche) {
    use nomad::tranche::{ROLE_POOL, ROLE_SELF_AS, ROLE_SERVICE};
    let (Some(pool), Some(aspace)) = (tranche.first(ROLE_POOL), tranche.first(ROLE_SELF_AS)) else {
        return;
    };
    let door = tranche.all(ROLE_SERVICE).find(|e| e.badge == PUBLIC_DOOR_BRAND || e.badge >> 48 == u64::from(PUBLIC_DOOR_TAG)).map(|e| nomad::caps::Cap::from_word(e.handle));
    let boot = Boot {
        pool: nomad::caps::Cap::from_word(pool.handle),
        aspace: nomad::caps::Cap::from_word(aspace.handle),
        door,
    };
    // SAFETY: startup runs once, before any wayland call.
    unsafe { *BOOT.get() = Some(boot) };
}

/// Where C displays map their windows (connection frames, shm pools):
/// a 64 GiB slice per display from this base, clear of libposix's
/// windows (`0x3F00_0000_0000..`) and the heap (`0x7E00_0000_0000..`).
#[cfg(target_os = "none")]
const WINDOWS_BASE: usize = 0x0000_3C00_0000_0000;
#[cfg(target_os = "none")]
const WINDOWS_SLICE: usize = 64 << 30;
#[cfg(target_os = "none")]
static NEXT_SLICE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// A fresh link for one display on nomad (`None` before startup or
/// past the window budget).
#[cfg(target_os = "none")]
pub(crate) fn new_link() -> Option<CLink> {
    // SAFETY: read-only after startup.
    let boot = unsafe { *BOOT.get() }?;
    let slice = NEXT_SLICE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if slice >= 16 {
        return None;
    }
    let base = WINDOWS_BASE + slice * WINDOWS_SLICE;
    let arena = wayland::link::nomad_link::VaArena::new(base, base + WINDOWS_SLICE);
    Some(wayland::link::nomad_link::NomadLink::new(boot.pool, boot.aspace, arena))
}

/// Drops a capability without a link (the descriptor table's close).
pub(crate) fn release_cap(cap: nomad::caps::Cap) {
    #[cfg(target_os = "none")]
    {
        let _ = match cap.kind() {
            nomad::CapKind::Owned => nomad::cap::cap_destroy_owned(cap.handle()),
            _ => nomad::cap::cap_destroy(cap.handle()),
        };
    }
    #[cfg(not(target_os = "none"))]
    let _ = cap;
}

/// Host-only hooks for tests: the shared kernel model behind every C
/// display of the test thread.
#[cfg(not(target_os = "none"))]
pub mod host {
    extern crate std;

    use alloc::boxed::Box;
    use core::ffi::{c_int, c_void};
    use wayland::link::host::HostKernel;
    use wayland::link::Link;

    use crate::{client, server};

    std::thread_local! {
        static KERNEL: HostKernel = HostKernel::new();
    }

    /// The test thread's kernel model.
    pub fn kernel() -> HostKernel {
        KERNEL.with(|k| k.clone())
    }

    /// Connects a C client to a C server of the same thread: the door
    /// moves into a fresh "process", and blocking client waits pump the
    /// server's loop (the idle hook).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_nomad_host_connect(display: *mut server::Display) -> *mut client::Display {
        let k = kernel();
        // SAFETY: a live server display.
        unsafe {
            let door = nomad::caps::Cap::from_word(server::wl_nomad_display_public_door(display));
            let link = k.link();
            let door = k.give(server::core_link(display), door, &link);
            let lp = server::wl_display_get_event_loop(display) as usize;
            k.set_idle(Some(Box::new(move || {
                server::wl_event_loop_dispatch(lp as *mut server::EventLoop, 0);
            })));
            match wayland::client::Display::connect(link, door) {
                Ok(core) => client::from_core(core),
                Err(_) => core::ptr::null_mut(),
            }
        }
    }

    /// Allocates a frame of `1 << order` pages in the client's process,
    /// maps it (`*data`) and files it as a descriptor.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_nomad_host_frame(display: *mut client::Display, order: u32, data: *mut *mut c_void) -> c_int {
        // SAFETY: a live client display and out-pointer.
        unsafe {
            let link = client::link(display);
            let Ok(frame) = link.alloc_frame(order as usize) else { return -1 };
            let Ok(m) = link.map(frame, 1 << order, true) else { return -1 };
            *data = m.base.cast();
            crate::fdtab::insert(frame)
        }
    }
}
