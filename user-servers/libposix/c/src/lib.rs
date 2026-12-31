//! `libposix.a`: libposix's C exports for ported C programs, with
//! libmalloc's C heap in the same archive (two Rust staticlibs in one
//! link would each carry core). A ported program links it in place of
//! `libmalloc.a`: `nomad-clang link --posix`.

#![no_std]

#[cfg(target_os = "none")]
extern crate alloc;

pub use libmalloc::global;
pub use libposix;
#[cfg(target_os = "none")]
pub use nomad_rt::c as native_runtime;
// libwayland's C ABI rides in the same archive (one Rust core per link).
pub use wayland_c;

#[cfg(target_os = "none")]
mod dl;

#[cfg(target_os = "none")]
unsafe extern "C" {
    static __stack_chk_guard: usize;
    fn __stack_chk_fail() -> !;
    fn __llvm_libc_errno() -> *mut core::ffi::c_int;
}

/// The shared C interface uses the bootstrap's existing TLS errno slot.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub extern "C" fn __nomad_posix_errno_slot() -> *mut core::ffi::c_int {
    unsafe { __llvm_libc_errno() }
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    nomad::task::task_exit(134)
}

#[cfg(target_os = "none")]
#[global_allocator]
static ALLOCATOR: libmalloc::global::System = libmalloc::global::System;

/// libposix's windows (the posix-demo's belts): the FS session ring,
/// the scratch frame, the read window, then the planes' sessions.
#[cfg(target_os = "none")]
mod va {
    pub const RING: u64 = 0x0000_3F00_0000_0000;
    pub const SCRATCH: u64 = 0x0000_3F10_0000_0000;
    pub const WINDOW: u64 = 0x0000_3F20_0000_0000;
    pub const PLANES: u64 = WINDOW + 0x1000;
    pub const PLANES_END: u64 = 0x0000_3F80_0000_0000;
}

#[cfg(target_os = "none")]
const fn brand(tag: &[u8; 4]) -> u64 {
    u32::from_le_bytes(*tag) as u64
}

/// The crt calls it before the constructors (libmalloc.a's twin): the
/// shared-library link, then libposix's birth from the tranche — the FS
/// service is required; the device registry (the terminal), the network
/// and the process manager join when the spawner granted them. A
/// program without an FS grant runs with libposix unarmed (its calls
/// answer EINVAL).
///
/// # Safety
/// The pointer must name the process's spawner-supplied boot tranche page.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_link_startup(tranche_va: u64) -> i32 {
    if tranche_va == 0 || tranche_va & 0xfff != 0 {
        return 0;
    }
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else { return 0 };
    wayland_c::startup(&tranche);
    let exports = alloc::boxed::Box::leak(alloc::boxed::Box::new([
        ("__stack_chk_guard", core::ptr::addr_of!(__stack_chk_guard) as u64),
        ("__stack_chk_fail", __stack_chk_fail as *const () as u64),
    ]));
    let host = nomad_rt::shared::host();
    // SAFETY: this program's own runtime, before its first library.
    unsafe { libshared::entry::set_runtime(host.id, host.process) };
    if unsafe { libshared::entry::link(&tranche, exports, true) }.is_err() {
        return 127;
    }
    // A Rust library here may want to load others itself.
    host.loader.store((&raw const libshared::entry::DL).cast_mut(), core::sync::atomic::Ordering::Release);
    // libposix first, then the startup libraries' constructors (they
    // may already use stdio and files), then the crt runs the program's.
    let rc = posix_birth(&tranche, tranche_va);
    unsafe { libshared::entry::run_startup_inits() };
    rc
}

/// libposix's birth from the tranche (see `__nomad_link_startup`).
#[cfg(target_os = "none")]
fn posix_birth(tranche: &nomad::tranche::Tranche<'_>, tranche_va: u64) -> i32 {
    use nomad::tranche::{ROLE_DOORBELL, ROLE_POOL, ROLE_SELF_AS, ROLE_SERVICE};
    let service = |tag: &[u8; 4]| {
        tranche.all(ROLE_SERVICE).find(|e| e.badge == brand(tag)).map_or(0, |e| e.handle as u64)
    };
    // The network: the launcher's own door, or this app's badge of it
    // (the process manager's grant).
    let net = match service(b"nsrv") {
        0 => tranche
            .all(ROLE_SERVICE)
            .find(|e| e.badge >> 48 == permabi::NET_APP_TAG as u64)
            .map_or(0, |e| e.handle as u64),
        h => h,
    };
    let fs = service(b"fses");
    let (Some(pool), Some(as_cap)) = (tranche.first(ROLE_POOL), tranche.first(ROLE_SELF_AS)) else {
        return 0;
    };
    if fs == 0 {
        return 0;
    }
    static NATIVE: libposix::Native = libposix::Native {
        print: nomad_rt::window::write,
        children: nomad_rt::window::children_pipe,
        drain: nomad_rt::relay::drain,
        hand_over: nomad_rt::window::hand_over,
        before_fork: nomad_rt::window::before_fork,
        after_fork: nomad_rt::window::after_fork,
        forked: nomad_rt::window::forked,
        read: nomad_rt::window::try_read,
        ready: nomad_rt::window::ready,
        rings: nomad_rt::window::ring,
    };
    libposix::set_native(&NATIVE);
    let door = tranche.first(ROLE_DOORBELL);
    let has_terminal = tranche.first(libposix::TERMINAL_ROLE).is_some();
    let rc = libposix::c::posix_init_full(
        fs,
        if has_terminal { 0 } else { service(b"devs") },
        net,
        service(b"psrv"),
        pool.handle as u64,
        as_cap.handle as u64,
        va::RING,
        va::SCRATCH,
        va::WINDOW,
        va::PLANES,
        va::PLANES_END,
        door.map_or(1, |e| e.badge),
        core::ptr::null(),
        core::ptr::null(),
        0,
        0,
        door.map_or(0, |e| e.handle as u64),
    );
    if rc == 0 {
        if libposix::c::posix_birth_blob(tranche_va) == 0 {
            dl::adopt();
            return 0;
        }
        // The inherited descriptors did not all arrive: say so (the
        // program still runs, as before, with what did).
        let mut line = *b"libposix: birth refused errno=000";
        let e = libposix::c::posix_errno().clamp(0, 999) as u8;
        let n = line.len();
        line[n - 3] = b'0' + e / 100;
        line[n - 2] = b'0' + e / 10 % 10;
        line[n - 1] = b'0' + e % 10;
        nomad::log::log(&line);
    }
    if has_terminal { 127 } else { 0 }
}
