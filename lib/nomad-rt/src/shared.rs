//! The one runtime of a process: see [`nomad::host`].
use core::sync::atomic::{AtomicPtr, Ordering};
use nomad::host::{Dl, Host, OneOf, Part};

/// The sources of the runtime and the compiler, as build.rs saw them.
pub const ID: u64 = include!(concat!(env!("OUT_DIR"), "/id.rs"));

static LOADER: OneOf<AtomicPtr<Dl>> = OneOf::new(AtomicPtr::new(core::ptr::null_mut()));

/// All that is one in the process. A new static of that kind belongs here.
static PARTS: [&'static dyn Part; 21] = [
    libmalloc::global::part(),
    &nomad::tls::LOADER,
    &LOADER,
    &crate::TRANCHE_ADDRESS,
    &crate::exec::MANAGER,
    &crate::exec::WITHHELD,
    &crate::exec::SCOPE,
    &crate::fs::SESSION,
    &crate::futex::TABLE,
    &crate::net::CLIENT,
    &crate::net::WAITERS,
    &crate::pipe::SLOTS,
    &crate::process::CWD,
    &crate::relay::ALL,
    &crate::stdio::STDIO,
    &crate::stdio::CONSOLE,
    &crate::thread::SLOTS,
    &crate::window::OUT,
    &crate::window::IN,
    &crate::window::CHILDREN,
    &crate::window::LENT,
];

extern "C" fn set_threads(hooks: &'static nomad::tls::Loader) {
    nomad::tls::set_loader(hooks);
}

extern "C" fn files() -> u64 {
    crate::fs::with(|c| c.read_door()).unwrap_or(u64::MAX)
}

/// For the loader of this process.
pub fn host() -> Host {
    Host {
        id: ID,
        process: core::ptr::from_ref(&PARTS).cast(),
        tranche: crate::TRANCHE_ADDRESS.load(Ordering::Acquire),
        set_threads,
        files,
        // SAFETY: the program's own static, or this library's.
        loader: unsafe { &*LOADER.place().cast() },
    }
}

/// This copy of the runtime is a library's: it works for the program whose
/// [`Host`] these are. `false`: another build, and nothing has changed.
///
/// # Safety
/// `process` is a live [`Host::process`], and this copy has done nothing yet.
pub unsafe fn join(id: u64, process: *const ()) -> bool {
    if id != ID {
        return false;
    }
    // SAFETY: the same build has the same list.
    let host = unsafe { &*process.cast::<[&'static dyn Part; PARTS.len()]>() };
    for (part, host) in PARTS.iter().zip(host) {
        // SAFETY: the same part of the program.
        unsafe { part.join(host.place()) };
    }
    true
}
