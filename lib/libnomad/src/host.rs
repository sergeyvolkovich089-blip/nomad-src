//! A program and the libraries it loads: one runtime in the process.
//!
//! A Rust library carries a copy of the runtime and of its variables. Two
//! runtimes in one process would hand the same addresses to different
//! heaps, threads and sessions. So every variable that stands for the
//! process is a [`OneOf`], and a library is told where the program's are
//! before any of its code runs (`__nomad_rt_join`). Both sides must be
//! built from the same sources by the same compiler: [`Host::id`].

use core::ops::Deref;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::tls;

/// A variable there is one of in the process.
pub struct OneOf<T: 'static> {
    own: T,
    /// The program's, in a library.
    host: AtomicPtr<T>,
}

impl<T> OneOf<T> {
    pub const fn new(own: T) -> Self {
        OneOf { own, host: AtomicPtr::new(null_mut()) }
    }
}

impl<T> Deref for OneOf<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: null or a static of the program (`Part::join`), which
        // was stored before any other code of this copy ran.
        unsafe { self.host.load(Ordering::Relaxed).as_ref() }.unwrap_or(&self.own)
    }
}

/// A [`OneOf`] of any type, for the runtime's list of them.
pub trait Part: Sync {
    /// Where the process's variable is.
    fn place(&self) -> *const ();
    /// From now on it is the one at `place`.
    ///
    /// # Safety
    /// `place` is what the same part of another copy answered, and nothing
    /// has used this one yet.
    unsafe fn join(&self, place: *const ());
}

impl<T: Sync> Part for OneOf<T> {
    fn place(&self) -> *const () {
        core::ptr::from_ref::<T>(self).cast()
    }
    unsafe fn join(&self, place: *const ()) {
        self.host.store(place.cast_mut().cast(), Ordering::Relaxed);
    }
}

/// What the program's runtime tells its loader of libraries.
#[repr(C)]
pub struct Host {
    /// The build of the runtime.
    pub id: u64,
    /// The program's variables, for `__nomad_rt_join`.
    pub process: *const (),
    /// The address of the boot tranche.
    pub tranche: usize,
    /// Takes the loader's hooks for the program's threads.
    pub set_threads: extern "C" fn(&'static tls::Loader),
    /// A new session of the file server, to read only: a capability of the
    /// caller's, or `u64::MAX`.
    pub files: extern "C" fn() -> u64,
    /// The process's loader, once there is one.
    pub loader: &'static AtomicPtr<Dl>,
}

/// `__nomad_rt_join(id, process)`, which every library with a runtime of
/// its own exports. `false`: it is of another build.
pub type Join = unsafe extern "C" fn(id: u64, process: *const ()) -> bool;

/// The loader of libraries, for whatever code of the process asks.
#[repr(C)]
pub struct Dl {
    /// Loads the library at a path of `len` bytes: its handle, or 0 and in
    /// `why` the reason (a text that ends with a 0).
    pub open: unsafe extern "C" fn(path: *const u8, len: usize, global: bool, why: *mut u8, room: usize) -> u64,
    /// The address of a symbol, 0 if there is none. Handle 0: the program
    /// and what was opened `global`.
    pub symbol: unsafe extern "C" fn(handle: u64, name: *const u8, len: usize) -> usize,
    /// `false`: no such library. Its code stays where it is.
    pub close: extern "C" fn(handle: u64) -> bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    #[test]
    fn a_joined_part_is_the_hosts() {
        static HOST: OneOf<AtomicU32> = OneOf::new(AtomicU32::new(1));
        static LIBRARY: OneOf<AtomicU32> = OneOf::new(AtomicU32::new(2));
        static NESTED: OneOf<AtomicU32> = OneOf::new(AtomicU32::new(3));
        assert_eq!(LIBRARY.load(Ordering::Relaxed), 2);
        unsafe {
            LIBRARY.join(HOST.place());
            // A library that loads another passes on the program's.
            NESTED.join(LIBRARY.place());
        }
        NESTED.store(7, Ordering::Relaxed);
        assert_eq!((HOST.load(Ordering::Relaxed), LIBRARY.load(Ordering::Relaxed)), (7, 7));
        assert_eq!(NESTED.place(), HOST.place());
    }
}
