//! The one lock the server's threads share state through.
//!
//! The front thread and the media workers (`serve::Lanes`) meet at a
//! medium's backend and its disk. A holder may sit in a disk round trip
//! (an IPC call to the provider), so a waiter yields its time slice
//! instead of spinning it away: on a single CPU a spinner would only
//! burn the slice the holder needs to finish.
//!
//! Single-threaded worlds (the host tests, a server without workers)
//! never contend; there a busy lock is a re-entry bug, and
//! [`Lock::lock`] says so instead of hanging.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Set once the first worker thread starts: from then on a busy lock
/// is another thread's, worth waiting for.
static THREADED: AtomicBool = AtomicBool::new(false);

/// Marks the process multi-threaded (the composition root, before it
/// starts the first worker).
pub fn set_threaded() {
    THREADED.store(true, Ordering::Release);
}

pub fn threaded() -> bool {
    THREADED.load(Ordering::Acquire)
}

/// Gives the CPU away for a moment (the kernel's yield on the metal).
pub fn relax() {
    #[cfg(target_os = "none")]
    {
        let _ = nomad::task::task_yield();
    }
    #[cfg(not(target_os = "none"))]
    core::hint::spin_loop();
}

/// A mutual-exclusion cell: short spins, then yields.
pub struct Lock<T: ?Sized> {
    held: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the flag hands `value` to one holder at a time, so sharing
// the lock across threads only moves `T` between them.
unsafe impl<T: ?Sized + Send> Send for Lock<T> {}
// SAFETY: as above: `&Lock` gives no access to `T` without the flag.
unsafe impl<T: ?Sized + Send> Sync for Lock<T> {}

/// Spins this many times before yielding.
const SPINS: u32 = 64;

impl<T> Lock<T> {
    pub const fn new(value: T) -> Self {
        Self { held: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }

    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}

impl<T: ?Sized> Lock<T> {
    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        self.held
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            .then_some(Guard { lock: self })
    }

    pub fn lock(&self) -> Guard<'_, T> {
        let mut spins = 0u32;
        loop {
            if let Some(guard) = self.try_lock() {
                return guard;
            }
            assert!(threaded(), "srv-fs: lock re-entered on its own thread");
            if spins < SPINS {
                spins += 1;
                core::hint::spin_loop();
            } else {
                relax();
            }
        }
    }
}

pub struct Guard<'a, T: ?Sized> {
    lock: &'a Lock<T>,
}

impl<T: ?Sized> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard holds the flag.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T: ?Sized> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the flag.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T: ?Sized> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.lock.held.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_hands_its_value_to_one_holder() {
        let lock = Lock::new(1u32);
        {
            let mut g = lock.lock();
            *g += 1;
            assert!(lock.try_lock().is_none());
        }
        assert_eq!(*lock.lock(), 2);
    }

    #[test]
    #[should_panic(expected = "re-entered")]
    fn re_entry_on_one_thread_is_loud() {
        let lock = Lock::new(());
        let _a = lock.lock();
        let _b = lock.lock();
    }
}
