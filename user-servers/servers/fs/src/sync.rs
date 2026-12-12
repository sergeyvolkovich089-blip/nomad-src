//! The one lock the server's threads share state through.
//!
//! The front thread and the media workers (`serve::Lanes`) meet at a
//! medium's backend and its disk. A holder may sit in a disk round trip
//! (an IPC call to the provider), so a waiter briefly sleeps after
//! spinning. The holder may have lower scheduling priority.
//!
//! Single-threaded worlds (the host tests, a server without workers)
//! never contend; there a busy lock is a re-entry bug, and
//! [`Lock::lock`] says so instead of hanging.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "none")]
use core::sync::atomic::AtomicUsize;

/// Set once the first worker thread starts: from then on a busy lock
/// is another thread's, worth waiting for.
static THREADED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "none")]
static BACKOFF_HANDLE: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_os = "none")]
static BACKOFF_TICKS: AtomicUsize = AtomicUsize::new(1);

/// Marks the process multi-threaded (the composition root, before it
/// starts the first worker).
pub fn set_threaded() {
    #[cfg(target_os = "none")]
    if let nomad::SysResult::Ok(frequency) = nomad::time::time_freq()
        && let nomad::SysResult::Ok(handle) = nomad::sleep::sleep_handle_create()
    {
        BACKOFF_TICKS.store((frequency / 1000).max(1), Ordering::Relaxed);
        BACKOFF_HANDLE.store(handle, Ordering::Release);
    }
    THREADED.store(true, Ordering::Release);
}

pub fn threaded() -> bool {
    THREADED.load(Ordering::Acquire)
}

/// Give lower-priority work a chance to run while a worker holds the lock.
pub fn relax() {
    #[cfg(target_os = "none")]
    {
        let handle = BACKOFF_HANDLE.load(Ordering::Acquire);
        if handle != 0 && let nomad::SysResult::Ok(now) = nomad::time::time_now() {
            let deadline = now.saturating_add(BACKOFF_TICKS.load(Ordering::Relaxed));
            if nomad::sleep::sleep_wait_until(
                nomad::cap::CapHandle(handle), nomad::cap::CapKind::Owned, deadline,
            ).err().is_none() {
                return;
            }
        }
        let _ = nomad::task::task_yield();
    }
    #[cfg(not(target_os = "none"))]
    core::hint::spin_loop();
}

/// A mutual-exclusion cell: short spins, then sleeps between attempts.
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
            .then(|| Guard { lock: self })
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
            assert!(lock.try_lock().is_none(), "a failed acquisition must not unlock the holder");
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
