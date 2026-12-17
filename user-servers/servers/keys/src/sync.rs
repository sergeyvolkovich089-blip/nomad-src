//! The one lock the server's threads share state through: the verdict
//! cache and the job queues. Critical sections are a few loads and
//! stores (no kernel call, no crypto), so a waiter spins briefly and
//! then yields. A busy lock in a single-threaded world is a re-entry
//! bug and says so instead of hanging.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Set once the first worker starts: from then on a busy lock is
/// another thread's, worth waiting for.
static THREADED: AtomicBool = AtomicBool::new(false);

/// Marks the process multi-threaded (the composition root, before it
/// starts the first worker).
pub fn set_threaded() {
    THREADED.store(true, Ordering::Release);
}

pub fn threaded() -> bool {
    THREADED.load(Ordering::Acquire)
}

fn relax() {
    #[cfg(target_os = "none")]
    {
        let _ = nomad::task::task_yield();
    }
    #[cfg(not(target_os = "none"))]
    core::hint::spin_loop();
}

pub struct Lock<T: ?Sized> {
    held: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the flag hands `value` to one holder at a time.
unsafe impl<T: ?Sized + Send> Send for Lock<T> {}
// SAFETY: as above: `&Lock` gives no access to `T` without the flag.
unsafe impl<T: ?Sized + Send> Sync for Lock<T> {}

const SPINS: u32 = 64;

impl<T> Lock<T> {
    pub const fn new(value: T) -> Self {
        Self { held: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        let mut spins = 0u32;
        while self.held.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            if !threaded() {
                panic!("keys: lock re-entered on a single thread");
            }
            spins += 1;
            if spins < SPINS {
                core::hint::spin_loop();
            } else {
                relax();
            }
        }
        Guard { lock: self }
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
