//! The one lock the server's threads share state through.
//!
//! The front thread and the media workers (`serve::Lanes`) meet at a
//! medium's backend and its disk. A holder may sit in a disk round trip
//! (an IPC call to the provider) and may have lower scheduling priority,
//! so a waiter spins a little and then sleeps until the holder wakes it.
//!
//! Single-threaded worlds (the host tests, a server without workers)
//! never contend; there a busy lock is a re-entry bug, and
//! [`Lock::lock`] says so instead of hanging.

#[cfg(not(target_os = "none"))]
extern crate std;

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(target_os = "none")]
use core::sync::atomic::AtomicUsize;

/// Set once the first worker thread starts: from then on a busy lock
/// is another thread's, worth waiting for.
static THREADED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "none")]
static BACKOFF_HANDLE: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_os = "none")]
static BACKOFF_TICKS: AtomicUsize = AtomicUsize::new(1);
/// Where the waiters of all the locks sleep.
#[cfg(target_os = "none")]
static LOCK_QUEUE: AtomicUsize = AtomicUsize::new(0);

/// Marks the process multi-threaded (the composition root, before it
/// starts the first worker).
pub fn set_threaded() {
    #[cfg(target_os = "none")]
    if let nomad::SysResult::Ok(frequency) = nomad::time::time_freq()
        && let nomad::SysResult::Ok(handle) = nomad::sleep::sleep_handle_create()
    {
        BACKOFF_TICKS.store((frequency / 1000).max(1), Ordering::Relaxed);
        BACKOFF_HANDLE.store(handle, Ordering::Release);
        if let nomad::SysResult::Ok(queue) = nomad::sleep::sleep_handle_create() {
            LOCK_QUEUE.store(queue, Ordering::Release);
        }
    }
    THREADED.store(true, Ordering::Release);
}

pub fn threaded() -> bool {
    THREADED.load(Ordering::Acquire)
}

/// Milliseconds by the machine's clock; `None`: it has none.
pub fn now_ms() -> Option<u64> {
    #[cfg(target_os = "none")]
    {
        let (ticks, freq) = (nomad::time::time_now().ok()?, nomad::time::time_freq().ok()?);
        (ticks as u128 * 1000).checked_div(freq as u128).map(|ms| ms as u64)
    }
    #[cfg(not(target_os = "none"))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        Some(START.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64)
    }
}

/// Milliseconds since 1970, by the wall clock; `None`: nobody has set it.
pub fn unix_ms() -> Option<u64> {
    #[cfg(target_os = "none")]
    {
        nomad::time::time_realtime().ok().map(|ns| ns as u64 / 1_000_000)
    }
    #[cfg(not(target_os = "none"))]
    {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        since.ok().map(|t| t.as_millis() as u64)
    }
}

/// Give lower-priority work a chance to run while a worker holds the lock:
/// a sleep of a millisecond.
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
    if threaded() {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// The states of a [`RawLock`]; `AWAITED`: held, and somebody may sleep.
const FREE: u32 = 0;
const HELD: u32 = 1;
const AWAITED: u32 = 2;

/// Tries before a waiter sleeps.
const SPINS: u32 = 64;

/// A lock without a value: the heap's, which a [`Lock`] would not fit.
pub struct RawLock(AtomicU32);

impl RawLock {
    pub const fn new() -> Self {
        Self(AtomicU32::new(FREE))
    }

    pub fn try_lock(&self) -> bool {
        self.0.compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }

    /// Waits for the lock while `stop` says no; `false` — it said yes.
    pub fn lock_unless(&self, stop: &dyn Fn() -> bool) -> bool {
        for _ in 0..SPINS {
            if self.try_lock() {
                return true;
            }
            if stop() {
                return false;
            }
            core::hint::spin_loop();
        }
        assert!(threaded(), "srv-fs: lock re-entered on its own thread");
        // Who gets it here leaves it AWAITED: others may still sleep.
        while self.0.swap(AWAITED, Ordering::Acquire) != FREE {
            if stop() {
                return false;
            }
            self.sleep();
        }
        true
    }

    pub fn lock(&self) {
        while !self.lock_unless(&|| false) {}
    }

    /// Only the holder may.
    pub fn unlock(&self) {
        if self.0.swap(FREE, Ordering::Release) == AWAITED {
            #[cfg(target_os = "none")]
            {
                let queue = nomad::cap::CapHandle(LOCK_QUEUE.load(Ordering::Acquire));
                let _ = nomad::sleep::futex_wake(queue, nomad::cap::CapKind::Owned, usize::MAX);
            }
        }
    }

    /// Until an unlock, or a millisecond: the queue is one for all the
    /// locks, so a wake may go to another one's waiter.
    fn sleep(&self) {
        #[cfg(target_os = "none")]
        {
            let queue = LOCK_QUEUE.load(Ordering::Acquire);
            if queue != 0 && let nomad::SysResult::Ok(now) = nomad::time::time_now() {
                let deadline = now.saturating_add(BACKOFF_TICKS.load(Ordering::Relaxed));
                let queue = nomad::cap::CapHandle(queue);
                let _ = nomad::sleep::futex_wait(
                    self.0.as_ptr().addr(), AWAITED as usize, queue, nomad::cap::CapKind::Owned, deadline,
                );
                return;
            }
        }
        relax();
    }
}

impl Default for RawLock {
    fn default() -> Self {
        Self::new()
    }
}

/// A mutual-exclusion cell.
pub struct Lock<T: ?Sized> {
    raw: RawLock,
    value: UnsafeCell<T>,
}

// SAFETY: the flag hands `value` to one holder at a time, so sharing
// the lock across threads only moves `T` between them.
unsafe impl<T: ?Sized + Send> Send for Lock<T> {}
// SAFETY: as above: `&Lock` gives no access to `T` without the flag.
unsafe impl<T: ?Sized + Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub const fn new(value: T) -> Self {
        Self { raw: RawLock::new(), value: UnsafeCell::new(value) }
    }

    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}

impl<T: Default> Default for Lock<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized> Lock<T> {
    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        self.raw.try_lock().then(|| Guard { lock: self })
    }

    pub fn lock(&self) -> Guard<'_, T> {
        loop {
            if let Some(guard) = self.lock_unless(&|| false) {
                return guard;
            }
        }
    }

    /// Waits for the lock while `stop` says no; `None` — it said yes.
    pub fn lock_unless(&self, stop: &dyn Fn() -> bool) -> Option<Guard<'_, T>> {
        self.raw.lock_unless(stop).then(|| Guard { lock: self })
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
        self.lock.raw.unlock();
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
