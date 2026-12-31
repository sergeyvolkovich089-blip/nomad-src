//! Small process-runtime mutex, independent of std or libc.
use core::{cell::UnsafeCell, sync::atomic::{AtomicU32, Ordering}, time::Duration};
use crate::futex::{futex_wait, futex_wake};

pub(crate) struct Lock<T> {
    word: AtomicU32,
    data: UnsafeCell<T>,
}
unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub(crate) const fn new(data: T) -> Self {
        Self { word: AtomicU32::new(0), data: UnsafeCell::new(data) }
    }
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        while self.word.swap(1, Ordering::Acquire) != 0 {
            futex_wait(&self.word, 1, None);
        }
        self.locked(f)
    }
    /// [`Lock::with`], or `None` if nobody lets go of it for so long.
    pub(crate) fn with_for<R>(&self, wait: Duration, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        while self.word.swap(1, Ordering::Acquire) != 0 {
            if !futex_wait(&self.word, 1, Some(wait)) {
                return None;
            }
        }
        Some(self.locked(f))
    }
    /// Forgets who held it and what was in it.
    ///
    /// # Safety
    /// No other thread uses it: in the child of a fork.
    pub(crate) unsafe fn renew(&self, data: T) {
        unsafe { self.data.get().write(data) };
        self.word.store(0, Ordering::Release);
    }
    fn locked<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        struct Guard<'a>(&'a AtomicU32);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.store(0, Ordering::Release);
                futex_wake(self.0);
            }
        }
        let _guard = Guard(&self.word);
        // The lock is exclusive for the lifetime of this reference.
        f(unsafe { &mut *self.data.get() })
    }
}
