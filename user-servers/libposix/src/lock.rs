//! The process state's lock and the thread's "inside libposix" count
//! (ROADMAP B.4 step 4a).
//!
//! [`STATE`] guards the whole `Posix` state of the C surface
//! (`real::c::state`). It is taken again by its own thread (a call that
//! makes a call), and it is let go completely in two places:
//! - while a call sleeps (`api::Held::park`): no lock is held while a
//!   thread waits;
//! - while a signal handler runs (`signal::run_handler`): the handler is
//!   program code and may leave through a long jump, which would
//!   otherwise keep the lock taken for good. Since 4b no reference to
//!   the state is alive then either: handlers run at a call's border.
//!
//! Until C has threads (step 5) nothing contends for it: acquiring spins
//! with a yield, as the thread book's lock does. A futex comes with the
//! threads.
//!
//! The lock order of the library, outer first: [`STATE`] → the
//! signals' lock (`signal::Signals`, 4b) → (from 4c: directory and
//! umask, environment, children) → the thread book's lock
//! (`real::c::global_lock`). Take them only in this order;
//! never take [`STATE`] while holding the thread book's lock.
//!
//! [`depth`] counts this thread's libposix calls in flight: the
//! asynchronous signal trampoline does not run a handler on a thread that
//! is inside a call (that call delivers at its own poll points). The
//! count lives in the thread's TCB, next to `errno`.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

/// The calling thread's identity: its TCB address (`fs:[0]`).
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn me() -> usize {
    let tcb: usize;
    // SAFETY: every thread starts with the FS base at its own TCB page,
    // whose first word is its own address.
    unsafe {
        core::arch::asm!("mov {t}, qword ptr fs:[0]", t = out(reg) tcb,
            options(nostack, preserves_flags, readonly));
    }
    // `0` means "free" to the lock; the loaders always write the self
    // word, but a zero must never pass for an owner.
    if tcb == 0 { usize::MAX } else { tcb }
}

/// The host build has one thread that uses this lock.
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
fn me() -> usize {
    1
}

/// A lock its owner may take again.
pub struct StateLock {
    /// The owner's identity, `0` when free.
    owner: AtomicUsize,
    /// How many times the owner holds it; only the owner touches it.
    depth: UnsafeCell<usize>,
}

// SAFETY: `depth` is only read or written by the thread that owns
// `owner`, and ownership moves with acquire/release ordering.
unsafe impl Sync for StateLock {}

impl StateLock {
    pub const fn new() -> Self {
        Self { owner: AtomicUsize::new(0), depth: UnsafeCell::new(0) }
    }

    /// Takes the lock, waiting for another thread to let it go.
    pub fn acquire(&self) {
        let me = me();
        if self.owner.load(Ordering::Acquire) == me {
            // SAFETY: we own it.
            unsafe { *self.depth.get() += 1 };
            return;
        }
        while self
            .owner
            .compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let _ = nomad::task::task_yield();
        }
        // SAFETY: we own it now.
        unsafe { *self.depth.get() = 1 };
    }

    /// Takes the lock only if no other thread holds it.
    pub fn try_acquire(&self) -> bool {
        let me = me();
        if self.owner.load(Ordering::Acquire) == me {
            // SAFETY: we own it.
            unsafe { *self.depth.get() += 1 };
            return true;
        }
        if self.owner.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            // SAFETY: we own it now.
            unsafe { *self.depth.get() = 1 };
            return true;
        }
        false
    }

    /// Gives back one hold. A thread that does not hold it does nothing:
    /// a handler that long-jumped out already let it go.
    pub fn release(&self) {
        if self.owner.load(Ordering::Acquire) != me() {
            return;
        }
        // SAFETY: we own it.
        let depth = unsafe { &mut *self.depth.get() };
        *depth = depth.saturating_sub(1);
        if *depth == 0 {
            self.owner.store(0, Ordering::Release);
        }
    }

    /// Lets go of every hold of this thread; the answer is for
    /// [`Self::restore`]. `0`: it held none.
    pub fn release_all(&self) -> usize {
        if self.owner.load(Ordering::Acquire) != me() {
            return 0;
        }
        // SAFETY: we own it.
        let depth = core::mem::take(unsafe { &mut *self.depth.get() });
        self.owner.store(0, Ordering::Release);
        depth
    }

    /// Takes back the holds [`Self::release_all`] gave up.
    pub fn restore(&self, depth: usize) {
        if depth == 0 {
            return;
        }
        self.acquire();
        // SAFETY: we own it.
        unsafe { *self.depth.get() = depth };
    }

    /// Whether the calling thread holds it.
    pub fn held(&self) -> bool {
        self.owner.load(Ordering::Acquire) == me()
    }
}

impl Default for StateLock {
    fn default() -> Self {
        Self::new()
    }
}

/// The lock of the C surface's `Posix` state.
pub static STATE: StateLock = StateLock::new();

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod count {
    use crate::thread::tls::{KICKED, LIB_DEPTH};

    pub fn get() -> usize {
        let v: usize;
        // SAFETY: the thread's own mapped TCB page (as `errno`).
        unsafe {
            core::arch::asm!("mov {v}, qword ptr fs:[{at}]", at = const LIB_DEPTH, v = out(reg) v,
                options(nostack, preserves_flags, readonly));
        }
        v
    }

    pub fn set(v: usize) {
        // SAFETY: as in `get`.
        unsafe {
            core::arch::asm!("mov qword ptr fs:[{at}], {v}", at = const LIB_DEPTH, v = in(reg) v,
                options(nostack, preserves_flags));
        }
    }

    pub fn set_kicked(v: usize) {
        // SAFETY: as in `get`.
        unsafe {
            core::arch::asm!("mov qword ptr fs:[{at}], {v}", at = const KICKED, v = in(reg) v,
                options(nostack, preserves_flags));
        }
    }

    /// Reads and clears the mark in one instruction: a kick comes
    /// between instructions of this very thread.
    pub fn take_kicked() -> bool {
        let mut v = 0usize;
        // SAFETY: as in `get`.
        unsafe {
            core::arch::asm!("xchg qword ptr fs:[{at}], {v}", at = const KICKED, v = inout(reg) v,
                options(nostack, preserves_flags));
        }
        v != 0
    }
}

#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
mod count {
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DEPTH: AtomicUsize = AtomicUsize::new(0);
    static KICKED: AtomicUsize = AtomicUsize::new(0);

    pub fn set_kicked(v: usize) {
        KICKED.store(v, Ordering::Relaxed);
    }

    pub fn take_kicked() -> bool {
        KICKED.swap(0, Ordering::Relaxed) != 0
    }

    pub fn get() -> usize {
        DEPTH.load(Ordering::Relaxed)
    }

    pub fn set(v: usize) {
        DEPTH.store(v, Ordering::Relaxed);
    }
}

/// The child returns directly to the caller and never drops the copied guard.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) fn reset_after_fork() {
    STATE.release_all();
    count::set(0);
    count::set_kicked(0);
}

/// This thread's libposix calls in flight.
pub fn depth() -> usize {
    count::get()
}

/// One more call in flight on this thread.
pub fn enter() {
    count::set(count::get() + 1);
}

/// One call fewer (never below zero: a handler that long-jumped out
/// left the count at zero). The last one takes up a kick that came
/// during the call ([`note_kick`]): the caller holds no lock by now.
pub fn leave() {
    leave_quiet();
    if count::get() == 0 && count::take_kicked() {
        #[cfg(target_os = "none")]
        crate::real::c::posix_async_poll();
    }
}

/// [`leave`] that puts a noted kick off to the next one.
pub fn leave_quiet() {
    count::set(count::get().saturating_sub(1));
}

/// The upcall found this thread inside a call. The kernel's kick is
/// spent, and the call may be past its last look at the signal door:
/// [`leave`] looks again. Without the mark the signal waited for the
/// program's next call that polls.
pub fn note_kick() {
    count::set_kicked(1);
}

/// Sets the count to zero; the answer is for [`resume`].
pub fn suspend() -> usize {
    let d = count::get();
    count::set(0);
    d
}

/// Puts back what [`suspend`] took.
pub fn resume(d: usize) {
    count::set(d);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_owner_takes_it_again_and_gives_it_back_level_by_level() {
        let l = StateLock::new();
        l.acquire();
        l.acquire();
        assert!(l.held());
        l.release();
        assert!(l.held());
        l.release();
        assert!(!l.held());
        l.release(); // not held: nothing happens
        assert!(!l.held());
    }

    #[test]
    fn release_all_and_restore_keep_the_depth() {
        let l = StateLock::new();
        l.acquire();
        l.acquire();
        let d = l.release_all();
        assert_eq!(d, 2);
        assert!(!l.held());
        assert!(l.try_acquire());
        l.release();
        l.restore(d);
        l.release();
        assert!(l.held());
        l.release();
        assert!(!l.held());
        assert_eq!(l.release_all(), 0);
    }
}
