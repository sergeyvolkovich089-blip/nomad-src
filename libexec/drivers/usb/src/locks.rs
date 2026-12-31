//! ax-sync provider for CrabUSB running in one polling task. The task
//! never runs a CrabUSB hardware interrupt or another thread while a
//! guard is held. Kernel preemption can suspend it without re-entry.

use core::{
    panic::Location,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use ax_sync::interface::{
    AcquireResult, ContextState, LOCK_MODE_READ, LockMetadata, RwLockOps, SpinOps,
};

struct TaskSpin;
struct TaskRwLock;

const CONTEXT: ContextState = ContextState::new(0, 0);
const WRITER: usize = usize::MAX;

#[ax_crate_interface::impl_interface]
impl SpinOps for TaskSpin {
    fn acquire(
        locked: &AtomicBool,
        _metadata: &LockMetadata,
        _address: usize,
        _context: u8,
        _subclass: u32,
        _caller: &'static Location<'static>,
    ) -> ContextState {
        assert!(!locked.swap(true, Ordering::Acquire), "recursive USB spin lock");
        CONTEXT
    }

    fn try_acquire(
        locked: &AtomicBool,
        _metadata: &LockMetadata,
        _address: usize,
        _context: u8,
        _subclass: u32,
        _caller: &'static Location<'static>,
    ) -> AcquireResult {
        AcquireResult::new(!locked.swap(true, Ordering::Acquire), CONTEXT)
    }

    fn release(locked: &AtomicBool, _address: usize, _context: u8, _state: ContextState) {
        locked.store(false, Ordering::Release);
    }

    fn force_release(locked: &AtomicBool, _address: usize, _context: u8) {
        locked.store(false, Ordering::Release);
    }

    fn is_locked(locked: &AtomicBool) -> bool {
        locked.load(Ordering::Relaxed)
    }
}

fn rw_try(state: &AtomicUsize, mode: u8) -> bool {
    if mode == LOCK_MODE_READ {
        return state.try_update(Ordering::Acquire, Ordering::Relaxed, |value| {
            value.checked_add(1).filter(|&next| next != WRITER)
        }).is_ok();
    }
    state.compare_exchange(0, WRITER, Ordering::Acquire, Ordering::Relaxed).is_ok()
}

#[ax_crate_interface::impl_interface]
impl RwLockOps for TaskRwLock {
    fn acquire(
        state: &AtomicUsize,
        _metadata: &LockMetadata,
        _address: usize,
        _context: u8,
        mode: u8,
        _caller: &'static Location<'static>,
    ) -> ContextState {
        assert!(rw_try(state, mode), "recursive USB read-write lock");
        CONTEXT
    }

    fn try_acquire(
        state: &AtomicUsize,
        _metadata: &LockMetadata,
        _address: usize,
        _context: u8,
        mode: u8,
        _caller: &'static Location<'static>,
    ) -> AcquireResult {
        AcquireResult::new(rw_try(state, mode), CONTEXT)
    }

    fn release(state: &AtomicUsize, _address: usize, _context: u8, _guard: ContextState, mode: u8) {
        if mode == LOCK_MODE_READ {
            state.fetch_sub(1, Ordering::Release);
        } else {
            state.store(0, Ordering::Release);
        }
    }

    fn force_read_decrement(state: &AtomicUsize, _address: usize, _context: u8) {
        state.fetch_sub(1, Ordering::Release);
    }
}
