//! Adapt address-keyed Rust futexes to Nomad's capability-keyed queues.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::time::Duration;

use nomad::abi::{FUTEX_TIMEOUT_BADGE, SLEEP_DEADLINE_FOREVER};
use nomad::cap::{CapHandle, CapKind, cap_destroy_owned};
use nomad::sleep::{self, sleep_handle_create};

use crate::{SysResult, task, time};

pub type Futex = AtomicU32;
pub type SmallFutex = AtomicU32;
pub type Primitive = u32;
pub type SmallPrimitive = u32;

#[derive(Clone, Copy)]
struct Waiting {
    address: usize,
    cap: CapHandle,
    users: usize,
}

struct Table {
    locked: AtomicBool,
    entries: UnsafeCell<[Option<Waiting>; 64]>,
}

// SAFETY: entries are only accessed under the acquire/release lock.
unsafe impl Sync for Table {}

static TABLE: Table = Table {
    locked: AtomicBool::new(false),
    entries: UnsafeCell::new([None; 64]),
};

fn with_table<T>(f: impl FnOnce(&mut [Option<Waiting>]) -> T) -> T {
    while TABLE.locked.swap(true, Ordering::Acquire) {
        let _ = task::task_yield();
    }
    let result = f(unsafe { &mut *TABLE.entries.get() });
    TABLE.locked.store(false, Ordering::Release);
    result
}

/// # Safety
/// In the child of a fork, whose only thread waits for nothing.
pub(crate) unsafe fn reset_after_fork() {
    unsafe { *TABLE.entries.get() = [None; 64] };
    TABLE.locked.store(false, Ordering::Release);
}

pub fn futex_wait(futex: &Futex, expected: u32, timeout: Option<Duration>) -> bool {
    let address = futex.as_ptr().addr();
    let Some(deadline) = deadline(timeout) else {
        return false;
    };
    let wait = with_table(|entries| {
        if futex.load(Ordering::Relaxed) != expected {
            return None;
        }
        if let Some((index, wait)) = entries.iter_mut().enumerate().find_map(|(index, slot)| {
            slot.as_mut()
                .filter(|wait| wait.address == address)
                .map(|wait| (index, wait))
        }) {
            wait.users += 1;
            return Some((index, wait.cap));
        }
        let index = entries.iter().position(Option::is_none)?;
        let SysResult::Ok(handle) = sleep_handle_create() else {
            return None;
        };
        let cap = CapHandle(handle);
        entries[index] = Some(Waiting {
            address,
            cap,
            users: 1,
        });
        Some((index, cap))
    });
    let Some((index, cap)) = wait else {
        // Resource pressure is a spurious wake; callers can retry their predicate.
        let _ = task::task_yield();
        return true;
    };

    let outcome = sleep::futex_wait(address, expected as usize, cap, CapKind::Owned, deadline);
    let last = with_table(|entries| {
        let record = entries[index].as_mut().expect("live futex registration");
        record.users -= 1;
        if record.users == 0 {
            entries[index] = None;
            true
        } else {
            false
        }
    });
    if last {
        let _ = cap_destroy_owned(cap);
    }
    !matches!(outcome, SysResult::Ok(FUTEX_TIMEOUT_BADGE))
}

pub(crate) fn deadline(timeout: Option<Duration>) -> Option<usize> {
    let Some(timeout) = timeout else {
        return Some(SLEEP_DEADLINE_FOREVER);
    };
    if timeout.is_zero() {
        return None;
    }
    match (time::time_now(), time::time_freq()) {
        (SysResult::Ok(now), SysResult::Ok(frequency)) if frequency != 0 => {
            let ticks = timeout
                .as_nanos()
                .saturating_mul(frequency as u128)
                .div_ceil(1_000_000_000);
            Some(
                (now as u128)
                    .saturating_add(ticks)
                    .min((SLEEP_DEADLINE_FOREVER - 1) as u128) as usize,
            )
        }
        _ => None,
    }
}

pub fn futex_wake(futex: &Futex) -> bool {
    wake(futex, 1)
}

pub fn futex_wake_all(futex: &Futex) {
    wake(futex, u32::MAX as usize);
}

fn wake(futex: &Futex, count: usize) -> bool {
    let address = futex.as_ptr().addr();
    with_table(|entries| {
        let Some(wait) = entries
            .iter()
            .flatten()
            .find(|wait| wait.address == address)
        else {
            return false;
        };
        matches!(sleep::futex_wake(wait.cap, CapKind::Owned, count), SysResult::Ok(n) if n > 0)
    })
}
