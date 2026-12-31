//! Adapt address-keyed Rust futexes to Nomad's capability-keyed queues.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::time::Duration;
use nomad::host::OneOf;

use nomad::abi::{FUTEX_TIMEOUT_BADGE, SLEEP_DEADLINE_FOREVER};
use nomad::cap::{CapHandle, CapKind, cap_destroy_owned};
use nomad::sleep::{self, sleep_handle_create};

use crate::{SysResult, task, time};

pub type Futex = AtomicU32;
pub type SmallFutex = AtomicU32;
pub type Primitive = u32;
pub type SmallPrimitive = u32;

/// A kernel queue and the address its `users` wait for. Without users it is
/// kept for the next wait: making one and dropping it, a system call each,
/// would come with every wait for a busy lock.
#[derive(Clone, Copy)]
struct Waiting {
    address: usize,
    cap: CapHandle,
    users: usize,
    /// A wake found fewer asleep than it was to wake, and the kernel keeps
    /// the one too many for whoever comes: the queue ends with its users, or
    /// a stranger's wait would end at once.
    left_over: bool,
}

/// Addresses waited for at once; past them a wait is a yield.
const QUEUES: usize = 256;

struct Entries {
    queues: [Option<Waiting>; QUEUES],
    /// The places after these were never used.
    made: usize,
}

impl Entries {
    const NONE: Self = Self { queues: [None; QUEUES], made: 0 };

    fn waited(&mut self, address: usize) -> Option<(usize, &mut Waiting)> {
        let made = self.queues[..self.made].iter_mut().enumerate();
        let mut made = made.filter_map(|(index, q)| Some((index, q.as_mut()?)));
        made.find(|(_, wait)| wait.users > 0 && wait.address == address)
    }

    /// A queue nobody waits in, for `address`.
    fn take(&mut self, address: usize) -> Option<(usize, CapHandle)> {
        let made = &self.queues[..self.made];
        let idle = made.iter().position(|q| q.is_some_and(|wait| wait.users == 0));
        let free = || made.iter().position(Option::is_none).or((self.made < QUEUES).then_some(self.made));
        let (index, cap) = match idle {
            Some(index) => (index, self.queues[index]?.cap),
            None => {
                let index = free()?;
                let SysResult::Ok(handle) = sleep_handle_create() else { return None };
                self.made = self.made.max(index + 1);
                (index, CapHandle(handle))
            }
        };
        self.queues[index] = Some(Waiting { address, cap, users: 1, left_over: false });
        Some((index, cap))
    }

    /// One user less. The queue to drop, if it was the last one and the
    /// queue is not fit for another.
    fn leave(&mut self, index: usize) -> Option<CapHandle> {
        let wait = self.queues[index].as_mut().expect("live futex registration");
        wait.users -= 1;
        let ends = wait.users == 0 && wait.left_over;
        ends.then(|| self.queues[index].take().expect("the same").cap)
    }
}

pub(crate) struct Table {
    locked: AtomicBool,
    entries: UnsafeCell<Entries>,
}

// SAFETY: entries are only accessed under the acquire/release lock.
unsafe impl Sync for Table {}

pub(crate) static TABLE: OneOf<Table> = OneOf::new(Table {
    locked: AtomicBool::new(false),
    entries: UnsafeCell::new(Entries::NONE),
});

fn with_table<T>(f: impl FnOnce(&mut Entries) -> T) -> T {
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
    unsafe { *TABLE.entries.get() = Entries::NONE };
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
        if let Some((index, wait)) = entries.waited(address) {
            wait.users += 1;
            return Some((index, wait.cap));
        }
        entries.take(address)
    });
    let Some((index, cap)) = wait else {
        // Resource pressure is a spurious wake; callers can retry their predicate.
        let _ = task::task_yield();
        return true;
    };

    let outcome = sleep::futex_wait(address, expected as usize, cap, CapKind::Owned, deadline);
    if let Some(cap) = with_table(|entries| entries.leave(index)) {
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
        let Some((_, wait)) = entries.waited(address) else { return false };
        let woken = match sleep::futex_wake(wait.cap, CapKind::Owned, count) {
            SysResult::Ok(n) => n,
            SysResult::Err(_) => 0,
        };
        wait.left_over |= woken < count;
        woken > 0
    })
}
