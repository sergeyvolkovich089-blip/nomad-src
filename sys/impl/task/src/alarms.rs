//! Deadlines of sleeping tasks, a queue per CPU.
//!
//! A task sleeps in one wait at a time, so it has at most one alarm, and
//! the place for it is there from boot: arming cannot fail and takes no
//! memory. Each CPU's queue is a binary heap of task numbers; a node
//! remembers its place in it, so an alarm is cancelled without a search.
//!
//! A node belongs to the queue it is in and is touched under that queue's
//! lock. Only the task itself arms its alarm (it is parked, but its CPU has
//! not left its stack), so two CPUs never arm one node at a time; firing
//! and cancelling may come from anywhere.

use alloc::boxed::Box;
use alloc::vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use ksync::Mutex;
use system_types::task::{TaskId, WaitQueueId};

use crate::registry::{AlarmCookie, slot_of};

/// A deadline that has come: the task, the wait it belonged to, the queue.
pub type Expired = (TaskId, u64, WaitQueueId);

#[derive(Clone, Copy)]
struct Node {
    at: u64,
    seq: u64,
    task: TaskId,
    queue: WaitQueueId,
    /// The place in the heap.
    place: usize,
}

struct Slot {
    /// The queue that holds the node, plus one; 0 — none. Changes under
    /// that queue's lock.
    home: AtomicU32,
    node: UnsafeCell<Node>,
}

/// One CPU's deadlines, on its own cache line.
#[repr(align(64))]
struct Queue {
    heap: Mutex<Heap>,
    /// The earliest deadline, `u64::MAX` — none: read without the lock.
    next: AtomicU64,
}

struct Heap {
    order: Box<[u32]>,
    len: usize,
}

pub struct Alarms {
    queues: Box<[Queue]>,
    slots: Box<[Slot]>,
}

// SAFETY: a node is reached only under the lock of its queue, or by the
// only task that can arm it while it is in no queue (`Alarms::arm`).
unsafe impl Sync for Alarms {}

impl Alarms {
    /// `tasks`: the limit of the task registry.
    pub fn new(cpus: usize, tasks: usize) -> Self {
        let nobody = Node { at: 0, seq: 0, task: TaskId::default(), queue: WaitQueueId(0), place: 0 };
        // The registry numbers its tasks from 1.
        let numbers = tasks + 1;
        Self {
            queues: (0..cpus)
                .map(|_| Queue {
                    heap: Mutex::new(Heap { order: vec![0; numbers].into(), len: 0 }),
                    next: AtomicU64::new(u64::MAX),
                })
                .collect(),
            slots: (0..numbers)
                .map(|_| Slot { home: AtomicU32::new(0), node: UnsafeCell::new(nobody) })
                .collect(),
        }
    }

    /// Arms the alarm of `task`'s current wait in the queue of `cpu`. Called
    /// by the task itself; the alarm of its previous wait goes.
    pub fn arm(&self, cpu: usize, task: TaskId, queue: WaitQueueId, seq: u64, at: u64) {
        let number = slot_of(task);
        let slot = &self.slots[number];
        loop {
            let home = slot.home.load(Ordering::Acquire);
            if home == 0 {
                break;
            }
            self.remove(home as usize - 1, number, |_| true);
        }
        let q = &self.queues[cpu];
        let mut heap = q.heap.lock();
        // SAFETY: in no queue, and nobody else puts it into one.
        unsafe { *slot.node.get() = Node { at, seq, task, queue, place: 0 } };
        slot.home.store(cpu as u32 + 1, Ordering::Release);
        let last = heap.len;
        heap.len += 1;
        self.put(&mut heap, last, number);
        self.up(&mut heap, last);
        self.publish(q, &heap);
    }

    /// Drops the alarm the cookie names, unless it has fired or the task
    /// has armed another since.
    pub fn cancel(&self, task: TaskId, cookie: AlarmCookie) {
        if cookie.is_set() {
            self.remove(cookie.cpu as usize, slot_of(task), |n| n.task == task && n.seq == cookie.seq);
        }
    }

    /// The first alarm of `cpu` that is due at `now`, taken out.
    pub fn pop_expired(&self, cpu: usize, now: u64) -> Option<Expired> {
        let q = &self.queues[cpu];
        if q.next.load(Ordering::Acquire) > now {
            return None;
        }
        let mut heap = q.heap.lock();
        let first = *heap.order[..heap.len].first()? as usize;
        let node = *self.node(&heap, first);
        if node.at > now {
            return None;
        }
        self.take(&mut heap, first);
        self.publish(q, &heap);
        Some((node.task, node.seq, node.queue))
    }

    /// The earliest deadline of `cpu`.
    pub fn next(&self, cpu: usize) -> Option<u64> {
        let at = self.queues[cpu].next.load(Ordering::Acquire);
        (at != u64::MAX).then_some(at)
    }

    fn remove(&self, cpu: usize, number: usize, wanted: impl Fn(&Node) -> bool) {
        let q = &self.queues[cpu];
        let mut heap = q.heap.lock();
        let here = self.slots[number].home.load(Ordering::Acquire) == cpu as u32 + 1;
        if here && wanted(self.node(&heap, number)) {
            self.take(&mut heap, number);
            self.publish(q, &heap);
        }
    }

    fn publish(&self, q: &Queue, heap: &Heap) {
        let first = heap.order[..heap.len].first();
        q.next.store(first.map_or(u64::MAX, |&n| self.node(heap, n as usize).at), Ordering::Release);
    }

    // ---------- The heap ----------

    /// A node of this heap: whoever holds the heap's lock may look.
    #[allow(clippy::mut_from_ref)]
    fn node<'a>(&'a self, _held: &'a Heap, number: usize) -> &'a mut Node {
        // SAFETY: the caller holds the lock of the queue the node is in,
        // and no two references are kept at a time in this file.
        unsafe { &mut *self.slots[number].node.get() }
    }

    fn put(&self, heap: &mut Heap, place: usize, number: usize) {
        heap.order[place] = number as u32;
        self.node(heap, number).place = place;
    }

    fn at(&self, heap: &Heap, place: usize) -> u64 {
        self.node(heap, heap.order[place] as usize).at
    }

    fn swap(&self, heap: &mut Heap, a: usize, b: usize) {
        let (x, y) = (heap.order[a] as usize, heap.order[b] as usize);
        self.put(heap, a, y);
        self.put(heap, b, x);
    }

    fn up(&self, heap: &mut Heap, mut place: usize) {
        while place > 0 && self.at(heap, place) < self.at(heap, (place - 1) / 2) {
            self.swap(heap, place, (place - 1) / 2);
            place = (place - 1) / 2;
        }
    }

    fn down(&self, heap: &mut Heap, mut place: usize) {
        loop {
            let earliest = [2 * place + 1, 2 * place + 2]
                .into_iter()
                .filter(|&child| child < heap.len)
                .min_by_key(|&child| self.at(heap, child));
            match earliest {
                Some(child) if self.at(heap, child) < self.at(heap, place) => {
                    self.swap(heap, place, child);
                    place = child;
                }
                _ => break,
            }
        }
    }

    fn take(&self, heap: &mut Heap, number: usize) {
        let place = self.node(heap, number).place;
        heap.len -= 1;
        let last = heap.len;
        if place != last {
            self.swap(heap, place, last);
            self.down(heap, place);
            self.up(heap, place);
        }
        self.slots[number].home.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slotmap::KeyData;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    const TASKS: usize = 40;

    fn task(number: usize, version: u64) -> TaskId {
        KeyData::from_ffi((version * 2 + 1) << 32 | number as u64).into()
    }

    /// xorshift64*: the same run every time.
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as usize % n
        }
    }

    #[test]
    fn every_queue_is_the_sorted_map_it_replaced() {
        const CPUS: usize = 3;
        let alarms = Alarms::new(CPUS, TASKS);
        let mut rng = Rng(7);
        // The model: a task's alarm; what has been armed, with cookies.
        let mut armed: BTreeMap<usize, (AlarmCookie, TaskId)> = BTreeMap::new();
        let mut old: Vec<(TaskId, AlarmCookie)> = Vec::new();
        for step in 1..60_000u64 {
            let (cpu, number) = (rng.below(CPUS), rng.below(TASKS) + 1);
            match rng.below(8) {
                0..=3 => {
                    // Sometimes the slot has a new task by now.
                    let id = task(number, step / 5_000);
                    let cookie = AlarmCookie { cpu: cpu as u32, at: 1 + rng.below(500) as u64, seq: step };
                    alarms.arm(cpu, id, WaitQueueId(number), step, cookie.at);
                    if let Some((before, id)) = armed.insert(number, (cookie, id)) {
                        old.push((id, before));
                    }
                }
                4 => {
                    if let Some((cookie, id)) = armed.remove(&number) {
                        alarms.cancel(id, cookie);
                        alarms.cancel(id, cookie);
                    }
                }
                5 if !old.is_empty() => {
                    let (id, cookie) = old.swap_remove(rng.below(old.len()));
                    alarms.cancel(id, cookie);
                }
                _ => {
                    let now = rng.below(400) as u64;
                    let due = armed
                        .values()
                        .filter(|(c, _)| c.cpu == cpu as u32 && c.at <= now)
                        .map(|(c, _)| c.at)
                        .min();
                    match alarms.pop_expired(cpu, now) {
                        None => assert_eq!(due, None),
                        Some((id, seq, queue)) => {
                            let (cookie, owner) = armed.remove(&queue.0).unwrap();
                            assert_eq!((Some(cookie.at), cookie.seq, owner), (due, seq, id));
                        }
                    }
                }
            }
            for cpu in 0..CPUS {
                let first = armed.values().filter(|(c, _)| c.cpu == cpu as u32).map(|(c, _)| c.at).min();
                assert_eq!(alarms.next(cpu), first, "step {step}");
            }
        }
        assert!(armed.len() > TASKS / 4);
    }

    #[test]
    fn every_task_may_sleep_at_once() {
        let alarms = Alarms::new(1, TASKS);
        for round in 0..2 {
            (1..=TASKS).for_each(|n| alarms.arm(0, task(n, round), WaitQueueId(n), 1, (n * 7 % TASKS) as u64 + 1));
            let order: Vec<_> = core::iter::from_fn(|| alarms.pop_expired(0, 1_000)).collect();
            assert_eq!(order.len(), TASKS);
            assert!(order.is_sorted_by_key(|(_, _, q)| q.0 * 7 % TASKS));
        }
    }

    /// Tasks that sleep on any CPU, timers that fire, wakers that cancel:
    /// each alarm ends exactly once.
    #[test]
    fn an_alarm_ends_once_whoever_ends_it() {
        use core::sync::atomic::{AtomicBool, AtomicUsize};
        const CPUS: usize = 2;
        const ROUNDS: u64 = 20_000;
        let alarms = Alarms::new(CPUS, TASKS);
        // The wait that fired last, per task.
        let fired: Vec<AtomicU64> = (0..=TASKS).map(|_| AtomicU64::new(0)).collect();
        let (sleepers, wrong) = (AtomicUsize::new(3), AtomicBool::new(false));
        std::thread::scope(|s| {
            for t in 0..3usize {
                let (alarms, fired, sleepers) = (&alarms, &fired, &sleepers);
                s.spawn(move || {
                    let mut rng = Rng(t as u64 + 1);
                    let (number, id) = (t + 1, task(t + 1, 0));
                    for seq in 1..=ROUNDS {
                        let cpu = rng.below(CPUS);
                        alarms.arm(cpu, id, WaitQueueId(number), seq, seq);
                        if rng.below(3) == 0 {
                            alarms.cancel(id, AlarmCookie { cpu: cpu as u32, at: seq, seq });
                        } else if rng.below(2) == 0 {
                            while fired[number].load(Ordering::Acquire) != seq {
                                std::thread::yield_now();
                            }
                        } // or a signal won, and the next wait replaces it
                    }
                    sleepers.fetch_sub(1, Ordering::AcqRel);
                });
            }
            for cpu in 0..CPUS {
                let (alarms, fired, sleepers, wrong) = (&alarms, &fired, &sleepers, &wrong);
                s.spawn(move || {
                    while sleepers.load(Ordering::Acquire) != 0 {
                        while let Some((_, seq, queue)) = alarms.pop_expired(cpu, u64::MAX - 1) {
                            let before = fired[queue.0].fetch_max(seq, Ordering::AcqRel);
                            wrong.fetch_or(before == seq, Ordering::AcqRel);
                        }
                        std::thread::yield_now();
                    }
                });
            }
        });
        assert!(!wrong.load(Ordering::Acquire), "an alarm fired twice");
        (0..CPUS).for_each(|cpu| while alarms.pop_expired(cpu, u64::MAX - 1).is_some() {});
        assert!(alarms.slots.iter().all(|s| s.home.load(Ordering::Acquire) == 0));
    }
}
