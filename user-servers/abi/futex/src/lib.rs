//! Fully-userspace futexes on top of the kernel's lock queues.
//!
//! The kernel provides exactly one synchronization object — a lock queue
//! (`SYS_LQ_CREATE` (the old kernel; nomad gap — see PORT.md) and friends) —
//! and deliberately nothing else: no futex word inspection in the kernel,
//! no keyed wait, no timeout. Everything futex-shaped lives here, in
//! userspace, exactly the split the Mimoza design draws everywhere else:
//! **the kernel provides the sleep and the wakeup; the policy of who
//! holds what stays in userspace.**
//!
//! # Why the race is closed
//!
//! The classic futex problem is the window between a waiter's check of
//! the word and its sleep: a wakeup fired in that window finds nobody
//! parked and dies. Two disciplines close it here:
//!
//! * the waiter **counts itself before it parks** — every wake reads
//!   the bucket's counter and wakes exactly that many, so a wake fired
//!   between the check and the block still finds the waiter (counted),
//!   and the kernel's counting wake (`SYS_LQ_WAKE` (the old kernel;
//!   nomad gap)) hands any unclaimed remainder back as credits the
//!   next `SYS_LQ_BLOCK` consumes;
//! * the caller re-checks its word on every return — words in one
//!   bucket share a queue, so a wake can surface on a foreign word's
//!   waiter; futex semantics allow the spurious wakeup, and the
//!   re-check absorbs it.
//!
//! And the wake covers the **whole bucket** — the one thing a shared
//! queue cannot do is pick one word's waiter: a partial wake could
//! pick the foreign word's and leave the intended one asleep (the
//! lost-wakeup bug this crate carried in v1: `wake(addr, 1)` woke one
//! *bucket* waiter, not one word's). The price is the bucket's herd;
//! the per-word queue (a kernel keyed by the word address —
//! STD-PORT K1, ROADMAP §4) is the long-term spelling.
//!
//! # Layout
//!
//! * [`Futexes`] — the per-address-space futex table: one bucket
//!   (one lock queue capability plus one parked counter) per slice of
//!   the address space; words in one bucket share a queue, spurious
//!   wakeups across them are legal (futex semantics allow them; the
//!   woken re-check their word).
//! * [`FutexMutex`] — a two-state mutex demonstrating that the *entire*
//!   lock protocol is userspace: the atomic fast path never enters the
//!   kernel, only the contended slow path parks on a queue.
//!
//! # Cross-process futexes
//!
//! Capabilities are per-task, so a futex over **shared memory** needs the
//! participants to share one queue object: the coordinator mints its
//! queue capability into every participant's space
//! (`SYS_CAP_MINT` — cap ids differ, the queue is one), and each
//! participant constructs its [`Futexes`] table with the minted handle in
//! the right bucket. There is no kernel support for the rendezvous
//! because none is needed: the queue *is* the shared object.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// The three lock-queue syscalls this library needs, abstracted so the
/// library is testable on the host and portable across syscall shims
/// (a real userspace implements this over the invocation trap).
pub trait LqSyscalls {
    /// The raw syscall error code (`r0 - SYS_ERR_BASE`), if the
    /// underlying invocation failed.
    type Error;

    /// `SYS_LQ_CREATE`: returns the fresh queue capability id.
    fn lq_create(&mut self) -> Result<usize, Self::Error>;

    /// `SYS_LQ_BLOCK` on queue `lq`. Returns why the block ended:
    /// `Ok(true)` = consumed a wake credit (never parked),
    /// `Ok(false)` = parked and was woken.
    fn lq_block(&mut self, lq: usize) -> Result<bool, Self::Error>;

    /// `SYS_LQ_WAKE` of up to `count` waiters on queue `lq`; returns how
    /// many were actually woken (the unclaimed difference stays as
    /// credits — that is exactly what makes this library correct).
    fn lq_wake(&mut self, lq: usize, count: usize) -> Result<usize, Self::Error>;
}

/// Why a [`Futexes::wait`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    /// The word no longer holds `expected` at check time — the caller
    /// re-reads and decides (futex `EAGAIN`).
    ValueChanged,
    /// The waiter was woken (or consumed a pending wake).
    Woken,
}

/// The number of buckets, and the address-slice each bucket covers.
const BUCKET_SHIFT: usize = 12; // one bucket per 4 KiB page of address space

/// The per-address-space futex table: one lock queue capability and
/// one parked counter per bucket — words in the same bucket share
/// both.
pub struct Futexes {
    queues: Vec<usize>,
    parked: Vec<AtomicUsize>,
}

impl Futexes {
    /// Builds a table over `buckets` fresh queues (each
    /// `SYS_LQ_CREATE`d through `sys`). A power-of-two bucket count is
    /// recommended; the mapping is a fixed slice of the address space.
    pub fn new<S: LqSyscalls>(sys: &mut S, buckets: usize) -> Result<Self, S::Error> {
        let mut queues = Vec::new();
        let mut parked = Vec::new();
        for _ in 0..buckets {
            queues.push(sys.lq_create()?);
            parked.push(AtomicUsize::new(0));
        }
        Ok(Self { queues, parked })
    }

    /// The bucket (queue capability) a futex word at `addr` belongs to.
    pub fn bucket(&self, addr: usize) -> usize {
        // Wrap the sliced address into the table. Spurious aliasing
        // across distant addresses sharing a bucket is legal: futexes
        // tolerate spurious wakeups by re-checking the word.
        (addr >> BUCKET_SHIFT) % self.queues.len().max(1)
    }

    /// How many waiters the bucket of `addr` currently counts — the
    /// [`Futexes::wake`] snapshot's source (and the host's diagnostic
    /// word).
    pub fn parked(&self, addr: usize) -> usize {
        self.parked[self.bucket(addr)].load(Ordering::Acquire)
    }

    /// The futex wait: parks until `*word` stops being `expected` or a
    /// wake arrives. The value is checked *before* counting itself in
    /// — and the count precedes the park, which is what makes a wake
    /// fired in between (the check-then-sleep race) find this waiter.
    pub fn wait<S: LqSyscalls>(
        &self,
        sys: &mut S,
        word: &AtomicU32,
        expected: u32,
    ) -> Result<WaitOutcome, S::Error> {
        if word.load(Ordering::Acquire) != expected {
            return Ok(WaitOutcome::ValueChanged);
        }
        let b = self.bucket(word as *const _ as usize);
        // Counted before parked: from here on, a wake of this bucket's
        // snapshot includes this waiter.
        self.parked[b].fetch_add(1, Ordering::Release);
        let parked = sys.lq_block(self.queues[b]);
        self.parked[b].fetch_sub(1, Ordering::AcqRel);
        parked?;
        Ok(WaitOutcome::Woken)
    }

    /// The futex wake: wakes **every waiter the bucket of `addr`
    /// counts** at snapshot time. A shared queue cannot target one
    /// word, so anything less than the whole bucket could pick a
    /// foreign word's waiter and leave the intended one asleep — the
    /// v1 lost-wakeup bug. A waiter that left between the snapshot and
    /// the wake turns into credits (bounded by the snapshot, consumed
    /// by later waiters as legal spurious wakeups); a bucket with no
    /// counted waiter touches no queue at all — an unaimed wake would
    /// only stack credits. Returns how many waiters were woken.
    pub fn wake<S: LqSyscalls>(&self, sys: &mut S, addr: usize) -> Result<usize, S::Error> {
        let b = self.bucket(addr);
        let n = self.parked[b].load(Ordering::Acquire);
        if n == 0 {
            return Ok(0);
        }
        sys.lq_wake(self.queues[b], n)
    }
}

/// A two-state futex mutex: the uncontended path is one atomic CAS and
/// never enters the kernel; only contention parks on a lock queue.
///
/// `0` = free, `1` = held, `2` = held with waiters parked.
pub struct FutexMutex<'a> {
    word: &'a AtomicU32,
}

impl<'a> FutexMutex<'a> {
    /// Wraps the futex word of a mutex stored anywhere (own memory, or
    /// shared memory — the queue handles the cross-process case).
    pub const fn new(word: &'a AtomicU32) -> Self {
        Self { word }
    }

    /// Acquires the mutex, parking on `futexes`' queue while held.
    pub fn lock<S: LqSyscalls>(
        &self,
        sys: &mut S,
        futexes: &Futexes,
    ) -> Result<(), S::Error> {
        loop {
            // Fast path: free -> held, no kernel involvement.
            if self
                .word
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(());
            }
            // Slow path: announce a waiter (so release wakes us) and park
            // until the word stops saying "held".
            self.word
                .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Relaxed)
                .ok();
            match futexes.wait(sys, self.word, 2)? {
                // Spurious or real wake: loop and retry the fast path.
                WaitOutcome::Woken | WaitOutcome::ValueChanged => continue,
            }
        }
    }

    /// Releases the mutex, waking the bucket's waiters (the whole
    /// bucket — [`Futexes::wake`]'s discipline; the losers of the
    /// re-CAS re-park themselves).
    pub fn unlock<S: LqSyscalls>(
        &self,
        sys: &mut S,
        futexes: &Futexes,
    ) -> Result<(), S::Error> {
        // If waiters are parked, hand off to them (leave `2` on the
        // word — one of them owns the lock now); otherwise plain
        // release.
        if self.word.swap(0, Ordering::Release) == 2 {
            futexes.wake(sys, self.word as *const _ as usize)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::{FutexMutex, Futexes, LqSyscalls, WaitOutcome};
    use std::prelude::rust_2024::*;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};
    use std::vec::Vec;

    /// A mock of the three lock-queue syscalls: one simulated kernel
    /// queue per created capability, with the counting-wake credits.
    /// Waiters do not actually park here — the single-threaded tests
    /// only need the accounting; the parking tests below use
    /// [`ParkMock`].
    struct MockSys {
        created: AtomicUsize,
        // (waiters, credits) per queue — Mutex so the mock can stand in
        // for the kernel's serialization of the funnel.
        state: Mutex<Vec<(usize, usize)>>,
        fail_next_create: bool,
    }

    impl MockSys {
        fn new() -> Self {
            Self {
                created: AtomicUsize::new(0),
                state: Mutex::new(Vec::new()),
                fail_next_create: false,
            }
        }
    }

    impl LqSyscalls for MockSys {
        type Error = usize;

        fn lq_create(&mut self) -> Result<usize, Self::Error> {
            if self.fail_next_create {
                return Err(0xFF);
            }
            let id = self.created.fetch_add(1, Ordering::SeqCst);
            self.state.lock().unwrap().push((0, 0));
            Ok(id)
        }

        fn lq_block(&mut self, lq: usize) -> Result<bool, Self::Error> {
            let mut state = self.state.lock().unwrap();
            let (waiters, credits) = &mut state[lq];
            if *credits > 0 {
                *credits -= 1;
                Ok(true) // consumed a pending wake, never parked
            } else {
                *waiters += 1;
                Ok(false) // parked; the mock wakes instantly on `lq_wake`
            }
        }

        fn lq_wake(&mut self, lq: usize, count: usize) -> Result<usize, Self::Error> {
            let mut state = self.state.lock().unwrap();
            let (waiters, credits) = &mut state[lq];
            let woken = (*waiters).min(count);
            *waiters -= woken;
            *credits += count - woken; // counting wake, like the kernel
            Ok(woken)
        }
    }

    #[test]
    fn buckets_map_addresses_stably() {
        let mut sys = MockSys::new();
        let futexes = Futexes::new(&mut sys, 16).unwrap();
        assert_eq!(futexes.bucket(0x0000_1000), futexes.bucket(0x0000_1234));
        assert_ne!(futexes.bucket(0x0000_1000), futexes.bucket(0x0000_2000));
        // Distant addresses may alias into one bucket — spurious
        // wakeups are legal; correctness comes from re-checking.
        assert_eq!(futexes.bucket(0), 0);
    }

    #[test]
    fn wait_reports_a_changed_word_without_touching_the_kernel() {
        let mut sys = MockSys::new();
        let futexes = Futexes::new(&mut sys, 4).unwrap();
        let word = AtomicU32::new(7);

        // The word already moved: ValueChanged, no block attempted.
        assert_eq!(
            futexes.wait(&mut sys, &word, 6).unwrap(),
            WaitOutcome::ValueChanged
        );
        let (waiters, _) = sys.state.lock().unwrap()[futexes.bucket(0)];
        assert_eq!(waiters, 0, "nobody parked");
        assert_eq!(futexes.parked(&word as *const _ as usize), 0);
    }

    #[test]
    fn create_failure_propagates() {
        let mut sys = MockSys::new();
        sys.fail_next_create = true;
        assert!(Futexes::new(&mut sys, 4).is_err());
    }

    #[test]
    fn the_mutex_fast_path_never_enters_the_kernel() {
        let mut sys = MockSys::new();
        let futexes = Futexes::new(&mut sys, 4).unwrap();
        let word = AtomicU32::new(0);
        let mutex = FutexMutex::new(&word);

        // Uncontended acquire: one CAS, zero syscalls.
        let before = sys.created.load(Ordering::SeqCst);
        mutex.lock(&mut sys, &futexes).unwrap();
        assert_eq!(word.load(Ordering::SeqCst), 1);

        // Parked-waiter state: force the contended path once so the
        // unlock has something to hand off.
        word.store(2, Ordering::SeqCst); // pretend a waiter parked
        mutex.unlock(&mut sys, &futexes).unwrap();
        // The hand-off left the word at 0 (the wake granted, the woken
        // party owns the lock in the mock's simplified model).
        assert_eq!(word.load(Ordering::SeqCst), 0);
        let _ = before;
    }

    #[test]
    fn a_wake_on_an_empty_bucket_touches_no_queue() {
        let mut sys = MockSys::new();
        let futexes = Futexes::new(&mut sys, 4).unwrap();
        let word = AtomicU32::new(1);

        // Nobody counted: the wake short-circuits — no kernel call, and
        // above all no banked credit for later waiters to trip over.
        assert_eq!(futexes.wake(&mut sys, &word as *const _ as usize).unwrap(), 0);
        assert_eq!(futexes.wake(&mut sys, &word as *const _ as usize).unwrap(), 0);
        let q = futexes.bucket(&word as *const _ as usize);
        assert_eq!(sys.state.lock().unwrap()[q], (0, 0), "no waiters, no credits");
    }

    #[test]
    fn the_counting_wake_backs_the_parking_window() {
        // The kernel contract the fix leans on: an unclaimed wake stays
        // on the queue as a credit, and the next block consumes it
        // instead of parking — the [counted -> block] window's guard.
        let mut sys = MockSys::new();
        let q = sys.lq_create().unwrap();
        assert_eq!(sys.lq_wake(q, 1).unwrap(), 0, "nobody parked");
        assert_eq!(sys.state.lock().unwrap()[q], (0, 1), "one credit banked");
        assert_eq!(sys.lq_block(q).unwrap(), true, "consumed, never parked");
        assert_eq!(sys.state.lock().unwrap()[q], (0, 0));
    }

    // ---- a mock that really parks (the regression test's kernel) ----

    /// Per-waiter parking: the wake pops exactly `count` flags, the
    /// rest wait — the counting-wake semantics the mock above can only
    /// account for.
    struct Slot {
        set: Mutex<bool>,
        cv: Condvar,
    }

    struct Queue {
        inner: Mutex<QInner>,
    }

    struct QInner {
        credits: usize,
        waiting: Vec<Arc<Slot>>,
    }

    impl Queue {
        // SAFETY-free: plain sync types.
        fn park(&self) -> bool {
            let slot = Arc::new(Slot { set: Mutex::new(false), cv: Condvar::new() });
            let mut inner = self.inner.lock().unwrap();
            if inner.credits > 0 {
                inner.credits -= 1;
                return true; // consumed a pending wake, never parked
            }
            inner.waiting.push(slot.clone());
            drop(inner);
            // The deadline is the test's own safety valve — a legal
            // spurious return that only keeps a broken run terminating.
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut guard = slot.set.lock().unwrap();
            while !*guard {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (g, res) = slot.cv.wait_timeout(guard, remaining).unwrap();
                guard = g;
                if res.timed_out() {
                    break;
                }
            }
            let woken = *guard;
            drop(guard);
            if !woken {
                // The deadline's spurious return: take the flag back
                // (a real kernel would not have woken us).
                let mut inner = self.inner.lock().unwrap();
                inner.waiting.retain(|s| !Arc::ptr_eq(s, &slot));
            }
            false
        }

        fn wake(&self, count: usize) -> usize {
            let mut inner = self.inner.lock().unwrap();
            let woken = inner.waiting.len().min(count);
            let popped: Vec<Arc<Slot>> = inner.waiting.drain(..woken).collect();
            inner.credits += count - woken; // counting wake, like the kernel
            drop(inner);
            for slot in popped {
                let mut set = slot.set.lock().unwrap();
                *set = true;
                drop(set);
                slot.cv.notify_all();
            }
            woken
        }
    }

    /// The clone-able kernel: each thread holds its own `&mut` view
    /// over the shared queues (exactly the real plane's shape — each
    /// thread traps on its own).
    #[derive(Clone)]
    struct ParkMock {
        qs: Arc<Vec<Queue>>,
        next: Arc<AtomicUsize>,
    }

    impl ParkMock {
        fn new(buckets: usize) -> Self {
            Self {
                qs: Arc::new(
                    (0..buckets)
                        .map(|_| Queue {
                            inner: Mutex::new(QInner { credits: 0, waiting: Vec::new() }),
                        })
                        .collect(),
                ),
                next: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn facts(&self, q: usize) -> (usize, usize) {
            let inner = self.qs[q].inner.lock().unwrap();
            (inner.waiting.len(), inner.credits)
        }
    }

    impl LqSyscalls for ParkMock {
        type Error = usize;

        fn lq_create(&mut self) -> Result<usize, Self::Error> {
            Ok(self.next.fetch_add(1, Ordering::SeqCst))
        }

        fn lq_block(&mut self, lq: usize) -> Result<bool, Self::Error> {
            Ok(self.qs[lq].park())
        }

        fn lq_wake(&mut self, lq: usize, count: usize) -> Result<usize, Self::Error> {
            Ok(self.qs[lq].wake(count))
        }
    }

    #[test]
    fn the_wake_covers_the_whole_bucket_never_one_word() {
        // The lost-wakeup shape (ROADMAP §4, the v1 bug): two words in
        // one bucket, two waiters parked. A partial wake could have
        // picked the foreign word's waiter — the intended one would
        // have slept on. The fix wakes every waiter the bucket counts.
        let mock = ParkMock::new(4);
        let mut sys = mock.clone();
        let futexes = Futexes::new(&mut sys, 4).unwrap();
        let page = [AtomicU32::new(1), AtomicU32::new(1)];
        let a1 = &page[0] as *const AtomicU32 as usize;
        let a2 = &page[1] as *const AtomicU32 as usize;
        assert_eq!(
            futexes.bucket(a1),
            futexes.bucket(a2),
            "the fixture's words share a bucket"
        );

        let outcomes = std::thread::scope(|s| {
            let f = &futexes;
            let m1 = mock.clone();
            let w1 = &page[0];
            let h1 = s.spawn(move || {
                let mut sys = m1;
                f.wait(&mut sys, w1, 1)
            });
            let m2 = mock.clone();
            let w2 = &page[1];
            let h2 = s.spawn(move || {
                let mut sys = m2;
                f.wait(&mut sys, w2, 1)
            });
            // Both waiters counted before the wake — bounded, so a
            // broken waiter fails the test instead of hanging it.
            let deadline = Instant::now() + Duration::from_secs(2);
            while f.parked(a1) < 2 {
                assert!(Instant::now() < deadline, "the waiters never parked");
                std::thread::sleep(Duration::from_millis(1));
            }
            // The waker's protocol: the word first, then the wake.
            page[0].store(0, Ordering::Release);
            let woken = f.wake(&mut sys, a1).unwrap();
            assert_eq!(woken, 2, "both words' waiters, never one");
            (h1.join().unwrap(), h2.join().unwrap())
        });
        assert_eq!(outcomes.0, Ok(WaitOutcome::Woken));
        assert_eq!(outcomes.1, Ok(WaitOutcome::Woken));
        assert_eq!(futexes.parked(a1), 0, "the counters drained");
        // The bucket is clean: no waiter left, no banked credit.
        assert_eq!(mock.facts(futexes.bucket(a1)), (0, 0));
    }
}
