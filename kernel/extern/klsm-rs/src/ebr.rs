//! Epoch-based reclamation (EBR).
//!
//! The paper (§4.4) uses the wait-free memory reuse scheme of Wimmer's
//! thesis and relies on a garbage collector otherwise.  This crate instead
//! combines two standard Rust tools:
//!
//! * `alloc::sync::Arc` for nested data (`Item`s inside `Block`s, `Block`s
//!   inside arrays) — precise reference counting, no use-after-free, and no
//!   ABA on item flags because an `Item` is never reused while any block
//!   still references it;
//! * epoch-based reclamation for the few *published* pointers that are
//!   swapped with compare-and-swap (`BlockArray` nodes in the shared k-LSM,
//!   `Block` slots of distributed LSMs): a reader loads the pointer while
//!   pinned, so the old object cannot be freed before the reader unpins.
//!   This also makes the CAS itself ABA-safe: freed memory can only be
//!   recycled by the allocator after every pinned reader has moved on.
//!
//! Protocol (classic 3-epoch EBR): each participant stores the epoch it is
//! pinned at; the global epoch advances only when every *active* participant
//! has caught up with it; a bag of retired pointers is freed once the global
//! epoch is at least two epochs ahead of the bag's epoch.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::mem;
use core::ptr;
use core::sync::atomic::{fence, AtomicBool, AtomicPtr, AtomicUsize, Ordering};

/// Number of epochs between retirement and reclamation.
const RETIRE_LATENCY: usize = 2;

/// Maximum number of participants (queue handles) supported.
pub const MAX_PARTICIPANTS: usize = 128;

struct Deferred {
    ptr: *mut u8,
    drop_fn: unsafe fn(*mut u8),
}

// SAFETY: `Deferred` owns the pointee exclusively; it is never dereferenced
// concurrently, only moved to the reclaiming thread.
unsafe impl Send for Deferred {}

/// A participant in epoch-based reclamation.  One per queue handle.
///
/// The retirement bags live behind an `UnsafeCell` because they are only
/// ever touched by the *owning* thread, while `epoch` / `active` are read by
/// all threads.  All methods that touch the bags must only be called by the
/// owner (they take `&self` because the participant is shared through the
/// static registry).
pub struct Participant {
    epoch: AtomicUsize,
    active: AtomicBool,
    bags: UnsafeCell<[Vec<Deferred>; 3]>,
    /// The epoch each bag slot was last filled for (usize::MAX = empty).
    bag_epoch: UnsafeCell<[usize; 3]>,
}

// SAFETY: `bags` / `bag_epoch` are only accessed by the owning thread (see
// type docs); `epoch` and `active` are atomics.
unsafe impl Sync for Participant {}

impl Default for Participant {
    fn default() -> Self {
        Self::new()
    }
}

impl Participant {
    #[inline]
    pub const fn new() -> Self {
        Participant {
            epoch: AtomicUsize::new(0),
            active: AtomicBool::new(false),
            bags: UnsafeCell::new([Vec::new(), Vec::new(), Vec::new()]),
            bag_epoch: UnsafeCell::new([usize::MAX; 3]),
        }
    }

    /// Enter a critical section.  Returned guard unpins on drop.
    #[inline]
    pub fn pin(&self) -> Guard<'_> {
        let global = GLOBAL_EPOCH.load(Ordering::Relaxed);
        self.epoch.store(global, Ordering::SeqCst);
        self.active.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        self.try_advance();
        Guard {
            participant: self,
            _not_send: PhantomData,
        }
    }

    #[inline]
    fn unpin(&self) {
        self.active.store(false, Ordering::Release);
    }

    /// Attempt to advance the global epoch (one latch holder at a time).
    fn try_advance(&self) {
        if ADVANCE_LATCH
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let current = GLOBAL_EPOCH.load(Ordering::Relaxed);
            let mut lagging = false;
            // Полигон 2026-12-06: слот REGISTRY содержал мусор (0x2) —
            // чтение p.active фолтило ядро. Ранний детект: указатель
            // меньше страницы — это НЕ Participant (Box из кучи ядра),
            // печатаем слот и len ДО фолта, чтобы видеть масштаб порчи.
            #[cfg(feature = "kernel-diag")]
            {
                let n = REGISTRY.len.load(Ordering::Acquire);
                for i in 0..n.min(crate::ebr::MAX_PARTICIPANTS) {
                    let raw = REGISTRY.slots[i].load(Ordering::Acquire);
                    if !raw.is_null() && (raw as usize) < 0x1000 {
                        crate::ebr::diag_corrupt_slot(i, raw, n);
                    }
                }
                // Канарейка первого изменения: паспорт слотов снимается
                // раз в N проходов; расхождение = порча В ХОДЕ (какой
                // слот и с какого значения → профиль писателя).
                #[cfg(feature = "kernel-diag")]
                {
                    use core::sync::atomic::AtomicU64;
                    static PASS: AtomicU64 = AtomicU64::new(0);
                    static LAST: [AtomicU64; 16] = {
                        #[allow(clippy::declare_interior_mutable_const)]
                        const Z: AtomicU64 = AtomicU64::new(0);
                        [Z; 16]
                    };
                    let pass = PASS.fetch_add(1, Ordering::Relaxed);
                    if pass % 1024 == 0 {
                        for i in 0..16 {
                            let raw = REGISTRY.slots[i].load(Ordering::Acquire) as u64;
                            let prev = LAST[i].swap(raw, Ordering::Relaxed);
                            if prev != 0 && prev != raw {
                                crate::ebr::diag_slot_flip(i, prev, raw);
                            }
                        }
                    }
                }
            }
            for p in REGISTRY.iter() {
                if p.active.load(Ordering::Relaxed) {
                    let e = p.epoch.load(Ordering::Relaxed);
                    // `e` can be `current` (caught up) or older (lagging).
                    // Newer is impossible: epochs are copied from global.
                    if e != current {
                        lagging = true;
                        break;
                    }
                }
            }
            if !lagging {
                GLOBAL_EPOCH.store(current.wrapping_add(1), Ordering::Release);
            }
            ADVANCE_LATCH.store(false, Ordering::Release);
        }
    }

    /// Park a pointer for deferred reclamation.  Must be called while pinned
    /// (through a [`Guard`]); use [`Guard::retire`] instead of calling this
    /// directly.
    #[inline]
    fn retire_raw(&self, d: Deferred) {
        let epoch = GLOBAL_EPOCH.load(Ordering::Relaxed);
        let slot = epoch % 3;
        // SAFETY: owner thread only.
        let bags = unsafe { &mut *self.bags.get() };
        let tags = unsafe { &mut *self.bag_epoch.get() };
        if tags[slot] != epoch {
            // Stale bag in this slot: it is from an epoch `e` with
            // `e ≡ epoch (mod 3)` and `e < epoch`, hence `epoch ≥ e + 3`,
            // which is past the retire latency — safe to flush.
            debug_assert!(tags[slot] == usize::MAX || epoch.wrapping_sub(tags[slot]) >= 3);
            flush_bag(bags, tags, slot);
            tags[slot] = epoch;
        }
        bags[slot].push(d);
        if bags[slot].len() >= 128 {
            // Opportunistically reclaim bags on threshold.  The `now`
            // passed here is the REAL current epoch: passing a future
            // epoch would flush bags retired fewer than RETIRE_LATENCY
            // epochs ago, freeing memory a pinned reader may still hold.
            self.reclaim_old(epoch);
        }
    }

    /// Free every bag whose epoch is at least [`RETIRE_LATENCY`] behind
    /// `now`.  Owner thread only.
    fn reclaim_old(&self, now: usize) {
        // SAFETY: owner thread only.
        let bags = unsafe { &mut *self.bags.get() };
        let tags = unsafe { &mut *self.bag_epoch.get() };
        for slot in 0..3 {
            let t = tags[slot];
            if t != usize::MAX && now.wrapping_sub(t) >= RETIRE_LATENCY {
                flush_bag(bags, tags, slot);
            }
        }
    }
}

fn flush_bag(bags: &mut [Vec<Deferred>; 3], tags: &mut [usize; 3], slot: usize) {
    tags[slot] = usize::MAX;
    let bag = mem::take(&mut bags[slot]);
    for d in bag {
        // SAFETY: the deferred pointer was retired at least RETIRE_LATENCY
        // epochs ago; no pinned reader can still hold a reference.
        unsafe { (d.drop_fn)(d.ptr) };
    }
}

/// RAII critical-section guard returned by [`Participant::pin`].
pub struct Guard<'p> {
    participant: &'p Participant,
    _not_send: PhantomData<*mut ()>,
}

impl Guard<'_> {
    /// Deferred-drop an owned heap object of type `T`.
    ///
    /// # Safety
    /// `ptr` must have been allocated via `Box` (or `Arc::into_raw` with a
    /// matching drop fn) and the caller must give up ownership: the pointer
    /// must not be used after being retired.
    #[inline]
    pub unsafe fn retire<T>(&self, ptr: *mut T) {
        unsafe fn drop_box<T>(p: *mut u8) {
            // SAFETY: guaranteed by the caller of `retire`.
            unsafe { drop(Box::from_raw(p as *mut T)) };
        }
        self.participant.retire_raw(Deferred {
            ptr: ptr as *mut u8,
            drop_fn: drop_box::<T>,
        });
    }

    /// Deferred-drop an `Arc` given as a raw pointer from `Arc::into_raw`.
    ///
    /// # Safety
    /// `ptr` must come from `Arc::into_raw` for the matching `T` and the
    /// caller must give up that ownership.
    #[inline]
    pub unsafe fn retire_arc<T>(&self, ptr: *mut T) {
        unsafe fn drop_arc<T>(p: *mut u8) {
            // SAFETY: guaranteed by the caller of `retire_arc`.
            unsafe { drop(alloc::sync::Arc::from_raw(p as *const T)) };
        }
        self.participant.retire_raw(Deferred {
            ptr: ptr as *mut u8,
            drop_fn: drop_arc::<T>,
        });
    }
}

impl Drop for Guard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.participant.try_advance();
        let now = GLOBAL_EPOCH.load(Ordering::Relaxed);
        self.participant.reclaim_old(now);
        self.participant.unpin();
    }
}

// ---------------------------------------------------------------------------
// Static registry of participants.
// ---------------------------------------------------------------------------

struct Registry {
    slots: [AtomicPtr<Participant>; MAX_PARTICIPANTS],
    len: AtomicUsize,
}

impl Registry {
    const fn new() -> Self {
        #[allow(clippy::declare_interior_mutable_const)]
        const NULL: AtomicPtr<Participant> = AtomicPtr::new(ptr::null_mut());
        Registry {
            slots: [NULL; MAX_PARTICIPANTS],
            len: AtomicUsize::new(0),
        }
    }

    fn register(&self, p: &'static Participant) -> usize {
        // Reuse freed slots first (a Registration may be dropped at any
        // time, e.g. short-lived test handles); fall back to appending.
        for i in 0..MAX_PARTICIPANTS {
            if self.slots[i]
                .compare_exchange(
                    ptr::null_mut(),
                    p as *const _ as *mut _,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                // Bump the high-water mark so iterators see this slot.
                let cur = self.len.load(Ordering::Acquire);
                if cur <= i {
                    self.len.store(i + 1, Ordering::Release);
                }
                return i;
            }
        }
        panic!("klsm: too many concurrent participants (max {MAX_PARTICIPANTS})")
    }

    fn iter(&self) -> ParticipantIter<'_> {
        let n = self.len.load(Ordering::Acquire).min(MAX_PARTICIPANTS);
        ParticipantIter {
            registry: self,
            remaining: n,
        }
    }
}

struct ParticipantIter<'r> {
    registry: &'r Registry,
    remaining: usize,
}

impl<'r> Iterator for ParticipantIter<'r> {
    type Item = &'r Participant;

    fn next(&mut self) -> Option<&'r Participant> {
        while self.remaining > 0 {
            let idx = self.remaining - 1;
            self.remaining -= 1;
            // Acquire: synchronizes with the registering thread's release
            // CAS, so the non-atomic field initialization performed while
            // constructing the Participant is visible before we read its
            // atomics (a Relaxed load here is a data race on first
            // publication).
            let raw = self.registry.slots[idx].load(Ordering::Acquire);
            if !raw.is_null() {
                // SAFETY: participants are never freed — deregistered ones
                // are returned to the free list and reused — so the
                // reference stays valid regardless of when the owning
                // Registration drops.
                return Some(unsafe { &*raw });
            }
        }
        None
    }
}

static GLOBAL_EPOCH: AtomicUsize = AtomicUsize::new(0);
static ADVANCE_LATCH: AtomicBool = AtomicBool::new(false);
static REGISTRY: Registry = Registry::new();

/// Полигон 2026-12-06 (feature `kernel-diag`): хук раннего детекта
/// порчи REGISTRY-слота. Ядро ставит вывод в serial; хост-тесты не
/// ставят ничего — вызов безопасно уходят в никуда.
#[cfg(feature = "kernel-diag")]
pub static DIAG_CORRUPT_SLOT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Сообщить о слоте, содержащем указатель меньше страницы (мусор):
/// `(idx, raw, len)`. Без установленного хука — no-op.
#[cfg(feature = "kernel-diag")]
pub fn diag_corrupt_slot(idx: usize, raw: *mut Participant, len: usize) {
    let hook = DIAG_CORRUPT_SLOT.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        let f: fn(usize, usize, usize) = unsafe { core::mem::transmute(hook) };
        f(idx, raw as usize, len);
    }
}

/// Канарейка: слот REGISTRY изменился между проходами (0 не бывает:
// реальные Participant — HHDM-указатели). `(idx, prev, next)`.
#[cfg(feature = "kernel-diag")]
pub fn diag_slot_flip(idx: usize, prev: u64, next: u64) {
    let hook = DIAG_CORRUPT_SLOT.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // Профиль: старшие 32 бита — idx/дельта, младшие — new value
        // (писатель виден по типу значений).
        let f: fn(usize, usize, usize) = unsafe { core::mem::transmute(hook) };
        f(idx, prev as usize, next as usize);
    }
}

// ---------------------------------------------------------------------------
// Free list of quiesced participants.
// ---------------------------------------------------------------------------
// Registration::drop returns the participant here instead of leaking a fresh
// allocation per registration.  Participants are still never FREED (a racing
// registry iterator may hold a reference to a just-deregistered
// participant), but they are REUSED, so steady-state handle churn (pools,
// tests) no longer grows the leak.  The list has MAX_PARTICIPANTS slots; a
// release that finds it full simply leaks that one participant (bounded and
// safe).

const fn null_participant_slots() -> [AtomicPtr<Participant>; MAX_PARTICIPANTS] {
    #[allow(clippy::declare_interior_mutable_const)]
    const NULL: AtomicPtr<Participant> = AtomicPtr::new(ptr::null_mut());
    [NULL; MAX_PARTICIPANTS]
}

static FREE_LIST: [AtomicPtr<Participant>; MAX_PARTICIPANTS] = null_participant_slots();

/// Take a participant from the free list, or allocate a fresh one.
fn acquire_participant() -> &'static Participant {
    for slot in FREE_LIST.iter() {
        let p = slot.load(Ordering::Acquire);
        if !p.is_null()
            && slot
                .compare_exchange(p, ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            // SAFETY: the pointer was published by `release_participant`
            // from a Box that is never freed; the Acquire load above
            // synchronizes with that release CAS, so the quiesced state
            // (active = false, bags settled) is visible.
            return unsafe { &*p };
        }
    }
    Box::leak(Box::new(Participant::new()))
}

/// Return a quiesced participant to the free list for reuse.
fn release_participant(p: &Participant) {
    let raw = p as *const Participant as *mut Participant;
    for slot in FREE_LIST.iter() {
        if slot
            .compare_exchange(ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
    }
    // Free list full (more than MAX_PARTICIPANTS participants in flight
    // churn): leak this one — never freed, so no use-after-free is possible.
}

/// A registered EBR participant; deregisters on drop.
///
/// Each [`crate::klsm::Handle`] owns one `Registration`; the returned id is
/// used as the thread identity for Bloom filters (local ordering semantics)
/// and victim selection.
pub struct Registration {
    idx: usize,
    participant: &'static Participant,
}

impl Registration {
    pub fn new() -> Self {
        let participant = acquire_participant();
        let idx = REGISTRY.register(participant);
        Registration { idx, participant }
    }

    #[inline]
    pub fn participant(&self) -> &Participant {
        self.participant
    }

    /// Stable participant id in `0..MAX_PARTICIPANTS`.
    #[inline]
    pub fn id(&self) -> usize {
        self.idx
    }
}

impl Default for Registration {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let p = self.participant;
        // Make sure we are not blocking epoch advancement.
        p.active.store(false, Ordering::Release);
        // Advance epochs until our own garbage is reclaimable.  Every other
        // participant is either inactive (cannot block) or running an
        // operation (will unpin soon), so this terminates in practice; if it
        // does not (a crashed pinned thread), we leak the bags — safe, just
        // not timely.
        for _ in 0..100_000 {
            p.try_advance();
            let now = GLOBAL_EPOCH.load(Ordering::Relaxed);
            // SAFETY: owner thread only; the shared reborrows die at the
            // end of each iteration, before any `&mut` is created below.
            let pending = unsafe {
                let tags = &*p.bag_epoch.get();
                (0..3).any(|s| {
                    let t = tags[s];
                    t != usize::MAX && now.wrapping_sub(t) < RETIRE_LATENCY
                })
            };
            let bags_empty = unsafe { p.bags.get().as_ref().unwrap().iter().all(|b| b.is_empty()) };
            if !pending && bags_empty {
                break;
            }
            // Reclaim with the REAL current epoch: advancing the epoch by
            // try_advance above is what makes bags grace-eligible; passing
            // a future epoch here would free bags (and anything retired
            // through them, e.g. DistLsm boxes) while a pinned reader in
            // another thread may still be dereferencing them.
            p.reclaim_old(now);
            #[cfg(feature = "std")]
            std::hint::spin_loop();
        }
        // Final sweep: free bags only when safe.  If other participants
        // are active (possibly pinned mid-read), free only bags past the
        // retire latency and leak the rest — a bounded leak beats a UAF.
        // (Test/bench drivers create+drop Handles in loops, so we cannot
        // assume single-threadedness here.)
        let others_active = REGISTRY
            .iter()
            .any(|o| !core::ptr::eq(o, p) && o.active.load(Ordering::Acquire));
        let now = GLOBAL_EPOCH.load(Ordering::Relaxed);
        // SAFETY: owner thread only; `bags` and `tags` alias two *distinct*
        // UnsafeCells, and the loop reborrows them instead of creating
        // second `&mut`s of the same cell.
        let bags = unsafe { &mut *p.bags.get() };
        let tags = unsafe { &mut *p.bag_epoch.get() };
        for slot in 0..3 {
            let safe = !others_active
                || tags[slot] == usize::MAX
                || now.wrapping_sub(tags[slot]) >= RETIRE_LATENCY;
            if safe {
                flush_bag(&mut *bags, &mut *tags, slot);
            }
        }
        REGISTRY.slots[self.idx].store(ptr::null_mut(), Ordering::Release);
        // The participant is quiesced: return it for reuse instead of
        // leaking a fresh allocation on the next Registration::new.
        release_participant(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;

    #[test]
    fn retire_reclaims_after_grace() {
        let reg = Registration::new();
        {
            let guard = reg.participant().pin();
            let a = Box::new(7u64);
            unsafe { guard.retire(Box::into_raw(a)) };
            // Still pinned: not freed yet.
        } // unpin
        // Force several epoch advances; the deferred box must be freed
        // without crashing (valgrind/ASan would catch a double free).
        for _ in 0..10 {
            let g = reg.participant().pin();
            drop(g);
        }
    }

    #[test]
    fn retire_arc_drops_once() {
        let reg = Registration::new();
        let arc = Arc::new([0u8; 32]);
        let weak = Arc::downgrade(&arc);
        {
            let guard = reg.participant().pin();
            let raw = Arc::into_raw(arc) as *mut [u8; 32];
            unsafe { guard.retire_arc(raw) };
        }
        // The Arc is freed once the global epoch is two epochs past the
        // retirement epoch.  Concurrently running tests hold pins that can
        // stall the epoch advance for a while (the registry and the epoch
        // are process-global), so WAIT for reclamation with a budget
        // instead of assuming a fixed number of pin/unpin cycles suffices.
        let mut reclaimed = false;
        for _ in 0..100_000 {
            let g = reg.participant().pin();
            drop(g);
            if weak.upgrade().is_none() {
                reclaimed = true;
                break;
            }
        }
        assert!(
            reclaimed,
            "Arc must have been dropped after the grace period"
        );
    }
}
