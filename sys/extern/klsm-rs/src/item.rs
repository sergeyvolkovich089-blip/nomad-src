//! Items and their allocation/free logic (§4, "Shared components" of the
//! paper).

use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};

mod sealed {
    pub trait Sealed {}
}

/// Integer key types accepted by the queue.  Sealed: only the primitive
/// integer types implement it, keeping keys `Copy` (cheap pivot/merge
/// comparisons, return-by-copy from `delete_min`) and totally ordered.
///
/// `K::MAX` doubles as the "empty" sentinel in pivot/min scans, so a key
/// equal to `K::MAX` is indistinguishable from an empty slot in those
/// paths — treat it as reserved.
pub trait Key: sealed::Sealed + Copy + Ord + Send + Sync + 'static {
    /// Largest value of the type; used as the empty-scan sentinel.
    const MAX: Self;
}

macro_rules! impl_key {
    ($($t:ty),* $(,)?) => {$(
        impl sealed::Sealed for $t {}
        impl Key for $t {
            const MAX: Self = <$t>::MAX;
        }
    )*};
}

impl_key!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize);

/// A single key plus payload, wrapped so it can be referenced from several
/// blocks simultaneously (paper: *"more than one pointer to an Item is
/// allowed to exist"*).
///
/// Logical deletion is a CAS from `0` to `1` on `taken` — like the paper's
/// `flag.test_and_set()`.  Because items live inside an `Arc` and are never
/// recycled while referenced (the EBR scheme retires whole `Arc`s, not bare
/// items), the flag is ABA-safe without the generation counter the C++
/// implementation needed (§4.4): an `Item` object is allocated exactly once
/// and freed exactly once, so observing `taken == 1` always refers to the
/// same logical deletion event.
///
/// The payload is moved out exactly once, by the thread whose `take` CAS
/// succeeded ([`Item::take_value`]).  Every other thread only ever reads
/// `key` and `taken`, never the payload.
pub struct Item<T = (), K: Key = u64> {
    pub key: K,
    value: UnsafeCell<Option<T>>,
    taken: AtomicU32,
}

// SAFETY: `key` is immutable and `taken` is atomic.  `value` is accessed
// only by the unique thread that won the deletion CAS, so that access is
// exclusive; `T: Send` because the winning thread may differ from the
// inserting thread.
unsafe impl<T: Send, K: Key> Sync for Item<T, K> {}

impl<T, K: Key> Item<T, K> {
    #[inline]
    pub fn new(key: K, value: T) -> Arc<Self> {
        Arc::new(Item {
            key,
            value: UnsafeCell::new(Some(value)),
            taken: AtomicU32::new(0),
        })
    }

    #[inline]
    pub fn is_taken(&self) -> bool {
        self.taken.load(Ordering::Acquire) != 0
    }

    /// Try to logically delete this item.  Returns `true` on success, i.e.
    /// if this call was the one that deleted it.  The payload (if any) is
    /// left inside the item and dropped with it.
    #[inline]
    pub fn take(&self) -> bool {
        self.taken
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Logically delete this item and move its payload out.  Returns
    /// `Some(value)` only for the thread that won the deletion CAS; losers
    /// get `None`.
    #[inline]
    pub fn take_value(&self) -> Option<T> {
        if self.take() {
            // SAFETY: the CAS above grants exclusive ownership of `value`;
            // no other thread reads or writes it (readers only touch `key`
            // and `taken`), and the winner extracts it exactly once.
            unsafe { (*self.value.get()).take() }
        } else {
            None
        }
    }
}

/// A live reference to an [`Item`] stored inside a block.
///
/// This is a plain clone of the `Arc`, so keeping it alive pins the item's
/// memory — a Rust-native replacement for the hazard-pointer-style manual
/// pinning of the C++ implementation.
pub type ItemRef<T = (), K = u64> = Arc<Item<T, K>>;
