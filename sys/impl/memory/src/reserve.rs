//! The heap's last block.
//!
//! Freeing needs memory too: a kill, an unmap that splits a record, a
//! message that wakes somebody. Kernel code asks for it in many places
//! that cannot refuse, so a heap that has run dry would take the machine
//! down. A block is therefore set aside at boot. The heap gets it when the
//! pager has nothing left; from then on calls that make new objects are
//! refused ([`Reserve::whole`] is false) and what remains serves the calls
//! that free.

use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, Ordering};

/// The size of the block.
pub const RESERVE_BYTES: usize = 4 << 20;
/// While the block is in use: a call that makes something new needs this
/// much of the heap in one piece. More than any such call takes.
pub const SLACK_BYTES: usize = 1 << 20;

pub struct Reserve(AtomicPtr<u8>);

impl Reserve {
    pub const fn new() -> Self {
        Self(AtomicPtr::new(ptr::null_mut()))
    }

    /// Is the block still aside?
    #[inline]
    pub fn whole(&self) -> bool {
        !self.0.load(Ordering::Relaxed).is_null()
    }

    /// Sets a block aside; `false` — there is one already.
    pub fn put(&self, block: NonNull<u8>) -> bool {
        self.0.compare_exchange(ptr::null_mut(), block.as_ptr(), Ordering::Release, Ordering::Relaxed).is_ok()
    }

    /// The block, for the first who asks.
    pub fn take(&self) -> Option<NonNull<u8>> {
        NonNull::new(self.0.swap(ptr::null_mut(), Ordering::Acquire))
    }
}

/// May a call make something new? `refill` brings a block from the pager,
/// `give_back` returns one that somebody else was quicker with, `spare`
/// tells whether the heap itself still has [`SLACK_BYTES`].
pub fn may_grow(
    reserve: &Reserve,
    refill: impl FnOnce() -> Option<NonNull<u8>>,
    give_back: impl FnOnce(NonNull<u8>),
    spare: impl FnOnce() -> bool,
) -> bool {
    if reserve.whole() {
        return true;
    }
    if let Some(block) = refill() {
        if !reserve.put(block) {
            give_back(block);
        }
        return true;
    }
    spare()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block() -> NonNull<u8> {
        NonNull::dangling()
    }

    #[test]
    fn one_block_goes_to_one_taker() {
        let reserve = Reserve::new();
        assert!(!reserve.whole() && reserve.take().is_none());
        assert!(reserve.put(block()) && !reserve.put(block()));
        let taken: usize = std::thread::scope(|s| {
            let takers: std::vec::Vec<_> = (0..8).map(|_| s.spawn(|| reserve.take().is_some() as usize)).collect();
            takers.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert_eq!(taken, 1);
        assert!(!reserve.whole());
    }

    #[test]
    fn new_objects_wait_for_memory() {
        let reserve = Reserve::new();
        let never = |_| panic!("nothing to give back");
        // Whole: nobody is asked.
        reserve.put(block());
        assert!(may_grow(&reserve, || panic!(), never, || panic!()));
        // In use: only a heap with room of its own lets them through.
        reserve.take();
        assert!(!may_grow(&reserve, || None, never, || false));
        assert!(may_grow(&reserve, || None, never, || true));
        assert!(!reserve.whole());
        // The pager has memory again: the block is back.
        assert!(may_grow(&reserve, || Some(block()), never, || panic!()));
        assert!(reserve.whole());
        // Two refilled at once: one of the blocks goes back.
        let mut returned = 0;
        reserve.take();
        assert!(may_grow(&reserve, || { reserve.put(block()); Some(block()) }, |_| returned += 1, || panic!()));
        assert_eq!(returned, 1);
    }
}
