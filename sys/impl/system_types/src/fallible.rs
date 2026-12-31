//! Fallible metadata growth. The test hook is per-thread and fires only
//! when a real allocation would be needed.
use alloc::vec::Vec;
use crate::traits::vm::MapError;

#[cfg(test)]
std::thread_local! {
    static FAIL_AFTER: core::cell::Cell<Option<usize>> = const { core::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn fail_next_growth() {
    fail_growth_after(0);
}

#[cfg(test)]
pub(crate) fn reset() {
    FAIL_AFTER.with(|f| f.set(None));
}

#[cfg(test)]
pub(crate) fn fail_growth_after(successes: usize) {
    FAIL_AFTER.with(|f| f.set(Some(successes)));
}

pub(crate) fn reserve<T>(vec: &mut Vec<T>, additional: usize) -> Result<(), MapError> {
    if additional <= vec.capacity().saturating_sub(vec.len()) {
        return Ok(());
    }
    #[cfg(test)]
    if FAIL_AFTER.with(|f| match f.get() {
        Some(0) => { f.set(None); true }
        Some(n) => { f.set(Some(n - 1)); false }
        None => false,
    }) {
        return Err(MapError::OutOfMemory);
    }
    vec.try_reserve(additional).map_err(|_| MapError::OutOfMemory)
}
