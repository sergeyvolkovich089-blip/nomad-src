//! A table that grows by whole pages from the process's own pool
//! (2026-12-08) — for the allocation-free paths (the server loop's
//! connection table, the window manager), which used fixed arrays sized
//! by hand (64 connections, 16 windows — so 16 sessions per server).
//!
//! On the target each table reserves its own VA slice and maps more of
//! it with `MEM_ANON` from [`crate::window::pool`] when it runs out; the
//! ceiling is the pool's budget (a refused draw is "full"). Host builds
//! (tests) back it with a `Vec`.

use crate::cap::CapHandle;

/// Where the tables' VA slices start (above the window arena).
#[cfg(any(target_os = "none", target_os = "nomad"))]
const GROW_BASE: usize = 0x0000_0003_4000_0000;
/// One table's VA reservation (256 MiB — far past any pool budget).
#[cfg(any(target_os = "none", target_os = "nomad"))]
const GROW_SLICE: usize = 0x1000_0000;
/// The next free slice.
#[cfg(any(target_os = "none", target_os = "nomad"))]
static NEXT_SLICE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(GROW_BASE);

/// A growable array of `T` (slots start as `fill`).
pub struct GrowTable<T: Copy> {
    fill: T,
    as_cap: CapHandle,
    #[cfg(any(target_os = "none", target_os = "nomad"))]
    base: usize,
    #[cfg(any(target_os = "none", target_os = "nomad"))]
    cap: usize,
    #[cfg(not(any(target_os = "none", target_os = "nomad")))]
    host: alloc::vec::Vec<T>,
}

#[cfg(not(any(target_os = "none", target_os = "nomad")))]
extern crate alloc;

/// How many bytes one growth step maps.
const STEP_BYTES: usize = 4096;

impl<T: Copy> GrowTable<T> {
    /// An empty table; `as_cap` is the own AS (a ref) the pages map into.
    pub const fn new(as_cap: CapHandle, fill: T) -> Self {
        Self {
            fill,
            as_cap,
            #[cfg(any(target_os = "none", target_os = "nomad"))]
            base: 0,
            #[cfg(any(target_os = "none", target_os = "nomad"))]
            cap: 0,
            #[cfg(not(any(target_os = "none", target_os = "nomad")))]
            host: alloc::vec::Vec::new(),
        }
    }

    /// The slots there are (used or not).
    pub fn capacity(&self) -> usize {
        #[cfg(any(target_os = "none", target_os = "nomad"))]
        {
            self.cap
        }
        #[cfg(not(any(target_os = "none", target_os = "nomad")))]
        {
            self.host.len()
        }
    }

    /// All slots.
    pub fn slots(&self) -> &[T] {
        #[cfg(any(target_os = "none", target_os = "nomad"))]
        {
            if self.cap == 0 {
                return &[];
            }
            // SAFETY: `cap` slots are mapped at `base`, initialised by `grow`.
            unsafe { core::slice::from_raw_parts(self.base as *const T, self.cap) }
        }
        #[cfg(not(any(target_os = "none", target_os = "nomad")))]
        {
            &self.host
        }
    }

    /// All slots, mutably.
    pub fn slots_mut(&mut self) -> &mut [T] {
        #[cfg(any(target_os = "none", target_os = "nomad"))]
        {
            if self.cap == 0 {
                return &mut [];
            }
            // SAFETY: as in `slots`; `&mut self` is the only access.
            unsafe { core::slice::from_raw_parts_mut(self.base as *mut T, self.cap) }
        }
        #[cfg(not(any(target_os = "none", target_os = "nomad")))]
        {
            &mut self.host
        }
    }

    /// Adds at least one page of slots; `false` — the pool (or the VA
    /// slice) refused: the table is as big as the budget lets it be.
    pub fn grow(&mut self) -> bool {
        let size = core::mem::size_of::<T>().max(1);
        let step = STEP_BYTES.div_ceil(size).max(1);
        #[cfg(not(any(target_os = "none", target_os = "nomad")))]
        {
            let _ = self.as_cap;
            self.host.extend(core::iter::repeat_n(self.fill, step));
            true
        }
        #[cfg(any(target_os = "none", target_os = "nomad"))]
        {
            use crate::abi::CapKind;
            use crate::cap::Rights;
            if self.base == 0 {
                self.base = NEXT_SLICE.fetch_add(GROW_SLICE, core::sync::atomic::Ordering::Relaxed);
            }
            let mapped = (self.cap * size).next_multiple_of(STEP_BYTES);
            let want = ((self.cap + step) * size).next_multiple_of(STEP_BYTES);
            if want > GROW_SLICE {
                return false;
            }
            if want > mapped {
                let Some(pool) = own_pool() else { return false };
                if let crate::SysResult::Err(_) = crate::mem::mem_anon(
                    pool,
                    CapKind::Ref,
                    self.as_cap,
                    CapKind::Ref,
                    self.base + mapped,
                    want - mapped,
                    Rights::READ.union(Rights::WRITE),
                ) {
                    return false;
                }
            }
            let new_cap = want / size;
            for i in self.cap..new_cap {
                // SAFETY: slot `i` lies inside the pages mapped above.
                unsafe { core::ptr::write((self.base as *mut T).add(i), self.fill) };
            }
            self.cap = new_cap;
            true
        }
    }
}

/// The process's pool: the one the composition installed, else the
/// tranche's own `ROLE_POOL` (every loader maps the tranche at
/// `TRANCHE_VA` for the task's life) — installed for the next caller.
#[cfg(any(target_os = "none", target_os = "nomad"))]
fn own_pool() -> Option<CapHandle> {
    let pool = crate::window::pool();
    if pool.0 != 0 {
        return Some(pool);
    }
    // SAFETY: the loaders map the tranche page read-only at TRANCHE_VA
    // before the first instruction, for the task's lifetime.
    let page = unsafe {
        core::slice::from_raw_parts(crate::loader::layout::TRANCHE_VA as *const u8, 4096)
    };
    let entry = crate::tranche::Tranche::parse(page)?.heap_pool()?;
    let pool = crate::caps::handle_of(entry.handle);
    crate::window::set_pool(pool);
    Some(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_grows_a_page_of_slots_at_a_time() {
        let mut t: GrowTable<Option<u64>> = GrowTable::new(CapHandle(0), None);
        assert_eq!(t.capacity(), 0);
        assert!(t.grow());
        let first = t.capacity();
        assert!(first >= 4096 / core::mem::size_of::<Option<u64>>());
        t.slots_mut()[3] = Some(7);
        assert!(t.grow());
        assert!(t.capacity() > first);
        assert_eq!(t.slots()[3], Some(7));
        assert!(t.slots()[first..].iter().all(|s| s.is_none()));
    }
}
