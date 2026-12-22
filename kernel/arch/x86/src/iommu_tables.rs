//! What the two IOMMU drivers (VT-d in [`crate::iommu`], AMD-Vi in
//! [`crate::amd_iommu`]) share: pages for the tables the hardware reads,
//! the way a domain's tables go back to the allocator, and the ids of
//! live domains.

use alloc::vec::Vec;
use core::ptr;

use system_types::traits::vm::{MapError, PhysicalAddress, SystemPageAllocator};

use crate::state::HhdmView;

/// Address bits (51:12) of a translation table entry, the same for both
/// vendors.
pub(crate) const ENTRY_ADDR: u64 = 0x000F_FFFF_FFFF_F000;

/// `(base, length)` of the addresses a device writes to raise an
/// interrupt: no IOMMU translates them, for either vendor.
pub(crate) const MSI_WINDOW: (u64, u64) = (0xFEE0_0000, 0x10_0000);

/// Entries of one translation table page.
const TABLE_ENTRIES: usize = 512;

/// Zeroed physically contiguous pages for a table the hardware reads.
///
/// Dropping it frees nothing. A unit's own tables live until power-off;
/// a domain's go back through [`free_tree`] once the hardware is off them.
pub(crate) struct HwPages {
    pub phys: u64,
    pub ptr: *mut u8,
    pub pages: usize,
}

// The raw pointer is only used under the owner's lock.
unsafe impl Send for HwPages {}
unsafe impl Sync for HwPages {}

impl HwPages {
    /// `pages` — a power of two.
    pub fn alloc_zeroed(
        pages: usize,
        alloc: &dyn SystemPageAllocator,
        hhdm: HhdmView,
    ) -> Result<Self, MapError> {
        debug_assert!(pages > 0 && pages.is_power_of_two());
        let phys = alloc.alloc_range(pages.trailing_zeros() as usize)?.as_usize();
        // SAFETY: the range was just allocated and is ours.
        let ptr = unsafe { hhdm.ptr(phys) };
        unsafe { ptr::write_bytes(ptr, 0, pages * 4096) };
        Ok(Self { phys: phys as u64, ptr, pages })
    }
}

/// Gives every page of a domain's four-level table tree back to `alloc`.
///
/// Both formats agree on what this needs: an entry that points to a
/// table has bit 0 set and the table's address in [`ENTRY_ADDR`]. The
/// leaves are not followed, the memory they name is not the domain's.
///
/// # Safety
/// `root` is the root table of a domain built from single pages of
/// `alloc`, and nothing reads the tree any more: no device entry points
/// to it and the hardware's caches of the domain are flushed.
pub(crate) unsafe fn free_tree(root: u64, hhdm: HhdmView, alloc: &dyn SystemPageAllocator) {
    // SAFETY: the caller's contract, one level at a time.
    unsafe { free_level(root, 3, hhdm, alloc) }
}

/// `below` — how many levels of tables hang from this one.
unsafe fn free_level(table: u64, below: usize, hhdm: HhdmView, alloc: &dyn SystemPageAllocator) {
    if below > 0 {
        // SAFETY: a live table page of the tree.
        let entries = unsafe { hhdm.ptr(table as usize) } as *const u64;
        for i in 0..TABLE_ENTRIES {
            // SAFETY: within the page.
            let entry = unsafe { ptr::read_volatile(entries.add(i)) };
            if entry & 1 != 0 {
                // SAFETY: an intermediate entry points to a table of the tree.
                unsafe { free_level(entry & ENTRY_ADDR, below - 1, hhdm, alloc) };
            }
        }
    }
    let _ = alloc.free_range(PhysicalAddress::new(table as usize), 0);
}

/// A domain that has an id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LiveDomain {
    /// Physical address of its root table: how a caller names it.
    pub root: u64,
    pub did: u16,
    /// Units (bit mask) that may have cached something of it.
    pub units: u32,
}

/// Ids of the live domains.
///
/// The hardware tags cached translations with the id, so an id is given
/// to another domain only after [`Self::remove`], and that is called
/// once the caches of the domain are flushed.
pub(crate) struct DomainIds {
    next: u32,
    /// Ids are `1..limit`: 0 means "no domain" (VT-d reserves it).
    limit: u32,
    live: Vec<LiveDomain>,
}

impl DomainIds {
    /// `count` — how many ids the hardware tells apart, 0 included.
    pub const fn new(count: u32) -> Self {
        let limit = if count > 0x1_0000 { 0x1_0000 } else { count };
        Self { next: 1, limit, live: Vec::new() }
    }

    /// An id for the domain with this root table; `None` — all are taken,
    /// or there is no memory for the record.
    pub fn insert(&mut self, root: u64) -> Option<u16> {
        self.live.try_reserve(1).ok()?;
        for _ in 1..self.limit {
            let did = self.next as u16;
            self.next = if self.next + 1 < self.limit { self.next + 1 } else { 1 };
            if self.live.iter().all(|d| d.did != did) {
                self.live.push(LiveDomain { root, did, units: 0 });
                return Some(did);
            }
        }
        None
    }

    pub fn get(&self, root: u64) -> Option<LiveDomain> {
        self.live.iter().find(|d| d.root == root).copied()
    }

    /// The domain is about to be used by `unit`: flushes go there too
    /// from now on. Returns the domain.
    pub fn mark(&mut self, root: u64, unit: usize) -> Option<LiveDomain> {
        let domain = self.live.iter_mut().find(|d| d.root == root)?;
        domain.units |= 1 << unit;
        Some(*domain)
    }

    /// The domain is gone, its id may be given again.
    pub fn remove(&mut self, root: u64) -> Option<LiveDomain> {
        let at = self.live.iter().position(|d| d.root == root)?;
        Some(self.live.swap_remove(at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;

    #[test]
    fn ids_come_back_and_zero_is_never_given() {
        let mut ids = DomainIds::new(4);
        let given: Vec<u16> = (0..3).map(|i| ids.insert(0x1000 * (i + 1)).unwrap()).collect();
        assert_eq!(given, [1, 2, 3]);
        assert_eq!(ids.insert(0x9000), None, "all three are in use");
        assert_eq!(ids.remove(0x2000).map(|d| d.did), Some(2));
        assert_eq!(ids.remove(0x2000), None, "gone already");
        assert_eq!(ids.insert(0x9000), Some(2), "the freed id is the only one left");
        assert_eq!(ids.get(0x9000).map(|d| d.did), Some(2));
    }

    #[test]
    fn ids_outlive_any_number_of_domains() {
        // One at a time, more often than there are ids: the monotonic
        // counter this replaces ran out here.
        let mut ids = DomainIds::new(16);
        ids.insert(0x1000).unwrap();
        for i in 0..100u64 {
            let root = 0x10_0000 + i * 0x1000;
            let did = ids.insert(root).expect("an id is free");
            assert_ne!(did, 0);
            assert_ne!(did, ids.get(0x1000).unwrap().did, "the live domain keeps its id");
            ids.remove(root).unwrap();
        }
    }

    #[test]
    fn the_whole_16_bit_space_is_usable() {
        let mut ids = DomainIds::new(0x1_0000);
        ids.next = 0xFFFF;
        assert_eq!(ids.insert(0x1000), Some(0xFFFF));
        assert_eq!(ids.insert(0x2000), Some(1));
    }

    #[test]
    fn mark_collects_units() {
        let mut ids = DomainIds::new(16);
        ids.insert(0x1000).unwrap();
        assert_eq!(ids.mark(0x1000, 0).unwrap().units, 1);
        assert_eq!(ids.mark(0x1000, 3).unwrap().units, 0b1001);
        assert_eq!(ids.mark(0x2000, 0), None);
    }

    #[test]
    fn a_tree_goes_back_page_by_page_and_its_leaves_do_not() {
        let _arena = test_support::arena_lock();
        test_support::setup();
        let hhdm = crate::state::hhdm();
        let alloc = test_support::alloc();
        let page = || HwPages::alloc_zeroed(1, alloc, hhdm).unwrap();
        let link = |table: &HwPages, at: usize, entry: u64| unsafe {
            ptr::write_volatile((table.ptr as *mut u64).add(at), entry)
        };
        let (root, l3, l2a, l2b, l1) = (page(), page(), page(), page(), page());
        // Rights bits as VT-d (0x3) and as AMD-Vi (level, IR, IW) set them.
        link(&root, 511, l3.phys | 0x3);
        link(&l3, 0, l2a.phys | 1 | 2 << 9 | 0b11 << 61);
        link(&l3, 511, l2b.phys | 0x3);
        link(&l2a, 7, l1.phys | 0x3);
        let data = 0x5000_0000;
        link(&l1, 3, data | 0x3);
        test_support::alloc().take_freed();
        unsafe { free_tree(root.phys, hhdm, alloc) };
        let mut freed: Vec<u64> = alloc.take_freed().into_iter().map(|p| p as u64).collect();
        freed.sort_unstable();
        let mut want = [root.phys, l3.phys, l2a.phys, l2b.phys, l1.phys];
        want.sort_unstable();
        assert_eq!(freed, want, "the tables, each once, and not the data page");
    }
}
