//! What the two IOMMU drivers (VT-d in [`crate::iommu`], AMD-Vi in
//! [`crate::amd_iommu`]) share: pages for the tables the hardware reads,
//! a domain's tree of translation tables, the ids of live domains, the
//! memory the firmware reserves for its devices, and the timer's look at
//! the fault logs.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use system_types::traits::iommu::{DeviceId, DmaAddress, DmaFlags, IommuBackend, IommuDomain, IommuError};
use system_types::traits::vm::{MapError, PageSize, PhysicalAddress, SystemPageAllocator};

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

/// Writes the cache lines of `[p, p + len)` back to memory: a unit that
/// does not snoop the CPU's caches reads its tables from there, and would
/// go on using what an entry said before.
pub(crate) fn write_back(p: *const u8, len: usize) {
    let end = p as usize + len;
    let mut line = p as usize & !63;
    while line < end {
        // SAFETY: a line of a live table; no data changes.
        unsafe { core::arch::x86_64::_mm_clflush(line as *const u8) };
        line += 64;
    }
    // SAFETY: a barrier.
    unsafe { core::arch::x86_64::_mm_mfence() };
    #[cfg(test)]
    crate::test_support::written_back(p, len);
}

/// Memory the firmware promised to devices (RMRR of VT-d, IVMD of
/// AMD-Vi): USB legacy buffers, the frame buffer of an integrated card.
/// They keep reaching it at its own addresses whoever drives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FirmwareRegion {
    /// PCI segment of the devices; `None` — every one.
    pub segment: Option<u16>,
    /// Their requester IDs, `first..=last`.
    pub first: u16,
    pub last: u16,
    /// Whole pages.
    pub base: u64,
    pub len: u64,
    pub rights: DmaFlags,
}

impl FirmwareRegion {
    pub fn applies(&self, dev: DeviceId) -> bool {
        let id = dev.as_u32();
        self.segment.is_none_or(|s| u32::from(s) == id >> 16) && (self.first..=self.last).contains(&(id as u16))
    }

    /// Maps the region into a domain. Pages the domain has already are
    /// another region's: they are left alone.
    pub fn map_into(&self, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        for at in (self.base as usize..(self.base + self.len) as usize).step_by(4096) {
            if domain.translate(DmaAddress::new(at)).is_none() {
                domain.map(DmaAddress::new(at), PhysicalAddress::new(at), 4096, PageSize::Kb4, self.rights)?;
            }
        }
        Ok(())
    }
}

/// The most regions a set can name.
const SET: usize = u64::BITS as usize;

/// Cuts a segment's requester IDs into runs whose devices share the same
/// regions: `(first, last, set)`, `set` — a mask over the first 64 of
/// `regions` ([`of_set`]). A domain per set keeps one device out of what
/// was promised to another. IDs without a region are left out.
pub(crate) fn runs_by_regions(regions: &[FirmwareRegion], segment: u16) -> Vec<(u16, u16, u64)> {
    if regions.len() > SET {
        crate::debug::log(&alloc::format!(
            "iommu: {} firmware regions, those after the first {SET} wait for a driver\n",
            regions.len()
        ));
    }
    let mine = || {
        regions.iter().take(SET).enumerate().filter(|(_, r)| r.segment.is_none_or(|s| s == segment))
    };
    let mut cuts: Vec<u32> = Vec::new();
    for (_, r) in mine() {
        cuts.push(u32::from(r.first));
        cuts.push(u32::from(r.last) + 1);
    }
    cuts.sort_unstable();
    cuts.dedup();
    cuts.windows(2)
        .filter_map(|w| {
            let (first, last) = (w[0] as u16, (w[1] - 1) as u16);
            let set = mine()
                .filter(|(_, r)| (r.first..=r.last).contains(&first))
                .fold(0u64, |set, (i, _)| set | 1 << i);
            (set != 0).then_some((first, last, set))
        })
        .collect()
}

/// The regions a set of [`runs_by_regions`] names.
pub(crate) fn of_set(regions: &[FirmwareRegion], set: u64) -> impl Iterator<Item = &FirmwareRegion> {
    regions.iter().take(SET).enumerate().filter(move |(i, _)| set & 1 << i != 0).map(|(_, r)| r)
}

/// Puts the firmware's regions of a device into its new domain. Without
/// one of them there is no domain: a driver must not cut its device off
/// memory the firmware still uses through it.
pub(crate) fn with_regions(
    backend: &dyn IommuBackend,
    regions: &[FirmwareRegion],
    dev: DeviceId,
    mut domain: Box<dyn IommuDomain + Send>,
) -> Result<Box<dyn IommuDomain + Send>, IommuError> {
    match regions.iter().filter(|r| r.applies(dev)).try_for_each(|r| r.map_into(&mut *domain)) {
        Ok(()) => Ok(domain),
        Err(e) => {
            // No device has seen it.
            backend.retire_domain(domain);
            Err(e)
        }
    }
}

/// [`IommuBackend::reserved`] of a device: the addresses its IOMMU does
/// not translate and the firmware's regions.
pub(crate) fn reserved(
    untranslated: &[(u64, u64)],
    regions: &[FirmwareRegion],
    dev: DeviceId,
    each: &mut dyn FnMut(u64, u64) -> Result<(), IommuError>,
) -> Result<(), IommuError> {
    let regions = regions.iter().filter(|r| r.applies(dev)).map(|r| (r.base, r.len));
    untranslated.iter().copied().chain(regions).try_for_each(|(base, len)| each(base, len))
}

/// How the entries of a translation table look: all in which the trees of
/// the two vendors differ.
#[derive(Clone, Copy)]
pub(crate) struct Format {
    /// An entry with any of these bits is in use.
    pub present: u64,
    pub read: u64,
    pub write: u64,
    /// What a leaf has besides its rights.
    pub leaf: u64,
    /// What a link to a table has. It allows everything: the leaf decides.
    pub link: u64,
    /// The bit at which a link tells the level of its table, if it does.
    pub level_at: Option<u32>,
}

/// A device's bus address space: a tree of tables of 512 entries, the
/// leaves are pages of 4 KiB.
///
/// The driver knows the domain's id by the root and does the
/// invalidations. The pages go back through
/// [`IommuBackend::retire_domain`].
pub(crate) struct DomainTables {
    root: u64,
    /// Tables on the way from the root to a page.
    levels: u8,
    /// Bits of a bus address the IOMMU translates.
    address_bits: u32,
    format: Format,
    /// The IOMMU snoops the CPU's caches when it reads the tables.
    coherent: bool,
    hhdm: HhdmView,
    alloc: &'static dyn SystemPageAllocator,
}

impl DomainTables {
    pub fn new(
        levels: u8,
        address_bits: u32,
        format: Format,
        coherent: bool,
        alloc: &'static dyn SystemPageAllocator,
        hhdm: HhdmView,
    ) -> Result<Self, MapError> {
        let root = HwPages::alloc_zeroed(1, alloc, hhdm)?;
        let tables = Self { root: root.phys, levels, address_bits, format, coherent, hhdm, alloc };
        tables.changed(root.ptr as *const u64, TABLE_ENTRIES);
        Ok(tables)
    }

    /// The IOMMU must see these entries.
    fn changed(&self, first: *const u64, entries: usize) {
        if !self.coherent {
            write_back(first as *const u8, entries * 8);
        }
    }

    /// Whole pages the IOMMU translates, up to the last one.
    fn check(&self, iova: u64, len: u64) -> Result<(), IommuError> {
        if len == 0 || len % 4096 != 0 {
            return Err(IommuError::InvalidLength);
        }
        if iova % 4096 != 0 {
            return Err(IommuError::NotAligned);
        }
        match iova.checked_add(len - 1) {
            Some(last) if last >> self.address_bits == 0 => Ok(()),
            _ => Err(IommuError::OutOfRegion),
        }
    }

    /// The leaf entry of a bus address; `make` — with the tables on the
    /// way to it.
    fn leaf(&self, iova: u64, make: bool) -> Result<*mut u64, IommuError> {
        let mut table = self.root;
        for level in (0..u32::from(self.levels)).rev() {
            let index = (iova >> (12 + 9 * level)) as usize % TABLE_ENTRIES;
            // SAFETY: a live table of the tree, an entry inside its page.
            let entry = unsafe { (self.hhdm.ptr(table as usize) as *mut u64).add(index) };
            if level == 0 {
                return Ok(entry);
            }
            let next = unsafe { ptr::read_volatile(entry) };
            table = if next & self.format.present != 0 {
                next & ENTRY_ADDR
            } else if make {
                let new = HwPages::alloc_zeroed(1, self.alloc, self.hhdm).map_err(|_| IommuError::OutOfMemory)?;
                self.changed(new.ptr as *const u64, TABLE_ENTRIES);
                let level = self.format.level_at.map_or(0, |bit| u64::from(level) << bit);
                unsafe { ptr::write_volatile(entry, new.phys | self.format.link | level) };
                self.changed(entry, 1);
                new.phys
            } else {
                return Err(IommuError::NotMapped);
            };
        }
        Err(IommuError::NotMapped)
    }

    /// Parts of a range that share a leaf table: `(address, pages)`. One
    /// walk and one write-back serve a part.
    fn parts(iova: u64, len: u64) -> impl Iterator<Item = (u64, usize)> {
        const SPAN: u64 = (TABLE_ENTRIES * 4096) as u64;
        let end = iova + len;
        core::iter::successors(Some(iova), |at| Some((at / SPAN + 1) * SPAN))
            .take_while(move |&at| at < end)
            .map(move |at| (at, ((end.min((at / SPAN + 1) * SPAN) - at) / 4096) as usize))
    }

    /// The entries of a part, all in use or all free: anything else is an
    /// error, and nothing has changed yet.
    fn entries(&self, at: u64, pages: usize, make: bool) -> Result<*mut u64, IommuError> {
        let first = self.leaf(at, make)?;
        for i in 0..pages {
            // SAFETY: a part ends with its leaf table.
            let used = unsafe { ptr::read_volatile(first.add(i)) } & self.format.present != 0;
            if used == make {
                return Err(if used { IommuError::AlreadyMapped } else { IommuError::NotMapped });
            }
        }
        Ok(first)
    }
}

impl IommuDomain for DomainTables {
    fn root(&self) -> PhysicalAddress {
        PhysicalAddress::new(self.root as usize)
    }

    fn map(
        &mut self,
        iova: DmaAddress,
        phys: PhysicalAddress,
        len: usize,
        page: PageSize,
        flags: DmaFlags,
    ) -> Result<(), IommuError> {
        if page != PageSize::Kb4 {
            return Err(IommuError::UnsupportedSize);
        }
        let (iova, phys, len) = (iova.as_usize() as u64, phys.as_usize() as u64, len as u64);
        self.check(iova, len)?;
        if phys % 4096 != 0 {
            return Err(IommuError::NotAligned);
        }
        if phys.checked_add(len - 1).is_none_or(|last| last & !ENTRY_ADDR > 0xFFF) {
            return Err(IommuError::OutOfRegion);
        }
        let mut bits = self.format.leaf;
        if flags.contains(DmaFlags::READ) {
            bits |= self.format.read;
        }
        if flags.contains(DmaFlags::WRITE) {
            bits |= self.format.write;
        }
        if !flags.intersects(DmaFlags::READ | DmaFlags::WRITE) {
            return Err(IommuError::NotMapped);
        }
        // Whatever can fail comes first: a device must not see a mapping
        // that is taken back a moment later.
        for (at, pages) in Self::parts(iova, len) {
            self.entries(at, pages, true)?;
        }
        for (at, pages) in Self::parts(iova, len) {
            let first = self.leaf(at, false)?;
            for i in 0..pages {
                let page = phys + (at - iova) + i as u64 * 4096;
                // SAFETY: a part ends with its leaf table.
                unsafe { ptr::write_volatile(first.add(i), page | bits) };
            }
            self.changed(first, pages);
        }
        Ok(())
    }

    fn unmap(&mut self, iova: DmaAddress, len: usize) -> Result<PhysicalAddress, IommuError> {
        let (iova, len) = (iova.as_usize() as u64, len as u64);
        self.check(iova, len)?;
        for (at, pages) in Self::parts(iova, len) {
            self.entries(at, pages, false)?;
        }
        // SAFETY: a leaf entry that is in use, just seen.
        let phys = unsafe { ptr::read_volatile(self.leaf(iova, false)?) } & ENTRY_ADDR;
        for (at, pages) in Self::parts(iova, len) {
            let first = self.leaf(at, false)?;
            for i in 0..pages {
                // SAFETY: as in `map`.
                unsafe { ptr::write_volatile(first.add(i), 0) };
            }
            self.changed(first, pages);
        }
        Ok(PhysicalAddress::new(phys as usize))
    }

    fn translate(&self, iova: DmaAddress) -> Option<(PhysicalAddress, DmaFlags)> {
        let iova = iova.as_usize() as u64;
        self.check(iova & !0xFFF, 4096).ok()?;
        // SAFETY: a live leaf entry.
        let entry = unsafe { ptr::read_volatile(self.leaf(iova, false).ok()?) };
        if entry & self.format.present == 0 {
            return None;
        }
        let mut flags = DmaFlags::empty();
        flags.set(DmaFlags::READ, entry & self.format.read != 0);
        flags.set(DmaFlags::WRITE, entry & self.format.write != 0);
        Some((PhysicalAddress::new((entry & ENTRY_ADDR) as usize), flags))
    }
}

/// An IOMMU whose log of refused DMA and interrupts the timer reads:
/// without that a fault is silent, the device just does not answer.
pub(crate) trait FaultLog: Sync {
    /// Called from an interrupt: no waiting for locks, no allocation.
    fn report_faults(&self);
}

static WATCHED: spin::Once<&'static dyn FaultLog> = spin::Once::new();
/// TSC of the last look.
static LAST_LOOK: AtomicU64 = AtomicU64::new(0);

/// From now on the timer reads this log.
pub(crate) fn watch(iommu: &'static dyn FaultLog) {
    WATCHED.call_once(|| iommu);
}

/// The timer's look, once in about 0.1 s (2^28 cycles) for all CPUs.
pub(crate) fn poll_faults() {
    let Some(iommu) = WATCHED.get() else { return };
    // SAFETY: the counter is there on every x86-64.
    let now = unsafe { core::arch::x86_64::_rdtsc() };
    let last = LAST_LOOK.load(Ordering::Relaxed);
    if now.wrapping_sub(last) >= 1 << 28
        && LAST_LOOK.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        iommu.report_faults();
    }
}

/// Gives every page of a domain's table tree back to `alloc`; `levels` —
/// how many tables a walk goes through.
///
/// Both formats agree on what this needs: an entry that points to a
/// table has bit 0 set and the table's address in [`ENTRY_ADDR`]. The
/// leaves are not followed, the memory they name is not the domain's.
///
/// # Safety
/// `root` is the root table of a domain built from single pages of
/// `alloc`, and nothing reads the tree any more: no device entry points
/// to it and the hardware's caches of the domain are flushed.
pub(crate) unsafe fn free_tree(root: u64, levels: u8, hhdm: HhdmView, alloc: &dyn SystemPageAllocator) {
    // SAFETY: the caller's contract, one level at a time.
    unsafe { free_level(root, usize::from(levels) - 1, hhdm, alloc) }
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
        let freed = |root: u64, levels: u8| {
            unsafe { free_tree(root, levels, hhdm, alloc) };
            let mut freed: Vec<u64> = alloc.take_freed().into_iter().map(|p| p as u64).collect();
            freed.sort_unstable();
            freed
        };
        let mut want = [root.phys, l3.phys, l2a.phys, l2b.phys, l1.phys];
        want.sort_unstable();
        assert_eq!(freed(root.phys, 4), want, "the tables, each once, and not the data page");
        // Three levels: the walk starts one table lower.
        let mut want = [l3.phys, l2a.phys, l2b.phys, l1.phys];
        want.sort_unstable();
        assert_eq!(freed(l3.phys, 3), want);
    }

    fn region(first: u16, last: u16, base: u64) -> FirmwareRegion {
        FirmwareRegion { segment: Some(0), first, last, base, len: 0x2000, rights: DmaFlags::READ }
    }

    #[test]
    fn devices_with_the_same_regions_share_a_run() {
        let regions = [
            region(0x10, 0x10, 0x1000),
            region(0x08, 0x20, 0x5000),
            FirmwareRegion { segment: None, ..region(0x20, 0xFFFF, 0x9000) },
            FirmwareRegion { segment: Some(1), ..region(0, 0xFFFF, 0xD000) },
        ];
        assert_eq!(
            runs_by_regions(&regions, 0),
            [
                (0x08, 0x0F, 0b0010),
                (0x10, 0x10, 0b0011),
                (0x11, 0x1F, 0b0010),
                (0x20, 0x20, 0b0110),
                (0x21, 0xFFFF, 0b0100),
            ]
        );
        assert_eq!(runs_by_regions(&regions, 1), [(0, 0x1F, 0b1000), (0x20, 0xFFFF, 0b1100)]);
        assert!(runs_by_regions(&regions[..2], 7).is_empty());
    }

    #[test]
    fn a_region_names_its_devices() {
        let r = region(0x100, 0x1FF, 0x1000);
        assert!(r.applies(DeviceId::new(0x100)) && r.applies(DeviceId::new(0x1FF)));
        assert!(!r.applies(DeviceId::new(0x200)) && !r.applies(DeviceId::new(0x1_0100)));
        assert!(FirmwareRegion { segment: None, ..r }.applies(DeviceId::new(0x1_0100)));
    }

    /// Both vendors' formats and what their hardware makes of an entry:
    /// `(in use, may read, may write)`.
    fn kinds() -> [(&'static str, DomainTables); 3] {
        let new = |levels, bits, format, coherent| {
            DomainTables::new(levels, bits, format, coherent, test_support::alloc(), crate::state::hhdm()).unwrap()
        };
        [
            ("VT-d", new(4, 48, crate::iommu::TABLES, false)),
            ("VT-d, three levels", new(3, 39, crate::iommu::TABLES, true)),
            ("AMD-Vi", new(4, 48, crate::amd_iommu::TABLES, false)),
        ]
    }

    /// The walk of the hardware, from the numbers of the specifications:
    /// physical page, read, write. `None` — refused.
    fn walk(kind: &str, d: &DomainTables, iova: u64) -> Option<(u64, bool, bool)> {
        let mut table = d.root;
        for level in (0..u64::from(d.levels)).rev() {
            let at = table + (iova >> (12 + 9 * level) & 511) * 8;
            // A unit that does not snoop sees what was written back.
            let entry = if d.coherent {
                unsafe { ptr::read_volatile(d.hhdm.ptr(at as usize) as *const u64) }
            } else {
                test_support::memory64(at)
            };
            let (used, read, write) = if kind == "AMD-Vi" {
                // NextLevel: the level of the table below, 0 in a leaf.
                assert!(entry & 1 == 0 || entry >> 9 & 7 == level, "{entry:#x} at level {level}");
                (entry & 1 != 0, entry >> 61 & 1 != 0, entry >> 62 & 1 != 0)
            } else {
                (entry & 3 != 0, entry & 1 != 0, entry & 2 != 0)
            };
            if !used {
                return None;
            }
            table = entry & 0x000F_FFFF_FFFF_F000;
            if level == 0 {
                return Some((table, read, write));
            }
            assert!(read && write, "a link leaves the rights to the leaf");
        }
        None
    }

    fn map(d: &mut DomainTables, iova: u64, phys: u64, len: usize, rights: DmaFlags) -> Result<(), IommuError> {
        d.map(DmaAddress::new(iova as usize), PhysicalAddress::new(phys as usize), len, PageSize::Kb4, rights)
    }

    #[test]
    fn a_mapping_is_what_the_hardware_sees() {
        let _arena = test_support::arena_lock();
        test_support::setup();
        for (kind, mut d) in kinds() {
            // From the end of one leaf table to the start of the third.
            let (base, len) = (0x3F_E000u64, 0x20_4000usize);
            map(&mut d, base, 0x1_0000_0000, len, DmaFlags::READ | DmaFlags::WRITE).unwrap();
            for page in 0..len as u64 / 4096 {
                let (at, phys) = (base + page * 4096, 0x1_0000_0000 + page * 4096);
                assert_eq!(walk(kind, &d, at), Some((phys, true, true)), "{kind}: page {page}");
            }
            assert_eq!(walk(kind, &d, base - 4096), None);
            assert_eq!(walk(kind, &d, base + len as u64), None);
            // Write-only is a mapping too, and it can be taken back.
            map(&mut d, 0x1000, 0x5000_0000, 4096, DmaFlags::WRITE).unwrap();
            map(&mut d, 0x2000, 0x5000_1000, 4096, DmaFlags::READ).unwrap();
            assert_eq!(walk(kind, &d, 0x1000), Some((0x5000_0000, false, true)));
            assert_eq!(walk(kind, &d, 0x2000), Some((0x5000_1000, true, false)));
            assert_eq!(
                d.translate(DmaAddress::new(0x1234)),
                Some((PhysicalAddress::new(0x5000_0000), DmaFlags::WRITE))
            );
            assert_eq!(d.unmap(DmaAddress::new(0x1000), 4096), Ok(PhysicalAddress::new(0x5000_0000)));
            assert_eq!(walk(kind, &d, 0x1000), None);
            assert_eq!(walk(kind, &d, 0x2000), Some((0x5000_1000, true, false)));
            assert_eq!(d.unmap(DmaAddress::new(base as usize), len), Ok(PhysicalAddress::new(0x1_0000_0000)));
            assert!((0..len as u64 / 4096).all(|page| walk(kind, &d, base + page * 4096).is_none()));
        }
    }

    #[test]
    fn what_fails_changes_nothing() {
        let _arena = test_support::arena_lock();
        test_support::setup();
        let rw = DmaFlags::READ | DmaFlags::WRITE;
        for (kind, mut d) in kinds() {
            // One page in the way, in the second leaf table.
            map(&mut d, 0x20_1000, 0x6000_0000, 4096, rw).unwrap();
            assert_eq!(map(&mut d, 0x1F_E000, 0x1000_0000, 0x6000, rw), Err(IommuError::AlreadyMapped));
            assert_eq!(d.unmap(DmaAddress::new(0x20_1000), 0x2000), Err(IommuError::NotMapped));
            assert_eq!(d.unmap(DmaAddress::new(0x1F_F000), 0x3000), Err(IommuError::NotMapped));
            let seen: Vec<u64> =
                (0x1F0..0x210).map(|p| p * 4096).filter(|&at| walk(kind, &d, at).is_some()).collect();
            assert_eq!(seen, [0x20_1000], "{kind}");
            // No memory for the second leaf table.
            let a = test_support::alloc();
            a.fail_after.store(a.issued_frames() + 1, Ordering::Relaxed);
            let r = map(&mut d, 0x7F_F000, 0x1000_0000, 0x2000, rw);
            a.fail_after.store(0, Ordering::Relaxed);
            assert_eq!(r, Err(IommuError::OutOfMemory));
            assert_eq!(walk(kind, &d, 0x7F_F000), None, "{kind}: a page is left behind");
            map(&mut d, 0x7F_F000, 0x1000_0000, 0x2000, rw).unwrap();
        }
    }

    #[test]
    fn a_range_must_fit_whole() {
        let _arena = test_support::arena_lock();
        test_support::setup();
        for (kind, mut d) in kinds() {
            let top = 1u64 << d.address_bits;
            let phys = 0x5000_0000;
            assert_eq!(map(&mut d, top - 0x1000, phys, 0x1000, DmaFlags::READ), Ok(()), "{kind}: the last page");
            for (iova, phys, len, want) in [
                (top - 0x2000, phys, 0x3000, IommuError::OutOfRegion),
                (top, phys, 0x1000, IommuError::OutOfRegion),
                (!0xFFF, phys, 0x2000, IommuError::OutOfRegion),
                (0x1000, (1 << 52) - 0x1000, 0x2000, IommuError::OutOfRegion),
                (0x1000, phys, 0, IommuError::InvalidLength),
                (0x1000, phys, 0x800, IommuError::InvalidLength),
                (0x1800, phys, 0x1000, IommuError::NotAligned),
                (0x1000, phys + 8, 0x1000, IommuError::NotAligned),
            ] {
                assert_eq!(map(&mut d, iova, phys, len, DmaFlags::READ), Err(want), "{kind}: {iova:#x} {len:#x}");
            }
            assert_eq!(map(&mut d, 0x1000, phys, 0x1000, DmaFlags::COHERENT), Err(IommuError::NotMapped));
            // An address beyond the width is not its low bits.
            assert_eq!(d.translate(DmaAddress::new((2 * top - 0x1000) as usize)), None);
            assert!(d.unmap(DmaAddress::new((2 * top - 0x1000) as usize), 0x1000).is_err());
            assert_eq!(d.unmap(DmaAddress::new(!0xFFF), 0x1000), Err(IommuError::OutOfRegion));
        }
    }
}
