//! The kernel's direct map of physical memory (HHDM) and its memory types.
//!
//! The bootloader maps all RAM writeback with the largest leaves it can
//! (1 GiB, else 2 MiB). When a range of RAM is handed to a user mapping
//! with another type (a write-combined GPU buffer), the kernel's alias
//! of the same frames must carry that type too: two mappings of one
//! frame with different types let a speculative writeback fill through
//! the alias sit in the cache while the device-facing mapping bypasses
//! it (SDM vol. 3A §12.12.4, "memory type aliasing").
//!
//! [`set_type`] makes the alias agree. It works in two phases so a
//! failure changes nothing that matters:
//!
//! 1. Split every large leaf covering the range down to 4 KiB leaves.
//!    A split builds the child table completely, with the same frames
//!    and flags, then swaps it into the parent entry with one store;
//!    a CPU translating through the old leaf or the new table sees the
//!    same mapping. Running out of frames stops here: whatever was
//!    split stays split, still writeback.
//! 2. Rewrite the type bits of the 4 KiB leaves. Nothing is allocated,
//!    nothing fails.
//!
//! The direct map lives in the upper half, whose PML4 entries every
//! address space copies, so the tables below them are shared: one edit
//! reaches every address space. The caller then flushes the range on
//! every CPU ([`crate::tlb::broadcast_flush_kernel`], issued here) and
//! waits for the barrier outside its locks; only after that does
//! [`clean`] evict the old writeback lines.
//!
//! Split tables are never merged back: a range returned to writeback
//! keeps its 4 KiB leaves. They cost one 4 KiB table per 2 MiB touched,
//! taken from the kernel's frame allocator for good.

use system_types::traits::vm::{MapError, MemoryFlags, PhysicalAddress};
use x86_64::structures::paging::PageTableFlags;

use super::{table_at, to_pte_flags};
use crate::state;

/// Serializes edits of the shared upper-half tables.
static LOCK: ksync::Mutex<()> = ksync::Mutex::new(());

const KB4: usize = 0x1000;
const MB2: usize = 0x20_0000;
const GB1: usize = 0x4000_0000;

/// Physical address bits of an entry (bits 12..52).
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// The PAT bit of a large leaf (bit 12, part of the address field there).
const LARGE_PAT: u64 = 1 << 12;
/// The PAT bit of a 4 KiB leaf (bit 7, the PS position in other levels).
const LEAF_PAT: u64 = 1 << 7;
const PRESENT: u64 = PageTableFlags::PRESENT.bits();
const HUGE: u64 = PageTableFlags::HUGE_PAGE.bits();
/// The bits that pick the memory type of a 4 KiB leaf.
const TYPE_BITS: u64 = PageTableFlags::NO_CACHE.bits() | PageTableFlags::WRITE_THROUGH.bits() | LEAF_PAT;

/// The raw entry `index` of the table at `table_phys`.
///
/// # Safety
/// `table_phys` is a live page table.
unsafe fn entry(table_phys: usize, index: usize) -> *mut u64 {
    // SAFETY: a page table is 512 u64 entries; the caller's contract.
    unsafe { (table_at(table_phys) as *mut u64).add(index) }
}

/// Indices of `va` at PML4, PDPT, PD and PT.
fn indices(va: usize) -> [usize; 4] {
    [(va >> 39) & 511, (va >> 30) & 511, (va >> 21) & 511, (va >> 12) & 511]
}

/// Replaces the large leaf at `slot` by a table of 512 leaves of
/// `child` bytes each, with the same frames and attributes.
///
/// # Safety
/// `slot` is a present large leaf in a live table; the caller holds [`LOCK`].
unsafe fn split(slot: *mut u64, child: usize) -> Result<(), MapError> {
    // SAFETY: the caller's contract.
    let parent = unsafe { core::ptr::read_volatile(slot) };
    let span_mask = if child == MB2 { !(GB1 as u64 - 1) } else { !(MB2 as u64 - 1) };
    let base = parent & ADDR_MASK & span_mask;
    // Everything but the address and PS; the PAT bit moves between
    // bit 12 (large leaves) and bit 7 (4 KiB leaves).
    let mut flags = parent & !ADDR_MASK & !HUGE;
    let pat = parent & LARGE_PAT != 0;
    if child == KB4 {
        if pat {
            flags |= LEAF_PAT;
        }
    } else {
        flags |= HUGE;
        if pat {
            flags |= LARGE_PAT;
        }
    }
    let table = state::get().page_alloc.alloc_range(0)?.as_usize();
    for i in 0..512 {
        let leaf = (base + (i * child) as u64) | flags;
        // SAFETY: a fresh frame of our own, covered by the direct map.
        unsafe { core::ptr::write_volatile(entry(table, i), leaf) };
    }
    // The table pointer takes the parent's access bits, never its leaf ones.
    let link = table as u64
        | (parent
            & (PRESENT | PageTableFlags::WRITABLE.bits() | PageTableFlags::USER_ACCESSIBLE.bits()));
    // SAFETY: one aligned 64-bit store: the swap is atomic for walkers.
    unsafe { core::ptr::write_volatile(slot, link) };
    Ok(())
}

/// The 4 KiB leaf mapping `va` in the tables under `root`, splitting
/// large leaves on the way. `None` when `va` is not mapped.
///
/// # Safety
/// `root` is the kernel root; the caller holds [`LOCK`].
unsafe fn leaf(root: usize, va: usize) -> Result<Option<*mut u64>, MapError> {
    let idx = indices(va);
    let mut table = root;
    for (level, child) in [(0, 0), (1, MB2), (2, KB4)] {
        // SAFETY: `table` is live (the root, or a link read just before).
        let slot = unsafe { entry(table, idx[level]) };
        // SAFETY: as above.
        let mut raw = unsafe { core::ptr::read_volatile(slot) };
        if raw & PRESENT == 0 {
            return Ok(None);
        }
        if level > 0 && raw & HUGE != 0 {
            // SAFETY: a present large leaf; the lock is held.
            unsafe { split(slot, child)? };
            // SAFETY: as above.
            raw = unsafe { core::ptr::read_volatile(slot) };
        }
        table = (raw & ADDR_MASK) as usize;
    }
    // SAFETY: `table` is now a live PT.
    let slot = unsafe { entry(table, idx[3]) };
    // SAFETY: as above.
    let raw = unsafe { core::ptr::read_volatile(slot) };
    Ok((raw & PRESENT != 0).then_some(slot))
}

/// The type bits a 4 KiB leaf gets for `cache` (WB, WC or UC flags).
fn type_bits(cache: MemoryFlags) -> u64 {
    let user_ro = MemoryFlags::READ_ONLY | MemoryFlags::NO_EXEC;
    to_pte_flags(user_ro | (cache & (MemoryFlags::NO_CACHE | MemoryFlags::WRITE_COMBINE))).bits() & TYPE_BITS
}

/// Gives the direct map over `[phys, phys + len)` the memory type of
/// `cache` (`empty()` is writeback). Pages the direct map does not cover
/// are skipped. Requests the TLB flush on every CPU; the caller waits
/// for the barrier before relying on the new type.
pub fn set_type(phys: PhysicalAddress, len: usize, cache: MemoryFlags) -> Result<(), MapError> {
    let st = state::get();
    // SAFETY: only forms addresses inside the direct-map window.
    let start = unsafe { st.hhdm.ptr(phys.as_usize() & !(KB4 - 1)) } as usize;
    let end = start
        .checked_add(len + (phys.as_usize() & (KB4 - 1)))
        .ok_or(MapError::OutOfRegion)?;
    let bits = type_bits(cache);
    let _guard = LOCK.lock();
    // Phase 1: everything the range touches becomes 4 KiB leaves.
    let mut leaves = alloc::vec::Vec::new();
    for va in (start..end).step_by(KB4) {
        // SAFETY: the kernel root; the lock is held.
        match unsafe { leaf(st.kernel_root, va) } {
            Ok(Some(slot)) => leaves.push(slot),
            Ok(None) => {}
            Err(e) => {
                // Out of frames for a table. What was split maps the
                // same as before, but CPUs may cache the old large
                // entries next to the new ones: drop them too.
                crate::tlb::broadcast_flush_kernel(start, va - start);
                return Err(e);
            }
        }
    }
    // Phase 2: the type bits. No allocation, no failure.
    for slot in leaves {
        // SAFETY: a live 4 KiB leaf found under the same lock.
        unsafe {
            let raw = core::ptr::read_volatile(slot);
            core::ptr::write_volatile(slot, (raw & !TYPE_BITS) | bits);
        }
    }
    crate::tlb::broadcast_flush_kernel(start, end - start);
    Ok(())
}

/// Adds device memory the bootloader left out of the direct map: uncached
/// and read-only. What is mapped already stays as it is.
///
/// Boot only, before the first address space of user space: the tables
/// are shared from the PML4 entry down, and that entry has to be there
/// (the 512 GiB around RAM below them have one). Nothing is flushed: an
/// absent entry is not cached.
pub fn extend(phys: PhysicalAddress, len: usize) -> Result<(), MapError> {
    let st = state::get();
    // SAFETY: only forms addresses inside the direct-map window.
    let start = unsafe { st.hhdm.ptr(phys.as_usize()) } as usize;
    let _guard = LOCK.lock();
    // SAFETY: the kernel root; the lock is held.
    unsafe { extend_in(st.kernel_root, start, phys.as_usize(), len) }
}

/// # Safety
/// `root` is a live root whose tables nobody else edits.
unsafe fn extend_in(root: usize, va: usize, phys: usize, len: usize) -> Result<(), MapError> {
    if (va | phys | len) & (KB4 - 1) != 0 || (va ^ phys) & (MB2 - 1) != 0 {
        return Err(MapError::NotAligned);
    }
    let flags = PRESENT
        | PageTableFlags::NO_CACHE.bits()
        | PageTableFlags::WRITE_THROUGH.bits()
        | PageTableFlags::NO_EXECUTE.bits()
        | PageTableFlags::GLOBAL.bits();
    let mut done = 0;
    'pages: while done < len {
        let idx = indices(va + done);
        let mut table = root;
        for (level, size) in [(0, 0), (1, GB1), (2, MB2)] {
            // SAFETY: `table` is live: the root, or read or made just now.
            let slot = unsafe { entry(table, idx[level]) };
            // SAFETY: as above.
            let mut raw = unsafe { core::ptr::read_volatile(slot) };
            if raw & PRESENT == 0 {
                if level == 0 {
                    return Err(MapError::OutOfRegion);
                }
                if size == MB2 && (phys + done) % MB2 == 0 && len - done >= MB2 {
                    // SAFETY: an empty entry of a live table.
                    unsafe { core::ptr::write_volatile(slot, (phys + done) as u64 | flags | HUGE) };
                    done += MB2;
                    continue 'pages;
                }
                let fresh = state::get().page_alloc.alloc_range(0)?.as_usize();
                for i in 0..512 {
                    // SAFETY: a frame of our own.
                    unsafe { core::ptr::write_volatile(entry(fresh, i), 0) };
                }
                raw = fresh as u64 | PRESENT | PageTableFlags::WRITABLE.bits();
                // SAFETY: as above; the table is complete.
                unsafe { core::ptr::write_volatile(slot, raw) };
            }
            if level > 0 && raw & HUGE != 0 {
                // Up to the end of this leaf it is there.
                done += size - ((va + done) & (size - 1));
                continue 'pages;
            }
            table = (raw & ADDR_MASK) as usize;
        }
        // SAFETY: `table` is a live PT.
        let slot = unsafe { entry(table, idx[3]) };
        // SAFETY: as above.
        unsafe {
            if core::ptr::read_volatile(slot) & PRESENT == 0 {
                core::ptr::write_volatile(slot, (phys + done) as u64 | flags);
            }
        }
        done += KB4;
    }
    Ok(())
}

/// Whether the direct map covers every page of `[phys, phys + len)`.
/// A range outside it (device memory the bootloader did not map) must
/// not be touched through [`state::ArchState::hhdm`].
pub fn covers(phys: PhysicalAddress, len: usize) -> bool {
    let st = state::get();
    let first = phys.as_usize() & !(KB4 - 1);
    let Some(end) = phys.as_usize().checked_add(len) else { return false };
    (first..end).step_by(KB4).all(|page| {
        // SAFETY: only forms the address; the walk decides.
        let alias = unsafe { st.hhdm.ptr(page) } as usize;
        super::walk(st.kernel_root, system_types::traits::vm::VirtualAddress::new(alias)).is_ok()
    })
}

/// Evicts the range's cache lines through the direct map (`clflush` is
/// coherent across CPUs). Pages the direct map does not cover are
/// skipped. Run after [`set_type`]'s flush reached every CPU, so no
/// writeback alias can refill a line behind it.
pub fn clean(phys: PhysicalAddress, len: usize) {
    let st = state::get();
    let first = phys.as_usize() & !(KB4 - 1);
    let end = phys.as_usize().saturating_add(len);
    for page in (first..end).step_by(KB4) {
        // SAFETY: only forms the address; it is used once the walk proves it mapped.
        let alias = unsafe { st.hhdm.ptr(page) } as usize;
        if super::walk(st.kernel_root, system_types::traits::vm::VirtualAddress::new(alias)).is_err() {
            continue;
        }
        for line in (alias..alias + KB4).step_by(64) {
            // SAFETY: a mapped kernel address; clflush only evicts the line.
            unsafe { core::arch::x86_64::_mm_clflush(line as *const u8) };
        }
    }
    // SAFETY: orders the evictions before whatever maps the range next.
    unsafe { core::arch::x86_64::_mm_mfence() };
}

/// Boot check on the bootloader's real tables: one fresh frame goes
/// write-combined through a split and back to writeback. Returns
/// whether the frame sat in a large leaf before (false: already split).
pub fn self_test() -> Result<bool, &'static str> {
    use system_types::traits::vm::VirtualAddress;
    let st = state::get();
    let phys = st.page_alloc.alloc_range(0).map_err(|_| "no frame")?;
    // SAFETY: forms the alias of our own frame.
    let alias = VirtualAddress::new(unsafe { st.hhdm.ptr(phys.as_usize()) } as usize);
    let check = || -> Result<bool, &'static str> {
        let (_, _, before) = super::walk(st.kernel_root, alias).map_err(|_| "frame not in the direct map")?;
        set_type(phys, KB4, MemoryFlags::WRITE_COMBINE).map_err(|_| "split failed")?;
        crate::tlb::shootdown_barrier();
        let (back, flags, huge) = super::walk(st.kernel_root, alias).map_err(|_| "lost after split")?;
        if back != phys || huge || !flags.contains(MemoryFlags::WRITE_COMBINE) {
            return Err("not a write-combined 4 KiB leaf after the split");
        }
        set_type(phys, KB4, MemoryFlags::empty()).map_err(|_| "retype back failed")?;
        crate::tlb::shootdown_barrier();
        let (_, flags, _) = super::walk(st.kernel_root, alias).map_err(|_| "lost after retype")?;
        if flags.intersects(MemoryFlags::WRITE_COMBINE | MemoryFlags::NO_CACHE) {
            return Err("not writeback again");
        }
        // The frame is usable through its alias again.
        // SAFETY: our own frame, writeback, mapped.
        unsafe { core::ptr::write_volatile(alias.as_usize() as *mut u64, 0x5a5a) };
        Ok(before)
    };
    let result = check();
    let _ = st.page_alloc.free_range(phys, 0);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{arena_lock, setup};

    /// A private root with one 1 GiB leaf at PDPT slot 1 and one 2 MiB
    /// leaf at slot 2/PD 3, both writeback with GLOBAL|NX: the shapes
    /// the bootloader builds for the direct map.
    fn fixture() -> (usize, u64, u64) {
        let alloc = state::get().page_alloc;
        let root = alloc.alloc_range(0).unwrap().as_usize();
        let pdpt = alloc.alloc_range(0).unwrap().as_usize();
        let pd = alloc.alloc_range(0).unwrap().as_usize();
        let leaf_bits = PRESENT
            | PageTableFlags::WRITABLE.bits()
            | PageTableFlags::GLOBAL.bits()
            | PageTableFlags::NO_EXECUTE.bits()
            | HUGE;
        let gb = 0x4000_0000u64 | leaf_bits;
        let mb = 0x8060_0000u64 | leaf_bits;
        // SAFETY: fresh arena frames used as tables.
        unsafe {
            for t in [root, pdpt, pd] {
                for i in 0..512 {
                    *entry(t, i) = 0;
                }
            }
            *entry(root, 0) = pdpt as u64 | PRESENT | PageTableFlags::WRITABLE.bits();
            *entry(pdpt, 1) = gb;
            *entry(pdpt, 2) = pd as u64 | PRESENT | PageTableFlags::WRITABLE.bits();
            *entry(pd, 3) = mb;
        }
        (root, gb, mb)
    }

    fn read(root: usize, va: usize) -> Option<(u64, bool)> {
        super::super::walk(root, system_types::traits::vm::VirtualAddress::new(va))
            .ok()
            .map(|(phys, flags, huge)| {
                let ty = if flags.contains(MemoryFlags::WRITE_COMBINE) {
                    1
                } else if flags.contains(MemoryFlags::NO_CACHE) {
                    2
                } else {
                    0
                };
                (phys.as_usize() as u64 | ty, huge)
            })
    }

    #[test]
    fn splitting_keeps_every_translation_and_types_only_the_range() {
        setup();
        let _arena = arena_lock();
        crate::pat::set_wc_ready_for_tests(true);
        let (root, _, _) = fixture();
        let _guard = LOCK.lock();

        // A 4 KiB page in the middle of the 1 GiB leaf: 1G -> 2M -> 4K.
        let va = 0x4000_0000 + 5 * MB2 + 7 * KB4;
        let before: alloc::vec::Vec<_> =
            [0x4000_0000, va - KB4, va, va + KB4, 0x7FFF_F000].iter().map(|&v| read(root, v)).collect();
        // SAFETY: a private root under the lock.
        let slot = unsafe { leaf(root, va) }.unwrap().unwrap();
        let after: alloc::vec::Vec<_> =
            [0x4000_0000, va - KB4, va, va + KB4, 0x7FFF_F000].iter().map(|&v| read(root, v).map(|(p, _)| p)).collect();
        assert_eq!(
            before.iter().map(|b| b.map(|(p, _)| p)).collect::<alloc::vec::Vec<_>>(),
            after,
            "a split never changes where an address goes"
        );
        assert_eq!(read(root, va).unwrap().1, false, "the page is a 4 KiB leaf now");
        assert_eq!(read(root, 0x4000_0000).unwrap().1, true, "its neighbours stay 2 MiB leaves");
        // SAFETY: the leaf found above.
        let raw = unsafe { *slot };
        assert_ne!(raw & PageTableFlags::GLOBAL.bits(), 0, "flags survive both splits");
        assert_ne!(raw & PageTableFlags::NO_EXECUTE.bits(), 0);
        assert_eq!(raw & HUGE, 0);

        // The type of one page changes; the next page keeps writeback.
        // SAFETY: the leaf above, lock held.
        unsafe { *slot = (*slot & !TYPE_BITS) | type_bits(MemoryFlags::WRITE_COMBINE) };
        assert_eq!(read(root, va).unwrap().0 & 3, 1, "write-combined");
        assert_eq!(read(root, va + KB4).unwrap().0 & 3, 0, "the neighbour stays writeback");

        // The 2 MiB leaf splits straight to 4 KiB.
        let va2 = 0x8060_0000 + 3 * KB4;
        // SAFETY: as above.
        unsafe { leaf(root, va2) }.unwrap().unwrap();
        assert_eq!(read(root, va2).unwrap(), (0x8060_3000, false));
        // An unmapped address is reported, not split or invented.
        // SAFETY: as above.
        assert!(unsafe { leaf(root, 0xC000_0000 + 0x1000) }.unwrap().is_none());
        crate::pat::set_wc_ready_for_tests(false);
    }

    #[test]
    fn device_memory_joins_beside_what_is_there() {
        setup();
        let _arena = arena_lock();
        // Mapped: 1 GiB at 0x4000_0000, 2 MiB at 0x8060_0000.
        let (root, gb, mb) = fixture();
        let _guard = LOCK.lock();
        let first = 0x8050_0000;
        // SAFETY: a private root under the lock.
        let extend = |va, phys, len| unsafe { extend_in(root, va, phys, len) };
        extend(first, first, 0x50_0000).unwrap();
        // The parts of a large page, the page that was there, whole ones.
        assert_eq!(read(root, first - KB4), None);
        assert_eq!(read(root, first), Some((first as u64 | 2, false)));
        assert_eq!(read(root, 0x805F_F000), Some((0x805F_F000 | 2, false)));
        assert_eq!(read(root, 0x8060_0000), Some((mb & ADDR_MASK, true)), "left as it was");
        assert_eq!(read(root, 0x8080_0000), Some((0x8080_0000 | 2, true)));
        assert_eq!(read(root, first + 0x50_0000), None);
        // Across the end of a 1 GiB page.
        extend(0x7FF0_0000, 0x7FF0_0000, 0x20_0000).unwrap();
        assert_eq!(read(root, 0x4000_0000), Some((gb & ADDR_MASK, true)));
        assert_eq!(read(root, 0x800F_F000), Some((0x800F_F000 | 2, false)));
        // No PML4 entry: other address spaces would not see it.
        assert_eq!(extend(1 << 39, 0, MB2), Err(MapError::OutOfRegion));
        assert_eq!(extend(first, first + KB4, MB2), Err(MapError::NotAligned));
    }

    #[test]
    fn type_bits_match_the_pat_layout() {
        setup();
        let _arena = arena_lock();
        crate::pat::set_wc_ready_for_tests(true);
        assert_eq!(type_bits(MemoryFlags::empty()), 0);
        assert_eq!(type_bits(MemoryFlags::WRITE_COMBINE), PageTableFlags::WRITE_THROUGH.bits());
        assert_eq!(
            type_bits(MemoryFlags::NO_CACHE),
            PageTableFlags::WRITE_THROUGH.bits() | PageTableFlags::NO_CACHE.bits()
        );
        crate::pat::set_wc_ready_for_tests(false);
    }
}
