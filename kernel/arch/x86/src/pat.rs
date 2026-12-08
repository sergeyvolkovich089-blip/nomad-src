//! Page Attribute Table: the memory types a PTE can name.
//!
//! A 4 KiB PTE selects one of eight PAT entries with its PAT, PCD and
//! PWT bits. The power-on table is `WB WT UC- UC` twice, which offers
//! no write-combining. The kernel reprograms entry 1 (PWT alone) to WC,
//! the layout Linux uses, and leaves the rest:
//!
//! | PTE bits | entry | type |
//! |---|---|---|
//! | none | 0 | WB: ordinary memory |
//! | PWT | 1 | WC: frame buffers, apertures, streaming buffers |
//! | PCD | 2 | UC-: unused |
//! | PCD PWT | 3 | UC: device registers |
//!
//! Nothing maps with PWT alone before the table changes (the
//! bootloader and the kernel use WB or PCD|PWT), so no mapping changes
//! meaning. Every CPU must hold the same table; the BSP programs its
//! own before any user mapping exists and each AP programs its own in
//! `ap_init`, before it runs anything else. A CPU without PAT keeps the
//! old encoding and WC requests fall back to UC.

use core::sync::atomic::{AtomicBool, Ordering};

use x86_64::registers::control::{Cr0, Cr0Flags, Cr4, Cr4Flags};

/// IA32_PAT.
const MSR_PAT: u32 = 0x277;

const WB: u64 = 0x06;
const WC: u64 = 0x01;
const WT: u64 = 0x04;
const UC_MINUS: u64 = 0x07;
const UC: u64 = 0x00;

/// The table every CPU runs with: entries 0..8, one byte each.
pub const TABLE: u64 = entries([WB, WC, UC_MINUS, UC, WB, WT, UC_MINUS, UC]);

const fn entries(types: [u64; 8]) -> u64 {
    let mut value = 0;
    let mut i = 0;
    while i < 8 {
        value |= types[i] << (8 * i);
        i += 1;
    }
    value
}

/// Whether PTEs may name WC (every CPU programmed [`TABLE`]).
static WC_READY: AtomicBool = AtomicBool::new(false);

/// Whether a PWT-only PTE means write-combining.
pub fn wc_ready() -> bool {
    WC_READY.load(Ordering::Acquire)
}

/// Test hook: the encoding without touching an MSR.
#[cfg(test)]
pub(crate) fn set_wc_ready_for_tests(ready: bool) {
    WC_READY.store(ready, Ordering::Release);
}

/// Whether this CPU has a PAT (CPUID.1:EDX bit 16).
fn supported() -> bool {
    raw_cpuid::CpuId::new().get_feature_info().is_some_and(|f| f.has_pat())
}

/// Programs this CPU's PAT; returns whether it now holds [`TABLE`].
///
/// The SDM's sequence for changing memory types (vol. 3A §12.11.8, the
/// one Linux runs too): caches off, write back and invalidate, flush
/// the TLB including global entries, write the MSR, flush both again,
/// caches on. At boot it costs microseconds.
///
/// The BSP calls it with `first = true` before user mappings exist;
/// its result decides WC for the whole machine. An AP that cannot
/// follow (no PAT on a mixed system) halts the boot rather than run
/// with a table that disagrees with the PTEs already written.
///
/// # Safety
/// Ring 0, interrupts off, once per CPU during its bring-up.
pub unsafe fn init_cpu(first: bool) -> bool {
    if !supported() {
        if !first && wc_ready() {
            panic!("pat: an AP without PAT joined a machine that maps write-combined pages");
        }
        return false;
    }
    // SAFETY: the caller's contract (ring 0, interrupts off).
    unsafe {
        let cr0 = Cr0::read();
        Cr0::write((cr0 | Cr0Flags::CACHE_DISABLE) - Cr0Flags::NOT_WRITE_THROUGH);
        core::arch::asm!("wbinvd", options(nostack, preserves_flags));
        flush_tlb_all();
        crate::regs::wrmsr(MSR_PAT, TABLE);
        core::arch::asm!("wbinvd", options(nostack, preserves_flags));
        flush_tlb_all();
        Cr0::write(cr0);
    }
    // SAFETY: rdmsr of an architectural MSR in ring 0.
    let holds = unsafe { crate::regs::rdmsr(MSR_PAT) } == TABLE;
    if first {
        WC_READY.store(holds, Ordering::Release);
    } else if wc_ready() && !holds {
        panic!("pat: an AP kept a different table");
    }
    holds
}

/// Drops every TLB entry, global ones included (toggling CR4.PGE).
///
/// # Safety
/// Ring 0.
unsafe fn flush_tlb_all() {
    // SAFETY: rewriting CR4 with PGE off and back flushes all entries.
    unsafe {
        let cr4 = Cr4::read();
        if cr4.contains(Cr4Flags::PAGE_GLOBAL) {
            Cr4::write(cr4 - Cr4Flags::PAGE_GLOBAL);
            Cr4::write(cr4);
        } else {
            x86_64::instructions::tlb::flush_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_keeps_the_power_on_entries_but_one() {
        let power_on = entries([WB, WT, UC_MINUS, UC, WB, WT, UC_MINUS, UC]);
        assert_eq!(TABLE ^ power_on, (WT ^ WC) << 8, "only entry 1 changes, WT to WC");
        assert_eq!(TABLE, 0x0007_0406_0007_0106);
    }
}
