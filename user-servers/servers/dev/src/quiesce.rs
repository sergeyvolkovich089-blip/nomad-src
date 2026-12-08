//! The quiesce executor (UDI's `udi_pio_abort_sequence` — docs/
//! udi-digest.md, Дайджест 6 §9.5a): when a driver dies — or is
//! released — the device it drove may still be bus-mastering and
//! asserting its interrupt line; the kernel's destroy path revokes the
//! driver's mappings and DMA translations, but nothing stops the
//! *engine*. Two halves stop it:
//!
//! * the **generic function stop** ([`pci_stop`]) — the PCI-level
//!   half every kill path runs first, through the manager's own ECAM
//!   window authority: bus-master off and INTx disabled in the
//!   function's command register. On a machine without an IOMMU the
//!   revoked translations stop nothing — a mastering device would
//!   keep writing over whatever the firmware mapped; one config write
//!   closes that. The INTx disable stops a level-asserted line at its
//!   source — the acker is dead, no ack will ever come.
//! * the **manifest's stop program** ([`run`]) — a bounded list of MMIO
//!   stores the manager executes through its own BAR-frame authority
//!   (Dev holds the parent caps of every window it mints to drivers),
//!   without re-entering the dead driver's code and without any new
//!   channel — the program is manifest data, validated fail-closed at
//!   parse time.
//!
//! Every record is defended at execution: an unknown BAR index, an
//! offset escaping the span, a span no endowment frame covers and a
//! refused mapping all skip the record — a torn table turns the kill
//! path into a partial stop, never into a wild write. The generic
//! stop's defences answer a status word the same way: no window
//! authority, an unaligned endowment or a refused mapping are reported
//! ([`PciStop`]), never fatal to the kill path itself.

use crate::manifest::QuiesceOp;
use crate::pci::FunctionInfo;
use crate::registry::BarSpan;
use crate::spawn::{BarWindow, EcamAuthority};
use crate::transport::{map_flags, KernelSeam};
use devabi::{ecam_function_base, PCI_STOP_MAP_FAILED, PCI_STOP_NO_WINDOW, PCI_STOP_STOPPED};

/// The mapping granularity the offset math assumes.
pub const PAGE: u64 = 4096;

/// What one execution left behind (the server log's business; the
/// supervision verdict does not depend on it — a device whose stop
/// sequence partially skipped is still supervised the same).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuiesceReport {
    /// Records stored into the device.
    pub executed: u32,
    /// Records skipped by the execution-time defences.
    pub skipped: u32,
    /// Records whose mapping the kernel refused.
    pub map_failures: u32,
}

/// The generic function stop's outcome — the words the supervision
/// ledger carries (devabi's `PCI_STOP_*` vocabulary).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciStop {
    /// One of devabi's `PCI_STOP_*` statuses.
    pub status: u32,
    /// The command register after the stop (`0` unless the status is
    /// `PCI_STOP_STOPPED` — the diagnostic word).
    pub cmd_after: u32,
}

/// The command register's bus-master-enable bit (offset 4, bit 2).
const CMD_BME: u16 = 1 << 2;
/// The command register's INTx-disable bit (offset 4, bit 10).
const CMD_INTX_DISABLE: u16 = 1 << 10;
/// The command register's byte offset inside the function's config
/// slice.
const CMD_OFFSET: u64 = 0x04;

/// The generic function stop — the PCI-level half of every kill path:
/// bus-master off and INTx disabled through the function's own 4 KiB
/// config-space slice, executed through the manager's ECAM window
/// authority (`ecam.frame_cap` mints nothing — the map below rides the
/// window frame itself). `window_va` is the caller's scratch slot, one
/// page, mapped and unmapped around the RMW (never concurrently
/// mapped — the single-threaded kill region).
///
/// The defences: no window authority and an endowment whose command
/// register would straddle the mapped page answer
/// [`PCI_STOP_NO_WINDOW`]; a refused mapping answers
/// [`PCI_STOP_MAP_FAILED`] — the kill path continues to the
/// manifest's program either way, a partial stop beats a failed one.
pub fn pci_stop<K: KernelSeam>(
    kernel: &mut K,
    proc_cap: u64,
    window_va: u64,
    ecam: Option<EcamAuthority>,
    function: &FunctionInfo,
) -> PciStop {
    let Some(ecam) = ecam else {
        return PciStop { status: PCI_STOP_NO_WINDOW, cmd_after: 0 };
    };
    let Some(relative_bus) = function.bus.checked_sub(ecam.bus_lo) else {
        return PciStop { status: PCI_STOP_NO_WINDOW, cmd_after: 0 };
    };
    let slice = ecam_function_base(
        ecam.base,
        relative_bus,
        function.device,
        function.function,
    );
    // The 2-byte command register must land inside the one mapped page
    // (a page-aligned endowment always passes: the slice is the
    // function's 4 KiB ECAM slot and the register sits at offset 4) —
    // an endowment that would straddle is refused, not probed.
    if slice & (PAGE - 1) > PAGE - 6 {
        return PciStop { status: PCI_STOP_NO_WINDOW, cmd_after: 0 };
    }
    if kernel
        .map(proc_cap, window_va, 1,
            map_flags::READ | map_flags::WRITE, ecam.frame_cap)
        .is_err()
    {
        return PciStop { status: PCI_STOP_MAP_FAILED, cmd_after: 0 };
    }
    // SAFETY: the mapping above covers exactly the page holding the
    // command register (the offset defence), and the kernel forced the
    // frame's device memory type — the RMW below is an MMIO
    // transaction; the volatiles keep the compiler from widening,
    // eliding or reordering it.
    let cmd_after = unsafe {
        let at = (window_va + (slice & (PAGE - 1)) + CMD_OFFSET) as *mut u16;
        let word = core::ptr::read_volatile(at);
        let word = (word & !CMD_BME) | CMD_INTX_DISABLE;
        core::ptr::write_volatile(at, word);
        word
    };
    let _ = kernel.unmap(proc_cap, window_va, 1);
    PciStop { status: PCI_STOP_STOPPED, cmd_after: cmd_after as u32 }
}

/// Executes the quiesce program: for each record, map the one page of
/// the covering endowment window the store lands in (the kernel forces
/// the frame's device memory type), volatile-store the value, unmap.
/// `window_va` is Dev's scratch mapping slot — one page, reused per
/// record, never concurrently mapped (the single-threaded region).
pub fn run<K: KernelSeam>(
    kernel: &mut K,
    proc_cap: u64,
    window_va: u64,
    windows: &[BarWindow],
    spans: &[BarSpan],
    ops: &[QuiesceOp],
) -> QuiesceReport {
    let mut report = QuiesceReport::default();
    for op in ops {
        let Some(span) = spans.get(op.bar as usize) else {
            report.skipped += 1;
            continue;
        };
        // The whole store must land inside the span (offset alignment
        // was parse-enforced, so a page crossing is impossible).
        let within =
            op.offset.checked_add(op.size as u64).is_some_and(|end| end <= span.size);
        if !within {
            report.skipped += 1;
            continue;
        }
        let Some(window) = windows.iter().find(|w| {
            w.base <= span.base
                && w.base
                    .checked_add(w.len)
                    .zip(span.base.checked_add(span.size))
                    .is_some_and(|(wend, send)| send <= wend)
        }) else {
            report.skipped += 1;
            continue;
        };
        let phys = span.base + op.offset;
        if kernel
            .map(proc_cap, window_va, 1,
                map_flags::READ | map_flags::WRITE, window.cap)
            .is_err()
        {
            report.map_failures += 1;
            continue;
        }
        // SAFETY: the mapping above covers exactly the page holding
        // `phys`; the offset inside it is `phys & (PAGE-1) < PAGE`,
        // and `offset % size == 0` (parse-enforced) keeps the store
        // inside the page. The kernel forced the device memory type —
        // the store is an MMIO transaction; `write_volatile` keeps the
        // compiler from eliding or widening it.
        unsafe {
            let at = (window_va + (phys & (PAGE - 1))) as *mut u64;
            match op.size {
                1 => core::ptr::write_volatile(at as *mut u8, op.value as u8),
                2 => core::ptr::write_volatile(at as *mut u16, op.value as u16),
                4 => core::ptr::write_volatile(at as *mut u32, op.value as u32),
                _ => core::ptr::write_volatile(at, op.value),
            }
        }
        let _ = kernel.unmap(proc_cap, window_va, 1);
        report.executed += 1;
    }
    report
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::transport::fake::{Call, FakeKernel};

    /// A page-aligned host buffer the executor's window sits on (the
    /// fake `map` performs no real mapping — the store lands in this
    /// memory, exactly what the assertions read back).
    #[repr(align(4096))]
    struct PageBuf([u8; 4096 as usize]);

    fn world() -> (FakeKernel, u64, *mut PageBuf) {
        let buf = std::boxed::Box::leak(std::boxed::Box::new(PageBuf([0u8; 4096])));
        let va = buf as *mut PageBuf as u64;
        (FakeKernel::new(), va, buf)
    }

    const SPAN: BarSpan = BarSpan { base: 0xF000_1000, size: 4096 };
    const WINDOW: BarWindow = BarWindow { cap: 0xB10, base: 0xF000_1000, len: 4096 };

    #[test]
    fn a_record_maps_stores_and_unmaps_its_page() {
        let (mut kernel, va, buf) = world();
        let ops = [
            QuiesceOp { bar: 0, offset: 0x34, size: 1, value: 0xAB },
            QuiesceOp { bar: 0, offset: 0x38, size: 4, value: 0xDEAD_BEEF },
            QuiesceOp { bar: 0, offset: 0x40, size: 8, value: 0x1122_3344_5566_7788 },
        ];
        let report = run(&mut kernel, 0x50, va, &[WINDOW], &[SPAN], &ops);
        assert_eq!(report.executed, 3);
        assert_eq!(report.skipped, 0);
        unsafe {
            assert_eq!((*buf).0[0x34], 0xAB);
            assert_eq!((&(*buf).0)[0x38..0x3C], [0xEF, 0xBE, 0xAD, 0xDE]);
            assert_eq!((&(*buf).0)[0x40..0x48], [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        }
        // The dialogue: three map/store/unmap rounds through the
        // kernel seam, the frame's device memtype forced by the kernel.
        let maps = kernel
            .calls
            .iter()
            .filter(|c| matches!(c, Call::Map { frame: 0xB10, flags, .. } if flags & map_flags::WRITE != 0))
            .count();
        let unmaps = kernel
            .calls
            .iter()
            .filter(|c| matches!(c, Call::Unmap { proc: 0x50, virt, pages: 1 } if *virt == va))
            .count();
        assert_eq!((maps, unmaps), (3, 3));
    }

    #[test]
    fn the_defences_skip_without_a_wild_write() {
        let (mut kernel, va, buf) = world();
        let ops = [
            // A BAR index the device does not have.
            QuiesceOp { bar: 5, offset: 0, size: 1, value: 0xFF },
            // An offset escaping the span.
            QuiesceOp { bar: 0, offset: 4092, size: 8, value: 0xFF },
            // A span no endowment window covers.
            QuiesceOp { bar: 1, offset: 0, size: 1, value: 0xFF },
        ];
        // The third record's span exists but the only window ends
        // before it (a v2 kernel granted no frame for it).
        let spans = [SPAN, BarSpan { base: 0xE000_0000, size: 4096 }];
        let report = run(&mut kernel, 0x50, va, &[WINDOW], &spans, &ops);
        assert_eq!(report.executed, 0);
        assert_eq!(report.skipped, 3);
        assert!(kernel.calls.is_empty(), "no kernel effect at all");
        assert!(unsafe { (&(*buf).0).iter().all(|&b| b == 0) });
    }

    #[test]
    fn a_refused_mapping_counts_and_the_program_continues() {
        let (mut kernel, va, buf) = world();
        // The fake's failure injection lets the first effect through
        // and refuses the rest: the first store lands, both further
        // mappings fail, and one record's failure never stops the
        // program.
        kernel.fail_after(0);
        let ops = [
            QuiesceOp { bar: 0, offset: 0, size: 1, value: 0xFF },
            QuiesceOp { bar: 0, offset: 4, size: 1, value: 0xFF },
            QuiesceOp { bar: 0, offset: 8, size: 1, value: 0xFF },
        ];
        let report = run(&mut kernel, 0x50, va, &[WINDOW], &[SPAN], &ops);
        assert_eq!(report.executed, 1);
        assert_eq!(report.map_failures, 2);
        unsafe {
            assert_eq!((*buf).0[0], 0xFF);
            assert!((&(*buf).0)[4..].iter().all(|&b| b == 0));
        }
    }

    // -----------------------------------------------------------------
    // The generic function stop (the PCI-level half of the kill path)
    // -----------------------------------------------------------------

    /// A driving-capable function at 01:02.0 — the quiesce-armed test
    /// world's device.
    fn fn_info() -> FunctionInfo {
        FunctionInfo {
            bus: 1,
            device: 2,
            function: 0,
            vendor: 0x1AF4,
            device_id: 0x1001,
            class_code: 0x0100_02,
            revision: 0,
            header_type: 0,
            multi_function: false,
        }
    }

    const ECAM: EcamAuthority = EcamAuthority { frame_cap: 0xB01, base: 0xB000_0000, pages: 256, bus_lo: 0 };

    #[test]
    fn the_function_stop_clears_bme_and_masks_intx() {
        let (mut kernel, va, buf) = world();
        // A live function: IO and memory decoding on, bus mastering on
        // (bits 0..2) — the driver's bring-up left the engine running.
        unsafe { (&mut (*buf).0)[4..6].copy_from_slice(&0x0007u16.to_le_bytes()); }
        let report = pci_stop(&mut kernel, 0x50, va, Some(ECAM), &fn_info());
        assert_eq!(
            report,
            PciStop { status: PCI_STOP_STOPPED, cmd_after: 0x0403 },
            "master off, INTx masked, decoding untouched"
        );
        unsafe { assert_eq!((&(*buf).0)[4..6], 0x0403u16.to_le_bytes()); }
        // The dialogue: one map of the function's config page through
        // the ECAM window frame (01:02.0's slot = 0xB011_0000: bus 1 at
        // 1 MiB, device 2 at 32 KiB, function 0 at 4 KiB), the RMW, one
        // unmap — the page visits the scratch slot once.
        assert!(kernel.calls.iter().any(|c| matches!(
            c,
            Call::Map { proc: 0x50, virt: v, pages: 1, frame: 0xB01, .. } if *v == va
        )));
        assert_eq!(
            kernel.calls.iter().filter(|c| matches!(c, Call::Map { .. })).count(),
            1,
            "the config page alone"
        );
        assert!(kernel
            .calls
            .iter()
            .any(|c| matches!(c, Call::Unmap { proc: 0x50, virt, pages: 1 } if *virt == va)));
    }

    #[test]
    fn the_function_stop_rewrites_only_the_two_command_bytes() {
        let (mut kernel, va, buf) = world();
        unsafe { (&mut (*buf).0)[..6].copy_from_slice(&[0x12, 0x34, 0xAB, 0xCD, 0x07, 0x00]); }
        let _ = pci_stop(&mut kernel, 0x50, va, Some(ECAM), &fn_info());
        unsafe {
            assert_eq!((&(*buf).0)[..4], [0x12, 0x34, 0xAB, 0xCD], "vendor/device untouched");
            assert_eq!((&(*buf).0)[4..6], 0x0403u16.to_le_bytes(), "command reprogrammed");
        }
    }

    #[test]
    fn a_stop_without_window_authority_touches_nothing() {
        let (mut kernel, va, buf) = world();
        unsafe { (&mut (*buf).0)[4..6].copy_from_slice(&0x0007u16.to_le_bytes()); }
        let report = pci_stop(&mut kernel, 0x50, va, None, &fn_info());
        assert_eq!(report, PciStop { status: PCI_STOP_NO_WINDOW, cmd_after: 0 });
        assert!(kernel.calls.is_empty(), "no kernel effect at all");
        unsafe { assert_eq!((&(*buf).0)[4..6], 0x0007u16.to_le_bytes()); }
    }

    #[test]
    fn a_refused_config_mapping_reports_and_never_writes() {
        let (mut kernel, va, buf) = world();
        unsafe { (&mut (*buf).0)[4..6].copy_from_slice(&0x0007u16.to_le_bytes()); }
        // The fake's failure injection lets the first effect through —
        // burn it on a harmless unmap so the config map is the refusal.
        let _ = kernel.unmap(0x50, 0x1000, 1);
        kernel.fail_after(0);
        let report = pci_stop(&mut kernel, 0x50, va, Some(ECAM), &fn_info());
        assert_eq!(report, PciStop { status: PCI_STOP_MAP_FAILED, cmd_after: 0 });
        unsafe { assert_eq!((&(*buf).0)[4..6], 0x0007u16.to_le_bytes(), "the register never felt it"); }
    }

    #[test]
    fn an_endowment_that_would_straddle_the_page_is_refused() {
        // A window base 5 bytes shy of the page end: the 2-byte command
        // register at offset 4 would cross the mapped page — refused
        // by the offset defence, no kernel effect at all.
        let (mut kernel, va, buf) = world();
        let odd = EcamAuthority { frame_cap: 0xB01, base: 0xB000_0000 + (PAGE - 5), pages: 256, bus_lo: 0 };
        let report = pci_stop(&mut kernel, 0x50, va, Some(odd), &fn_info());
        assert_eq!(report, PciStop { status: PCI_STOP_NO_WINDOW, cmd_after: 0 });
        assert!(kernel.calls.is_empty());
        let _ = buf;
    }
}
