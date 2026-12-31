//! The PCI surface the Mimoza userspace speaks — the userspace-local
//! replacement for the old kernel's shared `pci` crate. Three consumers
//! link it and nothing else does:
//!
//! * **SRV.Dev** (`libexec/servers/dev`) — the enumeration half: the ECAM walk
//!   over the mapped config grant fills the registry, the BAR pass
//!   decodes every claimable endpoint's memory spans once, while the
//!   devices are quiescent.
//! * **The drivers** (`libexec/drivers/serial`, `libexec/drivers/net`) — the window
//!   half: the spawner mints each driver its function's own 4 KiB
//!   config slice ([`access::FunctionWindow`], fail-closed to the
//!   grant's boundary), the driver decodes its BARs through it and
//!   opens the command register's gates ([`bar::command_enable`]).
//!
//! # The ECAM layout
//!
//! One memory-mapped window covers `bus_range + 1` buses of PCIe
//! configuration space (PCIe base spec §7.2.2): a function's 4 KiB
//! slice lives at
//!
//! ```text
//! base + (bus << 20) | (device << 15) | (function << 12)
//! ```
//!
//! and the 256-byte standard config space (PCI 3.0 §6.1) sits at the
//! slice's start:
//!
//! ```text
//! 0x00  vendor (low half) | device id (high half)
//! 0x04  command (low half) | status (high half)
//! 0x08  class:subclass:prog-if (bits 31:8) | revision (bits 7:0)
//! 0x0C  BIST | header type (bits 23:16) | latency | cache line size
//! 0x10  BAR0 .. 0x27 BAR5   (six address registers, a dword each)
//! 0x34  the capabilities pointer
//! ```
//!
//! An open slot (no device behind the bus) reads `0xFFFF_FFFF` on
//! every register — the walk's own no-device witness, and the reason
//! vendor `0xFFFF` skips a function.
//!
//! # The walk ([`enumerate`])
//!
//! v1 walks the window's buses **flat**: every bus from 0 to
//! `bus_range`, every device, function 0 first. The multi-function bit
//! (header type bit 7, read from function 0 only — where the spec
//! puts it) decides whether the device's functions 1..7 are scanned.
//! Bridge (type 1) headers are **reported, not descended**: v1 takes
//! the buses the window covers as the topology's answer — what lives
//! behind a bridge on a covered bus is seen because the bus is
//! covered, not because the bridge was followed.
//!
//! # The tests
//!
//! Every discipline here is host-tested over [`access::EcamImage`] —
//! the in-memory ECAM window whose BAR registers emulate real
//! hardware's probe behavior (the address bits above the size are
//! writable; the size and flag bits are hardwired and never stick).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

pub mod access;
pub mod bar;
pub mod bus;
pub mod cap;
pub mod rom;

// The window vocabulary the consumers import from the crate root:
// SRV.Dev re-exports `ConfigWindow`/`EcamImage`/`FunctionWindow`
// alongside the enumeration names, the serial driver imports
// `ConfigWindow` from the root while taking `EcamImage`/`REG_BAR0`
// from `access` — both spellings name the same items.
pub use access::{ConfigWindow, FunctionWindow};
#[cfg(feature = "alloc")]
pub use access::EcamImage;
pub use bar::{
    BarInfo, BarSpace, COMMAND_BUS_MASTER, COMMAND_INTX_DISABLE, COMMAND_IO, COMMAND_MEMORY,
};

use access::{REG_CLASS_REVISION, REG_HEADER_LAYOUT, REG_VENDOR_ID};

/// One mapped ECAM window: `bus_range + 1` buses of configuration
/// space, memory-mapped at `base`.
///
/// `base` is wherever the composition root mapped the grant — the
/// library is virtual-address agnostic (SRV.Dev maps the whole frame
/// at its own window VA; the host tests hand it a plain buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcamWindow {
    /// The base of the mapping.
    pub base: u64,
    /// The last bus the window covers (1 MiB of window per bus; a
    /// short window still serves bus 0).
    pub bus_range: u8,
}

impl EcamWindow {
    /// The byte offset of function `(bus, device, function)`'s 4 KiB
    /// slice inside the window — the ECAM layout (PCIe §7.2.2):
    /// `bus << 20 | device << 15 | function << 12`.
    pub const fn function_offset(bus: u8, device: u8, function: u8) -> u64 {
        ((bus as u64) << 20) | ((device as u64) << 15) | ((function as u64) << 12)
    }

    /// The address of function `(bus, device, function)`'s
    /// `register_offset` dword.
    pub const fn address(
        &self,
        bus: u8,
        device: u8,
        function: u8,
        register_offset: u16,
    ) -> u64 {
        self.base + Self::function_offset(bus, device, function) + register_offset as u64
    }
}

impl ConfigWindow for EcamWindow {
    fn read32(&self, bus: u8, device: u8, function: u8, register_offset: u16) -> u32 {
        if bus > self.bus_range || !access::in_config_space(register_offset) {
            // Outside the mapped grant: the open-slot word, never a
            // stray load.
            return u32::MAX;
        }
        // SAFETY: the caller — the composition root that mapped the
        // ECAM grant — guarantees the mapping covers
        // [base, base + (bus_range + 1) MiB). The requested bus stays
        // inside `bus_range`, so the dword is mapped; config registers
        // are dword-aligned by the discipline.
        unsafe {
            core::ptr::read_volatile(
                self.address(bus, device, function, register_offset) as *const u32
            )
        }
    }

    fn write32(&mut self, bus: u8, device: u8, function: u8, register_offset: u16, value: u32) {
        if bus > self.bus_range || !access::in_config_space(register_offset) {
            return; // outside the mapped grant
        }
        // SAFETY: see `read32`; config writes are dword-sized.
        unsafe {
            core::ptr::write_volatile(
                self.address(bus, device, function, register_offset) as *mut u32,
                value,
            )
        }
    }
}

/// One function of the PCI topology, as the walk found it — the
/// registry's record, the manifest's match subject, the DEV_ENUM
/// record's source.
///
/// `class_code` is the 24-bit class:subclass:prog-if triple (the
/// register at `0x08` holds it in bits 31:8, the revision below it);
/// `header_type` is the type byte with the multi-function bit masked
/// off — the bit lives in [`FunctionInfo::multi_function`] instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FunctionInfo {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor: u16,
    pub device_id: u16,
    pub class_code: u32,
    pub revision: u8,
    pub header_type: u8,
    pub multi_function: bool,
}

impl FunctionInfo {
    /// The function's ECAM id — `(bus << 8) | (device << 3) | function`
    /// — the same word the kernel's `GRANT_DEVICE`, the DEV_ENUM
    /// record key and the DEV_CLAIM argument use (one vocabulary end
    /// to end; `devabi::ecam_id` is its free-function twin).
    pub const fn ecam_id(&self) -> u64 {
        ((self.bus as u64) << 8) | ((self.device as u64) << 3) | self.function as u64
    }

    /// Whether the function is a type-0 **endpoint** — the only header
    /// a driver may own. Bridges (type 1) and CardBus bridges (type 2)
    /// are the topology's own devices: never claimable, never probed
    /// by the BAR pass.
    pub const fn is_endpoint(&self) -> bool {
        self.header_type & 0x7F == 0
    }
}

/// Walks the window's buses and reports every function that answers —
/// the boot scan SRV.Dev fills its registry from and the periodic
/// re-walk's source.
///
/// The discipline (v1): buses `0..=bus_range` flat, no descent behind
/// bridges (a bridge is reported as the topology's own device — what
/// lives behind it on a covered bus is found because the bus is
/// covered); a device whose function 0 reads vendor `0xFFFF` is an
/// open slot and skipped whole; the multi-function bit (function 0's
/// header type, bit 7) decides whether functions 1..7 are scanned; a
/// function inside a scanned multi-function device that reads vendor
/// `0xFFFF` is a hole in the function set and skipped alone.
///
/// The result is ordered by the walk: bus, then device, then function
/// — the order the DEV_ENUM table and the registry's merge rely on.
#[cfg(feature = "alloc")]
pub fn enumerate(window: &EcamWindow) -> Vec<FunctionInfo> {
    let mut found = Vec::new();
    let _ = visit_functions(window, 0, window.bus_range, |info| {
        found.push(info);
        Ok::<_, core::convert::Infallible>(())
    });
    found
}

/// Visit an inclusive firmware bus range without allocating a topology vector.
pub fn visit_functions<W: ConfigWindow, E>(window: &W, bus_lo: u8, bus_hi: u8, mut visit: impl FnMut(FunctionInfo) -> Result<(), E>) -> Result<(), E> {
    for bus in bus_lo..=bus_hi {
        for device in 0..32u8 {
            // Function 0 decides the device's shape: an open slot
            // reads all-ones, and only function 0's header carries
            // the multi-function bit.
            let id0 = window.read32(bus, device, 0, REG_VENDOR_ID);
            if id0 & 0xFFFF == 0xFFFF {
                continue;
            }
            let layout0 = window.read32(bus, device, 0, REG_HEADER_LAYOUT);
            let multi_function = layout0 & 0x0080_0000 != 0;
            let last_function = if multi_function { 7 } else { 0 };
            for function in 0..=last_function {
                let id = window.read32(bus, device, function, REG_VENDOR_ID);
                if id & 0xFFFF == 0xFFFF {
                    continue; // a hole in the function set
                }
                let class = window.read32(bus, device, function, REG_CLASS_REVISION);
                let layout = window.read32(bus, device, function, REG_HEADER_LAYOUT);
                visit(FunctionInfo {
                    bus,
                    device,
                    function,
                    vendor: id as u16,
                    device_id: (id >> 16) as u16,
                    class_code: class >> 8,
                    revision: class as u8,
                    header_type: ((layout >> 16) & 0x7F) as u8,
                    multi_function,
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    extern crate std;

    use super::*;

    /// SRV.Dev's house world (the serve/shim tests' twin): one bridge
    /// at 00:01.0, one virtio endpoint behind it at 01:02.0.
    fn house_world() -> EcamImage {
        let mut img = EcamImage::new();
        img.add_function(0, 1, 0, 0x1B36, 0x0008, 0x0604_00);
        img.set_bridge(0, 1, 1, 1);
        img.add_function(1, 2, 0, 0x1AF4, 0x1001, 0x0100_02);
        img
    }

    #[test]
    fn the_walk_reports_the_scripted_world() {
        let found = enumerate(&house_world());
        assert_eq!(found.len(), 2, "the bridge and the endpoint");
        // The bridge first (bus order), every field as the registry's
        // own literals spell it.
        assert_eq!(
            found[0],
            FunctionInfo {
                bus: 0,
                device: 1,
                function: 0,
                vendor: 0x1B36,
                device_id: 0x0008,
                class_code: 0x0604_00,
                revision: 0,
                header_type: 1,
                multi_function: false,
            }
        );
        assert_eq!(
            found[1],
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
        );
        // The ECAM id is the GRANT_DEVICE word.
        assert_eq!(found[1].ecam_id(), (1 << 8) | (2 << 3));
        // A bridge is the topology's own device, never an endpoint.
        assert!(!found[0].is_endpoint());
        assert!(found[1].is_endpoint());
    }

    #[test]
    fn an_empty_window_finds_nothing() {
        let img = EcamImage::new();
        assert!(enumerate(&img).is_empty(), "a bus of open slots");
    }

    #[test]
    fn the_window_grows_to_every_scripted_bus() {
        let mut img = EcamImage::new();
        img.add_function(3, 16, 0, 0x8086, 0x1235, 0x0C03_30);
        let found = enumerate(&img);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].bus, found[0].device, found[0].function), (3, 16, 0));
    }

    #[test]
    fn a_multi_function_device_walks_all_functions() {
        let mut img = EcamImage::new();
        // Scripting function 1 means a multi-function device: the
        // image sets function 0's MF bit (where the spec puts it).
        img.add_function(0, 4, 0, 0x8086, 0x1235, 0x0C03_30);
        img.add_function(0, 4, 1, 0x8086, 0x1235, 0x0C03_30);
        let found = enumerate(&img);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].function, 0);
        assert_eq!(found[1].function, 1);
        assert!(found[0].multi_function && found[1].multi_function);
        assert_eq!(found[0].header_type, 0, "the MF bit never leaks into the type");
    }

    #[test]
    fn a_single_function_device_hides_its_neighbors() {
        let mut img = EcamImage::new();
        img.add_function(0, 5, 0, 0x1415, 0xC158, 0x0700_02);
        // A stray function 1 — raw words straight into the image, no
        // `add_function` (so no MF bit on function 0): the walk must
        // never read it.
        img.write32(0, 5, 1, REG_VENDOR_ID, 0xC158_1415);
        img.write32(0, 5, 1, REG_CLASS_REVISION, 0x0700_02_00);
        let found = enumerate(&img);
        assert_eq!(found.len(), 1, "function 0 only — the MF bit is the gate");
        assert_eq!(found[0].function, 0);
        assert!(!found[0].multi_function);
    }

    #[test]
    fn the_walk_reads_a_raw_window() {
        // A hand-built flat ECAM image in host memory — the same walk
        // over the real mapped grant, not the fixture: holes all-ones,
        // the two functions' identity words baked at their slots.
        let mut raw = std::vec![0xFFu8; 2 << 20];
        fn put(raw: &mut [u8], bus: u8, device: u8, function: u8, off: usize, word: u32) {
            let at = ((bus as usize) << 20 | (device as usize) << 15 | (function as usize) << 12)
                + off;
            raw[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        // The bridge at 00:01.0: identity, class 06:04:00, type 1,
        // primary/secondary/subordinate = 0/1/1.
        put(&mut raw, 0, 1, 0, 0x00, 0x0008_1B36);
        put(&mut raw, 0, 1, 0, 0x08, 0x0604_00 << 8);
        put(&mut raw, 0, 1, 0, 0x0C, 1 << 16);
        put(&mut raw, 0, 1, 0, 0x18, 0x0001_0100);
        // The endpoint at 01:02.0 — a present function reads 0 for
        // unimplemented registers, so the layout dword must be baked
        // (zero: a type-0, single-function endpoint), not left as the
        // hole's all-ones.
        put(&mut raw, 1, 2, 0, 0x00, 0x1001_1AF4);
        put(&mut raw, 1, 2, 0, 0x08, 0x0100_02 << 8);
        put(&mut raw, 1, 2, 0, 0x0C, 0);

        let window = EcamWindow { base: raw.as_ptr() as u64, bus_range: 1 };
        let found = enumerate(&window);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].header_type, 1, "the bridge first (bus order)");
        assert_eq!(
            found[1],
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
        );
    }
}
