//! The BAR decode and the command gate — the two config-space
//! mutations the userspace owns.
//!
//! # The BAR probe discipline
//!
//! A BAR register (`0x10 + 4 * index`, six of them) holds an assigned
//! address in its writable bits and hardwired flag bits below (bit 0 =
//! I/O vs memory, bits 2:1 = the memory width, bit 3 = prefetchable).
//! The **size** is not stored anywhere readable — it is the device's
//! own wiring — so it is measured the one way PCI allows:
//!
//! 1. read the assigned value and keep it;
//! 2. write `0xFFFF_FFFF` — every writable address bit sticks, the
//!    hardwired bits below the size read back 0;
//! 3. read the probe back and take `~(probed & mask) + 1` as the size
//!    (the two's-complement of the cleared low bits — the size's own
//!    alignment);
//! 4. **restore the assigned value** — a live device's BAR register
//!    must never linger as all-ones.
//!
//! The probe is safe only against a quiescent device — SRV.Dev runs
//! it once, at boot, before any driver claims (the registry's own
//! rule); a driver re-probing its own function between interrupts is
//! equally alone with the config space.
//!
//! A BAR that decodes to base 0 (unassigned) or size 0 (nothing
//! implemented) is **not live** ([`BarInfo::live`] is false, the
//! decode answers `None`).
//!
//! 64-bit memory BARs (bits 2:1 = `0b10`) are register *pairs*: the
//! low half holds the flags and the low 32 address bits, the next
//! register the high 32 — the pair consumes two indices, and the
//! decode reports the second slot as `None` (the spec's own
//! accounting).
//!
//! # The command gate
//!
//! The command register (the low half of `0x04`) gates the device's
//! whole relationship with the outside world. [`command_enable`] only
//! ever opens gates (OR bits in, never clear): the boot environment's
//! settings are not the caller's to revoke, and a driver enabling
//! memory decode + bus mastering must not silently disable I/O
//! decode, for example.

use crate::access::{ConfigWindow, REG_BAR0, REG_COMMAND, REG_VENDOR_ID};

/// Command-register bit 0 (PCI 3.0 §6.2.2): I/O space decoding.
pub const COMMAND_IO: u16 = 0x0001;
/// Command-register bit 1: memory space decoding — the gate every
/// memory BAR needs before its span answers.
pub const COMMAND_MEMORY: u16 = 0x0002;
/// Command-register bit 2: bus mastering — the device's right to
/// initiate transactions (every DMA driver's second gate).
pub const COMMAND_BUS_MASTER: u16 = 0x0004;
/// Command-register bit 10: the INTx pin is silenced (a function that
/// signals by MSI/MSI-X turns its legacy line off).
pub const COMMAND_INTX_DISABLE: u16 = 0x0400;
/// The status register's write-1-to-clear error bits (PCI 3.0
/// §6.2.3): master data parity error (8), signaled target abort (11),
/// received target abort (12), received master abort (13), signaled
/// system error (14), detected parity error (15).
pub const STATUS_RW1C_ERRORS: u16 = 0xF900;

/// Which address space a BAR decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarSpace {
    /// A memory BAR (MMIO) — reachable from ring 3 through a mapped
    /// device-memory frame.
    Memory,
    /// An I/O BAR (port space) — unreachable from Mimoza ring 3
    /// (IOPL 0, no I/O bitmap): a driver that needs one refuses, it
    /// does not guess.
    Io,
}

/// One decoded BAR: the span and the space it lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarInfo {
    /// The BAR's index, `0..=5` (a 64-bit pair's low half carries the
    /// index; the high half's slot reports `None`).
    pub index: u8,
    /// The assigned base, flag bits stripped (64-bit BARs: the full
    /// 64-bit base).
    pub base: u64,
    /// The span in bytes, as the probe measured it.
    pub size: u64,
    /// The address space the BAR decodes.
    pub space: BarSpace,
    /// Memory BARs only: the prefetchable bit (register bit 3).
    pub prefetchable: bool,
}

impl BarInfo {
    /// Whether the BAR names a real span: an assigned base and a
    /// measured size. An unassigned BAR (base 0) or an unimplemented
    /// one (size 0) is not a window, whatever its register says.
    pub const fn live(&self) -> bool {
        self.base != 0 && self.size != 0
    }
}

/// Decodes all six BARs of function `(bus, device, function)` through
/// the window — the probe-and-restore discipline above, per register.
///
/// An absent function (vendor `0xFFFF`) decodes to `[None; 6]` without
/// a single probe write: there is nothing behind the slot to write.
pub fn bars<W: ConfigWindow>(
    window: &mut W,
    bus: u8,
    device: u8,
    function: u8,
) -> [Option<BarInfo>; 6] {
    let mut out: [Option<BarInfo>; 6] = [None; 6];
    // An absent function answers all-ones on every read (an open bus
    // slot): nothing to decode, and probing one would write into a
    // hole.
    if window.read32(bus, device, function, REG_VENDOR_ID) & 0xFFFF == 0xFFFF {
        return out;
    }
    let mut index: u8 = 0;
    while index < 6 {
        let reg = REG_BAR0 + index as u16 * 4;
        let original = window.read32(bus, device, function, reg);
        let io = original & 0x1 != 0;
        let space = if io { BarSpace::Io } else { BarSpace::Memory };
        // The address mask: everything above the hardwired low bits.
        let addr_mask: u32 = if io { 0xFFFF_FFFC } else { 0xFFFF_FFF0 };
        let wants_64 = !io && (original & 0x6) == 0x4;
        if wants_64 && index == 5 {
            // A 64-bit type on the last slot is malformed hardware —
            // the pair has no second slot. Refuse the register, never
            // probe it (the same refusal the MSI-X BAR decode keeps).
            index += 1;
            continue;
        }
        // The assigned base: the low half (and the high half of the
        // pair, read before any probe disturbs it).
        let upper = if wants_64 {
            window.read32(bus, device, function, reg + 4)
        } else {
            0
        };
        let base = if wants_64 {
            ((upper as u64) << 32) | ((original & addr_mask) as u64)
        } else {
            (original & addr_mask) as u64
        };
        let prefetchable = !io && original & 0x8 != 0;
        // The size probe: all-ones in, the writable address bits back.
        window.write32(bus, device, function, reg, u32::MAX);
        let probed = window.read32(bus, device, function, reg) & addr_mask;
        let probed_upper = if wants_64 {
            window.write32(bus, device, function, reg + 4, u32::MAX);
            window.read32(bus, device, function, reg + 4)
        } else {
            0
        };
        // Restore before any decision: a live device's BAR register
        // must never linger as all-ones (the probe is a measurement,
        // not a mutation).
        window.write32(bus, device, function, reg, original);
        if wants_64 {
            window.write32(bus, device, function, reg + 4, upper);
        }
        // ~(probe & mask) + 1: the two's-complement size — in the
        // register's own width (a 32-bit BAR's probe is zero-extended
        // into u64; flipping the high half there would invent size).
        let size = if wants_64 {
            let raw = ((probed_upper as u64) << 32) | probed as u64;
            (!raw).wrapping_add(1)
        } else {
            (!probed).wrapping_add(1) as u64
        };
        out[index as usize] = if base != 0 && size != 0 {
            Some(BarInfo { index, base, size, space, prefetchable })
        } else {
            None // unassigned or nothing implemented: not live
        };
        // A 64-bit pair consumes the next slot (reported as None).
        index += if wants_64 { 2 } else { 1 };
    }
    out
}

/// Opens gates in the command register (the low half of `0x04`): a
/// read-modify-write that ORs `bits` in and never clears — the boot
/// environment's settings survive.
///
/// The status half (the high 16 bits of the same dword) is
/// write-1-to-clear on real hardware: writing back what was read would
/// wipe every latched error bit (a master abort the driver has yet to
/// see, say). The write therefore carries **zeros** there — a no-op
/// for RW1C bits and for the read-only rest.
pub fn command_enable<W: ConfigWindow>(
    window: &mut W,
    bus: u8,
    device: u8,
    function: u8,
    bits: u16,
) {
    let word = window.read32(bus, device, function, REG_COMMAND);
    let opened = (word as u16) | bits;
    window.write32(bus, device, function, REG_COMMAND, opened as u32);
}

/// Closes gates in the command register: clears `bits` and keeps the
/// rest (the status half written as zeros, see [`command_enable`]).
pub fn command_disable<W: ConfigWindow>(
    window: &mut W,
    bus: u8,
    device: u8,
    function: u8,
    bits: u16,
) {
    let word = window.read32(bus, device, function, REG_COMMAND);
    let closed = (word as u16) & !bits;
    window.write32(bus, device, function, REG_COMMAND, closed as u32);
}

/// Reads and acknowledges the status register's latched error bits:
/// returns the set that was latched and writes exactly those ones back
/// (RW1C), leaving the command half untouched.
pub fn status_take_errors<W: ConfigWindow>(
    window: &mut W,
    bus: u8,
    device: u8,
    function: u8,
) -> u16 {
    let word = window.read32(bus, device, function, REG_COMMAND);
    let errors = ((word >> 16) as u16) & STATUS_RW1C_ERRORS;
    if errors != 0 {
        window.write32(
            bus,
            device,
            function,
            REG_COMMAND,
            (word & 0xFFFF) | ((errors as u32) << 16),
        );
    }
    errors
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    extern crate std;

    use super::*;
    use crate::access::EcamImage;

    #[test]
    fn a_memory_bar_decodes_base_and_size() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        // The register file, 4 KiB of MMIO.
        img.set_bar(0, 4, 0, 1, 0xF000_1000, 0x0, 4096);
        let decoded = bars(&mut img, 0, 4, 0);
        let bar = decoded[1].expect("BAR1 decodes");
        assert_eq!(bar.index, 1);
        assert_eq!(bar.base, 0xF000_1000);
        assert_eq!(bar.size, 4096);
        assert_eq!(bar.space, BarSpace::Memory);
        assert!(!bar.prefetchable);
        assert!(bar.live());
    }

    #[test]
    fn an_io_bar_decodes_stripped_of_its_flag_bits() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        // Ports at 0xC050, 16 bytes — the serial cards' own shape.
        img.set_bar(0, 4, 0, 0, 0xC050, 0x1, 16);
        let bar = bars(&mut img, 0, 4, 0)[0].expect("BAR0 decodes");
        assert_eq!(bar.base, 0xC050, "the flag bit never leaks into the base");
        assert_eq!(bar.size, 16);
        assert_eq!(bar.space, BarSpace::Io);
        assert!(bar.live());
    }

    #[test]
    fn an_unassigned_bar_is_not_live() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        // Base 0 with a real size: the register reads an unassigned
        // BAR — not a window.
        img.set_bar(0, 4, 0, 2, 0x0, 0x0, 8192);
        let decoded = bars(&mut img, 0, 4, 0);
        assert!(decoded[2].is_none(), "base 0 — not live");
        // Never scripted at all: the zero word, same verdict.
        assert!(decoded[3].is_none(), "nothing implemented");
    }

    #[test]
    fn a_64_bit_bar_spans_two_slots() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1AF4, 0x1041, 0x0200_00);
        // A 64-bit BAR above 4 GiB: flags 0x4, base 0x2_0000_8000
        // (aligned to its own 8 KiB — a base below its size is not an
        // address a BAR could hold), 8 KiB.
        img.set_bar(0, 4, 0, 0, 0x2_0000_8000, 0x4, 8192);
        let decoded = bars(&mut img, 0, 4, 0);
        let bar = decoded[0].expect("the pair's low half decodes");
        assert_eq!(bar.base, 0x2_0000_8000);
        assert_eq!(bar.size, 8192);
        assert_eq!(bar.space, BarSpace::Memory);
        assert!(decoded[1].is_none(), "the pair consumes the next slot");
        // Both registers restored bit-exact (the low half keeps its
        // flag nibble, the high half its base bits).
        assert_eq!(img.read32(0, 4, 0, REG_BAR0), 0x0000_8004);
        assert_eq!(img.read32(0, 4, 0, REG_BAR0 + 4), 0x2);
    }

    #[test]
    fn the_size_probe_restores_the_config_words() {
        // The serial driver's own witness, on the crate's image: the
        // probe is a measurement, the register's word survives it.
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        img.set_bar(0, 4, 0, 0, 0xF000_1000, 0x0, 4096);
        let before = img.read32(0, 4, 0, REG_BAR0);
        let _ = bars(&mut img, 0, 4, 0);
        assert_eq!(img.read32(0, 4, 0, REG_BAR0), before);
        // And the restore really restored: a second probe measures the
        // same span (a lingering all-ones would decode as 16 bytes).
        let first = bars(&mut img, 0, 4, 0);
        let second = bars(&mut img, 0, 4, 0);
        assert_eq!(first[0], second[0], "the decode is stable across probes");
        assert_eq!(img.read32(0, 4, 0, REG_BAR0), before, "still the assigned word");
    }

    #[test]
    fn an_absent_function_decodes_nothing() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        let decoded = bars(&mut img, 0, 9, 0);
        assert!(decoded.iter().all(|bar| bar.is_none()), "an open slot holds no windows");
    }

    #[test]
    fn the_decode_drives_the_whole_window_too() {
        // SRV.Dev's own shape: the BAR pass runs over the whole mapped
        // ECAM window (an `EcamWindow` is a `ConfigWindow`), not a
        // per-function slice. The raw image's function carries no BAR
        // — every register reads the zero word, so every slot decodes
        // base 0 and refuses, whatever the probe reads back.
        let mut raw = std::vec![0xFFu8; 1 << 20];
        let at = 4 << 15; // 00:04.0's slice
        raw[at..at + 256].fill(0);
        raw[at..at + 4].copy_from_slice(&0xC158_1415u32.to_le_bytes());
        let mut window = crate::EcamWindow { base: raw.as_ptr() as u64, bus_range: 0 };
        let decoded = bars(&mut window, 0, 4, 0);
        assert!(decoded.iter().all(|bar| bar.is_none()), "no assigned BAR, no window");
        // And the probe restored every register it touched.
        assert_eq!(&raw[at + REG_BAR0 as usize..at + REG_BAR0 as usize + 4], &[0, 0, 0, 0]);
    }

    /// A command/status dword with real RW1C semantics in the high
    /// half — the image's plain store would hide the bug the gate
    /// must avoid.
    struct Rw1c {
        command: u16,
        status: u16,
        writes: std::vec::Vec<u32>,
    }

    impl ConfigWindow for Rw1c {
        fn read32(&self, _b: u8, _d: u8, _f: u8, off: u16) -> u32 {
            match off {
                REG_VENDOR_ID => 0xC158_1415,
                REG_COMMAND => (self.status as u32) << 16 | self.command as u32,
                _ => 0,
            }
        }
        fn write32(&mut self, _b: u8, _d: u8, _f: u8, off: u16, v: u32) {
            if off == REG_COMMAND {
                self.writes.push(v);
                self.command = v as u16;
                self.status &= !((v >> 16) as u16 & STATUS_RW1C_ERRORS);
            }
        }
    }

    #[test]
    fn command_enable_ors_and_never_clears() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        // The boot environment's words: I/O + memory decoding on in
        // the command half.
        img.write32(0, 4, 0, REG_COMMAND, 0x0000_0003);
        command_enable(&mut img, 0, 4, 0, COMMAND_MEMORY | COMMAND_BUS_MASTER);
        assert_eq!(
            img.read32(0, 4, 0, REG_COMMAND),
            0x0000_0007,
            "OR'd in, nothing cleared"
        );
        // Idempotent: the same bits again change nothing.
        command_enable(&mut img, 0, 4, 0, COMMAND_MEMORY | COMMAND_BUS_MASTER);
        assert_eq!(img.read32(0, 4, 0, REG_COMMAND), 0x0000_0007);
        command_disable(&mut img, 0, 4, 0, COMMAND_BUS_MASTER);
        assert_eq!(img.read32(0, 4, 0, REG_COMMAND), 0x0000_0003);
        // The image's status half is hardware-shaped: a latched master
        // abort plus the capability-list bit survive the gates.
        img.set_status(0, 4, 0, 0x2010);
        command_enable(&mut img, 0, 4, 0, COMMAND_MEMORY);
        assert_eq!(img.read32(0, 4, 0, REG_COMMAND), 0x2010_0003);
        assert_eq!(status_take_errors(&mut img, 0, 4, 0), 0x2000);
        assert_eq!(img.read32(0, 4, 0, REG_COMMAND), 0x0010_0003);
        // The spec's own values.
        assert_eq!(COMMAND_IO, 0x0001);
        assert_eq!(COMMAND_MEMORY, 0x0002);
        assert_eq!(COMMAND_BUS_MASTER, 0x0004);
    }

    #[test]
    fn the_gates_never_clear_latched_status_errors() {
        // Received master abort (13) and capability list (4) latched.
        let mut cfg = Rw1c { command: 0x0003, status: 0x2010, writes: std::vec![] };
        command_enable(&mut cfg, 0, 0, 0, COMMAND_BUS_MASTER);
        assert_eq!(cfg.command, 0x0007);
        assert_eq!(cfg.status, 0x2010, "the latched abort survives the gate");
        assert!(cfg.writes.iter().all(|w| w >> 16 == 0), "zeros in the status half");
        command_disable(&mut cfg, 0, 0, 0, COMMAND_IO);
        assert_eq!(cfg.status, 0x2010);
        // Acknowledging takes exactly the latched errors.
        assert_eq!(status_take_errors(&mut cfg, 0, 0, 0), 0x2000);
        assert_eq!(cfg.status, 0x0010, "only the RW1C error cleared");
        assert_eq!(cfg.command, 0x0006, "the command half untouched");
        assert_eq!(status_take_errors(&mut cfg, 0, 0, 0), 0, "nothing latched now");
    }
}
