//! The capability lists and the register blocks a modern driver needs
//! from them — classic MSI (`0x05`), MSI-X (`0x11`), power management
//! (`0x01`), the PCI Express capability (`0x10`, FLR) and, in the
//! extended space (`0x100..0xFFF`), Resizable BAR (`0x0015`).
//!
//! Every routine speaks [`ConfigWindow`] only, so the same code runs
//! over SRV.Dev's whole ECAM mapping, a driver's own 4 KiB slice and
//! the host-test image. The walks are bounded (a looping list ends the
//! walk, never the caller) and fail closed: a list that points into
//! the standard header, past the space or at an all-ones hole reports
//! "not found".
//!
//! Writes to the command/status dword follow the RW1C discipline of
//! [`crate::bar::command_enable`]: the status half is written as zeros.

use crate::access::{
    ConfigWindow, CONFIG_SPACE_SIZE, EXTENDED_CONFIG_BASE, REG_CAP_PTR, REG_COMMAND,
    REG_HEADER_LAYOUT, REG_INTERRUPT,
};
use crate::bar::COMMAND_INTX_DISABLE;

/// Status-register bit 4: the function has a capability list.
pub const STATUS_CAP_LIST: u32 = 1 << 4;

/// Power management (PCI PM 1.2).
pub const CAP_ID_PM: u8 = 0x01;
/// Classic message-signalled interrupts — the mode every consumer AMD
/// GPU from Polaris (RX 500) to RDNA4 (RX 9000) uses.
pub const CAP_ID_MSI: u8 = 0x05;
/// Vendor-specific (virtio's capability chain).
pub const CAP_ID_VENDOR: u8 = 0x09;
/// The PCI Express capability (device control, FLR, link).
pub const CAP_ID_PCIE: u8 = 0x10;
/// MSI-X.
pub const CAP_ID_MSIX: u8 = 0x11;

/// Extended capability: Advanced Error Reporting.
pub const EXT_CAP_ID_AER: u16 = 0x0001;
/// Extended capability: Resizable BAR.
pub const EXT_CAP_ID_REBAR: u16 = 0x0015;

/// The longest list the walks follow: 48 conventional entries fill the
/// 192 bytes past the header; the extended space holds at most
/// `(4096 - 256) / 4` headers. Either bound breaks a loop.
const CAP_WALK_MAX: usize = 48;
const EXT_CAP_WALK_MAX: usize = (CONFIG_SPACE_SIZE as usize - EXTENDED_CONFIG_BASE as usize) / 4;

/// The config offset of conventional capability `id`, if the function
/// lists it (the walk from `0x34`).
pub fn find_capability<W: ConfigWindow + ?Sized>(
    w: &W,
    bus: u8,
    device: u8,
    function: u8,
    id: u8,
) -> Option<u16> {
    let status = w.read32(bus, device, function, REG_COMMAND) >> 16;
    if status == 0xFFFF || status & STATUS_CAP_LIST == 0 {
        return None; // absent function, or no list
    }
    let mut off = (w.read32(bus, device, function, REG_CAP_PTR) & 0xFC) as u16;
    for _ in 0..CAP_WALK_MAX {
        if off < 0x40 {
            return None; // the end (0) or a pointer into the header
        }
        let head = w.read32(bus, device, function, off);
        if head == u32::MAX {
            return None;
        }
        if head as u8 == id {
            return Some(off);
        }
        off = ((head >> 8) & 0xFC) as u16;
    }
    None
}

/// The config offset of extended capability `id` (PCIe §7.6: the list
/// starts at `0x100`; each header is `id[15:0] | version[19:16] |
/// next[31:20]`). A conventional-PCI function (or a window that
/// cannot reach the extended space) reads `0` or all-ones at `0x100`
/// and reports `None`.
pub fn find_ext_capability<W: ConfigWindow + ?Sized>(
    w: &W,
    bus: u8,
    device: u8,
    function: u8,
    id: u16,
) -> Option<u16> {
    let mut off = EXTENDED_CONFIG_BASE;
    for _ in 0..EXT_CAP_WALK_MAX {
        let head = w.read32(bus, device, function, off);
        if head == 0 || head == u32::MAX {
            return None;
        }
        if head as u16 == id {
            return Some(off);
        }
        let next = ((head >> 20) & 0xFFC) as u16;
        if next < EXTENDED_CONFIG_BASE {
            return None; // the end, or a pointer back into the header
        }
        off = next;
    }
    None
}

// ---------------------------------------------------------------------------
// Classic MSI
// ---------------------------------------------------------------------------

/// The shape of a function's MSI capability, read from its message
/// control word (the upper half of the capability's first dword).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiShape {
    /// The capability's config offset.
    pub offset: u16,
    /// 64-bit message address (control bit 7).
    pub is_64: bool,
    /// Per-vector masking (control bit 8).
    pub maskable: bool,
    /// Vectors the function asks for (`1 << MMC`, control bits 3:1).
    pub vectors_capable: u8,
}

impl MsiShape {
    /// The offset of the message data word.
    pub const fn data_offset(&self) -> u16 {
        self.offset + if self.is_64 { 0x0C } else { 0x08 }
    }

    /// The offset of the mask-bits word (valid when `maskable`).
    pub const fn mask_offset(&self) -> u16 {
        self.data_offset() + 4
    }
}

/// Reads the MSI capability's shape, if the function lists one.
pub fn msi_shape<W: ConfigWindow + ?Sized>(
    w: &W,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<MsiShape> {
    let offset = find_capability(w, bus, device, function, CAP_ID_MSI)?;
    let ctrl = w.read32(bus, device, function, offset) >> 16;
    Some(MsiShape {
        offset,
        is_64: ctrl & (1 << 7) != 0,
        maskable: ctrl & (1 << 8) != 0,
        vectors_capable: 1 << ((ctrl >> 1) & 0x7).min(5),
    })
}

/// Programs one classic MSI message and enables it: the capability is
/// disabled while the words land, the message address/data go in,
/// vector 0 is unmasked (when maskable), Multiple Message Enable is set
/// to one vector and the enable bit goes on. The INTx pin is silenced
/// afterwards (a level line nobody acknowledges would storm).
///
/// `address`/`data` are the kernel's answer to `MSI_ALLOC`. A 32-bit
/// capability refuses an address above 4 GiB (`None`, nothing
/// written).
pub fn msi_enable<W: ConfigWindow + ?Sized>(
    w: &mut W,
    bus: u8,
    device: u8,
    function: u8,
    address: u64,
    data: u32,
) -> Option<MsiShape> {
    let shape = msi_shape(w, bus, device, function)?;
    if !shape.is_64 && address >> 32 != 0 {
        return None;
    }
    let cap = shape.offset;
    let head = w.read32(bus, device, function, cap);
    // Disabled while the words land (control bit 0 = dword bit 16).
    w.write32(bus, device, function, cap, head & !(1 << 16));
    w.write32(bus, device, function, cap + 4, address as u32);
    if shape.is_64 {
        w.write32(bus, device, function, cap + 8, (address >> 32) as u32);
    }
    w.write32(bus, device, function, shape.data_offset(), data & 0xFFFF);
    if shape.maskable {
        w.write32(bus, device, function, shape.mask_offset(), 0); // vector 0 live
    }
    // Enable with one message (MME = 0, control bits 6:4).
    let head = w.read32(bus, device, function, cap);
    w.write32(bus, device, function, cap, (head & !(0x7 << 20)) | 1 << 16);
    intx_disable(w, bus, device, function);
    Some(shape)
}

/// Turns MSI off again (the capability's enable bit).
pub fn msi_disable<W: ConfigWindow + ?Sized>(w: &mut W, bus: u8, device: u8, function: u8) {
    if let Some(cap) = find_capability(w, bus, device, function, CAP_ID_MSI) {
        let head = w.read32(bus, device, function, cap);
        w.write32(bus, device, function, cap, head & !(1 << 16));
    }
}

/// Enables MSI-X with the function mask off (control bits 15 and 14).
/// The table entries themselves live in a BAR — the driver writes them
/// through its own mapping before calling this.
pub fn msix_enable<W: ConfigWindow + ?Sized>(
    w: &mut W,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<u16> {
    let cap = find_capability(w, bus, device, function, CAP_ID_MSIX)?;
    let head = w.read32(bus, device, function, cap);
    w.write32(bus, device, function, cap, (head | 1 << 31) & !(1 << 30));
    intx_disable(w, bus, device, function);
    Some(cap)
}

/// Silences the INTx pin (command bit 10), status half written as
/// zeros (RW1C).
pub fn intx_disable<W: ConfigWindow + ?Sized>(w: &mut W, bus: u8, device: u8, function: u8) {
    let word = w.read32(bus, device, function, REG_COMMAND);
    w.write32(bus, device, function, REG_COMMAND, (word & 0xFFFF) | COMMAND_INTX_DISABLE as u32);
}

// ---------------------------------------------------------------------------
// Power management and reset
// ---------------------------------------------------------------------------

/// A function's power state (PMCSR bits 1:0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerState {
    D0,
    D1,
    D2,
    D3Hot,
}

impl PowerState {
    const fn from_bits(bits: u32) -> Self {
        match bits & 3 {
            0 => Self::D0,
            1 => Self::D1,
            2 => Self::D2,
            _ => Self::D3Hot,
        }
    }
}

/// The current power state, if the function lists a PM capability.
pub fn power_state<W: ConfigWindow + ?Sized>(
    w: &W,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<PowerState> {
    let cap = find_capability(w, bus, device, function, CAP_ID_PM)?;
    Some(PowerState::from_bits(w.read32(bus, device, function, cap + 4)))
}

/// Writes the power state (PMCSR). The PME status bit (15, RW1C) is
/// written as zero so a pending wake event is not lost. The caller
/// owes the spec's settle time (10 ms after `D3hot → D0`).
pub fn set_power_state<W: ConfigWindow + ?Sized>(
    w: &mut W,
    bus: u8,
    device: u8,
    function: u8,
    state: PowerState,
) -> bool {
    let Some(cap) = find_capability(w, bus, device, function, CAP_ID_PM) else {
        return false;
    };
    let pmcsr = w.read32(bus, device, function, cap + 4);
    let bits = match state {
        PowerState::D0 => 0,
        PowerState::D1 => 1,
        PowerState::D2 => 2,
        PowerState::D3Hot => 3,
    };
    w.write32(bus, device, function, cap + 4, (pmcsr & !(3 | 1 << 15)) | bits);
    true
}

/// Device Capabilities bit 28: Function Level Reset.
const PCIE_DEVCAP_FLR: u32 = 1 << 28;
/// Device Control bit 15: Initiate Function Level Reset.
const PCIE_DEVCTL_FLR: u32 = 1 << 15;
/// Device Status bit 5 (dword bit 21): Transactions Pending.
const PCIE_DEVSTA_TRPND: u32 = 1 << 21;

/// Whether the function advertises Function Level Reset.
pub fn flr_capable<W: ConfigWindow + ?Sized>(w: &W, bus: u8, device: u8, function: u8) -> bool {
    find_capability(w, bus, device, function, CAP_ID_PCIE)
        .map(|cap| w.read32(bus, device, function, cap + 4) & PCIE_DEVCAP_FLR != 0)
        .unwrap_or(false)
}

/// Whether the function still has non-posted transactions outstanding
/// (wait for this to clear, bounded, before an FLR).
pub fn transactions_pending<W: ConfigWindow + ?Sized>(
    w: &W,
    bus: u8,
    device: u8,
    function: u8,
) -> bool {
    find_capability(w, bus, device, function, CAP_ID_PCIE)
        .map(|cap| w.read32(bus, device, function, cap + 8) & PCIE_DEVSTA_TRPND != 0)
        .unwrap_or(false)
}

/// Starts a Function Level Reset (Device Control bit 15). The device
/// status half of the dword is RW1C and written as zeros. The caller
/// owes 100 ms before touching the function again, then restores the
/// BARs and the command register (an FLR clears both).
pub fn initiate_flr<W: ConfigWindow + ?Sized>(
    w: &mut W,
    bus: u8,
    device: u8,
    function: u8,
) -> bool {
    let Some(cap) = find_capability(w, bus, device, function, CAP_ID_PCIE) else {
        return false;
    };
    if w.read32(bus, device, function, cap + 4) & PCIE_DEVCAP_FLR == 0 {
        return false;
    }
    let ctl = w.read32(bus, device, function, cap + 8) & 0xFFFF;
    w.write32(bus, device, function, cap + 8, ctl | PCIE_DEVCTL_FLR);
    true
}

/// Bridge Control (type-1 header, upper half of `0x3C`) bit 6:
/// Secondary Bus Reset — dword bit 22.
const BRIDGE_CTL_SBR: u32 = 1 << 22;

/// Whether the function is a type-1 (PCI-PCI bridge) header.
pub fn is_bridge<W: ConfigWindow + ?Sized>(w: &W, bus: u8, device: u8, function: u8) -> bool {
    let layout = w.read32(bus, device, function, REG_HEADER_LAYOUT);
    layout != u32::MAX && (layout >> 16) & 0x7F == 1
}

/// Asserts (`on = true`) or releases Secondary Bus Reset on a bridge.
/// The spec asks for at least 1 ms asserted and 100 ms after release
/// before the secondary bus is touched; the caller owns both waits.
/// Refuses (false) on a non-bridge header.
pub fn secondary_bus_reset<W: ConfigWindow + ?Sized>(
    w: &mut W,
    bus: u8,
    device: u8,
    function: u8,
    on: bool,
) -> bool {
    if !is_bridge(w, bus, device, function) {
        return false;
    }
    let word = w.read32(bus, device, function, REG_INTERRUPT);
    let next = if on { word | BRIDGE_CTL_SBR } else { word & !BRIDGE_CTL_SBR };
    w.write32(bus, device, function, REG_INTERRUPT, next);
    true
}

// ---------------------------------------------------------------------------
// Resizable BAR
// ---------------------------------------------------------------------------

/// One Resizable BAR entry (PCIe §7.8.6): which BAR it governs, the
/// sizes the function supports and the size programmed now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebarEntry {
    /// The BAR index (`0..=5`).
    pub bar: u8,
    /// Bit `n` set: `1 MiB << n` is supported (`n` in `0..=27`, from
    /// the capability register's bits 31:4).
    pub supported: u32,
    /// The programmed size, `1 MiB << current`.
    pub current: u8,
}

impl RebarEntry {
    /// The programmed size in bytes.
    pub const fn current_bytes(&self) -> u64 {
        (1u64 << 20) << self.current
    }

    /// The largest supported size in bytes (0 if none listed).
    pub const fn largest_bytes(&self) -> u64 {
        if self.supported == 0 {
            0
        } else {
            (1u64 << 20) << (31 - self.supported.leading_zeros())
        }
    }
}

/// Reads up to six Resizable BAR entries. Returns how many were
/// filled into `out`.
pub fn rebar_entries<W: ConfigWindow + ?Sized>(
    w: &W,
    bus: u8,
    device: u8,
    function: u8,
    out: &mut [RebarEntry; 6],
) -> usize {
    let Some(cap) = find_ext_capability(w, bus, device, function, EXT_CAP_ID_REBAR) else {
        return 0;
    };
    // The first control word carries the entry count (bits 7:5).
    let count = ((w.read32(bus, device, function, cap + 8) >> 5) & 0x7).clamp(1, 6) as usize;
    let mut filled = 0;
    for i in 0..count {
        let at = cap + 4 + (i as u16) * 8;
        let capability = w.read32(bus, device, function, at);
        let control = w.read32(bus, device, function, at + 4);
        out[filled] = RebarEntry {
            bar: (control & 0x7) as u8,
            supported: (capability >> 4) & 0x0FFF_FFFF,
            current: ((control >> 8) & 0x3F) as u8,
        };
        filled += 1;
    }
    filled
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    extern crate std;

    use super::*;
    use crate::access::EcamImage;
    use crate::bar::{command_enable, COMMAND_MEMORY};

    /// A GPU-shaped function: PM at 0x50 → PCIe at 0x64 → MSI (64-bit,
    /// maskable) at 0xA0; extended space: AER at 0x100 → ReBAR at 0x200.
    fn gpu() -> EcamImage {
        let mut img = EcamImage::new();
        img.add_function(3, 0, 0, 0x1002, 0x67DF, 0x0300_00);
        img.set_status(3, 0, 0, STATUS_CAP_LIST as u16);
        img.write32(3, 0, 0, REG_COMMAND, 0x6);
        img.write32(3, 0, 0, REG_CAP_PTR, 0x50);
        img.write32(3, 0, 0, 0x50, 0x0003_6401); // PM, next 0x64
        img.write32(3, 0, 0, 0x54, 0x0000_0003); // PMCSR: D3hot
        img.write32(3, 0, 0, 0x64, 0x0002_A010); // PCIe, next 0xA0
        img.write32(3, 0, 0, 0x68, PCIE_DEVCAP_FLR);
        img.write32(3, 0, 0, 0xA0, 0x0180_0005); // MSI: 64-bit, maskable
        img.write32(3, 0, 0, 0xB0, 0xFFFF_FFFF); // all masked
        img.write32(3, 0, 0, 0x100, 0x2001_0001); // AER v1, next 0x200
        img.write32(3, 0, 0, 0x200, 0x0001_0015); // ReBAR, end
        // Entry 0: BAR0, 256 MiB..16 GiB supported, programmed 256 MiB.
        img.write32(3, 0, 0, 0x204, ((1 << 8) | (1 << 9) | (1 << 14)) << 4);
        img.write32(3, 0, 0, 0x208, (1 << 5) | (8 << 8));
        img
    }

    #[test]
    fn the_walks_find_both_lists() {
        let img = gpu();
        assert_eq!(find_capability(&img, 3, 0, 0, CAP_ID_PM), Some(0x50));
        assert_eq!(find_capability(&img, 3, 0, 0, CAP_ID_PCIE), Some(0x64));
        assert_eq!(find_capability(&img, 3, 0, 0, CAP_ID_MSI), Some(0xA0));
        assert_eq!(find_capability(&img, 3, 0, 0, CAP_ID_MSIX), None);
        assert_eq!(find_ext_capability(&img, 3, 0, 0, EXT_CAP_ID_AER), Some(0x100));
        assert_eq!(find_ext_capability(&img, 3, 0, 0, EXT_CAP_ID_REBAR), Some(0x200));
        assert_eq!(find_ext_capability(&img, 3, 0, 0, 0x0010), None);
    }

    #[test]
    fn a_looping_list_ends_the_walk() {
        let mut img = gpu();
        img.write32(3, 0, 0, 0xA0, 0x0180_5005); // MSI → back to PM
        assert_eq!(find_capability(&img, 3, 0, 0, CAP_ID_MSIX), None);
        img.write32(3, 0, 0, 0x200, 0x1001_0015); // ReBAR → AER
        assert_eq!(find_ext_capability(&img, 3, 0, 0, 0x0010), None);
    }

    #[test]
    fn a_conventional_function_has_no_extended_list() {
        let mut img = EcamImage::new();
        img.add_function(0, 2, 0, 0x1234, 0x1111, 0x0300_00);
        assert_eq!(find_ext_capability(&img, 0, 2, 0, EXT_CAP_ID_REBAR), None);
        assert_eq!(find_capability(&img, 0, 2, 0, CAP_ID_MSI), None);
    }

    #[test]
    fn msi_programs_one_vector_and_silences_intx() {
        let mut img = gpu();
        let shape = msi_enable(&mut img, 3, 0, 0, 0xFEE0_0000, 0x4041).unwrap();
        assert!(shape.is_64 && shape.maskable);
        assert_eq!(img.read32(3, 0, 0, 0xA4), 0xFEE0_0000);
        assert_eq!(img.read32(3, 0, 0, 0xA8), 0);
        assert_eq!(img.read32(3, 0, 0, 0xAC), 0x4041);
        assert_eq!(img.read32(3, 0, 0, 0xB0), 0, "vector 0 unmasked");
        let ctrl = img.read32(3, 0, 0, 0xA0) >> 16;
        assert_eq!(ctrl & 1, 1, "enabled");
        assert_eq!((ctrl >> 4) & 7, 0, "one message");
        assert_ne!(img.read32(3, 0, 0, REG_COMMAND) & COMMAND_INTX_DISABLE as u32, 0);
        msi_disable(&mut img, 3, 0, 0);
        assert_eq!((img.read32(3, 0, 0, 0xA0) >> 16) & 1, 0);
    }

    #[test]
    fn a_32_bit_msi_refuses_a_high_address() {
        let mut img = gpu();
        img.write32(3, 0, 0, 0xA0, 0x0000_0005); // 32-bit, not maskable
        assert!(msi_enable(&mut img, 3, 0, 0, 0x1_FEE0_0000, 1).is_none());
        let shape = msi_enable(&mut img, 3, 0, 0, 0xFEE0_0000, 0x21).unwrap();
        assert_eq!(shape.data_offset(), 0xA8);
        assert_eq!(img.read32(3, 0, 0, 0xA8), 0x21);
    }

    #[test]
    fn power_state_and_flr() {
        let mut img = gpu();
        assert_eq!(power_state(&img, 3, 0, 0), Some(PowerState::D3Hot));
        assert!(set_power_state(&mut img, 3, 0, 0, PowerState::D0));
        assert_eq!(power_state(&img, 3, 0, 0), Some(PowerState::D0));
        assert!(flr_capable(&img, 3, 0, 0));
        assert!(!transactions_pending(&img, 3, 0, 0));
        assert!(initiate_flr(&mut img, 3, 0, 0));
        assert_ne!(img.read32(3, 0, 0, 0x6C) & PCIE_DEVCTL_FLR, 0);
        // A function without FLR refuses.
        img.write32(3, 0, 0, 0x68, 0);
        assert!(!initiate_flr(&mut img, 3, 0, 0));
    }

    #[test]
    fn secondary_bus_reset_only_on_bridges() {
        let mut img = gpu();
        img.add_function(0, 1, 0, 0x1022, 0x1453, 0x0604_00);
        img.set_bridge(0, 1, 3, 3);
        assert!(secondary_bus_reset(&mut img, 0, 1, 0, true));
        assert_ne!(img.read32(0, 1, 0, REG_INTERRUPT) & BRIDGE_CTL_SBR, 0);
        assert!(secondary_bus_reset(&mut img, 0, 1, 0, false));
        assert_eq!(img.read32(0, 1, 0, REG_INTERRUPT) & BRIDGE_CTL_SBR, 0);
        assert!(!secondary_bus_reset(&mut img, 3, 0, 0, true), "an endpoint refuses");
    }

    #[test]
    fn rebar_reports_sizes() {
        let img = gpu();
        let mut out = [RebarEntry { bar: 0, supported: 0, current: 0 }; 6];
        assert_eq!(rebar_entries(&img, 3, 0, 0, &mut out), 1);
        assert_eq!(out[0].bar, 0);
        assert_eq!(out[0].current_bytes(), 256 << 20);
        assert_eq!(out[0].largest_bytes(), 16 << 30);
    }

    #[test]
    fn the_extended_space_is_bounded_by_the_window() {
        let mut img = gpu();
        // Offsets past the 4 KiB slice answer all-ones and drop writes.
        assert_eq!(img.read32(3, 0, 0, 0x1000), u32::MAX);
        img.write32(3, 0, 0, 0x1000, 0);
        assert_eq!(img.read32(3, 0, 1, 0), u32::MAX, "the neighbour untouched");
        command_enable(&mut img, 3, 0, 0, COMMAND_MEMORY);
    }
}
