//! The configuration-space windows — the two real shapes and the
//! host-test fake.
//!
//! * [`ConfigWindow`] — the seam every config reader speaks: dword
//!   reads and writes, addressed by the full (bus, device, function,
//!   register_offset) quadruple. SRV.Dev's BAR pass drives it over the
//!   whole ECAM mapping; the drivers drive it over their own slice.
//! * [`EcamWindow`] (implemented in the crate root, where the walk
//!   lives) — the whole mapped grant: volatile dwords at the ECAM
//!   layout's addresses.
//! * [`FunctionWindow`] — one function's own 4 KiB slice, the grant
//!   the spawner mints a driver (the v2 birthright's config window).
//!   The slice *is* the function's configuration space: register
//!   `0x00` sits at the slice's base, and the (bus, device, function)
//!   triple is the grant's identity — every foreign triple answers
//!   the architectural no-device word `0xFFFF_FFFF` and every foreign
//!   write is a no-op (fail-closed to the grant's boundary: the
//!   virtio transport's `ConfigurationAccess` can ask for any device
//!   it likes, the grant answers for exactly one).
//! * [`EcamImage`] — the host-test fake: a flat, all-ones-filled ECAM
//!   image in memory with scripted functions baked in and scripted
//!   BARs that answer the size probe the way real hardware does (the
//!   address bits above the size are writable; the size and flag bits
//!   are hardwired and never stick). It *is* an [`crate::EcamWindow`]
//!   over its own backing, so `enumerate(&image)` walks it.

#[cfg(feature = "alloc")]
use alloc::collections::BTreeMap;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
#[cfg(feature = "alloc")]
use core::ops::Deref;

#[cfg(feature = "alloc")]
use crate::EcamWindow;

// ---------------------------------------------------------------------------
// The standard config-space registers (PCI 3.0 §6.1) — byte offsets
// into a function's 256-byte header, dword-granular
// ---------------------------------------------------------------------------

/// `0x00` — the identification dword: vendor id in the low half,
/// device id in the high half. An open slot reads `0xFFFF` in the
/// vendor half — the walk's no-device witness.
pub const REG_VENDOR_ID: u16 = 0x00;
/// `0x04` — the command dword: command register in the low half
/// ([`crate::COMMAND_IO`] and friends), status register in the high
/// half (write-1-to-clear on real hardware — a read-modify-write must
/// carry it back verbatim).
pub const REG_COMMAND: u16 = 0x04;
/// `0x08` — the class dword: the 24-bit class:subclass:prog-if triple
/// in bits 31:8, the revision id in bits 7:0.
pub const REG_CLASS_REVISION: u16 = 0x08;
/// `0x0C` — the layout dword: BIST in bits 31:24, the header type in
/// bits 23:16 (bit 7 of the byte = multi-function, valid in function
/// 0's header only), latency timer in bits 15:8, cache line size in
/// bits 7:0.
pub const REG_HEADER_LAYOUT: u16 = 0x0C;
/// `0x10` — BAR0, the first of the six address registers (`0x10` ..
/// `0x27`, a dword each; see [`crate::bar`]).
pub const REG_BAR0: u16 = 0x10;
/// `0x18` — type-1 (bridge) headers only: the bus numbers dword —
/// primary in bits 7:0, secondary in bits 15:8, subordinate in bits
/// 23:16.
pub const REG_BRIDGE_BUS_NUMBERS: u16 = 0x18;
/// `0x34` — the capabilities pointer: the head of the linked list the
/// virtio caps walk (and the MSI-X wiring) follows, dword-granular
/// (`ptr & !0x3`), `0x00` = the list's end.
pub const REG_CAP_PTR: u16 = 0x34;
/// `0x30` — type-0 headers only: the Expansion ROM base address
/// register (PCI 3.0 §6.2.5.2) — address bits 31:11, the ROM decoder
/// enable in bit 0. The VBIOS of a discrete GPU lives behind it.
pub const REG_EXPANSION_ROM: u16 = 0x30;
/// `0x3C` — interrupt line (bits 7:0) and pin (bits 15:8).
pub const REG_INTERRUPT: u16 = 0x3C;
/// The first byte past the conventional 256-byte header: PCIe
/// extended capabilities live in `0x100 .. 0x1000` (PCIe §7.6).
pub const EXTENDED_CONFIG_BASE: u16 = 0x100;
/// The size of one function's configuration space (PCIe: 4 KiB). A
/// register offset at or beyond it addresses another function's slice
/// — every window refuses it (reads all-ones, drops writes).
pub const CONFIG_SPACE_SIZE: u16 = 0x1000;

/// Whether `register_offset` names a dword inside one function's
/// 4 KiB space — the bound every window enforces before it touches
/// memory (a `u16` offset could otherwise walk into the neighbour's
/// slice).
pub const fn in_config_space(register_offset: u16) -> bool {
    register_offset <= CONFIG_SPACE_SIZE - 4
}

// ---------------------------------------------------------------------------
// The seam
// ---------------------------------------------------------------------------

/// A readable, writable window onto PCI configuration space — dword
/// granular, addressed by the full (bus, device, function) triple and
/// a register's byte offset.
///
/// The receiver split is the userspace's own: reads are shared (`&self`
/// — the MSI-X caps walk holds a plain borrow), writes are exclusive
/// (`&mut self` — the BAR size probe and the command gate mutate).
pub trait ConfigWindow {
    /// Reads the `register_offset` dword of function
    /// `(bus, device, function)`'s configuration space.
    fn read32(&self, bus: u8, device: u8, function: u8, register_offset: u16) -> u32;

    /// Writes the `register_offset` dword of function
    /// `(bus, device, function)`'s configuration space.
    fn write32(&mut self, bus: u8, device: u8, function: u8, register_offset: u16, value: u32);
}

// ---------------------------------------------------------------------------
// The per-function slice
// ---------------------------------------------------------------------------

/// One function's own 4 KiB configuration-space slice — the grant the
/// spawner mints a driver (the v2 birthright's config window), mapped
/// at the driver's own window VA.
///
/// The slice is already slot-addressed: the ECAM's
/// `bus << 20 | device << 15 | function << 12` math happened when the
/// grant was cut, so register `0x00` sits at `base`. The
/// `(bus, device, function)` triple the constructor takes is the
/// grant's identity, not addressing: it is what makes the window
/// **fail-closed** — a foreign triple (the virtio transport asking
/// after some other device, say) answers the architectural no-device
/// word and its writes are dropped, exactly as a 4 KiB grant should.
///
/// `Copy` by design (a plain register base — the transport's
/// `ConfigurationAccess::unsafe_clone` relies on it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FunctionWindow {
    /// The base of the mapped 4 KiB slice.
    pub base: u64,
    /// The function the grant names — the fail-closed identity.
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl FunctionWindow {
    /// The window over the function's own slice.
    pub const fn new(base: u64, bus: u8, device: u8, function: u8) -> Self {
        Self { base, bus, device, function }
    }

    /// The address of `register_offset`'s dword — the slice's own base
    /// plus the offset (the standard 256-byte header lives at the
    /// slice's start).
    pub const fn address(&self, register_offset: u16) -> u64 {
        self.base + register_offset as u64
    }

    /// Whether the triple names this window's own function (the
    /// fail-closed check).
    pub const fn owns(&self, bus: u8, device: u8, function: u8) -> bool {
        bus == self.bus && device == self.device && function == self.function
    }
}

impl ConfigWindow for FunctionWindow {
    fn read32(&self, bus: u8, device: u8, function: u8, register_offset: u16) -> u32 {
        if !self.owns(bus, device, function) || !in_config_space(register_offset) {
            // The grant is this function's own slice: a foreign triple
            // (or an offset past the 4 KiB slice) answers the
            // architectural no-device word.
            return u32::MAX;
        }
        // SAFETY: the caller — the composition root that mapped the
        // grant — guarantees the mapping covers [base, base + 4 KiB);
        // `in_config_space` kept the offset inside it.
        unsafe { core::ptr::read_volatile(self.address(register_offset) as *const u32) }
    }

    fn write32(&mut self, bus: u8, device: u8, function: u8, register_offset: u16, value: u32) {
        if !self.owns(bus, device, function) || !in_config_space(register_offset) {
            return; // not the window's grant to spend
        }
        // SAFETY: see `read32`.
        unsafe {
            core::ptr::write_volatile(self.address(register_offset) as *mut u32, value)
        }
    }
}

// ---------------------------------------------------------------------------
// The host-test image
// ---------------------------------------------------------------------------

/// The host-test ECAM window: a flat image in memory — open slots read
/// all-ones, scripted functions carry their identity words, scripted
/// BARs answer the size probe the way silicon does.
///
/// The scripting surface is the tests' vocabulary:
///
/// * [`add_function`](EcamImage::add_function) bakes a function's
///   identity (type-0 endpoint, revision 0, single-function — a
///   function beyond 0 sets function 0's multi-function bit, which is
///   where the spec puts it);
/// * [`set_bridge`](EcamImage::set_bridge) turns a scripted function
///   into a type-1 bridge and names the buses behind it;
/// * [`set_bar`](EcamImage::set_bar) bakes an assigned BAR — value and
///   the writable address bits implied by the size (the probe
///   emulation's whole trick: writing `0xFFFF_FFFF` sticks only in the
///   bits above the size, the flag nibble is hardwired).
///
/// The image derefs to the [`EcamWindow`] over its own backing —
/// `enumerate(&image)` walks it exactly as the real mapped grant is
/// walked. Reads outside the covered buses answer all-ones (an open
/// slot), never panic.
#[cfg(feature = "alloc")]
pub struct EcamImage {
    /// The flat image: `bus_range + 1` MiB, holes filled with `0xFF`.
    image: Vec<u8>,
    /// The window view over `image` (the Deref target). `base` is
    /// `image`'s data pointer — rebuilt at every resize, the only
    /// place the Vec's allocation can move (the buffer itself never
    /// moves otherwise: a moved image keeps its heap).
    window: EcamWindow,
    /// The writable address bits per scripted BAR register, keyed by
    /// (bus, device, function, register offset). Writes to a scripted
    /// BAR stick only in these bits — the hardwired size and flag
    /// bits never do.
    bar_writable: BTreeMap<(u8, u8, u8, u16), u32>,
}

#[cfg(feature = "alloc")]
impl EcamImage {
    /// An empty world: bus 0, every slot open.
    pub fn new() -> Self {
        let image = alloc::vec![0xFF; 1 << 20];
        let window = EcamWindow { base: image.as_ptr() as u64, bus_range: 0 };
        Self { image, window, bar_writable: BTreeMap::new() }
    }

    /// Grows the image to cover `bus` (extending with open slots).
    fn ensure_bus(&mut self, bus: u8) {
        if bus > self.window.bus_range {
            self.image.resize((bus as usize + 1) << 20, 0xFF);
            // The Vec may have moved: the window view over it is
            // rebuilt in the same breath — a stale base must never
            // survive the resize.
            self.window =
                EcamWindow { base: self.image.as_ptr() as u64, bus_range: bus };
        }
    }

    /// The byte offset of the `register_offset` dword of function
    /// `(bus, device, function)` — `None` outside the covered buses
    /// (an open slot).
    fn backing_offset(
        &self,
        bus: u8,
        device: u8,
        function: u8,
        register_offset: u16,
    ) -> Option<usize> {
        if !in_config_space(register_offset) {
            return None; // past the function's own 4 KiB
        }
        let at = (bus as usize) << 20
            | (device as usize) << 15
            | (function as usize) << 12
            | register_offset as usize;
        (at + 4 <= self.image.len()).then_some(at)
    }

    /// The offset of a *scripted* function's space — the fixture's
    /// loud refusal when a script names a function it never added.
    fn scripted_offset(&self, bus: u8, device: u8, function: u8) -> usize {
        let at = self.backing_offset(bus, device, function, 0).expect(
            "the image covers the bus (add_function grew it)",
        );
        let vendor = u32::from_le_bytes(
            self.image[at..at + 4].try_into().unwrap(),
        ) & 0xFFFF;
        assert!(
            vendor != 0xFFFF,
            "the fixture refuses to script an open slot: add_function first"
        );
        at
    }

    fn load32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.image[at..at + 4].try_into().unwrap())
    }

    fn put32(&mut self, at: usize, word: u32) {
        self.image[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }

    /// Bakes a function: identity words at `0x00`, class triple and
    /// revision at `0x08` (revision 0), a type-0 single-function
    /// endpoint's zeroed header.
    ///
    /// A function beyond 0 means a multi-function device: function 0's
    /// header gets the multi-function bit (bit 7 of the type byte) —
    /// without it the walk never looks at the higher functions.
    /// Function 0 must be scripted first.
    pub fn add_function(
        &mut self,
        bus: u8,
        device: u8,
        function: u8,
        vendor: u16,
        device_id: u16,
        class_code: u32,
    ) {
        self.ensure_bus(bus);
        let at = self.backing_offset(bus, device, function, 0)
            .expect("the image covers the function");
        // A present function reads 0 for unimplemented registers —
        // the hole's all-ones must go.
        self.image[at..at + 256].fill(0);
        self.put32(
            at + REG_VENDOR_ID as usize,
            ((device_id as u32) << 16) | vendor as u32,
        );
        self.put32(
            at + REG_CLASS_REVISION as usize,
            (class_code & 0x00FF_FFFF) << 8, // revision 0
        );
        if function != 0 {
            // The MF bit lives in function 0's header (and the fixture
            // is loud about a script that forgot function 0).
            let f0 = self.scripted_offset(bus, device, 0);
            let layout = self.load32(f0 + REG_HEADER_LAYOUT as usize);
            self.put32(f0 + REG_HEADER_LAYOUT as usize, layout | 0x0080_0000);
        }
    }

    /// Turns a scripted function into a type-1 (PCI-PCI bridge) header
    /// and names the buses behind it: primary = the bridge's own bus,
    /// `secondary`/`subordinate` the span it fronts for. The image
    /// grows to cover the named buses (the world the script describes).
    pub fn set_bridge(&mut self, bus: u8, device: u8, secondary: u8, subordinate: u8) {
        let at = self.scripted_offset(bus, device, 0);
        // Type 1 in the layout dword's type byte (bits 23:16).
        let layout = self.load32(at + REG_HEADER_LAYOUT as usize);
        self.put32(
            at + REG_HEADER_LAYOUT as usize,
            (layout & !0x007F_0000) | (1 << 16),
        );
        // The bus trio at 0x18: primary, secondary, subordinate.
        self.put32(
            at + REG_BRIDGE_BUS_NUMBERS as usize,
            (bus as u32) | ((secondary as u32) << 8) | ((subordinate as u32) << 16),
        );
        self.ensure_bus(secondary);
        self.ensure_bus(subordinate);
    }

    /// Bakes the status register (the high half of `0x04`) — the
    /// fixture's way to latch errors or advertise a capability list;
    /// `write32` treats the half as hardware does (read-only, RW1C).
    pub fn set_status(&mut self, bus: u8, device: u8, function: u8, status: u16) {
        let at = self.scripted_offset(bus, device, function) + REG_COMMAND as usize;
        let word = self.load32(at);
        self.put32(at, ((status as u32) << 16) | (word & 0xFFFF));
    }

    /// Bakes an assigned BAR: `index` (`0..=5`) decodes to the
    /// register at `0x10 + 4 * index`, holding `base` with the flag
    /// nibble OR'ed in.
    ///
    /// `flags` is the register's own low nibble, verbatim: `0x0` = a
    /// 32-bit memory BAR, `0x1` = an I/O BAR, `0x4` = a 64-bit memory
    /// BAR (the pair's low half — the high half takes the next
    /// register and the next index), `0x8` = prefetchable.
    ///
    /// `size` is the span in bytes, a power of two. The emulation is
    /// the hardware's own: only the address bits at or above the size
    /// are writable — the BAR probe's write of all-ones sticks there
    /// and nowhere else, and the restore write puts the assigned value
    /// back bit-exact.
    pub fn set_bar(
        &mut self,
        bus: u8,
        device: u8,
        function: u8,
        index: u8,
        base: u64,
        flags: u32,
        size: u64,
    ) {
        assert!(index < 6, "six BAR registers, 0..=5");
        assert!(
            size.is_power_of_two() && size >= 4,
            "a BAR size is a power-of-two byte count"
        );
        let at = self.scripted_offset(bus, device, function);
        let reg = REG_BAR0 + index as u16 * 4;
        let io = flags & 0x1 != 0;
        // The register value: the flag-stripped base with the flag
        // nibble OR'ed back in.
        let value = ((base as u32) & !0xF) | (flags & 0xF);
        // The writable address bits: everything at or above the size,
        // minus the hardwired low bits (the I/O indicator pair for
        // port BARs, the whole flag nibble for memory).
        let writable = (!(size - 1) as u32) & if io { !0x3 } else { !0xF };
        self.put32(at + reg as usize, value);
        self.bar_writable.insert((bus, device, function, reg), writable);
        if !io && (flags & 0x6) == 0x4 {
            // A 64-bit BAR: the next register is the high half — fully
            // writable up to the size's own bits (a 64-bit BAR's upper
            // half is address space even when the size is small).
            let writable_hi = (!((size - 1) >> 32)) as u32;
            self.put32(at + (reg + 4) as usize, (base >> 32) as u32);
            self.bar_writable.insert((bus, device, function, reg + 4), writable_hi);
        }
    }
}

#[cfg(feature = "alloc")]
impl Default for EcamImage {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "alloc")]
impl Deref for EcamImage {
    type Target = EcamWindow;

    /// The image *is* a window over its own flat backing — the walk
    /// (`crate::enumerate`) sees the scripted world through this view,
    /// exactly as it sees the real mapped grant.
    fn deref(&self) -> &EcamWindow {
        &self.window
    }
}

#[cfg(feature = "alloc")]
impl ConfigWindow for EcamImage {
    fn read32(&self, bus: u8, device: u8, function: u8, register_offset: u16) -> u32 {
        match self.backing_offset(bus, device, function, register_offset) {
            // Beyond the covered buses the image answers the way an
            // open ECAM slot does: all ones.
            None => u32::MAX,
            Some(at) => self.load32(at),
        }
    }

    fn write32(&mut self, bus: u8, device: u8, function: u8, register_offset: u16, value: u32) {
        let Some(at) = self.backing_offset(bus, device, function, register_offset) else {
            return; // an open slot keeps no words
        };
        if register_offset == REG_COMMAND {
            // The status half behaves like silicon: read-only, except
            // the RW1C error bits a written one clears. (A fixture that
            // stored the word verbatim would hide a driver that wipes
            // latched errors — or its own capability-list bit.)
            let old = self.load32(at);
            let clear = (value >> 16) & crate::bar::STATUS_RW1C_ERRORS as u32;
            let status = (old >> 16) & !clear;
            self.put32(at, (status << 16) | (value & 0xFFFF));
            return;
        }
        match self.bar_writable.get(&(bus, device, function, register_offset)) {
            // A scripted BAR: only the writable address bits stick —
            // the hardwired size and flag bits never do. This is the
            // probe emulation (and the restore's bit-exactness).
            Some(&writable) => {
                let old = self.load32(at);
                self.put32(at, (old & !writable) | (value & writable));
            }
            None => self.put32(at, value),
        }
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    extern crate std;

    use super::*;
    use crate::enumerate;

    #[test]
    fn the_function_window_addresses_its_own_slice() {
        // The 4 KiB grant mapped at a driver's window VA — the shape
        // `Mapper::map` hands the composition roots. (The binding stays
        // immutable: the window mutates through its own volatile
        // pointer, the binding only names the memory.)
        let slice = std::vec![0u8; 4096];
        let base = slice.as_ptr() as u64;
        let mut fw = FunctionWindow::new(base, 1, 2, 3);
        fw.write32(1, 2, 3, 0x40, 0xDEAD_BEEF);
        // The dword lands at the slice's own 0x40 — the ECAM slot math
        // already happened when the grant was cut (it would name an
        // address megabytes away, far outside the 4 KiB mapping).
        assert_eq!(&slice[0x40..0x44], &0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(fw.read32(1, 2, 3, 0x40), 0xDEAD_BEEF);
        assert_eq!(fw.address(0x40), base + 0x40);
    }

    #[test]
    fn the_function_window_is_fail_closed() {
        let slice = std::vec![0u8; 4096];
        let base = slice.as_ptr() as u64;
        let mut fw = FunctionWindow::new(base, 1, 2, 3);
        // Every foreign triple answers the architectural no-device
        // word — a 4 KiB grant is not a window onto the bus.
        assert_eq!(fw.read32(1, 2, 4, 0x40), u32::MAX, "a sibling function");
        assert_eq!(fw.read32(0, 0, 0, 0x40), u32::MAX, "another device");
        // And a foreign write is a no-op: the grant is not the
        // window's to spend.
        fw.write32(1, 2, 4, 0x40, 0x1234_5678);
        assert_eq!(&slice[0x40..0x44], &[0, 0, 0, 0]);
    }

    #[test]
    fn the_image_answers_beyond_its_buses_with_all_ones() {
        let img = EcamImage::new();
        assert_eq!(img.read32(0, 9, 0, REG_VENDOR_ID), 0xFFFF_FFFF, "an open slot");
        assert_eq!(
            img.read32(7, 0, 0, REG_VENDOR_ID),
            0xFFFF_FFFF,
            "a bus the window never covered"
        );
    }

    #[test]
    fn set_bridge_bakes_the_type1_header() {
        let mut img = EcamImage::new();
        img.add_function(0, 1, 0, 0x1B36, 0x0008, 0x0604_00);
        img.set_bridge(0, 1, 1, 1);
        assert_eq!((img.read32(0, 1, 0, REG_HEADER_LAYOUT) >> 16) & 0xFF, 1, "type 1");
        assert_eq!(
            img.read32(0, 1, 0, REG_BRIDGE_BUS_NUMBERS),
            0x0001_0100,
            "primary 0, secondary 1, subordinate 1"
        );
        // And the image is a window: the walk sees the bridge.
        assert_eq!(enumerate(&img).len(), 1);
    }
}
