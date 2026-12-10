//! The PCI half every ring NIC shares (e1000, rtl8168, and the
//! virtio card's bring-up): the boot tranche parsed into mapped
//! windows, the function's config window opened (MEMORY + BUS_MASTER),
//! the device registered and attached to its IOMMU domain, and one
//! interrupt vector wired — MSI-X entry 0, else plain MSI, else the
//! manifest's INTx line (real boards often bake no INTx route, so the
//! message forms come first).
//!
//! Plus the two seams the chip modules drive: [`Regs`] (the register
//! file — volatile on the target, an array in the host tests) and
//! [`DmaAddr`] (CPU pointer → device-visible address).

use alloc::vec::Vec;

use pci::access::ConfigWindow;

use crate::adapter::{Bars, ContigSys, ContigSlab};
use crate::dispatch::{Authority, IrqLine};
use crate::msix::{bar_phys, find_msix_table, MsixClaim, MsixSys};

// ---------------------------------------------------------------------------
// The chip seams
// ---------------------------------------------------------------------------

/// The register file. Offsets are bytes from the BAR's start.
pub trait Regs {
    fn r8(&self, off: usize) -> u8;
    fn r16(&self, off: usize) -> u16;
    fn r32(&self, off: usize) -> u32;
    fn w8(&mut self, off: usize, v: u8);
    fn w16(&mut self, off: usize, v: u16);
    fn w32(&mut self, off: usize, v: u32);
}

/// A mapped register window (volatile). **Target only** in practice;
/// the host tests use their own array.
pub struct MmioRegs {
    base: *mut u8,
    len: usize,
}

impl MmioRegs {
    /// # Safety
    /// `base..base+len` is a live device mapping for the driver's life.
    pub unsafe fn new(base: *mut u8, len: usize) -> Self {
        Self { base, len }
    }

    #[inline]
    fn at<T>(&self, off: usize) -> *mut T {
        assert!(off + core::mem::size_of::<T>() <= self.len, "register outside the BAR");
        // SAFETY: bounded by the window just above.
        unsafe { self.base.add(off) as *mut T }
    }
}

impl Regs for MmioRegs {
    fn r8(&self, off: usize) -> u8 {
        unsafe { core::ptr::read_volatile(self.at(off)) }
    }
    fn r16(&self, off: usize) -> u16 {
        unsafe { core::ptr::read_volatile(self.at(off)) }
    }
    fn r32(&self, off: usize) -> u32 {
        unsafe { core::ptr::read_volatile(self.at(off)) }
    }
    fn w8(&mut self, off: usize, v: u8) {
        unsafe { core::ptr::write_volatile(self.at(off), v) }
    }
    fn w16(&mut self, off: usize, v: u16) {
        unsafe { core::ptr::write_volatile(self.at(off), v) }
    }
    fn w32(&mut self, off: usize, v: u32) {
        unsafe { core::ptr::write_volatile(self.at(off), v) }
    }
}

/// CPU pointer → the address the device puts on the bus (the
/// kernel-issued IOVA). `None` = not DMA memory: the chip refuses.
pub trait DmaAddr {
    fn iova(&self, cpu: *const u8) -> Option<u64>;
}

impl<S: ContigSys> DmaAddr for &'static ContigSlab<S> {
    fn iova(&self, cpu: *const u8) -> Option<u64> {
        self.phys_of_cpu(cpu)
    }
}

/// A descriptor ring in DMA memory: `count` entries of `stride`
/// bytes. All accesses are volatile; the device writes it too.
#[derive(Clone, Copy)]
pub struct DescRing {
    pub cpu: *mut u8,
    pub iova: u64,
    pub count: usize,
    pub stride: usize,
}

impl DescRing {
    #[inline]
    pub fn r32(&self, i: usize, off: usize) -> u32 {
        debug_assert!(i < self.count && off + 4 <= self.stride);
        unsafe { core::ptr::read_volatile(self.cpu.add(i * self.stride + off) as *const u32) }
    }
    #[inline]
    pub fn w32(&self, i: usize, off: usize, v: u32) {
        debug_assert!(i < self.count && off + 4 <= self.stride);
        unsafe { core::ptr::write_volatile(self.cpu.add(i * self.stride + off) as *mut u32, v) }
    }
    #[inline]
    pub fn w64(&self, i: usize, off: usize, v: u64) {
        self.w32(i, off, v as u32);
        self.w32(i, off + 4, (v >> 32) as u32);
    }
    /// Zeroes every entry.
    pub fn clear(&self) {
        unsafe { core::ptr::write_bytes(self.cpu, 0, self.count * self.stride) }
    }
}

/// A bounded register poll: `true` once `done()` holds. Each probe is
/// one MMIO read (about a microsecond), so `spins` ≈ microseconds.
pub fn wait_for(spins: u32, mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..spins {
        if done() {
            return true;
        }
        core::hint::spin_loop();
    }
    done()
}

// ---------------------------------------------------------------------------
// Config space: the capability walk and the vector
// ---------------------------------------------------------------------------

const REG_COMMAND: u8 = 0x04;
const REG_CAP_PTR: u8 = 0x34;
const CAP_WALK_MAX: usize = 48;
const CAP_ID_MSI: u8 = 0x05;
const CAP_ID_MSIX: u8 = 0x11;
/// Command register bit 10: the function's INTx pin is silenced.
pub const COMMAND_INTX_DISABLE: u32 = 1 << 10;

/// The config offset of capability `id`, if the function lists it.
pub fn find_cap<W: ConfigWindow>(w: &W, bus: u8, dev: u8, func: u8, id: u8) -> Option<u8> {
    let status = w.read32(bus, dev, func, REG_COMMAND) >> 16;
    if status & (1 << 4) == 0 {
        return None; // no capability list
    }
    let mut off = (w.read32(bus, dev, func, REG_CAP_PTR) & 0xFC) as u8;
    for _ in 0..CAP_WALK_MAX {
        if off < 0x40 {
            return None;
        }
        let head = w.read32(bus, dev, func, off);
        if head == u32::MAX {
            return None;
        }
        if head as u8 == id {
            return Some(off);
        }
        off = ((head >> 8) & 0xFC) as u8;
    }
    None
}

/// Which message form the vector rides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorKind {
    MsiX,
    Msi,
}

/// Why no message vector was wired (the driver then keeps INTx).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorError {
    /// Neither MSI-X nor MSI is listed.
    NoCapability,
    /// The MSI-X table's BAR is not in the driver's mapped book.
    UnmappedTable,
    /// The kernel refused the claim (no IOMMU, the pool is dry).
    Kernel(u64),
}

/// Wires ONE vector for the whole function: MSI-X entry 0 when the
/// table is reachable, plain MSI otherwise. The INTx pin is disabled
/// once a message form is live (a level line nobody acks would
/// otherwise storm).
pub fn wire_vector<W: ConfigWindow, S: MsixSys>(
    w: &mut W,
    bus: u8,
    dev: u8,
    func: u8,
    bars: &Bars,
    sys: &mut S,
) -> Result<(MsixClaim, VectorKind), VectorError> {
    if let Some(cap) = find_cap(w, bus, dev, func, CAP_ID_MSIX) {
        if let Some(table) = find_msix_table(w, bus, dev, func) {
            let at = bar_phys(w, bus, dev, func, table.bar)
                .and_then(|p| p.checked_add(table.offset))
                .and_then(|p| bars.lookup(p, 16));
            if let Some(entry) = at {
                let claim = sys.alloc(u64::MAX).map_err(VectorError::Kernel)?;
                // SAFETY: the book's window covers entry 0's 16 bytes.
                unsafe {
                    let p = entry.as_ptr();
                    core::ptr::write_volatile(p.add(12) as *mut u32, 1); // masked
                    core::ptr::write_volatile(p as *mut u64, claim.addr);
                    core::ptr::write_volatile(p.add(8) as *mut u32, claim.data);
                    core::ptr::write_volatile(p.add(12) as *mut u32, 0); // unmasked
                }
                // Message control (the cap's upper half): enable (bit 15),
                // function mask off (bit 14).
                let head = w.read32(bus, dev, func, cap);
                w.write32(bus, dev, func, cap, (head | 1 << 31) & !(1 << 30));
                intx_off(w, bus, dev, func);
                return Ok((claim, VectorKind::MsiX));
            }
            // The table lives in a BAR we were not granted: try MSI.
            if find_cap(w, bus, dev, func, CAP_ID_MSI).is_none() {
                return Err(VectorError::UnmappedTable);
            }
        }
    }
    let Some(cap) = find_cap(w, bus, dev, func, CAP_ID_MSI) else {
        return Err(VectorError::NoCapability);
    };
    let claim = sys.alloc(u64::MAX).map_err(VectorError::Kernel)?;
    let head = w.read32(bus, dev, func, cap);
    let ctrl = head >> 16;
    let is64 = ctrl & (1 << 7) != 0;
    let maskable = ctrl & (1 << 8) != 0;
    // Disabled while the words land.
    w.write32(bus, dev, func, cap, head & !(1 << 16));
    w.write32(bus, dev, func, cap + 4, claim.addr as u32);
    let data_at = if is64 {
        w.write32(bus, dev, func, cap + 8, (claim.addr >> 32) as u32);
        cap + 12
    } else {
        cap + 8
    };
    w.write32(bus, dev, func, data_at, claim.data & 0xFFFF);
    if maskable {
        w.write32(bus, dev, func, data_at + 4, 0); // vector 0 unmasked
    }
    // Enable, one message (MME = 0).
    let head = w.read32(bus, dev, func, cap);
    w.write32(bus, dev, func, cap, (head & !(0x7 << 20)) | 1 << 16);
    intx_off(w, bus, dev, func);
    Ok((claim, VectorKind::Msi))
}

pub(crate) fn intx_off<W: ConfigWindow>(w: &mut W, bus: u8, dev: u8, func: u8) {
    let word = w.read32(bus, dev, func, REG_COMMAND);
    // The status half is RW1C: write it back as zeros.
    w.write32(bus, dev, func, REG_COMMAND, (word & 0xFFFF) | COMMAND_INTX_DISABLE);
}

// ---------------------------------------------------------------------------
// The target bring-up
// ---------------------------------------------------------------------------

/// Everything the tranche gave a PCI NIC driver, mapped and opened.
pub struct PciNic {
    pub window: pci::access::FunctionWindow,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    /// The mapped BAR frames, by physical span.
    pub bars: Bars,
    pub device_cap: u64,
    pub device_kind: nomad::cap::CapKind,
    pub pool: u64,
    pub auth: Authority,
}

/// One MMIO span the tranche conveyed: cap, physical base, pages.
struct Span {
    cap: u64,
    phys: u64,
    pages: u64,
}

impl PciNic {
    /// Parses the boot tranche at `arg0`, maps every MMIO span, opens
    /// the function (MEMORY + BUS_MASTER) and attaches its IOMMU
    /// domain. The error is the documented exit code: 1 — the
    /// birthright is incomplete, 2 — the config grant misses the
    /// function, 4 — a kernel effect refused. **Target only.**
    pub fn bring_up(arg0: u64) -> Result<Self, u64> {
        use nomad::tranche::{Tranche, ROLE_DEVICE, ROLE_DOORBELL, ROLE_IRQ, ROLE_MMIO, ROLE_POOL, ROLE_SELF_AS};
        if arg0 == 0 || arg0 & 0xFFF != 0 {
            return Err(1);
        }
        // SAFETY: the loader mapped the tranche page at `arg0`.
        let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
        let tranche = Tranche::parse(page).ok_or(1u64)?;
        let as_cap = tranche.first(ROLE_SELF_AS).ok_or(1u64)?.handle;
        let door = tranche.first(ROLE_DOORBELL).ok_or(1u64)?.handle;
        let pool = tranche.first(ROLE_POOL).ok_or(1u64)?.handle;
        let ecam = tranche.first(ROLE_MMIO).ok_or(1u64)?;
        let function_id = ecam.ecam_function_id();
        let bus_lo = ecam.ecam_bus_lo();
        let mut spans = Vec::new();
        for (i, e) in tranche.all(ROLE_MMIO).enumerate() {
            let pages = if i == 0 { e.ecam_pages() } else { e.span() };
            if pages == 0 {
                return Err(1);
            }
            spans.push(Span { cap: e.handle, phys: e.badge, pages });
        }
        let irqs: Vec<IrqLine> =
            tranche.all(ROLE_IRQ).map(|e| IrqLine { cap: e.handle, line: e.badge }).collect();

        let mut mapper = drv::mmio::Mapper::new(as_cap);
        let mut vas = Vec::with_capacity(spans.len());
        for s in &spans {
            vas.push(mapper.map(s.cap, s.pages)?.base());
        }

        let bus = (function_id >> 8) as u8;
        let device = ((function_id >> 3) & 31) as u8;
        let function = (function_id & 7) as u8;
        if bus < bus_lo || device >= 32 {
            return Err(1);
        }
        let span_bytes = spans[0].pages * drv::mmio::PAGE;
        let offset = if ecam.ecam_is_slice() {
            0
        } else {
            pci::EcamWindow::function_offset(bus - bus_lo, device, function)
        };
        if offset + devabi::ECAM_FUNCTION_LEN > span_bytes {
            return Err(2);
        }
        let mut window = pci::access::FunctionWindow::new(vas[0] + offset, bus, device, function);
        pci::bar::command_enable(
            &mut window,
            bus,
            device,
            function,
            pci::COMMAND_MEMORY | pci::COMMAND_BUS_MASTER,
        );

        let bars = Bars::new();
        for (s, va) in spans.iter().zip(&vas).skip(1) {
            // SAFETY: each span is added once.
            if !unsafe { bars.add(s.phys, s.pages * drv::mmio::PAGE, *va) } {
                return Err(4);
            }
        }

        let (device_cap, device_kind) = match tranche.first(ROLE_DEVICE) {
            Some(e) => (e.handle, nomad::cap::CapKind::Ref),
            None => match nomad::dma::device_register(
                nomad::cap::CapHandle(spans[0].cap as usize),
                nomad::cap::CapKind::Ref,
                nomad::dma::bdf(bus as u64, device as u64, function as u64),
            ) {
                nomad::SysResult::Ok(h) => (h as u64, nomad::cap::CapKind::Owned),
                nomad::SysResult::Err(_) => return Err(4),
            },
        };
        if let nomad::SysResult::Err(_) =
            nomad::dma::dma_attach_kind(nomad::cap::CapHandle(device_cap as usize), device_kind)
        {
            return Err(4);
        }
        Ok(Self {
            window,
            bus,
            device,
            function,
            bars,
            device_cap,
            device_kind,
            pool,
            auth: Authority { service_ep: door, as_cap, irqs },
        })
    }

    /// The mapped register window of memory BAR `index`, `len` bytes.
    pub fn bar_window(&self, index: u8, len: u64) -> Option<*mut u8> {
        let phys = bar_phys(&self.window, self.bus, self.device, self.function, index)?;
        self.bars.lookup(phys, len).map(|p| p.as_ptr())
    }

    /// The first mapped memory BAR whose span covers `len` bytes:
    /// `(index, pointer)`.
    pub fn first_bar(&self, len: u64) -> Option<(u8, *mut u8)> {
        (0..6u8).find_map(|i| self.bar_window(i, len).map(|p| (i, p)))
    }

    /// The device's vendor:device word (config dword 0).
    pub fn id(&self) -> (u16, u16) {
        let w = self.window.read32(self.bus, self.device, self.function, 0);
        (w as u16, (w >> 16) as u16)
    }

    /// One contiguous DMA run of `1 << order` pages at `va`, leaked
    /// for the driver's life (the run is permanent anyway).
    pub fn slab(&self, order: u64, va: u64) -> Result<&'static ContigSlab<crate::adapter::RealContigSys>, u64> {
        let sys = crate::adapter::RealContigSys::new(
            self.pool,
            self.auth.as_cap,
            self.device_cap,
            self.device_kind,
        );
        let slab = ContigSlab::new(sys, order, va).map_err(|_| 4u64)?;
        Ok(alloc::boxed::Box::leak(alloc::boxed::Box::new(slab)))
    }

    /// Wires one message vector (see [`wire_vector`]); `None` keeps
    /// the INTx lines.
    pub fn wire_vector(&mut self) -> Option<MsixClaim> {
        let mut sys = crate::msix::RealMsix::new(self.device_cap, self.device_kind);
        let (bus, dev, func) = (self.bus, self.device, self.function);
        wire_vector(&mut self.window, bus, dev, func, &self.bars, &mut sys).ok().map(|(c, _)| c)
    }
}

/// The log ring in 32-byte lines.
pub fn log(text: &str) {
    for chunk in text.as_bytes().chunks(32) {
        nomad::log::log(chunk);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    /// A 256-byte config space for one function.
    struct Cfg([u32; 64]);

    impl ConfigWindow for Cfg {
        fn read32(&self, _b: u8, _d: u8, _f: u8, off: u8) -> u32 {
            self.0[off as usize / 4]
        }
        fn write32(&mut self, _b: u8, _d: u8, _f: u8, off: u8, v: u32) {
            self.0[off as usize / 4] = v;
        }
    }

    struct Claims(u32);
    impl MsixSys for Claims {
        fn alloc(&mut self, _cpu: u64) -> Result<MsixClaim, u64> {
            self.0 += 1;
            Ok(MsixClaim { line: 40 + self.0 as u64, addr: 0x1_fee0_0000, data: 0xabcd_0041 })
        }
    }

    /// Status has a cap list; 0x50: PM (01) → 0x60: MSI (05), 64-bit,
    /// per-vector masking.
    fn msi_function() -> Cfg {
        let mut c = Cfg([0; 64]);
        c.0[1] = (1 << 4) << 16 | 0x0006;
        c.0[0x34 / 4] = 0x50;
        c.0[0x50 / 4] = 0x6001;
        c.0[0x60 / 4] = ((1 << 7 | 1 << 8 | 0x3 << 1) << 16) | 0x0005;
        c.0[0x70 / 4] = 0xFFFF_FFFF; // mask bits all set
        c
    }

    #[test]
    fn walk_finds_listed_caps_only() {
        let c = msi_function();
        assert_eq!(find_cap(&c, 0, 0, 0, CAP_ID_MSI), Some(0x60));
        assert_eq!(find_cap(&c, 0, 0, 0, 0x01), Some(0x50));
        assert_eq!(find_cap(&c, 0, 0, 0, CAP_ID_MSIX), None);
    }

    #[test]
    fn walk_survives_a_loop() {
        let mut c = msi_function();
        c.0[0x60 / 4] = 0x5005 & 0xFF00 | 0x07; // points back at 0x50
        assert_eq!(find_cap(&c, 0, 0, 0, CAP_ID_MSIX), None);
    }

    #[test]
    fn msi_gets_the_message_and_silences_intx() {
        let mut c = msi_function();
        let bars = Bars::new();
        let (claim, kind) = wire_vector(&mut c, 0, 0, 0, &bars, &mut Claims(0)).unwrap();
        assert_eq!(kind, VectorKind::Msi);
        assert_eq!(claim.line, 41);
        assert_eq!(c.0[0x64 / 4], 0xfee0_0000);
        assert_eq!(c.0[0x68 / 4], 1);
        assert_eq!(c.0[0x6C / 4], 0x0041);
        assert_eq!(c.0[0x70 / 4], 0, "vector 0 unmasked");
        let ctrl = c.0[0x60 / 4] >> 16;
        assert_eq!(ctrl & 1, 1, "enabled");
        assert_eq!(ctrl >> 4 & 7, 0, "one message");
        assert_ne!(c.0[1] & COMMAND_INTX_DISABLE, 0);
        assert_eq!(c.0[1] & 0x6, 0x6, "memory and bus master kept");
    }

    #[test]
    fn no_capability_keeps_intx() {
        let mut c = Cfg([0; 64]);
        let bars = Bars::new();
        assert_eq!(
            wire_vector(&mut c, 0, 0, 0, &bars, &mut Claims(0)).unwrap_err(),
            VectorError::NoCapability
        );
        assert_eq!(c.0[1] & COMMAND_INTX_DISABLE, 0);
    }

    #[test]
    fn msix_entry_zero_lands_in_the_mapped_table() {
        let mut c = Cfg([0; 64]);
        c.0[1] = (1 << 4) << 16;
        c.0[0x34 / 4] = 0x40;
        c.0[0x40 / 4] = (3 << 16) | 0x0011; // 4 entries
        c.0[0x44 / 4] = 0x2000; // BIR 0, offset 0x2000
        c.0[0x10 / 4] = 0xfebc_0000; // BAR0, 32-bit memory
        let mut bar = std::vec![0u8; 0x4000];
        let bars = Bars::new();
        unsafe { bars.add(0xfebc_0000, 0x4000, bar.as_mut_ptr() as u64) };
        let (_, kind) = wire_vector(&mut c, 0, 0, 0, &bars, &mut Claims(0)).unwrap();
        assert_eq!(kind, VectorKind::MsiX);
        let e = &bar[0x2000..0x2010];
        assert_eq!(u64::from_le_bytes(e[0..8].try_into().unwrap()), 0x1_fee0_0000);
        assert_eq!(u32::from_le_bytes(e[8..12].try_into().unwrap()), 0xabcd_0041);
        assert_eq!(u32::from_le_bytes(e[12..16].try_into().unwrap()), 0);
        assert_eq!(c.0[0x40 / 4] >> 30, 0b10, "enabled, not function-masked");
    }
}
