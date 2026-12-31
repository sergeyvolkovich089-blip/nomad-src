//! The MSI-X tranche — virtio modern's message-signaled vectors
//! (docs/drivers.md §6): the level-triggered GSI line is the shared,
//! slow path; a virtio-net card that grew MSI-X wings gets two
//! dedicated vectors — the RX and TX queues' own — with no shared
//! line, no EOI round trip, and an edge per queue instead of a drain
//! of everything.
//!
//! The **nomad contract (kernel step 25 — the audit's finding: the
//! old "MSI-X kernel gap" is CLOSED)**: `MSI_ALLOC(device, cpu)`
//! allocates the vector — the line (its own `IRQKObj` cap, owned in
//! the driver's table) plus the **message** (`msi_address`,
//! `msi_data`) for the driver to write into the device's own MSI-X
//! table (the kernel's step-25 contract: the entry is created masked
//! — the driver writes the message, then unmasks). The wiring the
//! driver owns:
//!
//! 1. **The vector claims** — `MSI_ALLOC` per queue (entry 0 = the RX
//!    queue's vector, entry 1 = the TX queue's). The line cap lands
//!    in the driver's own cap table (owned; the handle rides the
//!    IRQKObj type's own index space — `OBJID 0` — and is discovered
//!    by a `CAP_INFO` probe of that space, the same discipline the
//!    kernel's own step-25 test uses); it is the demux-worker round's
//!    `IRQ_BIND` lever, held on the kit's books for that round.
//! 2. **The device's MSI-X table** — the message the kernel answered
//!    is written into the entry (16 bytes: the address, the data,
//!    the control word — bit 0 masked), then the entry is unmasked.
//!    The table lives in a BAR (the MSI-X capability's own BIR and
//!    offset — a walk of the config space, fail-closed).
//! 3. **The virtio vector fields** — the common config's
//!    `msix_config` (the config-change vector: none — `NO_VECTOR`)
//!    and per-queue `queue_msix_vector` (the entry indices), written
//!    through the driver's own mapped BAR (the vector fields are
//!    `pub(crate)` in the crates.io core — the wiring is ours by
//!    right: the transport walked the caps, the driver writes the
//!    two u16 fields the spec assigns it).
//!
//! Every step is fail-closed and **degrades, never dies**: a card
//! without the common cfg, an unmapped BAR, a kernel that refuses a
//! vector — the manifest's GSI line stays bound (the ISR tranche's
//! honest path), and the vectors answer to whoever can arm them.

use core::ptr::NonNull;

use devabi::DRIVER_MSIX_BRAND;
use pci::access::ConfigWindow;

/// The PCI vendor-capability id (the free-form extension slot).
const CAP_ID_VENDOR: u8 = 0x09;
/// The virtio capability list's head (the status register's promise).
const REG_CAP_PTR: u16 = 0x34;
/// `VIRTIO_PCI_CAP_COMMON_CFG` — the modern common configuration.
const VIRTIO_CFG_COMMON: u8 = 1;
/// The walk's bound (the config space's own — a lying pointer loop
/// dies here, the same rule the pci crate's walker keeps).
const CAP_WALK_MAX: usize = 48;
/// The first standard BAR register.
const REG_BAR0: u16 = 0x10;

/// The common config's field offsets — virtio 1.1 §4.1.4.3, the
/// layout table (the same `repr(C)` the crate's own `CommonCfg` is:
/// `pub(crate)`, unreachable here, so the table is cited, not
/// imported). The u16 words the wiring touches:
///
/// ```text
/// 0x10  u16  msix_config        (the config-change vector)
/// 0x12  u16  num_queues
/// 0x14  u8   device_status   \  the NO_VECTOR (0xFFFF) u16 once
/// 0x15  u8   config_generation  landed here — 0xFF in both bytes
/// 0x16  u16  queue_select
/// 0x18  u16  queue_size
/// 0x1A  u16  queue_msix_vector
/// 0x1C  u16  queue_enable
/// 0x1E  u16  queue_notify_off    (device-owned, R — writes ignored)
/// ```
///
/// The wire once held all three +4 (20/26/30): the "no config
/// vector" 0xFFFF painted `device_status` 0xFF (FAILED and
/// DEVICE_NEEDS_RESET set — per spec the driver disavowed the device;
/// QEMU happens to keep DRIVER_OK set and survives), and the
/// "queue_select/queue_msix_vector" pair landed on
/// `queue_msix_vector`/`queue_notify_off` of the *selected* queue —
/// which at wire time is the **RX** queue (`bring_rx`'s last notify
/// leaves the selector on 0): the RX queue rode entry 1 (the TX
/// vector — the wake still fired, the run loop is entry-blind) and
/// the TX queue was never assigned at all (`NO_VECTOR`: QEMU's
/// `virtio_pci_notify` skips `msix_notify` for it — every
/// TX-completion interrupt silently dropped).
const OFF_MSIX_CONFIG: u64 = 16; // u16 — the config-change vector
const OFF_QUEUE_SELECT: u64 = 22; // u16 — the queue word selector
const OFF_QUEUE_MSIX: u64 = 26; // u16 — the selected queue's vector

/// The virtio spec's "no vector" — the config-change interrupts stay
/// off (the driver has no config branch; a link change is the
/// supervisor's world).
const NO_VECTOR: u16 = 0xFFFF;

/// One claimed vector: the line cap (the demux round's bind lever)
/// and the message the device's own table entry must carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixClaim {
    /// The line's `IRQKObj` handle (owned in the driver's table —
    /// `IRQ_BIND`'s and `IRQ_ACK`'s lever, the demux-worker round's).
    pub line: u64,
    /// The message address (the device table entry's first word).
    pub addr: u64,
    /// The message data (the entry's second word).
    pub data: u32,
}

/// The kernel seam: the vector claim (the real adapter over the
/// nomad `MSI_ALLOC` — and the recording fake: the dialogue is the
/// test).
pub trait MsixSys {
    /// `MSI_ALLOC(device, cpu)` → the claim (the line + the message).
    fn alloc(&mut self, cpu: u64) -> Result<MsixClaim, u64>;
}

/// The MSI-X capability's id (the config-space walk's target).
const CAP_ID_MSIX: u8 = 0x11;
/// The MSI-X capability's message control: the upper half of the
/// cap's first dword (PCI 3.0 §6.8.2). Read as that dword, shifted.
const REG_MSIX_CTRL: u16 = 0;
/// The MSI-X capability's table word (its +4): bits 2:0 = the BIR,
/// bits 31:3 = the table's offset in the BAR. (+8 is the PBA's word;
/// this module once read the table from there and wrote the vectors
/// into the pending-bit array.)
const REG_MSIX_TABLE: u16 = 4;
/// One MSI-X table entry's byte size (address, data, control).
const MSIX_ENTRY_BYTES: u64 = 16;
/// The entry's control word bit 0 — the masked bit (the kernel's
/// step-25 contract: the entry is created masked; the driver unmasks).
const MSIX_VEC_MASKED: u32 = 1;

/// The MSI-X table's placement: the capability's own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixTable {
    /// The BAR the table lives in (the BIR).
    pub bar: u8,
    /// The table's byte offset in the BAR.
    pub offset: u64,
    /// How many entries the device's table holds (the control word's
    /// size field + 1).
    pub entries: u64,
}

/// Walks the vendor-capability chain for the MSI-X capability (the
/// same bounded, fail-closed walk [`find_common_cfg`] keeps).
pub fn find_msix_table<W: ConfigWindow>(
    window: &W,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<MsixTable> {
    let mut offset = (window.read32(bus, device, function, REG_CAP_PTR) & 0xFC) as u16;
    for _ in 0..CAP_WALK_MAX {
        if offset < 0x40 || offset > 0xFC {
            return None;
        }
        let head = window.read32(bus, device, function, offset);
        if head == u32::MAX {
            return None;
        }
        if (head & 0xFF) as u8 == CAP_ID_MSIX {
            let ctrl = window.read32(bus, device, function, offset + REG_MSIX_CTRL) >> 16;
            let table = window.read32(bus, device, function, offset + REG_MSIX_TABLE);
            let bir = (table & 0x7) as u8;
            if bir >= 6 {
                return None; // a lying BIR — fail-closed
            }
            return Some(MsixTable {
                bar: bir,
                offset: (table & !0x7) as u64,
                entries: ((ctrl & 0x7FF) + 1) as u64,
            });
        }
        offset = ((head >> 8) & 0xFC) as u16;
        if offset == 0 {
            return None;
        }
    }
    None
}

/// The common configuration's placement: the virtio vendor capability
/// (`cfg_type 1`) names the BAR and the offset the structure lives at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommonCfg {
    pub bar: u8,
    pub offset: u64,
}

/// Why the wiring refused — every arm degrades to the manifest's GSI
/// line, the caller decides what the refusal means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// No vendor-capability chain, or no common cfg in it.
    NoCommonCfg,
    /// The cap names an I/O BAR — the modern common cfg is MMIO, a
    /// lying cap refuses (fail-closed, never probed).
    IoBar,
    /// The BAR the cap names is not in the driver's mapped book (the
    /// grant boundary — the register file is not ours to touch).
    UnmappedBar,
    /// No MSI-X capability in the chain, or a table too small for one
    /// vector per queue (fail-closed, never probed).
    NoMsixTable,
    /// The kernel refused a vector claim.
    Kernel(u64),
}

/// Walks the vendor-capability chain for the common configuration
/// (bounded, fail-closed — the chain's own rules: the head at
/// `0x34`, every pointer dword-checked inside the standard territory).
pub fn find_common_cfg<W: ConfigWindow>(
    window: &W,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<CommonCfg> {
    let mut offset = (window.read32(bus, device, function, REG_CAP_PTR) & 0xFC) as u16;
    for _ in 0..CAP_WALK_MAX {
        if offset < 0x40 || offset > 0xFC {
            return None; // a pointer into the header: refuse
        }
        let head = window.read32(bus, device, function, offset);
        if head == u32::MAX {
            return None; // the function vanished mid-walk
        }
        if (head & 0xFF) as u8 == CAP_ID_VENDOR {
            // The vendor cap's own layout (IA: cap_id, cap_next, cap_len,
            // **cfg_type** in dword0's top byte; **bar** in dword1's low
            // byte; dword2: the cfg offset). The old mask read cfg_type
            // out of dword1's low byte — QEMU's common cfg then read as
            // {cfg_type: 4, bar: 0} (a wrong-BAR no-common) and the wire
            // silently degraded every device to the bound line.
            let typed = window.read32(bus, device, function, offset + 4);
            let cfg_type = (head >> 24) as u8;
            let bar = (typed & 0xFF) as u8;
            if cfg_type == VIRTIO_CFG_COMMON && bar < 6 {
                let at = window.read32(bus, device, function, offset + 8) as u64;
                return Some(CommonCfg { bar, offset: at });
            }
        }
        offset = ((head >> 8) & 0xFC) as u16;
        if offset == 0 {
            return None; // the chain's end
        }
    }
    None // the bound: a loop is as absent as an end
}

/// The physical base of BAR `index` (the register pair's own decode:
/// a memory BAR's low flags masked, a 64-bit BAR's high half joined).
/// `None` — an I/O BAR (never the modern common cfg's home).
pub fn bar_phys<W: ConfigWindow>(
    window: &W,
    bus: u8,
    device: u8,
    function: u8,
    index: u8,
) -> Option<u64> {
    if index >= 6 {
        return None;
    }
    let reg = REG_BAR0 + index as u16 * 4;
    let low = window.read32(bus, device, function, reg);
    if low & 1 != 0 {
        return None; // an I/O BAR
    }
    let base = (low & !0xF) as u64;
    if (low & 0x6) == 0x4 {
        // A 64-bit BAR: the next register is the high half (the pair
        // consumes two indices — the spec's own accounting).
        if index >= 5 {
            return None;
        }
        let high = window.read32(bus, device, function, reg + 4);
        Some(((high as u64) << 32) | base)
    } else {
        Some(base)
    }
}

/// What a successful wiring armed (the diagnostics words — the run
/// loop's branch answers any [`DRIVER_MSIX_BRAND`] steal the same
/// way; the entry numbers are the ledger's vocabulary).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Armed {
    /// The RX queue's table entry (the r2 word of its notifications).
    pub rx_entry: u64,
    /// The TX queue's table entry.
    pub tx_entry: u64,
    /// The RX vector's own line cap — `MSI_ALLOC`'s owned handle (the
    /// demux worker's bind lever; the `Handler::irq` ack word rides
    /// it too: the line word the worker forwards for a claim is its
    /// own cap handle).
    pub rx_cap: u64,
    /// The TX vector's own line cap.
    pub tx_cap: u64,
}

/// What a vector signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The device changed its configuration.
    Config,
    /// This queue has used buffers.
    Queue(u16),
}

/// Wires the RX and TX queues' vectors (entries 0 and 1) and leaves the
/// configuration change without one: [`wire_sources`] for a NIC.
pub fn wire<W: ConfigWindow, S: MsixSys>(
    window: &mut W,
    bus: u8,
    device: u8,
    function: u8,
    bars: &crate::adapter::Bars,
    sys: &mut S,
) -> Result<Armed, WireError> {
    let lines = wire_sources(window, bus, device, function, bars, sys, [Source::Queue(0), Source::Queue(1)])?;
    let _ = DRIVER_MSIX_BRAND; // the entry words' wake ride the lines
    Ok(Armed { rx_entry: 0, tx_entry: 1, rx_cap: lines[0], tx_cap: lines[1] })
}

/// Wires the vectors — the nomad contract's whole driver half:
/// claims a vector per source through the kernel seam (`MSI_ALLOC` —
/// the line caps ride the kit's books for the demux round), writes the
/// kernel-answered messages into the device's own MSI-X table entries
/// (entry `i` = source `i` — the address, the data, then the unmask;
/// the kernel creates the entry masked), then writes the virtio common
/// config's vector fields through the driver's own mapped BAR. Answers
/// the line caps in the order of `sources`.
///
/// `bars` is the bring-up book (the mapped register files); the
/// common cfg's span the wiring touches is 32 bytes, and the device's
/// MSI-X table is looked up by the capability's own BIR/offset words.
pub fn wire_sources<W: ConfigWindow, S: MsixSys, const N: usize>(
    window: &mut W,
    bus: u8,
    device: u8,
    function: u8,
    bars: &crate::adapter::Bars,
    sys: &mut S,
    sources: [Source; N],
) -> Result<[u64; N], WireError> {
    let cfg = find_common_cfg(window, bus, device, function)
        .ok_or(WireError::NoCommonCfg)?;
    let cfg_phys = bar_phys(window, bus, device, function, cfg.bar)
        .ok_or(WireError::IoBar)?;
    let Some(base) = (cfg_phys.checked_add(cfg.offset)).map(|at| {
        bars.lookup(at, 32)
    }) else {
        return Err(WireError::UnmappedBar);
    };
    let cfg_ptr: NonNull<u8> = base.ok_or(WireError::UnmappedBar)?;

    // The device's MSI-X table: the capability's own placement words.
    let table = find_msix_table(window, bus, device, function)
        .ok_or(WireError::NoMsixTable)?;
    if table.entries < N as u64 {
        return Err(WireError::NoMsixTable); // one vector per source, fail-closed
    }
    let tbl_phys = bar_phys(window, bus, device, function, table.bar)
        .ok_or(WireError::IoBar)?;
    let Some(tbl_base) = (tbl_phys.checked_add(table.offset)).map(|at| {
        bars.lookup(at, table.entries * MSIX_ENTRY_BYTES)
    }) else {
        return Err(WireError::UnmappedBar);
    };
    let tbl_ptr: NonNull<u8> = tbl_base.ok_or(WireError::UnmappedBar)?;

    // The vector claims, in entry order — the kernel answers each with
    // the line and the message.
    let mut claims = [MsixClaim { line: 0, addr: 0, data: 0 }; N];
    for claim in &mut claims {
        *claim = sys.alloc(u64::MAX).map_err(WireError::Kernel)?;
    }

    // The device's table entries: the message lands, then the unmask
    // (the kernel creates the entry masked — the step-25 contract).
    // SAFETY: the book's window covers the whole table — the mapped
    // register file, the kernel's device memtype forced; the entry
    // layout is the spec's own 16 bytes.
    unsafe {
        let entry_at = |i: u64| tbl_ptr.as_ptr().add((i * MSIX_ENTRY_BYTES) as usize);
        for (i, claim) in claims.iter().enumerate() {
            let at = entry_at(i as u64);
            let control = at.add(12) as *mut u32;
            core::ptr::write_volatile(control, MSIX_VEC_MASKED); // masked while the words land
            core::ptr::write_volatile(at as *mut u32, claim.addr as u32);
            core::ptr::write_volatile(at.add(4) as *mut u32, (claim.addr >> 32) as u32);
            core::ptr::write_volatile(at.add(8) as *mut u32, claim.data);
            core::ptr::write_volatile(control, 0); // the unmask
        }
    }

    // The capability itself: enable (control bit 15), the function
    // mask off (bit 14), and silence the legacy INTx pin before
    // programming the VirtIO queue vector selectors.
    if let Some(cap) = crate::pcinic::find_cap(window, bus, device, function, CAP_ID_MSIX) {
        let head = window.read32(bus, device, function, cap);
        window.write32(bus, device, function, cap, (head | 1 << 31) & !(1 << 30));
        crate::pcinic::intx_off(window, bus, device, function);
    }

    // The virtio wiring (volatile u16s — the compiler keeps out):
    // the config-change vector or none, and each queue's own entry.
    // SAFETY: the book's window covers [cfg_ptr, cfg_ptr+32) — the
    // mapped register file, the kernel's device memtype forced; the
    // volatiles keep the two-byte fields exactly the widths the
    // spec assigns them.
    unsafe {
        let at = cfg_ptr.as_ptr();
        let u16_at = |off: u64| at.add(off as usize) as *mut u16;
        let config = sources.iter().position(|s| *s == Source::Config).map_or(NO_VECTOR, |i| i as u16);
        core::ptr::write_volatile(u16_at(OFF_MSIX_CONFIG), config);
        for (i, source) in sources.iter().enumerate() {
            if let Source::Queue(queue) = *source {
                core::ptr::write_volatile(u16_at(OFF_QUEUE_SELECT), queue);
                core::ptr::write_volatile(u16_at(OFF_QUEUE_MSIX), i as u16);
            }
        }
    }
    Ok(claims.map(|c| c.line))
}

/// The real kernel seam over the nomad verbs. **Runs only on the
/// target.**
pub struct RealMsix {
    /// The registered device cap (the `MSI_ALLOC` authority — the
    /// same `DeviceKObj` the DMA plane attaches through).
    pub device: u64,
    /// The device cap's kind (`Ref` when the device manager conveyed it).
    pub device_kind: nomad::cap::CapKind,
    /// The line handles already known (the discovery's baseline — the
    /// tranche's conveyed `ROLE_IRQ` refs never ride the owned table,
    /// so every *owned* IRQKObj handle this process holds is one of
    /// its own `MSI_ALLOC` claims).
    known: [u64; 8],
    known_len: usize,
}

impl RealMsix {
    pub fn new(device: u64, device_kind: nomad::cap::CapKind) -> Self {
        Self { device, device_kind, known: [0; 8], known_len: 0 }
    }

    /// Discovers the newest **owned** IRQKObj handle in the driver's
    /// table — the MSI line cap's handle rides the IRQKObj type's own
    /// index space (`OBJID 0`, the handle's high bits zero), and the
    /// claim inserts it as an *owned* entry (the tranche's conveyed
    /// line caps are references — they never answer the owned table).
    /// The same discipline the kernel's own step-25 test uses, spelled
    /// over `CAP_INFO`.
    fn discover_line(&mut self) -> Result<u64, u64> {
        let mut found = None;
        let mut buf = [0u8; 32];
        for index in 0..64u64 {
            // The IRQKObj handle: type 0 in the high bits, the index
            // in the low — a plain word. The OWNED-table probe answers
            // only this process's own claims (a conveyed reference
            // never answers it).
            let handle = index as usize;
            match nomad::cap::cap_info(
                nomad::cap::CapHandle(handle),
                nomad::cap::CapKind::Owned,
                buf.as_mut_ptr() as usize,
                buf.len(),
            ) {
                nomad::SysResult::Ok(_) => {}
                nomad::SysResult::Err(_) => continue, // no owned cap here
            }
            let info = nomad::cap::parse_cap_info(&buf);
            if info.object_type == 0 /* IRQKObj — the type registry's own word */
                && !self.known[..self.known_len].contains(&(handle as u64))
            {
                found = Some(handle as u64);
                break;
            }
        }
        let line = found.ok_or(0x100u64)?;
        if self.known_len < self.known.len() {
            self.known[self.known_len] = line;
            self.known_len += 1;
        }
        Ok(line)
    }
}

impl MsixSys for RealMsix {
    fn alloc(&mut self, cpu: u64) -> Result<MsixClaim, u64> {
        // The nomad verb (kernel step 25 — the port's own audit
        // finding): the line + the message for the device's table.
        let (res, data) = nomad::dma::msi_alloc(
            nomad::cap::CapHandle(self.device as usize),
            self.device_kind,
            cpu as usize,
        );
        let addr = match res {
            nomad::SysResult::Ok(addr) => addr as u64,
            nomad::SysResult::Err(c) => return Err(c as u64),
        };
        let line = self.discover_line()?;
        Ok(MsixClaim { line, addr, data: data as u32 })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::adapter::Bars;

    /// The scripted config space: a flat 256-byte function answering
    /// `read32` by little-endian words, the tests stamp it the way
    /// the machine would.
    struct FakeCfg {
        space: [u8; 256],
    }

    impl FakeCfg {
        fn new() -> Self {
            Self { space: [0u8; 256] }
        }

        fn put32(&mut self, at: u16, v: u32) {
            self.space[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes());
        }
    }

    impl ConfigWindow for FakeCfg {
        fn read32(&self, _bus: u8, _device: u8, _function: u8, reg: u16) -> u32 {
            let at = reg as usize;
            u32::from_le_bytes(self.space[at..at + 4].try_into().unwrap())
        }

        fn write32(&mut self, _bus: u8, _device: u8, _function: u8, reg: u16, v: u32) {
            self.put32(reg, v);
        }
    }

    /// The recording kernel seam: the claims, in order (each answers
    /// its own line and message — the kernel's step-25 contract).
    struct FakeMsix {
        dialogue: std::vec::Vec<(&'static str, u64, u64)>,
        fail_alloc: bool,
    }

    impl FakeMsix {
        fn new() -> Self {
            Self { dialogue: std::vec::Vec::new(), fail_alloc: false }
        }
    }

    impl MsixSys for FakeMsix {
        fn alloc(&mut self, cpu: u64) -> Result<MsixClaim, u64> {
            if self.fail_alloc {
                return Err(0x100);
            }
            let n = self.dialogue.len() as u64;
            self.dialogue.push(("alloc", cpu, 0));
            Ok(MsixClaim {
                line: 0x3000 + n,
                addr: 0xFEE0_0000_0000_0000 + n * 0x10,
                data: 0x50 + n as u32,
            })
        }
    }

    fn bus() -> (u8, u8, u8) {
        (0, 3, 0)
    }

    /// Stamps a virtio-shaped vendor-cap chain with the common cfg at
    /// `cap_off` naming `bar` at `bar_off`, and an MSI-X capability at
    /// `msix_off` with its table in the same BAR at `msix_table_off`
    /// (two entries — the wiring's whole need).
    fn stamp_common(cfg: &mut FakeCfg, cap_off: u16, bar: u8, bar_off: u32) {
        let (_, _, _) = bus();
        let msix_off = cap_off + 16;
        // PCI Status bit 4 (Capabilities List = bit 20 in Command/Status dword).
        cfg.put32(0x04, 1 << 20);
        cfg.put32(0x34, cap_off as u32); // the chain's head
        // dword 0: [vendor id, next, len, cfg_type=COMMON]
        cfg.put32(
            cap_off,
            CAP_ID_VENDOR as u32
                | ((msix_off as u32) << 8)
                | ((VIRTIO_CFG_COMMON as u32) << 24),
        );
        // dword 1: [bar, 0, 0, 0]
        cfg.put32(cap_off + 4, bar as u32);
        // dword 2: the structure's offset in the BAR
        cfg.put32(cap_off + 8, bar_off);
        // dword 3: the length (any)
        cfg.put32(cap_off + 12, 56);
        // The MSI-X capability: id 0x11, the chain's end after it.
        // message control (the dword's upper half): table size = 2
        // entries (size-1 in the field)
        cfg.put32(msix_off, CAP_ID_MSIX as u32 | 1 << 16);
        // the table word: the BIR + the offset (the BAR's head)
        cfg.put32(msix_off + REG_MSIX_TABLE, (bar as u32 & 0x7) | 0);
    }

    /// The MSI-X table's base within the stamped BAR (the cap's own
    /// word — table offset 0, the BAR's head).
    const MSIX_TABLE_OFF: u64 = 0;

    /// The host page standing in for the mapped BAR (the book's
    /// window) — the wiring's volatile stores land here.
    #[repr(align(4096))]
    struct BarPage([u8; 4096]);

    fn armed_world(
        bar_index: u8,
        bar_value: u32,
        bar_high: u32,
    ) -> (FakeCfg, &'static BarPage, Bars) {
        let mut cfg = FakeCfg::new();
        stamp_common(&mut cfg, 0x40, bar_index, 0x100);
        // The BAR register pair (64-bit when the low type bits say 4).
        cfg.put32(REG_BAR0 + bar_index as u16 * 4, bar_value);
        if (bar_value & 0x6) == 0x4 {
            cfg.put32(REG_BAR0 + bar_index as u16 * 4 + 4, bar_high);
        }
        let page = std::boxed::Box::leak(std::boxed::Box::new(BarPage([0u8; 4096])));
        let bars = Bars::new();
        // SAFETY: one add, the bring-up discipline.
        unsafe {
            assert!(bars.add(0xF000_0000, 4096, page as *mut BarPage as u64));
        }
        (cfg, page, bars)
    }

    #[test]
    fn the_walk_finds_the_common_cfg_and_the_wire_arms_both_queues() {
        // A 32-bit memory BAR at 0xF000_0000, the common cfg at +0x100,
        // the MSI-X table at the BAR's head.
        let (mut cfg, _page, bars) = armed_world(4, 0xF000_0000, 0);
        let (b, d, f) = bus();
        assert_eq!(
            find_common_cfg(&cfg, b, d, f),
            Some(CommonCfg { bar: 4, offset: 0x100 }),
            "the vendor chain names the common cfg"
        );
        assert_eq!(
            find_msix_table(&cfg, b, d, f),
            Some(MsixTable { bar: 4, offset: MSIX_TABLE_OFF, entries: 2 }),
            "the chain names the MSI-X table too"
        );

        let mut msix = FakeMsix::new();
        let armed = wire(&mut cfg, b, d, f, &bars, &mut msix).expect("the wiring arms");
        // The caps ride home too: the worker's bind levers (the
        // claims' own handles — 0x3000/0x3001 from the fake).
        assert_eq!(armed, Armed { rx_entry: 0, tx_entry: 1, rx_cap: 0x3000, tx_cap: 0x3001 });

        // The kernel dialogue: two claims — the messages ride the
        // device's table, the line caps the kit's books.
        assert_eq!(
            msix.dialogue,
            std::vec![("alloc", u64::MAX, 0), ("alloc", u64::MAX, 0)]
        );
        // MSI-X enabled and function mask cleared in PCI config space,
        // INTx disabled in Command register.
        let msix_head = cfg.read32(b, d, f, 0x50);
        assert_ne!(msix_head & (1 << 31), 0, "MSI-X enable bit set");
        assert_eq!(msix_head & (1 << 30), 0, "MSI-X function mask cleared");
        let cmd = cfg.read32(b, d, f, 0x04);
        assert_ne!(cmd & crate::pcinic::COMMAND_INTX_DISABLE, 0, "INTx disabled");

        // The device's MSI-X table entries: each claim's message
        // landed, the control word unmasks (the kernel creates the
        // entry masked — the unmask is the driver's own step).
        let page = _page;
        let u64_at = |off: usize| {
            u64::from_le_bytes(page.0[off..off + 8].try_into().unwrap())
        };
        let u32_at = |off: usize| {
            u32::from_le_bytes(page.0[off..off + 4].try_into().unwrap())
        };
        let entry = |i: usize| MSIX_TABLE_OFF as usize + i * 16;
        assert_eq!(u64_at(entry(0)), 0xFEE0_0000_0000_0000, "entry 0's address");
        assert_eq!(u32_at(entry(0) + 8), 0x50, "entry 0's data");
        assert_eq!(u32_at(entry(0) + 12), 0, "entry 0 unmasked");
        assert_eq!(u64_at(entry(1)), 0xFEE0_0000_0000_0010, "entry 1's address");
        assert_eq!(u32_at(entry(1) + 8), 0x51, "entry 1's data");
        assert_eq!(u32_at(entry(1) + 12), 0, "entry 1 unmasked");

        // The virtio fields — the offsets are the SPEC's layout, not
        // the constants' echoes (the constants once drifted +4 and
        // the 0xFFFF "no vector" painted device_status 0xFF):
        // msix_config at 0x10, queue_select at 0x16,
        // queue_msix_vector at 0x1A.
        let u16_at = |off: usize| {
            u16::from_le_bytes(
                page.0[0x100 + off..0x100 + off + 2].try_into().unwrap(),
            )
        };
        assert_eq!(u16_at(0x10), 0xFFFF, "no config-change vector");
        assert_eq!(u16_at(0x14), 0, "device_status and config_generation untouched");
        assert_eq!(u16_at(0x16), 1, "the selector rests on queue 1");
        assert_eq!(u16_at(0x1A), 1, "queue 1 (TX) rides entry 1");
        assert_eq!(u16_at(0x1C), 0, "queue_enable untouched (this page is a host stand-in; the core wrote the device's)");
        // Queue 0's vector was written while the selector was on 0 —
        // the sequencing wrote it before moving on; the register only
        // holds the last selected queue's word (the spec's selector
        // discipline), so the RX word's proof is the dialogue's order.
    }

    #[test]
    fn the_wire_offsets_are_the_spec_layout_table() {
        // virtio 1.1 §4.1.4.3's layout, pinned against the constants
        // (the crate's CommonCfg is pub(crate) — the table is cited,
        // not imported). A drifted constant lands a volatile u16 on a
        // foreign field and nothing complains — only this pin.
        assert_eq!(OFF_MSIX_CONFIG, 0x10, "msix_config");
        assert_eq!(OFF_QUEUE_SELECT, 0x16, "queue_select");
        assert_eq!(OFF_QUEUE_MSIX, 0x1A, "queue_msix_vector");
    }

    /// A video card asks for its configuration vector alone: the queues
    /// keep none.
    #[test]
    fn one_source_takes_one_vector() {
        let (mut cfg, page, bars) = armed_world(4, 0xF000_0000, 0);
        let (b, d, f) = bus();
        let mut msix = FakeMsix::new();
        let lines = wire_sources(&mut cfg, b, d, f, &bars, &mut msix, [Source::Config]);
        assert_eq!(lines, Ok([0x3000]));
        assert_eq!(msix.dialogue.len(), 1);
        // SAFETY: the page is leaked and nobody writes it any more.
        let word = |off: u64| unsafe {
            core::ptr::read_volatile((page as *const BarPage as *const u8).add(0x100 + off as usize) as *const u16)
        };
        assert_eq!(word(OFF_MSIX_CONFIG), 0, "entry 0");
        assert_eq!((word(OFF_QUEUE_SELECT), word(OFF_QUEUE_MSIX)), (0, 0), "no queue was touched");
    }

    #[test]
    fn a_sixty_four_bit_bar_decodes_through_both_halves() {
        let (mut cfg, _page, bars) = armed_world(2, 0x4000_0004, 0x1);
        let (b, d, f) = bus();
        assert_eq!(bar_phys(&cfg, b, d, f, 2), Some(0x1_4000_0000));
        // The wiring still resolves the book: the pages were mapped at
        // 0xF000_0000 — a different BAR base refuses honestly.
        let mut msix = FakeMsix::new();
        assert_eq!(
            wire(&mut cfg, b, d, f, &bars, &mut msix),
            Err(WireError::UnmappedBar),
            "the book never guesses a grant it was not given"
        );
    }

    #[test]
    fn every_refusal_degrades_never_dies() {
        let (b, d, f) = bus();
        // No chain at all.
        let mut cfg = FakeCfg::new();
        let bars = Bars::new();
        let mut msix = FakeMsix::new();
        assert_eq!(
            wire(&mut cfg, b, d, f, &bars, &mut msix),
            Err(WireError::NoCommonCfg)
        );
        assert!(msix.dialogue.is_empty(), "nothing was claimed");

        // An I/O BAR behind the cap: refused, never probed.
        let (mut cfg, _page, bars) = armed_world(4, 0xF000_0000, 0);
        cfg.put32(REG_BAR0 + 4 * 4, 0xF000_0001); // bit 0: I/O
        assert_eq!(
            wire(&mut cfg, b, d, f, &bars, &mut msix),
            Err(WireError::IoBar)
        );

        // A kernel that refuses the vector claim.
        let (mut cfg, _page, bars) = armed_world(4, 0xF000_0000, 0);
        let mut msix = FakeMsix::new();
        msix.fail_alloc = true;
        assert_eq!(
            wire(&mut cfg, b, d, f, &bars, &mut msix),
            Err(WireError::Kernel(0x100))
        );
        // The claim refused at the first entry: nothing armed, no
        // entry written — the honest degradation.
        assert!(msix.dialogue.is_empty(), "the refusal left nothing claimed");

        // A card with no MSI-X capability in its chain: the walk
        // refuses, nothing claimed.
        let (mut cfg, _page, bars) = armed_world(4, 0xF000_0000, 0);
        // Cut the chain right after the common cfg: next = 0.
        cfg.put32(0x40, CAP_ID_VENDOR as u32 | ((VIRTIO_CFG_COMMON as u32) << 24));
        let mut msix = FakeMsix::new();
        assert_eq!(
            wire(&mut cfg, b, d, f, &bars, &mut msix),
            Err(WireError::NoMsixTable)
        );
        assert!(msix.dialogue.is_empty());
    }
}
