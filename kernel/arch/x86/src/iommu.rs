//! Intel VT-d over the `intel-iommu` crate.
//!
//! The crate has the formats: table entries, capability decoders, command
//! words. It neither allocates nor touches registers. This module is the
//! engine: the tables, the registers, the invalidation queue, devices and
//! domains, interrupt remapping.
//!
//! # Model
//!
//! * One [`VtdUnit`] per DRHD of the DMAR. A desktop board has at least
//!   two, the integrated graphics' own and one for the rest. A device's
//!   context entry, the id of its domain and its interrupts live in the
//!   unit that serves it ([`crate::dmar`]).
//! * Legacy root and context tables. A domain is a tree of second-stage
//!   tables, four levels or three, whatever its unit walks.
//! * A device without a driver reaches nothing but what the firmware
//!   reserved for it (RMRR). Those regions are mapped before translation
//!   goes on, and the device returns to them at detach.
//! * Interrupts pass only through remapping entries, the IO-APIC's lines
//!   too: a unit that remaps refuses the ordinary format (QEMU lets it
//!   through). An entry's index is the number of its line.
//! * A unit that does not snoop the CPU's caches (`ECAP.C` = 0: every
//!   desktop chip) reads its tables from memory: each change of a table
//!   is written back before the unit is told of it.
//!
//! Everything is under one lock ([`Vtd`]): system calls take it, the
//! timer only tries to.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Write as _;
use core::ptr;

use intel_iommu::context::{AddrWidth, ContextEntry, RootEntry, TransType};
use intel_iommu::dmar::DmarTable;
use intel_iommu::fault::FaultRecord;
use intel_iommu::irte::{DeliveryMode, Irte, SourceQualifier, SourceValidationType};
use intel_iommu::qi::{Granularity, QiCc, QiDesc, QiIec, QiIotlb, QiWait};
use intel_iommu::regs::{self, Cap, Ecap, Gcmd, Gsts, Iqa, Irta};

use system_types::requesters::{Requesters, Sender};
use system_types::traits::iommu::{DeviceId, DmaAddress, IommuBackend, IommuDomain, IommuError};
use system_types::traits::irq::{CpuId, IrqError, IrqId, MSI_IRQ_BASE, MSI_IRQ_COUNT};
use system_types::traits::msix::{MsiController, MsiError, MsiMessage};
use system_types::traits::vm::{MapError, SystemPageAllocator};

use crate::debug;
use crate::dmar::{BridgeBuses, Topology, reserved_regions};
use crate::ioapic::{LineRemap, Named};
use crate::faults::{FAULT_VECTOR, FaultLog, Report};
use crate::iommu_tables::{
    DomainIds, DomainTables, ENTRY_ADDR, FirmwareRegion, Format, HwPages, MSI_WINDOW, free_tree,
    of_set, reserved, runs_by_regions, with_regions, write_back,
};
use crate::state::HhdmView;

// ---------- MMIO ----------

/// Registers through the direct map.
#[derive(Clone, Copy)]
pub struct Mmio {
    hhdm_base: usize,
}

impl Mmio {
    pub const fn new(hhdm_base: usize) -> Self {
        Self { hhdm_base }
    }

    /// # Safety
    /// `phys + off` is a register of a live device in the direct map.
    pub unsafe fn read32(&self, phys: u64, off: u64) -> u32 {
        #[cfg(test)]
        if let Some(device) = crate::vtd_model::at(phys) {
            return device.read32(off);
        }
        unsafe { ptr::read_volatile((self.hhdm_base + phys as usize + off as usize) as *const u32) }
    }

    /// # Safety
    /// As [`Mmio::read32`].
    pub unsafe fn read64(&self, phys: u64, off: u64) -> u64 {
        #[cfg(test)]
        if let Some(device) = crate::vtd_model::at(phys) {
            return device.read64(off);
        }
        unsafe { ptr::read_volatile((self.hhdm_base + phys as usize + off as usize) as *const u64) }
    }

    /// # Safety
    /// As [`Mmio::read32`].
    pub unsafe fn write32(&self, phys: u64, off: u64, v: u32) {
        #[cfg(test)]
        if let Some(device) = crate::vtd_model::at(phys) {
            return device.write32(off, v);
        }
        unsafe { ptr::write_volatile((self.hhdm_base + phys as usize + off as usize) as *mut u32, v) }
    }

    /// # Safety
    /// As [`Mmio::read32`].
    pub unsafe fn write64(&self, phys: u64, off: u64, v: u64) {
        #[cfg(test)]
        if let Some(device) = crate::vtd_model::at(phys) {
            return device.write64(off, v);
        }
        unsafe { ptr::write_volatile((self.hhdm_base + phys as usize + off as usize) as *mut u64, v) }
    }
}

// ---------- Errors ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtdError {
    /// The unit cannot do something the kernel relies on.
    Unsupported(&'static str),
    /// No frames for a table, or no domain ids left.
    OutOfMemory,
    /// The unit did not confirm a command in time.
    Timeout,
    /// A unit without a register address.
    BadDmar,
    /// No unit is there.
    NotPresent,
}

impl fmt::Display for VtdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(what) => write!(f, "a unit lacks {what}"),
            Self::OutOfMemory => write!(f, "out of memory"),
            Self::Timeout => write!(f, "a unit does not answer"),
            Self::BadDmar => write!(f, "DMAR: a unit without registers"),
            Self::NotPresent => write!(f, "no unit"),
        }
    }
}

impl From<MapError> for VtdError {
    fn from(_: MapError) -> Self {
        Self::OutOfMemory
    }
}

impl From<VtdError> for IommuError {
    fn from(e: VtdError) -> Self {
        match e {
            VtdError::OutOfMemory => IommuError::OutOfMemory,
            VtdError::Timeout => IommuError::NotFlushed,
            VtdError::NotPresent => IommuError::NotBehind,
            _ => IommuError::NotSupported,
        }
    }
}

// ---------- Sizes ----------

/// The invalidation queue: one page of 16-byte descriptors.
const QUEUE_BYTES: usize = 4096;
/// The remapping table: 2^(7+1) = 256 entries, one page.
const IR_ORDER: u8 = 7;
/// Lines with an entry: the IO-APIC's below `MSI_IRQ_BASE`, then the MSI
/// domain.
const LINES: usize = (MSI_IRQ_BASE + MSI_IRQ_COUNT) as usize;
const _: () = assert!(LINES <= 1 << (IR_ORDER + 1));

/// Polls of a register or of the status word before a unit counts as
/// dead: tens of milliseconds.
const POLLS: u32 = 1_000_000;

/// PMEN: the firmware's protected regions are on, and still active.
const PMEN_EPM: u32 = 1 << 31;
const PMEN_PRS: u32 = 1;

/// FSTS: a record is lost, a record is there, the queue has stopped.
const FSTS_PFO: u32 = 1 << 0;
const FSTS_PPF: u32 = 1 << 1;
const FSTS_IQE: u32 = 1 << 4;
/// A device's own translation cache answered wrongly, or not in time.
const FSTS_ICE: u32 = 1 << 5;
const FSTS_ITE: u32 = 1 << 6;

/// FECTL: the unit's interrupt is held back.
const FECTL_IM: u32 = 1 << 31;

/// Second-stage tables: read (bit 0) and write (1), either makes an entry
/// present.
pub(crate) const TABLES: Format = Format { present: 0b11, read: 1, write: 2, leaf: 0, link: 0b11, level_at: None };
/// A leaf that has DMA snoop the CPU's caches even if the device marks it
/// "no snoop". Reserved unless `ECAP.SC`.
const LEAF_SNOOP: u64 = 1 << 11;

// ---------- Unit ----------

/// A domain of the firmware's regions: devices `first..=last` are in it
/// whenever no driver has them.
struct Reserved {
    first: u16,
    last: u16,
    /// Which regions (`runs_by_regions`).
    set: u64,
    root: u64,
    did: u16,
}

/// One remapping unit: its registers and the tables only it reads.
struct VtdUnit {
    reg_base: u64,
    segment: u16,
    mmio: Mmio,
    cap: Cap,
    ecap: Ecap,
    /// Tables on the way from a domain's root to a page: 4 or 3.
    levels: u8,
    /// Interrupt destinations are 32-bit x2APIC IDs.
    eime: bool,
    /// The functions of the unit that are on (enable bits of GCMD).
    on: Gcmd,
    root: HwPages,
    queue: HwPages,
    ir: HwPages,
    /// The word a wait descriptor writes, at the start of a page.
    status: HwPages,
    /// Byte offset of the queue's next free descriptor.
    tail: usize,
    /// What the last wait descriptor writes there.
    wait_seq: u32,
    ids: DomainIds,
    reserved: Vec<Reserved>,
    /// Its faults may interrupt: the message is set up.
    interrupts: bool,
    /// The fault reported last and how often it came again.
    last_fault: [u64; 2],
    repeats: u32,
    alloc: &'static dyn SystemPageAllocator,
    hhdm: HhdmView,
}

impl VtdUnit {
    fn r32(&self, off: u64) -> u32 {
        // SAFETY: the unit's registers, `new`.
        unsafe { self.mmio.read32(self.reg_base, off) }
    }
    fn w32(&self, off: u64, v: u32) {
        // SAFETY: as above.
        unsafe { self.mmio.write32(self.reg_base, off, v) }
    }
    fn r64(&self, off: u64) -> u64 {
        // SAFETY: as above.
        unsafe { self.mmio.read64(self.reg_base, off) }
    }
    fn w64(&self, off: u64, v: u64) {
        // SAFETY: as above.
        unsafe { self.mmio.write64(self.reg_base, off, v) }
    }

    /// Reads what the unit can do and makes its empty tables; nothing is
    /// switched on. `None` — nobody answers at the address: firmwares
    /// list the unit of a disabled graphics card too.
    fn new(
        reg_base: u64,
        segment: u16,
        alloc: &'static dyn SystemPageAllocator,
        hhdm: HhdmView,
    ) -> Result<Option<Self>, VtdError> {
        if reg_base == 0 {
            return Err(VtdError::BadDmar);
        }
        let mmio = Mmio::new(hhdm.base());
        // SAFETY: the DMAR names a register block here; the loader put it
        // into the direct map.
        let (cap, ecap) = unsafe { (mmio.read64(reg_base, regs::CAP), mmio.read64(reg_base, regs::ECAP)) };
        if cap == u64::MAX && ecap == u64::MAX {
            return Ok(None);
        }
        let (cap, ecap) = (Cap::new(cap), Ecap::new(ecap));
        if !ecap.queued_inval() {
            return Err(VtdError::Unsupported("queued invalidation"));
        }
        if !ecap.intr_remap() {
            return Err(VtdError::Unsupported("interrupt remapping"));
        }
        let levels = match cap.sagaw() {
            s if s & 0b100 != 0 => 4,
            s if s & 0b010 != 0 => 3,
            _ => return Err(VtdError::Unsupported("tables of three or four levels")),
        };
        let page = || HwPages::alloc_zeroed(1, alloc, hhdm);
        let unit = Self {
            reg_base,
            segment,
            mmio,
            cap,
            ecap,
            levels,
            eime: false,
            on: Gcmd::empty(),
            root: page()?,
            queue: page()?,
            ir: page()?,
            status: page()?,
            tail: 0,
            wait_seq: 0,
            ids: DomainIds::new(cap.domain_ids()),
            reserved: Vec::new(),
            interrupts: false,
            last_fault: [0; 2],
            repeats: 0,
            alloc,
            hhdm,
        };
        unit.table_changed(unit.root.ptr, 4096);
        unit.table_changed(unit.ir.ptr, 4096);
        Ok(Some(unit))
    }

    /// The unit must see these bytes of its tables.
    fn table_changed(&self, p: *const u8, len: usize) {
        if !self.ecap.coherent() {
            write_back(p, len);
        }
    }

    /// Writes GCMD and waits until `status` reads as `want`.
    fn command(&self, word: Gcmd, status: Gsts, want: bool) -> Result<(), VtdError> {
        self.w32(regs::GCMD, word.bits());
        for _ in 0..POLLS {
            if Gsts::from_bits_truncate(self.r32(regs::GSTS)).contains(status) == want {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(VtdError::Timeout)
    }

    /// Turns a function of the unit on or off. The enable bits of GCMD
    /// are levels, a zero turns off: every write repeats the others.
    fn switch(&mut self, bit: Gcmd, status: Gsts, on: bool) -> Result<(), VtdError> {
        let mut word = self.on;
        word.set(bit, on);
        self.command(word, status, on)?;
        self.on = word;
        Ok(())
    }

    /// Has the unit take the pointer that was just written.
    fn take_pointer(&self, bit: Gcmd, status: Gsts) -> Result<(), VtdError> {
        self.command(self.on | bit, status, true)
    }

    /// Stops what the firmware left running with its own tables.
    fn take_over(&mut self) -> Result<(), VtdError> {
        let status = Gsts::from_bits_truncate(self.r32(regs::GSTS));
        for (bit, state) in [(Gcmd::ENABLE, Gsts::TES), (Gcmd::QIE, Gsts::QIES), (Gcmd::IRE, Gsts::IRES)] {
            self.on.set(bit, status.contains(state));
        }
        for (bit, state) in [(Gcmd::ENABLE, Gsts::TES), (Gcmd::IRE, Gsts::IRES), (Gcmd::QIE, Gsts::QIES)] {
            if !self.on.contains(bit) {
                continue;
            }
            if bit == Gcmd::QIE {
                // A queue is stopped empty.
                for _ in 0..POLLS {
                    if self.r32(regs::IQH) == self.r32(regs::IQT) {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
            self.switch(bit, state, false)?;
        }
        // Its interrupt is off until somebody listens. Its errors go: a
        // queue does not start under an old one.
        self.w32(regs::FECTL, FECTL_IM);
        self.w32(regs::FSTS, FSTS_PFO | FSTS_IQE | FSTS_ICE | FSTS_ITE);
        Ok(())
    }

    /// Switches everything on. The queue comes first: whatever the unit
    /// remembers of older tables has to be dropped after each new pointer.
    fn enable(&mut self) -> Result<(), VtdError> {
        self.take_over()?;

        self.w32(regs::IQT, 0);
        self.w64(regs::IQA, Iqa::new(self.queue.phys, 0, false).0);
        self.switch(Gcmd::QIE, Gsts::QIES, true)?;

        self.w64(regs::RTADDR, self.root.phys);
        self.take_pointer(Gcmd::SRTP, Gsts::RTPS)?;
        self.drop_contexts()?;
        self.run(&[self.iotlb(Granularity::Global, 0, 0, 0)])?;

        self.w64(regs::IRTA, Irta::new(self.ir.phys, IR_ORDER, self.eime).0);
        self.take_pointer(Gcmd::SIRTP, Gsts::IRTPS)?;
        self.run(&[QiDesc::Iec(QiIec::new(true, 0, 0))])?;

        self.switch(Gcmd::IRE, Gsts::IRES, true)?;
        self.switch(Gcmd::ENABLE, Gsts::TES, true)?;

        // Regions the firmware closed to all DMA until this moment.
        if self.cap.plmr() || self.cap.phmr() {
            let pmen = self.r32(regs::PMEN);
            if pmen & PMEN_EPM != 0 {
                self.w32(regs::PMEN, pmen & !PMEN_EPM);
                let off = (0..POLLS).any(|_| {
                    core::hint::spin_loop();
                    self.r32(regs::PMEN) & PMEN_PRS == 0
                });
                if !off {
                    return Err(VtdError::Timeout);
                }
            }
        }
        Ok(())
    }

    // ---------- Invalidation ----------

    fn put(&mut self, d: QiDesc) {
        let words = d.words();
        // SAFETY: `tail` stays inside the queue's page.
        let slot = unsafe { self.queue.ptr.add(self.tail) } as *mut u64;
        unsafe {
            ptr::write_volatile(slot, words[0]);
            ptr::write_volatile(slot.add(1), words[1]);
        }
        self.table_changed(slot as *const u8, 16);
        self.tail = (self.tail + 16) % QUEUE_BYTES;
    }

    /// Runs invalidations and waits until the unit confirms them.
    ///
    /// The wait descriptor must carry a status write: a bare fence stops
    /// the queue with an error. Each wait has its number, so an answer
    /// that comes after a timeout is not taken for the next one's; and
    /// nothing is queued until the last wait is answered, so the ring of
    /// a dead unit does not overflow.
    fn run(&mut self, work: &[QiDesc]) -> Result<(), VtdError> {
        if !self.on.contains(Gcmd::QIE) {
            // Before `enable`, which starts with empty caches.
            return Ok(());
        }
        if !self.answered() {
            return Err(VtdError::Timeout);
        }
        self.wait_seq = self.wait_seq.wrapping_add(1);
        for &d in work {
            self.put(d);
        }
        self.put(QiDesc::Wait(QiWait::status_write(self.status.phys, self.wait_seq)));
        self.w32(regs::IQT, self.tail as u32);
        for _ in 0..POLLS {
            if self.answered() {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        let _ = writeln!(
            debug::PanicSink,
            "vtd {:#x}: an invalidation is not confirmed: FSTS={:#x} IQERCD={:#x} IQH={:#x} IQT={:#x}",
            self.reg_base,
            self.r32(regs::FSTS),
            self.r64(regs::IQERCD),
            self.r32(regs::IQH),
            self.r32(regs::IQT),
        );
        Err(VtdError::Timeout)
    }

    /// The unit has executed the last wait descriptor. One that has not is
    /// given no new device and no new line: it would not confirm that they
    /// are gone either.
    fn answered(&self) -> bool {
        // SAFETY: the unit's status page; the unit writes the word.
        unsafe { ptr::read_volatile(self.status.ptr as *const u32) == self.wait_seq }
    }

    /// Drops all cached context entries.
    fn drop_contexts(&mut self) -> Result<(), VtdError> {
        self.run(&[QiDesc::ContextCache(QiCc::new(Granularity::Global, 0, 0, 0))])
    }

    /// An IOTLB invalidation that also waits for the DMA already
    /// translated: without it a write could land after the unmap.
    fn iotlb(&self, granularity: Granularity, did: u16, addr: u64, am: u8) -> QiDesc {
        QiDesc::Iotlb(
            QiIotlb::new(granularity, did, addr, am).draining(self.cap.read_drain(), self.cap.write_drain()),
        )
    }

    /// Drops the cached translations of a range, or of the whole domain
    /// if the unit cannot do less.
    fn drop_range(&mut self, did: u16, iova: u64, len: u64) -> Result<(), VtdError> {
        let block = page_block(iova, len)
            .filter(|&(_, am)| self.cap.page_selective_inval() && am <= self.cap.max_amask_value());
        let d = match block {
            Some((addr, am)) => self.iotlb(Granularity::PageOrDevice, did, addr, am),
            None => self.iotlb(Granularity::Domain, did, 0, 0),
        };
        self.run(&[d])
    }

    // ---------- Devices ----------

    /// The device's context entry. Its bus gets a table if `make`;
    /// otherwise `None` — the bus has none, nor has the device an entry.
    fn context_entry(&mut self, id: u16, make: bool) -> Result<Option<*mut u64>, VtdError> {
        // SAFETY: 256 entries of 16 bytes in the root's page.
        let slot = unsafe { (self.root.ptr as *mut u64).add(usize::from(id >> 8) * 2) };
        let entry = unsafe { ptr::read_volatile(slot) };
        let table = if entry & 1 != 0 {
            entry & ENTRY_ADDR
        } else if make {
            let table = HwPages::alloc_zeroed(1, self.alloc, self.hhdm)?;
            self.table_changed(table.ptr, 4096);
            // SAFETY: as above.
            unsafe { ptr::write_volatile(slot, RootEntry::new(table.phys).low) };
            self.table_changed(slot as *const u8, 8);
            table.phys
        } else {
            return Ok(None);
        };
        // SAFETY: 256 entries of 16 bytes in the bus's page.
        Ok(Some(unsafe { (self.hhdm.ptr(table as usize) as *mut u64).add(usize::from(id as u8) * 2) }))
    }

    /// Puts a device into a domain (`(root, did)`) or into none: then the
    /// unit refuses its DMA.
    fn set_context(&mut self, id: u16, domain: Option<(u64, u16)>) -> Result<(), VtdError> {
        let Some(entry) = self.context_entry(id, domain.is_some())? else {
            return Ok(());
        };
        // SAFETY: a live context entry, written under the driver's lock.
        unsafe {
            if ptr::read_volatile(entry) & 1 != 0 {
                // An entry in use is not rewritten: it goes first.
                ptr::write_volatile(entry, 0);
                self.table_changed(entry as *const u8, 16);
                self.drop_contexts()?;
            }
            let Some((root, did)) = domain else { return Ok(()) };
            let new = ContextEntry::new()
                .with_present(true)
                .with_translation_type(TransType::SecondStage)
                .with_second_stage_ptr(root)
                .with_address_width(if self.levels == 3 { AddrWidth::Agaw39 } else { AddrWidth::Agaw48 })
                .with_domain_id(did);
            // The present bit is in the low half: that one goes last.
            ptr::write_volatile(entry.add(1), new.q1);
            ptr::write_volatile(entry, new.q0);
            self.table_changed(entry as *const u8, 16);
        }
        // A unit in caching mode remembers that the entry was absent.
        self.drop_contexts()
    }

    /// The domain of a device nobody drives.
    fn reserved_of(&self, id: u16) -> Option<(u64, u16)> {
        self.reserved.iter().find(|r| (r.first..=r.last).contains(&id)).map(|r| (r.root, r.did))
    }

    /// Bits of a bus address the unit translates.
    fn address_bits(&self) -> u32 {
        self.cap.mgaw().min(12 + 9 * u32::from(self.levels))
    }

    /// An empty domain: its tables and an id.
    fn new_domain(&mut self) -> Result<DomainTables, VtdError> {
        if !self.answered() {
            return Err(VtdError::Timeout);
        }
        let format = Format { leaf: if self.ecap.snoop_control() { LEAF_SNOOP } else { 0 }, ..TABLES };
        let tables = DomainTables::new(
            self.levels,
            self.address_bits(),
            format,
            self.ecap.coherent(),
            self.alloc,
            self.hhdm,
        )?;
        if self.ids.insert(tables.root().as_usize() as u64).is_none() {
            let _ = self.alloc.free_range(tables.root(), 0);
            return Err(VtdError::OutOfMemory);
        }
        Ok(tables)
    }

    // ---------- Interrupts ----------

    /// Writes a remapping entry (`None` — clears it) and has the unit
    /// forget the old one. After an error the old one may still work.
    fn set_entry(&mut self, index: u16, entry: Option<Irte>) -> Result<(), VtdError> {
        // SAFETY: indices are line numbers, below the table's 256.
        let slot = unsafe { (self.ir.ptr as *mut u64).add(usize::from(index) * 2) };
        // The low half has the present bit, the vector and the CPU: a
        // change of route is one store, and the source is there before it.
        unsafe {
            match entry.map(|e| e.words()) {
                Some([low, high]) => {
                    ptr::write_volatile(slot.add(1), high);
                    ptr::write_volatile(slot, low);
                }
                None => {
                    ptr::write_volatile(slot, 0);
                    ptr::write_volatile(slot.add(1), 0);
                }
            }
        }
        self.table_changed(slot as *const u8, 16);
        self.run(&[QiDesc::Iec(QiIec::new(false, index, 0))])
    }

    // ---------- Faults ----------

    /// Writes the recorded faults to the kernel's log: what the unit
    /// refused, to whom and where. A fault that repeats is counted.
    ///
    /// The unit interrupts for a fault only if no older one is waiting,
    /// and keeps that in mind while the interrupt is held back: letting it
    /// go after the reading loses nothing.
    fn read_faults(&mut self, out: &mut Report<'_>, listen: bool) {
        let status = self.r32(regs::FSTS);
        if status & (FSTS_PFO | FSTS_PPF) != 0 {
            self.read_records(status, out);
        }
        // An overflow can be cleared only after the records. IQE stays:
        // the queue is dead, and `run` has said so.
        let done = status & (FSTS_PFO | FSTS_ICE | FSTS_ITE);
        if done != 0 {
            self.w32(regs::FSTS, done);
        }
        if listen && self.interrupts {
            self.w32(regs::FECTL, 0);
        }
    }

    fn read_records(&mut self, status: u32, out: &mut Report<'_>) {
        let records = self.cap.num_fault_regs();
        let mut at = (status >> 8) as u16 & 0xFF;
        // The first line: a flood of faults takes the others.
        if status & FSTS_PFO != 0 {
            out.line(format_args!("vtd: more faults than records, some are lost"));
        }
        for _ in 0..records {
            let reg = regs::fault_rec_offset(self.cap, at % records);
            let high = self.r64(reg + 8);
            let record = FaultRecord::from_words(self.r64(reg), high);
            if !record.fault() {
                break;
            }
            // Bit 127 is cleared by writing it: the register is free again.
            self.w32(reg + 12, 1 << 31);
            at += 1;
            if record.words() == self.last_fault {
                self.repeats += 1;
                continue;
            }
            if self.repeats != 0 {
                out.line(format_args!("vtd: (repeated {} times)", self.repeats));
                self.repeats = 0;
            }
            self.last_fault = record.words();
            let (id, reason) = (record.source_id(), record.reason());
            let who = format_args!("{:02x}:{:02x}.{}", id >> 8, id >> 3 & 31, id & 7);
            if (0x20..0x30).contains(&reason.bits()) {
                let index = record.words()[0] >> 48;
                out.line(format_args!("vtd: {who} interrupt refused: index={index} reason={reason:?}"));
            } else {
                let access = if high & 1 << 62 != 0 { "read" } else { "write" };
                let address = record.fault_info();
                out.line(format_args!("vtd: {who} DMA {access} refused: addr={address:#x} reason={reason:?}"));
            }
        }
    }

    /// Sets up the message the unit interrupts a CPU with (its own is not
    /// remapped). `false` — it cannot name this CPU.
    fn route_faults(&mut self, apic: u32) -> bool {
        // 0xFF is no CPU but all of them.
        self.interrupts = self.eime || apic < 0xFF;
        if self.interrupts {
            self.w32(regs::FEDATA, u32::from(FAULT_VECTOR));
            self.w32(regs::FEADDR, 0xFEE0_0000 | (apic & 0xFF) << 12);
            if self.eime {
                self.w32(regs::FEUADDR, apic & !0xFF);
            }
        }
        self.interrupts
    }
}

/// The smallest block a page-selective invalidation can name that covers
/// the range: `(address, am)`, 2^am pages aligned to their number.
fn page_block(iova: u64, len: u64) -> Option<(u64, u8)> {
    let first = iova >> 12;
    let last = iova.checked_add(len)?.checked_sub(1)? >> 12;
    let am = u64::BITS - (first ^ last).leading_zeros();
    Some((first >> am << am << 12, am as u8))
}

// ---------- Driver ----------

/// What the driver has to be told besides the DMAR.
pub struct Platform<'a> {
    /// The CPUs should run in x2APIC mode if every unit can address them.
    pub x2apic: bool,
    /// ID of the IO-APIC the kernel uses.
    pub ioapic: Option<u8>,
    pub bridge_buses: BridgeBuses<'a>,
    /// Under which IDs a device's requests arrive, if it can be told.
    pub requesters: &'a dyn Fn(DeviceId) -> Option<Requesters>,
    /// Does the kernel give out any of this memory (`base`, `len`)?
    pub ours: &'a dyn Fn(u64, u64) -> bool,
}

/// A line that has a remapping entry.
#[derive(Clone, Copy)]
struct Line {
    unit: usize,
    /// Who may raise it; `None` — anyone behind the unit (an IO-APIC the
    /// firmware did not list).
    source: Option<Sender>,
    vector: u8,
    level: bool,
}

struct State {
    /// By the place in the DMAR; `None` — listed, but not there.
    units: Vec<Option<VtdUnit>>,
    topology: Topology,
    /// The IO-APIC's unit and requester ID.
    ioapic: Option<(usize, Option<u16>)>,
    lines: [Option<Line>; LINES],
}

impl State {
    fn unit_of(&mut self, dev: DeviceId) -> Result<&mut VtdUnit, VtdError> {
        let at = self.topology.unit_of(dev).ok_or(VtdError::NotPresent)?;
        self.units[at].as_mut().ok_or(VtdError::NotPresent)
    }

    /// The unit that made a domain, and the domain's id there.
    fn owner_of(&mut self, root: u64) -> Option<(&mut VtdUnit, u16)> {
        self.units.iter_mut().flatten().find_map(|unit| {
            let did = unit.ids.get(root)?.did;
            Some((unit, did))
        })
    }

    /// Gives each device the firmware's regions it was promised.
    fn reserve(&mut self, regions: &[FirmwareRegion]) -> Result<(), VtdError> {
        let mut segments: Vec<u16> = self.units.iter().flatten().map(|u| u.segment).collect();
        segments.sort_unstable();
        segments.dedup();
        for segment in segments {
            for (first, last, set) in runs_by_regions(regions, segment) {
                for id in first..=last {
                    let dev = DeviceId::new(u32::from(segment) << 16 | u32::from(id));
                    // A run may span units; each has domains of its own.
                    let Ok(unit) = self.unit_of(dev) else { continue };
                    let known = unit.reserved.iter().find(|r| r.set == set).map(|r| (r.root, r.did));
                    let (root, did) = match known {
                        Some(domain) => domain,
                        None => {
                            // Lives until power-off.
                            let mut domain = unit.new_domain()?;
                            for region in of_set(regions, set) {
                                region.map_into(&mut domain).map_err(|_| VtdError::OutOfMemory)?;
                            }
                            let root = domain.root().as_usize() as u64;
                            (root, unit.ids.get(root).ok_or(VtdError::OutOfMemory)?.did)
                        }
                    };
                    if unit.reserved_of(id).is_none() {
                        unit.reserved.push(Reserved { first, last, set, root, did });
                    }
                    unit.set_context(id, Some((root, did)))?;
                }
            }
        }
        Ok(())
    }

    /// Points a line at a CPU (APIC ID).
    fn direct(&mut self, irq: usize, line: Line, apic: u32) -> Result<(), VtdError> {
        let unit = self.units[line.unit].as_mut().ok_or(VtdError::NotPresent)?;
        if !unit.eime && apic >= 0xFF {
            return Err(VtdError::Unsupported("32-bit interrupt destinations"));
        }
        let (check, source) = match line.source {
            Some(Sender::Id(id)) => (SourceValidationType::VerifyRequesterId, id),
            Some(Sender::Buses(first, last)) => {
                (SourceValidationType::VerifyBusRange, u16::from(first) << 8 | u16::from(last))
            }
            None => (SourceValidationType::NoValidation, 0),
        };
        let entry = Irte::new_remapped()
            .with_present(true)
            .with_delivery_mode(DeliveryMode::Fixed)
            .with_trigger_mode_level(line.level)
            .with_vector(line.vector)
            // An xAPIC ID sits in bits 15:8 of the field.
            .with_destination(if unit.eime { apic } else { apic << 8 })
            .with_source_id(source)
            .with_source_qualifier(SourceQualifier::FullId)
            .with_source_validation(check);
        unit.set_entry(irq as u16, Some(entry))?;
        self.lines[irq] = Some(line);
        Ok(())
    }
}

/// All VT-d units of the machine.
pub struct Vtd {
    state: ksync::Mutex<State>,
    /// Registers of the units, for the interrupt: past the lock.
    registers: Vec<(Mmio, u64)>,
    /// What the firmware reserved, for the domains of drivers.
    regions: Vec<FirmwareRegion>,
    hhdm: HhdmView,
    alloc: &'static dyn SystemPageAllocator,
}

impl Vtd {
    /// Brings up every unit of the DMAR: from here on a device reaches
    /// only what it is given.
    pub fn init(
        dmar: &DmarTable<'_>,
        alloc: &'static dyn SystemPageAllocator,
        hhdm: HhdmView,
        platform: &Platform<'_>,
    ) -> Result<Self, VtdError> {
        let mut units = Vec::new();
        for drhd in dmar.drhd_units() {
            let unit = VtdUnit::new(drhd.register_base(), drhd.segment(), alloc, hhdm)?;
            if unit.is_none() {
                debug::log(&alloc::format!("vtd: no unit at {:#x}, its devices get no DMA\n", drhd.register_base()));
            }
            units.push(unit);
        }
        // One mode for all: an interrupt of any device can go to any CPU.
        let live = || units.iter().flatten();
        if live().next().is_none() {
            return Err(VtdError::NotPresent);
        }
        let eime = platform.x2apic && live().all(|u| u.ecap.extended_intr_mode());
        let topology = Topology::read(dmar, platform.bridge_buses);
        let ioapic = platform.ioapic.and_then(|id| topology.ioapic(id));
        if let (Some(id), Some((unit, None))) = (platform.ioapic, ioapic) {
            debug::log(&alloc::format!("vtd: IO-APIC {id} is not in the DMAR, taken as behind unit {unit}\n"));
        }
        let mut regions = reserved_regions(dmar, platform.bridge_buses, platform.ours);
        // The DMAR names the device, its requests come from the bridge.
        for at in 0..regions.len() {
            let region = regions[at];
            let single = region.segment == Some(0) && region.first == region.last;
            let who = Some(DeviceId::new(u32::from(region.first))).filter(|_| single);
            let Some(who) = who.and_then(platform.requesters) else { continue };
            regions.extend(who.ids()[1..].iter().map(|&id| FirmwareRegion { first: id, last: id, ..region }));
        }
        let mut state = State { units, topology, ioapic, lines: [None; LINES] };
        state.reserve(&regions)?;
        for unit in state.units.iter_mut().flatten() {
            unit.eime = eime;
            unit.enable()?;
        }
        let registers = state.units.iter().flatten().map(|u| (u.mmio, u.reg_base)).collect();
        Ok(Self { state: ksync::Mutex::new(state), registers, regions, hhdm, alloc })
    }

    /// The units take 32-bit destinations: x2APIC may go on.
    pub fn eime(&self) -> bool {
        self.state.lock().units.iter().flatten().all(|u| u.eime)
    }

    /// From now on refused DMA is seen: the units interrupt the CPU
    /// `apic`, and the timer looks into their records.
    pub fn watch_faults(&'static self, apic: u32) {
        self.route_faults(apic);
        crate::faults::watch(self);
    }

    fn route_faults(&self, apic: u32) {
        for unit in self.state.lock().units.iter_mut().flatten() {
            if !unit.route_faults(apic) {
                debug::log(&alloc::format!("vtd: unit {:#x} cannot interrupt CPU {apic}, polled\n", unit.reg_base));
            }
        }
    }

    /// Everything the unit remembers of a domain is dropped.
    pub fn flush_whole_domain(&self, domain: &dyn IommuDomain) -> Result<(), IommuError> {
        let mut state = self.state.lock();
        let (unit, did) = state.owner_of(domain.root().as_usize() as u64).ok_or(IommuError::NotBehind)?;
        let d = unit.iotlb(Granularity::Domain, did, 0, 0);
        Ok(unit.run(&[d])?)
    }

    /// After a map: only a unit in caching mode, or one that wants its
    /// write buffer flushed, has anything to forget.
    pub fn flush_domain_after_map(
        &self,
        domain: &dyn IommuDomain,
        iova: DmaAddress,
        len: usize,
    ) -> Result<(), IommuError> {
        let mut state = self.state.lock();
        let (unit, did) = state.owner_of(domain.root().as_usize() as u64).ok_or(IommuError::NotBehind)?;
        if !unit.cap.caching_mode() && !unit.cap.rwbf() {
            return Ok(());
        }
        Ok(unit.drop_range(did, iova.as_usize() as u64, len as u64)?)
    }

    /// After an unmap: the range is gone from the unit's caches, and the
    /// DMA that used it is over.
    pub fn flush_domain_after_unmap(
        &self,
        domain: &dyn IommuDomain,
        iova: DmaAddress,
        len: usize,
    ) -> Result<(), IommuError> {
        let mut state = self.state.lock();
        let (unit, did) = state.owner_of(domain.root().as_usize() as u64).ok_or(IommuError::NotBehind)?;
        Ok(unit.drop_range(did, iova.as_usize() as u64, len as u64)?)
    }

    /// The units, for the boot log.
    pub fn describe(&self) -> String {
        let mut s = String::new();
        let state = self.state.lock();
        for (i, slot) in state.units.iter().enumerate() {
            let Some(u) = slot else {
                let _ = write!(s, "vtd[{i}] absent; ");
                continue;
            };
            let version = u.r32(regs::VER);
            let _ = write!(
                s,
                "vtd[{i}] base={:#x} seg={} ver={}.{} dids={} mgaw={} levels={} named={} reserved={}{}{} gsts={:#x}; ",
                u.reg_base,
                u.segment,
                version >> 4 & 0xF,
                version & 0xF,
                u.cap.domain_ids(),
                u.cap.mgaw(),
                u.levels,
                state.topology.named_by(i),
                u.reserved.len(),
                if u.ecap.coherent() { "" } else { " non-coherent" },
                if u.cap.caching_mode() { " caching" } else { "" },
                u.r32(regs::GSTS)
            );
        }
        s
    }
}

impl FaultLog for Vtd {
    fn silence(&self) {
        for &(mmio, base) in &self.registers {
            // SAFETY: a live unit. IM is the register's only field that
            // can be written, so there is nothing to keep.
            unsafe { mmio.write32(base, regs::FECTL, FECTL_IM) };
        }
    }

    fn read_faults(&self, report: &mut Report<'_>, listen: bool) {
        // The interrupted code may hold the lock: then the next tick.
        if let Some(mut state) = self.state.try_lock() {
            state.units.iter_mut().flatten().for_each(|u| u.read_faults(report, listen));
        }
    }
}

impl IommuBackend for Vtd {
    fn manages(&self, dev: DeviceId) -> bool {
        self.state.lock().unit_of(dev).is_ok()
    }

    fn new_domain(&self, who: Requesters) -> Result<Box<dyn IommuDomain + Send>, IommuError> {
        let domain = Box::new(self.state.lock().unit_of(who.device())?.new_domain()?);
        with_regions(self, &self.regions, who, domain)
    }

    fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>) {
        let root = domain.root().as_usize() as u64;
        drop(domain);
        let levels = {
            let mut state = self.state.lock();
            let Some((unit, _)) = state.owner_of(root) else { return };
            unit.ids.remove(root);
            unit.levels
        };
        // SAFETY: `DomainTables` built the tree from pages of `alloc`; no
        // device is in the domain and the unit has forgotten it (the
        // trait's contract), and the domain itself is gone.
        unsafe { free_tree(root, levels, self.hhdm, self.alloc) };
    }

    fn attach(&self, who: Requesters, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        let root = domain.root().as_usize() as u64;
        let mut state = self.state.lock();
        // The bridges that sign for the device are above it, on the way to
        // the same unit.
        let unit = state.unit_of(who.device())?;
        let did = unit.ids.get(root).ok_or(IommuError::NotBehind)?.did;
        for &id in who.ids() {
            unit.set_context(id, Some((root, did)))?;
        }
        let d = unit.iotlb(Granularity::Domain, did, 0, 0);
        Ok(unit.run(&[d])?)
    }

    fn detach(&self, who: Requesters) -> Result<(), IommuError> {
        let mut state = self.state.lock();
        let unit = state.unit_of(who.device())?;
        // Every one of them, whatever became of the others.
        let mut result = Ok(());
        for &id in who.ids() {
            result = result.and(unit.set_context(id, unit.reserved_of(id)));
        }
        Ok(result?)
    }

    fn iova_window(&self, dev: DeviceId) -> (DmaAddress, usize) {
        let bits = self.state.lock().unit_of(dev).map_or(47, |u| u.address_bits().min(47));
        (DmaAddress::new(0x1000), (1 << bits) - 0x1000)
    }

    fn reserved(
        &self,
        who: Requesters,
        each: &mut dyn FnMut(u64, u64) -> Result<(), IommuError>,
    ) -> Result<(), IommuError> {
        reserved(&[MSI_WINDOW], &self.regions, who, each)
    }
}

// ---------- Interrupts ----------

/// The message that raises entry `index`: remappable format (bit 4), the
/// index in bits 19:5, no subhandle.
const fn message(index: u16) -> MsiMessage {
    MsiMessage { address: MSI_WINDOW.0 | 1 << 4 | (index as u64) << 5, data: 0 }
}

impl MsiController for Vtd {
    fn alloc_message(&self, irq: IrqId, apic: CpuId, source: Requesters) -> Result<MsiMessage, MsiError> {
        let index = irq.as_u32() as usize;
        if !irq.is_msi() {
            return Err(MsiError::InvalidIndex);
        }
        let mut state = self.state.lock();
        if state.lines[index].is_none() {
            let unit = state.topology.unit_of(source.device()).ok_or(MsiError::Unsupported)?;
            if state.units[unit].as_ref().is_none_or(|u| !u.answered()) {
                return Err(MsiError::Unsupported);
            }
            let line = Line {
                unit,
                source: Some(source.sender()),
                vector: crate::irq::msi_vector(irq.as_u32()),
                level: false,
            };
            if state.direct(index, line, apic.as_u32()).is_err() {
                // The unit may have seen the entry. The line's next owner
                // may be behind another one, so nothing would overwrite it.
                let gone = state.units[unit].as_mut().is_none_or(|u| u.set_entry(index as u16, None).is_ok());
                return Err(if gone { MsiError::Unsupported } else { MsiError::NotConfirmed });
            }
        }
        Ok(message(index as u16))
    }

    fn free_message(&self, irq: IrqId) -> Result<(), MsiError> {
        let index = irq.as_u32() as usize;
        let mut state = self.state.lock();
        let line = state.lines.get(index).copied().flatten().ok_or(MsiError::NotAllocated)?;
        let unit = state.units[line.unit].as_mut().ok_or(MsiError::NotAllocated)?;
        unit.set_entry(index as u16, None).map_err(|_| MsiError::Unsupported)?;
        state.lines[index] = None;
        Ok(())
    }

    fn route_message(&self, irq: IrqId, apic: CpuId) -> Result<(), MsiError> {
        let index = irq.as_u32() as usize;
        let mut state = self.state.lock();
        let line = state.lines.get(index).copied().flatten().ok_or(MsiError::NotAllocated)?;
        state.direct(index, line, apic.as_u32()).map_err(|_| MsiError::Unsupported)
    }
}

impl LineRemap for Vtd {
    fn direct(&self, line: u32, vector: u8, apic: u32, level: bool) -> Result<Named, IrqError> {
        if line >= MSI_IRQ_BASE {
            return Err(IrqError::InvalidIrq);
        }
        let mut state = self.state.lock();
        let (unit, source) = state.ioapic.ok_or(IrqError::Unsupported)?;
        state
            .direct(line as usize, Line { unit, source: source.map(Sender::Id), vector, level }, apic)
            .map_err(|_| IrqError::Unsupported)?;
        Ok(Named::by_index(line as u16))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::faults;
    use crate::dmar::tests::{buses, dmar, drhd, rmrr};
    use crate::test_support;
    use crate::vtd_model::*;
    use std::vec;
    use system_types::traits::iommu::DmaFlags;
    use system_types::traits::vm::{PageSize, PhysicalAddress};

    /// 00:02.0, behind the unit that serves nobody else.
    const GPU: u16 = 0x0010;
    /// 00:14.0 and 03:00.0, behind the unit for the rest.
    const USB: u16 = 0x00A0;
    const NIC: u16 = 0x0300;
    pub const IOAPIC: u16 = 0xF0F8;

    const RW: DmaFlags = DmaFlags::READ.union(DmaFlags::WRITE);

    pub struct Board {
        pub vtd: Vtd,
        gpu: Handle,
        pub rest: Handle,
    }

    /// A desktop board after its firmware: two units, both left running,
    /// the IO-APIC behind the second.
    fn board(gpu: Unit, rest: Unit, regions: &[Vec<u8>], x2apic: bool) -> Result<Board, VtdError> {
        test_support::setup();
        let (gpu_base, gpu) = plug(Device::Unit(gpu.used_by_firmware(GPU)));
        let (rest_base, rest) = plug(Device::Unit(rest.used_by_firmware(USB)));
        let mut table = vec![
            drhd(false, gpu_base, &[(1, 0, 0, &[2, 0])]),
            drhd(true, rest_base, &[(3, 2, 0xF0, &[31, 0])]),
        ];
        table.extend(regions.iter().cloned());
        let table = dmar(&table);
        let platform = Platform {
            x2apic,
            ioapic: Some(2),
            bridge_buses: &buses,
            requesters: &|dev| Some(test_support::requesters_of(dev)),
            ours: &|_, _| false,
        };
        let vtd = Vtd::init(
            &DmarTable::new(&table).unwrap(),
            test_support::alloc(),
            crate::state::hhdm(),
            &platform,
        )?;
        Ok(Board { vtd, gpu, rest })
    }

    pub fn desktop(regions: &[Vec<u8>]) -> Board {
        let unit = || Unit::new(DESKTOP_CAP, DESKTOP_ECAP);
        board(unit(), unit(), regions, true).unwrap()
    }

    fn dev(id: u16) -> Requesters {
        Requesters::alone(DeviceId::new(u32::from(id)))
    }

    /// What the kernel's bridge does for a driver.
    fn attach(vtd: &Vtd, id: u16) -> Box<dyn IommuDomain + Send> {
        let mut domain = vtd.new_domain(dev(id)).unwrap();
        vtd.attach(dev(id), &mut *domain).unwrap();
        domain
    }

    fn map(vtd: &Vtd, domain: &mut dyn IommuDomain, iova: u64, phys: u64, len: usize, rights: DmaFlags) {
        let at = DmaAddress::new(iova as usize);
        domain.map(at, PhysicalAddress::new(phys as usize), len, PageSize::Kb4, rights).unwrap();
        vtd.flush_domain_after_map(domain, at, len).unwrap();
    }

    fn unmap(vtd: &Vtd, domain: &mut dyn IommuDomain, iova: u64, len: usize) {
        let at = DmaAddress::new(iova as usize);
        domain.unmap(at, len).unwrap();
        vtd.flush_domain_after_unmap(domain, at, len).unwrap();
    }

    fn leave(vtd: &Vtd, id: u16, domain: Box<dyn IommuDomain + Send>) {
        vtd.detach(dev(id)).unwrap();
        vtd.flush_whole_domain(&*domain).unwrap();
        vtd.retire_domain(domain);
    }

    /// A driver's whole life with its device, on any kind of unit.
    fn a_driver_comes_and_goes(b: &Board) {
        let refused = |unit: Handle, id| {
            for address in [0, 0x5000, 0x3F000, 0x7000_0000] {
                for write in [false, true] {
                    let r = unit.unit(|u| u.dma(id, address, write));
                    assert!(matches!(r, Err(NO_ROOT | NO_CONTEXT)), "{id:#x} {address:#x}: {r:x?}");
                }
            }
        };
        refused(b.gpu, GPU);
        refused(b.rest, USB);
        refused(b.rest, NIC);
        for round in 0..3 {
            let mut usb = attach(&b.vtd, USB);
            let mut gpu = attach(&b.vtd, GPU);
            // The tables grow under a device that is already looking.
            let look = |unit: Handle, id, address, write| unit.unit(|u| u.dma(id, address, write));
            assert_eq!(look(b.rest, USB, 0x5000, false), Err(NO_READ), "round {round}");
            map(&b.vtd, &mut *usb, 0x5000, 0x1234_5000, 0x3000, RW);
            map(&b.vtd, &mut *usb, 0x8000, 0x5678_9000, 0x1000, DmaFlags::READ);
            map(&b.vtd, &mut *usb, 0x9000, 0x5678_A000, 0x1000, DmaFlags::WRITE);
            map(&b.vtd, &mut *gpu, 0x5000, 0x4000_0000, 0x1000, RW);
            assert_eq!(look(b.rest, USB, 0x7123, true), Ok(0x1234_7123));
            assert_eq!(look(b.rest, USB, 0x8010, false), Ok(0x5678_9010));
            assert_eq!(look(b.rest, USB, 0x8010, true), Err(NO_WRITE));
            assert_eq!(look(b.rest, USB, 0x9010, true), Ok(0x5678_A010));
            assert_eq!(look(b.rest, USB, 0x9010, false), Err(NO_READ));
            assert_eq!(look(b.rest, USB, 0xA000, false), Err(NO_READ));
            assert_eq!(look(b.gpu, GPU, 0x5000, true), Ok(0x4000_0000));
            assert_eq!(look(b.gpu, GPU, 0x6000, true), Err(NO_WRITE));
            refused(b.rest, NIC);
            // Exactly the unmapped range is gone, cached or not.
            unmap(&b.vtd, &mut *usb, 0x6000, 0x2000);
            assert_eq!(look(b.rest, USB, 0x5000, true), Ok(0x1234_5000));
            assert_eq!(look(b.rest, USB, 0x6000, true), Err(NO_WRITE));
            assert_eq!(look(b.rest, USB, 0x7123, true), Err(NO_WRITE));
            assert_eq!(look(b.rest, USB, 0x8010, false), Ok(0x5678_9010));
            // The same address again, another page.
            map(&b.vtd, &mut *usb, 0x6000, 0x7000_0000, 0x1000, RW);
            assert_eq!(look(b.rest, USB, 0x6000, true), Ok(0x7000_0000));
            leave(&b.vtd, USB, usb);
            refused(b.rest, USB);
            assert_eq!(look(b.gpu, GPU, 0x5000, true), Ok(0x4000_0000));
            leave(&b.vtd, GPU, gpu);
            refused(b.gpu, GPU);
        }
    }

    #[test]
    fn a_device_reaches_only_what_it_is_given() {
        let _arena = test_support::arena_lock();
        // Desktop chips; three levels only (Sandy Bridge); a unit that
        // snoops; one that also remembers absent entries (a hypervisor's);
        // one without page-selective invalidations.
        let kinds = [
            (DESKTOP_CAP, DESKTOP_ECAP),
            (DESKTOP_CAP & !CAP_SAGAW_48 | CAP_SAGAW_39, DESKTOP_ECAP & !ECAP_SC),
            (DESKTOP_CAP, DESKTOP_ECAP | ECAP_C),
            (DESKTOP_CAP | CAP_CM, DESKTOP_ECAP | ECAP_C),
            (DESKTOP_CAP & !CAP_PSI & !CAP_DRAIN, DESKTOP_ECAP),
        ];
        for (cap, ecap) in kinds {
            let b = board(Unit::new(cap, ecap), Unit::new(cap, ecap), &[], true).unwrap();
            a_driver_comes_and_goes(&b);
        }
    }

    #[test]
    fn a_wide_range_is_gone_after_one_flush() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[]);
        let mut usb = attach(&b.vtd, USB);
        // Two leaf tables and an end that no single small block covers.
        let (base, len) = (0x1F_D000u64, 0x40_5000usize);
        map(&b.vtd, &mut *usb, base, 0x1000_0000, len, RW);
        let pages = [0, 0x3000, 0x20_3000, len as u64 - 0x1000];
        for off in pages {
            assert_eq!(b.rest.unit(|u| u.dma(USB, base + off, true)), Ok(0x1000_0000 + off));
        }
        assert_eq!(b.rest.unit(|u| u.dma(USB, base + len as u64, true)), Err(NO_WRITE));
        unmap(&b.vtd, &mut *usb, base, len);
        for off in pages {
            assert_eq!(b.rest.unit(|u| u.dma(USB, base + off, true)), Err(NO_WRITE));
        }
    }

    #[test]
    fn the_window_ends_where_the_unit_stops_translating() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[]);
        let (base, len) = b.vtd.iova_window(dev(USB).device());
        assert_eq!((base.as_usize(), base.as_usize() + len), (0x1000, 1 << 39));
        let mut usb = attach(&b.vtd, USB);
        map(&b.vtd, &mut *usb, (1 << 39) - 0x1000, 0x5000_0000, 0x1000, RW);
        assert_eq!(b.rest.unit(|u| u.dma(USB, (1 << 39) - 1, true)), Ok(0x5000_0FFF));
        let beyond = usb.map(
            DmaAddress::new((1 << 39) - 0x1000),
            PhysicalAddress::new(0x5000_0000),
            0x2000,
            PageSize::Kb4,
            RW,
        );
        assert_eq!(beyond, Err(IommuError::OutOfRegion));
    }

    #[test]
    fn firmware_regions_are_there_with_and_without_a_driver() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[
            rmrr(0x7B00_0000, 0x7B00_1FFF, &[(1, 0, 0, &[2, 0])]),
            rmrr(0x7A10_0000, 0x7A10_0FFF, &[(1, 0, 0, &[20, 0])]),
        ]);
        let usb_sees = |address| b.rest.unit(|u| u.dma(USB, address, true));
        assert_eq!(usb_sees(0x7A10_0040), Ok(0x7A10_0040), "before any driver");
        assert_eq!(usb_sees(0x7B00_0000), Err(NO_WRITE), "another device's region");
        assert_eq!(b.gpu.unit(|u| u.dma(GPU, 0x7B00_1000, false)), Ok(0x7B00_1000));
        assert!(matches!(b.rest.unit(|u| u.dma(NIC, 0x7A10_0000, false)), Err(NO_ROOT | NO_CONTEXT)));

        let mut reserved = vec![];
        b.vtd.reserved(dev(USB), &mut |base, len| Ok(reserved.push((base, len)))).unwrap();
        assert_eq!(reserved, [(0xFEE0_0000, 0x10_0000), (0x7A10_0000, 0x1000)]);

        let mut domain = attach(&b.vtd, USB);
        map(&b.vtd, &mut *domain, 0x5000, 0x1234_5000, 0x1000, RW);
        assert_eq!(usb_sees(0x7A10_0040), Ok(0x7A10_0040), "the driver's domain has it");
        assert_eq!(usb_sees(0x5000), Ok(0x1234_5000));
        leave(&b.vtd, USB, domain);
        assert_eq!(usb_sees(0x7A10_0040), Ok(0x7A10_0040), "and it stays after the driver");
        assert_eq!(usb_sees(0x5000), Err(NO_WRITE), "the driver's memory does not");
    }

    #[test]
    fn only_the_owner_of_a_line_raises_it() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[]);
        let line = |n| IrqId::new(MSI_IRQ_BASE + n);
        let vector = |n| crate::irq::msi_vector(MSI_IRQ_BASE + n);
        let raise = |unit: Handle, id, m: MsiMessage| unit.unit(|u| u.interrupt(id, m.address, m.data));
        let to = |n, apic| Ok(Interrupt { vector: vector(n), apic, level: false });

        assert_eq!(b.vtd.alloc_message(IrqId::new(3), CpuId::new(0), dev(USB)), Err(MsiError::InvalidIndex));
        assert_eq!(raise(b.rest, USB, message(70)), Err(NO_IRTE), "the entry the firmware left");
        let usb = b.vtd.alloc_message(line(6), CpuId::new(4), dev(USB)).unwrap();
        let gpu = b.vtd.alloc_message(line(7), CpuId::new(5), dev(GPU)).unwrap();
        assert_eq!(raise(b.rest, USB, usb), to(6, 4));
        assert_eq!(raise(b.gpu, GPU, gpu), to(7, 5), "in the unit of its device");
        assert_eq!(raise(b.rest, NIC, usb), Err(WRONG_SOURCE));
        assert_eq!(raise(b.rest, USB ^ 1, usb), Err(WRONG_SOURCE), "another function");
        assert_eq!(raise(b.rest, USB, gpu), Err(NO_IRTE));
        let ordinary = MsiMessage { address: 0xFEE0_4000, data: 0x31 };
        assert_eq!(raise(b.rest, USB, ordinary), Err(ORDINARY_FORMAT), "a vector of its own choice");
        assert_eq!(b.vtd.alloc_message(line(6), CpuId::new(4), dev(USB)), Ok(usb), "asked again");

        b.vtd.route_message(line(6), CpuId::new(0x1_0002)).unwrap();
        assert_eq!(raise(b.rest, USB, usb), to(6, 0x1_0002));
        b.vtd.free_message(line(6)).unwrap();
        assert_eq!(raise(b.rest, USB, usb), Err(NO_IRTE));
        assert_eq!(b.vtd.free_message(line(6)), Err(MsiError::NotAllocated));
        assert_eq!(b.vtd.route_message(line(6), CpuId::new(1)), Err(MsiError::NotAllocated));
        // The line's next owner: another device, behind another unit.
        let again = b.vtd.alloc_message(line(6), CpuId::new(1), dev(GPU)).unwrap();
        assert_eq!(raise(b.gpu, GPU, again), to(6, 1));
        assert_eq!(raise(b.rest, USB, again), Err(NO_IRTE));
    }

    /// Two cards behind a PCIe-to-PCI bridge, and the ID it signs with.
    const CARD: u16 = 0x0508;
    const TWIN: u16 = 0x0510;
    const BRIDGE: u16 = 0x0500;

    #[test]
    fn a_card_behind_a_bridge_is_served_under_the_bridges_id() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[]);
        let asked = b.gpu.unit(|u| u.done.len());
        let look = |id, address| b.rest.unit(|u| u.dma(id, address, true));
        let raise = |id, m: MsiMessage| b.rest.unit(|u| u.interrupt(id, m.address, m.data));
        let line = |n| IrqId::new(MSI_IRQ_BASE + n);
        // First the one card, then the other: the bridge signs for both.
        for (card, phys, n) in [(CARD, 0x1234_5000, 30), (TWIN, 0x5678_9000, 31), (CARD, 0x4000_0000, 32)] {
            let who = test_support::requesters_of(DeviceId::new(u32::from(card)));
            let mut domain = b.vtd.new_domain(who).unwrap();
            b.vtd.attach(who, &mut *domain).unwrap();
            map(&b.vtd, &mut *domain, 0x5000, phys, 0x1000, RW);
            assert_eq!((look(BRIDGE, 0x5010), look(card, 0x5010)), (Ok(phys + 0x10), Ok(phys + 0x10)));
            assert!(look(card ^ 0x18, 0x5010).is_err(), "its neighbour's own ID");

            let m = b.vtd.alloc_message(line(n), CpuId::new(3), who).unwrap();
            let vector = crate::irq::msi_vector(MSI_IRQ_BASE + n);
            for id in [BRIDGE, card] {
                assert_eq!(raise(id, m), Ok(Interrupt { vector, apic: 3, level: false }));
            }
            assert_eq!(raise(USB, m), Err(WRONG_SOURCE), "from another bus");
            assert_eq!(raise(0x0600, m), Err(WRONG_SOURCE), "from the next one");
            b.vtd.free_message(line(n)).unwrap();
            assert_eq!(raise(BRIDGE, m), Err(NO_IRTE));

            b.vtd.detach(who).unwrap();
            b.vtd.flush_whole_domain(&*domain).unwrap();
            b.vtd.retire_domain(domain);
            assert!(look(BRIDGE, 0x5010).is_err() && look(card, 0x5010).is_err());
        }
        assert_eq!(b.gpu.unit(|u| u.done.len()), asked, "nothing for the other unit");
    }

    #[test]
    fn a_firmware_region_of_a_card_behind_a_bridge() {
        let _arena = test_support::arena_lock();
        // The scope starts on the card's own bus.
        let b = desktop(&[rmrr(0x7A10_0000, 0x7A10_0FFF, &[(1, 0, 5, &[1, 0])])]);
        let region = || b.rest.unit(|u| u.dma(BRIDGE, 0x7A10_0040, true));
        assert_eq!(region(), Ok(0x7A10_0040), "before any driver");
        let who = test_support::requesters_of(DeviceId::new(u32::from(CARD)));
        let mut domain = b.vtd.new_domain(who).unwrap();
        b.vtd.attach(who, &mut *domain).unwrap();
        assert_eq!(region(), Ok(0x7A10_0040), "the driver's domain has it");
        b.vtd.detach(who).unwrap();
        assert_eq!(region(), Ok(0x7A10_0040), "and it stays after the driver");
    }

    #[test]
    fn a_unit_is_asked_about_its_own_devices_only() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[]);
        let asked = |unit: Handle| unit.unit(|u| u.done.len());
        let before = asked(b.gpu);
        let mut usb = attach(&b.vtd, USB);
        map(&b.vtd, &mut *usb, 0x5000, 0x1234_5000, 0x1000, RW);
        unmap(&b.vtd, &mut *usb, 0x5000, 0x1000);
        let line = IrqId::new(MSI_IRQ_BASE + 20);
        b.vtd.alloc_message(line, CpuId::new(1), dev(USB)).unwrap();
        b.vtd.route_message(line, CpuId::new(2)).unwrap();
        b.vtd.free_message(line).unwrap();
        // The IO-APIC is behind the second unit too.
        b.vtd.direct(4, 0x24, 1, true).unwrap();
        leave(&b.vtd, USB, usb);
        assert_eq!(asked(b.gpu), before, "nothing for the other unit");
        let before = asked(b.rest);
        leave(&b.vtd, GPU, attach(&b.vtd, GPU));
        assert_eq!(asked(b.rest), before);
    }

    #[test]
    fn eight_bit_destinations_if_one_unit_knows_no_others() {
        let _arena = test_support::arena_lock();
        let old = Unit::new(DESKTOP_CAP, DESKTOP_ECAP & !ECAP_EIM);
        let b = board(old, Unit::new(DESKTOP_CAP, DESKTOP_ECAP), &[], true).unwrap();
        assert!(!b.vtd.eime(), "one mode for the machine");
        let line = IrqId::new(MSI_IRQ_BASE);
        let m = b.vtd.alloc_message(line, CpuId::new(0xAB), dev(USB)).unwrap();
        let seen = b.rest.unit(|u| u.interrupt(USB, m.address, m.data)).unwrap();
        assert_eq!(seen.apic, 0xAB);
        assert_eq!(b.vtd.route_message(line, CpuId::new(0x102)), Err(MsiError::Unsupported));
        let seen = b.rest.unit(|u| u.interrupt(USB, m.address, m.data)).unwrap();
        assert_eq!(seen.apic, 0xAB, "a refusal changes nothing");
        assert!(desktop(&[]).vtd.eime());
    }

    #[test]
    fn a_unit_that_is_not_there_costs_only_its_devices() {
        let _arena = test_support::arena_lock();
        let b = board(Unit::new(u64::MAX, u64::MAX), Unit::new(DESKTOP_CAP, DESKTOP_ECAP), &[], true).unwrap();
        assert!(!b.vtd.manages(dev(GPU).device()));
        assert_eq!(b.vtd.new_domain(dev(GPU)).err(), Some(IommuError::NotBehind));
        assert_eq!(
            b.vtd.alloc_message(IrqId::new(MSI_IRQ_BASE), CpuId::new(0), dev(GPU)),
            Err(MsiError::Unsupported)
        );
        assert!(b.vtd.manages(dev(USB).device()));
        leave(&b.vtd, USB, attach(&b.vtd, USB));
        let nobody = board(Unit::new(u64::MAX, u64::MAX), Unit::new(u64::MAX, u64::MAX), &[], true);
        assert_eq!(nobody.err(), Some(VtdError::NotPresent));
    }

    #[test]
    fn a_unit_the_kernel_cannot_rely_on_stops_the_boot() {
        let _arena = test_support::arena_lock();
        for (cap, ecap) in [
            (DESKTOP_CAP, DESKTOP_ECAP & !ECAP_QI),
            (DESKTOP_CAP, DESKTOP_ECAP & !ECAP_IR),
            (DESKTOP_CAP & !CAP_SAGAW_48, DESKTOP_ECAP),
        ] {
            let good = Unit::new(DESKTOP_CAP, DESKTOP_ECAP);
            let r = board(Unit::new(cap, ecap), good, &[], true);
            assert!(matches!(r, Err(VtdError::Unsupported(_))), "{cap:#x} {ecap:#x}");
        }
    }

    #[test]
    fn an_unconfirmed_invalidation_is_an_error_and_its_late_answer_is_no_ones() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[]);
        let mut usb = attach(&b.vtd, USB);
        map(&b.vtd, &mut *usb, 0x5000, 0x1234_5000, 0x2000, RW);
        assert_eq!(b.rest.unit(|u| u.dma(USB, 0x5000, true)), Ok(0x1234_5000));
        b.rest.unit(|u| u.deaf = true);
        let (at, page) = (DmaAddress::new(0x5000), 0x1000);
        usb.unmap(at, page).unwrap();
        assert_eq!(b.vtd.flush_domain_after_unmap(&*usb, at, page), Err(IommuError::NotFlushed));
        assert_eq!(b.rest.unit(|u| u.dma(USB, 0x5000, true)), Ok(0x1234_5000), "it still reaches the page");
        // Nothing more is queued: the ring of a dead unit does not wrap.
        for _ in 0..1000 {
            assert_eq!(b.vtd.flush_domain_after_unmap(&*usb, at, page), Err(IommuError::NotFlushed));
        }
        // Nothing new for it: there would be no way back.
        assert_eq!(b.vtd.new_domain(dev(USB)).err(), Some(IommuError::NotFlushed));
        let line = IrqId::new(MSI_IRQ_BASE);
        assert_eq!(b.vtd.alloc_message(line, CpuId::new(1), dev(USB)), Err(MsiError::Unsupported));
        assert_eq!(b.vtd.free_message(line), Err(MsiError::NotAllocated));
        // The other unit does not care.
        leave(&b.vtd, GPU, attach(&b.vtd, GPU));
        // It wakes up and answers what it was asked long ago.
        b.rest.unit(|u| u.wake());
        assert_eq!(b.rest.unit(|u| u.dma(USB, 0x5000, true)), Err(NO_WRITE));
        unmap(&b.vtd, &mut *usb, 0x6000, page);
        assert_eq!(b.rest.unit(|u| u.dma(USB, 0x6000, true)), Err(NO_WRITE));
        // It falls silent over the entry of a line.
        b.rest.unit(|u| u.deaf = true);
        assert_eq!(b.vtd.alloc_message(line, CpuId::new(1), dev(USB)), Err(MsiError::NotConfirmed));
        let next = IrqId::new(MSI_IRQ_BASE + 1);
        assert_eq!(b.vtd.alloc_message(next, CpuId::new(1), dev(USB)), Err(MsiError::Unsupported));
        b.rest.unit(|u| u.wake());
        assert!(b.vtd.alloc_message(next, CpuId::new(1), dev(USB)).is_ok());
    }

    #[test]
    fn faults_are_read_and_their_records_freed() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[]);
        for address in 0..5u64 {
            let _ = b.rest.unit(|u| u.dma(NIC, address << 12, false));
        }
        assert_eq!(b.rest.unit(|u| u.pending_faults()), (2, true), "two records and an overflow");
        let text = faults::read(&b.vtd, true);
        assert!(text.contains("vtd: 03:00.0 DMA read refused: addr=0x0"), "{text}");
        assert!(text.contains("more faults than records"), "{text}");
        assert_eq!(b.rest.unit(|u| u.pending_faults()), (0, false));
        // The interrupted code holds the lock: no waiting.
        let _ = b.rest.unit(|u| u.interrupt(NIC, 0xFEE0_0000, 0x31));
        let state = b.vtd.state.lock();
        assert_eq!(faults::read(&b.vtd, true), "");
        drop(state);
        assert_eq!(b.rest.unit(|u| u.pending_faults()).0, 1);
        assert!(faults::read(&b.vtd, true).contains("interrupt refused"));
        assert_eq!(b.rest.unit(|u| u.pending_faults()).0, 0);
    }

    #[test]
    fn a_refused_access_interrupts_once_until_the_next_look() {
        let _arena = test_support::arena_lock();
        // The CPU is named by 32 bits, or by 8.
        for (x2apic, apic) in [(true, 0x1_2345), (false, 5)] {
            let unit = || Unit::new(DESKTOP_CAP, DESKTOP_ECAP).with_old_errors();
            let b = board(unit(), unit(), &[], x2apic).unwrap();
            let told = |unit: Handle| unit.unit(|u| core::mem::take(&mut u.messages));
            let fault = |page: u64| assert!(b.rest.unit(|u| u.dma(NIC, page << 12, true)).is_err());
            b.vtd.route_faults(apic);
            faults::read(&b.vtd, true);
            assert_eq!((told(b.rest), told(b.gpu)), (vec![], vec![]), "the firmware's faults are read");
            let ours = Interrupt { vector: FAULT_VECTOR, apic, level: false };
            for round in 0..3 {
                (0..5).for_each(fault);
                assert_eq!(told(b.rest), [ours], "round {round}");
                // The interrupt comes while its lock is taken, then again.
                let state = b.vtd.state.lock();
                b.vtd.silence();
                faults::read(&b.vtd, false);
                drop(state);
                faults::read(&b.vtd, false);
                (0..50).for_each(|page| {
                    fault(page);
                    faults::read(&b.vtd, false);
                });
                fault(7);
                assert_eq!(told(b.rest), [], "a flood is silent");
                assert!(faults::read(&b.vtd, true).contains("0x7000"));
                assert_eq!(told(b.rest), [], "and read before the unit may interrupt again");
            }
            // One that comes between the reading and that moment.
            b.vtd.silence();
            fault(9);
            b.rest.write32(regs::FECTL, 0);
            assert_eq!(told(b.rest), [ours]);
            assert_eq!(told(b.gpu), []);
        }
    }

    #[test]
    fn a_cpu_the_unit_cannot_name_gets_no_interrupt() {
        let _arena = test_support::arena_lock();
        for apic in [0xFF, 0x105] {
            let unit = || Unit::new(DESKTOP_CAP, DESKTOP_ECAP);
            let b = board(unit(), unit(), &[], false).unwrap();
            b.vtd.route_faults(apic);
            faults::read(&b.vtd, true);
            assert!(b.rest.unit(|u| u.dma(NIC, 0x5000, true)).is_err());
            assert_eq!(b.rest.unit(|u| u.messages.len()), 0);
            assert!(faults::read(&b.vtd, true).contains("0x5000"), "the timer sees it");
        }
    }

    #[test]
    fn domain_ids_come_back_with_the_pages() {
        let _arena = test_support::arena_lock();
        // 4 bits of domain id: 15 domains at a time.
        let few = || Unit::new(DESKTOP_CAP & !7, DESKTOP_ECAP);
        let b = board(few(), few(), &[], true).unwrap();
        for _ in 0..100 {
            leave(&b.vtd, USB, attach(&b.vtd, USB));
        }
        let held: Vec<_> = (0..15).map(|_| b.vtd.new_domain(dev(USB)).unwrap()).collect();
        assert_eq!(b.vtd.new_domain(dev(USB)).err(), Some(IommuError::OutOfMemory));
        assert!(b.vtd.new_domain(dev(GPU)).is_ok(), "each unit has its own");
        test_support::alloc().take_freed();
        held.into_iter().for_each(|d| b.vtd.retire_domain(d));
        assert_eq!(test_support::alloc().take_freed().len(), 15);
        assert!(b.vtd.new_domain(dev(USB)).is_ok());
    }

    #[test]
    fn an_invalidation_block_covers_its_range() {
        assert_eq!(page_block(0x5000, 0x1000), Some((0x5000, 0)));
        assert_eq!(page_block(0x4000, 0x2000), Some((0x4000, 1)));
        assert_eq!(page_block(0x5000, 0x2000), Some((0x4000, 2)));
        assert_eq!(page_block(0x1F_F000, 0x2000), Some((0, 10)));
        assert_eq!(page_block(u64::MAX & !0xFFF, 0x2000), None);
    }
}
