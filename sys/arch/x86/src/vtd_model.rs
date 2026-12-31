//! A VT-d unit and an IO-APIC as their specifications describe them, for
//! the host tests: QEMU has one unit, no caches of its own that a test
//! could catch stale, and it snoops everything.
//!
//! The model is the strictest hardware the text allows: it remembers all
//! it has read until told to forget exactly that, takes a new table
//! pointer without dropping anything, refuses the ordinary interrupt
//! format, and (`ECAP.C` = 0) reads tables from memory past the CPU's
//! caches. What software must not do is an assertion.

#![cfg(test)]

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::vec::Vec;

use crate::test_support::memory64;

// Capability bits, by the numbers of the specification.
pub const CAP_ND_256: u64 = 2;
pub const CAP_PLMR: u64 = 1 << 5;
pub const CAP_CM: u64 = 1 << 7;
pub const CAP_SAGAW_39: u64 = 1 << 9;
pub const CAP_SAGAW_48: u64 = 1 << 10;
pub const CAP_PSI: u64 = 1 << 39;
pub const CAP_DRAIN: u64 = 0b11 << 54;
pub const ECAP_C: u64 = 1 << 0;
pub const ECAP_QI: u64 = 1 << 1;
pub const ECAP_IR: u64 = 1 << 3;
pub const ECAP_EIM: u64 = 1 << 4;
pub const ECAP_SC: u64 = 1 << 7;

/// MGAW of `bits` and MAMV of 9 (2 MiB blocks), two fault records at 0x200.
pub const fn cap_common(bits: u64) -> u64 {
    (bits - 1) << 16 | 9 << 48 | 1 << 40 | 0x20 << 24
}

/// A desktop chip: 39-bit addresses, four levels, no snooped walks.
pub const DESKTOP_CAP: u64 = CAP_ND_256 | CAP_PLMR | CAP_SAGAW_48 | CAP_PSI | CAP_DRAIN | cap_common(39);
pub const DESKTOP_ECAP: u64 = ECAP_QI | ECAP_IR | ECAP_EIM | ECAP_SC;

const TES: u32 = 1 << 31;
const RTPS: u32 = 1 << 30;
const QIES: u32 = 1 << 26;
const IRES: u32 = 1 << 25;
const IRTPS: u32 = 1 << 24;
const LEVELS: u32 = TES | QIES | IRES;

// Fault status: a fault is lost, one is recorded, the queue has stopped.
const PFO: u32 = 1 << 0;
const PPF: u32 = 1 << 1;
const IQE: u32 = 1 << 4;
const STATUS: u32 = 0x73;
// Fault event control: held back, waiting.
const IM: u32 = 1 << 31;
const IP: u32 = 1 << 30;

/// Fault reasons (table 24 of the specification).
pub const NO_ROOT: u8 = 0x01;
pub const NO_CONTEXT: u8 = 0x02;
pub const BAD_CONTEXT: u8 = 0x03;
pub const BEYOND_WIDTH: u8 = 0x04;
pub const NO_WRITE: u8 = 0x05;
pub const NO_READ: u8 = 0x06;
pub const BAD_ENTRY: u8 = 0x0C;
pub const PROTECTED: u8 = 0xFF;
pub const INDEX_OVER: u8 = 0x21;
pub const NO_IRTE: u8 = 0x22;
pub const BAD_IRTE: u8 = 0x24;
pub const ORDINARY_FORMAT: u8 = 0x25;
pub const WRONG_SOURCE: u8 = 0x26;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Interrupt {
    pub vector: u8,
    pub apic: u32,
    pub level: bool,
}

pub struct Unit {
    pub cap: u64,
    pub ecap: u64,
    gsts: u32,
    rtaddr: u64,
    root: u64,
    irta: u64,
    ir: u64,
    iqa: u64,
    iqh: u64,
    iqt: u64,
    pmen: u32,
    fsts: u32,
    fectl: u32,
    /// FEDATA, FEADDR, FEUADDR.
    event: [u32; 3],
    /// Messages the unit itself has sent.
    pub messages: Vec<Interrupt>,
    faults: [[u64; 2]; 2],
    contexts: BTreeMap<u16, [u64; 2]>,
    /// `(domain id, page)` → its leaf entry (0: known to be absent).
    pages: BTreeMap<(u16, u64), u64>,
    irtes: BTreeMap<u16, [u64; 2]>,
    /// Answers no wait descriptor.
    pub deaf: bool,
    /// Descriptors executed.
    pub done: Vec<[u64; 2]>,
}

impl Unit {
    pub fn new(cap: u64, ecap: u64) -> Self {
        Self {
            cap,
            ecap,
            gsts: 0,
            rtaddr: 0,
            root: 0,
            irta: 0,
            ir: 0,
            iqa: 0,
            iqh: 0,
            iqt: 0,
            pmen: 0,
            fsts: 0,
            fectl: IM,
            event: [0; 3],
            messages: Vec::new(),
            faults: [[0; 2]; 2],
            contexts: BTreeMap::new(),
            pages: BTreeMap::new(),
            irtes: BTreeMap::new(),
            deaf: false,
            done: Vec::new(),
        }
    }

    /// As a firmware leaves it that used the unit itself: everything on,
    /// a device mapped to all memory, an entry it may raise, protected
    /// regions closed.
    pub fn used_by_firmware(mut self, id: u16) -> Self {
        self.gsts = TES | RTPS | QIES | IRES | IRTPS;
        self.pmen = 1 << 31 | 1;
        self.contexts.insert(id, [0x6000_0000 | 1, 1 << 8 | 2]);
        for page in 0..0x40 {
            self.pages.insert((1, page), page << 12 | 3);
        }
        self.irtes.insert(70, [1 | 0x66 << 16, 0]);
        self
    }

    /// And did not look at its errors: a stopped queue, a lost fault, an
    /// interrupt of its own.
    pub fn with_old_errors(mut self) -> Self {
        self.fsts = PFO | PPF | IQE;
        self.faults[0] = [0x9000, 1 << 63 | 5 << 32 | 0x10];
        (self.fectl, self.event) = (0, [0x99, 0xFEE0_0000, 0]);
        self
    }

    fn coherent(&self) -> bool {
        self.ecap & ECAP_C != 0
    }

    fn word(&self, phys: u64) -> u64 {
        if self.coherent() { cached64(phys) } else { memory64(phys) }
    }

    fn read32(&self, off: u64) -> u32 {
        match off {
            0x00 => 0x10,
            0x1C => self.gsts,
            0x34 => self.fsts | self.first_fault() << 8,
            0x38 => self.fectl,
            0x64 => self.pmen,
            0x80 => self.iqh as u32,
            0x88 => self.iqt as u32,
            _ => panic!("no 32-bit register at {off:#x}"),
        }
    }

    fn read64(&self, off: u64) -> u64 {
        match off {
            0x08 => self.cap,
            0x10 => self.ecap,
            0xB0 => 0,
            0x200..0x220 => self.faults[(off - 0x200) as usize / 16][(off as usize / 8) & 1],
            _ => panic!("no 64-bit register at {off:#x}"),
        }
    }

    fn write64(&mut self, off: u64, v: u64) {
        match off {
            0x20 => {
                assert_eq!(v & 0xFFF, 0, "RTADDR: legacy tables, whole page");
                self.rtaddr = v;
            }
            0x90 => {
                assert!(self.gsts & QIES == 0, "the queue moves only while it is off");
                self.iqa = v;
            }
            0xB8 => self.irta = v,
            _ => panic!("no 64-bit register at {off:#x}"),
        }
    }

    fn write32(&mut self, off: u64, v: u32) {
        match off {
            0x18 => self.command(v),
            0x34 => {
                self.fsts &= !(v & (PFO | IQE | 0x60));
                self.settle();
            }
            0x38 => {
                assert_eq!(v & !IM, 0, "FECTL: reserved bits");
                self.fectl = self.fectl & !IM | v;
                self.send();
            }
            0x3C | 0x40 | 0x44 => {
                assert!(self.fectl & IM != 0, "the message changes while it may be sent");
                assert!(off != 0x44 || self.ecap & ECAP_EIM != 0, "FEUADDR is reserved here");
                self.event[(off - 0x3C) as usize / 4] = v;
            }
            0x64 => self.pmen = v & 1 << 31 | v >> 31,
            0x88 => {
                assert_eq!(v & 0xF, 0);
                let behind = |tail: u64, head: u64| (tail + 4096 - head) % 4096;
                let v = u64::from(v);
                assert!(behind(self.iqt, self.iqh) + behind(v, self.iqt) < 4096, "the ring overflows");
                self.iqt = v;
                self.drain();
            }
            0x20C | 0x21C => {
                let record = &mut self.faults[(off - 0x20C) as usize / 16];
                record[1] &= !(u64::from(v) << 32 & 1 << 63);
                if self.faults.iter().all(|f| f[1] >> 63 == 0) {
                    self.fsts &= !PPF;
                }
                self.settle();
            }
            _ => panic!("no 32-bit register at {off:#x}"),
        }
    }

    fn command(&mut self, v: u32) {
        let changed = (v ^ self.gsts) & LEVELS;
        let once = v & (1 << 30 | 1 << 24);
        assert_eq!(v & !(LEVELS | once), 0, "GCMD: unknown bits in {v:#x}");
        assert!(changed.count_ones() + once.count_ones() <= 1, "GCMD: one change at a time: {v:#x}");
        if changed & QIES != 0 {
            if v & QIES != 0 {
                assert_eq!(self.iqt, 0, "the queue starts at its head");
                self.iqh = 0;
            } else {
                assert_eq!(self.iqh, self.iqt, "the queue is stopped empty");
            }
        }
        self.gsts = self.gsts & !LEVELS | v & LEVELS;
        // The pointers are taken; nothing that was cached is dropped.
        if once & 1 << 30 != 0 {
            self.root = self.rtaddr;
            self.gsts |= RTPS;
        }
        if once & 1 << 24 != 0 {
            assert!(self.gsts & IRES == 0, "a new table under running interrupts");
            self.ir = self.irta;
            self.gsts |= IRTPS;
        }
    }

    fn drain(&mut self) {
        if self.gsts & QIES == 0 {
            assert_eq!(self.iqt, 0, "descriptors for a queue that is off");
            return;
        }
        while self.iqh != self.iqt {
            if self.deaf || self.fsts & IQE != 0 {
                return;
            }
            let at = (self.iqa & !0xFFF) + self.iqh;
            let d = [self.word(at), self.word(at + 8)];
            if !self.execute(d) {
                return self.condition(IQE);
            }
            self.done.push(d);
            self.iqh = (self.iqh + 16) % 4096;
        }
    }

    /// A deaf unit goes on where it stopped.
    pub fn wake(&mut self) {
        self.deaf = false;
        self.drain();
    }

    fn execute(&mut self, [w0, w1]: [u64; 2]) -> bool {
        let did = (w0 >> 16) as u16;
        let granularity = w0 >> 4 & 3;
        match w0 & 0xF {
            1 => match granularity {
                1 => self.contexts.clear(),
                2 => self.contexts.retain(|_, c| (c[1] >> 8) as u16 != did),
                3 => drop(self.contexts.remove(&((w0 >> 32) as u16))),
                _ => return false,
            },
            2 => {
                let drains = w0 >> 6 & 3;
                assert_eq!(drains, self.cap >> 54 & 3, "drain what the unit can drain, no more");
                match granularity {
                    1 => self.pages.clear(),
                    2 => self.pages.retain(|k, _| k.0 != did),
                    3 => {
                        let am = w1 & 0x3F;
                        let first = w1 >> 12;
                        if self.cap & CAP_PSI == 0 || am > self.cap >> 48 & 0x3F || first % (1 << am) != 0 {
                            return false;
                        }
                        self.pages.retain(|k, _| k.0 != did || k.1 >> am != first >> am);
                    }
                    _ => return false,
                }
            }
            4 if w0 & 1 << 4 == 0 => self.irtes.clear(),
            4 => {
                let (index, mask) = ((w0 >> 32) as u16, w0 >> 27 & 0x1F);
                self.irtes.retain(|k, _| k >> mask != index >> mask);
            }
            5 => {
                if w0 & 1 << 5 == 0 {
                    return false;
                }
                store32(w1 & !3, (w0 >> 32) as u32);
            }
            _ => return false,
        }
        true
    }

    /// A device's access: the physical address, or why it is refused.
    pub fn dma(&mut self, id: u16, address: u64, write: bool) -> Result<u64, u8> {
        let result = self.translate(id, address, write);
        if let Err(reason) = result {
            self.record(id, address & !0xFFF, reason, !write);
        }
        result
    }

    fn translate(&mut self, id: u16, address: u64, write: bool) -> Result<u64, u8> {
        if self.pmen & 1 != 0 {
            return Err(PROTECTED);
        }
        if self.gsts & TES == 0 {
            return Ok(address);
        }
        let caching = self.cap & CAP_CM != 0;
        let context = match self.contexts.get(&id) {
            Some(&context) => context,
            None => {
                let root = self.word(self.root + u64::from(id >> 8) * 16);
                if root & 1 == 0 {
                    return Err(NO_ROOT);
                }
                let at = (root & !0xFFF) + u64::from(id & 0xFF) * 16;
                let context = [self.word(at), self.word(at + 8)];
                if context[0] & 1 != 0 || caching {
                    self.contexts.insert(id, context);
                }
                context
            }
        };
        if context[0] & 1 == 0 {
            return Err(NO_CONTEXT);
        }
        let (width, did) = (context[1] & 7, (context[1] >> 8) as u16);
        // AW 1 — three levels (SAGAW bit 1), 2 — four (bit 2).
        if context[0] & 0b1100 != 0 || !(1..=2).contains(&width) || self.cap >> (8 + width) & 1 == 0 {
            return Err(BAD_CONTEXT);
        }
        if address >> ((self.cap >> 16 & 0x3F) + 1) != 0 {
            return Err(BEYOND_WIDTH);
        }
        let page = address >> 12;
        let leaf = match self.pages.get(&(did, page)) {
            Some(&leaf) => leaf,
            None => {
                let leaf = self.walk(context[0] & !0xFFF, width + 2, address)?;
                if leaf & 3 != 0 || caching {
                    self.pages.insert((did, page), leaf);
                }
                leaf
            }
        };
        if write && leaf & 2 == 0 {
            return Err(NO_WRITE);
        }
        if !write && leaf & 1 == 0 {
            return Err(NO_READ);
        }
        Ok((leaf & 0x000F_FFFF_FFFF_F000) + (address & 0xFFF))
    }

    fn walk(&self, root: u64, levels: u64, address: u64) -> Result<u64, u8> {
        let mut table = root;
        for level in (0..levels).rev() {
            let entry = self.word(table + (address >> (12 + 9 * level) & 0x1FF) * 8);
            if entry & 3 == 0 {
                return Ok(0);
            }
            // Bit 11 is snoop in a leaf, reserved without `ECAP.SC`;
            // bit 7 would be a large page.
            let snoop_ok = level == 0 && self.ecap & ECAP_SC != 0;
            if entry & 1 << 7 != 0 || (entry & 1 << 11 != 0 && !snoop_ok) || entry >> 52 != 0 {
                return Err(BAD_ENTRY);
            }
            if level == 0 {
                return Ok(entry);
            }
            table = entry & 0x000F_FFFF_FFFF_F000;
        }
        unreachable!()
    }

    /// A write to the interrupt window by a requester.
    pub fn interrupt(&mut self, id: u16, address: u64, data: u32) -> Result<Interrupt, u8> {
        assert_eq!(address >> 20, 0xFEE, "not an interrupt message");
        if self.gsts & IRES == 0 {
            return Ok(Interrupt { vector: data as u8, apic: (address >> 12) as u32 & 0xFF, level: data & 1 << 15 != 0 });
        }
        if address & 1 << 4 == 0 {
            // CFIS is never set by this driver, and EIME refuses it anyway.
            self.record(id, 0, ORDINARY_FORMAT, false);
            return Err(ORDINARY_FORMAT);
        }
        let subhandle = if address & 1 << 3 != 0 { data & 0xFFFF } else { 0 };
        let index = (address >> 5 & 0x7FFF | (address >> 2 & 1) << 15) + u64::from(subhandle);
        let fault = |unit: &mut Self, reason| {
            unit.record(id, index << 48, reason, false);
            Err(reason)
        };
        if index >= 2 << (self.ir & 0xF) {
            return fault(self, INDEX_OVER);
        }
        let index = index as u16;
        let entry = match self.irtes.get(&index) {
            Some(&entry) => entry,
            None => {
                let at = (self.ir & !0xFFF) + u64::from(index) * 16;
                let entry = [self.word(at), self.word(at + 8)];
                if entry[0] & 1 != 0 {
                    self.irtes.insert(index, entry);
                }
                entry
            }
        };
        if entry[0] & 1 == 0 {
            return fault(self, NO_IRTE);
        }
        if entry[0] & 0x7F00_8000 != 0 || entry[1] >> 20 != 0 {
            return fault(self, BAD_IRTE);
        }
        let source = entry[1] as u16;
        let ignored = [0u16, 0b100, 0b110, 0b111][(entry[1] >> 16 & 3) as usize];
        match entry[1] >> 18 & 3 {
            0 => {}
            1 if (source ^ id) & !ignored == 0 => {}
            1 => return fault(self, WRONG_SOURCE),
            2 if (source >> 8..=source & 0xFF).contains(&(id >> 8)) => {}
            2 => return fault(self, WRONG_SOURCE),
            _ => return fault(self, BAD_IRTE),
        }
        let eime = self.ir & 1 << 11 != 0;
        let apic = (entry[0] >> 32) as u32;
        let interrupt = Interrupt {
            vector: (entry[0] >> 16) as u8,
            apic: if eime { apic } else { apic >> 8 & 0xFF },
            level: entry[0] & 1 << 4 != 0,
        };
        if address & 1 << 3 == 0 && data != 0 {
            // An IO-APIC's: its entry must agree with the remapping one.
            assert_eq!((data as u8, data & 1 << 15 != 0), (interrupt.vector, interrupt.level));
        }
        Ok(interrupt)
    }

    fn first_fault(&self) -> u32 {
        self.faults.iter().position(|f| f[1] >> 63 != 0).unwrap_or(0) as u32
    }

    fn record(&mut self, id: u16, info: u64, reason: u8, read: bool) {
        match self.faults.iter_mut().find(|f| f[1] >> 63 == 0) {
            Some(free) => {
                *free = [info, 1 << 63 | u64::from(read) << 62 | u64::from(reason) << 32 | u64::from(id)];
                self.condition(PPF);
            }
            None => self.condition(PFO),
        }
    }

    // ---------- Its own interrupt (section 7.3) ----------

    /// Something to report: an interrupt, unless software has not dealt
    /// with the last one yet.
    fn condition(&mut self, status: u32) {
        let before = self.fsts;
        self.fsts |= status;
        if before & STATUS == 0 {
            self.fectl |= IP;
            self.send();
        }
    }

    /// Nothing is left to report.
    fn settle(&mut self) {
        if self.fsts & STATUS == 0 {
            self.fectl &= !IP;
        }
    }

    fn send(&mut self) {
        if self.fectl & (IM | IP) != IP {
            return;
        }
        self.fectl &= !IP;
        let [data, address, upper] = self.event;
        assert_eq!((address >> 20, address & 0xFFF, upper & 0xFF), (0xFEE, 0, 0));
        self.messages.push(Interrupt { vector: data as u8, apic: address >> 12 & 0xFF | upper, level: false });
    }

    /// Fault records in use and the overflow bit.
    pub fn pending_faults(&self) -> (usize, bool) {
        (self.faults.iter().filter(|f| f[1] >> 63 != 0).count(), self.fsts & 1 != 0)
    }
}

/// The IO-APIC: an index and a data register over its real ones.
pub struct IoApicModel {
    selected: u32,
    regs: [u32; 0x40],
}

/// A level interrupt of the line is on its way or being served.
const REMOTE_IRR: u32 = 1 << 14;

impl IoApicModel {
    pub fn new() -> Self {
        Self::of_version(0x20)
    }

    pub fn of_version(version: u32) -> Self {
        let mut regs = [0; 0x40];
        regs[1] = 23 << 16 | version;
        for line in 0..24 {
            // The firmware left the lines open.
            regs[0x10 + line * 2] = 0x30 + line as u32;
        }
        Self { selected: 0, regs }
    }

    /// The message a line sends, `None` while it is masked.
    pub fn raise(&self, line: usize) -> Option<(u64, u32)> {
        let low = self.regs[0x10 + line * 2];
        let high = self.regs[0x11 + line * 2];
        let address = 0xFEE0_0000 | u64::from(high >> 16) << 4 | u64::from(low >> 11 & 1) << 2;
        let data = low & 0x700 | low & 0xFF | low & 1 << 15;
        (low & 1 << 16 == 0).then_some((address, data))
    }

    /// The same for a line that is asserted: a level one does not send
    /// again before it is told the end of the interrupt.
    pub fn fire(&mut self, line: usize) -> Option<(u64, u32)> {
        let message = self.raise(line)?;
        let low = &mut self.regs[0x10 + line * 2];
        if *low & REMOTE_IRR != 0 {
            return None;
        }
        if *low & 1 << 15 != 0 {
            *low |= REMOTE_IRR;
        }
        Some(message)
    }

    pub fn entry(&self, line: usize) -> (u32, u32) {
        (self.regs[0x10 + line * 2], self.regs[0x11 + line * 2])
    }
}

pub enum Device {
    Unit(Unit),
    Amd(crate::amdvi_model::Unit),
    IoApic(IoApicModel),
}

/// A device on the test's bus.
#[derive(Clone, Copy)]
pub struct Handle(&'static Mutex<Device>);

static BUS: LazyLock<Mutex<BTreeMap<u64, &'static Mutex<Device>>>> = LazyLock::new(Default::default);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Puts a device at a register address no other test uses.
pub fn plug(device: Device) -> (u64, Handle) {
    let mut bus = lock(&BUS);
    // Above the arena: real memory accesses never go there.
    let base = 0xFED0_0000 + bus.len() as u64 * 0x1000;
    let slot: &'static Mutex<Device> = std::boxed::Box::leak(std::boxed::Box::new(Mutex::new(device)));
    bus.insert(base, slot);
    (base, Handle(slot))
}

/// The device whose registers start here.
pub fn at(phys: u64) -> Option<Handle> {
    lock(&BUS).get(&phys).map(|&slot| Handle(slot))
}

impl Handle {
    pub fn unit<R>(&self, f: impl FnOnce(&mut Unit) -> R) -> R {
        match &mut *lock(self.0) {
            Device::Unit(unit) => f(unit),
            _ => panic!("not a VT-d unit"),
        }
    }

    pub fn amd<R>(&self, f: impl FnOnce(&mut crate::amdvi_model::Unit) -> R) -> R {
        match &mut *lock(self.0) {
            Device::Amd(unit) => f(unit),
            _ => panic!("not an AMD-Vi unit"),
        }
    }

    pub fn ioapic<R>(&self, f: impl FnOnce(&mut IoApicModel) -> R) -> R {
        match &mut *lock(self.0) {
            Device::IoApic(ioapic) => f(ioapic),
            _ => panic!("not an IO-APIC"),
        }
    }

    pub fn read32(&self, off: u64) -> u32 {
        match &mut *lock(self.0) {
            Device::Unit(unit) => unit.read32(off),
            Device::Amd(unit) => unit.read64(off) as u32,
            Device::IoApic(io) if off == 0x10 => io.regs[io.selected as usize],
            Device::IoApic(_) => panic!("read at {off:#x}"),
        }
    }

    pub fn write32(&self, off: u64, v: u32) {
        match &mut *lock(self.0) {
            Device::Unit(unit) => unit.write32(off, v),
            Device::Amd(unit) => unit.write32(off, v),
            Device::IoApic(io) => match off {
                0x00 => io.selected = v,
                0x10 => {
                    let reg = &mut io.regs[io.selected as usize];
                    // Remote IRR is the chip's; an edge line has none.
                    let keep = if v & 1 << 15 != 0 { *reg & REMOTE_IRR } else { 0 };
                    *reg = v & !REMOTE_IRR | if io.selected >= 0x10 && io.selected % 2 == 0 { keep } else { 0 };
                }
                // The EOI register.
                0x40 if io.regs[1] & 0xFF >= 0x20 => {
                    for line in io.regs[0x10..].iter_mut().step_by(2).filter(|l| **l & 0xFF == v) {
                        *line &= !REMOTE_IRR;
                    }
                }
                _ => panic!("write at {off:#x}"),
            },
        }
    }

    pub fn read64(&self, off: u64) -> u64 {
        match &mut *lock(self.0) {
            Device::Unit(unit) => unit.read64(off),
            Device::Amd(unit) => unit.read64(off),
            Device::IoApic(_) => panic!("read at {off:#x}"),
        }
    }

    pub fn write64(&self, off: u64, v: u64) {
        match &mut *lock(self.0) {
            Device::Unit(unit) => unit.write64(off, v),
            Device::Amd(unit) => unit.write64(off, v),
            Device::IoApic(_) => panic!("write at {off:#x}"),
        }
    }
}

/// The driver stored a part of a device table entry: a unit that snoops
/// may read it now.
pub fn stored(p: *const u8) {
    let phys = (p as usize).wrapping_sub(crate::state::hhdm().base()) as u64;
    let slots: Vec<_> = lock(&BUS).values().copied().collect();
    for slot in slots {
        if let Device::Amd(unit) = &mut *lock(slot) {
            unit.stored(phys);
        }
    }
}

/// Memory as a snooping device sees it.
pub fn cached64(phys: u64) -> u64 {
    // SAFETY: the arena; the driver writes it with volatile stores.
    unsafe { core::ptr::read_volatile(crate::state::hhdm().ptr(phys as usize) as *const u64) }
}

/// A device's own write: always snooped.
fn store32(phys: u64, v: u32) {
    // SAFETY: the status word of the unit under test.
    unsafe { core::ptr::write_volatile(crate::state::hhdm().ptr(phys as usize) as *mut u32, v) }
}

/// The same for a quadword.
pub fn store64(phys: u64, v: u64) {
    // SAFETY: the arena: a status word or the event log.
    unsafe { core::ptr::write_volatile(crate::state::hhdm().ptr(phys as usize) as *mut u64, v) }
}
