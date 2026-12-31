//! An AMD-Vi unit as its specification (48882, revision 3.10) describes
//! it, for the host tests: QEMU has one unit, snoops everything, stops
//! and starts at once and keeps no interrupt entry it has read.
//!
//! The model is the strictest hardware the text allows: it remembers all
//! it has read until told to forget exactly that, a new table pointer or
//! a switched-off unit drops nothing, a stopped buffer runs on for a
//! while, and without `Coherent` it reads memory past the CPU's caches.
//! What software must not do is an assertion. The numbers are the
//! specification's, not the driver's.

#![cfg(test)]

use std::collections::BTreeMap;
use std::vec::Vec;

use crate::test_support::memory64;
use crate::vtd_model::{Interrupt, cached64, store64};

// Extended features (MMIO 30h).
pub const EFR_XT: u64 = 1 << 2;
pub const EFR_IA: u64 = 1 << 6;
pub const EFR_GA: u64 = 1 << 7;

// Control (MMIO 18h).
const IOMMU_EN: u64 = 1 << 0;
const EVENT_LOG_EN: u64 = 1 << 2;
const EVENT_INT_EN: u64 = 1 << 3;
const COHERENT: u64 = 1 << 10;
const CMD_BUF_EN: u64 = 1 << 12;
const GA_EN: u64 = 1 << 17;
const XT_EN: u64 = 1 << 50;
const INT_CAP_XT_EN: u64 = 1 << 51;
/// What may change while the unit translates.
const LIVE: u64 = EVENT_LOG_EN | EVENT_INT_EN | CMD_BUF_EN | IOMMU_EN;

// Status (MMIO 2020h).
const EVENT_OVERFLOW: u64 = 1 << 0;
const EVENT_LOG_INT: u64 = 1 << 1;
const EVENT_LOG_RUN: u64 = 1 << 3;
const CMD_BUF_RUN: u64 = 1 << 4;

/// Event codes (section 2.5).
pub const ILLEGAL_DTE: u8 = 1;
pub const PAGE_FAULT: u8 = 2;
const ILLEGAL_COMMAND: u8 = 5;

const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;
const RIGHTS: u64 = 0b11 << 61;
const READ: u64 = 1 << 61;
const WRITE: u64 = 1 << 62;

pub struct Unit {
    pub efr: u64,
    /// Remembers that an entry was absent (`NpCache`).
    pub np_cache: bool,
    /// Sends a message for every event, not for the first since the
    /// status bit was cleared.
    pub chatty: bool,
    /// Reads of the status before a stopped buffer has really stopped.
    pub lag: u32,
    /// Fetches no commands.
    pub deaf: bool,
    devtab: u64,
    cmdbuf: u64,
    evtlog: u64,
    control: u64,
    status: u64,
    cmd: (u64, u64),
    evt: (u64, u64),
    xt_int: u64,
    /// Status reads left until the command buffer, the log stop.
    stopping: [Option<u32>; 2],
    entries: BTreeMap<u16, [u64; 4]>,
    /// `(domain, level, address above the table)` → a directory entry.
    dirs: BTreeMap<(u16, u64, u64), u64>,
    /// `(domain, page)` → the leaf with the rights of its whole path.
    pages: BTreeMap<(u16, u64), u64>,
    irtes: BTreeMap<(u16, u16), u128>,
    /// The table each live domain number stands for.
    roots: BTreeMap<u16, u64>,
    /// Commands executed.
    pub done: Vec<[u64; 2]>,
    /// Messages the unit itself has sent.
    pub messages: Vec<Interrupt>,
    /// Configuration space of the unit's own PCI function.
    pub config: [u32; 64],
}

/// Where the model's function keeps its capabilities.
pub const CAPABILITY: u16 = 0x40;
const MSI: usize = 0x64 / 4;

impl Unit {
    pub fn new(efr: u64) -> Self {
        let mut config = [0; 64];
        config[0] = 0x1419_1022;
        config[1] = 1 << 20; // a capability list
        config[0x34 / 4] = u32::from(CAPABILITY);
        config[CAPABILITY as usize / 4] = 0x0F | (MSI as u32 * 4) << 8 | 3 << 16;
        config[MSI] = 0x05 | 1 << 23; // 64-bit addresses, off
        Self {
            efr,
            np_cache: true,
            chatty: false,
            lag: 3,
            deaf: false,
            devtab: 0,
            cmdbuf: 0,
            evtlog: 0,
            control: 0,
            status: 0,
            cmd: (0, 0),
            evt: (0, 0),
            xt_int: 0,
            stopping: [None; 2],
            entries: BTreeMap::new(),
            dirs: BTreeMap::new(),
            pages: BTreeMap::new(),
            irtes: BTreeMap::new(),
            roots: BTreeMap::new(),
            done: Vec::new(),
            messages: Vec::new(),
            config,
        }
    }

    /// As a firmware leaves it that used the unit itself: translating,
    /// both buffers running and half used, `id` open to all memory
    /// through domain 1 and with an interrupt it may raise.
    pub fn used_by_firmware(mut self, id: u16) -> Self {
        self.control = IOMMU_EN | EVENT_LOG_EN | CMD_BUF_EN;
        self.status = EVENT_LOG_RUN | CMD_BUF_RUN | EVENT_LOG_INT;
        self.cmd = (0x40, 0x40);
        self.evt = (0x40, 0x80);
        self.entries.insert(id, [0b11 | 4 << 9 | 0x6000_0000 | RIGHTS, 1, 1 | 9 << 1 | 0x6100_0000 | 0b10 << 60, 0]);
        self.roots.insert(1, 0x6000_0000);
        for page in 0..0x40 {
            self.pages.insert((1, page), page << 12 | 1 | RIGHTS);
        }
        self.irtes.insert((id, 3), 1 | 0x66 << 16);
        self
    }

    fn word(&self, phys: u64) -> u64 {
        if self.control & COHERENT != 0 { cached64(phys) } else { memory64(phys) }
    }

    pub fn read64(&mut self, off: u64) -> u64 {
        match off {
            0x18 => self.control,
            0x30 => self.efr,
            0x2000 => self.cmd.0,
            0x2008 => self.cmd.1,
            0x2010 => self.evt.0,
            0x2018 => self.evt.1,
            0x2020 => {
                let status = self.status;
                for (left, run) in self.stopping.iter_mut().zip([CMD_BUF_RUN, EVENT_LOG_RUN]) {
                    match left {
                        Some(0) => {
                            self.status &= !run;
                            *left = None;
                        }
                        Some(n) => *n -= 1,
                        None => {}
                    }
                }
                status
            }
            _ => panic!("no register at {off:#x}"),
        }
    }

    /// The 32-bit half of a register the driver writes that way.
    pub fn write32(&mut self, off: u64, v: u32) {
        assert!((0x2000..0x2020).contains(&off) && off % 8 == 0, "no 32-bit register at {off:#x}");
        self.write64(off, u64::from(v));
    }

    pub fn write64(&mut self, off: u64, v: u64) {
        let commands = "the command buffer changes only when it has stopped";
        let events = "the event log changes only when it has stopped";
        match off {
            0x00 => {
                assert!(self.control & IOMMU_EN == 0, "a new device table under a running unit");
                self.devtab = v;
            }
            0x08 => {
                assert!(self.status & CMD_BUF_RUN == 0, "{commands}");
                assert_eq!(v >> 56 & 0xF, 8, "one page of commands");
                (self.cmdbuf, self.cmd) = (v, (0, 0));
            }
            0x10 => {
                assert!(self.status & EVENT_LOG_RUN == 0, "{events}");
                assert_eq!(v >> 56 & 0xF, 8, "one page of events");
                (self.evtlog, self.evt) = (v, (0, 0));
            }
            0x18 => self.set_control(v),
            0x170 => {
                assert!(self.efr & EFR_XT != 0, "no such register without XTSup");
                self.xt_int = v;
            }
            0x2000 => {
                assert!(self.status & CMD_BUF_RUN == 0, "{commands}");
                self.cmd.0 = v;
            }
            0x2008 => {
                assert!(v % 16 == 0 && v < 4096);
                let behind = |tail: u64, head: u64| (tail + 4096 - head) % 4096;
                assert!(behind(self.cmd.1, self.cmd.0) + behind(v, self.cmd.1) < 4096, "the ring overflows");
                self.cmd.1 = v;
                self.drain();
            }
            0x2010 => {
                let behind = |tail: u64, head: u64| (tail + 4096 - head) % 4096;
                let (head, tail) = self.evt;
                assert!(
                    self.status & EVENT_LOG_RUN == 0 || behind(v, head) <= behind(tail, head),
                    "events are read that were not written"
                );
                self.evt.0 = v;
            }
            0x2018 => {
                assert!(self.status & EVENT_LOG_RUN == 0, "{events}");
                self.evt.1 = v;
            }
            0x2020 => self.status &= !(v & (EVENT_OVERFLOW | EVENT_LOG_INT)),
            _ => panic!("no register at {off:#x}"),
        }
    }

    fn set_control(&mut self, v: u64) {
        let was = core::mem::replace(&mut self.control, v);
        assert!(v & GA_EN == 0 || self.efr & EFR_GA != 0, "GAEn is reserved here");
        assert!(v & (XT_EN | INT_CAP_XT_EN) == 0 || self.efr & EFR_XT != 0, "XTEn is reserved here");
        if was & v & IOMMU_EN != 0 {
            assert_eq!((was ^ v) & !(LIVE | INT_CAP_XT_EN), 0, "the unit's mode changes while it runs");
        }
        let on = |c: u64, bit: u64| c & IOMMU_EN != 0 && c & bit != 0;
        for (at, bit, run) in [(0, CMD_BUF_EN, CMD_BUF_RUN), (1, EVENT_LOG_EN, EVENT_LOG_RUN)] {
            if on(was, bit) && !on(v, bit) && self.status & run != 0 {
                assert!(
                    at == 0 || self.status & EVENT_OVERFLOW == 0,
                    "an overflown log is switched off after it has stopped"
                );
                self.stopping[at] = Some(self.lag);
            }
            if !on(was, bit) && on(v, bit) {
                assert!(self.status & run == 0, "started again before it has stopped");
                self.status |= run;
                if at == 1 {
                    self.status &= !EVENT_OVERFLOW;
                }
            }
        }
        self.drain();
    }

    // ---------- Commands ----------

    fn drain(&mut self) {
        while self.status & CMD_BUF_RUN != 0 && !self.deaf && self.cmd.0 != self.cmd.1 {
            let at = (self.cmdbuf & ADDRESS) + self.cmd.0;
            let command = [self.word(at), self.word(at + 8)];
            if !self.execute(command) {
                self.log(ILLEGAL_COMMAND, 0, 0, at);
                self.status &= !CMD_BUF_RUN;
                return;
            }
            self.done.push(command);
            self.cmd.0 = (self.cmd.0 + 16) % 4096;
        }
    }

    /// A deaf unit goes on where it stopped.
    pub fn wake(&mut self) {
        self.deaf = false;
        self.drain();
    }

    fn execute(&mut self, [w0, w1]: [u64; 2]) -> bool {
        let id = w0 as u16;
        let only_a_device = w0 & 0x0FFF_FFFF_FFFF_0000 == 0 && w1 == 0;
        match w0 >> 60 {
            1 => {
                if w0 >> 52 & 0xFF != 0 {
                    return false;
                }
                if w0 & 1 != 0 {
                    store64(w0 & 0x000F_FFFF_FFFF_FFF8, w1);
                }
            }
            2 if only_a_device => drop(self.entries.remove(&id)),
            3 => {
                let did = (w0 >> 32) as u16;
                if w0 & 0x0FFF_0000_FFFF_FFFF != 0 || w1 & 0xFFC != 0 {
                    return false;
                }
                // S: the first zero from bit 12 up gives the size.
                let first = w1 >> 12;
                let order = if w1 & 1 != 0 { (!first).trailing_zeros() + 1 } else { 0 };
                let hit = |page: u64| order >= 52 || page >> order == first >> order;
                self.pages.retain(|k, _| k.0 != did || !hit(k.1));
                if w1 & 2 != 0 {
                    let (low, high) = if order >= 52 { (0, u64::MAX) } else { (first >> order << order, first | (1 << order) - 1) };
                    self.dirs.retain(|k, _| {
                        let shift = 9 * k.1;
                        k.0 != did || k.2 > high >> shift || k.2 < low >> shift
                    });
                    let used = self.entries.values().any(|e| e[1] as u16 == did && e[0] >> 9 & 7 != 0);
                    if order >= 52 && !used {
                        self.roots.remove(&did);
                    }
                }
            }
            5 if only_a_device => self.irtes.retain(|k, _| k.0 != id),
            8 if w0 << 4 == 0 && w1 == 0 && self.efr & EFR_IA != 0 => {
                self.entries.clear();
                self.dirs.clear();
                self.pages.clear();
                self.irtes.clear();
                self.roots.clear();
            }
            _ => return false,
        }
        true
    }

    // ---------- Device table ----------

    /// The unit may read an entry between any two of the driver's stores.
    pub fn stored(&mut self, phys: u64) {
        let base = self.devtab & ADDRESS;
        let size = ((self.devtab & 0x1FF) + 1) << 12;
        if self.control & IOMMU_EN == 0 || self.control & COHERENT == 0 || !(base..base + size).contains(&phys) {
            return;
        }
        let at = phys & !31;
        let entry = [0, 8, 16, 24].map(|o| cached64(at + o));
        assert!(entry[0] & 1 != 0, "an entry that lets everything through");
        self.claim(&entry);
    }

    /// One domain number, one table: what is cached knows the number only.
    fn claim(&mut self, entry: &[u64; 4]) {
        if entry[0] & 0b11 != 0b11 || entry[0] >> 9 & 7 == 0 {
            return;
        }
        let (did, root) = (entry[1] as u16, entry[0] & ADDRESS);
        let known = *self.roots.entry(did).or_insert(root);
        assert_eq!(known, root, "domain {did} has two tables");
    }

    fn entry(&mut self, id: u16) -> Result<[u64; 4], u8> {
        let entry = match self.entries.get(&id) {
            Some(&entry) => entry,
            None => {
                assert!(u64::from(id) * 32 < ((self.devtab & 0x1FF) + 1) << 12, "a device beyond the table");
                let at = (self.devtab & ADDRESS) + u64::from(id) * 32;
                let entry = [0, 8, 16, 24].map(|o| self.word(at + o));
                self.entries.insert(id, entry);
                entry
            }
        };
        if entry[0] & 1 != 0 {
            let host = self.efr >> 10 & 3;
            // Reserved bits, guest translation and I/O space control this
            // unit does not have, a depth it does not walk.
            let bad = entry[0] & (1 << 63 | 0x1FF << 52 | 0x1FC) != 0
                || entry[1] & (!0 << 42 | 0xFFFF_0000 | 1 << 32) != 0
                || entry[1] >> 35 & 3 == 3
                || entry[0] >> 9 & 7 > 4 + host;
            if bad {
                return Err(ILLEGAL_DTE);
            }
        }
        if entry[2] & 1 != 0 {
            let bad = entry[2] >> 1 & 0xF >= 12
                || entry[2] >> 60 & 3 == 3
                || entry[2] & (1 << 59 | 3 << 52) != 0
                || entry[3] & 0x7FFF != 0;
            if bad {
                return Err(ILLEGAL_DTE);
            }
        }
        self.claim(&entry);
        Ok(entry)
    }

    // ---------- Memory ----------

    /// A device's access: the physical address, or why it is refused.
    pub fn dma(&mut self, id: u16, address: u64, write: bool) -> Result<u64, u8> {
        let result = self.translate(id, address, write);
        if let Err(code) = result {
            self.log(code, id, u32::from(write) << 21, address);
        }
        result
    }

    fn translate(&mut self, id: u16, address: u64, write: bool) -> Result<u64, u8> {
        if self.control & IOMMU_EN == 0 {
            return Ok(address);
        }
        let entry = self.entry(id)?;
        if entry[0] & 1 == 0 {
            return Ok(address);
        }
        if entry[0] & 2 == 0 {
            return Err(PAGE_FAULT);
        }
        let wanted = if write { WRITE } else { READ };
        if entry[0] & wanted == 0 {
            return Err(PAGE_FAULT);
        }
        let levels = entry[0] >> 9 & 7;
        if levels == 0 {
            return Ok(address);
        }
        if levels < 6 && address >> (12 + 9 * levels) != 0 {
            return Err(PAGE_FAULT);
        }
        let (did, page) = (entry[1] as u16, address >> 12);
        let leaf = match self.pages.get(&(did, page)) {
            Some(&leaf) => leaf,
            None => {
                let leaf = self.walk(did, entry[0] & ADDRESS, levels, page)?;
                if leaf & 1 != 0 || self.np_cache {
                    self.pages.insert((did, page), leaf);
                }
                leaf
            }
        };
        if leaf & 1 == 0 || leaf & wanted == 0 {
            return Err(PAGE_FAULT);
        }
        Ok((leaf & ADDRESS) + (address & 0xFFF))
    }

    fn walk(&mut self, did: u16, root: u64, levels: u64, page: u64) -> Result<u64, u8> {
        let (mut table, mut rights) = (root, RIGHTS);
        for level in (0..levels).rev() {
            let key = (did, level, page >> (9 * level));
            let known = if level > 0 { self.dirs.get(&key).copied() } else { None };
            let entry = known.unwrap_or_else(|| self.word(table + (page >> (9 * level) & 0x1FF) * 8));
            if level > 0 && (entry & 1 != 0 || self.np_cache) {
                self.dirs.insert(key, entry);
            }
            if entry & 1 == 0 {
                return Ok(0);
            }
            if entry >> 52 & 0x7F != 0 || entry >> 9 & 7 != level {
                return Err(PAGE_FAULT);
            }
            rights &= entry;
            table = entry & ADDRESS;
        }
        Ok(table | rights | 1)
    }

    // ---------- Interrupts ----------

    /// A write to the interrupt window by a requester.
    pub fn interrupt(&mut self, id: u16, address: u64, data: u32) -> Result<Interrupt, u8> {
        let result = self.remap(id, address, data);
        if let Err(code) = result {
            self.log(code, id, 1 << 19, address);
        }
        result
    }

    fn remap(&mut self, id: u16, address: u64, data: u32) -> Result<Interrupt, u8> {
        assert_eq!(address >> 20, 0xFEE, "not an interrupt message");
        let level = data & 1 << 15 != 0;
        let as_sent = Interrupt { vector: data as u8, apic: (address >> 12) as u32 & 0xFF, level };
        if self.control & IOMMU_EN == 0 {
            return Ok(as_sent);
        }
        let entry = self.entry(id)?;
        if entry[2] & 1 == 0 {
            return Ok(as_sent);
        }
        // Table 19: the type of the message is bits 10:8 of its data, and
        // only fixed and arbitrated ones have an entry — 512 of them.
        let passed = match data >> 8 & 7 {
            0 | 1 => match entry[2] >> 60 & 3 {
                0 => false,
                1 => true,
                _ => return self.remapped(id, entry[2], data as u16 & 0x1FF, level),
            },
            2 => panic!("an SMI"),
            5 => entry[2] >> 56 & 1 != 0,
            7 => entry[2] >> 57 & 1 != 0,
            _ => entry[2] >> 58 & 1 != 0,
        };
        if passed { Ok(as_sent) } else { Err(PAGE_FAULT) }
    }

    fn remapped(&mut self, id: u16, q2: u64, index: u16, level: bool) -> Result<Interrupt, u8> {
        if u64::from(index) >= 1 << (q2 >> 1 & 0xF) {
            return Err(PAGE_FAULT);
        }
        let wide = self.control & GA_EN != 0;
        let entry = match self.irtes.get(&(id, index)) {
            Some(&entry) => entry,
            None => {
                let table = q2 & 0x000F_FFFF_FFFF_FFC0;
                assert_eq!(table % 128, 0, "a table off its boundary");
                // Section 2.2.5.1: these walks are always coherent.
                let entry = if wide {
                    let at = table + u64::from(index) * 16;
                    u128::from(cached64(at)) | u128::from(cached64(at + 8)) << 64
                } else {
                    let at = table + u64::from(index) * 4;
                    u128::from((cached64(at & !7) >> (at % 8 * 8)) as u32)
                };
                self.irtes.insert((id, index), entry);
                entry
            }
        };
        // RemapEn; fixed or arbitrated; no guest mode.
        if entry & 1 == 0 || entry >> 3 & 0b11 != 0 || entry & 1 << 7 != 0 {
            return Err(PAGE_FAULT);
        }
        assert_eq!(entry & 0b110_0000, 0, "a physical destination, no EOI cycle");
        let (vector, apic, reserved) = if !wide {
            ((entry >> 16) as u8, (entry >> 8) as u32 & 0xFF, entry >> 24)
        } else if self.control & XT_EN != 0 {
            let apic = (entry >> 8) as u32 & 0xFF_FFFF | ((entry >> 120) as u32) << 24;
            ((entry >> 64) as u8, apic, entry >> 32 & 0xFFFF_FFFF | entry >> 72 & 0xFFFF_FFFF_FFFF)
        } else {
            ((entry >> 64) as u8, (entry >> 8) as u32 & 0xFF, entry >> 16 & 0xFFFF_FFFF_FFFF | entry >> 72)
        };
        if reserved != 0 {
            return Err(PAGE_FAULT);
        }
        let everyone = if self.control & XT_EN != 0 { u32::MAX } else { 0xFF };
        assert_ne!(apic, everyone, "an interrupt for every CPU");
        Ok(Interrupt { vector, apic, level })
    }

    // ---------- Events ----------

    fn log(&mut self, code: u8, id: u16, flags: u32, address: u64) {
        if self.status & EVENT_LOG_RUN == 0 || self.status & EVENT_OVERFLOW != 0 {
            self.status |= EVENT_OVERFLOW;
            return;
        }
        let next = (self.evt.1 + 16) % 4096;
        if next == self.evt.0 {
            self.status |= EVENT_OVERFLOW;
            self.stopping[1] = Some(self.lag);
            self.signal(true);
            return;
        }
        let at = (self.evtlog & ADDRESS) + self.evt.1;
        store64(at, u64::from(id) | u64::from(flags | u32::from(code) << 28) << 32);
        store64(at + 8, address);
        self.evt.1 = next;
        let first = self.status & EVENT_LOG_INT == 0;
        self.status |= EVENT_LOG_INT;
        self.signal(first);
    }

    fn signal(&mut self, risen: bool) {
        if self.control & EVENT_INT_EN == 0 || !(risen || self.chatty) {
            return;
        }
        let message = if self.control & INT_CAP_XT_EN != 0 {
            assert_eq!(self.xt_int & (1 << 2 | 1 << 40), 0, "one CPU by its number, fixed");
            Interrupt {
                vector: (self.xt_int >> 32) as u8,
                apic: (self.xt_int >> 8) as u32 & 0xFF_FFFF | ((self.xt_int >> 56) as u32) << 24,
                level: false,
            }
        } else if self.config[MSI] & 1 << 16 != 0 {
            let address = self.config[MSI + 1];
            assert_eq!((address >> 20, self.config[MSI + 2]), (0xFEE, 0));
            assert!(self.config[1] & 1 << 2 != 0, "a function that may not write sends no message");
            Interrupt { vector: self.config[MSI + 3] as u8, apic: address >> 12 & 0xFF, level: false }
        } else {
            return; // Section 2.8: silently dropped.
        };
        self.messages.push(message);
    }

    /// Events not read yet, and the overflow bit.
    pub fn pending_events(&self) -> (u64, bool) {
        ((self.evt.1 + 4096 - self.evt.0) % 4096 / 16, self.status & EVENT_OVERFLOW != 0)
    }

    /// The log takes events.
    pub fn logging(&self) -> bool {
        self.status & EVENT_LOG_RUN != 0 && self.status & EVENT_OVERFLOW == 0
    }

    /// The entry of `id` as the unit would read it now.
    pub fn entry_of(&self, id: u16) -> [u64; 4] {
        let at = (self.devtab & ADDRESS) + u64::from(id) * 32;
        [0, 8, 16, 24].map(|o| self.word(at + o))
    }
}
