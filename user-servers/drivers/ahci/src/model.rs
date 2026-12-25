//! A controller and its disks for the tests. It reads the command list,
//! the table and the FIS from the shared memory byte by byte, as the hardware
//! does, and stops the test at anything the specification forbids.

extern crate std;

use alloc::{collections::{BTreeMap, VecDeque}, rc::Rc, vec, vec::Vec};
use core::cell::RefCell;
use core::ptr::NonNull;
use core::time::Duration;
use std::alloc::Layout;

use crate::controller::{Area, Hba};
use crate::regs::*;

pub const DEVICE_BASE: u64 = 0x12_3450_0000;
const US: Duration = Duration::from_micros(1);
const MS: Duration = Duration::from_millis(1);

/// What goes wrong with a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// The disk reports an error; the command stays issued.
    Refused,
    /// The same, but the controller takes the command off the list and only
    /// the task file tells.
    RefusedQuietly,
    /// A damaged frame on the way (interface fatal error).
    Crc,
    /// No end at all.
    Never,
    /// As `Never`, and the engine does not stop before a link reset.
    Stuck,
    /// As `Never`, and the engine does not stop at all.
    StuckForGood,
    /// It ends well with half the bytes.
    Short,
    /// The disk loses its power for a moment.
    PowerCut,
}

#[derive(Clone)]
pub struct Drive {
    pub serial: u8,
    pub sectors: u64,
    pub sector: usize,
    pub signature: u32,
    /// From a link reset to the first answer.
    pub ready: Duration,
    pub flush: bool,
    pub media: BTreeMap<u64, Vec<u8>>,
    pub cache: BTreeMap<u64, Vec<u8>>,
    /// Each command that reached the disk: code, address, sectors.
    pub log: Vec<(u8, u64, u16)>,
    /// For the next commands, IDENTIFY not counted.
    pub troubles: VecDeque<Option<Trouble>>,
}

impl Drive {
    pub fn new(serial: u8, sectors: u64) -> Self {
        Self {
            serial, sectors, sector: 512, signature: SIG_DISK, ready: 5 * MS, flush: true,
            media: BTreeMap::new(), cache: BTreeMap::new(), log: Vec::new(), troubles: VecDeque::new(),
        }
    }

    /// A sector nobody wrote tells its own address.
    pub fn sector(&self, lba: u64) -> Vec<u8> {
        let blank = || lba.to_le_bytes().into_iter().cycle().take(self.sector).collect();
        self.cache.get(&lba).or_else(|| self.media.get(&lba)).cloned().unwrap_or_else(blank)
    }

    pub fn identify(&self) -> [u8; 512] {
        let mut words = [0u16; 256];
        words[0] = 0x0040;
        words[10..20].fill(u16::from_be_bytes([b'S', b'0' + self.serial]));
        words[27..47].fill(u16::from_be_bytes(*b"  "));
        words[27] = u16::from_be_bytes(*b"MO");
        words[28] = u16::from_be_bytes(*b"DE");
        words[29] = u16::from_be_bytes([b'L', b'0' + self.serial]);
        words[49] = 1 << 8;
        words[83] = 1 << 14 | 1 << 10 | u16::from(self.flush) << 13;
        for i in 0..4 {
            words[100 + i] = (self.sectors >> (16 * i)) as u16;
        }
        words[106] = 1 << 14 | 1 << 13 | 3 | if self.sector == 512 { 0 } else { 1 << 12 };
        words[117] = (self.sector / 2) as u16;
        let mut raw = [0; 512];
        for (bytes, word) in raw.chunks_mut(2).zip(words) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        raw[510] = 0xa5;
        raw[511] = raw[..511].iter().fold(0u8, |sum, b| sum.wrapping_add(*b)).wrapping_neg();
        raw
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    LinkUp,
    Hello,
    Finish,
    EngineOff,
    ReceiveOff,
}

#[derive(Default)]
struct Port {
    drive: Option<Drive>,
    cmd: u32,
    sctl: u32,
    ssts: u32,
    serr: u32,
    is: u32,
    tfd: u32,
    sig: u32,
    list: u64,
    received: u64,
    ci: u32,
    trouble: Option<Trouble>,
    reset_at: Duration,
    events: Vec<(Duration, Event)>,
}

pub struct State {
    pub now: Duration,
    memory: *mut u8,
    pub cap: u32,
    ghc: u32,
    pi: u32,
    /// The firmware's port map is gone after a reset.
    pub forgets_ports: bool,
    pub firmware_owns: bool,
    /// The firmware never lets go.
    pub firmware_stays: bool,
    bohc: u32,
    resets: Option<Duration>,
    ports: Vec<Port>,
}

#[derive(Clone)]
pub struct Model(pub Rc<RefCell<State>>);

impl Model {
    /// `ports`: what is plugged into each. The firmware left the first port
    /// running.
    pub fn new(ports: Vec<Option<Drive>>) -> Self {
        let layout = Layout::from_size_align(Area::BYTES, 4096).unwrap();
        // SAFETY: the size is not zero. Never freed: the tests are short.
        let memory = unsafe { std::alloc::alloc_zeroed(layout) };
        let count = ports.len() as u32;
        let mut ports: Vec<Port> = ports.into_iter().map(|drive| Port { drive, tfd: 0x7f, ..Port::default() }).collect();
        ports[0].cmd = CMD_ST | CMD_CR | CMD_FRE | CMD_FR;
        Model(Rc::new(RefCell::new(State {
            now: Duration::ZERO, memory, cap: CAP_S64A | (count - 1), ghc: GHC_AE,
            pi: u32::MAX >> (32 - count), forgets_ports: false, firmware_owns: false, firmware_stays: false,
            bohc: 0, resets: None, ports,
        })))
    }

    pub fn area(&self) -> Area {
        // SAFETY: `memory` is `Area::BYTES` long, aligned and leaked.
        unsafe { Area::new(NonNull::new(self.0.borrow().memory).unwrap(), DEVICE_BASE) }
    }

    pub fn drive<T>(&self, port: usize, f: impl FnOnce(&mut Drive) -> T) -> T {
        f(self.0.borrow_mut().ports[port].drive.as_mut().unwrap())
    }

    /// Pulls the plug of `port`, and puts `drive` in its place.
    pub fn replace(&self, port: usize, drive: Option<Drive>) {
        let mut state = self.0.borrow_mut();
        let now = state.now;
        state.ports[port].drive = drive;
        state.ports[port].power_cut(now);
    }

    pub fn log(&self, port: usize) -> Vec<(u8, u64, u16)> {
        self.drive(port, |drive| core::mem::take(&mut drive.log))
    }
}

impl Port {
    fn at(&mut self, when: Duration, event: Event) {
        self.events.push((when, event));
    }

    fn cancel(&mut self, events: &[Event]) {
        self.events.retain(|(_, e)| !events.contains(e));
    }

    fn power_cut(&mut self, now: Duration) {
        self.cancel(&[Event::LinkUp, Event::Hello, Event::Finish]);
        self.serr |= SERR_LINK;
        self.ssts = 0;
        self.tfd = 0x80;
        if let Some(drive) = &mut self.drive {
            drive.cache.clear();
            self.at(now + 20 * MS, Event::LinkUp);
        }
    }

    fn write_cmd(&mut self, now: Duration, value: u32) {
        let old = self.cmd;
        self.cmd = value & !(CMD_CR | CMD_FR) | old & (CMD_CR | CMD_FR);
        if value & CMD_ST != 0 && old & CMD_ST == 0 {
            assert!(value & CMD_FRE != 0 && old & CMD_CR == 0, "ST set too early: {old:x}");
            assert!(self.tfd & 0x88 == 0 && self.ssts & 0xf == 3, "ST set with the device busy");
            self.cmd |= CMD_CR;
        }
        if value & CMD_ST == 0 && old & CMD_ST != 0 {
            self.ci = 0;
            self.cancel(&[Event::Finish]);
            if !matches!(self.trouble, Some(Trouble::Stuck | Trouble::StuckForGood)) {
                self.at(now + MS, Event::EngineOff);
            }
        }
        if value & CMD_FRE != 0 {
            self.cancel(&[Event::ReceiveOff]);
            self.cmd |= CMD_FR;
        } else if old & CMD_FR != 0 {
            assert!(old & CMD_CR == 0, "FRE cleared with the engine running");
            self.at(now + MS, Event::ReceiveOff);
        }
    }

    fn write_sctl(&mut self, now: Duration, value: u32) {
        let (old, new) = (self.sctl & 0xf, value & 0xf);
        assert!(new <= 1);
        self.sctl = value;
        if new == 1 {
            assert!(self.cmd & CMD_ST == 0, "a link reset with ST set");
            self.cancel(&[Event::LinkUp, Event::Hello, Event::Finish]);
            self.reset_at = now;
            self.ssts = 0;
            self.tfd = 0x7f;
            if self.trouble == Some(Trouble::Stuck) {
                self.trouble = None;
                self.at(now, Event::EngineOff);
            }
        } else if old == 1 {
            assert!(now - self.reset_at >= MS, "the link reset is too short");
            if self.drive.is_some() {
                self.at(now + 10 * MS, Event::LinkUp);
            }
        }
    }
}

impl State {
    fn byte(&self, address: u64) -> u8 {
        let at = address.checked_sub(DEVICE_BASE).expect("an address below the shared memory") as usize;
        assert!(at < Area::BYTES, "an address above the shared memory");
        // SAFETY: in bounds of the leaked memory.
        unsafe { self.memory.add(at).read_volatile() }
    }

    fn word(&self, address: u64) -> u32 {
        u32::from_le_bytes(core::array::from_fn(|i| self.byte(address + i as u64)))
    }

    fn store(&self, address: u64, bytes: &[u8]) {
        for (i, byte) in bytes.iter().enumerate() {
            self.byte(address + i as u64);
            // SAFETY: `byte` has checked the bounds.
            unsafe { self.memory.add((address - DEVICE_BASE) as usize + i).write_volatile(*byte) };
        }
    }

    /// Starts what the list's first entry says.
    fn issue(&mut self, number: usize) {
        let port = &self.ports[number];
        assert!(port.cmd & CMD_CR != 0, "a command with the engine off");
        assert_eq!(port.ci, 0, "a command with another one running");
        let fis = self.word(self.command(number).1);
        assert_eq!(fis & 0xffff, 0x8027, "not a command FIS");
        let identify = (fis >> 16) as u8 == ATA_IDENTIFY;
        let now = self.now;
        let port = &mut self.ports[number];
        let Some(drive) = &mut port.drive else { return };
        port.ci = 1;
        port.tfd = 0x80;
        let trouble = if identify { None } else { drive.troubles.pop_front().flatten() };
        port.trouble = trouble;
        if !matches!(trouble, Some(Trouble::Never | Trouble::Stuck | Trouble::StuckForGood)) {
            port.at(now + 300 * US, Event::Finish);
        }
    }

    /// The first list entry's (flags, table, (address, bytes) of its regions).
    fn command(&self, number: usize) -> (u32, u64, Vec<(u64, usize)>) {
        let list = self.ports[number].list;
        let flags = self.word(list);
        assert_eq!(flags & 0xffbf, 5, "only the FIS length and the direction: {flags:x}");
        let table = u64::from(self.word(list + 8)) | u64::from(self.word(list + 12)) << 32;
        assert!(table.is_multiple_of(128));
        assert!((16..32).step_by(4).all(|at| self.word(list + at) == 0));
        let regions = (0..u64::from(flags >> 16)).map(|i| {
            let at = table + 0x80 + 16 * i;
            let count = self.word(at + 12);
            assert!(self.word(at + 8) == 0 && count >> 22 == 0 && count & 1 == 1, "region length {count:x}");
            let address = u64::from(self.word(at)) | u64::from(self.word(at + 4)) << 32;
            assert!(address.is_multiple_of(2));
            (address, count as usize + 1)
        });
        (flags, table, regions.collect())
    }

    fn finish(&mut self, number: usize) {
        let list = self.ports[number].list;
        let (flags, table, regions) = self.command(number);
        let fis: Vec<u8> = (0..20).map(|i| self.byte(table + i)).collect();
        let lba = [4, 5, 6, 8, 9, 10].iter().rev().fold(0, |lba, &i| lba << 8 | u64::from(fis[i]));
        let count = u16::from_le_bytes([fis[12], fis[13]]);
        assert!([3, 11, 14, 15, 16, 17, 18, 19].iter().all(|&i| fis[i] == 0), "{fis:?}");
        let length: usize = regions.iter().map(|r| r.1).sum();
        let out = flags & 1 << 6 != 0;
        let trouble = self.ports[number].trouble.take();
        let now = self.now;
        let mut port = core::mem::take(&mut self.ports[number]);
        let drive = port.drive.as_mut().unwrap();
        if fis[2] != ATA_IDENTIFY {
            drive.log.push((fis[2], lba, count));
        }
        let refused = matches!(trouble, Some(Trouble::Refused | Trouble::RefusedQuietly));
        let mut moved = length;
        match fis[2] {
            ATA_IDENTIFY => {
                assert!(length == 512 && !out);
                self.scatter(&regions, &drive.identify());
            }
            ATA_READ | ATA_WRITE => {
                assert_eq!(fis[7], 0x40, "not an LBA");
                assert!(count != 0 && length == usize::from(count) * drive.sector, "{count} sectors, {length} bytes");
                assert!(lba + u64::from(count) <= drive.sectors, "past the end");
                assert_eq!(out, fis[2] == ATA_WRITE, "the wrong direction");
                if trouble == Some(Trouble::Short) {
                    moved = length / 2;
                }
                // What goes wrong half-way has half its effect.
                let done = if trouble.is_some() { count / 2 } else { count };
                if out {
                    let bytes: Vec<u8> = regions.iter().flat_map(|&(at, n)| (0..n).map(move |i| at + i as u64))
                        .map(|at| self.byte(at)).collect();
                    for (i, sector) in bytes.chunks(drive.sector).take(done.into()).enumerate() {
                        drive.cache.insert(lba + i as u64, sector.to_vec());
                    }
                } else {
                    let bytes: Vec<u8> = (0..u64::from(done)).flat_map(|i| drive.sector(lba + i)).collect();
                    self.scatter(&regions, &bytes);
                }
            }
            ATA_FLUSH => {
                assert!(drive.flush && lba == 0 && count == 0 && length == 0 && !out);
                let cache = core::mem::take(&mut drive.cache);
                // An error: the disk drops what it could not write.
                if !refused {
                    drive.media.extend(cache);
                }
            }
            code => panic!("command {code:x}"),
        }
        if trouble == Some(Trouble::PowerCut) {
            port.power_cut(now);
        } else if trouble == Some(Trouble::Crc) {
            port.is |= 1 << 27;
            port.serr |= 1 << 21;
        } else {
            self.store(list + 4, &(moved as u32).to_le_bytes());
            port.tfd = if refused { 0x40 << 8 | 0x51 } else { 0x50 };
            if trouble != Some(Trouble::Refused) {
                port.ci = 0;
            }
            port.is |= match trouble {
                Some(Trouble::Refused) => IS_TFES,
                Some(Trouble::RefusedQuietly) => 0,
                _ => 1,
            };
        }
        self.ports[number] = port;
    }

    fn scatter(&self, regions: &[(u64, usize)], mut bytes: &[u8]) {
        for &(address, length) in regions {
            let (now, rest) = bytes.split_at(length.min(bytes.len()));
            self.store(address, now);
            bytes = rest;
        }
        assert!(bytes.is_empty());
    }

    fn run_events(&mut self) {
        if self.resets.is_some_and(|at| at <= self.now) {
            self.resets = None;
            self.ghc = 0;
        }
        loop {
            let due = |port: &Port| port.events.iter().map(|e| e.0).filter(|at| *at <= self.now).min();
            let Some((at, number)) = self.ports.iter().enumerate().filter_map(|(i, p)| Some((due(p)?, i))).min() else {
                return;
            };
            let port = &mut self.ports[number];
            let index = port.events.iter().position(|e| e.0 == at).unwrap();
            let event = port.events.remove(index).1;
            match event {
                Event::LinkUp => {
                    port.ssts = 0x123;
                    port.serr |= SERR_LINK;
                    port.tfd = 0x80;
                    let ready = port.drive.as_ref().unwrap().ready;
                    port.at(at + ready, Event::Hello);
                }
                Event::Hello => {
                    assert!(port.cmd & CMD_FR != 0, "nowhere to put the first FIS");
                    port.tfd = 0x0150;
                    port.sig = port.drive.as_ref().unwrap().signature;
                }
                Event::Finish => self.finish(number),
                Event::EngineOff => port.cmd &= !CMD_CR,
                Event::ReceiveOff => port.cmd &= !CMD_FR,
            }
        }
    }

    /// Hello needs a drive that is still there.
    fn drop_orphans(&mut self) {
        for port in self.ports.iter_mut().filter(|p| p.drive.is_none()) {
            port.cancel(&[Event::LinkUp, Event::Hello, Event::Finish]);
        }
    }
}

impl Hba for Model {
    fn read(&self, reg: u32) -> u32 {
        let state = self.0.borrow();
        if reg < PORTS {
            return match reg {
                CAP => state.cap,
                GHC => state.ghc,
                PI => state.pi,
                CAP2 => u32::from(state.firmware_owns) * CAP2_BOH,
                BOHC => state.bohc | u32::from(state.firmware_owns && (state.firmware_stays || state.bohc & BOHC_OOS == 0)),
                _ => panic!("register {reg:x}"),
            };
        }
        let port = &state.ports[((reg - PORTS) / PORT_BYTES) as usize];
        match (reg - PORTS) % PORT_BYTES {
            IS => port.is,
            CMD => port.cmd,
            TFD => port.tfd,
            SIG => port.sig,
            SSTS => port.ssts,
            SCTL => port.sctl,
            SERR => port.serr,
            CI => port.ci,
            other => panic!("port register {other:x}"),
        }
    }

    fn write(&self, reg: u32, value: u32) {
        let mut state = self.0.borrow_mut();
        let now = state.now;
        assert!(state.resets.is_none(), "a write during the reset");
        if reg < PORTS {
            match reg {
                GHC => {
                    assert!(value & GHC_AE != 0 && value & 2 == 0);
                    state.ghc = value;
                    if value & GHC_HR != 0 {
                        assert_eq!(state.bohc & BOHC_OOS != 0, state.firmware_owns, "the firmware was not asked");
                        state.resets = Some(now + 10 * MS);
                        if state.forgets_ports {
                            state.pi = 0;
                        }
                        for port in &mut state.ports {
                            *port = Port { drive: port.drive.take(), tfd: 0x7f, ..Port::default() };
                        }
                    }
                }
                PI => state.pi = value,
                BOHC => state.bohc = value & BOHC_OOS,
                _ => panic!("register {reg:x} = {value:x}"),
            }
            return;
        }
        let number = ((reg - PORTS) / PORT_BYTES) as usize;
        assert!(state.pi & 1 << number != 0, "a port there is not");
        let port = &mut state.ports[number];
        let (engine, receive) = (port.cmd & CMD_CR != 0, port.cmd & CMD_FR != 0);
        match (reg - PORTS) % PORT_BYTES {
            CLB if !engine => port.list = port.list >> 32 << 32 | u64::from(value),
            CLBU if !engine => port.list = u64::from(value) << 32 | port.list & 0xffff_ffff,
            FB if !receive => port.received = port.received >> 32 << 32 | u64::from(value),
            FBU if !receive => port.received = u64::from(value) << 32 | port.received & 0xffff_ffff,
            IS => port.is &= !value,
            IE => assert_eq!(value, 0),
            CMD => {
                if value & CMD_FRE != 0 {
                    assert!(port.list > DEVICE_BASE - 1 && port.list.is_multiple_of(1024));
                    assert!(port.received > DEVICE_BASE && port.received.is_multiple_of(256));
                }
                port.write_cmd(now, value);
            }
            SCTL => port.write_sctl(now, value),
            SERR => port.serr &= !value,
            CI => {
                assert_eq!(value, 1);
                state.issue(number);
            }
            other => panic!("port register {other:x} = {value:x}, engine {engine}"),
        }
    }

    fn now(&self) -> Duration {
        self.0.borrow().now
    }

    fn rest(&self, waited: Duration) {
        let mut state = self.0.borrow_mut();
        state.now += (waited / 8).clamp(10 * US, MS);
        state.drop_orphans();
        state.run_events();
    }
}

pub fn drives(ports: &[Option<&Drive>]) -> Vec<Option<Drive>> {
    let mut all = vec![None; ports.len()];
    for (slot, drive) in all.iter_mut().zip(ports) {
        *slot = drive.cloned();
    }
    all
}
