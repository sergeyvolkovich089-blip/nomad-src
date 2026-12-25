//! The controller: bring-up, the ports' links, one command at a time.
//!
//! ## When something goes wrong
//!
//! A failed command stops the port's command engine before anyone sees the
//! error, so the shared buffer is free again. The next command brings the
//! port back: an engine restart if the disk itself reported the error, a link
//! reset otherwise. After a link reset the disk must be the one it was
//! ([`Identity`]), or the port is given up: writing to another disk would be
//! the worst this driver could do. An engine that will not stop makes the
//! whole controller [`broken`](Controller::broken); the driver then ends, and
//! the next run resets the controller.

use alloc::{rc::Rc, vec::Vec};
use core::cell::Cell;
use core::ptr::NonNull;
use core::sync::atomic::{Ordering, fence};
use core::time::Duration;

use crate::disk::Disk;
use crate::identify::{Identity, Unfit};
use crate::regs::*;

/// The controller's register file, the clock and the CPU's patience.
pub trait Hba {
    fn read(&self, reg: u32) -> u32;
    fn write(&self, reg: u32, value: u32);
    /// Time since some fixed moment.
    fn now(&self) -> Duration;
    /// Lets others run; `waited` is how long the present wait has lasted.
    fn rest(&self, waited: Duration);
}

/// Memory the CPU and the controller share: a command list, a table and a
/// receive area per port, then one data buffer.
pub struct Area {
    cpu: NonNull<u8>,
    device: u64,
}

const PORT_AREA: usize = 0x800;
const RECEIVED: usize = 0x400;
const TABLE: usize = 0x500;
const PRDT: usize = TABLE + 0x80;
const BUFFER: usize = 32 * PORT_AREA;

impl Area {
    pub const BYTES: usize = BUFFER + Self::BUFFER_BYTES;
    /// The most one command moves.
    pub const BUFFER_BYTES: usize = 64 * 1024;

    /// # Safety
    ///
    /// `cpu` points to [`Self::BYTES`] zeroed bytes, page-aligned, used by
    /// nobody else for as long as the area lives; the controller reaches
    /// them, in one run, at `device`.
    pub unsafe fn new(cpu: NonNull<u8>, device: u64) -> Self {
        debug_assert!(device.is_multiple_of(4096));
        Self { cpu, device }
    }

    pub fn end(&self) -> u64 {
        self.device + Self::BYTES as u64
    }

    fn put(&self, at: usize, words: &[u32]) {
        assert!(at.is_multiple_of(4) && at + 4 * words.len() <= Self::BYTES);
        for (i, word) in words.iter().enumerate() {
            // SAFETY: in bounds and aligned; the area is ours.
            unsafe { self.cpu.as_ptr().add(at + 4 * i).cast::<u32>().write_volatile(word.to_le()) };
        }
    }

    fn get(&self, at: usize) -> u32 {
        assert!(at.is_multiple_of(4) && at + 4 <= Self::BYTES);
        // SAFETY: as in `put`.
        u32::from_le(unsafe { self.cpu.as_ptr().add(at).cast::<u32>().read_volatile() })
    }

    /// Only with no command under way.
    fn fill_buffer(&self, bytes: &[u8]) {
        assert!(bytes.len() <= Self::BUFFER_BYTES);
        // SAFETY: in bounds; no command runs, so the controller is not reading.
        unsafe { self.cpu.as_ptr().add(BUFFER).copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
    }

    fn take_buffer(&self, out: &mut [u8]) {
        assert!(out.len() <= Self::BUFFER_BYTES);
        // SAFETY: as in `fill_buffer`.
        unsafe { self.cpu.as_ptr().add(BUFFER).copy_to_nonoverlapping(out.as_mut_ptr(), out.len()) };
    }
}

/// Why a command did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The disk's own verdict: its status and error registers.
    Disk { status: u8, error: u8 },
    /// The way to the disk failed: the port's IS and SERR.
    Link { is: u32, serr: u32 },
    Timeout,
    /// Nothing was sent: no disk, another disk, or a broken controller.
    Absent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    /// The firmware does not give the controller up.
    Firmware,
    /// The controller does not come out of its reset.
    Reset,
    /// The shared memory lies above what the controller can address.
    Address,
}

/// What a port needs before its next command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Needs {
    Nothing,
    Engine,
    Link,
}

#[derive(Clone, Copy)]
pub(crate) enum Data<'a> {
    None,
    /// Bytes to receive into the buffer.
    In(usize),
    Out(&'a [u8]),
}

#[derive(Clone, Copy)]
pub(crate) struct Command<'a> {
    pub code: u8,
    pub lba: u64,
    pub sectors: u16,
    pub data: Data<'a>,
}

const IDENTIFY: Command<'static> = Command { code: ATA_IDENTIFY, lba: 0, sectors: 0, data: Data::In(512) };

const fn ms(count: u64) -> Duration {
    Duration::from_millis(count)
}

/// An engine stops within 500 ms (§10.1.2).
const ENGINE_LIMIT: Duration = ms(500);
/// A device answers a link reset within 10 ms; this is for the slow ones.
const HELLO_LIMIT: Duration = ms(500);
/// From the first sign of a device to a working link.
const LINK_LIMIT: Duration = ms(1000);
/// A disk that has to spin up first.
const READY_LIMIT: Duration = ms(30_000);
/// A read may meet a sector the disk tries hard to save.
const DATA_LIMIT: Duration = ms(30_000);
/// A whole cache of scattered writes.
const FLUSH_LIMIT: Duration = ms(60_000);
/// No new attempt later than this after the first one began.
const RETRY_LIMIT: Duration = ms(45_000);
const TRIES: usize = 3;

pub struct Controller<H> {
    hba: H,
    area: Area,
    /// One bit per port there is.
    ports: u32,
    broken: Cell<bool>,
}

/// Whether the controller takes addresses above 4 GiB: known before the
/// shared memory is mapped for it.
pub fn reaches_64_bits(hba: &impl Hba) -> bool {
    hba.read(CAP) & CAP_S64A != 0
}

impl<H: Hba> Controller<H> {
    /// Takes the controller over and resets it. `registers`: the length of
    /// its register file.
    pub fn start(hba: H, area: Area, registers: u64) -> Result<Rc<Self>, StartError> {
        if !reaches_64_bits(&hba) && area.end() > 1 << 32 {
            return Err(StartError::Address);
        }
        let mut ctl = Self { hba, area, ports: 0, broken: Cell::new(false) };
        let hba = &ctl.hba;
        if hba.read(CAP2) & CAP2_BOH != 0 && hba.read(BOHC) & BOHC_BOS != 0 {
            hba.write(BOHC, hba.read(BOHC) | BOHC_OOS);
            // 25 ms to answer, and 2 s more if it has work to finish.
            let free = || hba.read(BOHC) & BOHC_BOS == 0;
            ctl.wait(ms(25), || free() || hba.read(BOHC) & BOHC_BB != 0);
            if !ctl.wait(ms(2000), free) {
                return Err(StartError::Firmware);
            }
        }
        // The firmware may write these once; some controllers forget them.
        let ports = hba.read(PI);
        hba.write(GHC, GHC_AE);
        hba.write(GHC, GHC_AE | GHC_HR);
        if !ctl.wait(ms(1000), || hba.read(GHC) & GHC_HR == 0) {
            return Err(StartError::Reset);
        }
        // Interrupts stay off: completion is polled.
        hba.write(GHC, GHC_AE);
        if hba.read(PI) == 0 {
            hba.write(PI, ports);
        }
        let mut ports = hba.read(PI);
        if ports == 0 {
            ports = u32::MAX >> (31 - (hba.read(CAP) & CAP_NP));
        }
        let there = |port: &u32| u64::from(PORTS + (port + 1) * PORT_BYTES) <= registers;
        ctl.ports = (0..32).filter(there).fold(0, |all, port| all | 1 << port) & ports;
        Ok(Rc::new(ctl))
    }

    /// An engine would not stop: the controller may still use the buffer, so
    /// no command runs any more.
    pub fn broken(&self) -> bool {
        self.broken.get()
    }

    /// Every port with something on it, and the disk or what is wrong with
    /// it. `read_only`: the disks refuse writes and never see one.
    pub fn disks(self: &Rc<Self>, read_only: bool) -> Vec<(u32, Result<Disk<H>, Unusable>)> {
        let ports: Vec<_> = (0..32).filter(|port| self.ports & 1 << port != 0)
            .map(|port| Port::new(self.clone(), port))
            .collect();
        // All links at once: an empty port costs a wait.
        let stopped: Vec<_> = ports.into_iter().filter(|port| port.prepare()).collect();
        stopped.iter().for_each(|port| port.reset_link(true));
        self.pause(RESET_HOLD);
        stopped.iter().for_each(|port| port.reset_link(false));
        let begun = self.hba.now();
        let mut found = Vec::new();
        for port in stopped {
            if !port.link_up(begun) {
                port.stop();
                continue;
            }
            let number = port.number;
            found.push((number, match port.meet() {
                Ok(identity) => Ok(Disk::new(port, identity, read_only)),
                Err(why) => {
                    port.halt(Needs::Link);
                    Err(why)
                }
            }));
        }
        found
    }

    /// Waits until `done`, looking at least once after `limit`.
    fn wait(&self, limit: Duration, done: impl Fn() -> bool) -> bool {
        self.wait_from(self.hba.now(), limit, done)
    }

    fn wait_from(&self, begun: Duration, limit: Duration, done: impl Fn() -> bool) -> bool {
        loop {
            let waited = self.hba.now().saturating_sub(begun);
            if done() {
                return true;
            }
            if waited >= limit {
                return false;
            }
            self.hba.rest(waited);
        }
    }

    fn pause(&self, time: Duration) {
        let begun = self.hba.now();
        self.wait_from(begun, time, || self.hba.now().saturating_sub(begun) >= time);
    }
}

/// At least 1 ms (§10.4.2).
const RESET_HOLD: Duration = ms(2);

/// Why something on a port is no disk to serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// It never became ready.
    Silent,
    /// An optical drive, a port multiplier…: its signature.
    NoDisk(u32),
    Fault(Fault),
    Unfit(Unfit),
}

/// One port and what is known of its link.
pub(crate) struct Port<H> {
    ctl: Rc<Controller<H>>,
    number: u32,
    needs: Cell<Needs>,
    /// The link failed without our doing since this was last asked.
    dropped: Cell<bool>,
}

impl<H: Hba> Port<H> {
    fn new(ctl: Rc<Controller<H>>, number: u32) -> Self {
        Self { ctl, number, needs: Cell::new(Needs::Link), dropped: Cell::new(false) }
    }

    fn read(&self, reg: u32) -> u32 {
        self.ctl.hba.read(PORTS + self.number * PORT_BYTES + reg)
    }

    fn write(&self, reg: u32, value: u32) {
        self.ctl.hba.write(PORTS + self.number * PORT_BYTES + reg, value);
    }

    fn at(&self, offset: usize) -> usize {
        self.number as usize * PORT_AREA + offset
    }

    fn device(&self, offset: usize) -> [u32; 2] {
        let address = self.ctl.area.device + offset as u64;
        [address as u32, (address >> 32) as u32]
    }

    /// Stops the command engine. The controller then no longer touches the
    /// buffer for this port.
    fn stop(&self) -> bool {
        self.write(CMD, self.read(CMD) & !CMD_ST);
        self.ctl.wait(ENGINE_LIMIT, || self.read(CMD) & CMD_CR == 0)
    }

    /// Points a port at its memory, with both engines stopped, and wakes
    /// the device behind it. `false`: the port is out of order.
    fn prepare(&self) -> bool {
        self.write(IE, 0);
        if !self.stop() {
            return false;
        }
        self.write(CMD, self.read(CMD) & !CMD_FRE);
        if !self.ctl.wait(ENGINE_LIMIT, || self.read(CMD) & CMD_FR == 0) {
            return false;
        }
        let [low, high] = self.device(self.at(0));
        self.write(CLB, low);
        self.write(CLBU, high);
        let [low, high] = self.device(self.at(RECEIVED));
        self.write(FB, low);
        self.write(FBU, high);
        self.write(SERR, u32::MAX);
        self.write(IS, u32::MAX);
        let cmd = self.read(CMD) & !CMD_ICC;
        self.write(CMD, cmd | CMD_ICC_ACTIVE | CMD_FRE | CMD_SUD | CMD_POD);
        true
    }

    fn reset_link(&self, on: bool) {
        self.write(SCTL, SCTL_AWAKE | if on { SCTL_RESET } else { 0 });
    }

    /// Whether the link came up after the reset that ended at `begun`.
    fn link_up(&self, begun: Duration) -> bool {
        let det = || self.read(SSTS) & SSTS_DET;
        self.ctl.wait_from(begun, HELLO_LIMIT, || det() != DET_NONE)
            && self.ctl.wait_from(begun, LINK_LIMIT, || det() == DET_UP)
    }

    /// Waits for a disk behind a fresh link and starts the engine.
    fn greet(&self) -> Result<(), Unusable> {
        if !self.ctl.wait(READY_LIMIT, || self.read(TFD) & (TFD_BSY | TFD_DRQ) == 0) {
            return Err(Unusable::Silent);
        }
        let signature = self.read(SIG);
        if signature != SIG_DISK {
            return Err(Unusable::NoDisk(signature));
        }
        self.start_engine();
        Ok(())
    }

    fn start_engine(&self) {
        self.write(SERR, u32::MAX);
        self.write(IS, u32::MAX);
        self.write(CMD, self.read(CMD) | CMD_ST);
        self.needs.set(Needs::Nothing);
    }

    /// Who is behind a fresh link.
    fn meet(&self) -> Result<Identity, Unusable> {
        self.greet()?;
        let mut raw = [0; 512];
        // The disk may still be busy with itself after its first hello.
        self.exec(&IDENTIFY, READY_LIMIT).map_err(Unusable::Fault)?;
        self.ctl.area.take_buffer(&mut raw);
        Identity::parse(&raw).map_err(Unusable::Unfit)
    }

    /// Whether the link holds and did since the engine was started. If not,
    /// the disk may have lost its power, or been changed.
    fn link_held(&self) -> bool {
        let held = self.read(SERR) & SERR_LINK == 0 && self.read(SSTS) & SSTS_DET == DET_UP;
        if !held {
            self.dropped.set(true);
        }
        held
    }

    pub(crate) fn take_dropped(&self) -> bool {
        self.dropped.take()
    }

    /// Makes the port fit for a command to `disk`.
    fn revive(&self, disk: &Identity) -> Result<(), Fault> {
        if self.needs.get() != Needs::Link && !self.link_held() {
            self.halt(Needs::Link);
        }
        match self.needs.get() {
            Needs::Nothing => return Ok(()),
            Needs::Engine => {
                self.start_engine();
                return Ok(());
            }
            Needs::Link => {}
        }
        self.reset_link(true);
        self.ctl.pause(RESET_HOLD);
        self.reset_link(false);
        if self.link_up(self.ctl.hba.now()) && self.meet().as_ref() == Ok(disk) {
            return Ok(());
        }
        // Not this disk, or none: look again when asked again.
        self.halt(Needs::Link);
        Err(Fault::Absent)
    }

    /// Ends whatever the port was doing.
    fn halt(&self, needs: Needs) {
        self.needs.set(needs);
        if self.stop() {
            return;
        }
        // A link reset also frees an engine that waits for the device.
        self.reset_link(true);
        self.ctl.pause(RESET_HOLD);
        self.reset_link(false);
        self.needs.set(Needs::Link);
        if !self.ctl.wait(ENGINE_LIMIT, || self.read(CMD) & CMD_CR == 0) {
            self.ctl.broken.set(true);
        }
    }

    /// Sends one command and waits for its end. On an error the port is
    /// halted: the buffer is nobody's but ours when this returns.
    fn exec(&self, command: &Command<'_>, limit: Duration) -> Result<(), Fault> {
        let area = &self.ctl.area;
        if self.ctl.broken() {
            return Err(Fault::Absent);
        }
        let (bytes, out) = match command.data {
            Data::None => (0, false),
            Data::In(bytes) => (bytes, false),
            Data::Out(bytes) => {
                area.fill_buffer(bytes);
                (bytes.len(), true)
            }
        };
        assert!(bytes <= Area::BUFFER_BYTES && bytes.is_multiple_of(2));
        // The register FIS, host to device, "this is a command".
        let lba = command.lba.to_le_bytes();
        let count = command.sectors.to_le_bytes();
        let by_lba = if matches!(command.data, Data::None) || command.code == ATA_IDENTIFY { 0 } else { 1 << 6 };
        area.put(self.at(TABLE), &[
            u32::from_le_bytes([0x27, 0x80, command.code, 0]),
            u32::from_le_bytes([lba[0], lba[1], lba[2], by_lba]),
            u32::from_le_bytes([lba[3], lba[4], lba[5], 0]),
            u32::from_le_bytes([count[0], count[1], 0, 0]),
            0,
        ]);
        let [low, high] = self.device(BUFFER);
        area.put(self.at(PRDT), &[low, high, 0, (bytes as u32).saturating_sub(1)]);
        let [low, high] = self.device(self.at(TABLE));
        let regions = u32::from(bytes != 0);
        // Five words of FIS; the count of bytes moved starts from 0.
        area.put(self.at(0), &[5 | u32::from(out) << 6 | regions << 16, 0, low, high, 0, 0, 0, 0]);
        fence(Ordering::SeqCst);

        let begun = self.ctl.hba.now();
        self.write(CI, 1);
        let fault = loop {
            let running = self.read(CI) & 1 != 0;
            let is = self.read(IS);
            let tfd = self.read(TFD);
            let failed = tfd & TFD_BSY == 0 && tfd & (TFD_ERR | TFD_DF) != 0;
            if is & IS_TFES != 0 || (!running && failed) {
                break Fault::Disk { status: tfd as u8, error: (tfd >> 8) as u8 };
            }
            if is & IS_ERRORS != 0 || !self.link_held() {
                break Fault::Link { is, serr: self.read(SERR) };
            }
            if !running {
                fence(Ordering::SeqCst);
                if area.get(self.at(4)) as usize == bytes {
                    return Ok(());
                }
                break Fault::Link { is, serr: self.read(SERR) };
            }
            let waited = self.ctl.hba.now().saturating_sub(begun);
            if waited >= limit {
                break Fault::Timeout;
            }
            self.ctl.hba.rest(waited);
        };
        let answered = matches!(fault, Fault::Disk { .. }) && self.read(TFD) & (TFD_BSY | TFD_DRQ) == 0;
        self.halt(if answered { Needs::Engine } else { Needs::Link });
        Err(fault)
    }

    /// [`Self::exec`] on a port brought back first if need be. What the disk
    /// itself refuses is final; trouble on the way to it is tried again,
    /// except with a flush: once one has failed, a later success says
    /// nothing about the writes before it.
    pub(crate) fn run(&self, disk: &Identity, command: &Command<'_>) -> Result<(), Fault> {
        let flush = command.code == ATA_FLUSH;
        let limit = if flush { FLUSH_LIMIT } else { DATA_LIMIT };
        let begun = self.ctl.hba.now();
        let mut result = Err(Fault::Absent);
        for _ in 0..if flush { 1 } else { TRIES } {
            if self.ctl.broken() {
                return result;
            }
            self.revive(disk).map_err(|absent| result.err().unwrap_or(absent))?;
            result = self.exec(command, limit);
            let again = matches!(result, Err(Fault::Link { .. } | Fault::Timeout));
            if !again || self.ctl.hba.now().saturating_sub(begun) >= RETRY_LIMIT {
                break;
            }
        }
        result
    }

    pub(crate) fn take_buffer(&self, out: &mut [u8]) {
        self.ctl.area.take_buffer(out);
    }
}
