//! drv-ps2 — the boot binary of the i8042 keyboard port: wires
//! [`drv_ps2::Controller`] to the tranche's port windows, serves the
//! input class's driver plane on its door, and feeds the source ring.
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the session and ring windows) |
//! | `ROLE_DOORBELL` | the door Init handed SRV.Dev as an input provider (the input server's OPEN_SOURCE/OUTPUT arrive here under [`inputabi::ps2::SOURCE_BRAND`]) |
//! | `ROLE_POOL` | the frames of the source session, the descriptor page and the event ring |
//! | `ROLE_IOPORT` ×2 | data `0x60` (extra word `ROLE_PS2_DATA`) and command/status `0x64` (`ROLE_PS2_CMD`) |
//! | `ROLE_IRQ` | IRQ1 (badge = GSI) — optional: without it, or if the demux worker is refused, a 10 ms tick polls |
//!
//! Exit codes: 1 — the tranche is incomplete; 2 — the controller's
//! bring-up failed; 0x100+ — the loop's error word.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use drv_ps2::{Change, Controller, Keyboard, LedState, Ports};
use inputabi::{INPUT_CLASS_KEYBOARD, VOID_CAP};
use libdrv::inputsrc::{InputPlane, Layout as PlaneLayout, BUS_I8042};
use nomad::boot::plat;
use nomad::cap::{CapHandle, CapKind};
use nomad::demux::{self, DemuxLine, RealDemuxSys, SpawnPlan, Tick};
use nomad::server::{Handler, LoopError, Reply, ServerLoop};
use nomad::SysResult;

const HEAP_SIZE: usize = 64 * 1024;

struct Bump {
    offset: AtomicUsize,
    arena: UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: the arena is reached only through the atomic bump.
unsafe impl Sync for Bump {}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = self.arena.get() as usize;
        let mut old = self.offset.load(Ordering::Relaxed);
        loop {
            let start = (base + old).next_multiple_of(layout.align().max(1)) - base;
            let Some(next) = start.checked_add(layout.size()).filter(|&n| n <= HEAP_SIZE) else {
                return core::ptr::null_mut();
            };
            match self.offset.compare_exchange_weak(old, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return (base + start) as *mut u8,
                Err(seen) => old = seen,
            }
        }
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[global_allocator]
static HEAP: Bump = Bump { offset: AtomicUsize::new(0), arena: UnsafeCell::new([0; HEAP_SIZE]) };

fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize)
}

fn boot_fail(code: u64, msg: &[u8]) -> ! {
    nomad::log::log(msg);
    exit(code)
}

#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"ps2: panic");
    exit(8)
}

/// The windows of the source plane (below the loader's fixed area).
const SESSION_VA: usize = 0x0000_0002_3000_0000;
const SCRATCH_VA: usize = 0x0000_0002_3001_0000;
const RINGS_VA: usize = 0x0000_0002_3100_0000;

/// The demux words: the IRQ line's (its GSI rides the badge) and the
/// poll tick's. Must fit in 32 bits because `demux::irq_word` truncates
/// the line aux word to `u32`.
const LINE_TICK: u64 = 0xFFFF_FFFF;
/// The device key in the source plane (one keyboard port).
const KEY: (usize, usize) = (0, 0);

struct PortPair {
    data: CapHandle,
    cmd: CapHandle,
}

impl Ports for PortPair {
    fn status(&mut self) -> u8 {
        match nomad::ioport::read8(self.cmd, CapKind::Ref, 0) {
            SysResult::Ok(v) => v as u8,
            SysResult::Err(_) => 0,
        }
    }
    fn read(&mut self) -> u8 {
        match nomad::ioport::read8(self.data, CapKind::Ref, 0) {
            SysResult::Ok(v) => v as u8,
            SysResult::Err(_) => 0,
        }
    }
    fn command(&mut self, byte: u8) {
        let _ = nomad::ioport::write8(self.cmd, CapKind::Ref, 0, byte);
    }
    fn write(&mut self, byte: u8) {
        let _ = nomad::ioport::write8(self.data, CapKind::Ref, 0, byte);
    }
}

struct Driver {
    ctl: Controller<PortPair>,
    kbd: Keyboard,
    leds: LedState,
    plane: InputPlane,
    irq: Option<CapHandle>,
    freq: u64,
    changes: [(u16, u32, i32); 64],
}

impl Driver {
    fn now_ns(&self) -> u64 {
        let ticks = match nomad::time::time_now() {
            SysResult::Ok(t) => t as u128,
            SysResult::Err(_) => 0,
        };
        (ticks * 1_000_000_000 / u128::from(self.freq.max(1))) as u64
    }

    /// Drains the controller into the source ring (bounded per pass so a
    /// stuck status register or key burst never starves the server loop).
    fn drain(&mut self) {
        let mut count = 0usize;
        let mut lost = false;
        let mut reset = false;
        for _ in 0..self.changes.len() {
            let Some(byte) = self.ctl.poll() else { break };
            if self.leds.on_byte(&mut self.ctl, byte) {
                continue;
            }
            match self.kbd.feed(byte) {
                Some(Change::Key { element, usage, value }) => {
                    self.changes[count] = (element, usage, value);
                    count += 1;
                }
                Some(Change::Overrun) => lost = true,
                Some(Change::Reset) => reset = true,
                None => {}
            }
        }
        if lost {
            nomad::log::log(b"ps2: keyboard overrun");
        }
        if reset {
            nomad::log::log(b"ps2: keyboard reset, rearming");
            let _ = self.ctl.rearm_keyboard();
            let mask = self.kbd.led_mask();
            if mask != 0 {
                self.leds.request(&mut self.ctl, mask);
            }
        }
        if count > 0 && self.plane.is_open() {
            let now = self.now_ns();
            // Every key change is its own frame: a press and a release
            // seen in one drain stay two reports, as the keyboard sent them.
            for i in 0..count {
                let one = [self.changes[i]];
                self.plane.emit(KEY, now, &one);
            }
        }
    }

    fn input_word(&mut self, data: [u64; 4], caps: [u64; 4]) {
        match data[0] {
            inputabi::INPUT_OP_OPEN_SOURCE => {
                let badged = caps[0];
                for &cap in &caps[1..] {
                    if cap != VOID_CAP && cap != 0 && cap != badged {
                        let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
                    }
                }
                if badged == VOID_CAP || !self.plane.open(badged) {
                    if badged != VOID_CAP && badged != 0 {
                        let _ = nomad::cap::cap_destroy(CapHandle(badged as usize));
                    }
                    nomad::log::log(b"ps2: OPEN_SOURCE: cannot connect");
                    return;
                }
                let _ = nomad::cap::cap_destroy(CapHandle(badged as usize));
                let elements = self.kbd.elements();
                if self.plane.register(KEY, "i8042 keyboard", BUS_I8042, (0, 0), INPUT_CLASS_KEYBOARD as u32, elements) {
                    nomad::log::log(b"ps2: keyboard registered");
                } else {
                    nomad::log::log(b"ps2: REGISTER refused");
                }
            }
            inputabi::INPUT_OP_OUTPUT => {
                let element = data[2] as u16;
                if let Some(mask) = self.kbd.output(element, data[3] as i32) {
                    self.leds.request(&mut self.ctl, mask);
                }
            }
            _ => {
                for cap in caps {
                    if cap != VOID_CAP && cap != 0 {
                        let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
                    }
                }
            }
        }
    }
}

impl Handler for Driver {
    fn notify(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) {
        self.input_word(data, caps);
    }

    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        // The driver plane has no calls toward the driver.
        self.input_word(data, caps);
        Reply::ok([data[1], inputabi::INPUT_E_BAD_OPCODE, 0, 0])
    }

    fn irq(&mut self, line: u64) {
        self.drain();
        if line == LINE_TICK {
            self.leds.on_tick(&mut self.ctl);
        } else if let Some(irq) = self.irq {
            let _ = nomad::sleep::irq_ack(irq, CapKind::Ref);
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // SAFETY: the loader mapped the tranche page at `arg0` before start.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        boot_fail(1, b"ps2: tranche incomplete");
    };
    let (Some(as_entry), Some(door), Some(pool)) = (
        tranche.first(nomad::tranche::ROLE_SELF_AS),
        tranche.first(nomad::tranche::ROLE_DOORBELL),
        tranche.first(nomad::tranche::ROLE_POOL),
    ) else {
        boot_fail(1, b"ps2: tranche lacks AS/door/pool");
    };
    let port = |role: u16| {
        tranche
            .all(nomad::tranche::ROLE_IOPORT)
            .find(|e| e.plat_aux() == role)
            .map(|e| CapHandle(e.handle as usize))
    };
    let (Some(data), Some(cmd)) = (port(plat::ROLE_PS2_DATA), port(plat::ROLE_PS2_CMD)) else {
        boot_fail(1, b"ps2: tranche lacks the port pair");
    };
    let irq_entry = tranche.first(nomad::tranche::ROLE_IRQ);
    let as_cap = CapHandle(as_entry.handle as usize);
    let door = CapHandle(door.handle as usize);
    let freq = match nomad::time::time_freq() {
        SysResult::Ok(f) => f as u64,
        SysResult::Err(_) => 1,
    };

    // Bring up with IRQ1 disabled first; enable CFG_IRQ_KBD only after
    // demux::spawn() has bound IRQ1 so no edge is lost before binding.
    let mut ctl = Controller::new(PortPair { data, cmd });
    let up = match ctl.bring_up(false) {
        Ok(up) => up,
        Err(e) => {
            use core::fmt::Write;
            let mut buf = [0u8; 64];
            struct Buf<'a>(&'a mut [u8], usize);
            impl core::fmt::Write for Buf<'_> {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    let b = s.as_bytes();
                    let n = b.len().min(self.0.len() - self.1);
                    self.0[self.1..self.1 + n].copy_from_slice(&b[..n]);
                    self.1 += n;
                    Ok(())
                }
            }
            let mut w = Buf(&mut buf, 0);
            let _ = write!(w, "ps2: controller bring-up failed: {:?}", e);
            let len = w.1;
            boot_fail(2, &buf[..len]);
        }
    };
    nomad::log::log(if up.keyboard { b"ps2: up (PNP0303), keyboard ok" } else { b"ps2: up (PNP0303), no BAT" });

    let mut server = match ServerLoop::bind_conveyed(door, as_cap) {
        Ok(l) => l,
        Err(_) => boot_fail(0x100, b"ps2: server loop refused"),
    };

    // The demux worker: IRQ1 when granted, and always a slow tick (a
    // lost edge must not freeze the keyboard; without the line the
    // tick is the whole delivery).
    let lines = irq_entry.map(|e| [DemuxLine { cap: CapHandle(e.handle as usize), kind: CapKind::Ref, line: e.badge }]);
    let period_ms = if lines.is_some() { 100 } else { 10 };
    let plan = SpawnPlan {
        as_cap,
        as_kind: CapKind::Ref,
        doorbell: door,
        doorbell_kind: CapKind::Ref,
        lines: lines.as_ref().map_or(&[], |l| l.as_slice()),
        prio: demux::DEFAULT_PRIO,
        tick: Some(Tick { period: (freq / 1000).max(1) * period_ms, line: LINE_TICK }),
    };
    let worker = demux::spawn(&mut RealDemuxSys, &plan);
    if worker.is_ok() && lines.is_some() {
        let _ = ctl.enable_irq();
    }
    nomad::log::log(match (&worker, &lines) {
        (Ok(_), Some(_)) => b"ps2: IRQ1 + tick",
        (Ok(_), None) => b"ps2: polled by tick",
        (Err(_), _) => b"ps2: demux refused, busy poll",
    });

    let mut driver = Driver {
        ctl,
        kbd: Keyboard::new(),
        leds: LedState::new(),
        plane: InputPlane::new(
            CapHandle(pool.handle as usize),
            as_cap,
            PlaneLayout { session_va: SESSION_VA, scratch_va: SCRATCH_VA, rings_va: RINGS_VA, rings: 1 },
        ),
        irq: irq_entry.map(|e| CapHandle(e.handle as usize)),
        freq,
        changes: [(0, 0, 0); 64],
    };

    if worker.is_ok() {
        let code = match server.run(&mut driver) {
            LoopError::Kernel(c) => 0x100 + c as u64,
            LoopError::Window(_) => 0x200,
            LoopError::Protocol => 0x201,
            LoopError::Closed => 0x202,
        };
        nomad::log::log(b"ps2: loop returned");
        exit(code);
    }
    loop {
        if server.poll_once(&mut driver).is_err() {
            boot_fail(0x203, b"ps2: poll failed");
        }
        driver.drain();
        let _ = nomad::task::task_yield();
    }
}
