//! drv-power — тонкий загрузочный бинарник роли `power`: связывает шов
//! [`drv_power::Ports`] с окнами портов транша и обслуживает PLAT_ABI.
//!
//! | роль транша | полномочие |
//! |---|---|
//! | `ROLE_SELF_AS` | своё адресное пространство |
//! | `ROLE_DOORBELL` | дверь сервиса |
//! | `ROLE_IOPORT` × N | окна блока (PM1a/PM1b_CNT, сброс): роль и значение — в доп. слове `aux` |
//!
//! Коды выхода: 1 — неполный транш; 2 — ни одного окна известной роли;
//! 0x100+ — слово ошибки цикла.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use drv_power::{Block, Ports, Power, Window};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::server::{Handler, LoopError, Reply, ServerLoop};
use nomad::SysResult;

const HEAP_SIZE: usize = 16 * 1024;

struct Bump {
    offset: AtomicUsize,
    arena: UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: арена доступна только через атомарный bump.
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
    nomad::log::log(b"power: panic");
    exit(8)
}

/// Окна блока по ролям.
struct PortWindows {
    pm1a: Option<CapHandle>,
    pm1b: Option<CapHandle>,
    reset: Option<CapHandle>,
}

impl PortWindows {
    fn cap(&self, w: Window) -> Result<CapHandle, ()> {
        match w {
            Window::Pm1a => self.pm1a,
            Window::Pm1b => self.pm1b,
            Window::Reset => self.reset,
        }
        .ok_or(())
    }
}

impl Ports for PortWindows {
    fn read(&mut self, w: Window, width: u8) -> Result<u32, ()> {
        match nomad::ioport::read(self.cap(w)?, CapKind::Ref, 0, width) {
            SysResult::Ok(v) => Ok(v as u32),
            SysResult::Err(_) => Err(()),
        }
    }
    fn write(&mut self, w: Window, value: u32, width: u8) -> Result<(), ()> {
        match nomad::ioport::write(self.cap(w)?, CapKind::Ref, 0, value, width) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(_) => Err(()),
        }
    }
}

struct PowerHandler {
    power: Power<PortWindows>,
    /// The root's lane: it asks the file server to sync, and hands the
    /// word to srv-acpi, which does the firmware's way off (`_PTS`, S5)
    /// when it runs.
    parent: Option<CapHandle>,
}

/// The file server gets this long to put the volumes on their media: a
/// cheap stick may hold one flush for seconds. A dead one costs nothing
/// (the root answers for it), a stuck one costs all of it.
const SYNC_MS: usize = 30_000;
/// A machine still on this long after srv-acpi was asked is ours to switch
/// off by the bare PM1 write.
const ACPI_MS: usize = 3_000;
const STEP_MS: usize = 10;

/// Sleeps in short steps until `done` or for `ms`.
fn wait(ms: usize, mut done: impl FnMut() -> bool) -> bool {
    let sleeper = nomad::sleep::sleep_handle_create().ok().map(CapHandle);
    let clock = || nomad::time::time_now().ok();
    let mut finished = done();
    if let (Some(freq), Some(start), false) = (nomad::time::time_freq().ok(), clock(), finished) {
        let end = start.saturating_add(freq.saturating_mul(ms) / 1000);
        while let Some(now) = clock().filter(|&now| now < end && !finished) {
            let next = now.saturating_add(freq * STEP_MS / 1000);
            if sleeper.is_none_or(|s| nomad::sleep::sleep_wait_until(s, CapKind::Owned, next).ok().is_none()) {
                let _ = nomad::task::task_yield();
            }
            finished = done();
        }
    }
    if let Some(s) = sleeper {
        let _ = nomad::cap::cap_destroy_owned(s);
    }
    finished
}

impl PowerHandler {
    /// Asks srv-acpi for the firmware's way off and gives it its time.
    fn ask_acpi(&self) {
        let Some(parent) = self.parent else { return };
        let word = platabi::window::Request::PowerOff.encode() as usize;
        if nomad::ipc::ipc_try_send(parent, CapKind::Ref, word).ok().is_some() {
            wait(ACPI_MS, || false);
        }
    }

    /// Before the machine stops: every volume on its medium. A file server
    /// that does not answer costs the deadline, never the power-off.
    fn sync_volumes(&self) {
        let lane = nomad::ipc::ipc_channel_create(2).ok().map(CapHandle);
        let (Some(parent), Some(lane)) = (self.parent, lane) else {
            nomad::log::log(b"power: no lane to ask for a sync");
            return;
        };
        let rights = Rights::WRITE.union(Rights::TRANSFER);
        let ask = || {
            let word = platabi::window::Request::Sync.encode() as usize;
            let Some(reply) = nomad::cap::cap_mint(lane, CapKind::Owned, rights, 0).ok().map(CapHandle) else {
                return false;
            };
            let sent = nomad::ipc::ipc_try_send_cap(parent, CapKind::Ref, word, reply, CapKind::Ref, false);
            if sent.ok().is_none() {
                let _ = nomad::cap::cap_destroy(reply);
                return false;
            }
            true
        };
        // Asked again when the root's queue or the file server's was full.
        let mut asked = false;
        let synced = wait(SYNC_MS, || {
            asked = asked || ask();
            match nomad::ipc::ipc_try_recv(lane, CapKind::Owned).0 {
                SysResult::Ok(word) if word as u64 == platabi::window::WINDOW_OK => true,
                SysResult::Ok(_) => {
                    asked = false;
                    false
                }
                SysResult::Err(_) => false,
            }
        });
        if !synced {
            nomad::log::log(b"power: the volumes did not sync in time");
        }
        let _ = nomad::cap::cap_destroy_owned(lane);
    }
}

impl Handler for PowerHandler {
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        for cap in caps {
            if cap != platabi::VOID_CAP {
                let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
            }
        }
        match data[0] {
            platabi::POWER_OP_OFF => nomad::log::log(b"power: S5 (off)"),
            platabi::POWER_OP_REBOOT => nomad::log::log(b"power: reset"),
            _ => {}
        }
        if matches!(data[0], platabi::POWER_OP_OFF | platabi::POWER_OP_REBOOT) {
            self.sync_volumes();
        }
        if data[0] == platabi::POWER_OP_OFF {
            self.ask_acpi();
        }
        // Сюда возвращаемся только при отказе — машина ещё жива.
        let status = self.power.serve(data[0]);
        Reply::Sync { r0: 0, data: [data[1], status, 0, 0], caps: [platabi::VOID_CAP; 4] }
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // SAFETY: загрузчик отобразил страницу транша по `arg0` до старта.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        boot_fail(1, b"power: tranche incomplete");
    };
    let (Some(as_entry), Some(door)) = (
        tranche.first(nomad::tranche::ROLE_SELF_AS),
        tranche.first(nomad::tranche::ROLE_DOORBELL),
    ) else {
        boot_fail(1, b"power: tranche lacks AS/door");
    };
    let mut block = Block::default();
    let mut windows = PortWindows { pm1a: None, pm1b: None, reset: None };
    for e in tranche.all(nomad::tranche::ROLE_IOPORT) {
        let cap = Some(CapHandle(e.handle as usize));
        match block.note(e.plat_aux()) {
            Some(Window::Pm1a) => windows.pm1a = cap,
            Some(Window::Pm1b) => windows.pm1b = cap,
            Some(Window::Reset) => windows.reset = cap,
            None => {}
        }
    }
    if windows.pm1a.is_none() && windows.reset.is_none() {
        boot_fail(2, b"power: no PM1/reset window");
    }
    nomad::log::log(match (block.can_off(), block.reset.is_some()) {
        (true, true) => &b"power: up (S5 + reset)"[..],
        (true, false) => &b"power: up (S5 only)"[..],
        (false, true) => &b"power: up (reset only)"[..],
        (false, false) => &b"power: up (nothing usable)"[..],
    });

    let mut server = match ServerLoop::bind_conveyed(
        CapHandle(door.handle as usize),
        CapHandle(as_entry.handle as usize),
    ) {
        Ok(l) => l,
        Err(_) => boot_fail(0x100, b"power: server loop refused"),
    };
    let parent = tranche.first(nomad::tranche::ROLE_PARENT).map(|e| CapHandle(e.handle as usize));
    let mut handler = PowerHandler { power: Power::new(windows, block), parent };
    let code = match server.run(&mut handler) {
        LoopError::Kernel(c) => 0x100 + c as u64,
        LoopError::Window(_) => 0x200,
        LoopError::Protocol => 0x201,
        LoopError::Closed => 0x202,
    };
    nomad::log::log(b"power: loop returned");
    exit(code)
}
