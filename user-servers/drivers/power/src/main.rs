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
use nomad::cap::{CapHandle, CapKind};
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
    /// The root's lane: it hands the word to srv-acpi, which does the
    /// firmware's way off (`_PTS`, S5) when it runs.
    parent: Option<CapHandle>,
}

impl PowerHandler {
    /// Asks srv-acpi and gives it three seconds; a machine still on after
    /// that is ours to switch off by the bare PM1 write.
    fn ask_acpi(&self) {
        let Some(parent) = self.parent else { return };
        let word = platabi::window::Request::PowerOff.encode() as usize;
        if let SysResult::Err(_) = nomad::ipc::ipc_try_send(parent, CapKind::Ref, word) {
            return;
        }
        let (SysResult::Ok(freq), SysResult::Ok(start)) = (nomad::time::time_freq(), nomad::time::time_now()) else {
            return;
        };
        while (match nomad::time::time_now() {
            SysResult::Ok(now) => now.wrapping_sub(start) < 3 * freq,
            SysResult::Err(_) => false,
        }) {
            core::hint::spin_loop();
        }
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
