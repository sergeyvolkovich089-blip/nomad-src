//! drv-rtc — тонкий загрузочный бинарник роли `rtc`: связывает шов
//! [`drv_rtc::Cmos`] с окном портов из транша и обслуживает PLAT_ABI.
//!
//! | роль транша | полномочие |
//! |---|---|
//! | `ROLE_SELF_AS` | своё адресное пространство (окна сессий) |
//! | `ROLE_DOORBELL` | дверь сервиса (цикл паркуется здесь) |
//! | `ROLE_IOPORT` | окно индекс/данные CMOS (`badge` — база, `aux` — длина; доп. слово — индекс регистра века) |
//!
//! Коды выхода: 1 — неполный транш; 2 — окно портов короче двух байт;
//! 0x100+ — слово ошибки цикла (как у srv-serial).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use drv_rtc::{Cmos, Rtc};
use nomad::cap::{CapHandle, CapKind};
use nomad::server::{Handler, LoopError, Reply, ServerLoop};
use nomad::SysResult;

/// Куча: статическая bump-арена (цикл сервера держит пару сессий).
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
    nomad::log::log(b"rtc: panic");
    exit(8)
}

/// CMOS за окном портов: смещение 0 — индекс (бит 7 — NMI, держим 0),
/// смещение 1 — данные.
struct PortCmos {
    window: CapHandle,
}

impl Cmos for PortCmos {
    fn read(&mut self, reg: u8) -> Result<u8, ()> {
        nomad::ioport::write8(self.window, CapKind::Ref, 0, reg & 0x7F).ok().ok_or(())?;
        match nomad::ioport::read8(self.window, CapKind::Ref, 1) {
            SysResult::Ok(v) => Ok(v as u8),
            SysResult::Err(_) => Err(()),
        }
    }
    fn write(&mut self, reg: u8, value: u8) -> Result<(), ()> {
        nomad::ioport::write8(self.window, CapKind::Ref, 0, reg & 0x7F).ok().ok_or(())?;
        nomad::ioport::write8(self.window, CapKind::Ref, 1, value).ok().map(|_| ()).ok_or(())
    }
}

struct RtcHandler {
    rtc: Rtc<PortCmos>,
}

impl Handler for RtcHandler {
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        // Протокол капов не несёт: всё пришедшее освобождается.
        for cap in caps {
            if cap != platabi::VOID_CAP {
                let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
            }
        }
        let (status, r0) = self.rtc.serve(data[0], data[2]);
        Reply::Sync { r0: 0, data: [data[1], status, r0, 0], caps: [platabi::VOID_CAP; 4] }
    }
}

/// `rtc: YYYY-MM-DD hh:mm:ss UTC` — время, которое часы показали при
/// старте (стенд сверяет его с хостом).
fn log_time(dt: &platabi::DateTime) {
    let mut line = *b"rtc: 0000-00-00 00:00:00 UTC";
    let mut put = |at: usize, v: u32, digits: usize| {
        let mut v = v;
        for i in (0..digits).rev() {
            line[at + i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    };
    put(5, dt.year, 4);
    put(10, dt.month as u32, 2);
    put(13, dt.day as u32, 2);
    put(16, dt.hour as u32, 2);
    put(19, dt.minute as u32, 2);
    put(22, dt.second as u32, 2);
    nomad::log::log(&line);
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // SAFETY: загрузчик отобразил страницу транша по `arg0` до старта.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        boot_fail(1, b"rtc: tranche incomplete");
    };
    let (Some(as_entry), Some(door), Some(window)) = (
        tranche.first(nomad::tranche::ROLE_SELF_AS),
        tranche.first(nomad::tranche::ROLE_DOORBELL),
        tranche.first(nomad::tranche::ROLE_IOPORT),
    ) else {
        boot_fail(1, b"rtc: tranche lacks AS/door/ports");
    };
    if window.span() < 2 {
        boot_fail(2, b"rtc: port window < 2 bytes");
    }
    let century = (window.plat_aux() & 0xFF) as u8;
    let mut rtc = Rtc::new(PortCmos { window: CapHandle(window.handle as usize) }, century);
    match rtc.read_time() {
        Ok(dt) => log_time(&dt),
        // Часы без валидного времени — не повод умирать: SET их оживит.
        Err(_) => nomad::log::log(b"rtc: clock unreadable"),
    }
    nomad::log::log(b"rtc: up (PNP0B00)");

    let mut server = match ServerLoop::bind_conveyed(
        CapHandle(door.handle as usize),
        CapHandle(as_entry.handle as usize),
    ) {
        Ok(l) => l,
        Err(_) => boot_fail(0x100, b"rtc: server loop refused"),
    };
    let mut handler = RtcHandler { rtc };
    let code = match server.run(&mut handler) {
        LoopError::Kernel(c) => 0x100 + c as u64,
        LoopError::Window(_) => 0x200,
        LoopError::Protocol => 0x201,
        LoopError::Closed => 0x202,
    };
    nomad::log::log(b"rtc: loop returned");
    exit(code)
}
