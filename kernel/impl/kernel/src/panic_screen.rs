//! Экран паники (ROADMAP, решение 8).
//!
//! Буфер GOP после загрузки принадлежит userspace (`srv-display` через
//! `srv-init`); ядро в него не пишет. Исключение — паника: ядро безусловно
//! забирает экран и выводит сообщение поверх, содержимое `srv-dm`
//! теряется.
//!
//! Путь к экрану готовится на boot ([`init`]): геометрия — из записи
//! `RES_FB` таблицы ресурсов (та же, что читает userspace), доступ — через
//! HHDM-псевдоним, который загрузчик отображает, а ядро переводит в WC
//! до первого пользовательского отображения (одинаковый тип памяти у всех
//! отображений буфера — SDM 3A §12.12.4).
//!
//! Остальные CPU к этому времени остановлены ([`arch_x86::stop`]): рисовать
//! поверх или поднимать карту заново некому.
//!
//! Когда экраном владеет видеодрайвер, карта показывает его буфер, а не
//! GOP. Экран возвращает одна запись в регистр карты, которую заранее
//! назвал `srv-dev` (`PANIC_WRITE`; virtio-vga — сброс). Карте без
//! VGA-половины вернуть нечего: на ней паника видна только в serial
//! (DISPLAY.md §6 п.2).

use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use spin::Once;
use system_types::boot::{FbGeometry, ResDesc};
use system_types::traits::vm::{MemoryFlags, PhysicalAddress};

/// Готовый к рисованию буфер.
struct Screen {
    base: usize,
    geom: FbGeometry,
}

static SCREEN: Once<Screen> = Once::new();
/// Экран уже забран (повторная паника не рисует поверх первой).
static TAKEN: AtomicBool = AtomicBool::new(false);

const BG: u32 = 0x00_30_00_00;
const TITLE_BG: u32 = 0x00_A0_10_10;
const FG: u32 = 0x00_FF_FF_FF;

/// Boot: найти `RES_FB`, проверить HHDM-псевдоним и перевести его в WC.
/// После `arch_x86::state::init` и PAT. Возвращает геометрию для лога.
pub fn init(res: &[ResDesc]) -> Option<FbGeometry> {
    let d = res.iter().find(|d| d.kind == system_types::boot::RES_FB)?;
    let geom = d.fb_geometry()?;
    let phys = PhysicalAddress::new(d.phys as usize);
    let len = geom.bytes();
    if !arch_x86::vm::direct::covers(phys, len) {
        return None;
    }
    // Единственный CPU (AP ещё на шлюзе): широковещательный сброс,
    // который публикует set_type, ждать некому.
    arch_x86::vm::direct::set_type(phys, len, MemoryFlags::WRITE_COMBINE).ok()?;
    // SAFETY: адрес внутри окна HHDM; покрытие проверено выше.
    let base = unsafe { arch_x86::state::hhdm().ptr(d.phys as usize) } as usize;
    attach(base, geom);
    Some(geom)
}

/// Экран с начала `kmain`: до пейджера, IDT и WC ([`init`] позже только
/// меняет тип памяти того же псевдонима). Без кучи.
///
/// # Safety
/// `fb` — из BootInfo, его буфер отображён загрузчиком в HHDM с базой
/// `hhdm_base`.
pub unsafe fn init_early(fb: &system_types::boot::FramebufferInfo, hhdm_base: usize) {
    let pitch = fb.stride / 4;
    let format_ok = fb.format == system_types::boot::FB_FMT_XRGB8888 || fb.format == system_types::boot::FB_FMT_XBGR8888;
    if fb.phys == 0 || fb.width == 0 || fb.height == 0 || pitch < fb.width || !format_ok {
        return;
    }
    let geom = FbGeometry {
        width: fb.width as u32,
        height: fb.height as u32,
        pitch: pitch as u32,
        format: fb.format as u8,
    };
    attach(hhdm_base + fb.phys as usize, geom);
}

/// Первый вызов побеждает; что ядро сказало до экрана — на экран.
fn attach(base: usize, geom: FbGeometry) {
    if SCREEN.get().is_some() {
        return;
    }
    SCREEN.call_once(|| Screen { base, geom });
    for line in arch_x86::klog::early_text().split(|&b| b == b'\n') {
        if let Ok(t) = core::str::from_utf8(line) {
            boot_line(t);
        }
    }
}

// ---------- Boot-консоль ----------
//
// Машина без serial-кабеля: пока userspace не забрал экран, строки `say`
// рисуются поверх буфера GOP (ядро, BSP). Зависание на железе тогда видно
// по последней строке. Выключается перед первым переходом в userspace.

static BOOT_ON: AtomicBool = AtomicBool::new(true);
static BOOT_BUSY: AtomicBool = AtomicBool::new(false);
static BOOT_ROW: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static BOOT_CLEARED: AtomicBool = AtomicBool::new(false);

/// Прекратить boot-вывод (экран отдаётся userspace).
pub fn boot_console_off() {
    BOOT_ON.store(false, Ordering::Release);
}

/// Одна строка boot-консоли; без экрана, после `off` или при
/// конкуренции (AP) — ничего. Без кучи и блокировок.
pub fn boot_line(text: &str) {
    if !BOOT_ON.load(Ordering::Acquire) || TAKEN.load(Ordering::Acquire) {
        return;
    }
    let Some(s) = SCREEN.get() else { return };
    if BOOT_BUSY.swap(true, Ordering::Acquire) {
        return;
    }
    let g = s.geom;
    // SAFETY: base — WC-псевдоним буфера pitch × height слов (init).
    let mut surface = unsafe {
        font8x16::Surface::new(s.base as *mut u32, g.pitch as usize, g.width as usize, g.height as usize, g.format)
    };
    let (_, rows) = surface.text_size();
    if !BOOT_CLEARED.swap(true, Ordering::Relaxed) {
        surface.fill(0, 0, g.width as usize, g.height as usize, 0);
    }
    let text = text.trim_end_matches('\n');
    if !text.is_empty() {
        let mut row = BOOT_ROW.load(Ordering::Relaxed);
        if row + 2 >= rows {
            surface.fill(0, 0, g.width as usize, g.height as usize, 0);
            row = 0;
        }
        let mut w = font8x16::Writer::new(&mut surface, row, FG, 0);
        let _ = w.write_str(text);
        let _ = w.write_char('\n');
        BOOT_ROW.store(w.row(), Ordering::Relaxed);
    }
    // SAFETY: sfence без побочных эффектов.
    unsafe { core::arch::x86_64::_mm_sfence() };
    BOOT_BUSY.store(false, Ordering::Release);
}

/// The firmware's screen comes back: the store `srv-dev` has named.
fn hand_back() {
    let Some(store) = crate::boot::PANIC_WRITE.get() else { return };
    let Some(page) = crate::kstack::map_last_page(store.phys) else { return };
    // SAFETY: a mapped device page; `PANIC_WRITE` checked that the store is
    // aligned (so it stays in the page) and lies in the range whose owner
    // asked for it.
    unsafe {
        let at = page.add(store.phys % 4096);
        match store.size {
            1 => at.write_volatile(store.value as u8),
            2 => at.cast::<u16>().write_volatile(store.value as u16),
            4 => at.cast::<u32>().write_volatile(store.value as u32),
            _ => at.cast::<u64>().write_volatile(store.value),
        }
    }
}

/// Нарисовать сообщение паники. Без кучи и локов: годится для любого
/// пути останова. Нет экрана или он уже забран — ничего.
pub fn show(msg: core::fmt::Arguments<'_>) {
    let Some(s) = SCREEN.get() else { return };
    if TAKEN.swap(true, Ordering::AcqRel) {
        return;
    }
    hand_back();
    let g = s.geom;
    // SAFETY: base — WC-псевдоним буфера pitch × height слов (init).
    let mut surface = unsafe {
        font8x16::Surface::new(s.base as *mut u32, g.pitch as usize, g.width as usize, g.height as usize, g.format)
    };
    surface.fill(0, 0, g.width as usize, g.height as usize, BG);
    surface.fill(0, 0, g.width as usize, font8x16::HEIGHT * 2, TITLE_BG);
    let mut title = font8x16::Writer::new(&mut surface, 0, FG, TITLE_BG);
    let _ = write!(title, " nomad: паника ядра. Система остановлена, подробности в serial-логе.");
    let mut body = font8x16::Writer::new(&mut surface, 3, FG, BG);
    let _ = body.write_fmt(msg);
    // WC-буферы сбрасываются в память только по барьеру.
    // SAFETY: sfence без побочных эффектов.
    unsafe { core::arch::x86_64::_mm_sfence() };
}
