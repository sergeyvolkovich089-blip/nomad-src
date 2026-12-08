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
//! Ограничения:
//! * другие CPU паника не останавливает: пользовательский код на них может
//!   рисовать поверх сообщения (serial-дамп остаётся первичным);
//! * после смены режима на virtio-gpu на экране уже не GOP-память — нужен
//!   `PANIC_SCANOUT_SET` (DISPLAY.md §6 п.2).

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
    SCREEN.call_once(|| Screen { base, geom });
    Some(geom)
}

/// Нарисовать сообщение паники. Без кучи и локов: годится для любого
/// пути останова. Нет экрана или он уже забран — ничего.
pub fn show(msg: core::fmt::Arguments<'_>) {
    let Some(s) = SCREEN.get() else { return };
    if TAKEN.swap(true, Ordering::AcqRel) {
        return;
    }
    let g = s.geom;
    // SAFETY: base — WC-псевдоним буфера pitch × height слов (init).
    let mut surface = unsafe {
        font8x16::Surface::new(s.base as *mut u32, g.pitch as usize, g.width as usize, g.height as usize, g.format)
    };
    surface.fill(0, 0, g.width as usize, g.height as usize, BG);
    surface.fill(0, 0, g.width as usize, font8x16::HEIGHT * 2, TITLE_BG);
    let mut title = font8x16::Writer::new(&mut surface, 0, FG, TITLE_BG);
    let _ = write!(title, " nomad: паника ядра. Система остановлена; подробности — в serial-логе.");
    let mut body = font8x16::Writer::new(&mut surface, 3, FG, BG);
    let _ = body.write_fmt(msg);
    // WC-буферы сбрасываются в память только по барьеру.
    // SAFETY: sfence без побочных эффектов.
    unsafe { core::arch::x86_64::_mm_sfence() };
}
