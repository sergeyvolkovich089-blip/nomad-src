//! Тестовый стенд (только cfg(test), host): «физическая» память — leaked
//! Box<[u8]>, физадрес = смещение в арене, HHDM — указатель арены. Так
//! walker/флаги/транзитивность map→translate тестируются без железа:
//! table_at(phys) попадает в реальную память арены.
//!
//! Состояние ядра ([`crate::state`]) — process-wide Once: все тесты живут
//! в одной арене и разезжаются по виртуальным адресам (каждый тест — свой
//! диапазон `va_base(n)`; параллельность cargo test).

#![cfg(test)]

use alloc::boxed::Box;
use alloc::vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use system_types::traits::vm::{MapError, PhysicalAddress, SystemPageAllocator};

/// 512 МиБ арены: хватает на корни таблиц и страницы всех тестов.
/// Больше всех берёт плата AMD — 2 МиБ таблицы устройств на блок. Память
/// нулевая и занимается по мере касания.
pub const ARENA_SIZE: usize = 512 << 20;

/// Bump-выделитель «физических» кадров поверх арены. free — no-op по
/// памяти (кадры не переиспользуются), но ЗАПИСЫВАЕТ освобождённые
/// адреса: teardown-тесты п.10 проверяют по ним возврат кадров пулу.
/// `fail_after` — счётчик сбоев: после N успешных выделений аллокатор
/// отказывает (инъекция OOM для теста атомарности).
pub struct ArenaAlloc {
    next: AtomicUsize,
    pub fail_after: AtomicUsize,
    /// Освобождённые через free_range кадры (phys) — для teardown-тестов.
    freed: std::sync::Mutex<alloc::vec::Vec<usize>>,
}

// `next` — атомарный; арена сама иммутабельна (leaked).
unsafe impl Sync for ArenaAlloc {}

impl ArenaAlloc {
    fn new() -> Self {
        // Нулевой физадрес не выдаётся (как в реальной машине: frame 0 —
        // не кандидат), kernel-root теста получает выровненный ненулевой.
        Self {
            next: AtomicUsize::new(0x1000),
            fail_after: AtomicUsize::new(0),
            freed: std::sync::Mutex::new(alloc::vec::Vec::new()),
        }
    }

    /// Сколько кадров уже выдано (для выставления fail_after относительно
    /// текущего прогресса).
    pub fn issued_frames(&self) -> usize {
        self.next.load(Ordering::Relaxed) >> 12
    }

    /// Освобождённые через free_range кадры (teardown-тесты п.10):
    /// забрать и очистить список.
    pub fn take_freed(&self) -> alloc::vec::Vec<usize> {
        core::mem::take(&mut *self.freed.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl SystemPageAllocator for ArenaAlloc {
    fn alloc_range(&self, order: usize) -> Result<PhysicalAddress, MapError> {
        if order >= usize::BITS as usize {
            return Err(MapError::UnsupportedSize);
        }
        let frames = 1usize << order;
        let bytes = frames << 12;
        loop {
            let cur = self.next.load(Ordering::Relaxed);
            let fail = self.fail_after.load(Ordering::Relaxed);
            if fail != 0 && (cur >> 12) >= fail {
                return Err(MapError::OutOfMemory);
            }
            if cur + bytes > ARENA_SIZE {
                return Err(MapError::OutOfMemory);
            }
            match self.next.compare_exchange_weak(
                cur,
                cur + bytes,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(PhysicalAddress::new(cur)),
                Err(_) => continue,
            }
        }
    }

    fn free_range(&self, phys: PhysicalAddress, _order: usize) -> Result<(), MapError> {
        // Память не переиспользуется (bump): запись адреса — только для
        // проверки возврата кадров teardown-тестами (п.10).
        self.freed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(phys.as_usize());
        Ok(())
    }
}

/// Хэндл аллокатора арены: тесты дёргают fail_after.
static ALLOC: std::sync::OnceLock<&'static ArenaAlloc> = std::sync::OnceLock::new();

/// Инициализировать arch-state арены (один раз на процесс тестов).
pub fn setup() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Арена обязана быть выровнена на страницу: HHDM-преобразование
        // table_at(phys) = base + phys сохраняет выравнивание кадров,
        // а записи таблиц читаются через &[PageTable] (alignment UB иначе).
        let buf: &'static mut [u8] = Box::leak(vec![0u8; ARENA_SIZE + 0x1000].into_boxed_slice());
        let base = (buf.as_ptr() as usize + 0xFFF) & !0xFFF;
        // Арена [base, base + ARENA_SIZE): buf (leaked) держит её живой,
        // дальнейшие обращения — только через arena_base.
        let arena_base = base;
        let alloc: &'static ArenaAlloc = Box::leak(Box::new(ArenaAlloc::new()));
        // kernel-root: первый кадр арены (phys 0), донор для X86Vm::empty.
        let root = alloc.alloc_range(0).expect("арена пуста");
        crate::state::init(
            alloc as &'static dyn SystemPageAllocator,
            crate::state::HhdmView::new(arena_base),
            root.as_usize(),
        );
        let _ = ALLOC.set(alloc); // OnceLock: повторный setup не бывает
    });
}

/// Аллокатор арены (после setup()).
pub fn alloc() -> &'static ArenaAlloc {
    match ALLOC.get() {
        Some(a) => a,
        None => panic!("setup() обязан быть вызван до alloc()"),
    }
}

/// Общий лок арены: тесты, манипулирующие глобальным состоянием аллокатора
/// (fail_after), обязаны держать его на всю операцию — иначе параллельные
/// тесты ловят чужие OOM.
pub fn arena_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------- The arena as a device sees it ----------
//
// A unit that does not snoop the CPU's caches reads what was last
// written back, and from a page nobody wrote back — what was there
// before: anything. The models of such units read this copy.

struct Memory {
    bytes: std::vec::Vec<u8>,
    /// Lines ever written back.
    known: std::vec::Vec<bool>,
}

static MEMORY: std::sync::LazyLock<std::sync::Mutex<Memory>> = std::sync::LazyLock::new(|| {
    std::sync::Mutex::new(Memory { bytes: vec![0; ARENA_SIZE], known: vec![false; ARENA_SIZE / 64] })
});

/// The kernel wrote the lines of `[p, p + len)` back.
pub fn written_back(p: *const u8, len: usize) {
    let base = crate::state::hhdm().base();
    let start = (p as usize & !63).wrapping_sub(base);
    let end = (p as usize + len).next_multiple_of(64).wrapping_sub(base);
    if end > ARENA_SIZE || start >= end {
        return;
    }
    let mut memory = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    for at in (start..end).step_by(8) {
        // SAFETY: inside the arena, aligned.
        let word = unsafe { core::ptr::read_volatile((base + at) as *const u64) };
        memory.bytes[at..at + 8].copy_from_slice(&word.to_le_bytes());
        memory.known[at / 64] = true;
    }
}

/// A word of memory past the CPU's caches.
pub fn memory64(phys: u64) -> u64 {
    let at = phys as usize;
    let memory = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    if !memory.known[at / 64] {
        return 0xBAD0_BAD0_BAD0_BAD1;
    }
    u64::from_le_bytes(memory.bytes[at..at + 8].try_into().unwrap())
}

/// Дискретные диапазоны VA для параллельных тестов: тест n владеет
/// [n * GAP, (n+1) * GAP).
pub const VA_GAP: usize = 1 << 24; // 16 МиБ на тест

pub fn va_base(test_id: usize) -> usize {
    VA_GAP * test_id
}

/// The IDs of a device on a board with one bridge: 00:1c.0, PCIe to PCI,
/// bus 5 below it.
pub fn requesters_of(device: system_types::traits::iommu::DeviceId) -> system_types::requesters::Requesters {
    let read = |bus: u8, slot: u8, offset: u16| match (bus, slot, offset) {
        (0, 0xE0, 0x00) => 0x5678_8086,
        (0, 0xE0, 0x04) => 1 << 20,
        (0, 0xE0, 0x0C) => 1 << 16,
        (0, 0xE0, 0x18) => 0x0005_0500,
        (0, 0xE0, 0x34) => 0x40,
        (0, 0xE0, 0x40) => 7 << 20 | 0x10,
        _ => u32::MAX,
    };
    system_types::requesters::of_device(&read, (0, 0xFF), device).unwrap()
}
