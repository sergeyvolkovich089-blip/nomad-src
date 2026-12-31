//! Статическое состояние архитектуры: аллокатор кадров, HHDM-база, корень
//! таблиц ядра (донор верхней половины для [`crate::vm::X86Vm::empty`]).
//!
//! Заполняется один раз boot-цепочкой ядра на BSP до подъёма AP (п.18
//! реализован: AP наследуют те же константы; per-CPU части — `percpu`).
//!
//! [`HhdmView`] — минимальный вид прямого отображения физической памяти:
//! arch-крейту нужна одна операция «физадрес -> указатель», а зависеть от
//! `memory_allocator` ради [`memory_allocator::page_manager::addr::Hhdm`]
//! значило бы перевернуть слои (arch ниже пейджера).

use spin::Once;

use system_types::traits::vm::SystemPageAllocator;

/// Прямое отображение физической памяти загрузчика (HHDM).
///
/// Договорённость boot-протокола: виртуальные адреса ядра и HHDM лежат в
/// едином окне `virt = hhdm_base + phys`; база передаётся из символа
/// линкера `__hhdm_base` (см. `impl/kernel/linker.ld`).
#[derive(Debug, Clone, Copy)]
pub struct HhdmView {
    base: usize,
}

impl HhdmView {
    pub const fn new(base: usize) -> Self {
        Self { base }
    }

    /// Указатель на физическую память по HHDM.
    ///
    /// # Safety
    /// Вызывающий обязан доказать владение диапазоном `[phys, phys + size)`:
    /// типовое применение — таблицы страниц, взятые из аллокатора кадров.
    pub unsafe fn ptr(self, phys: usize) -> *mut u8 {
        (self.base + phys) as *mut u8
    }

    pub const fn base(self) -> usize {
        self.base
    }
}

/// Состояние архитектуры. Все поля живут от boot до выключения.
pub struct ArchState {
    /// Источник кадров под таблицы страниц (в проде — `UserFrames`).
    /// учёт/возврат PT-кадров при teardown AS (п.10) — реализован шагом 11:
    /// `X86Vm` ведёт учёт таблиц и возвращает их пулу из kill-каскада
    /// (`VirtualMemory::teardown`); см. vm/mod.rs.
    pub page_alloc: &'static dyn SystemPageAllocator,
    /// Прямое отображение физической памяти.
    pub hhdm: HhdmView,
    /// Физический корень таблиц ядра: донор верхней половины PML4 для
    /// `X86Vm::empty` (ядро и HHDM досягаемы из любого AS).
    pub kernel_root: usize,
}

static STATE: Once<ArchState> = Once::new();

/// Инициализировать состояние архитектуры. Один вызов boot-цепочкой;
/// повторный — паника (Once::call_once даст ссылку, второй init говорит
/// об ошибке сборки ядра, молчать нельзя).
pub fn init(
    page_alloc: &'static dyn SystemPageAllocator,
    hhdm: HhdmView,
    kernel_root: usize,
) -> &'static ArchState {
    STATE.call_once(|| {
        debug_assert!(
            kernel_root != 0 && kernel_root & 0xFFF == 0,
            "kernel_root не выровнен на страницу"
        );
        ArchState {
            page_alloc,
            hhdm,
            kernel_root,
        }
    })
}

/// Состояние после [`init`].
/// HHDM-вид (база прямого отображения). До state::init — паника
/// (ранний boot не должен трогать физику через HHDM).
pub fn hhdm() -> HhdmView {
    get().hhdm
}

pub fn get() -> &'static ArchState {
    STATE
        .get()
        .expect("arch_x86::state::init не вызван boot-цепочкой ядра")
}

/// Диагностика для методов [`crate::Arch`]: паника с понятным сообщением,
/// если boot-цепочка забыла init.
pub fn require_initialized() {
    let _ = get();
}
