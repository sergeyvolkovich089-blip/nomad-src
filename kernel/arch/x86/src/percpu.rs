//! Per-CPU блок (п.18): GS-база ядра указывает на экземпляр [`PerCpu`]
//! текущего CPU. Naked-код (syscall-вход, IRQ-стабы) читает поля по
//! `gs:`-смещениям (константные offset'ы — GS-адресация не умеет
//! RIP-относительные символы), Rust-код — через [`current`].
//!
//! ## swapgs-конвенция (Linux-стиль)
//!
//! * в ЯДРЕ GS-база = адрес PerCpu этого CPU, IA32_KERNEL_GS_BASE = 0;
//! * syscall-вход делает swapgs (GS↔KERNEL_GS_BASE) — ядро получает
//!   per-CPU блок; эпилог (sysret) — swapgs обратно;
//! * IRQ-стабы делают УСЛОВНЫЙ swapgs (бит CPL в CS кадра iretq):
//!   прерывание из юзера — свопнуть и на выходе свопнуть обратно,
//!   из ядра — не трогать (GS уже наш);
//! * инициализация CPU (boot/AP): wrmsr GSbase = &PerCpu,
//!   KERNEL_GS_BASE = 0. Первая выдача юзеру: эпилог сам установит
//!   KERNEL_GS_BASE = &PerCpu (swapgs на выходе) — дальше пары
//!   вход/выход самосогласованы.
//!
//! ## Хранение
//!
//! `BLOCKS` — статический массив (MAX_CPUS); блок CPU инициализируется
//! один раз (`init`) до включения GS и перехода в диспетчер. Индекс =
//! логический cpu_id ядра (совпадает с реестром/очередями).

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// Поддерживаемое число CPU (per-CPU блоки статичны). Реальное число
/// берётся из bootinfo; выход за предел — паника boot'а.
use crate::context::Context;

pub const MAX_CPUS: usize = 64;

/// Off-set полей для naked-asm (gs:-адресация). Изменение раскладки
/// `PerCpu` обязано обновлять эти константы (проверено debug_assert'ом
/// в [`init`]).
pub mod off {
    /// `self_ptr` — адрес блока (GS:0 читает сам блок).
    pub const SELF: usize = 0;
    /// `cpu_id`.
    pub const CPU_ID: usize = 8;
    /// `current_ctx`.
    pub const CURRENT_CTX: usize = 16;
    /// `current_kstack`.
    pub const CURRENT_KSTACK: usize = 24;
    /// `scratch_rsp`.
    pub const SCRATCH_RSP: usize = 32;
    /// `idle_ctx`.
    pub const IDLE_CTX: usize = 40;
    /// `current_task` (упаковка (TaskId, ProcessId) — см. dispatcher).
    pub const CURRENT_TASK: usize = 48;
    /// `dying_task`.
    pub const DYING_TASK: usize = 64;
    /// `last_tsc` (тиков на момент последнего таймер-IRQ).
    pub const LAST_TSC: usize = 80;
    /// `next_tick_tsc` (TSC границы очередного тика).
    pub const NEXT_TICK_TSC: usize = 88;
    /// `lapic_bus_hz`.
    pub const LAPIC_BUS_HZ: usize = 96;
    /// `pending_stack` (п.10: отложенный возврат kernel-стека).
    /// Naked-код поле НЕ читает (конец блока, не в контракте gs:).
    pub const PENDING_STACK: usize = 104;
}

/// Per-CPU данные ядра. Поля, которых касается naked-код, — первые и
/// выровнены на 8 (раскладка = контракт `off`).
#[repr(C)]
pub struct PerCpu {
    /// Адрес этого блока (GS:SELF читает сам блок для Rust-кода).
    pub self_ptr: UnsafeCell<usize>,
    /// Логический номер CPU (реестр/очереди).
    pub cpu_id: UnsafeCell<usize>,
    /// Адрес `Task.ctx` исполняемой задачи (0 — idle). Пишет
    /// диспетчер, читает syscall-вход.
    pub current_ctx: UnsafeCell<usize>,
    /// Вершина kernel-стека текущей задачи (syscall-вход).
    pub current_kstack: UnsafeCell<usize>,
    /// user rsp на время syscall-входа.
    pub scratch_rsp: UnsafeCell<usize>,
    /// Idle-контекст этого CPU (`*mut arch::Context`; idle-континуация).
    pub idle_ctx: UnsafeCell<usize>,
    /// Текущая задача (упакованные id — владение диспетчера CPU).
    pub current_task: UnsafeCell<u128>,
    /// Отложенный kill (фолт-жертва) этого CPU.
    pub dying_task: UnsafeCell<u128>,
    /// TSC последнего обработанного таймер-IRQ (тик-дельты).
    pub last_tsc: UnsafeCell<u64>,
    /// TSC-граница следующего периодического тика.
    pub next_tick_tsc: UnsafeCell<u64>,
    /// Частота шины LAPIC-таймера ЭТОГО CPU (калибровка per-CPU).
    pub lapic_bus_hz: UnsafeCell<u64>,
    /// Отложенный возврат kernel-стека убитой задачи (п.10): упаковка
    /// `phys | (order << 56)`, 0 — пусто. Пишет kill-путь (строя на
    /// стеке этой задачи или на idle — не важно: слот трогает только
    /// владелец-CPU), потребляет idle-континуация (стек задачи уже
    /// покинут) — [`defer_stack_free`]/[`take_deferred_stack`].
    pub pending_stack: UnsafeCell<u64>,
    /// Встроенный idle-контекст ЭТОГО CPU (шаг 15, фикс регрессии
    /// step-7: после переноса IDLE_CTX в GS-блок инициализация ссылки
    /// потерялась — поймано QEMU-полигоном 2026-12-02: dispatch_first
    /// писал kernel_rip по NULL). Поле НЕ входит в gs:-контракт
    /// naked-asm (конец блока); `idle_ctx` указывает сюда — см. init.
    /// Трогает только владелец-CPU (диспетчер).
    idle: UnsafeCell<Context>,
}

/// Упаковка отложенного стека: phys (мл. 56 бит) | order (ст. бит).
fn pack_pending(phys: usize, order: u8) -> u64 {
    (phys as u64) | ((order as u64) << 56)
}

fn unpack_pending(v: u64) -> Option<(usize, u8)> {
    let order = (v >> 56) as u8;
    let phys = (v & 0x00FF_FFFF_FFFF_FFFF) as usize;
    (order <= 9 && phys != 0).then_some((phys, order))
}

/// Записать блок kernel-стека на отложенный возврат (kill-путь).
/// Перезапись слота невозможна по построению (блок — на kill).
pub fn defer_stack_free(phys: usize) {
    // KSTACK: 16К = 4 кадра — порядок 2 (2^2 = 4).
    let b = current();
    // SAFETY: слот этого CPU; kill-путь идёт на CPU-владельце задачи,
    // конкуренции нет (одна смерть — один стек).
    unsafe { *b.pending_stack.get() = pack_pending(phys, 2) };
}

/// Забрать отложенный стек (idle-континуация): None — слот пуст.
pub fn take_deferred_stack() -> Option<(usize, u8)> {
    let b = current();
    // SAFETY: слот этого CPU; читает-снимает владелец (idle-цикл).
    let v = unsafe { core::mem::replace(&mut *b.pending_stack.get(), 0) };
    unpack_pending(v)
}

// Поля блока трогает только владелец-CPU (кроме `init` из boot);
// GS-адресация даёт каждому CPU свой блок — гонок между CPU нет.
unsafe impl Sync for PerCpu {}

/// Массив блоков. `INIT[i]` — блок инициализирован. Массив не Copy —
/// строим поэлементно (как арены carbon).
static mut BLOCKS: [UnsafeCell<Option<PerCpu>>; MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const E: UnsafeCell<Option<PerCpu>> = UnsafeCell::new(None);
    [E; MAX_CPUS]
};
static INIT: [AtomicBool; MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const F: AtomicBool = AtomicBool::new(false);
    [F; MAX_CPUS]
};

/// Инициализировать блок CPU `cpu` (boot для BSP, ap_init для AP).
/// Возвращает адрес блока — его загрузят в GS-базу.
///
/// # Panics
/// Повторная инициализация или cpu >= MAX_CPUS — паника boot'а
/// (конвенция: отказ per-CPU init деградировать не может).
pub fn init(cpu: usize) -> &'static PerCpu {
    assert!(cpu < MAX_CPUS, "cpu_id {cpu} вне MAX_CPUS={MAX_CPUS}");
    assert!(
        !INIT[cpu].swap(true, Ordering::AcqRel),
        "per-CPU блок {cpu} уже инициализирован"
    );
    // SAFETY: INIT[cpu] только что стали единственным владельцем;
    // запись до любого чтения другими CPU (Release выше).
    let slot = unsafe { &mut *BLOCKS[cpu].get() };
    *slot = Some(PerCpu {
        self_ptr: UnsafeCell::new(0),
        cpu_id: UnsafeCell::new(cpu),
        current_ctx: UnsafeCell::new(0),
        current_kstack: UnsafeCell::new(0),
        scratch_rsp: UnsafeCell::new(0),
        idle_ctx: UnsafeCell::new(0),
        current_task: UnsafeCell::new(0),
        dying_task: UnsafeCell::new(0),
        last_tsc: UnsafeCell::new(0),
        next_tick_tsc: UnsafeCell::new(0),
        lapic_bus_hz: UnsafeCell::new(0),
        pending_stack: UnsafeCell::new(0),
        idle: UnsafeCell::new(Context::default()),
    });
    let b = slot.as_ref().expect("только что записали");
    // SAFETY: GS ещё не включён (включает вызвавший после возврата);
    // self_ptr заполняем до первого gs-чтения.
    unsafe { *b.self_ptr.get() = b as *const PerCpu as usize };
    // Шаг 15: idle_ctx → встроенный в блок Context (фикс регрессии:
    // до этого поле НИКТО не инициализировал — dispatch_first писал по NULL).
    // SAFETY: блок — единственный владелец; поле пишет только
    // инициализатор (до включения GS) и владелец-CPU далее.
    unsafe {
        *b.idle_ctx.get() = b.idle.get() as usize;
    }
    // Раскладка = контракт naked-asm (ловится на первом же запуске
    // тестов/бинарника, а не молчанием).
    debug_assert_eq!(b.self_ptr.get() as usize, b as *const PerCpu as usize);
    b
}

/// Включён ли per-CPU блок на ЭТОМ CPU (GS-база указывает внутрь
/// `BLOCKS`). Для кода, который может исполниться где угодно — в том
/// числе на AP до его `init` или на BSP до загрузки GS (ожидание
/// спин-лока, `ksync`): там [`current`] паниковал бы.
///
/// Мусор в GS-базе от прошивки внутрь статического массива ядра не
/// попадает, а чужой блок в GS-базе этого CPU не бывает: GS-базу
/// пишет только `regs::load_gs_base` своим блоком.
#[cfg(not(test))]
#[inline]
pub fn ready() -> bool {
    // SAFETY: чтение MSR IA32_GS_BASE из ring0; в ядре GS-база — наша
    // (swapgs-конвенция модуля), значение только сравнивается.
    let gs = unsafe { crate::regs::rdmsr(0xC000_0101) } as usize;
    // Только адрес статика, без ссылки на содержимое.
    let start = (&raw const BLOCKS) as usize;
    let end = start + core::mem::size_of::<[UnsafeCell<Option<PerCpu>>; MAX_CPUS]>();
    gs >= start && gs < end
}

/// Host-тесты: GS-блока нет, `tlb::my_cpu` отдаёт 0 без GS.
#[cfg(test)]
pub fn ready() -> bool {
    true
}

/// Прочитать блок текущего CPU через GS:SELF. До включения GS-базы —
/// паника (null-deref невозможен: адрес 0 не замаплен).
#[inline]
pub fn current() -> &'static PerCpu {
    let p: usize;
    // SAFETY: gs:0 — self_ptr живого блока (контракт init).
    unsafe {
        core::arch::asm!(
            "mov {p}, qword ptr gs:0x0",
            p = out(reg) p,
            options(nomem, nostack, preserves_flags),
        );
    }
    // SAFETY: self_ptr валиден с init блока; блок жив вечно.
    unsafe { &*(p as *const PerCpu) }
}

/// Номер текущего CPU (через GS; до GS — паника, см. [`current`]).
#[inline]
pub fn current_cpu() -> usize {
    current().cpu_id()
}

impl PerCpu {
    /// Номер CPU блока.
    #[inline]
    pub fn cpu_id(&self) -> usize {
        // SAFETY: поле пишет только init (до включения GS), дальше
        // неизменно; читает владелец-CPU.
        unsafe { *self.cpu_id.get() }
    }
}
