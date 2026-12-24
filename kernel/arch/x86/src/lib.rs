//! Реализация [`system_types::traits::arch::Arch`] для x86-64: адресные
//! пространства поверх 4-уровневых таблиц, кадр задачи и сисколл-шов,
//! GDT/IDT, fault-safe копирование user-памяти.
//!
//! # Компоновка
//!
//! * [`vm`] — `X86Vm` (`VirtualMemory`) над типизированными таблицами крейта
//!   `x86_64`; обходчик свой (атомарный map с предвыделением уровней).
//! * [`context`] — `Context` (`TaskFrame` + `SyscallFrame`): юзерский кадр
//!   живёт в записи реестра (`Task.ctx` в slab), ядерный свитч —callee-регистры
//!   и стек. Ассемблер: [`context::switch_to`], trampoline, [`syscall`].
//! * [`gdt`]/[`idt`] — GDT/TSS и таблица исключений; #PF обслуживает
//!   fault-suppression [`usercopy`] до того, как фолт дойдёт до паники.
//! * [`regs`]/[`ioport`]/[`debug`] — регистры, порты, serial (ранний вывод).
//!
//! # Точки, помеченные на следующие куски
//!
//! * п.3 (Core<A>) — РЕАЛИЗОВАН (шаги 6–7): вход сисколла живёт в
//!   `impl/kernel/src/dispatcher.rs` (CORE_HOOK + naked-обёртка), слоты
//!   текущей задачи — per-CPU в GS-блоке ([`percpu`]).
//! * п.4 (IRQ-диспетчер) — РЕАЛИЗОВАН: таблица векторов [`irq`],
//!   LAPIC/IO-APIC живые; вектор таймера — специализированный стаб
//!   полного кадра (п.9, [`idt::PreemptFrame`]).
//! * п.6 (фолт-контракт) — РЕАЛИЗОВАН: юзерский фолт → kill задачи
//!   (hook из `impl/kernel/src/kill.rs`); kernel-CS — дамп и halt.
//! * п.7/п.10 (teardown) — РЕАЛИЗОВАН: kill-каскад задач и процессов,
//!   возврат kernel-стека (п.10) отложен в idle-континуацию;
//!   освобождение AS — явный teardown в kill-пути (шаг 11): PT-кадры —
//!   пулу, записи SPACES снимаются, листовые кадры данных живут за
//!   капами (seL4-модель).
//! * п.9 (вытеснение) — РЕАЛИЗОВАН из таймер-IRQ (шаг 10): полный кадр
//!   в `Task.ctx` + iretq-эпилог; критерий — строго лучший кандидат.
//! * XSAVE-кадр юзера (И11) — РЕАЛИЗОВАН (шаг 11): [`fpu`] — режим по
//!   CPUID (XSAVE/легаси FXSAVE), свитч кадра в двух точках диспетчера
//!   (выгрузка уходящей / загрузка приходящей); фундамент — контракт
//!   «ядро без SSE» (таргет x86_64-unknown-none).
//!
//! # Состояние крейта
//!
//! [`crate::state::init`] заполняет статику (аллокатор кадров, HHDM-база,
//! корень таблиц ядра). Вызывается boot-цепочкой ядра ДО первых
//! `X86_64::new_vm()`/`claim_current`; все методы архитектуры, трогающие
//! таблицы или печать, паникуют с понятным сообщением, если init не звали.
#![no_std]

#[cfg(test)]
extern crate std;

extern crate alloc;

use system_types::traits::arch::Arch;
use system_types::traits::vm::MapError;

pub mod context;
pub mod amd_iommu;
pub mod apic;
pub mod debug;
pub mod dmar;
pub mod ecam;
pub mod faults;
pub mod fpu;
pub mod gdt;
pub mod harden;
pub mod idt;
pub mod iommu;
mod iommu_tables;
pub mod ioport;
pub mod ioapic;
pub mod klog;
pub mod pat;
pub mod irq;
pub mod percpu;
pub mod regs;
pub mod rng;
pub mod state;
pub mod stop;
pub mod syscall;
pub mod pcid;
pub mod tlb;
pub mod usercopy;
pub mod vm;

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod amdvi_model;
#[cfg(test)]
mod vtd_model;

pub use context::Context;
pub use debug::{PanicSink, SERIAL, SerialSink};
pub use ioport::{PORT_IO, X86PortIo};
pub use usercopy::X86UserCopy;
pub use vm::X86Vm;

/// Реализация [`Arch`] для x86-64. Ассоциированные типы — [`X86Vm`]
/// и [`Context`]; статические методы несут инварианты boot-цепочки
/// (см. их док-комментарии).
pub struct X86_64;

impl Arch for X86_64 {
    type Vm = X86Vm;
    type Context = Context;

    /// Усыновить загруженный загрузчиком CR3 как VM без переключения.
    ///
    /// Контракт boot-протокола: загрузчик уже исполняет ядро на этом
    /// адресном пространстве (ядро, HHDM, таблицы модулей досягаемы).
    /// Сверка: корень обязан быть ненулевым и выровненным на страницу;
    /// соответствие boot-таблице не проверяется — в v2 поле нет.
    fn claim_current(cr3: usize) -> Self::Vm {
        state::require_initialized();
        debug_assert!(cr3 != 0 && cr3 & 0xFFF == 0, "кривой корень claim_current");
        X86Vm::adopted(cr3)
    }

    /// VM над готовыми таблицами модуля (`ModuleInfo::aspace_cr3`):
    /// для последующих переключений [`VirtualMemory::set_as_current`].
    fn vm_from_cr3(cr3: usize) -> Self::Vm {
        state::require_initialized();
        debug_assert!(cr3 != 0 && cr3 & 0xFFF == 0, "кривой корень vm_from_cr3");
        X86Vm::adopted(cr3)
    }

    /// Пустое адресное пространство: корень выделяется и нулится, верхняя
    /// половина (маппинги ядра и HHDM) копируется из kernel-root —
    /// см. [`vm::X86Vm::empty`].
    fn new_vm() -> Self::Vm {
        X86Vm::empty()
    }

    /// Fallible-вариант для сисколла `AS_CREATE` (загрузка кода в новый
    /// процесс из юзерспейса): кадр под корень взять неоткуда — честный
    /// `MapError::OutOfMemory`, не паника ядра. См. [`vm::X86Vm::try_empty`].
    fn try_new_vm() -> Result<Self::Vm, MapError> {
        X86Vm::try_empty()
    }

    unsafe fn copy_anon_page(
        src: system_types::traits::vm::PhysicalAddress,
        dst: system_types::traits::vm::PhysicalAddress,
    ) -> Result<(), MapError> {
        let hhdm = state::hhdm();
        // SAFETY: both pages belong to the RAM allocator. The destination
        // is unpublished and the caller keeps the source mapping alive.
        unsafe {
            core::ptr::copy_nonoverlapping(hhdm.ptr(src.as_usize()), hhdm.ptr(dst.as_usize()), 4096);
        }
        Ok(())
    }

    /// See [`vm::direct::set_type`]: splits the direct map's large pages
    /// over the range and rewrites the type of its 4 KiB leaves.
    fn set_direct_map_type(
        phys: system_types::traits::vm::PhysicalAddress,
        len: usize,
        cache: system_types::frames::CacheAttr,
    ) -> Result<(), MapError> {
        vm::direct::set_type(phys, len, cache.flags())
    }

    fn clean_direct_map(phys: system_types::traits::vm::PhysicalAddress, len: usize) {
        vm::direct::clean(phys, len)
    }
}
