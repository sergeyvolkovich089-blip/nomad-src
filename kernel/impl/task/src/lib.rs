#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;


pub mod alarms;
pub mod carbon_bridge;
pub mod ipi;
pub mod notification;
pub mod ready_queue;
pub mod registry;

#[cfg(test)]
pub(crate) mod mock;
#[cfg(test)]
mod audit_tests;
#[cfg(test)]
mod sched_sim;

/// Тестовые хуки slab-аллокатора.
///
/// `attachable-slab-allocator` объявляет два символа как обязательные для
/// линковки, а определяет их ровно один бинарник (`define_allocation_hooks!`).
/// В прод-сборке это `memory_allocator` (`impl/memory/src/lib.rs`), но
/// `task_manager` от него не зависит, поэтому его собственный тестовый бинарник
/// остался бы без определений. Здесь хуки живут только под `cfg(test)` и берут
/// память из кучи std; на прод-бинарник они не влияют.
///
/// Если какой-то тестовый бинарник однажды слинкует и `task_manager`, и
/// `memory_allocator` (например, через dev-зависимость), символы задвоятся —
/// тогда этот модуль надо удалить и полагаться на хуки `memory_allocator`.
#[cfg(test)]
mod test_alloc_hooks {
    use alloc::alloc::{alloc, dealloc};
    use attachable_slab_allocator::{Result, define_allocation_hooks};
    use core::{alloc::Layout, ptr::NonNull};

    /// Функции обязаны быть safe: макрос вызывает их внутри `unsafe extern fn`
    /// без своего unsafe-блока (edition 2024 снял неявный блок).
    fn slab_raw_alloc(layout: Layout) -> Option<NonNull<u8>> {
        // `alloc` с нулевым размером — UB по контракту аллокатора.
        if layout.size() == 0 {
            return None;
        }
        // SAFETY: layout ненулевого размера; `alloc` возвращает указатель,
        // выровненный по `layout.align()`, либо null.
        NonNull::new(unsafe { alloc(layout) })
    }

    fn slab_raw_dealloc(ptr: NonNull<u8>, layout: Layout) -> Result<()> {
        // SAFETY: ptr выдан `slab_raw_alloc` с этим же layout.
        unsafe { dealloc(ptr.as_ptr(), layout) };
        Ok(())
    }

    define_allocation_hooks!(slab_raw_alloc, slab_raw_dealloc);
}




/// Готовая очередь любого движка (ReadyQueue / carbon_bridge::RunQueue):
/// парковка разбуженных для signal-путей. Движок выбирает точка сборки
/// (boot ядра); dyn не нужен — signal не горячий путь.
pub trait ReadyQueueOps {
    /// Легализовать Init/Blocked → Ready и поставить в очередь.
    fn enqueue_wake(
        &mut self,
        reg: &registry::TaskRegistry<impl system_types::traits::arch::Arch>,
        cpu: system_types::traits::irq::CpuId,
        id: system_types::task::TaskId,
    ) -> Result<(), ready_queue::EnqueueError>;

    /// Release the scheduler entry of a task reaped on its home CPU.
    fn forget_task(&mut self, _id: system_types::task::TaskId) {}

    /// In the middle of long work, with no other lock held: lets go of the
    /// queue and lets the waiting interrupts in. The CPU stays with the
    /// caller. Where that is not possible — nothing.
    fn breathe(&mut self) {}

    /// Шаг 24 (TASK_SET_PRIO): переставить ключи стоящей задачи под
    /// новый (записанный) приоритет. Движки без ключей (klsm) — no-op:
    /// новая постановка прочитает приоритет из записи, стоящая запись
    /// доживает с прежним ключом (выбор не нарушается). Отказ — гонка с
    /// выходом записи: вызывающий молчит.
    fn reprio(
        &mut self,
        reg: &registry::TaskRegistry<impl system_types::traits::arch::Arch>,
        cpu: system_types::traits::irq::CpuId,
        id: system_types::task::TaskId,
    ) -> Result<(), ready_queue::EnqueueError> {
        let _ = (reg, cpu, id);
        Ok(())
    }
}

impl ReadyQueueOps for ready_queue::ReadyQueue {
    fn enqueue_wake(
        &mut self,
        reg: &registry::TaskRegistry<impl system_types::traits::arch::Arch>,
        cpu: system_types::traits::irq::CpuId,
        id: system_types::task::TaskId,
    ) -> Result<(), ready_queue::EnqueueError> {
        self.enqueue_task(reg, cpu, id)
    }

    // reprio: klsm не хранит ключей, которые можно переставить, — новая
    // постановка прочитает приоритет записи (док-блок трейта).
}

impl ReadyQueueOps for carbon_bridge::RunQueue {
    fn forget_task(&mut self, id: system_types::task::TaskId) {
        self.forget(id);
    }

    fn enqueue_wake(
        &mut self,
        reg: &registry::TaskRegistry<impl system_types::traits::arch::Arch>,
        cpu: system_types::traits::irq::CpuId,
        id: system_types::task::TaskId,
    ) -> Result<(), ready_queue::EnqueueError> {
        match self.enqueue_task(reg, cpu, id) {
            Ok(()) => Ok(()),
            Err(carbon_bridge::EnqueueError::Registry(e)) => {
                Err(ready_queue::EnqueueError::Registry(e))
            }
            // арена переполнена; для будильщика «запись не встала»
            Err(_) => Err(ready_queue::EnqueueError::BadState),
        }
    }

    fn reprio(
        &mut self,
        reg: &registry::TaskRegistry<impl system_types::traits::arch::Arch>,
        cpu: system_types::traits::irq::CpuId,
        id: system_types::task::TaskId,
    ) -> Result<(), ready_queue::EnqueueError> {
        self.reprio(reg, cpu, id)
            .map_err(|e| match e {
                carbon_bridge::EnqueueError::Registry(e) => {
                    ready_queue::EnqueueError::Registry(e)
                }
                carbon_bridge::EnqueueError::BadState
                | carbon_bridge::EnqueueError::ArenaFull => {
                    ready_queue::EnqueueError::BadState
                }
            })
    }
}

impl<T: ReadyQueueOps + ?Sized> ReadyQueueOps for ksync::MutexGuard<'_, T> {
    fn forget_task(&mut self, id: system_types::task::TaskId) {
        (**self).forget_task(id);
    }

    fn enqueue_wake(
        &mut self,
        reg: &registry::TaskRegistry<impl system_types::traits::arch::Arch>,
        cpu: system_types::traits::irq::CpuId,
        id: system_types::task::TaskId,
    ) -> Result<(), ready_queue::EnqueueError> {
        (**self).enqueue_wake(reg, cpu, id)
    }

    fn reprio(
        &mut self,
        reg: &registry::TaskRegistry<impl system_types::traits::arch::Arch>,
        cpu: system_types::traits::irq::CpuId,
        id: system_types::task::TaskId,
    ) -> Result<(), ready_queue::EnqueueError> {
        (**self).reprio(reg, cpu, id)
    }
}
