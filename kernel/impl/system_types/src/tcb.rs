//! Реестр TCB (`TcbKObj`): программы — контейнеры планировочных контекстов.
//!
//! Шаг 20 (переработка task-группы): TCB и планировочный контекст РАЗДЕЛЬНЫ.
//! TCB — «программа с потоками»: якорь общей памяти (AS процесса-владельца)
//! и точка полномочий для заведения контекстов (`TASK_CTX_CREATE`).
//! Сам TCB НЕ исполняется: у него нет ни kernel-стека, ни кадра регистров,
//! ни состояния планировщика — всё это живёт у контекстов (записей реестра
//! задач). Несколько контекстов одного TCB разделяют память: они относятся
//! к процессу-владельцу TCB (общая `vm` процесса), но каждый несёт
//! собственные регистры (`TASK_CTX_REGS`), стек юзера и TLS (`TASK_TLS`).
//!
//! # Почему отдельная таблица (как [`crate::aspace`])
//!
//! Тот же packing-аргумент, что у SPACES: `ProcessId` — ключ SlotMap
//! (32 индекса + 32 версии), под индекс объекта в `object_id` отведено
//! 48 бит, выбросить версию нельзя (кап пережил бы слот и после
//! переиспользования указывал бы на чужую программу). Поэтому TCB получает
//! собственный индекс (слот + поколение), а владельца таблица хранит целиком.
//! Индексы не перевыдаются: уцелевший кап не должен начать означать
//! чужой TCB (CWE-672).
//!
//! # Жизненный цикл записи
//!
//! * `TASK_CREATE` — [`TcbTable::create`] (полномочие — AS-кап с правом
//!   `MAP`: держатель решает, в чьей памяти заводить программу);
//! * `CAP_DESTROY_OWNED` над `TcbKObj` — [`TcbTable::release`]: снятие
//!   владения гасит запись (живые ссылки на кап отказом `HasReferences`
//!   гасятся раньше — порядок как у `FrameRangeKObj`/`mem_release_frame`).
//!   Контексты, уже созданные под TCB, НЕ убиваются: их исполнение —
//!   записи реестра задач, смерть — их собственные пути (TASK_EXIT,
//!   фолт-контракт). Это владение якорем программы, не процессом.
//! * Смерть процесса-владельца запись пока НЕ снимает — известный пробел
//!   (как слоты `SyncKObj` у `destroy_owned_typed`): kill-каскад не
//!   поднимался до этой таблицы, сборка — отдельный шаг. Устаревший
//!   TCB-хендл при этом отклоняется `NoSuchTcb` — тихой подмены нет.
//!
//! `owner_of`/`record_of` не проверяют живучесть процесса: таблица не
//! знает про `ProcessTable`; живучесть проверяет вызывающий через
//! `ProcessTable::with_process` (`ProcessError::Unknown`).

use crate::capability::{
    decode_object_index, decode_object_type, encode_object_id, KernelObjectIndex,
};
use crate::gen_slots::GenSlots;
use crate::kobject::TcbKObj;
use crate::task::ProcessId;

/// Отказ реестра TCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcbError {
    /// Заняты все `max_tcbs` слотов одновременно (слоты переиспользуются
    /// под поколением, правка 2026-12-08).
    Exhausted,
    /// Нет такого TCB: чужой тип объекта, индекс за счётчиком или запись
    /// уже снята (владельческий кап уничтожен).
    NoSuchTcb(usize),
}

/// Запись TCB: программа — контейнер контекстов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbRecord {
    /// Процесс-владелец: его `vm` — общая память всех контекстов TCB,
    /// его кап-таблица держит объекты программы.
    pub owner: ProcessId,
    /// Object id AS, к которому привязана программа (общая память).
    /// Поле — идентичность/диагностика привязки: ядро его не
    /// переотображает (`MEM_MAP` остаётся единственной точкой отображений),
    /// трансляции (например TLS) идут через `vm` владельца.
    pub space: usize,
    /// Group that paid for this TCB, even if the process slot is gone.
    pub group: Option<usize>,
}

/// Реестр TCB: индекс -> (владелец, AS программы).
pub struct TcbTable {
    slots: GenSlots<TcbRecord>,
}

impl TcbTable {
    /// Таблица на `max_tcbs` программ.
    pub fn new(max_tcbs: usize) -> Self {
        Self {
            slots: GenSlots::new(max_tcbs),
        }
    }

    /// Object id TCB для владельческой записи процесса
    /// (`Process::insert_owned::<TcbKObj>`).
    pub const fn tcb_object_id(index: usize) -> usize {
        encode_object_id(TcbKObj::OBJID, index)
    }

    /// Обратная проекция: object id из капа -> индекс, если это `TcbKObj`.
    pub fn tcb_from_object_id(object_id: usize) -> Option<usize> {
        (decode_object_type(object_id) == TcbKObj::OBJID)
            .then(|| decode_object_index(object_id))
    }

    /// Число выданных индексов.
    pub fn allocated(&self) -> usize {
        self.slots.frontier()
    }

    /// Завести TCB программы в памяти процесса-владельца AS `space`
    /// и вернуть его object id.
    pub fn create(&self, owner: ProcessId, space: usize, group: Option<usize>) -> Result<usize, TcbError> {
        let mut guard = self.slots.claim().ok_or(TcbError::Exhausted)?;
        *guard = Some(TcbRecord { owner, space, group });
        Ok(Self::tcb_object_id(guard.index()))
    }

    /// Запись TCB (владелец + AS программы). `None` — записи нет:
    /// чужой тип, индекс за счётчиком или запись снята.
    pub fn record_of(&self, object_id: usize) -> Option<TcbRecord> {
        let index = Self::tcb_from_object_id(object_id)?;
        *self.slots.lock(index)?
    }

    /// Процесс-владелец TCB. Живучесть id обязан проверить вызывающий.
    pub fn owner_of(&self, object_id: usize) -> Option<ProcessId> {
        self.record_of(object_id).map(|r| r.owner)
    }

    /// Снять запись TCB; вернуть её последним содержимым.
    pub fn release(&self, object_id: usize) -> Result<TcbRecord, TcbError> {
        let index =
            Self::tcb_from_object_id(object_id).ok_or(TcbError::NoSuchTcb(object_id))?;
        self.slots
            .lock(index)
            .ok_or(TcbError::NoSuchTcb(object_id))?
            .take()
            .ok_or(TcbError::NoSuchTcb(object_id))
    }

    /// Retire records whose address space owner exited, including TCBs
    /// whose owning capabilities were held by a loader.
    pub fn release_owned_by(&self, owner: ProcessId) -> alloc::vec::Vec<(usize, TcbRecord)> {
        let mut released = alloc::vec::Vec::new();
        self.slots.for_each_live(|guard| {
            if guard.as_ref().is_some_and(|record| record.owner == owner) {
                let object_id = Self::tcb_object_id(guard.index());
                released.push((object_id, guard.take().unwrap()));
            }
        });
        released
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::encode_object_id;
    use crate::kobject::SyncKObj;
    use crate::process_table::ProcessTable;
    use crate::task::Process;
    use crate::traits::arch::Arch;

    /// Реестр процессов нужен, чтобы `ProcessId` были настоящими.
    struct Env<A: Arch> {
        procs: ProcessTable<A>,
        tcbs: TcbTable,
    }

    fn setup<A: Arch>(max_tcbs: usize) -> Env<A> {
        Env {
            procs: ProcessTable::new(4),
            tcbs: TcbTable::new(max_tcbs),
        }
    }

    #[test]
    fn create_and_record_of_roundtrip() {
        let e = setup::<crate::mock::TestArch>(8);
        let pid = e.procs.create(Process::new()).unwrap();
        let space = 0x4_0000_0000_0001; // object id AS (с типом)
        let id = e.tcbs.create(pid, space, None).unwrap();
        assert_eq!(decode_object_type(id), TcbKObj::OBJID);
        assert_eq!(
            e.tcbs.record_of(id),
            Some(TcbRecord {
                owner: pid,
                group: None,
                space
            })
        );
        assert_eq!(e.tcbs.owner_of(id), Some(pid));
        assert_eq!(
            TcbTable::tcb_object_id(TcbTable::tcb_from_object_id(id).unwrap()),
            id
        );
    }

    #[test]
    fn foreign_type_and_ahead_of_counter_are_not_tcbs() {
        let e = setup::<crate::mock::TestArch>(8);
        let pid = e.procs.create(Process::new()).unwrap();
        let _ = e.tcbs.create(pid, 0, None).unwrap();
        let foreign = encode_object_id(SyncKObj::OBJID, 0);
        assert_eq!(TcbTable::tcb_from_object_id(foreign), None);
        for bogus in [foreign, TcbTable::tcb_object_id(5)] {
            assert_eq!(e.tcbs.record_of(bogus), None);
            assert_eq!(e.tcbs.owner_of(bogus), None);
            assert_eq!(e.tcbs.release(bogus), Err(TcbError::NoSuchTcb(bogus)));
        }
    }

    #[test]
    fn release_removes_record_and_second_release_fails() {
        let e = setup::<crate::mock::TestArch>(8);
        let pid = e.procs.create(Process::new()).unwrap();
        let id = e.tcbs.create(pid, 0x77, None).unwrap();
        assert_eq!(
            e.tcbs.release(id),
            Ok(TcbRecord {
                owner: pid,
                group: None,
                space: 0x77
            })
        );
        assert_eq!(e.tcbs.record_of(id), None);
        assert_eq!(e.tcbs.release(id), Err(TcbError::NoSuchTcb(id)));
        // Снятый TCB не оживает: слот переиспользован под новым поколением.
        let id2 = e.tcbs.create(pid, 0, None).unwrap();
        assert_ne!(id, id2);
        assert_eq!(e.tcbs.record_of(id), None);
        assert_eq!(e.tcbs.allocated(), 1, "фронтир не вырос");
    }

    #[test]
    fn exhaustion_counts_live_tcbs_only() {
        let e = setup::<crate::mock::TestArch>(2);
        let pid = e.procs.create(Process::new()).unwrap();
        let a = e.tcbs.create(pid, 0, None).unwrap();
        let b = e.tcbs.create(pid, 0, None).unwrap();
        assert_ne!(a, b, "один процесс вправе иметь несколько программ");
        assert_eq!(e.tcbs.allocated(), 2);
        assert_eq!(e.tcbs.create(pid, 0, None), Err(TcbError::Exhausted));
        assert_eq!(TcbTable::tcb_from_object_id(b), Some(1));
        e.tcbs.release(a).unwrap();
        assert!(e.tcbs.create(pid, 0, None).is_ok());
    }

    /// Несколько TCB одного владельца — и запись хранит AS каждой:
    /// «программа с потоками» начинается с якоря, контексты пойдут
    /// реестром задач (`TASK_CTX_CREATE`), не здесь.
    #[test]
    fn several_programs_of_one_owner_keep_own_spaces() {
        let e = setup::<crate::mock::TestArch>(8);
        let pid = e.procs.create(Process::new()).unwrap();
        let a = e.tcbs.create(pid, 0x1000, None).unwrap();
        let b = e.tcbs.create(pid, 0x2000, None).unwrap();
        assert_eq!(e.tcbs.owner_of(a), Some(pid));
        assert_eq!(e.tcbs.owner_of(b), Some(pid));
        assert_eq!(e.tcbs.record_of(a).unwrap().space, 0x1000);
        assert_eq!(e.tcbs.record_of(b).unwrap().space, 0x2000);
    }

    #[test]
    fn owner_exit_retires_its_tcbs_and_preserves_the_charged_group() {
        let e = setup::<crate::mock::TestArch>(2);
        let first = e.procs.create(Process::new()).unwrap();
        let second = e.procs.create(Process::new()).unwrap();
        let dead = e.tcbs.create(first, 0x1000, Some(3)).unwrap();
        let alive = e.tcbs.create(second, 0x2000, Some(4)).unwrap();

        assert_eq!(e.tcbs.release_owned_by(first), [(dead, TcbRecord {
            owner: first, space: 0x1000, group: Some(3),
        })]);
        assert!(e.tcbs.release_owned_by(first).is_empty());
        assert!(e.tcbs.record_of(dead).is_none());
        assert!(e.tcbs.record_of(alive).is_some());
        assert_ne!(e.tcbs.create(second, 0x2000, Some(4)).unwrap(), dead);
    }

}
