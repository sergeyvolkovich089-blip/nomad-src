//! Реестр адресных пространств (`AddressSpaceKObj`).
//!
//! Кап адресного пространства — это право отобразить что-либо в ЧУЖОЙ процесс.
//! Без него посредник (драйвер аудио, композитор) не смог бы положить кольцо
//! URPC в адресное пространство клиента: `MEM_MAP` обязан уметь назвать AS, не
//! совпадающий с AS вызывающего.
//!
//! # Почему отдельная таблица, а не индекс процесса
//!
//! Соблазн вывести object id из слота процесса разбивается о packing:
//! `ProcessId` — это ключ SlotMap из 64 бит (32 индекс + 32 версия), а под
//! индекс объекта в `object_id` отведено 48 бит. Версию выбросить нельзя —
//! тогда кап пережил бы свой процесс и после переиспользования слота указывал
//! бы на чужое AS. Поэтому AS получает собственный индекс (слот + поколение), а владельца
//! таблица хранит целиком, вместе с версией.
//!
//! Слоты переиспользуются под поколением ([`crate::gen_slots`]): уцелевший
//! кап не должен начать означать чужое адресное пространство (CWE-672), и
//! id прежнего поколения не разрешается.
//!
//! # Устаревший владелец
//!
//! `owner_of` возвращает `ProcessId` без проверки живучести: таблица не знает
//! про `ProcessTable` и не должна. Живучесть проверяет вызывающий —
//! `ProcessTable::with_process` отвергает мёртвый или переиспользованный ключ
//! как `ProcessError::Unknown`. Запись AS снимает kill-путь (шаг 11):
//! смерть последней задачи процесса → `ProcessTable::destroy` → перечисление
//! owned-капов вида ([`Process::owned_object_ids`]) и `release` каждого.
//! Чужие REF-капы на AS мёртвого владельца гасит тот же kill-путь sweep'ом
//! по object_id под серий-локом деривации (шаг 12:
//! `system_impl::cap::revoke_refs_of_dead_owner`) — держатели теряют
//! капы, а не носят инертные хендлы. Инертность `with_process` =
//! Unknown остаётся второй линией обороны (окно между destroy и sweep;
//! типы без kill-sweep — их запись снимается своим teardown'ом).

use alloc::vec::Vec;

use crate::capability::{
    decode_object_index, decode_object_type, encode_object_id, KernelObjectIndex,
};
use crate::gen_slots::GenSlots;
use crate::kobject::AddressSpaceKObj;
use crate::task::ProcessId;

/// Отказ реестра адресных пространств.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceError {
    /// Заняты все `max_spaces` слотов одновременно.
    Exhausted,
    /// Нет такого AS: чужой тип объекта, слот вне фронтира, старое
    /// поколение или запись уже снята.
    NoSuchSpace(usize),
}

/// Реестр адресных пространств: индекс (слот + поколение) -> владелец.
///
/// Сами таблицы страниц живут в `Process<A>` (`A::Vm`); здесь только связь
/// object id капа с процессом-владельцем.
///
/// Правка 2026-12-08: слоты переиспользуются под поколением
/// ([`GenSlots`]). Раньше индекс был монотонным, и `max_spaces` (1024)
/// ограничивал число процессов за ВСЁ время работы системы: 1025-й
/// `AS_CREATE` отказывал навсегда. Гарантия CWE-672 та же — id прежнего
/// поколения не разрешается.
pub struct AddressSpaceTable {
    slots: GenSlots<ProcessId>,
}

impl AddressSpaceTable {
    /// Таблица на `max_spaces` одновременно живых адресных пространств.
    pub fn new(max_spaces: usize) -> Self {
        Self { slots: GenSlots::new(max_spaces) }
    }

    /// Object id AS для владельческой записи процесса
    /// (`Process::insert_owned::<AddressSpaceKObj>`).
    pub const fn space_object_id(index: usize) -> usize {
        encode_object_id(AddressSpaceKObj::OBJID, index)
    }

    /// Обратная проекция: object id из капа -> индекс, если это `AddressSpaceKObj`.
    pub fn space_from_object_id(object_id: usize) -> Option<usize> {
        (decode_object_type(object_id) == AddressSpaceKObj::OBJID)
            .then(|| decode_object_index(object_id))
    }

    /// Сколько слотов когда-либо выдано (фронтир).
    pub fn allocated(&self) -> usize {
        self.slots.frontier()
    }

    /// Сколько AS живо сейчас.
    pub fn live(&self) -> usize {
        self.slots.live()
    }

    /// Зарегистрировать AS процесса и вернуть его object id.
    pub fn register(&self, owner: ProcessId) -> Result<usize, SpaceError> {
        let mut guard = self.slots.claim().ok_or(SpaceError::Exhausted)?;
        *guard = Some(owner);
        Ok(Self::space_object_id(guard.index()))
    }

    /// Владелец AS. Живучесть возвращённого id обязан проверить вызывающий.
    pub fn owner_of(&self, object_id: usize) -> Option<ProcessId> {
        let index = Self::space_from_object_id(object_id)?;
        *self.slots.lock(index)?
    }

    /// Снять запись AS; вернуть последнего владельца.
    pub fn release(&self, object_id: usize) -> Result<ProcessId, SpaceError> {
        let index =
            Self::space_from_object_id(object_id).ok_or(SpaceError::NoSuchSpace(object_id))?;
        let mut guard = self.slots.lock(index).ok_or(SpaceError::NoSuchSpace(object_id))?;
        guard.take().ok_or(SpaceError::NoSuchSpace(object_id))
    }

    /// Снять все записи, владельцем которых был `owner`, и вернуть их
    /// object id (kill-каскад процесса).
    ///
    /// Асимметрия владения AS_CREATE: кап адресного пространства получает
    /// ВЫЗЫВАЮЩИЙ (загрузчик), а запись реестра принадлежит НОВОМУ
    /// процессу. Смерть последней задачи нового процесса не находит его
    /// AS-записей в собственных owned-капах (их нет — кап у загрузчика),
    /// поэтому kill-путь снимает записи по ВЛАДЕЛЬЦУ ЗАПИСИ: мёртвый
    /// процесс не может владеть адресными пространствами. Уже снятые
    /// (смерть владельца капа, двойной kill) — молча пропускаются:
    /// дублей в возврате нет, повторный вызов — пуст.
    ///
    /// Выравнивать с `forget_space`/REF-sweep обязан вызывающий — по
    /// возвращённому списку, как и для записей за owned-капами.
    pub fn drain_owned_by(&self, owner: ProcessId) -> impl Iterator<Item = usize> + '_ {
        self.slots.drain_where(move |pid| *pid == owner)
            .map(|(index, _)| Self::space_object_id(index))
    }

    /// Collecting convenience for non-teardown callers.
    pub fn release_owned_by(&self, owner: ProcessId) -> Vec<usize> {
        self.drain_owned_by(owner).collect()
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
        spaces: AddressSpaceTable,
    }

    fn setup<A: Arch>(max_spaces: usize) -> Env<A> {
        Env {
            procs: ProcessTable::new(4),
            spaces: AddressSpaceTable::new(max_spaces),
        }
    }

    #[test]
    fn register_and_owner_of_roundtrip() {
        let e = setup::<crate::mock::TestArch>(8);
        let pid = e.procs.create(Process::new()).unwrap();
        let id = e.spaces.register(pid).unwrap();
        assert_eq!(decode_object_type(id), AddressSpaceKObj::OBJID);
        assert_eq!(e.spaces.owner_of(id), Some(pid));
        assert_eq!(
            AddressSpaceTable::space_object_id(
                AddressSpaceTable::space_from_object_id(id).unwrap()
            ),
            id
        );
    }

    #[test]
    fn foreign_type_and_ahead_of_counter_are_not_spaces() {
        let e = setup::<crate::mock::TestArch>(8);
        let pid = e.procs.create(Process::new()).unwrap();
        let _ = e.spaces.register(pid).unwrap();
        let foreign = encode_object_id(SyncKObj::OBJID, 0);
        assert_eq!(AddressSpaceTable::space_from_object_id(foreign), None);
        for bogus in [foreign, AddressSpaceTable::space_object_id(5)] {
            assert_eq!(e.spaces.owner_of(bogus), None);
            assert_eq!(e.spaces.release(bogus), Err(SpaceError::NoSuchSpace(bogus)));
        }
    }

    #[test]
    fn release_removes_owner_and_second_release_fails() {
        let e = setup::<crate::mock::TestArch>(8);
        let pid = e.procs.create(Process::new()).unwrap();
        let id = e.spaces.register(pid).unwrap();
        assert_eq!(e.spaces.release(id), Ok(pid));
        assert_eq!(e.spaces.owner_of(id), None);
        assert_eq!(e.spaces.release(id), Err(SpaceError::NoSuchSpace(id)));
        assert_eq!(e.spaces.live(), 0);
        // Слот переиспользуется, но под новым поколением: старый id мёртв.
        let again = e.spaces.register(pid).unwrap();
        assert_ne!(again, id);
        assert_eq!(e.spaces.owner_of(id), None);
        assert_eq!(e.spaces.owner_of(again), Some(pid));
        assert_eq!(e.spaces.allocated(), 1, "слот переиспользован, фронтир не вырос");
    }

    #[test]
    fn exhaustion_counts_live_spaces_only() {
        let e = setup::<crate::mock::TestArch>(2);
        let pid = e.procs.create(Process::new()).unwrap();
        let a = e.spaces.register(pid).unwrap();
        let b = e.spaces.register(pid).unwrap();
        assert_ne!(a, b, "один процесс вправе иметь несколько AS-записей");
        assert_eq!(e.spaces.allocated(), 2);
        assert_eq!(e.spaces.register(pid), Err(SpaceError::Exhausted));
        assert_eq!(AddressSpaceTable::space_from_object_id(b), Some(1));
        e.spaces.release(a).unwrap();
        assert!(e.spaces.register(pid).is_ok(), "освобождённый слот снова в деле");
    }

    #[test]
    fn release_owned_by_takes_only_owners_records() {
        let e = setup::<crate::mock::TestArch>(8);
        let loader = e.procs.create(Process::new()).unwrap();
        let prog = e.procs.create(Process::new()).unwrap();
        // AS_CREATE-сценарий: запись принадлежит программе, кап — загрузчику.
        let prog_space = e.spaces.register(prog).unwrap();
        let loader_space = e.spaces.register(loader).unwrap();
        assert_eq!(e.spaces.owner_of(prog_space), Some(prog));

        let released = e.spaces.release_owned_by(prog);
        assert_eq!(
            released,
            alloc::vec![prog_space],
            "снимается запись только умирающего владельца"
        );
        assert_eq!(e.spaces.owner_of(prog_space), None);
        assert_eq!(
            e.spaces.owner_of(loader_space),
            Some(loader),
            "чужие записи не тронуты"
        );

        // Повтор (двойной kill-путь) — пуст, дублей нет.
        assert!(e.spaces.release_owned_by(prog).is_empty());
        // Снятая запись не оживает: поколение поднято, owner_of — None.
        assert_eq!(e.spaces.owner_of(prog_space), None);
    }
}
