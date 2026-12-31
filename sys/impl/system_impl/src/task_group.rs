//! Группы задач и квоты: сисколлы и точки зарядки/возврата (шаг 22).
//!
//! Группа задач — контейнер процессов с квотами (Fuchsia Jobs + walk-up
//! учёт cgroups v2; полный разбор семантики — в доке
//! `system_types::task_group`). Здесь живут четыре сисколла полосы
//! 28..=31 и ВСЕ точки, где ресурсы группы создаются и освобождаются:
//!
//! | Вид квоты | Заряд (создание) | Возврат (освобождение) |
//! | --- | --- | --- |
//! | `TG_QUOTA_MEM` | `MEM_ALLOC` — страницы диапазона, группа вызывающего | снятие капа диапазона (`DESTROY_OWNED`/`REVOKE`) |
//! | `TG_QUOTA_WORKERS` | `TASK_CTX_CREATE` — контекст, группа владельца TCB | смерть контекста (kill-путь `impl/kernel/src/kill.rs`) |
//! | `TG_QUOTA_TCBS` | `TASK_CREATE` — запись TCB, группа владельца AS | `tcb_release` (DESTROY_OWNED + REVOKE над TcbKObj) |
//! | `TG_QUOTA_PROCS` | `AS_CREATE` — новый процесс, группа-аргумент | смерть последней задачи процесса (kill-путь, по полю группы) |
//! | `TG_QUOTA_CHANNELS` | `IPC_CHANNEL_CREATE` — канал, группа вызывающего | `CAP_REVOKE` над капом канала (graceful-close запись НЕ снимает) |
//! | `TG_QUOTA_GROUPS` | `TASK_GROUP_CREATE` — ребёнок (делает сама таблица) | `TASK_GROUP_DESTROY` |
//! | `TG_QUOTA_CAPS` | не заряд: `AS_CREATE` применяет лимит к кап-таблицам нового процесса | — (живёт в пер-процессных `ObjectTable`) |
//! | `TG_QUOTA_PRIO` | не заряд: `TASK_CTX_CREATE` и `TASK_SET_PRIO` сверяют приоритет с группой владельца задачи | — |
//!
//! # Правило зарядки
//!
//! Заряд идёт ДО создания ресурса (deny на границе, без следов), отказ
//! следующих фаз обязан вернуть его (полный откат, как у квот пулов).
//! Возврат молчалив (паттерн `PoolTable::refund`): он живёт на путях
//! отката и смерти, где исходный сбой уже сообщён.
//!
//! # Границы (честно)
//!
//! * **Квота отражает реальность.** Известные пробелы освобождения ядра
//!   удерживают квоту ровно настолько, насколько ресурс реально жив:
//!   записи TCB и каналов при смерти владельца не снимаются (пробелы
//!   шага 20/15) — заряд остаётся; owned-капы диапазонов при смерти
//!   владельца дропаются без возврата кадров в пул — страницы остаются
//!   занятыми, заряд тоже.
//! * **Boot-спавн не заряжается.** Задача модуля 0 (init) заводится
//!   boot-цепочкой мимо `TASK_CTX_CREATE` — WORKERS для неё не списан,
//!   возврат в kill-пути сатурируется в ноль.
//! * **Миграции процессов между группами нет** (`Process::group`
//!   иммутабелен после создания): перенос потребовал бы пересписания
//!   всех живых зарядов — отдельный шаг при реальной потребности.
//!
//! # Порядок локов
//!
//! Ячейка процесса (чтение группы) -> [ОТПУСТИТЬ] -> слоты групп
//! (walk-up, канонический порядок «лист -> корень» — см. доку таблицы).
//! Групповые локи НИКОГДА не берутся под ячейкой процесса; серий-лок
//! деривации -> слоты групп (ревокация кадра/канала) обратного пути не
//! имеет: групповые сисколлы деривационных локов не берут.

use system_types::capability::{CapabilityData, Rights};
use system_types::kobject::TaskGroupKObj;
use system_types::task_group::{
    TaskGroupError, TG_QUOTA_CAPS, TG_QUOTA_KINDS, TG_QUOTA_PRIO, TG_QUOTA_UNLIMITED,
};
use system_types::task::{cap_handle_index, CapId, ProcessId, CAP_QUOTA_MAX};
#[cfg(doc)]
use system_types::task::DEFAULT_CAP_QUOTA;
use system_types::traits::arch::Arch;
use task_manager::registry::MAX_SHADOW_PRIO;


use crate::abi::CapKind;
use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;

impl<'a, A: Arch> Syscall<'a, A> {
    // ---------- Сисколлы полосы 28..=31 ----------

    /// `TASK_GROUP_CREATE(parent_handle, parent_kind) -> group_handle`
    /// (право `WRITE` на капе родителя).
    ///
    /// Заряд `TG_QUOTA_GROUPS` родителю и всей цепочке делает сама
    /// [`system_types::task_group::TaskGroupTable::create`] (инвариант
    /// нельзя доверять каждому вызывающему); отказ вставки капа откатывает
    /// запись (release возвращает заряд родителю). Корень (`parent ==
    /// None`) заводит только boot — безродительских групп из юзерспейса
    /// не существует.
    pub fn task_group_create(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        // Полномочие: WRITE на капе родителя — делегирование подгрупп
        // (mint с сужением от init; глубина ≤ 2 — план 3.3).
        let parent = self.resolve_cap_object::<TaskGroupKObj>(ctx, args[0], kind, Rights::WRITE)?;
        let object_id = groups.create(Some(parent)).map_err(SysError::TaskGroup)?;
        // Кап — ВЫЗЫВАЮЩЕМУ (создатель держит управление: mint передаст
        // наблюдателя с READ, загрузчику сервиса — WRITE).
        match self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<TaskGroupKObj>(CapabilityData::new(object_id))
        }) {
            Ok(Ok(id)) => Ok(id.handle()),
            // Квота кап-таблицы вызывающего: откат — записи группы нет
            // (release возвращает заряд GROUPS родителю).
            Ok(Err(e)) => {
                let _ = groups.release(object_id);
                Err(SysError::Cap(e))
            }
            Err(e) => {
                let _ = groups.release(object_id);
                Err(SysError::Process(e))
            }
        }
    }

    /// `TASK_GROUP_DESTROY(group_handle, group_kind)` — снятие владения
    /// капом группы.
    ///
    /// Живые REF-ссылки гасятся отказом `HasReferences` раньше (забота
    /// `remove_owned_capability` — порядок как у TCB). Строгая пустота:
    /// живые члены или дочерние группы — `TASK_GROUP_NOT_EMPTY`
    /// (kill-группы в ядре нет: смерть задач — у держателей их капов;
    /// супервизор, создавший процессы, держит их AS/TCB-капы и убирает
    /// сам). Отказ `NotEmpty` возвращает кап на место
    /// ([`Process::restore_owned_capability`] — undo `take` тем же
    /// индексом, как у mint-фаз).
    pub fn task_group_destroy(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        self.group_release(ctx, args[0])
    }

    /// Снятие владения капом группы — общий внутренний путь
    /// `TASK_GROUP_DESTROY` и `CAP_DESTROY_OWNED` над `TaskGroupKObj`
    /// (оба сходятся в ОДНОМ release — расхождения semantics, как у
    /// «двух путей уничтожения» кадров, исключены).
    ///
    /// Живые REF-ссылки гасятся отказом `HasReferences` раньше (забота
    /// `remove_owned_capability` — порядок как у TCB). Строгая пустота:
    /// живые члены или дочерние группы — `TASK_GROUP_NOT_EMPTY`
    /// (kill-группы в ядре нет: смерть задач — у держателей их капов;
    /// супервизор, создавший процессы, держит их AS/TCB-капы и убирает
    /// сам). Отказ `NotEmpty` возвращает кап на место
    /// ([`Process::restore_owned_capability`] — undo `take` тем же
    /// индексом, как у mint-фаз).
    pub(crate) fn group_release(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
    ) -> Result<usize, SysError> {
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        let id = CapId::<TaskGroupKObj>::new(cap_handle_index(handle));
        // Владельческая запись несёт весь набор прав типа — держатель
        // owned-капа группы по определению имеет WRITE (гейт права
        // не нужен, как у tcb_release).
        let removed = self
            .procs
            .with_process(ctx.proc, |p| p.remove_owned_pending::<TaskGroupKObj>(id))??;
        let object_id = removed.object_id();
        match groups.release(object_id) {
            // Пустая группа снята; заряд GROUPS родителю таблица
            // вернула сама. Подмены нет: индексы монотонны.
            Ok(_rec) => {
                let _ = self.procs.with_process(ctx.proc, |p| p.finish_owned_pending(id));
                Ok(0)
            }
            Err(e) => {
                // Откат: владение на место (тот же индекс), вызывающий
                // сохраняет управление группой.
                let _ = self.procs.with_process(ctx.proc, |p| {
                    p.restore_owned_capability::<TaskGroupKObj>(id, removed)
                });
                Err(SysError::TaskGroup(e))
            }
        }
    }

    /// `TASK_GROUP_LIMIT(group_handle, group_kind, quota_kind, value)`
    /// — право `WRITE`.
    ///
    /// `quota_kind` — символ `TG_QUOTA_*`, `value` — `u64`;
    /// `TG_QUOTA_UNLIMITED` снимает лимит. Лимит ниже текущего
    /// потребления допустим: живое не отнимается, отказ получают новые
    /// заряды (cgroups-семантика). Нулевой `TG_QUOTA_CAPS` —
    /// `BAD_ARGUMENT`: нулевые кап-таблицы бессмысленны; лимиты прочих
    /// видов в 0 допустимы (полный запрет новых зарядов). `TG_QUOTA_PRIO`
    /// — номер приоритета: за полосой приоритетов — `BAD_ARGUMENT`
    /// (такой лимит запретил бы заводить потоки вообще).
    pub fn task_group_limit(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (quota_kind, value) = (args[2], args[3] as u64);
        if quota_kind >= TG_QUOTA_KINDS {
            return Err(SysError::TaskGroup(TaskGroupError::BadQuota(quota_kind)));
        }
        if quota_kind == TG_QUOTA_CAPS && value == 0 {
            return Err(SysError::BadArgument);
        }
        if quota_kind == TG_QUOTA_PRIO && value != TG_QUOTA_UNLIMITED && value > MAX_SHADOW_PRIO as u64 {
            return Err(SysError::BadArgument);
        }
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        let object_id = self.resolve_cap_object::<TaskGroupKObj>(ctx, args[0], kind, Rights::WRITE)?;
        groups
            .set_limit(object_id, quota_kind, value)
            .map_err(SysError::TaskGroup)?;
        Ok(0)
    }

    /// `TASK_GROUP_QUERY(group_handle, group_kind, quota_kind)`
    /// -> `(rax = limit, rdx = usage)` — право `READ`.
    ///
    /// Наблюдение без мутации (второй результат-регистр — как бейдж
    /// `IPC_RECV`). `usage` — потребление ПОДдерева группы (walk-up).
    pub fn task_group_query(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<(usize, u64), SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let quota_kind = args[2];
        if quota_kind >= TG_QUOTA_KINDS {
            return Err(SysError::TaskGroup(TaskGroupError::BadQuota(quota_kind)));
        }
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        let object_id = self.resolve_cap_object::<TaskGroupKObj>(ctx, args[0], kind, Rights::READ)?;
        let rec = groups
            .record_of(object_id)
            .ok_or(SysError::TaskGroup(TaskGroupError::NoSuchGroup(object_id)))?;
        Ok((rec.limit[quota_kind] as usize, rec.usage[quota_kind]))
    }

    /// `TASK_GROUP_KILL(group_handle, group_kind) -> приговорено задач`
    /// — право `WRITE` (шаг 24).
    ///
    /// Остановка сервиса перестала зависеть от держателей капов: группа —
    /// структурный якорь. Каждая задача каждого процесса ПОДДЕРЕВА группы
    /// (свои + дочерние) получает приговор той же safe-point-механикой,
    /// что и TASK_KILL (см. [`crate::task::Syscall::mark_kill`]):
    /// не-исполняющиеся разбираются диспетчером вызывающего сразу после
    /// возврата, исполняющиеся — их ядрами на безопасных точках. Записи
    /// групп НЕ снимаются (квоты/структура — для разбора супервизором);
    /// смерть последней задачи каждого члена сработает сама. Смерть
    /// сработает EXIT_BIND-ами со словом `TASK_DEATH_KILL`.
    pub fn task_group_kill(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        let group = self.resolve_cap_object::<TaskGroupKObj>(ctx, args[0], kind, Rights::WRITE)?;
        // Живая запись группы (снята ревокацией — честный отказ).
        groups
            .record_of(group)
            .ok_or(SysError::TaskGroup(TaskGroupError::NoSuchGroup(group)))?;
        // Одна задача за раз, без памяти под списки: остановить группу
        // нужно как раз тогда, когда память кончилась. Группа процесса и
        // её место в дереве не меняются; саму задачу `mark_kill`
        // проверяет под локом заново. Переполнение kill-очереди
        // останавливает обход — диспетчер разбирает накопленное сразу
        // после возврата, повторный вызов добивает остальных.
        //
        // A thread of the group makes others while it is being walked, and
        // they may land behind the walk. A condemned one makes none that
        // outlive it (`task_ctx_create`), so a pass that condemned nobody
        // new has left nobody out.
        let mut marked = 0usize;
        loop {
            let before = marked;
            let mut last = 0;
            while let Some((number, tid, owner)) = self.reg.next_task(last) {
                last = number;
                let of = self.procs.with_process_ref(owner, |p| p.group()).ok().flatten();
                if !of.is_some_and(|g| groups.is_within(g, group)) {
                    continue;
                }
                match self.mark_kill(tid, system_types::task::TASK_DEATH_KILL) {
                    Ok(newly) => marked += usize::from(newly),
                    Err(SysError::QueueExhausted) => return Ok(marked),
                    // Задача умерла сама между снимком и приговором: казнить
                    // некого — обход группы продолжается (аудит 2026-12-19).
                    Err(SysError::Registry(task_manager::registry::RegistryError::Unknown(_))) => {}
                    Err(e) => return Err(e),
                }
            }
            if marked == before {
                break;
            }
        }
        Ok(marked)
    }

    // ---------- Точки зарядки/возврата (для остальных групп) ----------

    /// Заряд `amount` единиц вида `kind` группе процесса `pid`.
    ///
    /// Членство читается под ячейкой процесса, лок отпускается ДО
    /// групповых локов (порядок модуля). `None`-группа (boot-легаси) —
    /// no-op: процесс вне группового учёта. Реестр групп обязан быть
    /// подключён — иначе ресурсы шли бы мимо квот (честный UNAVAILABLE).
    pub(crate) fn group_charge_of_proc(
        &self,
        pid: ProcessId,
        kind: usize,
        amount: u64,
    ) -> Result<(), SysError> {
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        let group = self
            .procs
            .with_process_ref(pid, |p| p.group())
            .map_err(SysError::Process)?;
        if let Some(g) = group {
            groups.charge(g, kind, amount).map_err(SysError::TaskGroup)?;
        }
        Ok(())
    }

    /// Возврат `amount` единиц вида `kind` группе процесса `pid`
    /// (молчалив: пути отката и смерти — исходный сбой уже сообщён).
    pub(crate) fn group_refund_of_proc(&self, pid: ProcessId, kind: usize, amount: u64) {
        let Some(groups) = self.groups else {
            return;
        };
        let Ok(Some(g)) = self.procs.with_process_ref(pid, |p| p.group()) else {
            return;
        };
        groups.refund(g, kind, amount);
    }

    /// Вправе ли задача группы `group` просить приоритет `prio`
    /// (`TG_QUOTA_PRIO`, строжайший на цепочке). Группа — владельца
    /// ЗАДАЧИ, кто бы ни просил: лимит ограничивает то, что в группе
    /// исполняется. `None`-группа (boot-легаси) — вне учёта.
    pub(crate) fn check_prio(&self, group: Option<usize>, prio: usize) -> Result<(), SysError> {
        let Some(group) = group else {
            return Ok(());
        };
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        let best = groups.best_prio(group).map_err(SysError::TaskGroup)?;
        if (prio as u64) < best {
            return Err(SysError::TaskGroup(TaskGroupError::Quota {
                kind: TG_QUOTA_PRIO,
                requested: prio as u64,
                available: best,
            }));
        }
        Ok(())
    }

    /// Наследуемый потолок кап-таблиц процесса группы (`TG_QUOTA_CAPS`;
    /// UNLIMITED → [`CAP_QUOTA_MAX`]: старт [`DEFAULT_CAP_QUOTA`], дальше
    /// рост из бюджета памяти группы). Применяет
    /// её `AS_CREATE` к таблицам нового процесса группы `object_id`.
    pub(crate) fn group_caps_quota(&self, object_id: usize) -> Result<usize, SysError> {
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        let rec = groups
            .record_of(object_id)
            .ok_or(SysError::TaskGroup(TaskGroupError::NoSuchGroup(object_id)))?;
        Ok(if rec.limit[TG_QUOTA_CAPS] == TG_QUOTA_UNLIMITED {
            CAP_QUOTA_MAX
        } else {
            rec.limit[TG_QUOTA_CAPS] as usize
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi;
    use crate::mock::{err, frame, ok, setup, Ctx};
    use crate::syserr::code;

    use system_types::capability::KernelObjectIndex as _;
    use system_types::task::{cap_slots_pages, CAP_GROW_SLOTS, DEFAULT_CAP_QUOTA};
    use system_types::kobject::{AddressSpaceKObj, MemoryPoolKObj};
    use system_types::task_group::{
        TG_QUOTA_CHANNELS, TG_QUOTA_GROUPS, TG_QUOTA_MEM, TG_QUOTA_PROCS, TG_QUOTA_TCBS,
        TG_QUOTA_WORKERS,
    };

    /// Завести дочернюю группу под root-группой вызывающего.
    fn make_group(c: &Ctx) -> usize {
        ok(
            c,
            abi::SYS_TASK_GROUP_CREATE,
            [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0],
        )
    }

    /// Снапшот (limit, usage) группы по виду — через QUERY-кадр.
    fn quota_of(c: &Ctx, group: usize, kind: usize) -> (usize, u64) {
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(
            abi::SYS_TASK_GROUP_QUERY,
            [group, abi::CAP_KIND_OWNED, kind, 0, 0, 0],
        );
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            crate::dispatch::SyscallFlow::Returned
        );
        (f.result, f.aux)
    }

    /// Usage группы по виду.
    fn usage_of(c: &Ctx, group: usize, kind: usize) -> u64 {
        quota_of(c, group, kind).1
    }

    /// Пул с бюджетом и владельческим капом у вызывающего.
    fn new_pool(c: &Ctx, budget: usize) -> usize {
        let pool = c.env.seed_pool(budget, 4);
        c.env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<MemoryPoolKObj>(CapabilityData::new(pool))
                    .unwrap()
                    .handle()
            })
            .unwrap()
    }

    /// Процесс-владелец AS по хендлу его владельческого капа
    /// (хендл и object id AS кодируются одинаково).
    fn space_owner(c: &Ctx, as_handle: usize) -> system_types::task::ProcessId {
        let object_id = (AddressSpaceKObj::OBJID << 48) | cap_handle_index(as_handle);
        c.env.spaces.owner_of(object_id).unwrap()
    }

    #[test]
    fn group_create_charges_parent_groups_and_mints_cap() {
        let c = setup();
        let g = make_group(&c);
        // Заряд GROUPS виден в корневой группе (walk-up) через QUERY.
        assert_eq!(
            quota_of(&c, c.group, TG_QUOTA_GROUPS),
            (u64::MAX as usize, 1),
            "лимит root по умолчанию UNLIMITED, usage = 1 дочерняя"
        );
        // usage дочерней по её собственному виду — ноль.
        assert_eq!(usage_of(&c, g, TG_QUOTA_GROUPS), 0);
    }

    #[test]
    fn group_destroy_is_strict_and_refunds_parent() {
        let c = setup();
        let g = make_group(&c);
        // Пустая группа разрушается; заряд GROUPS корня возвращается.
        assert_eq!(
            ok(&c, abi::SYS_TASK_GROUP_DESTROY, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            0
        );
        assert_eq!(usage_of(&c, c.group, TG_QUOTA_GROUPS), 0);
        // Повторный destroy: капа больше нет.
        assert_eq!(
            err(&c, abi::SYS_TASK_GROUP_DESTROY, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
        // С членом — NOT_EMPTY; кап группы жив (откат take).
        let g2 = make_group(&c);
        let _as_new = ok(&c, abi::SYS_AS_CREATE, [g2, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(usage_of(&c, g2, TG_QUOTA_PROCS), 1);
        assert_eq!(
            err(&c, abi::SYS_TASK_GROUP_DESTROY, [g2, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::TASK_GROUP_NOT_EMPTY
        );
        // Тот же хендл группы работает после отказа (владение вернулось).
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [g2, abi::CAP_KIND_OWNED, TG_QUOTA_MEM, 4, 0, 0],
        );
    }

    #[test]
    fn group_limit_and_query_roundtrip_and_bad_kind() {
        let c = setup();
        let g = make_group(&c);
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [g, abi::CAP_KIND_OWNED, TG_QUOTA_MEM, 64, 0, 0],
        );
        assert_eq!(quota_of(&c, g, TG_QUOTA_MEM), (64, 0));
        // Неизвестный вид — отдельный код (диагностика «символов»).
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_GROUP_QUERY,
                [g, abi::CAP_KIND_OWNED, TG_QUOTA_KINDS, 0, 0, 0]
            ),
            code::TASK_GROUP_BAD_QUOTA
        );
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_GROUP_LIMIT,
                [g, abi::CAP_KIND_OWNED, TG_QUOTA_KINDS, 1, 0, 0]
            ),
            code::TASK_GROUP_BAD_QUOTA
        );
        // Нулевая квота CAPS — BadArgument (нулевые кап-таблицы).
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_GROUP_LIMIT,
                [g, abi::CAP_KIND_OWNED, TG_QUOTA_CAPS, 0, 0, 0]
            ),
            code::BAD_ARGUMENT
        );
        // WRITE-гейт: REF-наблюдатель с READ не меняет лимиты.
        let observer = ok(
            &c,
            abi::SYS_CAP_MINT,
            [g, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0],
        );
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_GROUP_LIMIT,
                [observer, abi::CAP_KIND_REF, TG_QUOTA_MEM, 1, 0, 0]
            ),
            code::CAP_RIGHTS_MISMATCH
        );
        // Наблюдатель вправе спрашивать (READ).
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(
            abi::SYS_TASK_GROUP_QUERY,
            [observer, abi::CAP_KIND_REF, TG_QUOTA_MEM, 0, 0, 0],
        );
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            crate::dispatch::SyscallFlow::Returned
        );
        assert_eq!(f.result, 64, "READ-ссылке доступен QUERY");
    }

    #[test]
    fn workers_limit_denies_second_context() {
        let c = setup();
        let g = make_group(&c);
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [g, abi::CAP_KIND_OWNED, TG_QUOTA_WORKERS, 1, 0, 0],
        );
        // Полный конвейер в новом процессе группы: AS → TCB → контекст.
        let as_new = ok(&c, abi::SYS_AS_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let tcb = ok(&c, abi::SYS_TASK_CREATE, [as_new, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let _ctx1 = ok(
            &c,
            abi::SYS_TASK_CTX_CREATE,
            [tcb, abi::CAP_KIND_OWNED, 128, 0, 0, 0],
        );
        assert_eq!(usage_of(&c, g, TG_QUOTA_WORKERS), 1);
        // Второй контекст — за лимитом группы.
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CTX_CREATE,
                [tcb, abi::CAP_KIND_OWNED, 128, 0, 0, 0]
            ),
            code::TASK_GROUP_QUOTA
        );
        assert_eq!(usage_of(&c, g, TG_QUOTA_WORKERS), 1, "отказ не списал квоту");
        // Лимит поднят — контекст проходит (откат отказа не оставил следов).
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [g, abi::CAP_KIND_OWNED, TG_QUOTA_WORKERS, 2, 0, 0],
        );
        let _ctx2 = ok(
            &c,
            abi::SYS_TASK_CTX_CREATE,
            [tcb, abi::CAP_KIND_OWNED, 128, 0, 0, 0],
        );
        assert_eq!(usage_of(&c, g, TG_QUOTA_WORKERS), 2);
    }

    /// Приоритет потоков ограничивает группа их владельца, кто бы ни
    /// просил; отказ не оставляет следов, а наследование (PI) им не
    /// связано.
    #[test]
    fn prio_limit_binds_the_groups_tasks() {
        let c = setup();
        let bound = make_group(&c);
        let limit = |g, value: usize| {
            [g, abi::CAP_KIND_OWNED, TG_QUOTA_PRIO, value, 0, 0]
        };
        ok(&c, abi::SYS_TASK_GROUP_LIMIT, limit(bound, 96));
        assert_eq!(quota_of(&c, bound, TG_QUOTA_PRIO), (96, 0));
        // Номер за полосой приоритетов запретил бы потоки вообще.
        for bad in [MAX_SHADOW_PRIO + 1, usize::MAX - 1] {
            assert_eq!(err(&c, abi::SYS_TASK_GROUP_LIMIT, limit(bound, bad)), code::BAD_ARGUMENT);
        }
        // Держатель дочерней группы лимит предка не ослабит.
        let g = ok(&c, abi::SYS_TASK_GROUP_CREATE, [bound, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        ok(&c, abi::SYS_TASK_GROUP_LIMIT, limit(g, 0));
        ok(&c, abi::SYS_TASK_GROUP_LIMIT, limit(g, u64::MAX as usize));

        let as_new = ok(&c, abi::SYS_AS_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let tcb = ok(&c, abi::SYS_TASK_CREATE, [as_new, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let create = |tcb, prio| [tcb, abi::CAP_KIND_OWNED, prio, 0, 0, 0];
        for refused in [0, 95] {
            assert_eq!(
                err(&c, abi::SYS_TASK_CTX_CREATE, create(tcb, refused)),
                code::TASK_GROUP_QUOTA
            );
        }
        assert_eq!(usage_of(&c, g, TG_QUOTA_WORKERS), 0, "отказ ничего не списал");
        let thread = ok(&c, abi::SYS_TASK_CTX_CREATE, create(tcb, 96));

        // Просит вызывающий из корневой группы — судят группу задачи.
        let set = |prio| [thread, abi::CAP_KIND_OWNED, prio, 0, 0, 0];
        let object_id = c
            .env
            .procs
            .with_process_ref(c.pid, |p| {
                p.owned_cap(CapId::<system_types::kobject::TaskKObj>::new(cap_handle_index(thread)))
                    .unwrap()
                    .object_id()
            })
            .unwrap();
        let tid = crate::task::unpack_task_id(object_id).unwrap();
        let prios = || {
            let mut got = (0, 0);
            c.env.reg.update_task(tid, |rec| got = (rec.base_prio, rec.prio)).unwrap();
            got
        };
        assert_eq!(err(&c, abi::SYS_TASK_SET_PRIO, set(95)), code::TASK_GROUP_QUOTA);
        assert_eq!(prios(), (96, 96), "отказ не тронул запись");
        ok(&c, abi::SYS_TASK_SET_PRIO, set(130));
        ok(&c, abi::SYS_TASK_SET_PRIO, set(96));
        assert_eq!(prios(), (96, 96));

        // Наследование поднимает и её: ждущий важнее лимита.
        c.env.nt.boost(&c.env.reg, tid, 10).unwrap();
        assert_eq!(prios(), (96, 10));

        // Вне группы — как прежде.
        let as_root = ok(&c, abi::SYS_AS_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let free = ok(&c, abi::SYS_TASK_CREATE, [as_root, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        ok(&c, abi::SYS_TASK_CTX_CREATE, create(free, 0));
    }

    #[test]
    fn procs_limit_denies_as_create_with_full_rollback() {
        let c = setup();
        let g = make_group(&c);
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [g, abi::CAP_KIND_OWNED, TG_QUOTA_PROCS, 1, 0, 0],
        );
        let _as_new = ok(&c, abi::SYS_AS_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(usage_of(&c, g, TG_QUOTA_PROCS), 1);
        // Второй процесс — TASK_GROUP_QUOTA, откат без следов.
        assert_eq!(
            err(&c, abi::SYS_AS_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::TASK_GROUP_QUOTA
        );
        assert_eq!(usage_of(&c, g, TG_QUOTA_PROCS), 1);
        // Walk-up: лимит КОРНЯ режет поддерево, даже если у дочерней
        // группы своего лимита нет (cgroups v2). В корне уже: вызывающий
        // (setup) + член дочерней группы.
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [c.group, abi::CAP_KIND_OWNED, TG_QUOTA_PROCS, 2, 0, 0],
        );
        assert_eq!(
            err(&c, abi::SYS_AS_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::TASK_GROUP_QUOTA,
            "корневой лимит (2 члена) режет новое AS поддерева"
        );
    }

    #[test]
    fn mem_limit_charges_pages_and_release_refunds() {
        let c = setup();
        // MEM-квота группы вызывающего (root): MEM_ALLOC заряжает группу
        // того, кто держит кап диапазона — то есть вызывающего.
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [c.group, abi::CAP_KIND_OWNED, TG_QUOTA_MEM, 8, 0, 0],
        );
        let pool = new_pool(&c, 64);
        let frame_cap = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 3, 0, 0, 0]);
        // order 3 = 8 страниц — ровно лимит.
        assert_eq!(usage_of(&c, c.group, TG_QUOTA_MEM), 8);
        assert_eq!(
            err(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::TASK_GROUP_QUOTA
        );
        // Снятие капа диапазона возвращает кадры пулу И квоту группе.
        ok(&c, abi::SYS_CAP_DESTROY_OWNED, [frame_cap, 0, 0, 0, 0, 0]);
        assert_eq!(usage_of(&c, c.group, TG_QUOTA_MEM), 0);
        // Снова можно выделять.
        let _again = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(usage_of(&c, c.group, TG_QUOTA_MEM), 1);
    }

    #[test]
    fn channels_limit_denies_channel_create() {
        let c = setup();
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [c.group, abi::CAP_KIND_OWNED, TG_QUOTA_CHANNELS, 1, 0, 0],
        );
        let ch = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
        assert_eq!(
            usage_of(&c, c.group, TG_QUOTA_CHANNELS),
            1,
            "канал вызывающего заряжен его группе"
        );
        // Graceful-close НЕ снимает запись канала — квота остаётся.
        ok(&c, abi::SYS_IPC_CHANNEL_CLOSE, [ch, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            usage_of(&c, c.group, TG_QUOTA_CHANNELS),
            1,
            "close не снимает запись канала — квота отражает реальность"
        );
        // Ревокация капа канала снимает запись и возвращает квоту.
        ok(&c, abi::SYS_CAP_REVOKE, [ch, 0, 0, 0, 0, 0]);
        assert_eq!(
            usage_of(&c, c.group, TG_QUOTA_CHANNELS),
            0,
            "ревокация канала вернула квоту"
        );
    }

    #[test]
    fn group_caps_quota_is_inherited_by_new_process() {
        let c = setup();
        let g = make_group(&c);
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [g, abi::CAP_KIND_OWNED, TG_QUOTA_CAPS, 4, 0, 0],
        );
        let as_new = ok(&c, abi::SYS_AS_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        // Кап-таблицы нового процесса ограничены групповой квотой.
        let owner = space_owner(&c, as_new);
        let quota = c
            .env
            .procs
            .with_process_ref(owner, |p| p.cap_quota())
            .unwrap();
        assert_eq!(quota, 4, "квота кап-таблиц наследована от группы");
        // А у группы без лимита — дефолтная.
        let as_root = ok(&c, abi::SYS_AS_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let owner2 = space_owner(&c, as_root);
        let quota2 = c
            .env
            .procs
            .with_process_ref(owner2, |p| p.cap_quota())
            .unwrap();
        assert_eq!(quota2, DEFAULT_CAP_QUOTA, "UNLIMITED — дефолтная квота");
    }

    /// Правка 2026-12-08: кап-таблицы процесса группы растут сверх
    /// стартовой квоты, оплачивая рост страницами `TG_QUOTA_MEM`; пустой
    /// бюджет — честный `CAP_LIMIT`; смерть процесса возвращает страницы.
    #[test]
    fn cap_tables_grow_from_group_memory_budget() {
        use system_types::capability::CapabilityData;
        use system_types::kobject::MemoryPoolKObj;
        let c = setup();
        let g = make_group(&c);
        let step = cap_slots_pages(CAP_GROW_SLOTS);
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [g, abi::CAP_KIND_OWNED, TG_QUOTA_MEM, step as usize, 0, 0],
        );
        let as_new = ok(&c, abi::SYS_AS_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let owner = space_owner(&c, as_new);
        let fill = |n: usize| -> usize {
            let mut done = 0;
            for _ in 0..n {
                let r = c.env.procs.with_process(owner, |p| {
                    p.insert_owned::<MemoryPoolKObj>(CapabilityData::new(0))
                });
                if !matches!(r, Ok(Ok(_))) {
                    break;
                }
                done += 1;
            }
            done
        };
        // Один шаг роста оплачен, второй — уже нет.
        let got = fill(DEFAULT_CAP_QUOTA + 2 * CAP_GROW_SLOTS);
        assert_eq!(got, DEFAULT_CAP_QUOTA + CAP_GROW_SLOTS, "рост ровно на оплаченный шаг");
        assert_eq!(usage_of(&c, g, TG_QUOTA_MEM), step, "рост списан с бюджета памяти");
        // Разбор процесса возвращает страницы группе.
        let _ = c.env.procs.destroy(owner).unwrap();
        assert_eq!(usage_of(&c, g, TG_QUOTA_MEM), 0, "страницы роста возвращены");
    }

    #[test]
    fn tcbs_limit_denies_task_create_and_release_refunds() {
        let c = setup();
        let g = make_group(&c);
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [g, abi::CAP_KIND_OWNED, TG_QUOTA_TCBS, 1, 0, 0],
        );
        let as_new = ok(&c, abi::SYS_AS_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let tcb = ok(&c, abi::SYS_TASK_CREATE, [as_new, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(usage_of(&c, g, TG_QUOTA_TCBS), 1);
        assert_eq!(
            err(&c, abi::SYS_TASK_CREATE, [as_new, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::TASK_GROUP_QUOTA
        );
        // Снятие капа TCB (tcb_release) возвращает квоту TCBS.
        ok(&c, abi::SYS_CAP_DESTROY_OWNED, [tcb, 0, 0, 0, 0, 0]);
        assert_eq!(usage_of(&c, g, TG_QUOTA_TCBS), 0);
        let tcb2 = ok(&c, abi::SYS_TASK_CREATE, [as_new, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(usage_of(&c, g, TG_QUOTA_TCBS), 1);
        ok(&c, abi::SYS_CAP_REVOKE, [tcb2, 0, 0, 0, 0, 0]);
        assert_eq!(usage_of(&c, g, TG_QUOTA_TCBS), 0);
        ok(&c, abi::SYS_TASK_CREATE, [as_new, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    }

    #[test]
    fn nested_group_denied_by_parent_groups_limit() {
        let c = setup();
        // Лимит GROUPS у root: после одной дочерней — вторая запрещена.
        ok(
            &c,
            abi::SYS_TASK_GROUP_LIMIT,
            [c.group, abi::CAP_KIND_OWNED, TG_QUOTA_GROUPS, 1, 0, 0],
        );
        let g = make_group(&c);
        assert_eq!(
            err(&c, abi::SYS_TASK_GROUP_CREATE, [g, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::TASK_GROUP_QUOTA,
            "внук упёрся в корневой лимит GROUPS (walk-up)"
        );
        assert_eq!(usage_of(&c, c.group, TG_QUOTA_GROUPS), 1, "отказ не списал");
    }

    #[test]
    fn unknown_group_handle_is_rejected() {
        let c = setup();
        let bogus = (TaskGroupKObj::OBJID << 48) | 0x99;
        assert_eq!(
            err(&c, abi::SYS_TASK_GROUP_LIMIT, [bogus, abi::CAP_KIND_OWNED, 0, 1, 0, 0]),
            code::CAP_NOT_FOUND
        );
    }

    #[test]
    fn group_syscalls_require_connected_registry() {
        // Диспетчер без шва групп: честный UNAVAILABLE (как task-группа
        // без TcbTable) — квоты не могут молча отключиться.
        let c = setup();
        let sc = crate::dispatch::Syscall::new(
            &c.env.procs,
            &c.env.reg,
            &c.env.nt,
            &c.env.frames,
            &c.env.pools,
            &c.env.spaces,
            &c.env.pages,
            &c.env.unmap,
            &c.env.channels,
        )
        .with_spawn(&c.env.spawn_mock)
        .with_tcbs(&c.env.tcbs);
        // without with_groups
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(
            abi::SYS_TASK_GROUP_CREATE,
            [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0],
        );
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            crate::dispatch::SyscallFlow::Returned
        );
        assert_eq!(
            crate::syserr::decode_error(f.result),
            Some(code::UNAVAILABLE)
        );
    }
}
