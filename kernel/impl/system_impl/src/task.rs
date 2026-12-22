//! Task-группа сисколлов: программы (TCB) и планировочные контексты
//! (потоки) из пользовательского пространства.
//!
//! Модель шага 20 (решение пользователя): TCB и планировочный контекст
//! РАЗДЕЛЬНЫ. Семантика — «программа с потоками»: контексты ДЕЛЯТ память
//! (AS процесса-владельца TCB), но у каждого свои регистры, стек юзера и
//! TLS. Ядро ELF НЕ парсит: вход, стек и аргументы контекста сообщает
//! пользовательский загрузчик (`TASK_CTX_REGS`).
//!
//! # Поток жизни
//!
//! 1. `TASK_CREATE(as, kind)`: резолв AS-капа (право `MAP` = полномочие
//!    заводить программы в процессе-владельце AS), запись TCB в
//!    [`TcbTable`] (владелец + AS), кап `TcbKObj` — вызывающему.
//!    Контейнер НЕ исполняется: ни kernel-стека, ни кадра регистров, ни
//!    состояния планировщика — это якорь программы.
//! 2. `TASK_CTX_CREATE(tcb, kind, prio)`: контекст (поток) под TCB —
//!    право `WRITE` на TCB-капе. Arch-клей выделяет kernel-стек и
//!    XSAVE-кадр, реестр получает запись (`Init`, home = ядро вызывателя,
//!    `user_stack` = 0: регистры НЕ настроены), клей собирает кадр
//!    контекста (трамплин, kernel-стек, XSAVE), счётчик задач владельца
//!    + 1 (контракт п.7), кап `TaskKObj` — вызывающему. Контекстов под
//!    одним TCB может быть несколько — сколько позволят реестр и квоты;
//!    все они наследуют владельца TCB и потому ДЕЛЯТ его память.
//! 3. `TASK_CTX_REGS(ctx, kind, entry, stack, arg0, arg1)`: стартовые
//!    регистры контекста — в кадр (`Init` only) + маркер `user_stack`
//!    записи (его сверяет `TASK_START`).
//! 4. `TASK_TLS(ctx, kind, tls_va)`: привязка TLS-vmap — трансляцией
//!    сверяется, что адрес жив в AS владельца, база сегмента (x86-64:
//!    FS) пишется в кадр контекста и поле TCB.
//! 5. `TASK_START(ctx, kind)`: `Init → Ready` на CPU вызывающего;
//!    без регистров — отказ `TASK_NO_REGS`.
//!
//! Смерть контекста — существующие пути (TASK_EXIT/фолт-контракт): kill
//! возвращает kernel-стек пейджеру и XSAVE-кадр пулу — симметрично
//! аллокациям шва; счётчик задач владельца гасит kill-путь. Смерть TCB —
//! `CAP_DESTROY_OWNED` над `TcbKObj` ([`Syscall::tcb_release`]); уже
//! созданные контексты НЕ убиваются: их исполнение — записи реестра
//! задач (см. `system_types::tcb`).
//!
//! # Порядок локов
//!
//! Ячейка процесса вызывающего (резолв капов) -> [ОТПУСТИТЬ] ->
//! таблица TCB (create/record_of — слот под своим локом) -> [нет лока] ->
//! arch-клей (пейджер/пул) -> директорный лок реестра задач
//! (spawn/update/exit) -> [ОТПУСТИТЬ] -> ячейка владельца (tasks_inc) ->
//! [ОТПУСТИТЬ] -> ячейка вызывающего (insert_owned). Реестровый и
//! процессные локи НИКОГДА не держатся одновременно: `TASK_TLS` идёт
//! тремя фазами с повторной сверкой состояния между ними, `TASK_CTX_REGS`
//! — одной записью под локом реестра.
//!
//! # Откат неудачного CTX_CREATE
//!
//! Каждая фаза откатывается до конца: ресурсы — клею
//! (`free_context_resources`), запись реестра — `exit` (Init-контекст не
//! стоит в очередях — интрузивные узлы не сцеплены), счётчик задач —
//! `tasks_dec` (сигнал «последняя» здесь не применим: процесс жил до
//! спавна). Сигнал от tasks_dec в откате игнорируется сознательно.

use slotmap::Key as _;

use system_types::capability::{CapabilityData, KernelObjectIndex, Rights};
use system_types::kobject::{AddressSpaceKObj, ChannelKObj, SyncKObj, TaskKObj, TcbKObj};
use system_types::tcb::TcbError;
use system_types::task::{
    cap_handle_index, CapId, ExitBinding, NotifyTarget, ProcessId, Task, TaskId, TaskState, TASK_DEATH_KILL,
};
use system_types::task_group::{TG_QUOTA_TCBS, TG_QUOTA_WORKERS};
use system_types::traits::arch::{Arch, TaskFrame as _};
use system_types::traits::vm::{MapError, MemoryFlags, VirtualAddress, VirtualMemory};
use system_types::userptr::{UserSlice, Write as UserWrite};

use alloc::vec::Vec;

use task_manager::notification::NotificationTable;
use task_manager::ready_queue::EnqueueError;
use task_manager::registry::{RegistryError, MAX_SHADOW_PRIO};
use task_manager::ReadyQueueOps;

use crate::abi::CapKind;
use crate::cap::resolve_in_process;
use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::{SysError, TaskError};

/// Цель привязки события задачи (шаг 24): тип хендла выбирает род
/// доставки — SyncKObj (право WAIT) → разбудить хендл сна, ChannelKObj
/// (право READ) → сообщение в канал. Резолв под УЖЕ взятым локом ячейки
/// вызывающего (как `resolve_in_process`; бейдж накладывает вызывающий).
fn resolve_notify_target_in_process<A: Arch>(
    p: &system_types::task::Process<A>,
    handle: usize,
    kind: CapKind,
) -> Result<NotifyTarget, SysError> {
    use system_types::task::cap_handle_type;
    match cap_handle_type(handle) {
        t if t == SyncKObj::OBJID => {
            let object = resolve_in_process::<A, SyncKObj>(p, handle, kind, Rights::WAIT)?;
            let qid = NotificationTable::<A>::qid_from_sync_cap(object)
                .ok_or(SysError::BadCapHandle(handle))?;
            Ok(NotifyTarget::Sleep(qid, 0))
        }
        t if t == ChannelKObj::OBJID => {
            let object = resolve_in_process::<A, ChannelKObj>(p, handle, kind, Rights::READ)?;
            Ok(NotifyTarget::Channel(object, 0))
        }
        got => Err(SysError::BadCapType {
            got,
            want: SyncKObj::OBJID,
        }),
    }
}

// ---------- Шов спавна (arch-механика: стеки и кадр контекста) ----------

/// Ресурсы планировочного контекста, выделенные arch-клеем для
/// [`SYS_TASK_CTX_CREATE`][crate::abi::SYS_TASK_CTX_CREATE].
///
/// Значения — обвязочная конвенция ядра (на x86-64: вершина kernel-стека
/// и HHDM-адрес XSAVE-кадра), сисколл-слой их только переносит в TCB.
#[derive(Clone, Copy, Debug, Default)]
pub struct TaskContextResources {
    /// Вершина kernel-стека контекста (VMA; 0 — стека нет, заглушка).
    pub kstack_top: usize,
    /// Область XSAVE-кадра юзера (VMA; 0 — FPU недоступен).
    pub fpu_area: usize,
}

/// Arch-шов спавна контекстов: сисколл-слой арх-нейтрален, а kernel-стек,
/// XSAVE-кадр и раскладка кадра — механика платформы.
///
/// Подключается boot-цепочкой (как `UserCopy`/`TimerShim`):
/// `Syscall::with_spawn`. `None` — шов не подключен (host-тесты без
/// арх-механики): `TASK_CTX_CREATE` отвечает `UNAVAILABLE`.
///
/// Контракт: методы не берут локов подсистем (ресурсы выделяются ДО
/// взятия директорного лока реестра — откат не должен разбирать локи);
/// `setup_context_frame` вызывается на Init-записи реестра под её локом,
/// кадр в этот момент никем не исполняется.
pub trait TaskSpawnOps<A: Arch> {
    /// Выделить ресурсы нового контекста (kernel-стек, XSAVE-кадр юзера).
    fn alloc_context_resources(&self) -> Result<TaskContextResources, SysError>;

    /// Собрать кадр контекста в записи реестра: путь входа в userspace
    /// (трамплин), kernel-стек и XSAVE-кадр из ресурсов. Пользовательских
    /// регистров ЗДЕСЬ НЕТ — их привезёт `TASK_CTX_REGS`
    /// ([`SYS_TASK_CTX_REGS`][crate::abi::SYS_TASK_CTX_REGS]) до старта;
    /// до того `user_stack` записи остаётся нулём (маркер «регистры не
    /// настроены», его сверяет `TASK_START`).
    fn setup_context_frame(&self, ctx: &mut A::Context, res: &TaskContextResources);

    /// Вернуть ресурсы (откат неудачного спавна; kill-путь живого
    /// контекста возвращает их сам — этот метод только для отказа
    /// сисколла).
    fn free_context_resources(&self, res: &TaskContextResources);
}

// ---------- Упаковка TaskId в object id капа ----------

/// TaskId записи реестра -> object id капа (`referenced_object`).
///
/// Slotmap-ключ уже несёт версию слота: устаревший хендл (контекст умер,
/// слот переиспользован) распаковывается, но дальше отклоняется по
/// версионной проверке реестра — отдельного поколения не нужно.
pub(crate) fn pack_task_id(tid: TaskId) -> usize {
    tid.data().as_ffi() as usize
}

/// Object id капа -> TaskId записи реестра.
pub(crate) fn unpack_task_id(object_id: usize) -> Option<TaskId> {
    let kd = slotmap::KeyData::from_ffi(object_id as u64);
    TaskId::try_from(kd).ok()
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// `TASK_CREATE(as_handle, as_kind) -> tcb_handle`.
    ///
    /// См. модуль: полномочие — AS-кап с правом `MAP`; TCB — запись
    /// [`TcbTable`] (программа: владелец + AS общей памяти), контейнер
    /// без исполнения; кап `TcbKObj` — вызывающему. Контексты заводит
    /// [`Self::task_ctx_create`] — отдельно, сколько нужно.
    pub fn task_create(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        // Полномочие: AS-кап с правом MAP. Лок ячейки вызывающего взят и
        // отпущен внутри резолва — дальше живём без процессных локов.
        let space_obj =
            self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[0], kind, Rights::MAP)?;
        let owner = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        // Таблица TCB — состояние ядра; без неё группа честно UNAVAILABLE
        // (host-тесты без task-механики).
        let tcbs = self.tcbs.ok_or(SysError::Unavailable)?;
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        // Hold the owner's process slot through creation and publication
        // of the cap, so teardown cannot miss a just-created TCB.
        let create = |group, receiver: &mut system_types::task::Process<A>| {
            let object_id = tcbs.create(owner, space_obj, group).map_err(SysError::Tcb)?;
            if let Some(group) = group
                && let Err(error) = groups.charge(group, TG_QUOTA_TCBS, 1)
            {
                let _ = tcbs.release(object_id);
                return Err(SysError::TaskGroup(error));
            }
            match receiver.insert_owned::<TcbKObj>(CapabilityData::new(object_id)) {
                Ok(id) => Ok(id.handle()),
                Err(error) => {
                    self.release_tcb_record(object_id);
                    Err(SysError::Cap(error))
                }
            }
        };
        if owner == ctx.proc {
            self.procs.with_process(owner, |p| create(p.group(), p))?
        } else {
            self.procs.with_two_processes(owner, ctx.proc, |p, receiver| create(p.group(), receiver))?
        }
    }

    /// `TASK_CTX_CREATE(tcb_handle, tcb_kind, prio) -> ctx_handle`.
    ///
    /// См. модуль: полномочие — TCB-кап с правом `WRITE`; контекст —
    /// запись реестра в `Init` (TCB: kernel-стек, home = ядро вызывателя,
    /// регистров НЕТ) + кадр arch-клея; владелец наследуется от TCB
    /// (общая память программы); счётчик задач владельца + 1 (п.7);
    /// кап `TaskKObj` — вызывающему.
    pub fn task_ctx_create(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let prio = args[2];
        // Аргументы — до капов и локов: потолок prio — полоса тени
        // реестра (классы планировщика режут диапазоны).
        if prio > MAX_SHADOW_PRIO {
            return Err(SysError::BadArgument);
        }
        let tcbs = self.tcbs.ok_or(SysError::Unavailable)?;
        // Гейт до механики: право и запись TCB проверяются раньше арх-клея
        // (как у остальных групп) — отказ точнее (право/запись, а не
        // безликий UNAVAILABLE).
        let tcb_object = self.resolve_cap_object::<TcbKObj>(ctx, args[0], kind, Rights::WRITE)?;
        // Запись TCB обязана быть жива: снятая (CAP_DESTROY_OWNED) или
        // никогда не существовавшая — TASK_NO_TCB.
        let tcb = tcbs
            .record_of(tcb_object)
            .ok_or(SysError::Tcb(TcbError::NoSuchTcb(tcb_object)))?;
        // Владелец программы: контексты наследуют его (и его vm — общую
        // память). Живучесть владельца проверит tasks_inc ниже
        // (with_process мёртвого/переиспользованного id — Unknown).
        let owner = tcb.owner;
        let glue = self.spawn.ok_or(SysError::Unavailable)?;
        let groups = self.groups.ok_or(SysError::Unavailable)?;
        let group = self.procs.with_process_ref(owner, |p| p.group())?;
        self.check_prio(group, prio)?;
        if let Some(group) = group {
            groups.charge(group, TG_QUOTA_WORKERS, 1).map_err(SysError::TaskGroup)?;
        }
        let refund = || {
            if let Some(group) = group {
                groups.refund(group, TG_QUOTA_WORKERS, 1);
            }
        };
        let res = match glue.alloc_context_resources() {
            Ok(res) => res,
            Err(error) => {
                refund();
                return Err(error);
            }
        };
        // Контекст: запись реестра (Init, home = ядро вызывателя —
        // стартовать обязан тот же CPU; см. task_start). user_stack = 0:
        // регистров ещё нет, TASK_START их потребует (TASK_NO_REGS).
        let mut task = Task::new(owner);
        task.kernel_stack = VirtualAddress::new(res.kstack_top);
        let tid = match self.reg.spawn(ctx.cpu, task, prio) {
            Ok(tid) => tid,
            Err(e) => {
                glue.free_context_resources(&res);
                refund();
                return Err(SysError::Registry(e));
            }
        };
        // Кадр контекста — в запись реестра (Init-фаза: контекст ещё
        // никто не исполняет, первый dispatch увидит готовый кадр —
        // с нулевым входом юзера, пока TASK_CTX_REGS не привезёт
        // регистры). Отказ невозможен по построению (запись только что
        // встала и никому, кроме нас, не видна), но откат — честный.
        if let Err(e) = self
            .reg
            .update_task(tid, |rec| {
                glue.setup_context_frame(&mut rec.task.ctx, &res);
            })
            .map_err(SysError::Registry)
        {
            glue.free_context_resources(&res);
            let _ = self.reg.exit(ctx.cpu, tid);
            refund();
            return Err(e);
        }
        // Attach and publish the context together. If the last AS cap
        // was revoked before this point, the owner slot is already gone.
        // An insertion failure leaves the owner's task count unchanged.
        let object = CapabilityData::new(pack_task_id(tid));
        let attached = if owner == ctx.proc {
            self.procs.with_process(owner, |p| {
                let id = p.insert_owned::<TaskKObj>(object)?;
                p.tasks_inc();
                Ok(id)
            })
        } else {
            self.procs.with_two_processes(owner, ctx.proc, |p, receiver| {
                let id = receiver.insert_owned::<TaskKObj>(object)?;
                p.tasks_inc();
                Ok(id)
            })
        };
        match attached {
            Ok(Ok(id)) => Ok(id.handle()),
            result => {
                let _ = self.reg.exit(ctx.cpu, tid);
                glue.free_context_resources(&res);
                refund();
                result?.map(|id| id.handle()).map_err(SysError::Cap)
            }
        }
    }

    /// `TASK_CTX_REGS(ctx_handle, ctx_kind, entry, user_stack, arg0, arg1)`.
    ///
    /// Настройка регистров контекста: ядро ELF не парсит — вход/стек
    /// сообщает загрузчик юзерспейса. Аргументы `arg0`/`arg1` — два
    /// стартовых аргумента ABI (x86-64: rdi/rsi). Запись атомарна с
    /// Init-сверкой (один лок реестра): старт или смерть контекста между
    /// резолвом и записью — отказ `TASK_NOT_INIT`, кадр не тронут.
    pub fn task_ctx_regs(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (entry, user_stack, arg0, arg1) = (args[2], args[3], args[4], args[5]);
        // Аргументы — честные отказы вместо ассертов arch-слоя
        // (выравнивание entry — контракт трямплина x86-64, пустой стек —
        // фолт на первом же push).
        // Оба адреса уйдут в iretq/sysretq: только пользовательская половина.
        let user = system_types::upcall::canonical_user;
        if !user(entry as u64) || entry & 0xF != 0 || !user(user_stack as u64) {
            return Err(SysError::BadArgument);
        }
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::WRITE)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        // Настраивать можно и с чужого ядра (как TASK_TLS): исполнить
        // контекст может только home, а мы кадр не читаем, а пишем под
        // локом. Повторный вызов до старта законен — перезаписывает.
        let mut applied = false;
        self.reg
            .update_task(tid, |rec| {
                if matches!(rec.task.state, TaskState::Init) {
                    // Маркер для TASK_START: регистры сообщены.
                    rec.task.user_stack = VirtualAddress::new(user_stack);
                    rec.task.ctx.set_user_regs(entry, user_stack, arg0, arg1);
                    applied = true;
                }
            })
            .map_err(SysError::Registry)?;
        if !applied {
            return Err(SysError::Task(TaskError::NotInit));
        }
        Ok(0)
    }

    /// `TASK_START(ctx_handle, ctx_kind)` — право `SCHED`.
    ///
    /// `Init → Ready` + постановка в ready-очередь CPU вызывающего, где
    /// бы контекст ни создали: между двумя сисколлами создателя могли
    /// перенести на другой CPU, и `pthread_create` изредка получал
    /// `REG_NOT_OWNER` (2026-12-22). Без настроенных регистров —
    /// `TASK_NO_REGS` (ядро не парсит ELF: вход обязан быть сообщён до
    /// старта).
    pub fn task_start(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::SCHED)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        // Контекст, который ещё не исполнялся, не стоит ни в чьей очереди:
        // проверки, новый дом и переход — под одним локом реестра, и из
        // двух одновременных стартов проходит один.
        let mut verdict = Ok(());
        self.reg
            .update_task(tid, |rec| {
                let task = &mut rec.task;
                verdict = if !matches!(task.state, TaskState::Init) {
                    Err(TaskError::NotInit)
                } else if task.kill_pending {
                    // Шаг 24: приговорённую задачу не запускают — казнь
                    // уже назначена (TASK_KILL/TASK_GROUP_KILL).
                    Err(TaskError::KillPending)
                } else if task.user_stack.as_usize() == 0 {
                    // Без входа первый dispatch ушёл бы в юзер по rip=0.
                    Err(TaskError::NoRegs)
                } else {
                    task.transition_init_to_ready();
                    rec.home = ctx.cpu;
                    Ok(())
                };
            })
            .map_err(SysError::Registry)?;
        verdict.map_err(SysError::Task)?;
        // Отказ — задачу убили сразу после старта.
        let _ = queue.enqueue_wake(self.reg, ctx.cpu, tid);
        Ok(0)
    }

    /// `TASK_TLS(ctx_handle, ctx_kind, tls_va)` — право `WRITE`.
    ///
    /// Три фазы (реестр -> AS владельца -> реестр, локи не вкладываются):
    /// (1) сверка Init + чтение процесса-владельца; (2) трансляция
    /// `tls_va` в таблицах AS владельца — отображение обязано быть живым
    /// и пользовательским; (3) запись базы сегмента в кадр контекста
    /// (установка регистров: x86-64 — FS/IA32_FS_BASE из кадра на каждом
    /// входе в юзер) + поле TCB. Фаза 3 повторно сверяет Init —
    /// параллельный START на home-ядре между фазами закрывается отказом,
    /// а не гонкой.
    pub fn task_tls(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let tls_va = args[2];
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::WRITE)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        if tls_va == 0 {
            return Err(SysError::BadArgument);
        }
        // Фаза 1: Init + владелец. update_task (без owner-проверки):
        // Init-контекст законно настраивать и с чужого ядра — исполнить
        // его может только home, а мы кадр не читаем, а пишем под локом.
        let mut owner: Option<ProcessId> = None;
        let mut is_init = false;
        self.reg
            .update_task(tid, |rec| {
                owner = Some(rec.task.owner);
                is_init = matches!(rec.task.state, TaskState::Init);
            })
            .map_err(SysError::Registry)?;
        if !is_init {
            return Err(SysError::Task(TaskError::NotInit));
        }
        let owner = owner.ok_or(SysError::Registry(RegistryError::Unknown(tid)))?;
        // Фаза 2: «привязка vmap» — отображение обязано существовать в AS
        // владельца контекста (общая память программы). MEM_MAP остаётся
        // единственной точкой отображений: ядро только сверяет таблицы
        // трансляцией. Unmap после привязки оставит контексту фолт по
        // доступу — гасит фолт-контракт п.6 (семантика отзыва, seL4-стиль).
        let translated = self
            .procs
            .with_process(owner, |p| p.vm().translate(VirtualAddress::new(tls_va)))
            .map_err(SysError::Process)?;
        let Some((_, flags)) = translated else {
            return Err(SysError::Map(MapError::NotMapped));
        };
        if flags.contains(MemoryFlags::SUPERVISOR) {
            // Страница ядра не может быть TLS юзера: база сегмента —
            // указатель данных пользователя.
            return Err(SysError::Map(MapError::PermissionDenied));
        }
        // Фаза 3: установка регистров + учёт в TCB. Повторная сверка Init
        // атомарна с записью (один лок реестра): старт между фазами —
        // контекст уже не наш, отказ TASK_NOT_INIT, кадр не тронут.
        let mut applied = false;
        self.reg
            .update_task(tid, |rec| {
                if matches!(rec.task.state, TaskState::Init) {
                    rec.task.tls = VirtualAddress::new(tls_va);
                    rec.task.ctx.set_tls(tls_va);
                    applied = true;
                }
            })
            .map_err(SysError::Registry)?;
        if !applied {
            return Err(SysError::Task(TaskError::NotInit));
        }
        Ok(0)
    }

    // ---------- Шаг 24: супервизия — смерть/фолт/приоритет чужих задач ----------

    /// Общий приговор (шаг 24: TASK_KILL/TASK_GROUP_KILL/RESUME-KILL):
    /// пометить жертву `kill_pending` под локом реестра и решить её путь.
    ///
    /// НЕ-исполняющаяся жертва (Init/Ready/Blocked/Faulted/Zombie-мимо)
    /// ставится в kill-очередь — диспетчер вызывающего разберёт её сразу
    /// после возврата сисколла (казнь на не-исполняющейся записи безопасна
    /// с любого ядра). ИСПОЛНЮЩАЯСЯ жертва живёт на своём CPU до
    /// безопасной точки (выход из сисколла / решение таймера): её кадр и
    /// стек принадлежат её ядру. Повторный приговор идемпотентен
    /// (слово смерти обновляется, вторая запись в очередь не встаёт).
    pub(crate) fn mark_kill(&self, tid: TaskId, death_word: usize) -> Result<usize, SysError> {
        let mut already = false;
        let mut running = false;
        self.reg
            .update_task(tid, |rec| {
                if rec.task.kill_pending {
                    already = true;
                } else {
                    rec.task.kill_pending = true;
                }
                rec.task.death_word = death_word;
                running = matches!(rec.task.state, TaskState::Running);
            })
            .map_err(SysError::Registry)?;
        if already || running {
            // Running-жертву убьёт её собственное ядро (safe-point); уже
            // приговорённая — идемпотентный успех.
            return Ok(0);
        }
        if !crate::kill_flow::request(tid, death_word) {
            // Переполнение kill-очереди — откат флага: без него жертва
            // зависла бы «приговорённой» без казни (start/resume отклонены,
            // очередь не стоит).
            let _ = self.reg.update_task(tid, |rec| {
                if rec.task.kill_pending {
                    rec.task.kill_pending = false;
                }
            });
            return Err(SysError::QueueExhausted);
        }
        Ok(0)
    }

    /// `TASK_INTERRUPT(task, task_kind)` — право `SCHED`; подробности —
    /// [`crate::abi::SYS_TASK_INTERRUPT`].
    pub fn task_interrupt(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::SCHED)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        let woke = self
            .nt
            .interrupt(self.reg, tid, crate::abi::SLEEP_INTR_BADGE, ctx.cpu, queue)
            .map_err(SysError::Registry)?;
        Ok(usize::from(woke.is_some()))
    }

    /// Upcall — собственность владельца потока: код приёмника на
    /// одолженном воркере менять их не вправе (правка пережила бы
    /// `WORKER_RETURN`).
    fn upcall_at_home(&self, ctx: &SyscallCtx<'a>) -> Result<(), SysError> {
        let mut lent = false;
        self.reg
            .update_task(ctx.task, |rec| lent = !rec.task.donations.is_empty())
            .map_err(SysError::Registry)?;
        if lent { Err(SysError::Unavailable) } else { Ok(()) }
    }

    /// `THREAD_UPCALL_SET` — см. [`crate::abi::SYS_THREAD_UPCALL_SET`].
    pub fn thread_upcall_set(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let cfg = system_types::upcall::UpcallCfg {
            entry: args[0] as u64,
            alt_base: args[1] as u64,
            alt_len: args[2] as u64,
        };
        if cfg.entry != 0 && !cfg.valid() {
            return Err(SysError::BadArgument);
        }
        let cfg = if cfg.entry == 0 { Default::default() } else { cfg };
        self.upcall_at_home(ctx)?;
        self.reg
            .update_task(ctx.task, |rec| rec.task.upcall = cfg)
            .map_err(SysError::Registry)?;
        Ok(0)
    }

    /// `UPCALL_RETURN` — см. [`crate::abi::SYS_UPCALL_RETURN`].
    pub fn upcall_return(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        self.upcall_at_home(ctx)?;
        let uc = self.usercopy.ok_or(SysError::Unavailable)?;
        let (regs, blocked) =
            system_types::upcall::read_frame(args[0] as u64, uc).ok_or(SysError::BadArgument)?;
        self.reg
            .update_task(ctx.task, |rec| {
                rec.task.ctx.store_user_regs(&regs);
                rec.task.upcall_blocked = blocked;
            })
            .map_err(SysError::Registry)?;
        // rax кадра: диспетчер запишет его как результат (то же значение).
        Ok(regs.rax as usize)
    }

    /// `TASK_KICK` — см. [`crate::abi::SYS_TASK_KICK`].
    pub fn task_kick(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::SCHED)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        self.reg
            .update_task(tid, |rec| {
                if !rec.task.kill_pending {
                    rec.task.kick_pending = true;
                }
            })
            .map_err(SysError::Registry)?;
        let woke = self
            .nt
            .interrupt_for_kick(self.reg, tid, crate::abi::SLEEP_INTR_BADGE, ctx.cpu, queue)
            .map_err(SysError::Registry)?;
        // PLAN 5.3 (2026-12-12): a RUNNING target on another CPU would
        // otherwise wait for that CPU's next tick to deliver the kick —
        // the wake IPI forces its dispatcher pass now (the WakeDrain
        // handler checks the current task's pending kick).
        let mut far_home = None;
        let _ = self.reg.update_task(tid, |rec| {
            if matches!(rec.task.state, TaskState::Running) && rec.home != ctx.cpu {
                far_home = Some(rec.home);
            }
        });
        if let Some(home) = far_home {
            self.nt.kick_cpu(home);
        }
        Ok(usize::from(woke.is_some()))
    }

    /// `UPCALL_BLOCK` — см. [`crate::abi::SYS_UPCALL_BLOCK`].
    pub fn upcall_block(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        if args[0] > 1 {
            return Err(SysError::BadArgument);
        }
        self.upcall_at_home(ctx)?;
        let mut old = false;
        self.reg
            .update_task(ctx.task, |rec| {
                old = core::mem::replace(&mut rec.task.upcall_blocked, args[0] == 1);
            })
            .map_err(SysError::Registry)?;
        Ok(usize::from(old))
    }

    /// `TASK_KILL(task, task_kind)` — право `SCHED`.
    ///
    /// Асинхронно (модель безопасных точек): подробности — [`Self::mark_kill`]
    /// и доку [`crate::abi::SYS_TASK_KILL`]. Смерть сработает EXIT_BIND
    /// жертвы со словом `TASK_DEATH_KILL`.
    pub fn task_kill(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::SCHED)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        self.mark_kill(tid, TASK_DEATH_KILL)
    }

    /// `TASK_EXIT_BIND(task, task_kind, target, target_kind, badge)` —
    /// право `WRITE` на капе задачи.
    ///
    /// По образцу IRQ_BIND: смерть жертвы (любая — exit/kill/fault)
    /// будит хендл сна или кладёт сообщение в канал (слово —
    /// `TASK_DEATH_*`|причина, бейдж — бейдж привязки). Повторная
    /// привязка перезаписывает.
    pub fn task_exit_bind(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        self.bind_task_event(ctx, args, false)
    }

    /// `TASK_FAULT_BIND(task, task_kind, target, target_kind, badge)` —
    /// право `WRITE` на капе задачи: фолт ВМЕСТО kill останавливает
    /// задачу и будит обработчик (значение = вектор фолта).
    pub fn task_fault_bind(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        self.bind_task_event(ctx, args, true)
    }

    /// Общий путь EXIT_BIND/FAULT_BIND (различие — поле записи).
    fn bind_task_event(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        fault: bool,
    ) -> Result<usize, SysError> {
        let task_kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let target_kind = CapKind::from_arg(args[3]).ok_or(SysError::BadArgument)?;
        let badge = args[4];
        let (task_obj, mut target) = self.procs.with_process_ref(ctx.proc, |p| {
            let task = resolve_in_process::<A, TaskKObj>(p, args[0], task_kind, Rights::WRITE)?;
            let target = resolve_notify_target_in_process::<A>(p, args[2], target_kind)?;
            Ok::<_, SysError>((task, target))
        })??;
        // Бейдж привязки — поверх резолва (различение задач при одной
        // очереди/канале супервизора, Zircon-модель).
        target.set_badge(badge);
        let tid = unpack_task_id(task_obj).ok_or(SysError::BadCapHandle(args[0]))?;
        if fault {
            self.reg.update_task(tid, |rec| rec.task.fault_bind = Some(target))?;
        } else {
            let channel = match target {
                NotifyTarget::Channel(object_id, _) => Some(self.channels.get(object_id)?),
                NotifyTarget::Sleep(..) => None,
            };
            let mut previous = None;
            let mut reserve_error = None;
            self.reg.update_task(tid, |rec| {
                let binding = if let Some(channel) = channel.as_ref() {
                    if let Some(ExitBinding::Channel(reservation, old_badge)) = rec.task.death_bind.as_mut()
                        && reservation.belongs_to(channel)
                    {
                        *old_badge = badge;
                        return;
                    }
                    match channel.reserve_exit() {
                        Ok(reservation) => ExitBinding::Channel(reservation, badge),
                        Err(error) => {
                            reserve_error = Some(error);
                            return;
                        }
                    }
                } else {
                    let NotifyTarget::Sleep(qid, badge) = target else { unreachable!() };
                    ExitBinding::Sleep(qid, badge)
                };
                previous = rec.task.death_bind.replace(binding);
            })?;
            drop(previous);
            if let Some(error) = reserve_error {
                return Err(error.into());
            }
        }
        Ok(0)
    }

    /// `TASK_FAULT_INFO(task, task_kind, buf, len) -> байт` — право `READ`.
    ///
    /// Буфер 4×u64: вектор, errcode, rip, адрес фолта (#PF — CR2).
    /// `len == 0` — размер записи в байтах (двухфазный запрос).
    pub fn task_fault_info(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::READ)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        let user_ptr = args[2];
        let len = args[3];
        if len == 0 {
            return Ok(crate::abi::INFO_BUF_BYTES);
        }
        // Чтение деталей — под локом реестра (короткая секция).
        let mut info = [0u64; crate::abi::INFO_BUF_WORDS];
        self.reg
            .update_task(tid, |rec| {
                if let TaskState::Faulted { vector, errcode } = rec.task.state {
                    info = [
                        vector as u64,
                        errcode,
                        rec.task.fault_rip,
                        rec.task.fault_addr,
                    ];
                }
            })
            .map_err(SysError::Registry)?;
        // Не-Faulted (или запись исчезла между резолвом и чтением) —
        // честный отказ: нули значили бы «фолт по нулю».
        if info == [0u64; crate::abi::INFO_BUF_WORDS] {
            return Err(SysError::Task(TaskError::NotFaulted));
        }
        let copy = len.min(crate::abi::INFO_BUF_BYTES);
        let usercopy = self.usercopy.ok_or(SysError::Unavailable)?;
        // PLAN 5.4: буфер в резерве — закоммитить ДО лока ячейки.
        self.commit_user(ctx.proc, user_ptr, copy, true);
        self.procs.with_process(ctx.proc, |p| {
            let slice = UserSlice::<UserWrite>::validate(p.vm(), user_ptr, copy)
                .map_err(SysError::Map)?;
            let mut bytes = Vec::with_capacity(crate::abi::INFO_BUF_BYTES);
            for w in info {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            slice.copy_out(usercopy, &bytes).map_err(SysError::Map)?;
            Ok::<usize, SysError>(copy)
        })?
    }

    /// `TASK_RESUME(task, task_kind, action, rip)` — право `SCHED`.
    ///
    /// Закрывает цикл фолта: продолжить / продолжить с новым rip / убить.
    /// Кросс-ядерно: Faulted-запись переводится в Ready под локом
    /// реестра, home-ядро получает задачу через mailbox+wake-IPI (как
    /// пробуждение с чужого ядра — `try_wake` здесь не годится: он CAS'ит
    /// только из Blocked).
    pub fn task_resume(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        use crate::abi::{RESUME_CONTINUE, RESUME_KILL, RESUME_SET_RIP};
        let action = args[2];
        if !matches!(action, RESUME_CONTINUE | RESUME_SET_RIP | RESUME_KILL) {
            return Err(SysError::Task(TaskError::BadAction));
        }
        if action == RESUME_SET_RIP && !system_types::upcall::canonical_user(args[3] as u64) {
            return Err(SysError::BadArgument);
        }
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::SCHED)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        if action == RESUME_KILL {
            // Тот же путь, что TASK_KILL (Faulted-запись не исполняется —
            // приговор уйдёт в kill-очередь).
            return self.mark_kill(tid, TASK_DEATH_KILL);
        }
        // CONTINUE / SET_RIP: Faulted → Ready под локом реестра (кадр
        // полный — фолт-хук сохранил его в запись).
        let mut applied = false;
        let mut home = None;
        self.reg
            .update_task(tid, |rec| {
                if rec.task.kill_pending {
                    return;
                }
                if matches!(rec.task.state, TaskState::Faulted { .. }) {
                    if action == RESUME_SET_RIP {
                        rec.task.ctx.set_resume_rip(args[3]);
                    }
                    rec.task.transition_faulted_to_ready();
                    home = Some(rec.home);
                    applied = true;
                }
            })
            .map_err(SysError::Registry)?;
        if !applied {
            // Приговорённая задача (kill_pending) или не-Faulted —
            // различаем для честного кода отказа.
            let mut pending = false;
            let _ = self.reg.update_task(tid, |rec| {
                pending = rec.task.kill_pending;
            });
            return Err(if pending {
                SysError::Task(TaskError::KillPending)
            } else {
                SysError::Task(TaskError::NotFaulted)
            });
        }
        let home = home.ok_or(SysError::Registry(RegistryError::Unknown(tid)))?;
        if home == ctx.cpu {
            queue
                .enqueue_wake(self.reg, ctx.cpu, tid)
                .map_err(|e| match e {
                    EnqueueError::Registry(e) => SysError::Registry(e),
                    EnqueueError::BadState => SysError::Task(TaskError::NotFaulted),
                })?;
        } else {
            // Чужое home: mailbox + wake-IPI (легализует home-диспетчер).
            self.nt.handoff_remote(self.reg, tid, home, ctx.cpu);
        }
        Ok(0)
    }

    /// `TASK_YIELD()` — отдать квант добровольно.
    ///
    /// Слово для диспетчера ядра (как exit_flow): он уходит в выбор
    /// следующей задачи сразу после возврата сисколла. Кадр уже заполнен
    /// результатом (0) — продолжение как у заблокированной задачи.
    pub fn task_yield(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let _ = args;
        crate::yield_flow::request_on(ctx.cpu.as_u32() as usize);
        Ok(0)
    }

    /// `TASK_SET_PRIO(task, task_kind, prio)` — право `SCHED`.
    ///
    /// Меняет БАЗОВЫЙ приоритет (бустнутая PI-задача сохраняет
    /// эффективный до unboost). Важнее, чем разрешено группе владельца
    /// задачи (`TG_QUOTA_PRIO`), — `TASK_GROUP_QUOTA`, запись не тронута.
    /// Home-ядро задачи — перестановка ключей
    /// куч сразу (`RunQueue::reprio`); чужое увидит новый приоритет на
    /// своём ближайшем тике (`TaskRegistry::take_new_prio`).
    pub fn task_set_prio(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let prio = args[2];
        if prio > MAX_SHADOW_PRIO {
            return Err(SysError::BadArgument);
        }
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::SCHED)?;
        let tid = unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        // Владелец задачи неизменен: группа читается до правки, под
        // локом записи — ни ячеек процессов, ни групп.
        let mut owner = None;
        self.reg
            .update_task(tid, |rec| owner = Some(rec.task.owner))
            .map_err(SysError::Registry)?;
        if let Some(owner) = owner {
            let group = self.procs.with_process_ref(owner, |p| p.group())?;
            self.check_prio(group, prio)?;
        }
        let mut home = None;
        let mut pending = false;
        self.reg
            .update_task(tid, |rec| {
                pending = rec.task.kill_pending;
                // Бустнутая задача (PI) сохраняет эффективный приоритет
                // до unboost; не бустнутая — меняется сразу. Буст читается
                // ДО перезаписи base_prio: иначе понижение не действует
                // (аудит 2026-12-19).
                let boosted = rec.prio != rec.base_prio;
                rec.base_prio = prio;
                if !boosted || rec.prio > prio {
                    rec.prio = prio;
                }
                home = Some(rec.home);
            })
            .map_err(SysError::Registry)?;
        if pending {
            return Err(SysError::Task(TaskError::KillPending));
        }
        let home = home.ok_or(SysError::Registry(RegistryError::Unknown(tid)))?;
        if home == ctx.cpu {
            // Перестановка ключей куч — только на home (слот принадлежит
            // его очереди). Отказ — гонка с выходом записи: молча.
            let _ = queue.reprio(self.reg, ctx.cpu, tid);
        }
        Ok(0)
    }

    /// Снять владение TCB и погасить запись программы
    /// (`CAP_DESTROY_OWNED` над `TcbKObj`).
    ///
    /// Живые ссылки гасятся отказом `HasReferences` раньше (забота
    /// `remove_owned_capability` — порядок как у `FrameRangeKObj`).
    /// Уже созданные контексты НЕ убиваются: их исполнение — записи
    /// реестра задач, смерть — их собственные пути. Повторное снятие
    /// (записи уже нет) — успех, как seed-диапазоны у mem_release_frame.
    pub(crate) fn tcb_release(&self, ctx: &SyscallCtx<'a>, handle: usize) -> Result<usize, SysError> {
        let id = CapId::<TcbKObj>::new(cap_handle_index(handle));
        // Таблица нужна ДО изъятия капа: без неё запись не погасить.
        if self.tcbs.is_none() {
            return Err(SysError::Unavailable);
        }
        let removed = self
            .procs
            .with_process(ctx.proc, |p| p.remove_owned_capability::<TcbKObj>(id))??;
        self.release_tcb_record(removed.object_id());
        Ok(0)
    }

    pub(crate) fn release_tcb_record(&self, object_id: usize) {
        if let Some(tcbs) = self.tcbs
            && let Ok(record) = tcbs.release(object_id)
            && let Some(group) = record.group
            && let Some(groups) = self.groups
        {
            groups.refund(group, TG_QUOTA_TCBS, 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::abi;
    use crate::mock::{call, err, ok, setup, Ctx};
    use crate::syserr::code;

    use system_types::capability::{KernelObjectIndex, Rights, TypeRights};
    use system_types::task::{cap_handle_type, CapId};
    use system_types::tcb::TcbTable;
    use task_manager::registry::{SH_INIT, SH_READY, SH_RUNNING};

    /// Вход и стек, как их передал бы загрузчик юзерспейса (ELF ядро не
    /// парсит — адрес входа сообщается TASK_CTX_REGS).
    const ENTRY: usize = 0x401_000;
    const STACK: usize = 0x7fff_f000;
    /// Приоритет полосы Fair (carbon: >95 — fair, вес из расстояния до SRT).
    const PRIO: usize = 128;
    /// Стартовые аргументы контекста (x86-64: rdi/rsi).
    const ARG0: usize = 0x1000_0008;
    const ARG1: usize = 0x2000_0042;
    /// Страница TLS в AS вызывающего.
    const TLS_VA: usize = 0x5000_0000;

    /// Object id владельческого капа контекста по его хендлу.
    fn task_object_of(c: &Ctx, handle: usize) -> usize {
        let id = CapId::<TaskKObj>::new(cap_handle_index(handle));
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
            .unwrap()
    }

    /// Object id владельческого капа TCB по его хендлу.
    fn tcb_object_of(c: &Ctx, handle: usize) -> usize {
        let id = CapId::<TcbKObj>::new(cap_handle_index(handle));
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
            .unwrap()
    }

    /// Завести TCB в AS вызывающего (полномочие — его AS-кап).
    fn make_tcb(c: &Ctx) -> usize {
        ok(c, abi::SYS_TASK_CREATE, [c.aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0])
    }

    /// Завести контекст под TCB и вернуть (хендл капа, TaskId записи).
    fn make_ctx(c: &Ctx, tcb: usize) -> (usize, TaskId) {
        let handle = ok(
            c,
            abi::SYS_TASK_CTX_CREATE,
            [tcb, abi::CAP_KIND_OWNED, PRIO, 0, 0, 0],
        );
        let tid = unpack_task_id(task_object_of(c, handle)).expect("object id = TaskId");
        (handle, tid)
    }

    /// Полный конвейер: TCB -> контекст -> регистры -> TLS.
    /// Возвращает (хендл контекста, TaskId).
    fn configured_ctx(c: &Ctx) -> (usize, TaskId) {
        let tcb = make_tcb(c);
        let (handle, tid) = make_ctx(c, tcb);
        ok(
            c,
            abi::SYS_TASK_CTX_REGS,
            [handle, abi::CAP_KIND_OWNED, ENTRY, STACK, ARG0, ARG1],
        );
        map_tls_page(c, TLS_VA, MemoryFlags::empty());
        ok(c, abi::SYS_TASK_TLS, [handle, abi::CAP_KIND_OWNED, TLS_VA, 0, 0, 0]);
        (handle, tid)
    }

    /// Отразить страницу TLS в мок-таблицы AS вызывающего.
    fn map_tls_page(c: &Ctx, va: usize, flags: MemoryFlags) {
        c.vm.lock().entries.push((va, 0x1000, 0x9000, flags));
    }

    /// Живые задачи процесса вызывающего.
    fn alive(c: &Ctx) -> usize {
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.tasks_alive())
            .unwrap()
    }

    // ---------- TASK_CREATE: TCB (программа) ----------

    #[test]
    fn task_create_mints_tcb_cap_without_execution() {
        let c = setup();
        let handle = make_tcb(&c);
        // Кап: тип TcbKObj, владельческий набор прав типа.
        assert_eq!(cap_handle_type(handle), TcbKObj::OBJID);
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            TcbKObj::RIGHTS.bits() as usize
        );
        // Запись TCB: владелец — процесс AS, привязка к его AS.
        let object = tcb_object_of(&c, handle);
        let rec = c.env.tcbs.record_of(object).expect("запись жива");
        assert_eq!(rec.owner, c.pid);
        assert_eq!(rec.space, c.as_obj, "привязка к AS владельца");
        // Программа НЕ исполняется: ни записи реестра, ни счётчика, ни
        // ресурсов arch-клея.
        assert_eq!(alive(&c), 1, "вызыватель, контейнеров в счётчике нет");
        assert_eq!(c.env.queue.lock().approx_len(), 0);
        {
            let st = c.env.spawn_state.lock();
            assert_eq!(st.allocs, 0, "TCB — без kernel-стека и XSAVE");
        }
    }

    #[test]
    fn task_create_requires_map_right_on_aspace_cap() {
        let c = setup();
        // REF без MAP: посредник не вправе заводить программы в этом AS.
        let no_map = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_reference::<AddressSpaceKObj>(
                    CapId::new(cap_handle_index(c.aspace)),
                    Rights::TRANSFER,
                    None,
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CREATE,
                [no_map, abi::CAP_KIND_REF, 0, 0, 0, 0]
            ),
            code::CAP_RIGHTS_MISMATCH
        );
        // Отказ до таблицы: записей нет.
        assert_eq!(c.env.tcbs.allocated(), 0);
    }

    #[test]
    fn task_create_without_tcb_table_is_unavailable() {
        let c = setup();
        // Таблица TCB не подключена (host-окружение без task-группы):
        // честный отказ, а не паника или программа без записи.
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
        );
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = crate::mock::frame(
            abi::SYS_TASK_CREATE,
            [c.aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0],
        );
        use crate::dispatch::SyscallFlow;
        use crate::syserr::decode_error;
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Returned);
        assert_eq!(decode_error(f.result), Some(code::UNAVAILABLE));
        assert_eq!(c.env.tcbs.allocated(), 0);
    }

    #[test]
    fn task_create_rolls_back_when_cap_quota_is_exhausted() {
        let c = setup();
        // Квота кап-таблицы вызывающего — ноль живых записей: кап не
        // встанет, запись TCB обязана откатиться.
        c.env
            .procs
            .with_process(c.pid, |p| p.set_cap_quota(0))
            .unwrap();
        let v = call(
            &c,
            abi::SYS_TASK_CREATE,
            [c.aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0],
        );
        assert_eq!(crate::syserr::decode_error(v), Some(code::CAP_LIMIT));
        // Повторная попытка (квота возвращена) работает и получает
        // СВЕЖИЙ id: слот откаченной записи переиспользуется под новым
        // поколением, старый id (слот 0, поколение 0) мёртв.
        assert!(
            c.env.tcbs.record_of(TcbTable::tcb_object_id(0)).is_none(),
            "откаченная запись погашена"
        );
        c.env
            .procs
            .with_process(c.pid, |p| p.set_cap_quota(256))
            .unwrap();
        let handle = make_tcb(&c);
        let object = tcb_object_of(&c, handle);
        assert_ne!(object, TcbTable::tcb_object_id(0), "старое поколение не оживает");
        assert_eq!(system_types::gen_slots::slot_of(TcbTable::tcb_from_object_id(object).unwrap()), 0);
        assert!(c.env.tcbs.record_of(object).is_some());
    }

    #[test]
    fn task_create_table_exhaustion_is_honest() {
        let c = setup();
        // 8 слотов мока: забить все.
        for _ in 0..8 {
            make_tcb(&c);
        }
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CREATE,
                [c.aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0]
            ),
            code::TASK_TCB_EXHAUSTED
        );
        // Отказ до mint'а: кап не встал, квота не съедена — повторный
        // create тут же даёт ту же ошибку (слотов нет), а не CAP_LIMIT.
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CREATE,
                [c.aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0]
            ),
            code::TASK_TCB_EXHAUSTED
        );
        assert_eq!(c.env.tcbs.allocated(), 8, "счётчик не растёт от отказов");
    }

    // ---------- TASK_CTX_CREATE: планировочный контекст ----------

    #[test]
    fn task_ctx_create_makes_init_context_of_tcb_owner() {
        let c = setup();
        let tcb = make_tcb(&c);
        let (handle, tid) = make_ctx(&c, tcb);
        // Кап контекста: тип TaskKObj, права типа.
        assert_eq!(cap_handle_type(handle), TaskKObj::OBJID);
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            TaskKObj::RIGHTS.bits() as usize
        );
        // Контекст: Init на нашем ядре, приоритет записан, счётчик задач
        // владельца + 1 (контекст — живая задача процесса-программы).
        let info = c.env.reg.shadow(tid).expect("запись жива");
        assert_eq!(info.state, SH_INIT);
        assert_eq!(info.home, c.env.me);
        assert_eq!(info.prio, PRIO);
        assert_eq!(alive(&c), 2, "вызыватель + контекст");
        // Арх-клей: ресурсы выделены, кадр собран в запись; регистров НЕТ
        // (вход приведёт TASK_CTX_REGS — ядро ELF не парсит).
        {
            let st = c.env.spawn_state.lock();
            assert_eq!(st.allocs, 1);
            assert_eq!(st.frees, 0);
            assert_eq!(st.entries.last().copied(), Some(st.kstacks[0]));
        }
        let (mut ks, mut ctx_entry, mut ctx_rsp, mut owner) = (0, 1, 1, None);
        c.env.reg
            .update_task(tid, |rec| {
                ks = rec.task.kernel_stack.as_usize();
                ctx_entry = rec.task.ctx.entry;
                ctx_rsp = rec.task.ctx.user_stack;
                owner = Some(rec.task.owner);
                assert_eq!(rec.task.user_stack.as_usize(), 0, "маркер: регистров нет");
            })
            .unwrap();
        assert_eq!(ks, c.env.spawn_state.lock().kstacks[0], "стек клея — в TCB");
        assert_eq!(ctx_entry, 0, "вход не сообщён (TASK_CTX_REGS впереди)");
        assert_eq!(ctx_rsp, 0);
        assert_eq!(owner, Some(c.pid), "владелец наследован от TCB — общая память");
        // Очередь не тронута: до TASK_START контекст не исполняется.
        assert_eq!(c.env.queue.lock().approx_len(), 0);
    }

    #[test]
    fn several_contexts_share_one_tcb() {
        let c = setup();
        let tcb = make_tcb(&c);
        let (h1, t1) = make_ctx(&c, tcb);
        let (h2, t2) = make_ctx(&c, tcb);
        // Две записи реестра, два разных kernel-стека — ОДИН владелец
        // (общая память программы) и один TCB-кап как полномочие.
        assert_ne!(t1, t2);
        assert_ne!(h1, h2);
        let (mut o1, mut o2, mut ks1, mut ks2) = (None, None, 0, 0);
        c.env.reg.update_task(t1, |rec| {
            o1 = Some(rec.task.owner);
            ks1 = rec.task.kernel_stack.as_usize();
        }).unwrap();
        c.env.reg.update_task(t2, |rec| {
            o2 = Some(rec.task.owner);
            ks2 = rec.task.kernel_stack.as_usize();
        }).unwrap();
        assert_eq!(o1, o2, "контексты одного TCB — один процесс-владелец");
        assert_ne!(ks1, ks2, "стеки у контекстов собственные");
        assert_eq!(alive(&c), 3, "вызыватель + два контекста");
        // Оба настраиваются независимо: регистры одного не задевают другой.
        ok(
            &c,
            abi::SYS_TASK_CTX_REGS,
            [h1, abi::CAP_KIND_OWNED, ENTRY, STACK, ARG0, ARG1],
        );
        ok(
            &c,
            abi::SYS_TASK_CTX_REGS,
            [h2, abi::CAP_KIND_OWNED, ENTRY + 0x10, STACK - 0x100, 7, 9],
        );
        let mut e2 = 0;
        c.env.reg.update_task(t2, |rec| e2 = rec.task.ctx.entry).unwrap();
        assert_eq!(e2, ENTRY + 0x10);
        let mut e1 = 0;
        c.env.reg.update_task(t1, |rec| e1 = rec.task.ctx.entry).unwrap();
        assert_eq!(e1, ENTRY);
    }

    #[test]
    fn task_ctx_create_requires_write_right_on_tcb_cap() {
        let c = setup();
        let tcb = make_tcb(&c);
        // REF с READ (без WRITE): читать якорь можно, заводить потоки — нет.
        let no_write = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_reference::<TcbKObj>(
                    CapId::new(cap_handle_index(tcb)),
                    Rights::READ,
                    None,
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CTX_CREATE,
                [no_write, abi::CAP_KIND_REF, PRIO, 0, 0, 0]
            ),
            code::CAP_RIGHTS_MISMATCH
        );
        assert_eq!(alive(&c), 1, "отказ до спавна");
    }

    #[test]
    fn task_ctx_create_rejects_bad_prio() {
        let c = setup();
        let tcb = make_tcb(&c);
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CTX_CREATE,
                [tcb, abi::CAP_KIND_OWNED, MAX_SHADOW_PRIO + 1, 0, 0, 0]
            ),
            code::BAD_ARGUMENT
        );
        assert_eq!(c.env.spawn_state.lock().allocs, 0, "ресурсы не выделялись");
    }

    #[test]
    fn task_ctx_create_without_spawn_seam_is_unavailable() {
        let c = setup();
        let tcb = make_tcb(&c);
        // Таблица TCB подключена, arch-клей — нет: контекст без стека
        // не заводится, честный UNAVAILABLE.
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
        .with_tcbs(&c.env.tcbs);
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = crate::mock::frame(
            abi::SYS_TASK_CTX_CREATE,
            [tcb, abi::CAP_KIND_OWNED, PRIO, 0, 0, 0],
        );
        use crate::dispatch::SyscallFlow;
        use crate::syserr::decode_error;
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Returned);
        assert_eq!(decode_error(f.result), Some(code::UNAVAILABLE));
        assert_eq!(alive(&c), 1);
        assert_eq!(c.env.spawn_state.lock().allocs, 0);
    }

    #[test]
    fn task_ctx_create_on_released_tcb_is_no_tcb() {
        let c = setup();
        let tcb = make_tcb(&c);
        // Запись программы снята таблицей (будущий kill-sweep владельца),
        // но кап у вызывающего ещё жив: контексты под снятую запись не
        // заводятся — TASK_NO_TCB, а не молчаливая подмена.
        let object = tcb_object_of(&c, tcb);
        c.env.tcbs.release(object).unwrap();
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CTX_CREATE,
                [tcb, abi::CAP_KIND_OWNED, PRIO, 0, 0, 0]
            ),
            code::TASK_NO_TCB
        );
        assert_eq!(alive(&c), 1);
        assert_eq!(c.env.spawn_state.lock().allocs, 0, "ресурсы не выделялись");
    }

    #[test]
    fn task_ctx_create_rolls_back_when_cap_quota_is_exhausted() {
        let c = setup();
        let tcb = make_tcb(&c);
        // Квота кап-таблицы вызывающего — ноль живых записей: кап не
        // встанет, спавн обязан откатиться целиком.
        c.env
            .procs
            .with_process(c.pid, |p| p.set_cap_quota(0))
            .unwrap();
        let v = call(
            &c,
            abi::SYS_TASK_CTX_CREATE,
            [tcb, abi::CAP_KIND_OWNED, PRIO, 0, 0, 0],
        );
        assert_eq!(crate::syserr::decode_error(v), Some(code::CAP_LIMIT));
        // Ресурсы вернулись клею, счётчик задач не съелся.
        {
            let st = c.env.spawn_state.lock();
            assert_eq!(st.allocs, 1);
            assert_eq!(st.frees, 1);
            assert!(st.kstacks.is_empty(), "выделенный стек возвращён");
        }
        assert_eq!(alive(&c), 1, "инкремент откачен");
        // Реестр принял запись обратно: следующий спавн (квота вернута)
        // работает и получает свежий хендл.
        c.env
            .procs
            .with_process(c.pid, |p| p.set_cap_quota(256))
            .unwrap();
        let _ = make_ctx(&c, tcb);
        assert_eq!(alive(&c), 2);
    }

    #[test]
    fn task_ctx_create_rolls_back_when_glue_cannot_allocate() {
        let c = setup();
        let tcb = make_tcb(&c);
        // Пейджер отказал (OOM): до реестра и капов дело не дошло,
        // откатываться нечего — но и списывать нечего.
        c.env.spawn_state.lock().fail_alloc = true;
        let v = call(
            &c,
            abi::SYS_TASK_CTX_CREATE,
            [tcb, abi::CAP_KIND_OWNED, PRIO, 0, 0, 0],
        );
        assert_eq!(crate::syserr::decode_error(v), Some(code::MAP_OUT_OF_MEMORY));
        assert_eq!(alive(&c), 1, "счётчик не тронут — до инкремента не дошло");
        // Повторный спавн работает (отказ был разовым).
        let _ = make_ctx(&c, tcb);
        assert_eq!(alive(&c), 2);
    }

    // ---------- TASK_CTX_REGS: регистры (ядро ELF не парсит) ----------

    #[test]
    fn task_ctx_regs_sets_frame_registers() {
        let c = setup();
        let tcb = make_tcb(&c);
        let (handle, tid) = make_ctx(&c, tcb);
        assert_eq!(
            ok(
                &c,
                abi::SYS_TASK_CTX_REGS,
                [handle, abi::CAP_KIND_OWNED, ENTRY, STACK, ARG0, ARG1],
            ),
            0
        );
        // Кадр: вход/стек/аргументы записаны, состояние — Init.
        let (mut entry, mut rsp, mut a0, mut a1, mut marker) = (0, 0, 0, 0, 0);
        c.env.reg
            .update_task(tid, |rec| {
                entry = rec.task.ctx.entry;
                rsp = rec.task.ctx.user_stack;
                a0 = rec.task.ctx.user_arg0;
                a1 = rec.task.ctx.user_arg1;
                marker = rec.task.user_stack.as_usize();
            })
            .unwrap();
        assert_eq!(entry, ENTRY, "вход сообщён загрузчиком");
        assert_eq!(rsp, STACK, "стек юзера");
        assert_eq!(a0, ARG0, "аргумент rdi");
        assert_eq!(a1, ARG1, "аргумент rsi");
        assert_eq!(marker, STACK, "маркер регистров для TASK_START");
        assert_eq!(c.env.reg.shadow(tid).unwrap().state, SH_INIT);
        // Повторная настройка до старта — законна (Init): перезапись.
        ok(
            &c,
            abi::SYS_TASK_CTX_REGS,
            [handle, abi::CAP_KIND_OWNED, ENTRY + 0x10, STACK - 0x100, 0, 0],
        );
        let mut entry2 = 0;
        c.env.reg
            .update_task(tid, |rec| entry2 = rec.task.ctx.entry)
            .unwrap();
        assert_eq!(entry2, ENTRY + 0x10);
    }

    #[test]
    fn task_ctx_regs_rejects_bad_entry_and_stack() {
        let c = setup();
        let tcb = make_tcb(&c);
        let (handle, tid) = make_ctx(&c, tcb);
        let bad = [
            [handle, abi::CAP_KIND_OWNED, 0, STACK, ARG0, ARG1],        // entry = 0
            [handle, abi::CAP_KIND_OWNED, ENTRY + 8, STACK, ARG0, ARG1], // не выровнен
            [handle, abi::CAP_KIND_OWNED, ENTRY, 0, ARG0, ARG1],        // стек пуст
        ];
        for args in bad {
            assert_eq!(
                err(&c, abi::SYS_TASK_CTX_REGS, args),
                code::BAD_ARGUMENT,
                "аргументы {args:?} обязаны отклоняться до записи кадра"
            );
        }
        // Ничего не записано: кадр не тронут.
        let mut marker = 1;
        c.env.reg
            .update_task(tid, |rec| marker = rec.task.user_stack.as_usize())
            .unwrap();
        assert_eq!(marker, 0);
    }

    #[test]
    fn task_ctx_regs_requires_write_right() {
        let c = setup();
        let (handle, _tid) = configured_ctx(&c);
        // REF с SCHED+READ (без WRITE): регистры менять нельзя.
        let no_write = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_reference::<TaskKObj>(
                    CapId::new(cap_handle_index(handle)),
                    Rights::READ.union(Rights::SCHED),
                    None,
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CTX_REGS,
                [no_write, abi::CAP_KIND_REF, ENTRY, STACK, 0, 0]
            ),
            code::CAP_RIGHTS_MISMATCH
        );
    }

    #[test]
    fn task_ctx_regs_after_start_is_task_not_init() {
        let c = setup();
        let (handle, tid) = configured_ctx(&c);
        ok(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CTX_REGS,
                [handle, abi::CAP_KIND_OWNED, ENTRY + 0x10, STACK, 0, 0]
            ),
            code::TASK_NOT_INIT,
            "смена входа под стартовавшим контекстом — гонка, отказ"
        );
        // Кадр не тронут: вход прежний.
        let mut entry = 0;
        c.env.reg
            .update_task(tid, |rec| entry = rec.task.ctx.entry)
            .unwrap();
        assert_eq!(entry, ENTRY);
    }

    // ---------- TASK_START ----------

    #[test]
    fn task_start_puts_configured_context_into_ready_queue() {
        let c = setup();
        let (handle, tid) = configured_ctx(&c);
        assert_eq!(
            ok(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            0
        );
        // Init -> Ready, запись в очереди.
        assert_eq!(c.env.reg.shadow(tid).unwrap().state, SH_READY);
        assert_eq!(c.env.queue.lock().approx_len(), 1);
        // Диспетчер забирает: Ready -> Running, payload = наш контекст.
        let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
        assert_eq!(popped.id, tid);
        assert_eq!(popped.proc, c.pid, "контекст — задача процесса-программы");
        assert_eq!(c.env.reg.shadow(tid).unwrap().state, SH_RUNNING);
    }

    /// Создателя могли перенести на другой CPU между TASK_CTX_CREATE и
    /// TASK_START: программа этого не видит и отказа получить не должна.
    #[test]
    fn task_start_works_from_another_cpu() {
        let c = setup();
        let (handle, tid) = configured_ctx(&c);
        let elsewhere = crate::mock::cpu(c.env.me.as_u32() + 1);
        c.env.reg.update_task(tid, |rec| rec.home = elsewhere).unwrap();
        ok(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
        assert_eq!(popped.id, tid);
    }

    #[test]
    fn task_start_without_regs_is_task_no_regs() {
        let c = setup();
        let tcb = make_tcb(&c);
        let (handle, tid) = make_ctx(&c, tcb);
        // Регистров нет: старт обязан отказать — иначе первый dispatch
        // ушёл бы в юзер по rip=0.
        assert_eq!(
            err(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::TASK_NO_REGS
        );
        assert_eq!(c.env.queue.lock().approx_len(), 0, "в очередь не встал");
        assert_eq!(c.env.reg.shadow(tid).unwrap().state, SH_INIT);
        // Настроили регистры — старт проходит.
        ok(
            &c,
            abi::SYS_TASK_CTX_REGS,
            [handle, abi::CAP_KIND_OWNED, ENTRY, STACK, ARG0, ARG1],
        );
        ok(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(c.env.reg.shadow(tid).unwrap().state, SH_READY);
    }

    #[test]
    fn task_start_twice_is_task_not_init() {
        let c = setup();
        let (handle, _tid) = configured_ctx(&c);
        ok(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            err(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::TASK_NOT_INIT
        );
        // Дубль в очередь не встал.
        assert_eq!(c.env.queue.lock().approx_len(), 1);
    }

    #[test]
    fn task_start_requires_sched_right() {
        let c = setup();
        let (handle, tid) = configured_ctx(&c);
        // REF с READ (без SCHED): читать кап можно, запускать — нет.
        let no_sched = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_reference::<TaskKObj>(
                    CapId::new(cap_handle_index(handle)),
                    Rights::READ,
                    None,
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        assert_eq!(
            err(&c, abi::SYS_TASK_START, [no_sched, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            code::CAP_RIGHTS_MISMATCH
        );
        assert_eq!(c.env.reg.shadow(tid).unwrap().state, SH_INIT);
    }

    // ---------- TASK_TLS ----------

    #[test]
    fn task_tls_binds_mapped_va_and_sets_frame_register() {
        let c = setup();
        let (handle, tid) = configured_ctx(&c);
        // TCB + кадр: база сегмента записана, стартовый кадр не разрушен.
        let (mut tls_field, mut ctx_tls, mut ctx_entry) = (0, 0, 0);
        c.env.reg
            .update_task(tid, |rec| {
                tls_field = rec.task.tls.as_usize();
                ctx_tls = rec.task.ctx.tls;
                ctx_entry = rec.task.ctx.entry;
            })
            .unwrap();
        assert_eq!(tls_field, TLS_VA, "поле TCB");
        assert_eq!(ctx_tls, TLS_VA, "регистр базы в кадре (x86: fs_base)");
        assert_eq!(ctx_entry, ENTRY, "кадр не разрушен");
        // Повторная привязка до старта — законна (Init): база заменяется.
        map_tls_page(&c, TLS_VA + 0x1000, MemoryFlags::empty());
        ok(&c, abi::SYS_TASK_TLS, [handle, abi::CAP_KIND_OWNED, TLS_VA + 0x1000, 0, 0, 0]);
        let mut tls2 = 0;
        c.env.reg
            .update_task(tid, |rec| tls2 = rec.task.tls.as_usize())
            .unwrap();
        assert_eq!(tls2, TLS_VA + 0x1000);
    }

    #[test]
    fn task_tls_rejects_unmapped_and_supervisor_pages() {
        let c = setup();
        let tcb = make_tcb(&c);
        let (handle, _tid) = make_ctx(&c, tcb);
        // Регистров может ещё не быть: привязка TLS от них не зависит.
        // Нулевой адрес — не TLS.
        assert_eq!(
            err(&c, abi::SYS_TASK_TLS, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::BAD_ARGUMENT
        );
        // Адрес вне отображений AS: привязывать нечего.
        assert_eq!(
            err(&c, abi::SYS_TASK_TLS, [handle, abi::CAP_KIND_OWNED, TLS_VA, 0, 0, 0]),
            code::MAP_NOT_MAPPED
        );
        // Supervisor-страница — не данные юзера.
        map_tls_page(&c, TLS_VA, MemoryFlags::SUPERVISOR);
        assert_eq!(
            err(&c, abi::SYS_TASK_TLS, [handle, abi::CAP_KIND_OWNED, TLS_VA, 0, 0, 0]),
            code::MAP_PERMISSION_DENIED
        );
    }

    #[test]
    fn task_tls_after_start_is_task_not_init() {
        let c = setup();
        let (handle, tid) = configured_ctx(&c);
        ok(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        map_tls_page(&c, TLS_VA + 0x2000, MemoryFlags::empty());
        assert_eq!(
            err(&c, abi::SYS_TASK_TLS, [handle, abi::CAP_KIND_OWNED, TLS_VA + 0x2000, 0, 0, 0]),
            code::TASK_NOT_INIT,
            "смена базы под стартовавшим контекстом — гонка, отказ"
        );
        // Кадр не тронут: база прежняя.
        let mut tls_field = 0;
        c.env.reg
            .update_task(tid, |rec| tls_field = rec.task.tls.as_usize())
            .unwrap();
        assert_eq!(tls_field, TLS_VA);
    }

    #[test]
    fn task_tls_requires_write_right() {
        let c = setup();
        let (handle, _tid) = configured_ctx(&c);
        let no_write = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_reference::<TaskKObj>(
                    CapId::new(cap_handle_index(handle)),
                    Rights::READ.union(Rights::SCHED),
                    None,
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        assert_eq!(
            err(&c, abi::SYS_TASK_TLS, [no_write, abi::CAP_KIND_REF, TLS_VA, 0, 0, 0]),
            code::CAP_RIGHTS_MISMATCH
        );
    }

    /// Хендл мёртвого контекста (слот реестра освобождён) не оживает:
    /// версия ключа гасит распакованный object id.
    #[test]
    fn dead_task_handle_is_rejected_by_registry_version() {
        let c = setup();
        let (handle, tid) = configured_ctx(&c);
        // Смерть контекста: home-ядро, Init — exit напрямую (контракт
        // реестра: wait-узлы Init-задачи не сцеплены).
        let _ = c.env.reg.exit(c.env.me, tid).unwrap();
        assert_eq!(
            err(&c, abi::SYS_TASK_START, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::REG_UNKNOWN
        );
        // Оставшийся без записи кап не даёт ни привязку TLS, ни регистры.
        map_tls_page(&c, TLS_VA, MemoryFlags::empty());
        assert_eq!(
            err(&c, abi::SYS_TASK_TLS, [handle, abi::CAP_KIND_OWNED, TLS_VA, 0, 0, 0]),
            code::REG_UNKNOWN
        );
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CTX_REGS,
                [handle, abi::CAP_KIND_OWNED, ENTRY, STACK, 0, 0]
            ),
            code::REG_UNKNOWN
        );
    }

    // ---------- Смерть TCB (CAP_DESTROY_OWNED над TcbKObj) ----------

    #[test]
    fn tcb_cap_destroy_releases_program_entry() {
        let c = setup();
        let tcb = make_tcb(&c);
        // Живой контекст не мешает снятию якоря: контексты — записи
        // реестра, они переживают кап программы (их смерть — их пути).
        let object = tcb_object_of(&c, tcb);
        let (_ctx_handle, _tid) = make_ctx(&c, tcb);
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY_OWNED, [tcb, 0, 0, 0, 0, 0]), 0);
        assert!(c.env.tcbs.record_of(object).is_none(), "запись погашена");
        // Сам хендл капа снят: повторное использование — CAP_NOT_FOUND
        // (до таблицы TCB дело даже не доходит).
        assert_eq!(
            err(
                &c,
                abi::SYS_TASK_CTX_CREATE,
                [tcb, abi::CAP_KIND_OWNED, PRIO, 0, 0, 0]
            ),
            code::CAP_NOT_FOUND
        );
        // Контекст жив: реестр его не трогал.
        assert_eq!(alive(&c), 2);
    }

    #[test]
    fn tcb_cap_destroy_refuses_while_references_outstanding() {
        let c = setup();
        let tcb = make_tcb(&c);
        let _r = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_reference::<TcbKObj>(
                    CapId::new(cap_handle_index(tcb)),
                    Rights::READ,
                    None,
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        assert_eq!(
            err(&c, abi::SYS_CAP_DESTROY_OWNED, [tcb, 0, 0, 0, 0, 0]),
            code::CAP_HAS_REFERENCES
        );
        // Запись жива: контексты заводятся.
        assert!(c.env.tcbs.record_of(tcb_object_of(&c, tcb)).is_some());
    }

    /// iretq/sysretq to a non-canonical rip is #GP in ring 0.
    #[test]
    fn audit_ctx_regs_rejects_a_non_canonical_entry() {
        let c = setup();
        let tcb = make_tcb(&c);
        let (h, _) = make_ctx(&c, tcb);
        assert_eq!(
            err(&c, abi::SYS_TASK_CTX_REGS, [h, abi::CAP_KIND_OWNED, 1 << 47, STACK, 0, 0]),
            code::BAD_ARGUMENT
        );
    }
}
