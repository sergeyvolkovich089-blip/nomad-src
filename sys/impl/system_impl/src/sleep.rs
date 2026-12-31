//! Sleep-группа сисколлов: хендл сна, ожидание, пробуждение, привязка IRQ.
//!
//! Хендл сна — единственный блокирующий примитив ядра, и он же обслуживает три
//! роли: rendezvous для IPC, футекс для пользовательских примитивов и сон на
//! прерываниях. Ключ — capability (`SyncKObj`), а не адрес, как в Linux futex:
//! нет хеш-таблицы «адрес -> бакет», нет связи с временем жизни `mm`, и
//! посторонний процесс не может ни уснуть на чужом хендле, ни разбудить его —
//! для этого нужен кап с правом `WAIT` или `SIGNAL`.
//!
//! PI-мьютексы (`SLEEP_WAIT_PI`) в этой итерации не обнажены: для них нужен
//! перевод капа `TaskKObj` в `TaskId`, а такого помощника в дереве пока нет.
//! Механика (`park_pi`/`boost`/`unboost`/`wake_best`) готова и придёт вместе с
//! блокировкой канала.
//!
//! # Порядок локов
//!
//! Директория ProcessTable (только create/destroy) -> лок ячейки процесса
//! (не более двух, в порядке возрастания индекса слота) -> [ОТПУСТИТЬ] ->
//! лок очереди нотификаций -> лок реестра задач -> `Mutex<ReadyQueue>`.
//!
//! Ячейка процесса НИКОГДА не удерживается при входе в `NotificationTable` или
//! `TaskRegistry`: припаркованный `SLEEP_WAIT` иначе сериализовал бы сисколлы
//! всего своего процесса за своей ячейкой. Обратный порядок запрещён. Это
//! сильнее, чем нужно для отсутствия циклов (подсистема задач процессные локи
//! не берёт вовсе), но обязательно для цели «без конвоев на wake-пути».

use system_types::capability::{
    decode_object_index, decode_object_type, CapabilityData, KernelObjectIndex, Rights,
};
use system_types::kobject::{IRQKObj, SyncKObj};
use system_types::task_group::TG_QUOTA_CHANNELS;
use system_types::traits::arch::Arch;
use system_types::traits::irq::{CpuId, IrqId, Polarity, TriggerMode};
use system_types::userptr::{Read as UserRead, UserSlice};
use task_manager::notification::{NotificationTable, WaitOutcome};

use crate::abi::{self, CapKind, WAKE_CROSS_CORE, WAKE_WOKE};
use crate::dispatch::{HandlerOutcome, Syscall, SyscallCtx};
use crate::syserr::{code, SysError};

/// Обратное к `NotificationTable::irq_object_id`: id объекта -> линия IRQ.
/// Поколение MSI-линии ([`crate::dma::MsiLines::object_id`]) отбрасывается:
/// живой кап всегда называет текущую выдачу.
///
/// Живёт здесь, а не в `impl/task`, потому что нужен только сисколл-слою.
/// Когда та же обратимость понадобится IRQ-диспетчеру, перенести в
/// `NotificationTable` рядом с `irq_object_id`.
pub(crate) fn irq_from_object_id(object_id: usize) -> Option<IrqId> {
    if decode_object_type(object_id) != IRQKObj::OBJID {
        return None;
    }
    Some(IrqId::new(system_types::gen_slots::slot_of(decode_object_index(object_id)) as u32))
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// `SLEEP_HANDLE_CREATE() -> owned_handle`.
    ///
    /// Charged to the caller's group with the channels
    /// (`TG_QUOTA_CHANNELS`): both take wait queues, and those are the whole
    /// machine's. Given back when the owner drops the handle or dies.
    pub fn sleep_handle_create(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let _ = args;
        self.group_charge_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1)?;
        let Some(qid) = self.nt.alloc_queue() else {
            self.group_refund_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1);
            return Err(SysError::QueueExhausted);
        };
        let object_id = NotificationTable::<A>::sync_object_id(qid);
        let inserted = self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<SyncKObj>(CapabilityData::new(object_id))
        });
        match inserted {
            Ok(Ok(id)) => Ok(id.handle()),
            // Кап не встал: очередь никто не видел — вернуть.
            Ok(Err(e)) => {
                let _ = self.nt.free_queue(qid);
                self.group_refund_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1);
                Err(e.into())
            }
            Err(e) => {
                let _ = self.nt.free_queue(qid);
                self.group_refund_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1);
                Err(e.into())
            }
        }
    }

    /// `SLEEP_WAIT(handle, kind, deadline) -> badge_word` либо блокирует.
    ///
    /// `deadline` — абсолютный `TIME_NOW` (будильник ядра, как у
    /// `FUTEX_WAIT`) или «вечно»; без таймера — только «вечно».
    pub fn sleep_wait(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<HandlerOutcome, SysError> {
        let deadline = args[2];
        if deadline != abi::SLEEP_DEADLINE_FOREVER && self.timer.is_none() {
            // Платформа без таймера: только вечный сон.
            return Err(SysError::UnsupportedDeadline(deadline as u64));
        }
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id =
            self.resolve_cap_object::<SyncKObj>(ctx, args[0], kind, Rights::WAIT)?;
        let qid = NotificationTable::<A>::qid_from_sync_cap(object_id)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        // Шаг 24 (PI клиент → сервер): буст приёма живёт до следующей
        // блокировки приёмника — парковка возвращает базовый приоритет.
        let _ = self.nt.unboost(self.reg, ctx.task);
        // Лок ячейки уже отпущен resolve_cap_object: дальше очередь и реестр.
        match self.nt.wait_interruptible(self.reg, qid, ctx.cpu, ctx.task) {
            Ok(WaitOutcome::Delivered(word)) => Ok(HandlerOutcome::Value(word)),
            Ok(WaitOutcome::Interrupted) => Ok(HandlerOutcome::Value(abi::SLEEP_INTR_BADGE)),
            Ok(WaitOutcome::Parked) => {
                // Будильник — как у FUTEX_WAIT (правка 2026-12-08): только
                // для запаркованной задачи; истечение отдаёт
                // FUTEX_TIMEOUT_BADGE.
                if deadline != abi::SLEEP_DEADLINE_FOREVER {
                    if let Some(t) = self.timer.as_ref() {
                        crate::alarm_hook()(ctx.task, qid, deadline as u64, t.oneshot, (t.now)());
                    }
                }
                Ok(HandlerOutcome::Blocked)
            }
            Err(e) => Err(SysError::Notify(e)),
        }
    }

    /// `SLEEP_WAKE(handle, kind, badge_word) -> WAKE_WOKE | WAKE_CROSS_CORE`.
    ///
    /// Слово бейджа накапливается в очереди: один signal будит ровно одного
    /// ожидающего и отдаёт ему всё накопленное слово.
    pub fn sleep_wake<Q: task_manager::ReadyQueueOps>(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut Q,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id =
            self.resolve_cap_object::<SyncKObj>(ctx, args[0], kind, Rights::SIGNAL)?;
        let qid = NotificationTable::<A>::qid_from_sync_cap(object_id)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        let report = self.nt.signal(self.reg, qid, args[2], ctx.cpu, queue)?;
        let mut out = 0;
        if report.woken.is_some() {
            out |= WAKE_WOKE;
        }
        if report.cross_core {
            out |= WAKE_CROSS_CORE;
        }
        Ok(out)
    }

    /// Resolves an interrupt line's cap and holds the line's object lock
    /// with the cap still naming it. An MSI line goes to another driver
    /// once its caps are gone (`MSI_FREE`, the owner's death): an
    /// operation on the line either ends before that or finds no cap.
    pub(crate) fn lock_irq(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
        need: Rights,
    ) -> Result<(IrqId, usize, system_types::objlock::ObjectGuard<'static>), SysError> {
        loop {
            let object = self.resolve_cap_object::<IRQKObj>(ctx, handle, kind, need)?;
            let guard = crate::cap::OBJECT_LOCKS.lock(object);
            if self.resolve_cap_object::<IRQKObj>(ctx, handle, kind, need)? == object {
                let irq = irq_from_object_id(object).ok_or(SysError::BadCapHandle(handle))?;
                return Ok((irq, object, guard));
            }
        }
    }

    /// `IRQ_BIND(irq_handle, irq_kind, sync_handle, sync_kind, badge)`.
    ///
    /// Право `WRITE` на линии — это право управления ею в
    /// `IRQKObj::RIGHTS`; право `WAIT` на хендле нужно, чтобы привязать линию
    /// мог только тот, кто вправе на нём спать.
    pub fn irq_bind(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let irq_kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let sync_kind = CapKind::from_arg(args[3]).ok_or(SysError::BadArgument)?;
        // Цель — IPC-канал (2026-12-11): линия кладёт в него сообщение
        // `(irq, badge)`; нужно право отправки (`WRITE`) на канале.
        let (irq, _, _line) = self.lock_irq(ctx, args[0], irq_kind, Rights::WRITE)?;
        if system_types::task::cap_handle_type(args[2]) == system_types::kobject::ChannelKObj::OBJID {
            let channel = self.resolve_channel_for_irq(ctx, args[2], sync_kind)?;
            self.nt.bind_irq_channel(irq, channel, args[4], || self.irq_mode(irq, args[5]))?;
            return Ok(0);
        }
        let sync_object = self.resolve_cap_object::<SyncKObj>(ctx, args[2], sync_kind, Rights::WAIT)?;
        let qid = NotificationTable::<A>::qid_from_sync_cap(sync_object)
            .ok_or(SysError::BadCapHandle(args[2]))?;
        self.nt.bind_irq(irq, qid, args[4], || self.irq_mode(irq, args[5]))?;
        Ok(0)
    }

    /// Режим линии GSI из шестого аргумента `IRQ_BIND` (см. `IRQ_MODE_*`):
    /// срабатывание, затем снятие маски. Доставка ждёт завершения привязки.
    fn irq_mode(&self, irq: IrqId, word: usize) -> Result<(), SysError> {
        if word & abi::IRQ_MODE_SET == 0 {
            return Ok(());
        }
        if irq.is_msi() {
            return Err(SysError::BadArgument);
        }
        let intc = self.irq_route.ok_or(SysError::Unavailable)?;
        let mode = if word & abi::IRQ_MODE_LEVEL != 0 { TriggerMode::Level } else { TriggerMode::Edge };
        let polarity = if word & abi::IRQ_MODE_LOW != 0 { Polarity::ActiveLow } else { Polarity::ActiveHigh };
        intc.set_trigger(irq, mode, polarity).map_err(|_| SysError::BadArgument)?;
        intc.unmask(irq).map_err(|_| SysError::BadArgument)
    }

    /// `IRQ_UNBIND(irq_handle, irq_kind)` — право `WRITE` (шаг 24).
    ///
    /// Дисциплина парности к `IRQ_BIND`: до сих пор привязка была
    /// одноразовой — линия навсегда оставалась зажатой. Снятие не будит
    /// ждущих (бейдж остаётся копиться в очереди) — следующая пара
    /// bind/signal разбудит.
    pub fn irq_unbind(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let irq_kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (irq, _, _line) = self.lock_irq(ctx, args[0], irq_kind, Rights::WRITE)?;
        self.nt.unbind_irq(irq);
        Ok(0)
    }

    /// `IRQ_ACK(irq_handle, irq_kind)`, right `ACK`: the driver has served
    /// the device. The EOI was the dispatcher's, whatever the source: one
    /// from here would end some other interrupt of some other CPU. What is
    /// left is a level line, which the dispatcher masked: it may fire
    /// again. A message has nothing to open.
    pub fn irq_ack(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let irq_kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let irq_object = self.resolve_cap_object::<IRQKObj>(ctx, args[0], irq_kind, Rights::ACK)?;
        let irq = irq_from_object_id(irq_object).ok_or(SysError::BadCapHandle(args[0]))?;
        if !irq.is_msi() {
            self.irq_route.ok_or(SysError::Unavailable)?.ack(irq).map_err(|_| SysError::BadArgument)?;
        }
        Ok(0)
    }

    // ---------- Шаг 25: футекс (ключ — sync-объект) ----------

    /// `FUTEX_WAIT(uaddr, expected, sync_handle, sync_kind, deadline)
    /// -> badge_word` либо блокирует.
    ///
    /// Футекс живёт НА sync-объекте ядра — ровно модель sleep-группы
    /// (дока модуля): ключ хранит хендл, транспорт ожидания — очередь
    /// нотификаций. Ядро добавляет к `SLEEP_WAIT` две вещи: сверку
    /// значения слова (4 байта по `uaddr`, UserCopy под локом ячейки)
    /// и таймаут (будильник п.8; дедлайн — АБСОЛЮТНЫЕ тики TIME_NOW).
    ///
    /// Порядок: дедлайн (FOREVER или таймер; самый дешёвый отказ —
    /// первым) → кап `WAIT` → сверка слова → будильник → парковка.
    /// Накопленный бейдж (wake до сна) отдаётся без парковки —
    /// потерянных пробуждений нет; смена слова БЕЗ wake — контрактная
    /// ошибка юзера (waker обязан будить), сверка лишь сужает окно.
    /// Мисматч — `FUTEX_VALUE_MISMATCH` (EAGAIN: конкурент раньше).
    pub fn futex_wait(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<HandlerOutcome, SysError> {
        let (uaddr, expected, deadline) = (args[0], args[1], args[4]);
        let kind = CapKind::from_arg(args[3]).ok_or(SysError::BadArgument)?;
        if deadline != abi::SLEEP_DEADLINE_FOREVER && self.timer.is_none() {
            // Платформа без таймера: только вечные футексы (конвенция
            // sleep-группы — отказ до резолва капа).
            return Err(SysError::Unavailable);
        }
        let object_id =
            self.resolve_cap_object::<SyncKObj>(ctx, args[2], kind, Rights::WAIT)?;
        let qid = NotificationTable::<A>::qid_from_sync_cap(object_id)
            .ok_or(SysError::BadCapHandle(args[2]))?;
        // Сверка слова: валидация трансляцией + копия — под ОДНИМ локом
        // ячейки (дисциплина IPC-группы); дальше лок отпущен.
        let usercopy = self.usercopy.ok_or(SysError::Unavailable)?;
        // PLAN 5.4: буфер в резерве — закоммитить ДО лока ячейки.
        self.commit_user(ctx.proc, uaddr, 4, false);
        let value = self.procs.with_process(ctx.proc, |p| {
            let slice =
                UserSlice::<UserRead>::validate(p.vm(), uaddr, 4).map_err(SysError::Map)?;
            let mut buf = [0u8; 4];
            slice.copy_in(usercopy, &mut buf).map_err(SysError::Map)?;
            Ok::<_, SysError>(u32::from_le_bytes(buf) as usize)
        })??;
        if value != expected {
            return Err(SysError::Futex(code::FUTEX_VALUE_MISMATCH));
        }
        // PI-буст живёт до блокировки: парковка возвращает базу.
        let _ = self.nt.unboost(self.reg, ctx.task);
        match self.nt.wait_interruptible(self.reg, qid, ctx.cpu, ctx.task) {
            Ok(WaitOutcome::Delivered(word)) => Ok(HandlerOutcome::Value(word)),
            Ok(WaitOutcome::Interrupted) => Ok(HandlerOutcome::Value(abi::SLEEP_INTR_BADGE)),
            Ok(WaitOutcome::Parked) => {
                // Будильник — только для действительно запаркованной
                // задачи: при доставке без парковки он остался бы
                // висеть. Срок, прошедший до взвода, сработает на
                // ближайшем тике. Будильник помнит очередь: сработав,
                // он сам снимает узел (NotificationTable::cancel_wait),
                // а устаревший (signal выиграл) — ничего не делает.
                if deadline != abi::SLEEP_DEADLINE_FOREVER {
                    if let Some(t) = self.timer.as_ref() {
                        crate::alarm_hook()(ctx.task, qid, deadline as u64, t.oneshot, (t.now)());
                    }
                }
                Ok(HandlerOutcome::Blocked)
            }
            Err(e) => Err(SysError::Notify(e)),
        }
    }

    /// `FUTEX_WAKE(sync_handle, sync_kind, count) -> число разбуженных`
    /// — право `SIGNAL`.
    ///
    /// Каждый signal будит ровно одного (FIFO) и несёт слово
    /// [`abi::FUTEX_WAKE_WORD`]: ненулевое слово делает «wake до сна»
    /// доставкой без парковки (бейдж-аккумулятор очереди). Цикл
    /// останавливается на первом signal без ждущих — счёт не
    /// раздувается фантомными пробуждениями.
    pub fn futex_wake<Q: task_manager::ReadyQueueOps>(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut Q,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let count = args[2].min(u32::MAX as usize);
        let object_id =
            self.resolve_cap_object::<SyncKObj>(ctx, args[0], kind, Rights::SIGNAL)?;
        let qid = NotificationTable::<A>::qid_from_sync_cap(object_id)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        let mut woken = 0usize;
        while woken < count {
            let report = self
                .nt
                .signal(self.reg, qid, abi::FUTEX_WAKE_WORD, ctx.cpu, queue)?;
            if report.woken.is_none() {
                break;
            }
            woken += 1;
        }
        Ok(woken)
    }

    /// `IRQ_AFFINITY(irq_handle, irq_kind, cpu)` — право `WRITE` на капе
    /// линии (шаг 25).
    ///
    /// Маршрут доставки линии на CPU: MSI-линия — перезапись IRTE
    /// (сообщение/таблица устройства не меняются), GSI — redirect-запись
    /// IO-APIC (шов `irq_route`). Доставка ждущему идёт на ЕГО home
    /// (mailbox + wake-IPI) — аффинность выбирает, чей LAPIC примет
    /// прерывание; положи её на home ждущего, чтобы kernel-путь грел
    /// нужный кэш.
    pub fn irq_affinity(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (irq, _, _line) = self.lock_irq(ctx, args[0], kind, Rights::WRITE)?;
        let cpu = CpuId::new(args[2] as u32);
        if irq.is_msi() {
            // MSI: перезапись IRTE бэкенда (мост переводит логический
            // CPU в APIC ID; сбой — код полосы MSI).
            let dma = self
                .dma
                .as_ref()
                .ok_or(SysError::Dma(crate::dma::dma_code::MSI_NOT_ALLOCATED))?;
            dma.bridge
                .route_msi(irq, cpu)
                .map_err(|e| SysError::Dma(crate::dma::msi_code(e)))?;
            return Ok(0);
        }
        // GSI: redirect-запись внешнего контроллера (IO-APIC).
        let intc = self.irq_route.ok_or(SysError::Unavailable)?;
        intc.route(irq, cpu).map_err(|_| SysError::BadArgument)?;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::SyscallFlow;
    use crate::mock::{call, err, frame, ok, setup, setup_with, Ctx, MockArch};
    use crate::syserr::{code, decode_error, encode_error};
    use system_types::capability::TypeRights;
    use system_types::kobject::OBJECT_TYPE_COUNT;
    use system_types::task::{cap_handle_index, cap_handle_type, CapId, WaitQueueId};
    use system_types::traits::irq::{IrqHandler, IrqResult};

    /// Глобальный id объекта, стоящий за хендлом владения SyncKObj.
    fn sync_object_of(c: &Ctx, handle: usize) -> usize {
        let id = CapId::<SyncKObj>::new(cap_handle_index(handle));
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
            .unwrap()
    }

    fn qid_of(c: &Ctx, handle: usize) -> WaitQueueId {
        NotificationTable::<MockArch>::qid_from_sync_cap(sync_object_of(c, handle)).unwrap()
    }

    /// Хендл сна, созданный сисколлом.
    fn new_handle(c: &Ctx) -> usize {
        ok(c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6])
    }

    /// Посеять владение линией IRQ; вернуть хендл.
    fn seed_owned_irq(c: &Ctx, irq: IrqId) -> usize {
        let object_id = NotificationTable::<MockArch>::irq_object_id(irq);
        c.env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<IRQKObj>(CapabilityData::new(object_id))
                    .unwrap()
                    .handle()
            })
            .unwrap()
    }

    #[test]
    fn sleep_handle_create_inserts_owned_sync_cap() {
        let c = setup();
        let h1 = new_handle(&c);
        let h2 = new_handle(&c);
        assert_ne!(h1, h2, "каждый хендл сна — своя очередь");
        assert_eq!(cap_handle_type(h1), SyncKObj::OBJID);
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [h1, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            SyncKObj::RIGHTS.bits() as usize,
            "владельческий кап несёт весь набор прав типа"
        );
        // object_id хендла обратно разбирается в очередь ожидания
        assert!(NotificationTable::<MockArch>::qid_from_sync_cap(sync_object_of(&c, h1)).is_some());
    }

    #[test]
    fn sleep_handle_create_reports_queue_exhaustion() {
        let c = setup_with(1);
        let _ = new_handle(&c);
        assert_eq!(
            err(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]),
            code::QUEUE_EXHAUSTED
        );
    }

    /// One group's handles are bounded, and each comes back when dropped.
    #[test]
    fn a_sleep_handle_is_charged_like_a_channel() {
        let c = setup();
        let used = || c.env.groups.record_of(c.env.root_group).unwrap().usage[TG_QUOTA_CHANNELS];
        let (first, _) = (new_handle(&c), new_handle(&c));
        assert_eq!(used(), 2);
        c.env.groups.set_limit(c.env.root_group, TG_QUOTA_CHANNELS, 2).unwrap();
        assert_eq!(err(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]), code::TASK_GROUP_QUOTA);
        ok(&c, abi::SYS_CAP_DESTROY_OWNED, [first, 0, 0, 0, 0, 0]);
        assert_eq!(used(), 1);
        c.env.procs.with_process(c.pid, |p| p.set_cap_quota(0)).unwrap();
        assert_eq!(err(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]), code::CAP_LIMIT);
        assert_eq!(used(), 1, "a refused one is not charged");
    }

    #[test]
    fn sleep_wait_delivers_accumulated_word_without_parking() {
        let c = setup();
        let h = new_handle(&c);
        let qid = qid_of(&c, h);
        // сигнал до ожидания: слово накоплено и отдаётся без парковки
        c.env
            .nt
            .signal(&c.env.reg, qid, 0b1010, c.env.me, &mut c.env.queue.lock())
            .unwrap();
        let got = ok(
            &c,
            abi::SYS_SLEEP_WAIT,
            [h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0],
        );
        assert_eq!(got, 0b1010);
        assert_eq!(
            c.env.reg.blocked_queue(c.task),
            None,
            "задача не должна быть припаркована"
        );
    }

    #[test]
    fn sleep_wait_parks_and_leaves_frame_clean() {
        let c = setup();
        let h = new_handle(&c);
        let qid = qid_of(&c, h);
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(
            abi::SYS_SLEEP_WAIT,
            [h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0],
        );
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Blocked);
        assert!(!f.result_set, "блокирующий сисколл кадр не трогает");
        assert_eq!(c.env.reg.blocked_queue(c.task), Some(qid));

        // пробуждение доставляет слово бейджа через pop_task: именно его
        // отложенный цикл Core<A> обязан записать в кадр как результат wait
        c.env
            .nt
            .signal(&c.env.reg, qid, 0b11, c.env.me, &mut c.env.queue.lock())
            .unwrap();
        let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
        assert_eq!(popped.id, c.task);
        assert_eq!(popped.badge, 0b11);
    }

    #[test]
    fn sleep_wait_rejects_any_deadline_except_max() {
        let c = setup();
        let h = new_handle(&c);
        // мусорный хендл намеренно: проверка срока обязана сработать раньше резолва капа
        assert_eq!(
            err(&c, abi::SYS_SLEEP_WAIT, [usize::MAX, abi::CAP_KIND_OWNED, 12345, 0, 0, 0]),
            code::UNSUPPORTED_DEADLINE
        );
        assert_eq!(
            err(&c, abi::SYS_SLEEP_WAIT, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::UNSUPPORTED_DEADLINE
        );
        assert_eq!(c.env.reg.blocked_queue(c.task), None);
    }

    #[test]
    fn sleep_wait_requires_wait_right_on_ref() {
        let c = setup();
        let h = new_handle(&c);
        let r = ok(
            &c,
            abi::SYS_CAP_MINT,
            [h, abi::CAP_KIND_OWNED, Rights::SIGNAL.bits() as usize, 0, 0, 0],
        );
        assert_eq!(
            err(
                &c,
                abi::SYS_SLEEP_WAIT,
                [r, abi::CAP_KIND_REF, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0]
            ),
            code::CAP_RIGHTS_MISMATCH
        );
        // будить по той же ссылке можно
        assert_eq!(ok(&c, abi::SYS_SLEEP_WAKE, [r, abi::CAP_KIND_REF, 0b1, 0, 0, 0]), 0);
    }

    #[test]
    fn sleep_wait_rejects_foreign_cap_type() {
        let c = setup();
        let irq = seed_owned_irq(&c, IrqId::new(0));
        assert_eq!(
            err(
                &c,
                abi::SYS_SLEEP_WAIT,
                [irq, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0]
            ),
            code::BAD_CAP_TYPE
        );
    }

    #[test]
    fn sleep_wake_accumulates_word_when_nobody_waits() {
        let c = setup();
        let h = new_handle(&c);
        assert_eq!(ok(&c, abi::SYS_SLEEP_WAKE, [h, abi::CAP_KIND_OWNED, 0b101, 0, 0, 0]), 0);
        assert_eq!(ok(&c, abi::SYS_SLEEP_WAKE, [h, abi::CAP_KIND_OWNED, 0b1000, 0, 0, 0]), 0);
        let got = ok(
            &c,
            abi::SYS_SLEEP_WAIT,
            [h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0],
        );
        assert_eq!(got, 0b1101, "слово бейджа накапливается побитово");
    }

    #[test]
    fn sleep_wake_sets_woken_bit_when_waiter_parked() {
        let c = setup();
        let h = new_handle(&c);
        let qid = qid_of(&c, h);
        let other = c.env.spawn_running(c.pid, 5);
        c.env.nt.wait(&c.env.reg, qid, c.env.me, other).unwrap();
        let flags = ok(&c, abi::SYS_SLEEP_WAKE, [h, abi::CAP_KIND_OWNED, 0b1, 0, 0, 0]);
        assert_eq!(flags & WAKE_WOKE, WAKE_WOKE, "разбужен ровно один ожидающий");
        assert_eq!(flags & WAKE_CROSS_CORE, 0, "пробуждение локальное");
    }

    #[test]
    fn irq_bind_connects_line_to_queue_end_to_end() {
        let c = setup();
        let h = new_handle(&c);
        let irq_handle = seed_owned_irq(&c, IrqId::new(1));
        assert_eq!(
            ok(
                &c,
                abi::SYS_IRQ_BIND,
                [irq_handle, abi::CAP_KIND_OWNED, h, abi::CAP_KIND_OWNED, 1 << 5, 0]
            ),
            0
        );

        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(
            abi::SYS_SLEEP_WAIT,
            [h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0],
        );
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Blocked);

        let handler = c.env.nt.irq_handler(&c.env.reg, c.env.me, &c.env.queue);
        assert_eq!(handler.on_irq(IrqId::new(1)), IrqResult::Handled);
        let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
        assert_eq!(popped.id, c.task);
        assert_eq!(popped.badge, 1 << 5, "бейдж привязки доехал до разбуженного");
    }

    /// 2026-12-11: линия, привязанная к IPC-каналу, кладёт в него
    /// сообщение `(irq, badge)`, будит нотификацию приёмника и после
    /// UNBIND молчит; отправительского права на канале не хватить нельзя.
    #[test]
    fn irq_bind_to_a_channel_delivers_messages_and_wakes_the_notify_handle() {
        use crate::dispatch::SyscallFlow;
        use crate::mock::frame;
        let c = crate::mock::setup_with(8);
        let irq_handle = seed_owned_irq(&c, IrqId::new(2));
        let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
        let s = new_handle(&c);
        ok(&c, abi::SYS_IPC_CHANNEL_NOTIFY, [chan, abi::CAP_KIND_OWNED, s, abi::CAP_KIND_OWNED, 0b10, 0]);
        assert_eq!(
            ok(&c, abi::SYS_SLEEP_WAIT, [s, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0]),
            0b10,
            "привязка нотификации будит сразу"
        );
        assert_eq!(
            ok(&c, abi::SYS_IRQ_BIND, [irq_handle, abi::CAP_KIND_OWNED, chan, abi::CAP_KIND_OWNED, 0x77, 0]),
            0
        );
        let handler = c.env.nt.irq_handler(&c.env.reg, c.env.me, &c.env.queue);
        assert_eq!(handler.on_irq(IrqId::new(2)), IrqResult::Handled);
        assert_eq!(
            ok(&c, abi::SYS_SLEEP_WAIT, [s, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0]),
            0b10,
            "срабатывание линии разбудило нотификацию канала"
        );
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(abi::SYS_IPC_TRY_RECV, [chan, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Returned);
        assert_eq!((f.result, f.aux), (2, 0x77), "значение — номер линии, бейдж — привязки");
        // После UNBIND линия не пишет в канал.
        ok(&c, abi::SYS_IRQ_UNBIND, [irq_handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(handler.on_irq(IrqId::new(2)), IrqResult::NotMine);
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_RECV, [chan, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::IPC_WOULD_BLOCK
        );
    }

    #[test]
    fn full_irq_channel_preserves_each_overflowing_line() {
        let c = setup_with(8);
        let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
        let kind = abi::CAP_KIND_OWNED;
        for line in [1, 2] {
            let irq = seed_owned_irq(&c, IrqId::new(line));
            ok(&c, abi::SYS_IRQ_BIND, [irq, kind, chan, kind, line as usize * 10, 0]);
        }
        for value in [30, 40] {
            ok(&c, abi::SYS_IPC_TRY_SEND, [chan, kind, value, 0, 0, 0]);
        }
        let handler = c.env.nt.irq_handler(&c.env.reg, c.env.me, &c.env.queue);
        for line in [1, 1, 2] {
            assert_eq!(handler.on_irq(IrqId::new(line)), IrqResult::Handled);
        }

        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        for expected in [(1, 10), (30, 0), (2, 20), (40, 0)] {
            let mut f = frame(abi::SYS_IPC_TRY_RECV, [chan, kind, 0, 0, 0, 0]);
            assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Returned);
            assert_eq!((f.result, f.aux), expected);
        }
        assert_eq!(err(&c, abi::SYS_IPC_TRY_RECV, [chan, kind, 0, 0, 0, 0]), code::IPC_WOULD_BLOCK);
    }

    #[test]
    fn failed_irq_bind_preserves_existing_target() {
        let c = setup_with(8);
        let irq = IrqId::new(1);
        let irq_handle = seed_owned_irq(&c, irq);
        let old = new_handle(&c);
        let new = new_handle(&c);
        let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
        let kind = abi::CAP_KIND_OWNED;
        ok(&c, abi::SYS_IRQ_BIND, [irq_handle, kind, old, kind, 0x10, 0]);
        for target in [new, chan] {
            assert_eq!(
                err(&c, abi::SYS_IRQ_BIND, [irq_handle, kind, target, kind, 0x20, abi::IRQ_MODE_SET]),
                code::UNAVAILABLE
            );
        }
        let handler = c.env.nt.irq_handler(&c.env.reg, c.env.me, &c.env.queue);
        assert_eq!(handler.on_irq(irq), IrqResult::Handled);
        assert_eq!(
            ok(&c, abi::SYS_SLEEP_WAIT, [old, kind, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0]),
            0x10
        );
    }

    /// Канал без права отправки (`READ` only) к линии не привязать.
    #[test]
    fn irq_bind_to_a_channel_needs_the_send_right() {
        use system_types::capability::Rights;
        let c = crate::mock::setup_with(8);
        let irq_handle = seed_owned_irq(&c, IrqId::new(1));
        let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
        let reader = ok(&c, abi::SYS_CAP_MINT, [chan, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0]);
        assert_eq!(
            err(&c, abi::SYS_IRQ_BIND, [irq_handle, abi::CAP_KIND_OWNED, reader, abi::CAP_KIND_REF, 1, 0]),
            code::CAP_RIGHTS_MISMATCH
        );
    }

    #[test]
    fn irq_bind_requires_write_right_on_irq_cap() {
        let c = setup();
        let h = new_handle(&c);
        let owned = seed_owned_irq(&c, IrqId::new(2));
        let r = ok(
            &c,
            abi::SYS_CAP_MINT,
            [owned, abi::CAP_KIND_OWNED, Rights::ACK.bits() as usize, 0, 0, 0],
        );
        assert_eq!(
            err(&c, abi::SYS_IRQ_BIND, [r, abi::CAP_KIND_REF, h, abi::CAP_KIND_OWNED, 0, 0]),
            code::CAP_RIGHTS_MISMATCH
        );
    }

    #[test]
    fn irq_bind_rejects_swapped_handles() {
        let c = setup();
        let h = new_handle(&c);
        let irq_handle = seed_owned_irq(&c, IrqId::new(3));
        assert_eq!(
            err(&c, abi::SYS_IRQ_BIND, [h, abi::CAP_KIND_OWNED, irq_handle, abi::CAP_KIND_OWNED, 0, 0]),
            code::BAD_CAP_TYPE,
            "хендл сна в слоте линии не должен приниматься"
        );
    }

    #[test]
    fn dispatch_routes_all_numbers_and_rejects_unknown() {
        let c = setup();
        let routed = [
            abi::SYS_CAP_MINT,
            abi::SYS_CAP_DESTROY,
            abi::SYS_CAP_DESTROY_OWNED,
            abi::SYS_CAP_RIGHTS,
            abi::SYS_SLEEP_HANDLE_CREATE,
            abi::SYS_SLEEP_WAIT,
            abi::SYS_SLEEP_WAKE,
            abi::SYS_IRQ_BIND,
            abi::SYS_MEM_ALLOC,
            abi::SYS_MEM_MAP,
            abi::SYS_MEM_UNMAP,
            abi::SYS_IPC_UPCALL_REGISTER,
            abi::SYS_IPC_WORKER_DONATE,
            abi::SYS_IPC_WORKER_RETURN,
            abi::SYS_LOG,
            abi::SYS_CAP_SAME,
            abi::SYS_RANDOM,
            abi::SYS_RANDOM_ADD,
            abi::SYS_MEM_ANON,
            abi::SYS_MEM_MOVE,
            abi::SYS_IPC_CHANNEL_NOTIFY,
            abi::SYS_MEM_MAP_RANGE,
            abi::SYS_MEM_SLICE_AT,
            abi::SYS_POOL_QUERY,
            abi::SYS_POOL_SPLIT,
            abi::SYS_CPU_STATS,
            abi::SYS_AS_CPU_TIME,
            abi::SYS_MEM_RESERVE,
            abi::SYS_MEM_UNRESERVE,
            abi::SYS_TIME_BOOT,
            abi::SYS_AS_SNAPSHOT,
            abi::SYS_AS_SNAPSHOT_RANGE,
            abi::SYS_IPC_CHANNEL_ORPHAN_CLOSE,
            abi::SYS_PANIC_WRITE,
        ];
        for n in routed {
            assert_ne!(
                decode_error(call(&c, n, [0; 6])),
                Some(code::BAD_SYSCALL),
                "номер {n} обязан маршрутизироваться в обработчик"
            );
        }
        // Шаг 24: 35 занят MEM_PROTECT (шов `VirtualMemory::protect`
        // появился), полоса 38..=54 — супервизия/инспектция, шаг 25
        // занял футекс/MSI (55..=59), лог, I/O-порты и поиск boot-капов
        // (60..=63), широкий доступ к портам (64, 65); 71 — CAP_SAME
        // (2026-12-07, тождество капов); 72/73 — RANDOM/RANDOM_ADD;
        // 74/75 — MEM_ANON/MEM_MOVE (2026-12-08, анонимная память);
        // 76 — IPC_CHANNEL_NOTIFY (2026-12-08, wait-any).
        // 79 — POOL_QUERY (2026-12-09); 80/81 — CPU_STATS/AS_CPU_TIME
        // (2026-12-10, учёт нагрузки); 88/89 — MEM_RESERVE/UNRESERVE
        // (2026-12-12, PLAN 5.4); 90 — TIME_BOOT (U4, эпоха запуска);
        // 93 — IPC_CHANNEL_ORPHAN_CLOSE (2026-12-18); 94 — PANIC_WRITE
        // (2026-12-23).
        for n in [0usize, 95, 96, usize::MAX] {
            assert_eq!(
                decode_error(call(&c, n, [0; 6])),
                Some(code::BAD_SYSCALL),
                "незанятый номер {n} обязан отклоняться"
            );
        }
    }

    /// `SYS_LOG`: строка едет четырьмя словами регистров (little-endian),
    /// NUL — конец; ответ — число принятых байт. Указатель юзера ядро не
    /// разыменовывает, поэтому вся строка обязана уместиться в словах.
    /// Сток в host-тестах не поставлен — строка уходит в никуда, и это
    /// отдельная проверка: лог не обязан иметь получателя, чтобы сисколл
    /// отвечал честно.
    #[test]
    fn log_takes_the_line_in_four_words_and_answers_the_count() {
        let c = setup();
        let word = |s: &[u8]| -> usize {
            let mut b = [0u8; 8];
            b[..s.len()].copy_from_slice(s);
            usize::from_le_bytes(b)
        };
        assert_eq!(ok(&c, abi::SYS_LOG, [word(b"hi"), 0, 0, 0, 0, 0]), 2);
        assert_eq!(ok(&c, abi::SYS_LOG, [0, 0, 0, 0, 0, 0]), 0, "пустая строка — не отказ");
        let full = usize::from_le_bytes([b'x'; 8]);
        assert_eq!(
            ok(&c, abi::SYS_LOG, [full, full, full, full, 0, 0]),
            32,
            "ровно 32 байта без NUL принимаются целиком"
        );
    }

    #[test]
    fn dispatch_writes_negative_error_into_frame() {
        let c = setup();
        let garbage = (OBJECT_TYPE_COUNT + 3) << 48;
        assert_eq!(
            call(&c, abi::SYS_CAP_DESTROY, [garbage, 0, 0, 0, 0, 0]),
            encode_error(code::BAD_CAP_HANDLE)
        );
        assert_eq!(
            call(&c, abi::SYS_SLEEP_WAIT, [0, abi::CAP_KIND_OWNED, 7, 0, 0, 0]),
            encode_error(code::UNSUPPORTED_DEADLINE)
        );
    }
}
