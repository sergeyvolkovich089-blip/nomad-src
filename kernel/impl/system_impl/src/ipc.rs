//! IPC-группа (шаг 15): проводка `ChannelKObj` ↔ транспорт nipc.
//!
//! Директива пользователя: «проводка ChannelKObj ↔ nipc в ядро, парковка
//! через wait-каналы планировщика». Транспорт — кольцо Вьюкова из крейта
//! `nipc` (`MpmcQueue`, шаг 13); спин-заглушки no_std-сборки nipc в ядро
//! НЕ едут — блокирующие send/recv паркуются через очереди нотификаций
//! планировщика (`NotificationTable`), как `SLEEP_WAIT`.
//!
//! # Модель
//!
//! * **Права**: WRITE — отправлять, READ — получать (attenuation mint'ом
//!   калирует роли; TRANSFER — делегация). Право проверяется резолвером
//!   капа наравне с прочими сисколлами.
//! * **Бейдж сообщения** — бейдж капа, которым отправили: владельческий
//!   несёт 0, REF-кап — бейдж чеканки. Получатель видит отправителя по
//!   метке, не по адресу (модель Zircon; параллель `Envelope` nipc).
//! * **Парковка** (park-retry): `IPC_SEND` при полном кольце паркует
//!   задачу на send-очереди канала, `IPC_RECV` при пустом — на
//!   recv-очереди. Пробуждение — сигнал той же очереди от чужой
//!   встречной операции: успешный pop будит одного отправителя,
//!   успешный push — одного получателя. Накопление бейдж-слва очереди
//!   закрывает гонку «сигнал до парковки»: слово ждёт в очереди,
//!   `wait` возвращает `Delivered` немедленно, и транспорт ретраится —
//!   потерянных пробуждений нет.
//! * **Restart**: блокирующий путь помечает задачу `restart_syscall`
//!   ДО парковки (флаг на записи задачи — пер-процессный, не глобальный
//!   слот, гонок между задачами нет); ядро-точка после пробуждения
//!   переисполняет ВЕСЬ сисколл с тем же кадром (см. dispatcher ядра).
//!   Преамбула диспетчера для такой задачи кадр не трогает — номер и
//!   аргументы обязаны пережить переисполнение.
//! * **Close** (graceful, как у nipc): новые отправки — `Closed`,
//!   получатели дочитывают остаток очереди, затем тоже `Closed`.
//!   Ревокация (`CAP_REVOKE` на капе канала) — close с дренажом
//!   очереди (сообщения уничтожаются) и drain-wake обеих сторон
//!   (см. `crate::cap::revoke_typed`).
//! * **Хендлы в сообщении** (шаг 24, Zircon/Mach): к слову прицепляется
//!   кап — ПЕРЕНОСОМ (`take_ref_raw`/`insert_ref_raw`: ссылка покидает
//!   таблицу отправителя, счётчик владельческой записи не меняется;
//!   источник-REF обязан нести `TRANSFER`) или КОПИЕЙ (новая ссылка,
//!   счётчик источника +1 в момент отправки; REF-источник обязан нести
//!   `MINT`). Ссылка «в полёте» обязана доехать до таблицы приёмника
//!   либо быть списанной декрементом источника (смерть канала с
//!   недоставленными сообщениями — `drain_in_flight`). Каждая попытка
//!   отправки атомарна внутри себя: неудачный push возвращает кап в
//!   таблицу отправителя — рестарт-протокол переисполняет сисколл
//!   идемпотентно.
//! * **PI клиент → сервер** (шаг 24): при доставке сообщения серверу —
//!   буст до приоритета лучшего из припаркованных отправителей канала
//!   (ждущие на send-очереди — это ждущие сервера клиенты); снятие —
//!   при следующей парковке приёмника (`park_on`) и явной сдаче кванта
//!   (`TASK_YIELD`): цикл «recv → обработка → reply → recv(парк)»
//!   наследует приоритет на обработку и возвращает базу на ожидании.
//!
//! # Порядок локов
//!
//! Ячейка процесса (резолв капа, не более одной) -> [ОТПУСТИТЬ] ->
//! лок слота канала (краткосрочный: атомики кольца + чтение qid'ов) ->
//! [ОТПУСТИТЬ] -> очереди нотификаций (`NotificationTable` берёт свои
//! локи сам; ready-очередь передаёт диспетчер, как для `SLEEP_WAKE`).
//! Канальный слот и ячейка процесса никогда не удерживаются вместе:
//! резолв возвращает числа, не заимствования (конвенция `crate::mem`).

use system_types::capability::{CapError, CapabilityReference, KernelObjectIndex, Rights};
use system_types::channel::{Message, PushOutcome};
use system_types::kobject::{ChannelKObj, SyncKObj, OBJECT_TYPE_COUNT};
use task_manager::notification::NotificationTable;
use system_types::task::{cap_handle_index, cap_handle_type, CapId, WaitQueueId};
use system_types::task_group::TG_QUOTA_CHANNELS;
use system_types::traits::arch::Arch;
use system_types::userptr::{UserSlice, Write as UserWrite};

use alloc::vec::Vec;

use task_manager::notification::WaitOutcome;
use task_manager::ReadyQueueOps;

use crate::abi::{self, CapKind};
use crate::dispatch::{HandlerOutcome, Syscall, SyscallCtx};
use crate::syserr::{IpcError, SysError};

/// Потолок ёмкости кольца (слоты выделяются при создании, 2^k слотов).
pub const MAX_CHANNEL_CAPACITY: usize = 1 << 12;

/// Слово-сигнал пробуждения встречной стороной: содержимое не важно
/// (рестарт-протокол перечитывает транспорт), важно само накопление.
const WAKE_WORD: usize = 1;

/// Откат изъятия капа при неудачной попытке отправки (шаг 24).
enum CapUndo {
    /// Перенос: вернуть ссылку в таблицу отправителя под тем же
    /// индексом (хендл остаётся жив — монотонный ID не переиздаётся).
    Moved {
        object_type: usize,
        index: usize,
        reference: CapabilityReference,
    },
    /// Копия: счётчик источника уже +1 — декремент (глобальный
    /// поиск записи-владельца по object id).
    Copied { object_type: usize, object_id: usize },
}

/// Разобранный хвост отправки: значение, бейдж канального капа,
/// кап-аргументы (шаг 24). Валидируется целиком до первой мутации.
struct SendPay {
    value: usize,
    badge: u64,
    cap_h: usize,
    cap_kind: Option<CapKind>,
    copy: bool,
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// `IPC_CHANNEL_CREATE(capacity) -> owned_handle`.
    ///
    /// Две wait-очереди нотификаций (отправители/получатели) выделяются
    /// ДО регистрации канала: при исчерпании таблицы отказ происходит
    /// до создания чего-либо. Отказ вставки капа откатывает и канал, и
    /// обе очереди.
    ///
    /// Шаг 22: канал заряжается группе ВЫЗЫВАЮЩЕГО (`TG_QUOTA_CHANNELS`)
    /// ДО wait-очередей (deny — без выделенных очередей). Возврат —
    /// только ревокация капа канала (снимает запись реестра);
    /// graceful-close запись не снимает, квота остаётся при ней.
    pub fn ipc_channel_create(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let capacity = args[0];
        if capacity < 2 || capacity > MAX_CHANNEL_CAPACITY {
            return Err(SysError::BadArgument);
        }
        self.group_charge_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1)?;
        let Some(send_q) = self.nt.alloc_queue() else {
            self.group_refund_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1);
            return Err(SysError::QueueExhausted);
        };
        let Some(recv_q) = self.nt.alloc_queue() else {
            // Первая очередь уже выдана — вернуть её (ждущих нет).
            let _ = self.nt.free_queue(send_q);
            self.group_refund_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1);
            return Err(SysError::QueueExhausted);
        };
        let object_id = match self.channels.register(capacity, send_q, recv_q) {
            Ok(oid) => oid,
            Err(e) => {
                let _ = self.nt.free_queue(send_q);
                let _ = self.nt.free_queue(recv_q);
                self.group_refund_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1);
                return Err(SysError::Channel(e));
            }
        };
        let inserted = self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<ChannelKObj>(system_types::capability::CapabilityData::new(object_id))
        });
        match inserted {
            Ok(Ok(id)) => Ok(id.handle()),
            // Откат: кап не встал — канал никто не видел: снять слот и
            // вернуть очереди (ждущих нет), квоту — группе.
            Ok(Err(e)) => {
                self.undo_channel(object_id, ctx);
                Err(SysError::Cap(e))
            }
            Err(e) => {
                self.undo_channel(object_id, ctx);
                Err(SysError::Process(e))
            }
        }
    }

    /// Откат только что созданного (никем не виденного) канала.
    fn undo_channel(&self, object_id: usize, ctx: &SyscallCtx<'a>) {
        if let Ok((send_q, recv_q)) = self.channels.release(object_id) {
            let _ = self.nt.free_queue(send_q);
            let _ = self.nt.free_queue(recv_q);
        }
        self.group_refund_of_proc(ctx.proc, TG_QUOTA_CHANNELS, 1);
    }

    /// `IPC_SEND(handle, kind, value, cap_h, cap_kind, flags)` —
    /// блокирующая отправка (шаг 24: к слову прицепляется кап).
    ///
    /// Флаги: `IPC_CAP_COPY` — копия ссылки (счётчик источника +1,
    /// REF-источник обязан нести MINT), иначе — перенос (REF-источник
    /// обязан нести TRANSFER; owned-капы не переносятся — mint'ните
    /// ссылку). Попытка атомарна: неудачный push (полное кольцо)
    /// возвращает кап в таблицу отправителя, рестарт-протокол
    /// переисполняет сисколл идемпотентно.
    ///
    /// LQ (шаг 25): путь данных — без лока слота (`push_guarded`).
    /// Гонка с ревокацией разрешается самогашением: своё сообщение
    /// возвращено (капы — откат undo) либо изъято teardown'ом (капы
    /// списаны им); «чужой» остаток изымается и списывается здесь —
    /// учёт ссылок ровно один раз.
    pub fn ipc_send(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<HandlerOutcome, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (object_id, badge) = self.resolve_channel_cap(ctx, args[0], kind, Rights::WRITE)?;
        let pay = self.send_payload(ctx, args, badge)?;
        loop {
            // Close-семантика: НОВЫЕ отправки запрещены до попытки push.
            let (closed, send_q) = self
                .channels
                .with_channel(object_id, |ch| (ch.is_closed(), ch.send_q))?;
            if closed {
                // Кап мог быть изъят прошлой итерацией? Нет: неудачная
                // попытка ниже всегда возвращает его в таблицу.
                return Err(SysError::Ipc(IpcError::Closed));
            }
            let (msg, undo) = self.take_send_cap(ctx, &pay)?;
            let (out, recv_q) = match self.channels
                .with_channel(object_id, |ch| (ch.push_guarded(msg), ch.recv_q))
            {
                Ok(value) => value,
                Err(e) => {
                    self.undo_send_cap(ctx, undo)?;
                    return Err(SysError::Channel(e));
                }
            };
            match out {
                PushOutcome::Pushed => {
                    self.finish_send_cap(ctx, undo);
                    self.wake_one(recv_q, ctx, queue);
                    self.notify_receiver(object_id, ctx, queue);
                    return Ok(HandlerOutcome::Value(0));
                }
                PushOutcome::Full => {
                    // Полно: кап — назад в таблицу (идемпотентность
                    // рестарта), затем парковка (closed проверен выше).
                    self.undo_send_cap(ctx, undo)?;
                    if self.park_on(ctx, send_q)? {
                        continue; // накопленный сигнал — немедленный ретрай
                    }
                    return Ok(HandlerOutcome::Blocked);
                }
                PushOutcome::Refused => {
                    self.undo_send_cap(ctx, undo)?;
                    return Err(SysError::Ipc(IpcError::Closed));
                }
                PushOutcome::Revoked {
                    own_returned,
                    residue,
                } => {
                    // Гонка проиграна ревокации: своё (если вернулось) —
                    // откат; иначе капы уже списаны teardown'ом. Чужой
                    // остаток — декремент здесь (учёт один раз).
                    if own_returned {
                        self.undo_send_cap(ctx, undo)?;
                    } else {
                        self.finish_send_cap(ctx, undo);
                    }
                    self.decrement_message_caps(&residue);
                    return Err(SysError::Ipc(IpcError::Closed));
                }
            }
        }
    }

    /// `IPC_TRY_SEND(handle, kind, value, cap_h, cap_kind, flags)` —
    /// неблокирующая отправка (семантика капов — как у IPC_SEND).
    pub fn ipc_try_send(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (object_id, badge) = self.resolve_channel_cap(ctx, args[0], kind, Rights::WRITE)?;
        let pay = self.send_payload(ctx, args, badge)?;
        // Close-семантика: НОВЫЕ отправки запрещены сразу — до попытки
        // push (у полного кольца и закрытого — один ответ: Closed).
        let closed = self
            .channels
            .with_channel(object_id, |ch| ch.is_closed())?;
        if closed {
            return Err(SysError::Ipc(IpcError::Closed));
        }
        let (msg, undo) = self.take_send_cap(ctx, &pay)?;
        let (out, recv_q) = match self.channels
            .with_channel(object_id, |ch| (ch.push_guarded(msg), ch.recv_q))
        {
            Ok(value) => value,
            Err(e) => {
                self.undo_send_cap(ctx, undo)?;
                return Err(SysError::Channel(e));
            }
        };
        match out {
            PushOutcome::Pushed => {
                self.finish_send_cap(ctx, undo);
                self.wake_one(recv_q, ctx, queue);
                self.notify_receiver(object_id, ctx, queue);
                Ok(0)
            }
            PushOutcome::Full => {
                self.undo_send_cap(ctx, undo)?;
                Err(SysError::Ipc(IpcError::WouldBlock))
            }
            PushOutcome::Refused => {
                self.undo_send_cap(ctx, undo)?;
                Err(SysError::Ipc(IpcError::Closed))
            }
            PushOutcome::Revoked {
                own_returned,
                residue,
            } => {
                if own_returned {
                    self.undo_send_cap(ctx, undo)?;
                } else {
                    self.finish_send_cap(ctx, undo);
                }
                self.decrement_message_caps(&residue);
                Err(SysError::Ipc(IpcError::Closed))
            }
        }
    }

    /// `IPC_RECV(handle, kind, cap_buf, cap_buf_len) -> (rax=value,
    /// rdx=badge)` — блокирующий приём; после close остаток дочитывается,
    /// затем `Closed`.
    ///
    /// Шаг 24: капы сообщения возвращаются в user-буфер
    /// (u64-слова: [0] — число, [1..=n] — новые хендлы приёмника).
    pub fn ipc_recv(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<HandlerOutcome, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (object_id, _) = self.resolve_channel_cap(ctx, args[0], kind, Rights::READ)?;
        let (cap_buf, cap_buf_len) = (args[2], args[3]);
        loop {
            let ((msg, closed), send_q, recv_q) = self
                .channels
                .with_channel(object_id, |ch| (ch.pop_or_closed(), ch.send_q, ch.recv_q))?;
            if let Some(msg) = msg {
                // Доставка ПЕРВОЙ (шаг 24): PI-буст читает припаркованных
                // отправителей — их будит шаг ниже, иначе очередь пуста.
                // Кольцо убыло — разбудим одного ждущего отправителя.
                let out = self.deliver_recv(ctx, object_id, msg, cap_buf, cap_buf_len);
                self.wake_one(send_q, ctx, queue);
                return out;
            }
            if closed {
                return Err(SysError::Ipc(IpcError::Closed));
            }
            if self.park_on(ctx, recv_q)? {
                continue;
            }
            return Ok(HandlerOutcome::Blocked);
        }
    }

    /// `IPC_TRY_RECV(handle, kind, cap_buf, cap_buf_len) ->
    /// (rax=value, rdx=badge)` (буфер капов — как у IPC_RECV).
    pub fn ipc_try_recv(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<HandlerOutcome, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (object_id, _) = self.resolve_channel_cap(ctx, args[0], kind, Rights::READ)?;
        let (cap_buf, cap_buf_len) = (args[2], args[3]);
        let ((msg, closed), send_q) = self
            .channels
            .with_channel(object_id, |ch| (ch.pop_or_closed(), ch.send_q))?;
        match msg {
            Some(m) => {
                // Доставка первой (PI читает ждущих отправителей), затем
                // пробуждение отправителя (см. ipc_recv).
                let out = self.deliver_recv(ctx, object_id, m, cap_buf, cap_buf_len);
                self.wake_one(send_q, ctx, queue);
                out
            }
            None => {
                Err(if closed {
                    SysError::Ipc(IpcError::Closed)
                } else {
                    SysError::Ipc(IpcError::WouldBlock)
                })
            }
        }
    }

    // ---------- Шаг 24: кап-в-сообщении ----------

    /// Валидация хвостовых аргументов отправки (до любых мутаций).
    fn send_payload(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        badge: u64,
    ) -> Result<SendPay, SysError> {
        let _ = ctx;
        let flags = args[5];
        if flags & !abi::IPC_CAP_COPY != 0 {
            return Err(SysError::BadArgument);
        }
        let cap_h = args[3];
        let cap_kind = if cap_h == 0 {
            None
        } else {
            Some(CapKind::from_arg(args[4]).ok_or(SysError::BadArgument)?)
        };
        if let Some(CapKind::Owned) = cap_kind
            && flags & abi::IPC_CAP_COPY == 0
        {
            // Перенос работает только со ссылками (TRANSFER — право
            // ссылки); владение между таблицами не переезжает —
            // отчеканьте REF с TRANSFER и переносите его.
            return Err(SysError::Cap(CapError::RightsMismatch));
        }
        Ok(SendPay {
            value: args[2],
            badge,
            cap_h,
            cap_kind,
            copy: flags & abi::IPC_CAP_COPY != 0,
        })
    }

    /// Изъятие капа для ОДНОЙ попытки отправки: сообщение (со всеми
    /// капами) + описание изъятия для отката. Права/бейдж копии — как у
    /// капа-источника; переносимая ссылка едет как есть.
    fn take_send_cap(
        &self,
        ctx: &SyscallCtx<'a>,
        pay: &SendPay,
    ) -> Result<(Message, Option<CapUndo>), SysError> {
        let mut msg = Message::plain(pay.value, pay.badge);
        if pay.cap_h == 0 {
            return Ok((msg, None));
        }
        let kind = pay.cap_kind.expect("send_payload уже проверил");
        let object_type = cap_handle_type(pay.cap_h);
        if object_type >= OBJECT_TYPE_COUNT {
            return Err(SysError::BadCapHandle(pay.cap_h));
        }
        let index = cap_handle_index(pay.cap_h);
        let reference = if pay.copy {
            // Копия: НОВАЯ ссылка, счётчик источника +1. Источник —
            // owned (полный набор прав типа, бейджа нет) или ref (права/
            // бейдж ссылки; обязан нести MINT — attenuation).
            let _ = kind; // род уже сверен send_payload'ом
            let (reference, local) = self
                .procs
                .with_process_ref(ctx.proc, |p| {
                    p.copy_cap_raw(object_type, index, kind == CapKind::Owned)
                })
                .map_err(SysError::Process)?
                .ok_or(SysError::Cap(CapError::NotFound))?;
            if !local
                && !self
                    .procs
                    .increment_source_raw(object_type, reference.object_id(), ctx.proc)
            {
                return Err(SysError::Cap(CapError::NotFound));
            }
            reference
        } else {
            // Перенос: ссылка покидает таблицу отправителя, счётчик
            // владельческой записи не меняется; обязан нести TRANSFER.
            self.procs
                .with_process(ctx.proc, |p| {
                    let (rights, _, _) = p.ref_cap_raw(object_type, index).ok_or(CapError::NotFound)?;
                    if !rights.contains(Rights::TRANSFER) {
                        return Err(CapError::RightsMismatch);
                    }
                    p.take_ref_pending_raw(object_type, index).ok_or(CapError::NotFound)
                })
                .map_err(SysError::Process)?
                .map_err(SysError::Cap)?
        };
        // Слот сообщения: заняты все (отправитель просит больше
        // IPC_MAX_MSG_CAPS в одном слове) — откат изъятия и отказ.
        let undo = if pay.copy {
            CapUndo::Copied {
                object_type,
                object_id: reference.object_id(),
            }
        } else {
            CapUndo::Moved {
                object_type,
                index,
                reference,
            }
        };
        match msg.push_cap(object_type, reference) {
            Ok(()) => Ok((msg, Some(undo))),
            Err(_) => {
                self.undo_send_cap(ctx, Some(undo))?;
                Err(SysError::BadArgument)
            }
        }
    }

    /// Commit the temporary move without touching the object's refcount.
    fn finish_send_cap(&self, ctx: &SyscallCtx<'a>, undo: Option<CapUndo>) {
        if let Some(CapUndo::Moved { object_type, index, .. }) = undo {
            let _ = self.procs.with_process(ctx.proc, |p| p.finish_ref_pending_raw(object_type, index));
        }
    }

    /// Откат изъятия капа (неудачный push): перенос — вернуть в таблицу
    /// под тем же индексом, копия — декремент источника.
    fn undo_send_cap(&self, ctx: &SyscallCtx<'a>, undo: Option<CapUndo>) -> Result<(), SysError> {
        match undo {
            None => {}
            Some(CapUndo::Moved {
                object_type,
                index,
                reference,
            }) => {
                let back = self.readmit_ref(object_type, reference.object_id(), || {
                    self.procs
                        .with_process(ctx.proc, |p| p.restore_ref_raw(object_type, index, reference))
                });
                match back {
                    Some(restored) => restored.map_err(SysError::Process)??,
                    // Revoked meanwhile: the sender's handle dies too.
                    None => {
                        let _ = self
                            .procs
                            .with_process(ctx.proc, |p| p.finish_ref_pending_raw(object_type, index));
                    }
                }
            }
            Some(CapUndo::Copied { object_type, object_id }) => {
                self.procs.decrement_source_raw(object_type, object_id);
            }
        }
        Ok(())
    }

    /// Доставка принятого сообщения (шаг 24): PI-буст серверу, хендлы
    /// капов — в таблицу refs приёмника и user-буфер
    /// ([число; хендлы...]). Отказ (нет буфера/мало, квота, копия) —
    /// сообщение целиком возвращается в кольцо (капы и слово не
    /// теряются).
    fn deliver_recv(
        &self,
        ctx: &SyscallCtx<'a>,
        object_id: usize,
        mut msg: Message,
        cap_buf: usize,
        cap_buf_len: usize,
    ) -> Result<HandlerOutcome, SysError> {
        // PI клиент → сервер: припаркованные отправители ждут НАС —
        // наследуем лучший их приоритет до следующей парковки.
        self.inherit_sender_prio(object_id, ctx);
        // Запись-владелец погашена (CAP_REVOKE или смерть): ссылка в полёте
        // умирает вместе с ней и не доезжает до приёмника. Декремента нет —
        // счётчик умер вместе с записью. Обход ДО лока ячейки приёмника:
        // проверка живучести берёт ячейки процессов по одной.
        for slot in msg.caps.iter_mut() {
            if let Some((object_type, reference)) = slot
                && !self.procs.owned_record_alive(*object_type, reference.object_id())
            {
                *slot = None;
            }
        }
        let n = msg.cap_count();
        if n == 0 {
            return Ok(HandlerOutcome::ValueWithAux(msg.value, msg.badge));
        }
        if cap_buf == 0 {
            // Старый протокол приёма без буфера хендлов: сообщение
            // возвращается в кольцо (не вынимается), приёмник повторяет
            // с буфером.
            return self.push_back_msg(ctx, object_id, &mut msg, IpcError::HasCaps);
        }
        if cap_buf_len < n + 1 {
            return self.push_back_msg(ctx, object_id, &mut msg, IpcError::CapOverflow);
        }
        let usercopy = self.usercopy.ok_or(SysError::Unavailable)?;
        // PLAN 5.4: буфер в резерве — закоммитить ДО лока ячейки.
        self.commit_user(ctx.proc, cap_buf, (n + 1) * 8, true);
        let delivered = self.insert_msg_caps(ctx, &mut msg, cap_buf, usercopy);
        match delivered {
            Ok(()) => Ok(HandlerOutcome::ValueWithAux(msg.value, msg.badge)),
            Err(_e) => self.push_back_msg(ctx, object_id, &mut msg, IpcError::CapOverflow),
        }
    }

    /// The message's references into the receiver's table, their count and
    /// handles into its buffer. An error puts the ones already inserted
    /// back into the message.
    fn insert_msg_caps(
        &self,
        ctx: &SyscallCtx<'a>,
        msg: &mut Message,
        cap_buf: usize,
        usercopy: &dyn system_types::traits::usercopy::UserCopy,
    ) -> Result<(), SysError> {
        let mut taken: Vec<(usize, usize)> = Vec::with_capacity(msg.cap_count());
        let mut result = Ok(());
        for slot in msg.caps.iter_mut() {
            let Some((object_type, reference)) = *slot else { continue };
            let inserted = self.readmit_ref(object_type, reference.object_id(), || {
                self.procs.with_process(ctx.proc, |p| p.insert_ref_raw(object_type, reference))
            });
            match inserted {
                // Revoked on the way: it does not arrive.
                None => *slot = None,
                Some(Ok(Ok(index))) => {
                    *slot = None;
                    taken.push((object_type, index));
                }
                // The table's quota is used up.
                Some(Ok(Err(e))) => {
                    result = Err(SysError::Cap(e));
                    break;
                }
                Some(Err(e)) => {
                    result = Err(SysError::Process(e));
                    break;
                }
            }
        }
        let result = result.and_then(|()| {
            let len = (taken.len() + 1) * 8;
            let mut bytes = Vec::with_capacity(len);
            bytes.extend_from_slice(&(taken.len() as u64).to_le_bytes());
            for &(object_type, index) in &taken {
                let handle = system_types::capability::encode_object_id(object_type, index);
                bytes.extend_from_slice(&(handle as u64).to_le_bytes());
            }
            self.procs.with_process(ctx.proc, |p| {
                UserSlice::<UserWrite>::validate(p.vm(), cap_buf, len)?.copy_out(usercopy, &bytes)
            })?
            .map_err(SysError::Map)
        });
        if result.is_err() {
            for (object_type, index) in taken {
                if let Ok(Some(reference)) =
                    self.procs.with_process(ctx.proc, |p| p.take_ref_raw(object_type, index))
                {
                    let _ = msg.push_cap(object_type, reference);
                }
            }
        }
        result
    }

    /// Вернуть вынутое сообщение в кольцо (отказ приёмника: нет буфера /
    /// мала ёмкость / квота / копия). Кольцо переполнилось в окне отката
    /// (чужой отправитель занял слот) — сообщение теряется, капы
    /// списываются декрементом источника (документированный угловой
    /// случай: окно в несколько инструкций требует встречной отправки).
    fn push_back_msg(
        &self,
        ctx: &SyscallCtx<'a>,
        object_id: usize,
        msg: &mut Message,
        err: IpcError,
    ) -> Result<HandlerOutcome, SysError> {
        let _ = ctx;
        let decrement = |msg: &mut Message| {
            for slot in msg.caps.iter_mut() {
                if let Some((object_type, reference)) = slot.take() {
                    self.procs.decrement_source_raw(object_type, reference.object_id());
                }
            }
        };
        // push_back_guarded, не try_push: возврат в кольцо гонится с
        // ревокацией (дренаж мог уже пройти) — учёт капов как у отправки.
        match self.channels.with_channel(object_id, |ch| ch.push_back_guarded(*msg)) {
            Ok(PushOutcome::Pushed) => Err(SysError::Ipc(err)),
            Ok(PushOutcome::Revoked { own_returned, mut residue }) => {
                if own_returned {
                    decrement(msg);
                }
                for m in &mut residue {
                    decrement(m);
                }
                Err(SysError::Ipc(err))
            }
            // Кольцо полно / канал закрыт до попытки: сообщение не в
            // кольце, дренаж его не видел — капы списать здесь.
            Ok(_) => {
                decrement(msg);
                Err(SysError::Ipc(err))
            }
            // Канал уже снят: сообщение вынуто нами до дренажа — списать.
            Err(e) => {
                decrement(msg);
                Err(SysError::Channel(e))
            }
        }
    }

    /// PI приёма (шаг 24): буст приёмника до приоритета лучшего из
    /// припаркованных отправителей канала (строго лучше — меньше).
    fn inherit_sender_prio(&self, object_id: usize, ctx: &SyscallCtx<'a>) {
        let Ok(send_q) = self.channels.with_channel(object_id, |ch| ch.send_q) else {
            return;
        };
        let Some(best) = self.nt.best_waiter_prio(send_q) else {
            return;
        };
        if self.reg.shadow(ctx.task).is_some_and(|s| best < s.prio) {
            let _ = self.nt.boost(self.reg, ctx.task, best);
        }
    }

    /// `IPC_CHANNEL_CLOSE(handle, kind)` — graceful-close (право READ:
    /// закрывает приёмная сторона). WRITE-кап есть у каждого клиента
    /// общего канала — с ним любой клиент остановил бы сервер.
    ///
    /// Будит всех ждущих обеих сторон drain-wake'ом: `signal` будит
    /// ровно одного, повторяем, пока будит. Каждый проснувшийся
    /// рестартует свой сисколл и получает `Closed` (отправка) либо
    /// остаток/`Closed` (приём).
    pub fn ipc_channel_close(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_channel_cap(ctx, args[0], kind, Rights::READ)?.0;
        let _woken = self.close_channel(object_id, ctx, queue)?;
        Ok(0)
    }

    /// `IPC_CHANNEL_ORPHAN_CLOSE(handle, kind)` — включить закрытие канала
    /// при уходе последней ссылки (см. `abi`). Только кап владения:
    /// решает тот, чей канал.
    pub fn ipc_channel_orphan_close(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        if !matches!(kind, CapKind::Owned) {
            return Err(SysError::BadArgument);
        }
        let object_id = self.resolve_channel_cap(ctx, args[0], kind, Rights::READ)?.0;
        self.channels.with_channel(object_id, |ch| ch.arm_orphan_close())?;
        Ok(0)
    }

    /// Общий close + drain-wake (используется и ревокацией капов).
    /// Возврат — число разбуженных задач (диагностика).
    pub(crate) fn close_channel(
        &self,
        object_id: usize,
        ctx: &SyscallCtx<'a>,
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let (send_q, recv_q) = self
            .channels
            .with_channel(object_id, |ch| (ch.send_q, ch.recv_q))?;
        self.channels.with_channel(object_id, |ch| ch.close())?;
        self.notify_receiver(object_id, ctx, queue);
        let mut woken = 0;
        for qid in [send_q, recv_q] {
            loop {
                match self.nt.signal(self.reg, qid, WAKE_WORD, ctx.cpu, queue) {
                    Ok(r) if r.woken.is_some() => woken += 1,
                    Ok(_) => break,
                    Err(_) => break,
                }
            }
        }
        Ok(woken)
    }

    /// `IPC_CHANNEL_NOTIFY(ch, ch_kind, sync, sync_kind, badge)` —
    /// привязать хендл сна к приёму канала (см. `abi`). Оба капа —
    /// вызывающего, резолв под одним локом ячейки (как `IRQ_BIND`).
    pub fn ipc_channel_notify(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let ch_kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_channel_cap(ctx, args[0], ch_kind, Rights::READ)?.0;
        if args[2] == crate::abi::IPC_NOTIFY_NONE {
            self.channels.with_channel(object_id, |ch| ch.set_notify(None))?;
            return Ok(0);
        }
        let sync_kind = CapKind::from_arg(args[3]).ok_or(SysError::BadArgument)?;
        let sync_object =
            self.resolve_cap_object::<SyncKObj>(ctx, args[2], sync_kind, Rights::WAIT)?;
        let qid = NotificationTable::<A>::qid_from_sync_cap(sync_object)
            .ok_or(SysError::BadCapHandle(args[2]))?;
        let badge = args[4];
        if badge == 0 {
            // Нулевое слово не накапливается в очереди — пробуждение
            // потерялось бы.
            return Err(SysError::BadArgument);
        }
        self.channels
            .with_channel(object_id, |ch| ch.set_notify(Some((qid, badge))))?;
        // Сообщения могли прийти до привязки: одно пробуждение сразу
        // (лишнее безвредно — ждущий дочитывает каналы `IPC_TRY_RECV`).
        self.notify_receiver(object_id, ctx, queue);
        Ok(0)
    }

    /// Разбудить хендл нотификации приёмника канала (если привязан).
    pub(crate) fn notify_receiver(
        &self,
        object_id: usize,
        ctx: &SyscallCtx<'a>,
        queue: &mut impl ReadyQueueOps,
    ) {
        if let Ok(Some((qid, badge))) =
            self.channels.with_channel(object_id, |ch| ch.notify_target())
        {
            let _ = self.nt.signal(self.reg, qid, badge, ctx.cpu, queue);
        }
    }

    /// Разбудить одного ждущего на очереди канала (сигнал накапливается
    /// при отсутствии ждущих — потерянных пробуждений нет).
    fn wake_one(
        &self,
        qid: WaitQueueId,
        ctx: &SyscallCtx<'a>,
        queue: &mut impl ReadyQueueOps,
    ) {
        let _ = self.nt.signal(self.reg, qid, WAKE_WORD, ctx.cpu, queue);
    }

    /// Декремент источников капов сообщений, изъятых самогашением
    /// отправителя (LQ, шаг 25: гонка с ревокацией). Учёт ссылок —
    /// ровно один раз: здесь, либо teardown'ом ревокации, либо откатом
    /// undo отправителя; «просто выбросить» ссылку в полёте нельзя
    /// (счётчик источника запаялся бы навсегда).
    fn decrement_message_caps(&self, msgs: &[Message]) {
        for msg in msgs {
            for slot in msg.caps {
                if let Some((object_type, reference)) = slot {
                    self.procs.decrement_source_raw(object_type, reference.object_id());
                }
            }
        }
    }

    /// Park-retry шаг. Возврат `true` — «слово уже накопилось» (немедленный
    /// ретрай), `false` — задача припаркована; рестарт произойдёт после
    /// чужого пробуждения.
    fn park_on(&self, ctx: &SyscallCtx<'a>, qid: WaitQueueId) -> Result<bool, SysError> {
        // Шаг 24 (PI клиент → сервер): буст приёма живёт до следующей
        // блокировки приёмника — цикл «recv → обработка → reply →
        // recv(парк)» наследует приоритет на обработку и возвращает
        // базу на ожидании.
        let _ = self.nt.unboost(self.reg, ctx.task);
        // Пометка рестарта ДО nt.wait: задача может быть разбужена чужим
        // сигналом сразу после парковки — флаг обязан уже стоять, иначе
        // преамбула диспетчера успеет затереть кадр бейджем (И4).
        self.reg
            .with_task_mut(ctx.cpu, ctx.task, |rec| {
                rec.task.restart_syscall = true;
            })
            .map_err(SysError::Registry)?;
        match self.nt.wait_interruptible_ipc(self.reg, qid, ctx.cpu, ctx.task) {
            Ok(WaitOutcome::Delivered(_word)) => {
                // Накопленный сигнал: ретрай сейчас, рестарта не будет.
                self.clear_restart(ctx);
                Ok(true)
            }
            // TASK_INTERRUPT: данные уже проверены вызывающим (pop шёл
            // первым) — ожидание обрывается кодом EINTR, рестарта нет.
            Ok(WaitOutcome::Interrupted) => {
                self.clear_restart(ctx);
                Err(SysError::Ipc(IpcError::Interrupted))
            }
            Ok(WaitOutcome::Parked) => Ok(false),
            // Очередь освобождена между чтением qid и парковкой: канал
            // разобран (правка 2026-12-08 — очереди переиспользуются).
            Err(task_manager::notification::NotifyError::NoQueue(_)) => {
                self.clear_restart(ctx);
                Err(SysError::Ipc(IpcError::Closed))
            }
            Err(e) => {
                self.clear_restart(ctx);
                Err(SysError::Notify(e))
            }
        }
    }

    fn clear_restart(&self, ctx: &SyscallCtx<'a>) {
        // Ошибка реестра для живой задачи сисколла невозможна; молчим
        // (висящий флаг безвреден: следующий parked-сисколл выставит
        // его заново, а не-restark задача кадр не перечитывает).
        let _ = self
            .reg
            .with_task_mut(ctx.cpu, ctx.task, |rec| {
                rec.task.restart_syscall = false;
            });
    }

    /// Резолв капа канала: (object id, бейдж капа). Бейдж едет с
    /// сообщением (Zircon-модель: владельческий — 0, REF — чеканка).
    /// Канал под привязку IRQ_BIND (право отправки `WRITE`): живой `Arc`,
    /// который привязка будет держать.
    pub(crate) fn resolve_channel_for_irq(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
    ) -> Result<alloc::sync::Arc<system_types::channel::KernelChannel>, SysError> {
        let (object_id, _) = self.resolve_channel_cap(ctx, handle, kind, Rights::WRITE)?;
        Ok(self.channels.get(object_id)?)
    }

    fn resolve_channel_cap(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
        need: Rights,
    ) -> Result<(usize, u64), SysError> {
        if cap_handle_type(handle) != ChannelKObj::OBJID {
            return Err(SysError::BadCapType {
                got: cap_handle_type(handle),
                want: ChannelKObj::OBJID,
            });
        }
        let id = CapId::<ChannelKObj>::new(cap_handle_index(handle));
        let found = self
            .procs
            .with_process_ref(ctx.proc, |p| match kind {
                CapKind::Owned => {
                    p.owned_cap(id).map(|d| (d.object_id(), Rights::all(), 0u64))
                }
                CapKind::Ref => p.ref_cap(id).map(|r| {
                    (r.object_id(), r.rights(), r.badge().unwrap_or(0) as u64)
                }),
            })
            .map_err(SysError::Process)?;
        let Some((object_id, have, badge)) = found else {
            return Err(SysError::Cap(CapError::NotFound));
        };
        if !have.contains(need) {
            return Err(SysError::Cap(CapError::RightsMismatch));
        }
        Ok((object_id, badge))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi;
    use crate::dispatch::SyscallFlow;
    use crate::mock::{err, frame, ok, setup, Ctx};
    use crate::syserr::{code, decode_error};
    use system_types::capability::TypeRights as _;
    use system_types::task::Process;

    const VAL: usize = 0xABCD_1234;

    /// Хендл канала, созданный сисколлом.
    fn channel(c: &Ctx, capacity: usize) -> usize {
        ok(c, abi::SYS_IPC_CHANNEL_CREATE, [capacity, 0, 0, 0, 0, 0])
    }

    /// Отправить в канал от имени вызывающего (успех обязателен).
    fn send(c: &Ctx, handle: usize, value: usize) {
        assert_eq!(
            ok(c, abi::SYS_IPC_TRY_SEND, [handle, abi::CAP_KIND_OWNED, value, 0, 0, 0]),
            0
        );
    }

    /// Правка 2026-12-08: `IPC_CHANNEL_NOTIFY` — доставка и close будят
    /// привязанный хендл сна бейджем (wait-any по многим каналам),
    /// снятие привязки глушит, только приёмник (READ) вправе привязать.
    #[test]
    fn channel_notify_wakes_sleep_handle_on_send_and_close() {
        use system_types::capability::Rights;
        let c = crate::mock::setup_with(8);
        let wait = |c: &Ctx, s: usize| {
            ok(c, abi::SYS_SLEEP_WAIT, [s, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0])
        };
        let s = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
        let a = channel(&c, 4);
        let b = channel(&c, 4);
        for (h, bit) in [(a, 0b10), (b, 0b100)] {
            ok(&c, abi::SYS_IPC_CHANNEL_NOTIFY, [h, abi::CAP_KIND_OWNED, s, abi::CAP_KIND_OWNED, bit, 0]);
        }
        assert_eq!(wait(&c, s), 0b110, "привязка будит сразу (сообщения до неё не теряются)");
        send(&c, a, 1);
        send(&c, b, 2);
        assert_eq!(wait(&c, s), 0b110, "две доставки — два бита в одном пробуждении");
        ok(&c, abi::SYS_IPC_CHANNEL_CLOSE, [a, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(wait(&c, s), 0b10, "close будит приёмника");
        ok(&c, abi::SYS_IPC_CHANNEL_NOTIFY, [b, abi::CAP_KIND_OWNED, abi::IPC_NOTIFY_NONE, 0, 0, 0]);
        send(&c, b, 3);
        ok(&c, abi::SYS_SLEEP_WAKE, [s, abi::CAP_KIND_OWNED, 1, 0, 0, 0]);
        assert_eq!(wait(&c, s), 1, "снятая привязка не будит");
        // Отправитель (без READ) привязать не может; нулевой бейдж — отказ.
        let writer = ok(
            &c,
            abi::SYS_CAP_MINT,
            [b, abi::CAP_KIND_OWNED, Rights::WRITE.bits() as usize, 0, 0, 0],
        );
        assert_eq!(
            err(&c, abi::SYS_IPC_CHANNEL_NOTIFY, [writer, abi::CAP_KIND_REF, s, abi::CAP_KIND_OWNED, 1, 0]),
            code::CAP_RIGHTS_MISMATCH
        );
        assert_eq!(
            err(&c, abi::SYS_IPC_CHANNEL_NOTIFY, [b, abi::CAP_KIND_OWNED, s, abi::CAP_KIND_OWNED, 0, 0]),
            code::BAD_ARGUMENT
        );
    }

    #[test]
    fn channel_create_returns_owned_cap() {
        let c = setup();
        let h = channel(&c, 4);
        assert_eq!(
            cap_handle_type(h),
            system_types::kobject::ChannelKObj::OBJID
        );
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            system_types::kobject::ChannelKObj::RIGHTS.bits() as usize,
            "владельческий кап несёт права типа (READ|WRITE|TRANSFER)"
        );
    }

    #[test]
    fn channel_create_validates_capacity() {
        let c = setup();
        for bad in [0usize, 1, MAX_CHANNEL_CAPACITY + 1] {
            assert_eq!(
                err(&c, abi::SYS_IPC_CHANNEL_CREATE, [bad, 0, 0, 0, 0, 0]),
                code::BAD_ARGUMENT,
                "ёмкость {bad} обязана отклоняться"
            );
        }
    }

    /// Wherever the creation stops, both queues, the slot and the quota
    /// come back: the next channel fits after any number of refusals.
    #[test]
    fn a_refused_channel_leaves_nothing_behind() {
        let c = crate::mock::setup_with(5);
        let create = [4, 0, 0, 0, 0, 0];
        let used = |c: &Ctx| c.env.groups.record_of(c.env.root_group).unwrap().usage[TG_QUOTA_CHANNELS];
        channel(&c, 4);
        for _ in 0..20 {
            c.env.procs.with_process(c.pid, |p| p.set_cap_quota(0)).unwrap();
            assert_eq!(err(&c, abi::SYS_IPC_CHANNEL_CREATE, create), code::CAP_LIMIT);
            assert_eq!(used(&c), 1);
        }
        c.env.procs.with_process(c.pid, |p| p.set_cap_quota(256)).unwrap();
        channel(&c, 4);
        // One queue is left, a channel needs two.
        for _ in 0..20 {
            assert_eq!(err(&c, abi::SYS_IPC_CHANNEL_CREATE, create), code::QUEUE_EXHAUSTED);
            assert_eq!(used(&c), 2);
        }
        ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    }

    /// `IPC_CHANNEL_ORPHAN_CLOSE`: уход последней ссылки закрывает
    /// канал; остаток дочитывается, затем `Closed`.
    #[test]
    fn orphan_close_closes_when_the_last_reference_goes() {
        let c = setup();
        let h = channel(&c, 4);
        assert_eq!(ok(&c, abi::SYS_IPC_CHANNEL_ORPHAN_CLOSE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
        let w = system_types::capability::Rights::WRITE.bits() as usize;
        let a = ok(&c, abi::SYS_CAP_MINT, [h, abi::CAP_KIND_OWNED, w, 1, 0, 0]);
        let b = ok(&c, abi::SYS_CAP_MINT, [h, abi::CAP_KIND_OWNED, w, 2, 0, 0]);
        ok(&c, abi::SYS_IPC_TRY_SEND, [a, abi::CAP_KIND_REF, VAL, 0, 0, 0]);
        ok(&c, abi::SYS_CAP_DESTROY, [a, 0, 0, 0, 0, 0]);
        ok(&c, abi::SYS_IPC_TRY_SEND, [b, abi::CAP_KIND_REF, VAL + 1, 0, 0, 0]);
        // Последняя ссылка: канал закрыт.
        ok(&c, abi::SYS_CAP_DESTROY, [b, 0, 0, 0, 0, 0]);
        assert_eq!(
            ok(&c, abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            VAL,
            "остаток дочитывается"
        );
        assert_eq!(ok(&c, abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), VAL + 1);
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::IPC_CLOSED,
            "после остатка — закрыт"
        );
    }

    /// Без включения уход ссылок канал не закрывает; включение до первой
    /// ссылки ничего не закрывает само.
    #[test]
    fn orphan_close_is_opt_in_and_edge_triggered() {
        let c = setup();
        let plain = channel(&c, 2);
        let w = system_types::capability::Rights::WRITE.bits() as usize;
        let r = ok(&c, abi::SYS_CAP_MINT, [plain, abi::CAP_KIND_OWNED, w, 0, 0, 0]);
        ok(&c, abi::SYS_CAP_DESTROY, [r, 0, 0, 0, 0, 0]);
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_RECV, [plain, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::IPC_WOULD_BLOCK,
            "не включено — канал жив"
        );
        let armed = channel(&c, 2);
        ok(&c, abi::SYS_IPC_CHANNEL_ORPHAN_CLOSE, [armed, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_RECV, [armed, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::IPC_WOULD_BLOCK,
            "ссылок не было — закрывать нечего"
        );
        ok(&c, abi::SYS_IPC_TRY_SEND, [armed, abi::CAP_KIND_OWNED, 1, 0, 0, 0]);
        assert_eq!(ok(&c, abi::SYS_IPC_TRY_RECV, [armed, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 1);
    }

    /// Включает только владелец: ссылка (даже с READ) — отказ.
    #[test]
    fn orphan_close_takes_only_the_owned_cap() {
        let c = setup();
        let h = channel(&c, 2);
        let rd = ok(
            &c,
            abi::SYS_CAP_MINT,
            [h, abi::CAP_KIND_OWNED, system_types::capability::Rights::READ.bits() as usize, 0, 0, 0],
        );
        assert_eq!(
            err(&c, abi::SYS_IPC_CHANNEL_ORPHAN_CLOSE, [rd, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            code::BAD_ARGUMENT
        );
    }

    /// Смерть процесса, державшего единственного отправителя (путь kill:
    /// его ссылки отпускаются `retire::release_ref`), закрывает канал.
    #[test]
    fn orphan_close_on_the_death_of_the_holder() {
        use system_types::capability::Rights;
        use system_types::kobject::ChannelKObj;
        use system_types::task::{cap_handle_index, CapId};
        let c = setup();
        let h = channel(&c, 2);
        ok(&c, abi::SYS_IPC_CHANNEL_ORPHAN_CLOSE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let server = c.env.procs.create(Process::new()).unwrap();
        c.env
            .procs
            .with_two_processes(c.pid, server, |from, to| {
                Process::grant_reference::<ChannelKObj>(
                    CapId::new(cap_handle_index(h)),
                    from,
                    to,
                    Rights::WRITE,
                    None,
                )
            })
            .unwrap()
            .unwrap();
        let gone = c.env.procs.destroy(server).unwrap();
        for (object_type, _, object_id) in gone.refs_snapshot() {
            assert!(crate::retire::release_ref(
                &c.env.procs,
                &c.env.reg,
                &c.env.nt,
                &c.env.channels,
                object_type,
                object_id,
                c.env.me,
                &mut *c.env.queue.lock(),
            ));
        }
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::IPC_CLOSED,
            "сервер умер — клиент не ждёт"
        );
    }

    /// Ждущий получатель просыпается, когда последняя ссылка уходит, и
    /// его рестарт видит `Closed`.
    #[test]
    fn orphan_close_wakes_a_parked_receiver() {
        let c = setup();
        let h = channel(&c, 2);
        ok(&c, abi::SYS_IPC_CHANNEL_ORPHAN_CLOSE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let w = system_types::capability::Rights::WRITE.bits() as usize;
        let r = ok(&c, abi::SYS_CAP_MINT, [h, abi::CAP_KIND_OWNED, w, 0, 0, 0]);
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(abi::SYS_IPC_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Blocked);
        let other = c.env.spawn_running(c.pid, 5);
        let ctx2 = c.env.ctx(other, c.pid);
        let mut d = frame(abi::SYS_CAP_DESTROY, [r, 0, 0, 0, 0, 0]);
        assert_eq!(sc.dispatch(&ctx2, &mut d, &mut c.env.queue.lock()), SyscallFlow::Returned);
        let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
        assert_eq!(popped.id, c.task, "получатель разбужен");
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Returned);
        assert_eq!(decode_error(f.result), Some(code::IPC_CLOSED));
        c.env
            .reg
            .with_task_mut(c.env.me, c.task, |rec| {
                rec.task.restart_syscall = false;
            })
            .unwrap();
    }

    /// try-круг: send×2 → recv×2 (значение+бейдж) → пустое кольцо = WOULD_BLOCK.
    #[test]
    fn try_roundtrip_delivers_value_and_badge() {
        let c = setup();
        let h = channel(&c, 2);
        send(&c, h, VAL);
        // REF-кап с бейджем: сообщение несёт бейдж отправившего капа.
        let r = ok(
            &c,
            abi::SYS_CAP_MINT,
            [h, abi::CAP_KIND_OWNED, system_types::capability::Rights::WRITE.bits() as usize, 0x5A, 0, 0],
        );
        assert_eq!(
            ok(&c, abi::SYS_IPC_TRY_SEND, [r, abi::CAP_KIND_REF, VAL + 1, 0, 0, 0]),
            0
        );
        // Приём: rax=value, rdx=бейдж.
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(f.result, VAL, "первое сообщение: значение");
        assert_eq!(f.aux, 0, "владельческий кап — бейдж 0");
        let mut f2 = frame(abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        sc.dispatch(&ctx, &mut f2, &mut c.env.queue.lock());
        assert_eq!(f2.result, VAL + 1);
        assert_eq!(f2.aux, 0x5A, "бейдж REF-капа доехал до получателя");
        // Пусто — WOULD_BLOCK.
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::IPC_WOULD_BLOCK
        );
    }

    /// Полное кольцо: TRY_SEND — WOULD_BLOCK; READ-only кап отправлять не может.
    #[test]
    fn try_send_full_reports_would_block() {
        let c = setup();
        let h = channel(&c, 2);
        send(&c, h, 1);
        send(&c, h, 2);
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_SEND, [h, abi::CAP_KIND_OWNED, 3, 0, 0, 0]),
            code::IPC_WOULD_BLOCK,
            "кольцо ёмкости 2 полно"
        );
        let recv_only = ok(
            &c,
            abi::SYS_CAP_MINT,
            [h, abi::CAP_KIND_OWNED, system_types::capability::Rights::READ.bits() as usize, 0, 0, 0],
        );
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_SEND, [recv_only, abi::CAP_KIND_REF, 3, 0, 0, 0]),
            code::CAP_RIGHTS_MISMATCH,
            "READ-only кап — получатель, не отправитель"
        );
    }

    /// Сердце шага 15: блокирующий RECV паркуется (пустое кольцо), задача
    /// в Blocked; чужой send будит; рестарт-протокол до-исполняет приём.
    /// Здесь имитируем ядро-точку: park → signal → рестарт dispatch тем же
    /// кадром — диспетчер ядра делает то же самое (take_restart_flag).
    #[test]
    fn blocking_recv_parks_then_completes_on_wake() {
        let c = setup();
        let h = channel(&c, 2);
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(abi::SYS_IPC_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Blocked
        );
        assert!(!f.result_set, "парковка кадр не трогает");
        // Задача припаркована на recv-очереди канала; рестарт-флаг стоит.
        assert!(
            c.env.reg.blocked_queue(c.task).is_some(),
            "recv припаркован на wait-очереди канала"
        );
        let mut restart = false;
        c.env
            .reg
            .with_task_mut(c.env.me, c.task, |rec| {
                restart = rec.task.restart_syscall;
            })
            .unwrap();
        assert!(restart, "парковка пометила рестарт-флаг");
        // Чужой отправитель (вторая задача того же процесса): send будит
        // одного ждущего получателя — сигнал накапливается в очереди.
        let other = c.env.spawn_running(c.pid, 5);
        let ctx2 = c.env.ctx(other, c.pid);
        let mut f2 = frame(
            abi::SYS_IPC_TRY_SEND,
            [h, abi::CAP_KIND_OWNED, VAL, 0, 0, 0],
        );
        assert_eq!(
            sc.dispatch(&ctx2, &mut f2, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        // Пробуждённый получатель вернулся в очередь.
        let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
        assert_eq!(popped.id, c.task, "разбужен ровно ждущий получатель");
        // Рестарт тем же кадром: приём до-исполняется до сообщения.
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(f.result, VAL, "рестарт дожал приём");
        assert_eq!(f.aux, 0);
        // Рестарт-флаг остаётся до снятия диспетчером ядра (ядро-точка
        // снимает его при рестарте — take_restart_flag); здесь его
        // снимает сам тестовый цикл так же, как это делает ядро.
        c.env
            .reg
            .with_task_mut(c.env.me, c.task, |rec| {
                rec.task.restart_syscall = false;
            })
            .unwrap();
    }

    /// Блокирующий SEND на полном кольце: парковка на send-очереди;
    /// чужой приём освобождает место и будит отправителя.
    #[test]
    fn blocking_send_parks_until_consumer_pops() {
        let c = setup();
        let h = channel(&c, 2);
        send(&c, h, 1);
        send(&c, h, 2);
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(abi::SYS_IPC_SEND, [h, abi::CAP_KIND_OWNED, 3, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Blocked,
            "кольцо полно — отправитель паркуется"
        );
        // Чужой приём освобождает слот и будит отправителя.
        let other = c.env.spawn_running(c.pid, 5);
        let ctx2 = c.env.ctx(other, c.pid);
        let mut f2 = frame(abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx2, &mut f2, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(f2.result, 1, "получатель взял старшее сообщение");
        let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
        assert_eq!(popped.id, c.task, "будится ждущий отправитель");
        // Рестарт: место освободилось — отправка до-исполняется.
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(f.result, 0, "отправка дожата после пробуждения");
    }

    /// Закрыть канал может только приёмная сторона: кап отправителя
    /// (его держит каждый клиент сервера) — отказ, канал живёт.
    #[test]
    fn close_needs_the_receive_side() {
        let c = setup();
        let h = channel(&c, 2);
        let mint = |rights: Rights| {
            ok(&c, abi::SYS_CAP_MINT, [h, abi::CAP_KIND_OWNED, rights.bits() as usize, 1, 0, 0])
        };
        let sender = mint(Rights::WRITE.union(Rights::TRANSFER));
        assert_eq!(
            err(&c, abi::SYS_IPC_CHANNEL_CLOSE, [sender, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            code::CAP_RIGHTS_MISMATCH
        );
        ok(&c, abi::SYS_IPC_TRY_SEND, [sender, abi::CAP_KIND_REF, 8, 0, 0, 0]);
        let receiver = mint(Rights::READ);
        ok(&c, abi::SYS_IPC_CHANNEL_CLOSE, [receiver, abi::CAP_KIND_REF, 0, 0, 0, 0]);
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_SEND, [sender, abi::CAP_KIND_REF, 8, 0, 0, 0]),
            code::IPC_CLOSED
        );
    }

    /// Close-семантика: новые send — CLOSED; получатель дочитывает остаток,
    /// затем CLOSED; неблокирующий recv после исчерпания — CLOSED.
    #[test]
    fn close_drains_then_reports_closed() {
        let c = setup();
        let h = channel(&c, 2);
        send(&c, h, 7);
        assert_eq!(
            ok(&c, abi::SYS_IPC_CHANNEL_CLOSE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_SEND, [h, abi::CAP_KIND_OWNED, 8, 0, 0, 0]),
            code::IPC_CLOSED,
            "после close отправка запрещена"
        );
        // Остаток дочитывается...
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(f.result, 7, "graceful: остаток дочитывается");
        // ...затем CLOSED.
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::IPC_CLOSED
        );
        assert_eq!(
            err(&c, abi::SYS_IPC_TRY_SEND, [h, abi::CAP_KIND_OWNED, 9, 0, 0, 0]),
            code::IPC_CLOSED
        );
    }

    /// Ревокация капа канала: sweep ссылок + канал закрыт и ДРЕНИРОВАН —
    /// недоставленное сообщение уничтожается, держатели получают Closed.
    #[test]
    fn revoke_channel_drains_and_extinguishes_refs() {
        let c = setup();
        let h = channel(&c, 4);
        send(&c, h, 42);
        let other = c.env.procs.create(Process::new()).unwrap();
        let r = c
            .env
            .procs
            .with_two_processes(c.pid, other, |from, to| {
                Process::grant_reference::<system_types::kobject::ChannelKObj>(
                    CapId::new(cap_handle_index(h)),
                    from,
                    to,
                    system_types::capability::Rights::WRITE,
                    Some(0x77),
                )
            })
            .unwrap()
            .unwrap();
        // Отзыв: гасит ссылку получателя, канал дренажируется и снимается.
        assert_eq!(
            ok(&c, abi::SYS_CAP_REVOKE, [h, 0, 0, 0, 0, 0]),
            1,
            "погашена одна ссылка получателя"
        );
        // Кап-хендл отправителя изъят — резолв падает.
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
        // Канал разобран (правка 2026-12-08): слот снят и свободен,
        // id гаснет — путь данных отказывает (сообщение 42 уничтожено
        // дренажом, доставки больше нет); очереди вернулись в таблицу.
        assert_eq!(c.env.channels.live(), 0, "слот снят");
        let oid = system_types::channel::ChannelTable::channel_object_id(0);
        assert!(c.env.channels.with_channel(oid, |_| ()).is_err());
        // Держатель теряет ссылку (sweep).
        let task = c.env.spawn_running(other, 10);
        let ctx = c.env.ctx(task, other);
        let sc = c.env.syscall();
        let mut f = frame(
            abi::SYS_CAP_RIGHTS,
            [r.handle(), abi::CAP_KIND_REF, 0, 0, 0, 0],
        );
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock());
        assert_eq!(
            decode_error(f.result),
            Some(code::CAP_NOT_FOUND),
            "REF-кап держателя погашен sweep'ом"
        );
    }

    /// Блокирующий RECV при закрытом канале: не паркуется — CLOSED сразу
    /// (закрытие будит всех; поздний recv падает, не виснет).
    #[test]
    fn blocked_recv_wakes_with_closed_after_close() {
        let c = setup();
        let h = channel(&c, 2);
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(abi::SYS_IPC_RECV, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Blocked
        );
        // Close drain-wake'ом будит припаркованного...
        assert_eq!(
            ok(&c, abi::SYS_IPC_CHANNEL_CLOSE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            0
        );
        let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me);
        assert_eq!(popped.unwrap().id, c.task, "close разбудил ждущего");
        // Рестарт видит Closed и возвращает ошибку (не паркуется заново).
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(
            decode_error(f.result),
            Some(code::IPC_CLOSED),
            "рестарт после close — ошибка, не вечная парковка"
        );
    }
}
