//! Разбор переиспользуемых объектов: каналов и sync-очередей (правка
//! 2026-12-08).
//!
//! Раньше слоты каналов и очереди ожидания были монотонными и не
//! перевыдавались: 256 очередей на систему кончались за несколько
//! десятков каналов. Теперь оба реестра переиспользуют слоты под
//! поколением в id (см. `ChannelTable`, `WaitQueueId`): уцелевший id
//! разрешается в отказ, а не в чужой объект.
//!
//! Разбор — один путь для всех, кто убивает объект: ревокация капа,
//! `CAP_DESTROY_OWNED` владельцем, смерть процесса-владельца. Порядок:
//!
//! 1. ссылки погашены вызывающим (фаза 2 ревокации / sweep мёртвого
//!    владельца) — новых сисколлов по капам не будет;
//! 2. канал закрыт и отозван (флаг до дренажа), ждущие обеих сторон
//!    разбужены — их рестарт видит `Closed`/отсутствие капа;
//! 3. дренаж: капы недоставленных сообщений списаны декрементом
//!    источника (учёт ровно один раз);
//! 4. слот снят (поколение растёт — id в кадрах чужих сисколлов гаснут;
//!    сисколл, уже держащий `Arc`, дорабатывает со старым, отозванным
//!    каналом);
//! 5. очереди: разбудить всех и освободить. Сисколл, успевший прочесть
//!    qid до снятия, паркуется на устаревший id — `wait` сверяет
//!    поколение под локом очереди и отказывает (`NoQueue`), рестарт
//!    упирается в отсутствующий канал. Освобождение очереди со спящими
//!    отказывает (их бы никто не разбудил) — цикл «разбудить → освободить»
//!    ограничен; не удалось — слот остаётся занятым (утечка слота, не
//!    потерянное пробуждение).

use system_types::capability::KernelObjectIndex;
use system_types::channel::{ChannelError, ChannelTable};
use system_types::kobject::ChannelKObj;
use system_types::process_table::ProcessTable;
use system_types::task::WaitQueueId;
use system_types::traits::arch::Arch;
use system_types::traits::irq::CpuId;
use task_manager::notification::NotificationTable;
use task_manager::registry::TaskRegistry;
use task_manager::ReadyQueueOps;

/// Слово пробуждения разбора: содержимое не важно — рестарт ждущего
/// перечитывает состояние.
const RETIRE_WAKE: usize = 1;

/// Сколько раундов «разбудить → освободить» до отказа. Ссылки уже
/// погашены, поэтому каждое другое ядро может запарковаться ещё не более
/// одного раза — тем сисколлом, который успел прочесть id: раундов
/// хватает, если их не меньше, чем ядер (`percpu::MAX_CPUS`).
const FREE_ROUNDS: usize = 64;

/// Разбудить всех ждущих очереди `qid` и освободить её. `false` —
/// очередь не освобождена (устаревший id или упорно паркующиеся).
pub fn drain_and_free_queue<A: Arch>(
    nt: &NotificationTable<A>,
    reg: &TaskRegistry<A>,
    qid: WaitQueueId,
    cpu: CpuId,
    queue: &mut impl ReadyQueueOps,
) -> bool {
    for _ in 0..FREE_ROUNDS {
        wake_all(nt, reg, qid, cpu, queue);
        if nt.free_queue(qid) {
            return true;
        }
    }
    false
}

/// Разбудить всех ждущих `qid` (последний сигнал без ждущих
/// накапливается — паркующийся следом заберёт слово и перепроверит).
pub fn wake_all<A: Arch>(
    nt: &NotificationTable<A>,
    reg: &TaskRegistry<A>,
    qid: WaitQueueId,
    cpu: CpuId,
    queue: &mut impl ReadyQueueOps,
) -> usize {
    let mut woken = 0;
    while let Ok(report) = nt.signal(reg, qid, RETIRE_WAKE, cpu, queue) {
        if report.woken.is_none() {
            break;
        }
        woken += 1;
    }
    woken
}

/// Итог разбора канала.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Retired {
    /// Разбуженных ждущих.
    pub woken: usize,
    /// Изъятых недоставленных сообщений.
    pub drained: usize,
    /// Обе очереди вернулись в таблицу.
    pub queues_freed: bool,
}

/// Разобрать канал (шаги 2–5 доки модуля). Ссылки на канал вызывающий
/// гасит сам ДО вызова. `NoSuchChannel` — канал уже разобран (второй
/// путь смерти успел первым).
pub fn retire_channel<A: Arch, P: Arch>(
    procs: &ProcessTable<P>,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    channels: &ChannelTable,
    object_id: usize,
    cpu: CpuId,
    queue: &mut impl ReadyQueueOps,
) -> Result<Retired, ChannelError> {
    let chan = channels.get(object_id)?;
    chan.close();
    let mut out = Retired {
        woken: wake_all(nt, reg, chan.send_q, cpu, queue) + wake_all(nt, reg, chan.recv_q, cpu, queue),
        ..Retired::default()
    };
    chan.mark_revoked();
    while let Some(msg) = chan.try_pop() {
        for (object_type, reference) in msg.caps.into_iter().flatten() {
            release_ref(procs, reg, nt, channels, object_type, reference.object_id(), cpu, queue);
        }
        out.drained += 1;
    }
    drop(chan);
    let (send_q, recv_q) = channels.release(object_id)?;
    let a = drain_and_free_queue(nt, reg, send_q, cpu, queue);
    let b = drain_and_free_queue(nt, reg, recv_q, cpu, queue);
    out.queues_freed = a && b;
    Ok(out)
}

/// Ссылка на объект `object_id` умерла: декремент записи владельца и,
/// если это была последняя ссылка на канал с `IPC_CHANNEL_ORPHAN_CLOSE`,
/// закрытие канала ([`close_if_orphaned`]). `false` — записи владельца
/// не нашлось (владелец уже умер или отозвал объект).
pub fn release_ref<A: Arch, P: Arch>(
    procs: &ProcessTable<P>,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    channels: &ChannelTable,
    object_type: usize,
    object_id: usize,
    cpu: CpuId,
    queue: &mut impl ReadyQueueOps,
) -> bool {
    let left = procs.release_source_raw(object_type, object_id);
    if left == Some(1) {
        close_if_orphaned(reg, nt, channels, object_id, cpu, queue);
    }
    left.is_some()
}

/// Закрыть канал, у которого не осталось ссылок, если владелец включил
/// `IPC_CHANNEL_ORPHAN_CLOSE`: graceful close (получатель дочитывает
/// остаток, затем `Closed`), ждущие обеих сторон разбужены, привязанный
/// хендл сна (`IPC_CHANNEL_NOTIFY`) получает свой бейдж. Вызывать после
/// декремента, вернувшего «остался только владелец». `true` — закрыт.
pub fn close_if_orphaned<A: Arch>(
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    channels: &ChannelTable,
    object_id: usize,
    cpu: CpuId,
    queue: &mut impl ReadyQueueOps,
) -> bool {
    if !is_channel(object_id) {
        return false;
    }
    let Ok(chan) = channels.get(object_id) else {
        return false;
    };
    if !chan.orphan_close_armed() || chan.is_closed() {
        return false;
    }
    chan.close();
    if let Some((qid, badge)) = chan.notify_target() {
        let _ = nt.signal(reg, qid, badge, cpu, queue);
    }
    wake_all(nt, reg, chan.send_q, cpu, queue);
    wake_all(nt, reg, chan.recv_q, cpu, queue);
    true
}

/// Является ли object id каналом (для путей, перебирающих капы).
pub fn is_channel(object_id: usize) -> bool {
    system_types::capability::decode_object_type(object_id) == ChannelKObj::OBJID
}
