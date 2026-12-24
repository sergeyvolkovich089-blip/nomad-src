//! Реестр IPC-каналов (`ChannelKObj`) — проводка транспорта nipc в ядро
//! (шаг 15, директива «проводка ChannelKObj ↔ nipc, парковка через
//! wait-каналы планировщика»).
//!
//! Транспорт — [`MpmcQueue`] Вьюкова из крейта `nipc` (шаг 13): ядро
//! переиспользует кольцо как есть, а парковку делает ЧЕРЕЗ очередь
//! нотификаций планировщика ([`crate::task::WaitQueueId`] — id выдаёт
//! `NotificationTable::alloc_queue`): у канала две wait-очереди —
//! ждущие отправители (кольцо полно) и ждущие получатели (пусто).
//! Спин-заглушки no_std-сборки nipc в ядро не едут — блокирующие пути
//! паркуются сисколл-слоем (см. `system_impl::ipc`).
//!
//! # Модель прав
//!
//! Права канала — это права типа `ChannelKObj` (READ|WRITE|TRANSFER):
//! WRITE — право отправлять, READ — право получать (attenuation
//! mint'ом — READ-only кап = получатель, WRITE-only = отправитель),
//! TRANSFER — делегирование. Бейдж сообщения — бейдж капа, которым
//! отправили: владельческий несёт 0, REF-капы — бейдж чеканки
//! (модель Zircon: получатель видит отправителя по метке).
//!
//! # Семантика close (graceful, как у nipc `ChannelCore`)
//!
//! После close: send-ы падают с `Closed`, получатели ДОЧИТЫВАЮТ
//! остаток очереди, затем `Closed`. Ревокация канала (`CAP_REVOKE` на
//! `ChannelKObj`) — close с дренажом: сообщения уничтожаются, ждущие
//! обеих сторон просыпаются и получают `Closed`/`Revoked`.
//!
//! # Порядок локов
//!
//! Реестр — листовой `Mutex` на слот: никаких чужих локов не берёт.
//! Индексы монотонны и не перевыдаются (как [`crate::frames::FrameTable`]):
//! уцелевший кап не должен начать означать чужой канал (CWE-672).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use nipc::MpmcQueue;

use alloc::sync::{Arc, Weak};
use ksync::Mutex;
use spin::Once;

use crate::capability::{
    decode_object_index, decode_object_type, encode_object_id, CapabilityReference,
    KernelObjectIndex,
};
use crate::kobject::ChannelKObj;
use crate::task::WaitQueueId;
use crate::traits::irq::IrqId;

/// Потолок капов в одном сообщении (шаг 24, хендлы-в-сообщении).
/// Кольцо предвыделяет слоты: 4 капа держат цену слота в разумных
/// пределах, покрывая обычные протоколы (запрос+ответ, рестарт
/// драйвера: endpoint + AS + пул).
pub const IPC_MAX_MSG_CAPS: usize = 4;

/// Сообщение канала: значение + бейдж отправившего капа + капы в полёте.
///
/// Как `Envelope` nipc (шаг 13): значение едет инлайн в слоте кольца,
/// бейдж — метка отправителя, которую видит получатель. Шаг 24: к слову
/// прицепляются капабилити — ПЕРЕНОСОМ (ссылка покидает таблицу
/// отправителя, счётчик владельческой записи не меняется — примитив
/// `take_ref_raw`/`insert_ref_raw`) или КОПИЕЙ (новая ссылка, счётчик +1
/// в момент отправки). Ссылка в полёте обязана либо доехать до таблицы
/// получателя, либо быть списанной декрементом источника — простое
/// выбрасывание сообщения без декремента утечкой бы запаяло счётчик
/// навсегда (см. `take_ref_raw`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub value: usize,
    pub badge: u64,
    /// Капы в полёте: `None` — слот пуст; иначе (тип объекта, ссылка).
    /// Тип едет с отправителя: object id задачи — сырой ключ слотмапы,
    /// тип из него не декодируется (аудит 2026-12-19). Порядок сохраняется
    /// (получатель забирает хендлы в порядке отправки).
    pub caps: [Option<(usize, CapabilityReference)>; IPC_MAX_MSG_CAPS],
}

impl Message {
    /// Слово-без-капов (значение + бейдж): совместимо с шагом 15.
    pub const fn plain(value: usize, badge: u64) -> Self {
        Self {
            value,
            badge,
            caps: [None; IPC_MAX_MSG_CAPS],
        }
    }

    /// Число капов в полёте.
    pub fn cap_count(&self) -> usize {
        self.caps.iter().filter(|c| c.is_some()).count()
    }

    /// Поставить кап в первый свободный слот; `Err(reference)` — все
    /// слоты заняты (отправитель обязан вернуть кап в таблицу/списать).
    pub fn push_cap(
        &mut self,
        object_type: usize,
        reference: CapabilityReference,
    ) -> Result<(), CapabilityReference> {
        let slot = self.caps.iter_mut().find(|c| c.is_none());
        match slot {
            Some(s) => {
                *s = Some((object_type, reference));
                Ok(())
            }
            None => Err(reference),
        }
    }
}

/// Отказ реестра каналов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelError {
    /// Исчерпан `max_channels`: все слоты заняты живыми каналами.
    Exhausted,
    /// Нет такого канала: чужой тип объекта, индекс за счётчиком или снят.
    NoSuchChannel(usize),
}

/// Живое состояние канала: транспорт + обе wait-очереди + close.
///
/// LQ (шаг 25): путь данных — БЕЗ лока канала. Кольцо Вьюкова само
/// атомарно (CAS на head/tail). Правка 2026-12-08 (переиспользование
/// слотов): слот реестра держит `Arc<KernelChannel>` и поколение; id
/// объекта несёт поколение, поэтому уцелевший кап (или id в кадре
/// чужого сисколла) после `release` разрешается в `NoSuchChannel`, а не
/// в новый канал того же слота (CWE-672). Сисколл, успевший взять
/// `Arc` до `release`, дорабатывает со СТАРЫМ каналом: тот уже
/// `revoked` (teardown гасит флаг до снятия слота), отправитель,
/// проигравший гонку, забирает своё сообщение назад самогашением
/// ([`PushOutcome::Revoked`]) — капы сообщений учтены ровно один раз:
/// либо teardown'ом, либо откатом/декрементом вызывающего. Память
/// канала уходит с последним `Arc`.
pub struct KernelChannel {
    /// Транспорт: кольцо Вьюкова (переиспользование nipc, шаг 13).
    pub queue: MpmcQueue<Message>,
    /// Ждущие отправители (кольцо полно) — пробуждает успешный pop.
    pub send_q: WaitQueueId,
    /// Ждущие получатели (кольцо пусто) — пробуждает успешный push.
    pub recv_q: WaitQueueId,
    // Выделяется при IRQ_BIND. Под локом не более одной записи на линию.
    irq_overflow: Once<ksync::Mutex<IrqOverflow>>,
    exit_events: ksync::Mutex<ExitEvents>,
    closed: core::sync::atomic::AtomicBool,
    /// Финальная смерть слота (ревокация): новые отправки и приёмы
    /// гаснут, дренаж кольца делает teardown. В отличие от graceful
    /// `closed`, «дочитывания остатка» больше нет.
    revoked: core::sync::atomic::AtomicBool,
    /// Нотификация приёмника (`IPC_CHANNEL_NOTIFY`, правка 2026-12-08):
    /// очередь хендла сна и бейдж. Каждая успешная доставка и close
    /// будят её бейджем — приёмник ждёт много источников на одном
    /// хендле (wait-any) вместо опроса `IPC_TRY_RECV`.
    ///
    /// Два слова-атомика вместо лока (2026-12-11): доставку зовёт IRQ-путь
    /// (привязка линии к каналу), которому нельзя спать на локе, занятом
    /// прерванным кодом. `notify_qid` = индекс очереди + 1 (0 — не привязано).
    notify_qid: core::sync::atomic::AtomicUsize,
    notify_badge: core::sync::atomic::AtomicUsize,
    /// `IPC_CHANNEL_ORPHAN_CLOSE` (2026-12-18): владелец попросил закрыть
    /// канал, когда у него не останется ни одной ссылки — только его
    /// собственный кап владения. Так клиент узнаёт о смерти сервера,
    /// державшего единственного отправителя в его канал ответа.
    orphan_close: core::sync::atomic::AtomicBool,
}

#[derive(Default)]
struct IrqOverflow {
    pending: VecDeque<(IrqId, u64)>,
    prefer_ring: bool,
}

// Also bounds undelivered events if a subscriber stops reading while
// processes continue to exit. Refusal happens when binding, before start.
const MAX_EXIT_EVENTS: usize = 4096;

#[derive(Default)]
struct ExitEvents {
    /// Messages a receiver took and could not keep, next in line. One per
    /// receive in progress at most, so no more than there are CPUs.
    returned: VecDeque<Message>,
    pending: VecDeque<Message>,
    reserved: usize,
    prefer_regular: bool,
}

/// One slot reserved by TASK_EXIT_BIND. Dropping a replaced binding
/// returns its reservation. A binding does not keep the channel alive.
pub struct ExitReservation {
    channel: Weak<KernelChannel>,
}

impl ExitReservation {
    pub fn belongs_to(&self, channel: &Arc<KernelChannel>) -> bool {
        self.channel.as_ptr() == Arc::as_ptr(channel)
    }

    pub fn deliver(mut self, word: usize, badge: usize) -> Option<Arc<KernelChannel>> {
        let channel = core::mem::take(&mut self.channel).upgrade()?;
        let mut events = channel.exit_events.lock();
        events.reserved -= 1;
        if channel.is_closed() || channel.is_revoked() {
            return None;
        }
        let msg = Message::plain(word, badge as u64);
        if !events.pending.is_empty() || channel.queue.try_push(msg).is_err() {
            events.pending.push_back(msg);
        }
        drop(events);
        Some(channel)
    }
}

impl Drop for ExitReservation {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.upgrade() {
            channel.exit_events.lock().reserved -= 1;
        }
    }
}

/// Исход [`KernelChannel::push_guarded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOutcome {
    /// Сообщение встало в кольцо (вызывающий будит получателей).
    Pushed,
    /// Кольцо полно: сообщение НЕ в кольце (парковка/отказ — у вызывающего).
    Full,
    /// Канал закрыт/отозван ДО попытки: сообщение НЕ в кольце
    /// (откат капов, отказ `Closed` — у вызывающего).
    Refused,
    /// Гонка с ревокацией: push успел встать в кольцо до флага.
    ///
    /// `own_returned` — своё сообщение вернулось из кольца
    /// (откат капов — за вызывающим); `false` — его успел изъять и
    /// списать teardown (капы НЕ откатывать). `residue` — чужие
    /// сообщения, изъятые поиском раньше teardown'а: их капы вызывающий
    /// декрементирует как у drain'а ревокации.
    Revoked { own_returned: bool, residue: Vec<Message> },
}

impl KernelChannel {
    /// Закрыт ли канал (graceful): send падает, recv дочитывает остаток.
    pub fn is_closed(&self) -> bool {
        self.closed.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Слот отозван (финальная смерть): и отправка, и приём гаснут.
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(core::sync::atomic::Ordering::SeqCst)
    }

    /// Would a receive find something: a message (one on its way into the
    /// ring included) or the end of the channel. Asked by a receiver about
    /// to park, under the lock of `recv_q`: whoever adds something signals
    /// that queue afterwards.
    pub fn has_news(&self) -> bool {
        self.is_closed() || self.queue.has_item_approx() || {
            let events = self.exit_events.lock();
            !events.returned.is_empty() || !events.pending.is_empty()
        } || self.irq_overflow.get().is_some_and(|overflow| !overflow.lock().pending.is_empty())
    }

    /// The sender's side of [`Self::has_news`]: a free place or the end.
    pub fn has_room(&self) -> bool {
        self.is_closed() || self.queue.has_space_approx()
    }

    /// Graceful-close: новая отправка — `Closed`; получатели дочитывают
    /// остаток, затем тоже `Closed`. Пробуждение ждущих — обязанность
    /// вызывающего (сисколл-слой будит drain-wake, у него есть реестр
    /// задач и очередь).
    pub fn close(&self) {
        let _exit = self.exit_events.lock();
        let _irq = self.irq_overflow.get().map(|overflow| overflow.lock());
        self.closed.store(true, core::sync::atomic::Ordering::Release);
    }

    /// Включить закрытие при сиротстве (`IPC_CHANNEL_ORPHAN_CLOSE`).
    /// Срабатывает только переход: последняя ссылка ушла, остался
    /// владелец. Если ссылок нет уже сейчас, канал не закрывается.
    pub fn arm_orphan_close(&self) {
        self.orphan_close.store(true, core::sync::atomic::Ordering::Release);
    }

    /// Включено ли закрытие при сиротстве.
    pub fn orphan_close_armed(&self) -> bool {
        self.orphan_close.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Взять сообщение; `None` — очередь пуста. Получатели после close
    /// дочитывают остаток: пусто + closed = «больше ничего не будет»,
    /// различает вызывавший по `is_closed`.
    pub fn try_pop(&self) -> Option<Message> {
        let mut events = self.exit_events.lock();
        if let Some(msg) = events.returned.pop_front() {
            return Some(msg);
        }
        if events.prefer_regular
            && let Some(msg) = self.try_pop_regular()
        {
            events.prefer_regular = false;
            return Some(msg);
        }
        if let Some(msg) = events.pending.pop_front() {
            events.prefer_regular = true;
            return Some(msg);
        }
        self.try_pop_regular()
    }

    /// Recheck after observing close: a producer could have committed
    /// its last message between the first pop and the close flag.
    pub fn pop_or_closed(&self) -> (Option<Message>, bool) {
        match self.try_pop() {
            None if self.is_closed() => (self.try_pop(), true),
            msg => (msg, false),
        }
    }

    /// Reserve space for an exit even if normal IPC fills the ring.
    pub fn reserve_exit(self: &Arc<Self>) -> Result<ExitReservation, ChannelError> {
        let mut events = self.exit_events.lock();
        if self.is_closed() || self.is_revoked() || events.pending.len() + events.reserved >= MAX_EXIT_EVENTS {
            return Err(ChannelError::Exhausted);
        }
        let additional = events.reserved + 1;
        events.pending.try_reserve(additional).map_err(|_| ChannelError::Exhausted)?;
        events.reserved += 1;
        Ok(ExitReservation { channel: Arc::downgrade(self) })
    }

    fn try_pop_regular(&self) -> Option<Message> {
        let Some(overflow) = self.irq_overflow.get() else {
            return self.queue.try_pop();
        };
        let mut overflow = overflow.lock();
        // Чередуем источники, чтобы ни заполненное кольцо, ни поток IRQ
        // не мешали второй очереди продвигаться.
        if overflow.prefer_ring {
            if let Some(msg) = self.queue.try_pop() {
                overflow.prefer_ring = false;
                return Some(msg);
            }
        }
        if let Some((irq, badge)) = overflow.pending.pop_front() {
            overflow.prefer_ring = true;
            return Some(Message::plain(irq.as_u32() as usize, badge));
        }
        self.queue.try_pop()
    }

    /// Зарезервировать место под все линии в контексте привязки.
    pub fn prepare_irq_delivery(&self, line_count: usize) {
        let overflow = self.irq_overflow.call_once(|| ksync::Mutex::new(IrqOverflow::default()));
        let mut overflow = overflow.lock();
        let len = overflow.pending.len();
        overflow.pending.reserve(line_count.saturating_sub(len));
    }

    /// Доставка без аллокации. При полном кольце сохраняется одна
    /// отложенная нотификация на линию.
    pub fn push_irq(&self, irq: IrqId, badge: u64) -> bool {
        let Some(overflow) = self.irq_overflow.get() else {
            return false;
        };
        let mut overflow = overflow.lock();
        if self.is_closed() || self.is_revoked() {
            return false;
        }
        let pending = &mut overflow.pending;
        if let Some((_, previous)) = pending.iter_mut().find(|(line, _)| *line == irq) {
            *previous |= badge;
        } else if self.queue.try_push(Message::plain(irq.as_u32() as usize, badge)).is_err() {
            assert!(pending.len() < pending.capacity(), "IRQ overflow must be preallocated");
            pending.push_back((irq, badge));
        }
        true
    }

    /// Положить сообщение; `Err(msg)` — кольцо полно.
    pub fn try_push(&self, msg: Message) -> Result<(), Message> {
        self.queue.try_push(msg)
    }

    /// Отправка с защитой от гонки с ревокацией (LQ-путь данных):
    /// пред-проверка флагов → push → пост-проверка `revoked`.
    ///
    /// Гонка с graceful-close не отслеживается намеренно: сообщение
    /// останется в кольце и будет дочитано получателем (семантика
    /// «остаок дочитывается»); teardown дегарирует его при ревокации.
    /// Гонка с ревокацией обязательна к разрешению: иначе сообщение
    /// осталось бы в мёртвом кольце и капы утекли бы навсегда. Место в
    /// кольце занято до проверки флага, флаг поднят до дренажа, и обе пары
    /// упорядочены SeqCst: либо дренаж видит занятое место и дожидается
    /// сообщения, либо отправитель видит флаг.
    pub fn push_guarded(&self, msg: Message) -> PushOutcome {
        if self.is_closed() || self.is_revoked() {
            return PushOutcome::Refused;
        }
        if self.queue.try_push(msg).is_err() {
            return PushOutcome::Full;
        }
        if self.is_revoked() {
            // Окно проиграно: своё — назад (поиск НЕ возвращает чужие
            // в кольцо — их капы декрементирует вызывающий, ровно как
            // drain'у ревокации). Кольцо конечно, поиск завершается
            // пустым кольцом или находкой.
            let (own_returned, residue) = self.reclaim_own(&msg);
            return PushOutcome::Revoked {
                own_returned,
                residue,
            };
        }
        PushOutcome::Pushed
    }

    /// The receiver could not keep the message it took: the message is next
    /// in line again, whatever has come since (a close too: the rest is
    /// still read). `Err` — the channel was revoked, its caps are the
    /// caller's to write off. The caller then signals `recv_q`: somebody
    /// may have found the channel empty meanwhile.
    pub fn put_back(&self, msg: Message) -> Result<(), Message> {
        // `mark_revoked` raises the flag, then takes this lock, then drains.
        let mut events = self.exit_events.lock();
        if self.is_revoked() {
            return Err(msg);
        }
        events.returned.push_front(msg);
        Ok(())
    }

    /// Самогашение: изъять из кольца своё сообщение. Возвращает
    /// (нашлось ли своё, изъятые чужие). Чужие НЕ возвращаются в
    /// кольцо — окно teardown'а дегарирует их один раз здесь или
    /// своим drain'ом; двойного учёта капов нет.
    fn reclaim_own(&self, msg: &Message) -> (bool, Vec<Message>) {
        let mut residue = Vec::new();
        while let Some(m) = self.queue.pop_settled() {
            if &m == msg {
                return (true, residue);
            }
            residue.push(m);
        }
        (false, residue)
    }

    /// Привязать/снять нотификацию приёмника (повторная — перезапись).
    pub fn set_notify(&self, target: Option<(WaitQueueId, usize)>) {
        use core::sync::atomic::Ordering::{Acquire, Release};
        match target {
            Some((qid, badge)) => {
                self.notify_badge.store(badge, Release);
                self.notify_qid.store(qid.0 + 1, Release);
            }
            None => self.notify_qid.store(0, Release),
        }
        let _ = Acquire;
    }

    /// Текущая нотификация: кого будить после доставки/close.
    pub fn notify_target(&self) -> Option<(WaitQueueId, usize)> {
        use core::sync::atomic::Ordering::Acquire;
        match self.notify_qid.load(Acquire) {
            0 => None,
            q => Some((WaitQueueId(q - 1), self.notify_badge.load(Acquire))),
        }
    }

    /// Пометить слот мёртвым (шаг teardown ДО дренажа): отправители в
    /// полёте увидят флаг пост-проверкой и самогасятся. Атомарно гасит
    /// и graceful-close (мёртвый канал закрыт вдвойне).
    pub fn mark_revoked(&self) {
        self.revoked.store(true, core::sync::atomic::Ordering::SeqCst);
        self.close();
    }

    /// Финальная ревокация слота (teardown): флаг `revoked` (атомарно,
    /// до дренажа — отправители в полёте увидят его пост-проверкой),
    /// затем дренаж кольца. Возвращает изъятые сообщения — декремент
    /// капов и пробуждение ждущих — обязанность вызывающего.
    ///
    /// Идемпотентен: повторный вызов (дренаж уже пуст) — пустой `Ok`.
    /// Структура НЕ освобождается (LQ: слот живёт вечно, см. доку типа).
    pub fn revoke(&self) -> Vec<Message> {
        self.mark_revoked();
        self.drain()
    }

    /// Дренаж кольца мёртвого канала (teardown).
    pub fn drain(&self) -> Vec<Message> {
        let mut drained = Vec::new();
        loop {
            while let Some(m) = self.try_pop() {
                drained.push(m);
            }
            // A push that has taken its place and not filled it yet.
            match self.queue.pop_settled() {
                Some(m) => drained.push(m),
                None => return drained,
            }
        }
    }
}

/// Бит индекса слота в индексе id объекта; выше — поколение слота.
const SLOT_BITS: u32 = 24;
const SLOT_MASK: usize = (1 << SLOT_BITS) - 1;
const GENERATION_MASK: u32 = (1 << 24) - 1;

struct ChannelSlot {
    /// Поколение: растёт при каждом `release`.
    generation: u32,
    chan: Option<Arc<KernelChannel>>,
}

/// Реестр каналов: слот → (поколение, живой канал).
///
/// Слот под коротким спин-локом: поиск берёт `Arc` и отпускает лок до
/// работы с каналом (путь данных — по кольцу, не по слоту). Слоты
/// переиспользуются через список свободных; поколение в id объекта
/// гасит устаревшие id.
pub struct ChannelTable {
    slots: Vec<Mutex<ChannelSlot>>,
    /// Фронтир: сколько слотов когда-либо выдано.
    allocated: core::sync::atomic::AtomicUsize,
    /// Освобождённые слоты (поколение уже поднято `release`).
    free: Mutex<Vec<usize>>,
}

impl ChannelTable {
    /// Таблица на `max_channels` одновременно живых каналов.
    pub fn new(max_channels: usize) -> Self {
        Self {
            slots: (0..max_channels.min(SLOT_MASK + 1))
                .map(|_| Mutex::new(ChannelSlot { generation: 0, chan: None }))
                .collect(),
            allocated: core::sync::atomic::AtomicUsize::new(0),
            free: Mutex::new(Vec::with_capacity(max_channels.min(SLOT_MASK + 1))),
        }
    }

    /// Object id канала слота `index` в нулевом поколении.
    pub const fn channel_object_id(index: usize) -> usize {
        Self::channel_object_id_at(index, 0)
    }

    /// Object id канала слота `index` в поколении `generation`.
    pub const fn channel_object_id_at(index: usize, generation: u32) -> usize {
        encode_object_id(
            ChannelKObj::OBJID,
            (index & SLOT_MASK) | (((generation & GENERATION_MASK) as usize) << SLOT_BITS),
        )
    }

    /// Обратная проекция: object id капа -> индекс слота, если это `ChannelKObj`.
    pub fn channel_from_object_id(object_id: usize) -> Option<usize> {
        (decode_object_type(object_id) == ChannelKObj::OBJID)
            .then(|| decode_object_index(object_id) & SLOT_MASK)
    }

    fn generation_of(object_id: usize) -> u32 {
        ((decode_object_index(object_id) >> SLOT_BITS) as u32) & GENERATION_MASK
    }

    /// Фронтир выданных слотов (живые и освобождённые).
    pub fn allocated(&self) -> usize {
        self.allocated.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Сколько каналов живо сейчас (диагностика).
    pub fn live(&self) -> usize {
        self.allocated() - self.free.lock().len()
    }

    /// Зарегистрировать канал с очередями ожидания; вернуть object id.
    ///
    /// Очереди выделяет вызывающий ДО регистрации (сисколл-слой:
    /// `NotificationTable::alloc_queue` дважды); отказ здесь — его
    /// обязанность вернуть их (`free_queue`).
    pub fn register(
        &self,
        capacity: usize,
        send_q: WaitQueueId,
        recv_q: WaitQueueId,
    ) -> Result<usize, ChannelError> {
        let index = self.claim()?;
        let mut slot = self.slots[index].lock();
        debug_assert!(slot.chan.is_none(), "выданный слот занят");
        slot.chan = Some(Arc::new(KernelChannel {
            queue: MpmcQueue::with_capacity(capacity),
            send_q,
            recv_q,
            irq_overflow: Once::new(),
            exit_events: ksync::Mutex::new(ExitEvents::default()),
            closed: core::sync::atomic::AtomicBool::new(false),
            revoked: core::sync::atomic::AtomicBool::new(false),
            notify_qid: core::sync::atomic::AtomicUsize::new(0),
            notify_badge: core::sync::atomic::AtomicUsize::new(0),
            orphan_close: core::sync::atomic::AtomicBool::new(false),
        }));
        Ok(Self::channel_object_id_at(index, slot.generation))
    }

    /// Отозвать канал (ревокация/teardown): флаг + дренаж кольца.
    /// Возвращает изъятые сообщения — капы списывает вызывающий.
    /// Повтор — пустой `Ok`; после `release` — `NoSuchChannel`.
    pub fn revoke(&self, object_id: usize) -> Result<Vec<Message>, ChannelError> {
        Ok(self.get(object_id)?.revoke())
    }

    /// Снять отозванный канал со слота: поколение растёт (id гаснут),
    /// слот уходит в список свободных. Возвращает очереди канала —
    /// вызывающий освобождает их после того, как разбудил ждущих.
    /// Канал, ещё не отозванный, гасится здесь же (флаг до снятия:
    /// держатель `Arc` в полёте увидит его).
    pub fn release(&self, object_id: usize) -> Result<(WaitQueueId, WaitQueueId), ChannelError> {
        let index = Self::channel_from_object_id(object_id)
            .ok_or(ChannelError::NoSuchChannel(object_id))?;
        let cell = self.slots.get(index).ok_or(ChannelError::NoSuchChannel(object_id))?;
        let chan = {
            let mut slot = cell.lock();
            if slot.generation != Self::generation_of(object_id) {
                return Err(ChannelError::NoSuchChannel(object_id));
            }
            let chan = slot.chan.take().ok_or(ChannelError::NoSuchChannel(object_id))?;
            slot.generation = slot.generation.wrapping_add(1) & GENERATION_MASK;
            chan
        };
        chan.mark_revoked();
        self.free.lock().push(index);
        Ok((chan.send_q, chan.recv_q))
    }

    /// Выполнить `f` над живым каналом. Лок слота отпущен до вызова
    /// `f` (держится только на взятии `Arc`): реентерабельно.
    pub fn with_channel<R>(
        &self,
        object_id: usize,
        f: impl FnOnce(&KernelChannel) -> R,
    ) -> Result<R, ChannelError> {
        let chan = self.get(object_id)?;
        Ok(f(&chan))
    }

    /// Живой канал по object id (сверка типа, слота и поколения).
    pub fn get(&self, object_id: usize) -> Result<Arc<KernelChannel>, ChannelError> {
        let index = Self::channel_from_object_id(object_id)
            .ok_or(ChannelError::NoSuchChannel(object_id))?;
        if index >= self.allocated() {
            return Err(ChannelError::NoSuchChannel(object_id));
        }
        let slot = self.slots[index].lock();
        if slot.generation != Self::generation_of(object_id) {
            return Err(ChannelError::NoSuchChannel(object_id));
        }
        slot.chan.clone().ok_or(ChannelError::NoSuchChannel(object_id))
    }

    fn claim(&self) -> Result<usize, ChannelError> {
        if let Some(index) = self.free.lock().pop() {
            return Ok(index);
        }
        loop {
            let n = self.allocated.load(core::sync::atomic::Ordering::Relaxed);
            if n >= self.slots.len() {
                return Err(ChannelError::Exhausted);
            }
            if self
                .allocated
                .compare_exchange_weak(
                    n,
                    n + 1,
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
            {
                return Ok(n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qid(n: usize) -> WaitQueueId {
        WaitQueueId(n)
    }

    #[test]
    fn replacing_an_exit_binding_releases_its_reservation() {
        let table = ChannelTable::new(1);
        let id = table.register(2, qid(0), qid(1)).unwrap();
        let channel = table.get(id).unwrap();
        let mut reserved = (0..MAX_EXIT_EVENTS).map(|_| channel.reserve_exit().unwrap()).collect::<Vec<_>>();
        assert!(matches!(channel.reserve_exit(), Err(ChannelError::Exhausted)));
        drop(reserved.pop());
        assert!(channel.reserve_exit().is_ok());
        table.revoke(id).unwrap();
        assert!(reserved.pop().unwrap().deliver(1, 2).is_none());
    }

    #[test]
    fn register_and_object_id_roundtrip() {
        let t = ChannelTable::new(8);
        let id = t.register(4, qid(1), qid(2)).unwrap();
        assert_eq!(decode_object_type(id), ChannelKObj::OBJID);
        assert_eq!(ChannelTable::channel_from_object_id(id), Some(0));
        assert_eq!(
            ChannelTable::channel_object_id(
                ChannelTable::channel_from_object_id(id).unwrap()
            ),
            id
        );
        assert_eq!(t.allocated(), 1);
    }

    #[test]
    fn push_pop_and_close_semantics() {
        let t = ChannelTable::new(4);
        let id = t.register(2, qid(0), qid(1)).unwrap();
        t.with_channel(id, |ch| {
            assert!(ch.try_push(Message::plain(7, 0)).is_ok());
            assert!(ch.try_push(Message::plain(8, 5)).is_ok());
            assert_eq!(
                ch.try_push(Message::plain(9, 0)),
                Err(Message::plain(9, 0)),
                "кольцо ёмкости 2 полно"
            );
            assert!(!ch.is_closed());
            ch.close();
            assert!(ch.is_closed(), "close виден сразу");
        })
        .unwrap();
        // После close остаток ДОЧИТЫВАЕТСЯ (graceful), с бейджами.
        t.with_channel(id, |ch| {
            assert_eq!(ch.try_pop(), Some(Message::plain(7, 0)));
            assert_eq!(ch.try_pop(), Some(Message::plain(8, 5)));
            assert_eq!(ch.try_pop(), None, "далее — пусто");
        })
        .unwrap();
    }

    #[test]
    fn release_drops_state_and_is_idempotent() {
        let t = ChannelTable::new(4);
        let id = t.register(2, qid(0), qid(1)).unwrap();
        // Дренаж ревокации: пара сообщений изымается вызывающему.
        t.with_channel(id, |ch| {
            ch.try_push(Message::plain(1, 0)).unwrap();
            ch.try_push(Message::plain(2, 0)).unwrap();
        })
        .unwrap();
        let drained = t.revoke(id).unwrap();
        assert_eq!(
            drained,
            alloc::vec![Message::plain(1, 0), Message::plain(2, 0)],
            "ревокация отдаёт дегарируемые сообщения"
        );
        // Идемпотентность: повтор — пусто, не ошибка (до release).
        assert_eq!(t.revoke(id).unwrap(), Vec::new());
        // Мёртвый канал: отправка гасится, приём — тоже.
        t.with_channel(id, |ch| {
            assert_eq!(
                ch.push_guarded(Message::plain(3, 0)),
                PushOutcome::Refused,
                "отозванный канал отказывает ДО попытки"
            );
            assert_eq!(ch.try_pop(), None, "кольцо дегариовано");
        })
        .unwrap();
        assert_eq!(t.allocated(), 1);
        // Снятие: очереди — вызывающему, id гаснет, повтор — отказ.
        assert_eq!(t.release(id), Ok((qid(0), qid(1))));
        assert_eq!(t.with_channel(id, |_| ()), Err(ChannelError::NoSuchChannel(id)));
        assert_eq!(t.release(id), Err(ChannelError::NoSuchChannel(id)));
        assert_eq!(t.live(), 0);
    }

    #[test]
    fn a_released_slot_is_reused_under_a_new_generation() {
        let t = ChannelTable::new(1);
        let old = t.register(2, qid(0), qid(1)).unwrap();
        // Держатель Arc в полёте переживает снятие слота.
        let held = t.get(old).unwrap();
        t.release(old).unwrap();
        assert!(held.is_revoked(), "снятие гасит канал для держателей");
        let new = t.register(2, qid(2), qid(3)).unwrap();
        assert_ne!(old, new, "новое поколение — новый id");
        assert_eq!(
            ChannelTable::channel_from_object_id(old),
            ChannelTable::channel_from_object_id(new),
            "тот же слот"
        );
        // Устаревший id не видит нового канала (CWE-672).
        assert_eq!(t.with_channel(old, |_| ()), Err(ChannelError::NoSuchChannel(old)));
        assert_eq!(t.with_channel(new, |ch| ch.recv_q), Ok(qid(3)));
        assert_eq!(held.recv_q, qid(1), "старый Arc — старый канал");
        assert_eq!(t.register(2, qid(4), qid(5)), Err(ChannelError::Exhausted));
    }

    #[test]
    fn push_guarded_reclaims_own_message_from_revoked_ring() {
        // Окно гонки, смоделированное руками: сообщение в кольце,
        // флаг поднимается ПОСЛЕ вставки, ДО пост-проверки. Именно
        // такую последовательность видит push_guarded, потерпевший
        // поражение у teardown'а.
        let t = ChannelTable::new(4);
        let id = t.register(4, qid(0), qid(1)).unwrap();
        t.with_channel(id, |ch| {
            // чужие сообщения впереди нашего
            ch.try_push(Message::plain(10, 0)).unwrap();
            ch.try_push(Message::plain(11, 0)).unwrap();
            // наше уже в кольце (push прошёл до флага)
            ch.try_push(Message::plain(42, 7)).unwrap();
            // teardown помечает слот мёртвым, дренаж ещё не дошёл —
            // вот это окно и есть гонка отправителя с ревокацией
            ch.mark_revoked();
            // пост-проверка отправителя: своё — назад, чужие — residue
            let (own_returned, residue) = ch.reclaim_own(&Message::plain(42, 7));
            assert!(own_returned, "своё сообщение возвращено самогашением");
            assert_eq!(residue, alloc::vec![Message::plain(10, 0), Message::plain(11, 0)]);
            // дренаж teardown'а теперь пуст (учёл всё один раз)
            assert_eq!(ch.drain(), Vec::new());
            // новая отправка мёртвый канал не проходит
            assert_eq!(ch.push_guarded(Message::plain(43, 0)), PushOutcome::Refused);
        })
        .unwrap();
    }

    /// Two senders against a revoke, a fresh channel each round: every
    /// message that got in comes out once, through the revoke or through a
    /// sender that met it.
    #[test]
    fn a_revoke_leaves_no_message_in_the_ring() {
        let t = ChannelTable::new(1);
        for round in 0..30_000 {
            let id = t.register(4, qid(0), qid(1)).unwrap();
            let gate = std::sync::Barrier::new(3);
            let (entered, left) = std::thread::scope(|s| {
                let senders = [1, 2].map(|value| {
                    let (t, gate) = (&t, &gate);
                    s.spawn(move || {
                        gate.wait();
                        match t.with_channel(id, |ch| ch.push_guarded(Message::plain(value, 0))).unwrap() {
                            PushOutcome::Pushed => (1, 0),
                            PushOutcome::Revoked { own_returned, residue } => {
                                (1, usize::from(own_returned) + residue.len())
                            }
                            _ => (0, 0),
                        }
                    })
                });
                gate.wait();
                let drained = t.revoke(id).unwrap().len();
                senders
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .fold((0, drained), |(a, b), (c, d)| (a + c, b + d))
            });
            assert_eq!(entered, left, "round {round}: a message stayed in a dead ring");
            t.release(id).unwrap();
        }
    }

    /// A message that could not be kept goes back in front, past a full
    /// ring; a revoke gives it out like the rest.
    #[test]
    fn a_message_put_back_is_next_and_never_lost() {
        let t = ChannelTable::new(1);
        let id = t.register(2, qid(0), qid(1)).unwrap();
        let ch = t.get(id).unwrap();
        ch.try_push(Message::plain(1, 0)).unwrap();
        ch.try_push(Message::plain(2, 0)).unwrap();
        let first = ch.try_pop().unwrap();
        ch.try_push(Message::plain(3, 0)).unwrap();
        assert!(ch.put_back(first).is_ok(), "the ring is full, the message still has a place");
        assert!(ch.has_news());
        assert_eq!(ch.try_pop(), Some(first));
        ch.close();
        assert!(ch.put_back(first).is_ok(), "a close lets the rest be read");
        assert_eq!(ch.revoke().len(), 3);
        assert_eq!(ch.put_back(first), Err(first));
    }

    #[test]
    fn with_channel_is_reentrant_no_slot_lock() {
        // LQ-инвариант: лок слота не держится во время работы с
        // каналом (только на взятии Arc) — вложенный доступ не виснет.
        let t = ChannelTable::new(2);
        let id = t.register(2, qid(0), qid(1)).unwrap();
        let inner = t.with_channel(id, |a| {
            t.with_channel(id, |b| {
                assert_eq!(a.send_q, b.send_q);
                b.try_pop()
            })
            .expect("вложенный доступ к тому же слоту жив")
        })
        .unwrap();
        assert_eq!(inner, None);
    }

    #[test]
    fn concurrent_push_revoke_accounts_every_message() {
        // LQ-стресс: отправители наперегонки с ревокацией. Инвариант
        // учёта: каждое сообщение получает ровно один исход
        // (Pushed/Full/Refused/Revoked), а каждое УСПЕШНО вставшее
        // изымается ровно один раз — teardown'ом (drained) либо своим
        // отправителем (own), либо чужим самогашением (residue).
        #[derive(Default)]
        struct Cnt {
            pushed: usize,
            full: usize,
            refused: usize,
            revoked: usize,
            own: usize,
            residue: usize,
        }
        use std::sync::Arc;
        let t = Arc::new(ChannelTable::new(4));
        let id = t.register(16, qid(0), qid(1)).unwrap();
        let per_sender = 500usize;
        let senders = 4usize;
        let start = Arc::new(std::sync::Barrier::new(senders + 1));
        let results: Arc<std::sync::Mutex<Vec<Cnt>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for s in 0..senders {
            let t = t.clone();
            let start = start.clone();
            let results = results.clone();
            handles.push(std::thread::spawn(move || {
                let mut c = Cnt::default();
                for i in 0..per_sender {
                    let msg = Message::plain(s * 10_000 + i, 0);
                    match t
                        .with_channel(id, |ch| ch.push_guarded(msg))
                        .expect("слот вечен: with_channel не падает")
                    {
                        PushOutcome::Pushed => c.pushed += 1,
                        PushOutcome::Full => c.full += 1,
                        PushOutcome::Refused => c.refused += 1,
                        PushOutcome::Revoked {
                            own_returned,
                            residue,
                        } => {
                            c.revoked += 1;
                            c.own += own_returned as usize;
                            c.residue += residue.len();
                        }
                    }
                }
                c.pushed += 0; // (счётчики собраны; барьер ниже)
                start.wait();
                results.lock().unwrap().push(c);
            }));
        }
        start.wait();
        let drained = t.revoke(id).unwrap().len();
        for h in handles {
            h.join().unwrap();
        }
        let all: Vec<Cnt> = std::mem::take(&mut *results.lock().unwrap());
        // Исход ровно один на сообщение.
        let outcomes: usize = all.iter().map(|c| c.pushed + c.full + c.refused + c.revoked).sum();
        assert_eq!(outcomes, senders * per_sender, "одно место исхода на сообщение");
        // Успешно вставшие: Pushed + Revoked; изъятие ровно одно:
        // teardown (drained) + самогашения чужих (residue) + свои (own).
        let entered: usize = all.iter().map(|c| c.pushed + c.revoked).sum();
        let removed: usize =
            drained + all.iter().map(|c| c.residue).sum::<usize>() + all.iter().map(|c| c.own).sum::<usize>();
        assert_eq!(
            entered, removed,
            "каждое вставшее сообщение изъято ровно один раз (LQ-учёт)"
        );
    }

    #[test]
    fn foreign_type_and_ahead_of_counter_rejected() {
        let t = ChannelTable::new(2);
        let foreign = encode_object_id(crate::kobject::SyncKObj::OBJID, 0);
        assert_eq!(ChannelTable::channel_from_object_id(foreign), None);
        for bogus in [foreign, ChannelTable::channel_object_id(5)] {
            assert_eq!(
                t.with_channel(bogus, |_| ()),
                Err(ChannelError::NoSuchChannel(bogus))
            );
        }
    }

    #[test]
    fn exhaustion_is_honest() {
        let t = ChannelTable::new(2);
        assert!(t.register(2, qid(0), qid(1)).is_ok());
        assert!(t.register(2, qid(2), qid(3)).is_ok());
        assert_eq!(t.register(2, qid(4), qid(5)), Err(ChannelError::Exhausted));
    }
}
