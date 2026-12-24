//! Нотификации: очереди ожидания (wait/signal), пробуждение с бейджами,
//! доставка между ядрами и IRQ-привязки. Капабилити-проекция —
//! [`SyncKObj`] (WAIT|SIGNAL) для очередей и [`IRQKObj`] для линий:
//! syscall-слой проверяет права по капу и приходит сюда.
//!
//! Модель (seL4-подобная, упрощённо):
//! * очередь держит слово бейджей; сигнал без ожидающих накапливает биты,
//!   следующий `wait` забирает слово сразу (без парковки);
//! * сигнал при ожидающих будит РОВНО ОДНОГО (FIFO) и отдаёт ему всё
//!   накопленное слово;
//! * бейдж доставляется в слот реестра ([`TaskRegistry::post_badge`]),
//!   задача читает его при выборе из ready-очереди
//!   ([`crate::ready_queue::Popped::badge`]).
//!
//! Ожидающие хранятся ИНТРУЗИВНО: узел (`wait_link`) внутри записи
//! реестра, список — [`LinkedList`] невладеющих [`UnsafeRef`]. Записи
//! pinned в slab'е (адрес стабилен), поэтому узлы не переездают.
//! Инвариант живучести: **запись никогда не освобождается, пока её узел
//! в списке** — [`NotificationTable::reap`] отцепляет узел до возврата
//! бокса вызывающему; и `signal`, и `reap` трогают список только под
//! локом своей очереди, поэтому «узел в списке ⟹ запись жива» holds.
//! Отсюда же: снимать припаркованную задачу можно ТОЛЬКО через `reap`
//! (прямой [`TaskRegistry::exit`] оставит в списке висящий узел —
//! debug-assert это ловит).
//!
//! Межъядерность: сигнал с чужого ядра не трогает чужую ready-очередь
//! (она приватна home-ядру) — wake кладётся в mailbox home-ядра + IPI
//! ([`IpiKick`]); home забирает их в [`NotificationTable::drain_wakes`]
//! (диспетчер зовёт на входящий IPI и перед pick_next).
//!
//! PI-очереди: рядом с FIFO-нотификациями живут приоритетные очереди
//! (интрузивный [`RBTree`], ключ `(prio, stamp)`) — для объектов вроде
//! мьютексов с приоритетным наследованием: будить надо старшего из
//! ждущих, а boost владельца (`set_temporary_priority` из
//! `TaskDescriptor`) = снятие узла и повторная вставка за O(log n) без
//! аллокаций — ровно то, ради чего дерево интрузивное. Id PI-очередей
//! продолжают общее пространство [`WaitQueueId`] (диапазон после FIFO),
//! поэтому `TaskState::Blocked { queue }` однозначно разрешается в
//! таблицу. Boost по своей природе кросс-ядерный (ждущий и владелец на
//! разных ядрах) — запись обновляется через
//! [`TaskRegistry::update_task`] без owner-проверки, под локом
//! PI-очереди (порядок queue→registry сохранён).
//!
//! Дисциплина локов: лок очереди → лок реестра разрешён (только в
//! [`NotificationTable::wait`], чтобы блокировка записи и постановка в
//! список ожидающих были атомарны относительно signal); обратный порядок
//! запрещён — signal, reap и drain берут лок реестра только отпустив лок
//! очереди. Мёртвых циклов нет: реестр never берёт лок очередей.
//!
//! [`SyncKObj`]: system_types::kobject::SyncKObj
//! [`IRQKObj`]: system_types::kobject::IRQKObj

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use intrusive_collections::{KeyAdapter, LinkedList, RBTree, UnsafeRef, intrusive_adapter};
use ksync::Mutex;

use system_types::capability::{
    KernelObjectIndex, decode_object_index, decode_object_type, encode_object_id,
};
use system_types::kobject::{IRQKObj, SyncKObj};
use system_types::task::{TaskId, TaskState, WaitQueueId};
use system_types::traits::arch::Arch;
use system_types::traits::irq::{CpuId, IrqId};

use crate::registry::{RecordBox, RegistryError, TaskRecord, TaskRegistry, WakeOutcome};

/// Межъядерный пинок: диспетчер home-ядра должен быть разбужен, чтобы
/// обработать mailbox. Реализация шлёт reschedule-IPI
/// (`LocalIntc::send_ipi`, готовый адаптер — [`crate::ipi::IntcKick`]);
/// в однопоточных тестах — [`NoKick`].
pub trait IpiKick: Send + Sync {
    fn kick(&self, cpu: CpuId);
}

/// Заглушка для single-core/тестов: mailbox и так дренируется следующим
/// проходом диспетчера.
pub struct NoKick;

impl IpiKick for NoKick {
    fn kick(&self, _cpu: CpuId) {}
}

// Интрузивный адаптер: список держит невладеющие UnsafeRef на записи
// реестра (владелец — slab-бокс в директории). Узел — поле wait_link.
intrusive_adapter!(
    pub(crate) WaitAdapter<A> = UnsafeRef<TaskRecord<A>>: TaskRecord<A> { wait_link => intrusive_collections::LinkedListLink } where A: Arch
);

// Адаптер PI-дерева: узел — поле pi_link, ключ — (приоритет, штамп).
intrusive_adapter!(
    pub(crate) PiAdapter<A> = UnsafeRef<TaskRecord<A>>: TaskRecord<A> { pi_link => intrusive_collections::RBTreeLink } where A: Arch
);

impl<'a, A: Arch> KeyAdapter<'a> for PiAdapter<A> {
    type Key = (usize, u64);

    fn get_key(&self, rec: &'a TaskRecord<A>) -> Self::Key {
        // Меньший prio = выше приоритет (минимум дерева — старший ждущий);
        // stamp разруливает равные приоритеты в FIFO.
        (rec.prio, rec.pi_stamp)
    }
}

/// Состояние одной очереди ожидания.
struct WaitQueueState<A: Arch> {
    /// Поколение слота: растёт при каждом освобождении (`free_queue`);
    /// операция с id другого поколения — отказ `NoQueue`.
    generation: u32,
    /// Накопленное слово бейджей (под локом очереди).
    badge_word: usize,
    /// Ожидающие задачи, FIFO; узлы живут в записях реестра.
    waiters: LinkedList<WaitAdapter<A>>,
}

/// Состояние одной приоритетной (PI) очереди: дерево по ключу
/// `(prio, stamp)`, минимум = старший ждущий (FIFO при равенстве).
/// Состояние одной приоритетной (PI) очереди: дерево по ключу
/// `(prio, stamp)`, минимум = старший ждущий (FIFO при равенстве).
///
/// `holder` живёт ЗДЕСЬ, а не в объекте-владельце блокировки: только лок
/// очереди делает атомарными пары «взять или встать в дерево» и «отдать и
/// выбрать преемника». Вынеси держателя наружу — и между наблюдением «занято»
/// и вставкой в дерево `lock_release` успел бы разбудить пустое дерево, а
/// парковщик уснул бы навсегда (lost wakeup). Та же причина, по которой
/// `badge_word` живёт под локом очереди, а не в задаче.
struct PiState<A: Arch> {
    tree: RBTree<PiAdapter<A>>,
    next_stamp: u64,
    /// Держатель PI-блокировки; None — блокировка свободна.
    holder: Option<TaskId>,
}

// SAFETY: список держит невладеющие UnsafeRef на записи, которые
// pinned в slab'е реестра; единственный доступ к списку и разыменование
// узлов — под локом этой очереди, а запись не освобождается, пока её узел
// связан (инвариант модуля: reap отцепляет узел до drop'а бокса). Через
// границу ядра/потока состояние переезжает только внутри Mutex, т.е.
// с эксклюзивным доступом.
unsafe impl<A: Arch> Send for WaitQueueState<A> where A::Context: Send {}
unsafe impl<A: Arch> Sync for WaitQueueState<A> where A::Context: Send + Sync {}

// SAFETY: те же основания, что у WaitQueueState — невладеющие UnsafeRef
// на pinned-записи, доступ и разыменование строго под локом очереди,
// освобождение записи только после unlink (reap).
unsafe impl<A: Arch> Send for PiState<A> where A::Context: Send {}
unsafe impl<A: Arch> Sync for PiState<A> where A::Context: Send + Sync {}

/// Куда идёт сигнал линии.
pub enum IrqTarget {
    /// Хендл сна: signal(qid, badge).
    Sleep(WaitQueueId),
    /// IPC-канал: сообщение `(irq, badge)` + пробуждение получателя и
    /// нотификации приёмника. Привязка держит `Arc` канала — IRQ-путь
    /// не берёт ни слот-лок таблицы каналов, ни `Arc::clone`, а канал не
    /// освободится под обработчиком.
    Channel(alloc::sync::Arc<system_types::channel::KernelChannel>),
}

/// Привязка IRQ-линии: сигнал линии доставляется в цель с бейджем.
pub struct IrqBinding {
    pub target: IrqTarget,
    pub badge: usize,
}

/// Исход [`NotificationTable::lock_acquire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockOutcome {
    /// Вызывающий стал держателем.
    Acquired,
    /// Вызывающий уже держит блокировку: она НЕ рекурсивна.
    AlreadyHolder,
    /// Задача припаркована в дереве; `holder` — кого бустить.
    ///
    /// Бустить нужно СТРОГО снаружи лока очереди: `boost` сам берёт лок той
    /// очереди, в которой припаркована цель, и вложенность двух PI-очередей
    /// дала бы мёртвый цикл при встречном порядке. Внешний вызов заодно даёт
    /// цепочечный PI бесплатно — `change_prio` переставляет запись в чужом
    /// дереве, ничего нашего не удерживая.
    Parked { holder: TaskId },
}

/// Исход [`NotificationTable::lock_release`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockRelease {
    /// true, если вызывающий действительно был держателем.
    pub released: bool,
    /// Кому блокировка передана (handoff); None — ждущих не осталось.
    pub woken: Option<TaskId>,
}
/// What cuts a wait short besides a kill.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Park {
    /// Nothing.
    Deaf,
    /// `TASK_INTERRUPT` and `TASK_KICK`.
    Sleep,
    /// `TASK_INTERRUPT` only; the woken task runs its call again.
    Ipc,
}

/// Исход [`NotificationTable::wait`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    /// Слово бейджей было накоплено: забрали сразу, задача НЕ парковалась
    /// (остаётся Running) — сисколл возвращает бейдж. Ноль — слова нет, но
    /// ждать уже нечего ([`NotificationTable::wait_ipc`]).
    Delivered(usize),
    /// Задача переведена в Blocked и стоит в списке ожидания; разбудит
    /// [`NotificationTable::signal`] / [`NotificationTable::signal_irq`].
    Parked,
    /// Прерываемое ожидание нашло защёлку `TASK_INTERRUPT`: защёлка
    /// снята, задача НЕ парковалась (остаётся Running).
    Interrupted,
}

/// Отчёт [`NotificationTable::signal`] — для диспетчера и тестов.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignalReport {
    /// Кому досталось слово бейджей (None — ожидающих не было, биты
    /// накопились в слове очереди).
    pub woken: Option<TaskId>,
    /// Доставленное слово бейджей.
    pub badge: usize,
    /// Wake ушёл в mailbox другого ядра (был послан IPI).
    pub cross_core: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NotifyError {
    /// Такой очереди не существует (не выделена или id вне диапазона).
    NoQueue(WaitQueueId),
    /// Линия не привязана к очереди.
    NoBinding(IrqId),
    /// Задача не в том состоянии для этой операции (wait — не Running).
    BadState,
    /// Отказ реестра (нет записи / чужое ядро).
    Registry(RegistryError),
}

impl From<RegistryError> for NotifyError {
    fn from(e: RegistryError) -> Self {
        NotifyError::Registry(e)
    }
}

/// Глобальная таблица нотификаций: очереди ожидания, per-CPU wake-mailbox
/// и IRQ-привязки. Создаётся один раз на систему (kernel boot), живёт
/// вечно — как и остальные глобальные структуры ядра.
pub struct NotificationTable<A: Arch> {
    queues: Vec<Mutex<WaitQueueState<A>>>,
    /// Сколько FIFO-слотов когда-либо выдано (фронтир; выше — нетронутые).
    allocated: AtomicUsize,
    /// Освобождённые слоты (их поколение уже поднято `free_queue`).
    free: Mutex<Vec<usize>>,
    /// PI-очереди: id продолжаются ПОСЛЕ FIFO-диапазона
    /// (`queues.len() + m`) — общее пространство WaitQueueId, чтобы
    /// `Blocked { queue }` однозначно разрешался в таблицу.
    pi: Vec<Mutex<PiState<A>>>,

    pi_allocated: AtomicUsize,
    /// Per-CPU inbox задач, разбуженных чужим ядром: home-диспетчер
    /// забирает их в drain_wakes и легализует в свою ready-очередь.
    mailboxes: Vec<Mutex<VecDeque<TaskId>>>,
    /// Привязки IRQ-линий, индекс = IrqId.
    irq_bindings: Vec<Mutex<Option<IrqBinding>>>,

    kick: Box<dyn IpiKick>,
}

/// Общая часть парковки в PI-дерево: вызывается ПОД локом очереди, чтобы
/// «решил ждать» и «встал в дерево» были атомарны относительно
/// `wake_best`/`lock_release`. Возвращает false, если задача не была Running.
fn park_pi_under_lock<A: Arch>(
    reg: &TaskRegistry<A>,
    st: &mut PiState<A>,
    qid: WaitQueueId,
    cpu: CpuId,
    id: TaskId,
) -> Result<bool, NotifyError> {
    let mut parked = false;
    reg.with_task_mut(cpu, id, |rec| {
        if matches!(rec.task.state, TaskState::Running) {
            rec.task.transition_running_to_blocked(qid);
            rec.pi_stamp = st.next_stamp;
            st.next_stamp += 1;
            // SAFETY: как в wait(): запись pinned и жива до reap (он
            // отцепляет узел под этим же локом); UnsafeRef невладеющий.
            st.tree
                .insert(unsafe { UnsafeRef::from_raw(rec as *const TaskRecord<A>) });
            parked = true;
        }
    })?;
    Ok(parked)
}
impl<A: Arch> NotificationTable<A> {
    pub fn new(
        cpu_count: usize,
        max_queues: usize,
        max_pi_queues: usize,
        max_irqs: usize,
        kick: Box<dyn IpiKick>,
    ) -> Self {
        Self::new_with_task_limit(cpu_count, max_queues, max_pi_queues, max_irqs, 4096, kick)
    }

    /// The mailbox has at most one entry per registry slot on each CPU.
    /// Reserve that bound at construction, not when a dying process
    /// wakes a foreign waiter. max_tasks must cover the registry size.
    pub fn new_with_task_limit(
        cpu_count: usize,
        max_queues: usize,
        max_pi_queues: usize,
        max_irqs: usize,
        max_tasks: usize,
        kick: Box<dyn IpiKick>,
    ) -> Self {
        Self {
            queues: (0..max_queues)
                .map(|_| {
                    Mutex::new(WaitQueueState {
                        generation: 0,
                        badge_word: 0,
                        waiters: LinkedList::new(WaitAdapter::NEW),
                    })
                })
                .collect(),
            allocated: AtomicUsize::new(0),
            free: Mutex::new(Vec::with_capacity(max_queues)),
            pi: (0..max_pi_queues)
                .map(|_| {
                    Mutex::new(PiState {
                        tree: RBTree::new(PiAdapter::NEW),
                        next_stamp: 0,
                        holder: None,
                    })
                })
                .collect(),
            pi_allocated: AtomicUsize::new(0),
            mailboxes: (0..cpu_count)
                .map(|_| Mutex::new(VecDeque::with_capacity(max_tasks)))
                .collect(),
            irq_bindings: (0..max_irqs).map(|_| Mutex::new(None)).collect(),
            kick,
        }
    }

    // ---------- Аллокация и капитабилити-проекция ----------

    /// Выделить очередь ожидания: сначала освобождённый слот (в его
    /// новом поколении), иначе следующий нетронутый; предел — честный
    /// отказ (None).
    pub fn alloc_queue(&self) -> Option<WaitQueueId> {
        if let Some(index) = self.free.lock().pop() {
            let generation = self.queues[index].lock().generation;
            return Some(WaitQueueId::new(index, generation));
        }
        // CAS-цикл: два ядра могут аллоцировать одновременно; spurious
        // failure слабой операции просто перечитывает счётчик.
        loop {
            let n = self.allocated.load(Ordering::Relaxed);
            if n >= self.queues.len() {
                return None;
            }
            if self
                .allocated
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Some(WaitQueueId::new(n, 0));
            }
        }
    }

    /// Освободить FIFO-очередь: поколение растёт (все копии id гаснут),
    /// накопленное слово сбрасывается, слот уходит в список свободных.
    /// `false` — id устарел, это PI-очередь или на очереди ещё есть
    /// ждущие (вызывающий обязан сперва разбудить всех: освобождение
    /// очереди со спящими оставило бы их без пробуждения навсегда).
    pub fn free_queue(&self, qid: WaitQueueId) -> bool {
        let Ok(queue) = self.queue(qid) else {
            return false;
        };
        {
            let mut st = queue.lock();
            if st.generation != qid.generation() || !st.waiters.is_empty() {
                return false;
            }
            st.generation = st.generation.wrapping_add(1) & WaitQueueId::GENERATION_MASK;
            st.badge_word = 0;
        }
        self.free.lock().push(qid.index());
        true
    }

    /// Сколько FIFO-очередей сейчас занято (диагностика).
    pub fn queues_in_use(&self) -> usize {
        self.allocated.load(Ordering::Acquire) - self.free.lock().len()
    }

    /// Выделить PI-очередь: id продолжает FIFO-диапазон (общее
    /// пространство [`WaitQueueId`]).
    pub fn alloc_pi_queue(&self) -> Option<WaitQueueId> {
        loop {
            let n = self.pi_allocated.load(Ordering::Relaxed);
            if n >= self.pi.len() {
                return None;
            }
            if self
                .pi_allocated
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Some(WaitQueueId::new(self.queues.len() + n, 0));
            }
        }
    }

    /// Global object id очереди для владельческой записи процесса
    /// (`Process::insert_owned::<SyncKObj>`): тип KOBJ + индекс очереди.
    pub fn sync_object_id(qid: WaitQueueId) -> usize {
        encode_object_id(SyncKObj::OBJID, qid.0)
    }

    /// Обратная проекция: object id из капа → очередь, если это SyncKObj.
    /// Права (WAIT/SIGNAL) проверяет syscall-слой по
    /// [`system_types::capability::CapabilityReference`], не мы.
    pub fn qid_from_sync_cap(object_id: usize) -> Option<WaitQueueId> {
        (decode_object_type(object_id) == SyncKObj::OBJID)
            .then(|| WaitQueueId(decode_object_index(object_id)))
    }

    /// Object id IRQ-линии для капа (`IRQKObj`), индекс = номер линии.
    pub fn irq_object_id(irq: IrqId) -> usize {
        encode_object_id(IRQKObj::OBJID, irq.as_u32() as usize)
    }

    /// Слот FIFO-очереди по ИНДЕКСУ (поколение не сверяется: отцепление
    /// припаркованной записи идёт по слоту, где она стоит). Операции,
    /// которые id приносит извне, сверяют поколение под локом
    /// ([`Self::live`]).
    fn queue(&self, qid: WaitQueueId) -> Result<&Mutex<WaitQueueState<A>>, NotifyError> {
        if qid.index() >= self.allocated.load(Ordering::Acquire) {
            return Err(NotifyError::NoQueue(qid));
        }
        Ok(&self.queues[qid.index()])
    }

    /// Лок живой очереди: слот + сверка поколения под локом.
    fn live(
        &self,
        qid: WaitQueueId,
    ) -> Result<ksync::MutexGuard<'_, WaitQueueState<A>>, NotifyError> {
        let st = self.queue(qid)?.lock();
        if st.generation != qid.generation() {
            return Err(NotifyError::NoQueue(qid));
        }
        Ok(st)
    }

    fn mailbox(&self, cpu: CpuId) -> &Mutex<VecDeque<TaskId>> {
        &self.mailboxes[cpu.as_u32() as usize]
    }

    /// Post one wake per registry slot. Under the mailbox lock, check
    /// the generation against the lock-free registry shadow before
    /// replacing an old incarnation; a delayed old wake cannot
    /// overwrite a new task's notification. No allocation at runtime.
    fn post_wake<B: Arch>(&self, reg: &TaskRegistry<B>, home: CpuId, id: TaskId) {
        {
            let mut mailbox = self.mailbox(home).lock();
            if reg.route(id) != Some(home) {
                return;
            }
            let slot = crate::registry::slot_of(id);
            if let Some(old) = mailbox.iter_mut().find(|old| crate::registry::slot_of(**old) == slot) {
                *old = id;
            } else {
                assert!(mailbox.len() < mailbox.capacity(), "mailbox must cover registry slots");
                mailbox.push_back(id);
            }
        }
        self.kick.kick(home);
    }

    fn pi_queue(&self, qid: WaitQueueId) -> Result<&Mutex<PiState<A>>, NotifyError> {
        let idx = qid
            .index()
            .checked_sub(self.queues.len())
            .ok_or(NotifyError::NoQueue(qid))?;
        if idx >= self.pi_allocated.load(Ordering::Acquire) {
            return Err(NotifyError::NoQueue(qid));
        }
        Ok(&self.pi[idx])
    }

    fn pi_queue_opt(&self, qid: WaitQueueId) -> Option<&Mutex<PiState<A>>> {
        self.pi_queue(qid).ok()
    }

    // ---------- Ожидание и пробуждение ----------

    /// Задача (обязательно Running на `cpu` — это её home) ждёт события
    /// на очереди. Накопленное слово забирается сразу без парковки;
    /// иначе запись блокируется и её узел встаёт в FIFO-список.
    ///
    /// Блокировка записи и постановка узла — под локом очереди: signal
    /// не может проскочить между ними (см. дисциплину локов в
    /// документации модуля).
    pub fn wait(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<WaitOutcome, NotifyError> {
        self.wait_with(reg, qid, cpu, id, Park::Deaf, || false)
    }

    /// То же, но прерываемое (`TASK_INTERRUPT`): накопленное слово
    /// по-прежнему выигрывает; иначе взведённая защёлка снимается и
    /// возвращается [`WaitOutcome::Interrupted`] без парковки. Проверка —
    /// под тем же апдейтом записи, что переводит задачу в Blocked, поэтому
    /// прерывание, пришедшее до парковки, не теряется.
    pub fn wait_interruptible(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<WaitOutcome, NotifyError> {
        self.wait_with(reg, qid, cpu, id, Park::Sleep, || false)
    }

    /// Прерываемое только явным `TASK_INTERRUPT`, не толчком: парковка
    /// IPC. Обмен с сервером — протокол; обрыв его посередине
    /// оставил бы поздний ответ следующему запросу.
    ///
    /// `ready` is asked under the queue's lock and says that there is no
    /// reason to sleep any more ([`WaitOutcome::Delivered`]). Two waiters
    /// that both saw an empty channel would otherwise share one wake: two
    /// signals that find nobody parked leave a single word behind.
    pub fn wait_ipc(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        cpu: CpuId,
        id: TaskId,
        ready: impl FnOnce() -> bool,
    ) -> Result<WaitOutcome, NotifyError> {
        self.wait_with(reg, qid, cpu, id, Park::Ipc, ready)
    }

    fn wait_with(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        cpu: CpuId,
        id: TaskId,
        park: Park,
        ready: impl FnOnce() -> bool,
    ) -> Result<WaitOutcome, NotifyError> {
        let mut st = self.live(qid)?;
        if st.badge_word != 0 {
            let word = core::mem::take(&mut st.badge_word);
            return Ok(WaitOutcome::Delivered(word));
        }
        if ready() {
            return Ok(WaitOutcome::Delivered(0));
        }
        // Запись ещё не блокирована — сначала легальный переход, потом
        // список ожидания (всё под локом очереди, одной операцией).
        let mut blocked = false;
        let mut interrupted = false;

        reg.with_task_mut(cpu, id, |rec| {
            if rec.task.kill_pending {
                // Приговорённая задача не засыпает: её добьёт собственная
                // безопасная точка после возврата сисколла (аудит 2026-12-19).
                interrupted = true;
            } else if park != Park::Deaf && rec.task.intr_pending {
                rec.task.intr_pending = false;
                interrupted = true;
            } else if park == Park::Sleep && rec.task.kick_ready() {
                // Толчок пришёл до парковки: не засыпать поверх него.
                interrupted = true;
            } else if matches!(rec.task.state, TaskState::Running) {
                rec.task.transition_running_to_blocked(qid);
                rec.wait_seq = rec.wait_seq.wrapping_add(1);
                rec.task.ipc_turn = (park == Park::Ipc).then_some(qid);
                // SAFETY: запись pinned в slab'е и жива, пока припаркована
                // (reap отцепляет узел до освобождения); UnsafeRef
                // невладеющий —Drop записи остаётся за slab-боксом.
                st.waiters
                    .push_back(unsafe { UnsafeRef::from_raw(rec as *const TaskRecord<A>) });
                blocked = true;
            }
        })?;
        if interrupted {
            return Ok(WaitOutcome::Interrupted);
        }
        if !blocked {
            return Err(NotifyError::BadState);
        }
        Ok(WaitOutcome::Parked)
    }

    /// `TASK_INTERRUPT`: взвести защёлку и, если задача припаркована в
    /// FIFO-очереди ожидания, снять её оттуда и разбудить.
    ///
    /// * Приговорённая (`kill_pending`) задача не трогается — kill
    ///   сильнее.
    /// * Припаркованная IPC-путём (`ipc_turn`): защёлка остаётся,
    ///   сисколл переисполнится, сначала заберёт данные (они выигрывают),
    ///   иначе его прерываемая парковка заберёт защёлку.
    /// * Припаркованная SLEEP/FUTEX: защёлка снимается здесь, результат
    ///   ожидания — `intr_badge`.
    /// * Задача, которую успел разбудить signal/будильник (`cancel_wait`
    ///   вернул `false`), не будится второй раз: защёлка прервёт
    ///   следующее ожидание.
    ///
    /// Возврат: разбуженная задача (если будили).
    pub fn interrupt(
        &self,
        reg: &TaskRegistry<A>,
        id: TaskId,
        intr_badge: usize,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<Option<TaskId>, RegistryError> {
        let mut parked: Option<(WaitQueueId, u64, bool)> = None;
        let mut doomed = false;
        reg.update_task(id, |rec| {
            if rec.task.kill_pending {
                doomed = true;
                return;
            }
            rec.task.intr_pending = true;
            if let TaskState::Blocked { queue } = rec.task.state {
                parked = Some((queue, rec.wait_seq, rec.task.ipc_turn.is_some()));
            }
        })?;
        if doomed {
            return Ok(None);
        }
        // Реестровый лок отпущен: cancel_wait берёт лок очереди, затем реестр.
        let Some((queue, seq, restart)) = parked else {
            return Ok(None);
        };
        self.unpark(reg, id, queue, seq, restart, intr_badge, local_cpu, local_q)
    }

    /// Толчок потоку (`TASK_KICK`): разбудить из SLEEP/FUTEX-парковки.
    /// Защёлку не взводит (её забрал бы посторонний IPC) и IPC-парковку
    /// не трогает — см. [`Self::wait_ipc`]. Гонку «толчок
    /// до парковки» закрывает проверка `kick_ready` в самой парковке.
    /// Пинок ядру напрямую (PLAN 5.3, 2026-12-12): `TASK_KICK` задачи,
    /// бегущей на ДРУГОМ ядре, — wake-IPI заставляет то ядро пройти
    /// диспетчер (доставка толчка в кадр текущей задачи), не дожидаясь
    /// его ближайшего тика.
    pub fn kick_cpu(&self, cpu: CpuId) {
        self.kick.kick(cpu);
    }

    pub fn interrupt_for_kick(
        &self,
        reg: &TaskRegistry<A>,
        id: TaskId,
        intr_badge: usize,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<Option<TaskId>, RegistryError> {
        let mut parked: Option<(WaitQueueId, u64)> = None;
        reg.update_task(id, |rec| {
            if !rec.task.kick_ready() || rec.task.ipc_turn.is_some() {
                return;
            }
            if let TaskState::Blocked { queue } = rec.task.state {
                parked = Some((queue, rec.wait_seq));
            }
        })?;
        let Some((queue, seq)) = parked else {
            return Ok(None);
        };
        // Запись ожидания та же (seq) — значит и вид парковки тот же.
        self.unpark(reg, id, queue, seq, false, intr_badge, local_cpu, local_q)
    }

    #[allow(clippy::too_many_arguments)]
    fn unpark(
        &self,
        reg: &TaskRegistry<A>,
        id: TaskId,
        queue: WaitQueueId,
        seq: u64,
        restart: bool,
        intr_badge: usize,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<Option<TaskId>, RegistryError> {
        if !self.cancel_wait(reg, id, queue, seq) {
            return Ok(None); // signal/будильник выиграли: защёлка ждёт следующего
        }
        if !restart {
            // Защёлка (если её взвёл `interrupt`) потрачена этим обрывом.
            let _ = reg.update_task(id, |rec| rec.task.intr_pending = false);
            reg.post_badge(id, intr_badge);
        }
        match reg.try_wake(id) {
            WakeOutcome::Awoke { home } => {
                if home != local_cpu {
                    self.post_wake(reg, home, id);
                } else {
                    let _ = local_q.enqueue_wake(reg, home, id);
                }
                Ok(Some(id))
            }
            _ => Ok(None),
        }
    }

    /// Сигнал на очередь: накопить бейдж, разбудить одного ожидающего
    /// (FIFO) и отдать ему всё слово. Доставка: home == local_cpu —
    /// сразу в `local_q`; иначе mailbox home-ядра + IPI. Вызывается из
    /// syscall-контекста процесса (проверка права SIGNAL — на syscall-слое).
    pub fn signal(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        badge: usize,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<SignalReport, NotifyError> {
        let queue = self.queue(qid)?;
        loop {
            // Под локом очереди: OR бейджа + выбор живого ожидающего +
            // изъятие слова — атомарно относительно других signal/wait.
            let picked = {
                let mut st = queue.lock();
                if st.generation != qid.generation() {
                    // Очередь освобождена (и, может быть, уже чужая):
                    // сигнал устаревшего id — никому.
                    return Err(NotifyError::NoQueue(qid));
                }
                st.badge_word |= badge;
                let mut picked = None;
                while let Some(ur) = st.waiters.pop_front() {
                    // SAFETY: узел только что отцеплен pop'ом; запись жива —
                    // освобождение (reap) отцепляет узел под этим же локом
                    // и до drop'а бокса, значит пока мы держим лок,
                    // связанный узел указывает на живую запись.
                    let wid = ur.id;
                    if reg.route(wid).is_some() {
                        picked = Some((wid, core::mem::take(&mut st.badge_word)));
                        break;
                    }
                    // Мёртвый ожидающий удалён из списка навсегда (pop) —
                    // мусор не накапливается.
                }
                picked
            };
            let Some((id, word)) = picked else {
                return Ok(SignalReport::default());
            };

            reg.post_badge(id, word);

            match reg.try_wake(id) {
                WakeOutcome::Awoke { home } => {
                    let cross_core = home != local_cpu;
                    if cross_core {
                        self.post_wake(reg, home, id);
                    } else {
                        // Home-ядро само легализует Blocked → Ready → очередь.
                        let _ = local_q.enqueue_wake(reg, home, id);
                    }
                    return Ok(SignalReport {
                        woken: Some(id),
                        badge: word,
                        cross_core,
                    });
                }
                // Редкая гонка (задачу успели разбудить/снять другим
                // путём): вернуть слово и попробовать следующего.
                _ => {
                    let mut st = queue.lock();
                    if st.generation == qid.generation() {
                        st.badge_word |= word;
                    }
                    continue;
                }
            }
        }
    }

    /// Припарковать задачу в PI-очереди (ожидание мьютекс-подобного
    /// объекта): Running → Blocked{qid}, узел встаёт в дерево по ключу
    /// `(prio, stamp)`. Вызывается home-ядром из syscall-пути; атомарность
    /// «блокировка + постановка» — под локом очереди (та же дисциплина,
    /// что в [`NotificationTable::wait`]).
    pub fn park_pi(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), NotifyError> {
        let pq = self.pi_queue(qid)?;

        let mut st = pq.lock();
        if !park_pi_under_lock(reg, &mut st, qid, cpu, id)? {
            return Err(NotifyError::BadState);
        }
        Ok(())
    }

    /// Разбудить СТАРШЕГО ждущего (минимум дерева: меньший prio, при
    /// равенстве — раньше припаркованный). Бейджей у PI-очередей нет
    /// (`badge` в отчёте всегда 0); доставка идентична [`signal`]:
    /// локальный enqueue или mailbox + IPI.
    pub fn wake_best(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<SignalReport, NotifyError> {
        let pq = self.pi_queue(qid)?;

        loop {
            let picked = {
                let mut st = pq.lock();
                let mut picked = None;
                loop {
                    let mut cur = st.tree.front_mut();
                    if cur.is_null() {
                        break;
                    }
                    // SAFETY: remove отцепляет узел; запись жива — reap
                    // отцепляет узел под этим же локом и до drop'а бокса.
                    let Some(ur) = cur.remove() else { break };
                    let id = ur.id;
                    if reg.route(id).is_some() {
                        picked = Some(id);
                        break;
                    }
                    // Мёртвый ждущий удалён из дерева навсегда.
                }
                picked
            };
            let Some(id) = picked else {
                return Ok(SignalReport::default());
            };
            match reg.try_wake(id) {
                WakeOutcome::Awoke { home } => {
                    let cross_core = home != local_cpu;
                    if cross_core {
                        self.post_wake(reg, home, id);
                    } else {
                        let _ = local_q.enqueue_wake(reg, home, id);
                    }
                    return Ok(SignalReport {
                        woken: Some(id),
                        badge: 0,
                        cross_core,
                    });
                }
                // Редкая гонка: попробовать следующего ждущего.
                _ => continue,
            }
        }
    }

    // ---------- PI-блокировка (мьютекс-подобный объект) ----------
    //
    // Держатель хранится в `PiState`, поэтому и взятие, и отдача атомарны
    // относительно парковки: lost wakeup невозможен без отдельного флага
    // «идёт передача». Буст держателя делает ВЫЗЫВАЮЩИЙ и строго снаружи
    // лока очереди — см. `LockOutcome::Parked`.

    /// Взять PI-блокировку: либо стать держателем, либо встать в дерево.
    ///
    /// Мёртвый держатель перехватывается на месте (проверка `route` — чтение
    /// теневого слова, без лока реестра): kill-пути, который снял бы
    /// блокировку за умершего, в ядре пока нет.
    pub fn lock_acquire(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<LockOutcome, NotifyError> {
        let pq = self.pi_queue(qid)?;
        let mut st = pq.lock();

        if let Some(h) = st.holder
            && reg.route(h).is_none()
        {
            st.holder = None;
        }
        match st.holder {
            None => {
                st.holder = Some(id);
                Ok(LockOutcome::Acquired)
            }
            Some(h) if h == id => Ok(LockOutcome::AlreadyHolder),
            Some(h) => {
                if !park_pi_under_lock(reg, &mut st, qid, cpu, id)? {
                    return Err(NotifyError::BadState);
                }
                Ok(LockOutcome::Parked { holder: h })
            }
        }
    }

    /// Отдать PI-блокировку и передать её лучшему ждущему (handoff).
    ///
    /// Преемник выбирается и записывается в `holder` ПОД локом очереди, а
    /// пробуждение доставляется уже без него. Поэтому блокировку нельзя
    /// перехватить в окне между «отдал» и «разбудил»: новый `lock_acquire`
    /// увидит `holder == Some(преемник)` и встанет в дерево. Без handoff
    /// буст терял бы смысл — шустрая задача успевала бы проскочить раньше
    /// разбуженного старшего.
    pub fn lock_release(
        &self,
        reg: &TaskRegistry<A>,
        qid: WaitQueueId,
        cpu: CpuId,
        id: TaskId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<LockRelease, NotifyError> {
        let pq = self.pi_queue(qid)?;
        // Право на отдачу проверяется один раз: повторные заходы в цикл —
        // это уже выбор преемника, а не новая попытка отдать.
        let mut verified = false;

        loop {
            let picked = {
                let mut st = pq.lock();
                if !verified {
                    if st.holder != Some(id) {
                        return Ok(LockRelease {
                            released: false,
                            woken: None,
                        });
                    }
                    verified = true;
                }
                let mut picked = None;
                loop {
                    let mut cur = st.tree.front_mut();
                    if cur.is_null() {
                        break;
                    }
                    // SAFETY: как в wake_best — remove отцепляет узел, запись
                    // жива до reap, который отцепляет узел под этим же локом.
                    let Some(ur) = cur.remove() else { break };
                    let cand = ur.id;
                    if reg.route(cand).is_some() {
                        picked = Some(cand);
                        break;
                    }
                    // Мёртвый ждущий удалён из дерева навсегда.
                }
                st.holder = picked;
                picked
            };

            let Some(next) = picked else {
                return Ok(LockRelease {
                    released: true,
                    woken: None,
                });
            };

            match reg.try_wake(next) {
                WakeOutcome::Awoke { home } => {
                    let cross_core = home != cpu;
                    if cross_core {
                        self.post_wake(reg, home, next);
                    } else {
                        let _ = local_q.enqueue_wake(reg, home, next);
                    }
                    return Ok(LockRelease {
                        released: true,
                        woken: Some(next),
                    });
                }
                // Редкая гонка: ждущий перестал быть Blocked. Сбрасываем
                // holder, если он всё ещё на него указывает, и берём следующего.
                _ => {
                    let mut st = pq.lock();
                    if st.holder == Some(next) {
                        st.holder = None;
                    }
                }
            }
        }
    }

    /// Текущий держатель PI-блокировки.
    ///
    /// Нужен вызывающему для сверки ПОСЛЕ буста: держатель мог отдать
    /// блокировку между нашей парковкой и бустом, и тогда лишний буст надо
    /// снять через `unboost`. Без сверки задача осталась бы с завышенным
    /// приоритетом навсегда.
    pub fn lock_holder(&self, qid: WaitQueueId) -> Option<TaskId> {
        let Ok(pq) = self.pi_queue(qid) else {
            return None;
        };
        pq.lock().holder
    }
    /// Priority inheritance: установить задаче новый эффективный
    /// приоритет. Если она припаркована в PI-очереди — узел снимается с
    /// дерева и вставляется обратно с новым ключом, O(log n) без
    /// аллокаций (весь смысл интрузивного дерева). Звать можно с ЛЮБОГО
    /// ядра: запись обновляется через [`TaskRegistry::update_task`],
    /// дерево — под локом PI-очереди (порядок queue→registry сохранён).
    ///
    /// Возвращает true, если задача стояла в PI-очереди (дерево
    /// переставлено). Очередь готовых переставит задачу сама: реестр
    /// отметит её CPU ([`TaskRegistry::take_new_prio`]).
    pub fn boost(
        &self,
        reg: &TaskRegistry<A>,
        id: TaskId,
        new_prio: usize,
    ) -> Result<bool, NotifyError> {
        self.change_prio(reg, id, move |rec| rec.prio = new_prio)
    }

    /// Снять наследование: вернуть базовый приоритет
    /// ([`TaskRecord::base_prio`]) с той же перестановкой дерева.
    pub fn unboost(&self, reg: &TaskRegistry<A>, id: TaskId) -> Result<bool, NotifyError> {
        self.change_prio(reg, id, |rec| rec.prio = rec.base_prio)
    }

    fn change_prio(
        &self,
        reg: &TaskRegistry<A>,
        id: TaskId,
        set: impl FnOnce(&mut TaskRecord<A>),
    ) -> Result<bool, NotifyError> {
        // Не припаркована или стоит в FIFO-очереди (её порядок от
        // приоритета не зависит) — просто обновить запись и тень.
        let Some(pq) = reg.blocked_queue(id).and_then(|qid| self.pi_queue_opt(qid)) else {
            reg.update_task(id, set).map_err(NotifyError::Registry)?;

            return Ok(false);
        };

        let mut st = pq.lock();

        let mut ptr: *const TaskRecord<A> = core::ptr::null();
        let mut in_tree = false;

        reg.update_task(id, |rec| {
            set(rec);
            ptr = rec as *const TaskRecord<A>;
            in_tree = rec.pi_link.is_linked();
        })
        .map_err(NotifyError::Registry)?;

        if in_tree {
            // SAFETY: под локом дерева; is_linked проверен там же, запись
            // жива (в директории). Ключ уже изменён — поэтому снятие
            // идёт по указателю (cursor не смотрит на ключ), а вставка
            // обратно кладёт узел на новое место.
            unsafe { st.tree.cursor_mut_from_ptr(ptr) }.remove();
            st.tree.insert(unsafe { UnsafeRef::from_raw(ptr) });
        }
        Ok(true)
    }

    /// Полное снятие задачи: unlink из wait-очереди (если припаркована)
    /// + exit из реестра. ЕДИНСТВЕННЫЙ безопасный способ снять
    ///   припаркованную задачу: узел отцепляется до изъятия записи из
    ///   директории, поэтому в списке никогда не оказывается указателя на
    ///   освобождённый slab-слот (прямой [`TaskRegistry::exit`]
    ///   припаркованной задачи ловится debug-assert'ом).
    ///
    /// Порядок: прочитать `Blocked{queue}` и указатель на запись под
    /// локом реестра → отцепить узел под локом очереди (запись ещё жива
    /// и в директории) → exit. Гонка с конкурентным `signal` безопасна:
    /// если он успел pop'нуть узел первым, `is_linked()` вернёт false и
    /// unlink пропустится; дальнейший wake упрётся в удалённую запись
    /// (Unknown) и будет выброшен.
    pub fn reap(
        &self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        id: TaskId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<RecordBox<A>, RegistryError> {
        let mut parked = None;
        reg.with_task_mut(cpu, id, |rec| parked = Self::parked_in(rec))?;
        self.unlink_parked(parked);
        let mut dead = reg.exit(cpu, id)?;
        self.bequeath_turn(reg, &mut dead, cpu, local_q);
        Ok(dead)
    }

    /// The queue the task is blocked on, and its record, which stays where
    /// it is until `exit`.
    fn parked_in(rec: &TaskRecord<A>) -> Option<(WaitQueueId, *const TaskRecord<A>)> {
        match rec.task.state {
            TaskState::Blocked { queue } => Some((queue, rec as *const TaskRecord<A>)),
            _ => None,
        }
    }

    /// Take a record out of the queue it is parked in, if a wake has not
    /// done it already.
    fn unlink_parked(&self, parked: Option<(WaitQueueId, *const TaskRecord<A>)>) {
        let Some((qid, ptr)) = parked else { return };
        // Id общий для FIFO и PI — диапазон однозначно говорит,
        // где отцеплять: PI-дерево или FIFO-список.
        if let Some(pq) = self.pi_queue_opt(qid) {
            let mut st = pq.lock();
            // SAFETY: как в FIFO-ветке — запись жива (exit после), лок
            // очереди держим, конкурентный wake_best не вклинится.
            if unsafe { &(*ptr).pi_link }.is_linked() {
                unsafe { st.tree.cursor_mut_from_ptr(ptr) }.remove();
            }
        } else if let Ok(q) = self.queue(qid) {
            let mut st = q.lock();
            // SAFETY: ptr указывает на живую запись (она ещё в
            // директории, exit после), припаркованную ровно в этой
            // очереди; и чтение is_linked, и cursor — под локом
            // очереди, конкурентный pop сюда не вклинится.
            if unsafe { &(*ptr).wait_link }.is_linked() {
                unsafe { st.waiters.cursor_mut_from_ptr(ptr) }.remove();
            }
        }
    }

    /// See [`Self::pass_turn`]. A task that dies in the queue has had no
    /// wake; passing one on all the same costs a waiter one look.
    fn bequeath_turn(
        &self,
        reg: &TaskRegistry<A>,
        dead: &mut RecordBox<A>,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) {
        if let Some(turn) = dead.task.ipc_turn.take() {
            self.pass_turn(reg, turn, local_cpu, local_q);
        }
    }

    /// Таймаут ожидания (будильник FUTEX_WAIT): снять задачу с FIFO
    /// очереди `qid`, если она всё ещё ждёт именно там. `true` —
    /// узел отцеплен, будить обязан вызвавший (бейдж таймаута +
    /// `try_wake`). `false` — signal успел первым (узел уже снят pop'ом)
    /// или задача ждёт другого: будильник устарел и ничего не делает.
    ///
    /// Без этого шага будильник будил задачу, оставляя узел в
    /// `waiters`, и следующий `wait` вставлял его второй раз (паника
    /// intrusive-collections «already linked»). Порядок локов — как у
    /// [`Self::wait`]: очередь, затем реестр.
    ///
    /// `seq` is the wait the alarm belongs to ([`TaskRegistry::arm_alarm`]):
    /// a task that was woken and parked again on the same queue is in a
    /// newer wait, and the old alarm must not cut it short.
    pub fn cancel_wait(
        &self,
        reg: &TaskRegistry<A>,
        id: TaskId,
        qid: WaitQueueId,
        seq: u64,
    ) -> bool {
        let Ok(queue) = self.queue(qid) else {
            return false;
        };
        let mut st = queue.lock();
        let mut unlinked = false;
        let _ = reg.update_task(id, |rec| {
            if rec.alarm.is_set() && rec.alarm.seq == seq {
                rec.alarm = crate::registry::AlarmCookie::NONE;
            }
            if matches!(rec.task.state, TaskState::Blocked { queue } if queue == qid)
                && rec.wait_seq == seq
                && rec.wait_link.is_linked()
            {
                // SAFETY: запись жива (мы под локом реестра) и связана
                // ровно в этой очереди, лок которой держим.
                unsafe { st.waiters.cursor_mut_from_ptr(rec as *const TaskRecord<A>) }.remove();
                unlinked = true;
            }
        });
        unlinked
    }

    /// Шаг 24 (TASK_KILL): то же без owner-проверки — казнь
    /// НЕ-исполняющейся задачи из kill-очереди с ЛЮБОГО ядра: отцепить
    /// от wait-очереди (если припаркована) + `TaskRegistry::exit_any`.
    /// Локи те же, что у `reap` (реестр → очередь → реестр), owner-гейт
    /// снят: запись никем не исполняется (kill_pending держит выбор).
    pub fn reap_any(
        &self,
        reg: &TaskRegistry<A>,
        id: TaskId,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<RecordBox<A>, RegistryError> {
        let mut parked = None;
        reg.update_task(id, |rec| parked = Self::parked_in(rec))?;
        self.unlink_parked(parked);
        let mut dead = reg.exit_any(id)?;
        self.bequeath_turn(reg, &mut dead, local_cpu, local_q);
        Ok(dead)
    }

    /// Привязать IRQ-линию к очереди: обработчик линии будет делать
    /// signal(qid, badge). Badge линии обычно отличает источник
    /// (например, бит номера линии).
    pub fn bind_irq<E: From<NotifyError>>(
        &self,
        irq: IrqId,
        qid: WaitQueueId,
        badge: usize,
        configure: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        drop(self.live(qid)?);
        self.install_irq_binding(irq, IrqTarget::Sleep(qid), badge, configure)
    }

    /// Привязать IRQ-линию к IPC-каналу. При полном кольце канал
    /// хранит отложенную нотификацию отдельно для каждой линии.
    pub fn bind_irq_channel<E: From<NotifyError>>(
        &self,
        irq: IrqId,
        channel: alloc::sync::Arc<system_types::channel::KernelChannel>,
        badge: usize,
        configure: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        channel.prepare_irq_delivery(self.irq_bindings.len());
        self.install_irq_binding(irq, IrqTarget::Channel(channel), badge, configure)
    }

    fn install_irq_binding<E: From<NotifyError>>(
        &self,
        irq: IrqId,
        target: IrqTarget,
        badge: usize,
        configure: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let slot = self
            .irq_bindings
            .get(irq.as_u32() as usize)
            .ok_or(NotifyError::NoBinding(irq))?;
        let mut binding = slot.lock();
        // IRQ_BIND runs with interrupts disabled. Remote delivery waits
        // for configuration and sees either the old or the new binding.
        configure()?;
        let old = binding.replace(IrqBinding { target, badge });
        drop(binding);
        drop(old);
        Ok(())
    }

    /// Отвязать IRQ-линию.
    pub fn unbind_irq(&self, irq: IrqId) {
        if let Some(slot) = self.irq_bindings.get(irq.as_u32() as usize) {
            let old = slot.lock().take();
            drop(old);
        }
    }

    /// Сигнал от IRQ-диспетчера (любое ядро): привязка → signal.
    /// Вызывается из обработчика линии; EOI — за IRQ-диспетчером.
    pub fn signal_irq(
        &self,
        reg: &TaskRegistry<A>,
        irq: IrqId,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> Result<SignalReport, NotifyError> {
        let slot = self
            .irq_bindings
            .get(irq.as_u32() as usize)
            .ok_or(NotifyError::NoBinding(irq))?;
        // IRQ_BIND/UNBIND run with local interrupts disabled. Waiting
        // for a remote update avoids dropping an IRQ during reconfiguration.
        let guard = slot.lock();
        let Some(b) = guard.as_ref() else {
            return Err(NotifyError::NoBinding(irq));
        };
        let badge = b.badge;
        match &b.target {
            IrqTarget::Sleep(qid) => {
                let qid = *qid;
                drop(guard);
                self.signal(reg, qid, badge, local_cpu, local_q)
            }
            IrqTarget::Channel(ch) => {
                if !ch.push_irq(irq, badge as u64) {
                    return Ok(SignalReport { woken: None, badge: 0, cross_core: false });
                }
                let (recv_q, notify) = (ch.recv_q, ch.notify_target());
                drop(guard);
                let report = self.signal(reg, recv_q, 1, local_cpu, local_q);
                if let Some((qid, nbadge)) = notify {
                    let _ = self.signal(reg, qid, nbadge, local_cpu, local_q);
                }
                report
            }
        }
    }

    /// A wake let a task out of an IPC wait for one message or one
    /// free place, and it ends without having used it: the next waiter has
    /// the wake. A waiter woken for nothing just parks again.
    pub fn pass_turn(
        &self,
        reg: &TaskRegistry<A>,
        turn: WaitQueueId,
        local_cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) {
        let _ = self.signal(reg, turn, 1, local_cpu, local_q);
    }

    /// Home-диспетчер забирает разбужённые чужими ядрами задачи из
    /// своего mailbox и легализует их в свою ready-очередь. Звать на
    /// входящий wake-IPI и перед pick_next. Возвращает число доставленных.
    pub fn drain_wakes(
        &self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        local_q: &mut impl crate::ReadyQueueOps,
    ) -> usize {
        let mut n = 0;
        loop {
            let id = { self.mailbox(cpu).lock().pop_front() };
            let Some(id) = id else { break };
            // Запись могла умереть между mailbox и drain (её сняли через
            // reap) — ошибки глушим: узла в списке уже нет, потеря
            // невозможна.
            if local_q.enqueue_wake(reg, cpu, id).is_ok() {
                n += 1;
            }
        }
        n
    }

    /// Лучший (наименьший) приоритет живых ждущих FIFO-очереди (шаг 24,
    /// PI приёма канала): None — ждущих нет. Под локом очереди; мёртвые
    /// узлы (reap между публикацией и обходом) отфильтрованы.
    pub fn best_waiter_prio(&self, qid: WaitQueueId) -> Option<usize> {
        let Ok(st) = self.live(qid) else {
            return None;
        };
        let mut best: Option<usize> = None;
        for rec in st.waiters.iter() {
            if best.is_none_or(|b| rec.prio < b) {
                best = Some(rec.prio);
            }
        }
        best
    }

    /// Отдать готовую (уже переведённую в Ready) задачу её home-ядру с
    /// чужого ядра (шаг 24: кросс-CPU `TASK_RESUME`). Сигнальный путь
    /// `try_wake` здесь не годится: он делает CAS только из Blocked, а
    /// возобновляемая задача остановлена фолтом. Почтовый ящик home-ядра
    /// + пинок IPI: home легализует запись в свою ready-очередь
    /// (`drain_wakes` → `enqueue_wake`).
    pub fn handoff_remote(&self, reg: &TaskRegistry<A>, id: TaskId, home: CpuId, from: CpuId) {
        if home == from {
            return;
        }
        self.post_wake(reg, home, id);
    }

    /// Отложить пробуждение в mailbox home-ядра + пинок (шаг 25,
    /// IRQ-путь домена MSI): адаптер `ReadyQueueOps`, который НЕ берёт
    /// лок ready-очереди. Нужно, когда обработчик IRQ не может
    /// блокироваться на локе — вложенность (MSI вектора 0x50.. поверх
    /// таймер-IRQ 0x40, держащего лок в `tick_ns`/`alarm::fire`) —
    /// дисциплина WakeDrain (полигон 2026-12-02). Home-диспетчер заберёт:
    /// входящий wake-IPI (в т.ч. self-IPI из пинка) или ближайший
    /// `pick_with_wakes` (drain идёт в диспетчере под тем же локом).
    pub fn defer_wake<B: Arch>(&self, reg: &TaskRegistry<B>, id: TaskId, home: CpuId) {
        self.post_wake(reg, home, id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockArch, cpu, task};
    use crate::ready_queue::ReadyQueue;
    use crate::registry::{AlarmCookie, SH_BLOCKED, SH_RUNNING};
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    /// Запоминает пинки для проверки межъядерной доставки.
    struct RecordingKickVec(Arc<Mutex<Vec<u32>>>);
    impl IpiKick for RecordingKickVec {
        fn kick(&self, cpu: CpuId) {
            self.0.lock().push(cpu.as_u32());
        }
    }

    fn running_task(
        reg: &TaskRegistry<MockArch>,
        q: &mut ReadyQueue,
        me: CpuId,
        prio: usize,
    ) -> TaskId {
        let id = reg.spawn(me, task(), prio).unwrap();
        q.enqueue_task(reg, me, id).unwrap();
        q.pop_task(reg, me).unwrap(); // → Running
        id
    }

    #[test]
    fn alloc_queues_are_bounded() {
        let nt = NotificationTable::<MockArch>::new(1, 3, 0, 0, Box::new(NoKick));
        assert_eq!(nt.alloc_queue(), Some(WaitQueueId(0)));
        assert_eq!(nt.alloc_queue(), Some(WaitQueueId(1)));
        assert_eq!(nt.alloc_queue(), Some(WaitQueueId(2)));
        assert_eq!(nt.alloc_queue(), None);
        // Невыделенный id не обслуживается.
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 1);
        assert_eq!(
            nt.signal(&reg, WaitQueueId(7), 1, cpu(0), &mut ReadyQueue::new(0))
                .err(),
            Some(NotifyError::NoQueue(WaitQueueId(7)))
        );
    }

    #[test]
    fn a_freed_queue_is_reused_under_a_new_generation() {
        let nt = NotificationTable::<MockArch>::new(1, 1, 0, 0, Box::new(NoKick));
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 1);
        let mut rq = ReadyQueue::new(0);
        let old = nt.alloc_queue().unwrap();
        assert_eq!(nt.alloc_queue(), None);
        // Накопленное слово не переживает освобождения.
        nt.signal(&reg, old, 4, cpu(0), &mut rq).unwrap();
        assert!(nt.free_queue(old));
        assert!(!nt.free_queue(old), "повтор устаревшим id — отказ");
        let new = nt.alloc_queue().expect("слот вернулся");
        assert_eq!(new.index(), old.index());
        assert_ne!(new, old, "новое поколение");
        // Устаревший id не трогает новую очередь (CWE-672).
        assert_eq!(
            nt.signal(&reg, old, 1, cpu(0), &mut rq).err(),
            Some(NotifyError::NoQueue(old))
        );
        assert_eq!(nt.best_waiter_prio(old), None);
        // Новое поколение чистое: сигнал копится только свой.
        nt.signal(&reg, new, 2, cpu(0), &mut rq).unwrap();
        assert!(nt.free_queue(new));
        assert_eq!(nt.queues_in_use(), 0);
    }

    #[test]
    fn queue_ids_fit_the_object_id_index() {
        let qid = WaitQueueId::new((1 << 24) - 1, (1 << 24) - 1);
        let obj = NotificationTable::<MockArch>::sync_object_id(qid);
        assert_eq!(NotificationTable::<MockArch>::qid_from_sync_cap(obj), Some(qid));
    }

    #[test]
    fn cap_projection_roundtrip() {
        let qid = WaitQueueId(5);
        let obj = NotificationTable::<MockArch>::sync_object_id(qid);
        assert_eq!(
            NotificationTable::<MockArch>::qid_from_sync_cap(obj),
            Some(qid)
        );
        // IRQ-объект не путается с очередью.
        let irq_obj = NotificationTable::<MockArch>::irq_object_id(IrqId::new(3));
        assert_eq!(
            NotificationTable::<MockArch>::qid_from_sync_cap(irq_obj),
            None
        );
        assert_eq!(decode_object_type(irq_obj), IRQKObj::OBJID);
    }

    #[test]
    fn signal_without_waiter_accumulates_then_wait_takes_word() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let id = running_task(&reg, &mut q, me, 1);
        // Два сигнала без ожидающего: биты накапливаются.
        let r1 = nt.signal(&reg, qid, 0b0001, me, &mut q).unwrap();
        assert_eq!(r1, SignalReport::default());
        let r2 = nt.signal(&reg, qid, 0b0010, me, &mut q).unwrap();
        assert_eq!(r2, SignalReport::default());
        // Wait забирает слово сразу, задача не паркуется.
        assert_eq!(
            nt.wait(&reg, qid, me, id).unwrap(),
            WaitOutcome::Delivered(0b0011)
        );
        assert_eq!(
            reg.shadow(id).map(|s| s.state),
            Some(crate::registry::SH_RUNNING)
        );
    }

    #[test]
    fn park_then_local_signal_wakes_with_badge() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let id = running_task(&reg, &mut q, me, 2);
        assert_eq!(nt.wait(&reg, qid, me, id).unwrap(), WaitOutcome::Parked);
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_BLOCKED));
        let rep = nt.signal(&reg, qid, 0b1010, me, &mut q).unwrap();
        assert_eq!(rep.woken, Some(id));
        assert_eq!(rep.badge, 0b1010);
        assert!(!rep.cross_core);
        // Задача снова в локальной очереди; pop отдаёт бейдж.
        let p = q.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
        assert_eq!(p.badge, 0b1010);
        // Задача снята с очереди: повторный сигнал копится в слове.
        assert_eq!(
            nt.signal(&reg, qid, 0b1, me, &mut q).unwrap(),
            SignalReport::default()
        );
    }

    #[test]
    fn mailbox_reuses_wake_slot_and_ignores_delayed_old_generation() {
        let me = cpu(0);
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 1);
        let nt = NotificationTable::<MockArch>::new_with_task_limit(1, 1, 0, 0, 1, Box::new(NoKick));
        let old = reg.spawn(me, task(), 1).unwrap();
        nt.defer_wake(&reg, old, me);
        nt.defer_wake(&reg, old, me);
        assert_eq!(nt.mailbox(me).lock().len(), 1);
        drop(reg.exit_any(old).unwrap());
        let now = reg.spawn(me, task(), 1).unwrap();
        assert_ne!(old, now);
        nt.defer_wake(&reg, now, me);
        nt.defer_wake(&reg, old, me);
        let mut mailbox = nt.mailbox(me).lock();
        assert_eq!(mailbox.len(), 1);
        assert_eq!(mailbox.pop_front(), Some(now));
    }

    #[test]
    fn cross_core_signal_uses_mailbox_and_kick() {
        let kicks: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
        let rec = RecordingKickVec(kicks.clone());
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 8);
        let nt = NotificationTable::<MockArch>::new(2, 4, 2, 0, Box::new(rec));
        let qid = nt.alloc_queue().unwrap();
        let q0 = Mutex::new(ReadyQueue::new(0));
        let mut q1 = ReadyQueue::new(0);
        let home = cpu(0);
        let remote = cpu(1);
        let id = {
            let mut q = q0.lock();
            running_task(&reg, &mut q, home, 1)
        };
        assert_eq!(nt.wait(&reg, qid, home, id).unwrap(), WaitOutcome::Parked);

        // Сигнал с чужого ядра: mailbox + IPI в home.
        let rep = nt.signal(&reg, qid, 0b11, remote, &mut q1).unwrap();
        assert!(rep.cross_core);
        assert_eq!(rep.woken, Some(id));
        assert_eq!(&*kicks.lock(), &[0]);
        // Локальная очередь сигнальщика не пострадала.
        assert_eq!(q1.pop_task(&reg, remote), None);
        // Home-диспетчер дренирует mailbox.
        {
            let mut q = q0.lock();
            assert_eq!(nt.drain_wakes(&reg, home, &mut q), 1);
            let p = q.pop_task(&reg, home).unwrap();
            assert_eq!(p.id, id);
            assert_eq!(p.badge, 0b11);
            assert_eq!(nt.drain_wakes(&reg, home, &mut q), 0);
        }
    }

    #[test]
    fn fifo_two_waiters_one_signal_each() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 1);
        // Приоритеты различаются: порядок pop'ов после пробуждения
        // определяет очередь (FIFO проверяется через woken ниже).
        let b = running_task(&reg, &mut q, me, 2);
        assert_eq!(nt.wait(&reg, qid, me, a).unwrap(), WaitOutcome::Parked);
        assert_eq!(nt.wait(&reg, qid, me, b).unwrap(), WaitOutcome::Parked);
        // Первый сигнал будит первого (FIFO), второй — второго.
        assert_eq!(nt.signal(&reg, qid, 1, me, &mut q).unwrap().woken, Some(a));
        assert_eq!(reg.shadow(b).map(|s| s.state), Some(SH_BLOCKED));
        // Биты второго сигнала не смешиваются с первым: a уже забрал слово.
        assert_eq!(nt.signal(&reg, qid, 2, me, &mut q).unwrap().woken, Some(b));
        let pa = q.pop_task(&reg, me).unwrap();
        let pb = q.pop_task(&reg, me).unwrap();
        assert_eq!((pa.id, pa.badge), (a, 1));
        assert_eq!((pb.id, pb.badge), (b, 2));
    }

    #[test]
    fn reaped_waiter_is_unlinked_not_just_skipped() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 1);
        let b = running_task(&reg, &mut q, me, 2);
        assert_eq!(nt.wait(&reg, qid, me, a).unwrap(), WaitOutcome::Parked);
        assert_eq!(nt.wait(&reg, qid, me, b).unwrap(), WaitOutcome::Parked);
        // Задача умирает, не дождавшись сигнала: reap отцепляет узел.
        let rec = nt.reap(&reg, me, a, &mut q).unwrap();
        assert!(matches!(rec.task.state, TaskState::Blocked { .. }));
        drop(rec); // слот возвращается в slab — в списке висящих узлов нет
        let rep = nt.signal(&reg, qid, 0b111, me, &mut q).unwrap();
        // Слово досталось живому, причём pop не перебирал мёртвых.
        assert_eq!(rep.woken, Some(b));
        assert_eq!(rep.badge, 0b111);
        let p = q.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, b);
        assert_eq!(p.badge, 0b111);
    }

    #[test]
    fn timed_out_waiter_is_unlinked_and_can_wait_again() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 1);
        assert_eq!(nt.wait(&reg, qid, me, a).unwrap(), WaitOutcome::Parked);
        let (seq, _) = reg.arm_alarm(a, qid, 0, 100).unwrap();
        // The alarm fires: unlink first, then wake (alarm::fire's order).
        assert!(nt.cancel_wait(&reg, a, qid, seq));
        assert!(!reg.take_alarm(a).is_set(), "fire clears the cookie");
        assert!(matches!(reg.try_wake(a), WakeOutcome::Awoke { .. }));
        let _ = crate::ReadyQueueOps::enqueue_wake(&mut q, &reg, me, a);
        assert_eq!(q.pop_task(&reg, me).unwrap().id, a);
        // Waiting again used to link the node a second time and panic.
        assert_eq!(nt.wait(&reg, qid, me, a).unwrap(), WaitOutcome::Parked);
        assert_eq!(nt.signal(&reg, qid, 4, me, &mut q).unwrap().woken, Some(a));
        // The signal won this round: the stale alarm leaves the task alone.
        assert!(!nt.cancel_wait(&reg, a, qid, seq));
    }

    #[test]
    fn stale_alarm_ignores_a_wait_on_another_queue() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let first = nt.alloc_queue().unwrap();
        let other = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 1);
        assert_eq!(nt.wait(&reg, other, me, a).unwrap(), WaitOutcome::Parked);
        assert!(!nt.cancel_wait(&reg, a, first, 0));
        assert!(!nt.cancel_wait(&reg, a, first, 1));
        assert_eq!(nt.signal(&reg, other, 1, me, &mut q).unwrap().woken, Some(a));
    }

    /// The bug: an alarm from an earlier wait cut a later wait on the
    /// SAME queue short (TIMEOUT_BADGE early). The wait sequence ties the
    /// alarm to its own wait.
    #[test]
    fn stale_alarm_ignores_a_later_wait_on_the_same_queue() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 1);
        assert_eq!(nt.wait(&reg, qid, me, a).unwrap(), WaitOutcome::Parked);
        let (old, prev) = reg.arm_alarm(a, qid, 0, 100).unwrap();
        assert!(!prev.is_set());
        // A signal wins; the alarm stays in the deadline map (no cancel).
        assert_eq!(nt.signal(&reg, qid, 1, me, &mut q).unwrap().woken, Some(a));
        assert_eq!(q.pop_task(&reg, me).unwrap().id, a);
        // The task parks again on the same queue, with a later deadline.
        assert_eq!(nt.wait(&reg, qid, me, a).unwrap(), WaitOutcome::Parked);
        let (new, prev) = reg.arm_alarm(a, qid, 0, 500).unwrap();
        assert_ne!(old, new);
        assert_eq!(prev, AlarmCookie { cpu: 0, at: 100, seq: old }, "the stale cookie is handed back to cancel");
        // The stale alarm fires: the task stays parked.
        assert!(!nt.cancel_wait(&reg, a, qid, old));
        assert_eq!(reg.shadow(a).map(|s| s.state), Some(SH_BLOCKED));
        assert!(reg.take_alarm(a).is_set(), "the live alarm is untouched");
        // A woken task arms nothing.
        assert_eq!(nt.signal(&reg, qid, 2, me, &mut q).unwrap().woken, Some(a));
        assert!(reg.arm_alarm(a, qid, 0, 900).is_none());
    }

    #[test]
    fn reap_of_only_waiter_leaves_queue_empty() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 1);
        assert_eq!(nt.wait(&reg, qid, me, a).unwrap(), WaitOutcome::Parked);
        drop(nt.reap(&reg, me, a, &mut q).unwrap());
        // Список пуст: сигнал не будит никого, биты копятся.
        assert_eq!(
            nt.signal(&reg, qid, 0b101, me, &mut q).unwrap(),
            SignalReport::default()
        );
        // Новая задача забирает накопленное слово сразу.
        let b = running_task(&reg, &mut q, me, 1);
        assert_eq!(
            nt.wait(&reg, qid, me, b).unwrap(),
            WaitOutcome::Delivered(0b101)
        );
    }

    #[test]
    fn irq_binding_signals_queue() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 8, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let irq = IrqId::new(2);
        // Без привязки — честный отказ.
        assert_eq!(
            nt.signal_irq(&reg, irq, me, &mut q).err(),
            Some(NotifyError::NoBinding(irq))
        );
        nt.bind_irq(irq, qid, 1 << irq.as_u32(), || Ok::<_, NotifyError>(())).unwrap();
        let id = running_task(&reg, &mut q, me, 1);
        assert_eq!(nt.wait(&reg, qid, me, id).unwrap(), WaitOutcome::Parked);
        let rep = nt.signal_irq(&reg, irq, me, &mut q).unwrap();
        assert_eq!(rep.woken, Some(id));
        assert_eq!(rep.badge, 1 << 2);
        let p = q.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
        assert_eq!(p.badge, 0b100);
        // Отвязка гасит линию.
        nt.unbind_irq(irq);
        assert_eq!(
            nt.signal_irq(&reg, irq, me, &mut q).err(),
            Some(NotifyError::NoBinding(irq))
        );
    }

    #[test]
    fn wait_requires_running_on_home() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 8);
        let nt = NotificationTable::<MockArch>::new(2, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        // Задача ещё не запущена (Init) — парковать нечего.
        let id = reg.spawn(me, task(), 1).unwrap();
        assert_eq!(
            nt.wait(&reg, qid, me, id).err(),
            Some(NotifyError::BadState)
        );
        // Чужое ядро не паркует чужую задачу.
        q.enqueue_task(&reg, me, id).unwrap();
        q.pop_task(&reg, me).unwrap();
        assert!(matches!(
            nt.wait(&reg, qid, cpu(1), id),
            Err(NotifyError::Registry(RegistryError::NotOwner { .. }))
        ));
    }

    // ---------- PI-очереди (приоритетное наследование) ----------

    #[test]
    fn pi_wakes_highest_priority_first() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let pq = nt.alloc_pi_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 10);
        let b = running_task(&reg, &mut q, me, 5);
        let c = running_task(&reg, &mut q, me, 7);
        // Паркуем не по приоритету — дерево само упорядочит.
        nt.park_pi(&reg, pq, me, a).unwrap();
        nt.park_pi(&reg, pq, me, b).unwrap();
        nt.park_pi(&reg, pq, me, c).unwrap();
        assert_eq!(reg.shadow(b).map(|s| s.state), Some(SH_BLOCKED));
        // Старший (меньший prio) первым, бейджей у PI нет.
        let r1 = nt.wake_best(&reg, pq, me, &mut q).unwrap();
        assert_eq!(r1.woken, Some(b));
        assert_eq!(r1.badge, 0);
        assert_eq!(nt.wake_best(&reg, pq, me, &mut q).unwrap().woken, Some(c));
        assert_eq!(nt.wake_best(&reg, pq, me, &mut q).unwrap().woken, Some(a));
        assert_eq!(
            nt.wake_best(&reg, pq, me, &mut q).unwrap(),
            SignalReport::default()
        );
    }

    #[test]
    fn pi_equal_prio_breaks_fifo_by_stamp() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let pq = nt.alloc_pi_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 3);
        let b = running_task(&reg, &mut q, me, 3);
        nt.park_pi(&reg, pq, me, a).unwrap();
        nt.park_pi(&reg, pq, me, b).unwrap();
        assert_eq!(nt.wake_best(&reg, pq, me, &mut q).unwrap().woken, Some(a));
        assert_eq!(nt.wake_best(&reg, pq, me, &mut q).unwrap().woken, Some(b));
    }

    #[test]
    fn pi_boost_reorders_tree_and_unboost_restores() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let pq = nt.alloc_pi_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let owner = running_task(&reg, &mut q, me, 20); // низкий приоритет
        let other = running_task(&reg, &mut q, me, 10);
        nt.park_pi(&reg, pq, me, owner).unwrap();
        nt.park_pi(&reg, pq, me, other).unwrap();
        // Наследование: владелец поднимается до 5 — выше other(10).
        assert!(nt.boost(&reg, owner, 5).unwrap(), "дерево переставлено");
        assert_eq!(reg.shadow(owner).map(|s| s.prio), Some(5));
        assert_eq!(
            nt.wake_best(&reg, pq, me, &mut q).unwrap().woken,
            Some(owner)
        );
        // Паркуем владельца обратно и снимаем наследование.
        q.pop_task(&reg, me).unwrap(); // owner → Running
        nt.park_pi(&reg, pq, me, owner).unwrap();
        assert!(nt.unboost(&reg, owner).unwrap());
        assert_eq!(reg.shadow(owner).map(|s| s.prio), Some(20));
        // Снова старший — other(10).
        assert_eq!(
            nt.wake_best(&reg, pq, me, &mut q).unwrap().woken,
            Some(other)
        );
        assert_eq!(
            nt.wake_best(&reg, pq, me, &mut q).unwrap().woken,
            Some(owner)
        );
    }

    #[test]
    fn pi_boost_cross_core_delivers_via_mailbox() {
        let kicks: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
        let kick = RecordingKickVec(kicks.clone());
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 8);
        let nt = NotificationTable::<MockArch>::new(2, 4, 2, 0, Box::new(kick));
        let pq = nt.alloc_pi_queue().unwrap();
        let q0 = Mutex::new(ReadyQueue::new(0));
        let mut q1 = ReadyQueue::new(0);
        let home = cpu(0);
        let remote = cpu(1);
        // Владелец живёт на cpu0, ждущий бустит его с cpu1.
        let owner = {
            let mut q = q0.lock();
            let id = running_task(&reg, &mut q, home, 50);
            nt.park_pi(&reg, pq, home, id).unwrap();
            id
        };
        // Boost кросс-ядерный по природе: update_task без owner-проверки.
        assert!(nt.boost(&reg, owner, 2).unwrap());
        // Пробуждение с чужого ядра — mailbox + IPI в home.
        let rep = nt.wake_best(&reg, pq, remote, &mut q1).unwrap();
        assert_eq!(rep.woken, Some(owner));
        assert!(rep.cross_core);
        assert_eq!(&*kicks.lock(), &[0]);
        let mut q = q0.lock();
        assert_eq!(nt.drain_wakes(&reg, home, &mut q), 1);
        let p = q.pop_task(&reg, home).unwrap();
        assert_eq!(p.id, owner);
        // Задача проснулась с унаследованным приоритетом.
        assert_eq!(p.prio, 2);
    }

    #[test]
    fn pi_reap_unlinks_parked_task() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let pq = nt.alloc_pi_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = running_task(&reg, &mut q, me, 5);
        let b = running_task(&reg, &mut q, me, 9);
        nt.park_pi(&reg, pq, me, a).unwrap();
        nt.park_pi(&reg, pq, me, b).unwrap();
        // Смерть старшего ждущего: reap отцепляет узел из дерева.
        drop(nt.reap(&reg, me, a, &mut q).unwrap());
        assert_eq!(nt.wake_best(&reg, pq, me, &mut q).unwrap().woken, Some(b));
        assert_eq!(
            nt.wake_best(&reg, pq, me, &mut q).unwrap(),
            SignalReport::default()
        );
    }

    #[test]
    fn boost_of_running_task_only_updates_record() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let id = running_task(&reg, &mut q, me, 30);
        // Не припаркована: дерева нет — только запись и тень.
        assert!(!nt.boost(&reg, id, 4).unwrap());
        assert_eq!(reg.shadow(id).map(|s| s.prio), Some(4));
        assert!(!nt.unboost(&reg, id).unwrap());
        assert_eq!(reg.shadow(id).map(|s| s.prio), Some(30));
    }

    // ---------- PI-блокировка (holder живёт в PiState) ----------

    fn lock_env() -> (TaskRegistry<MockArch>, NotificationTable<MockArch>, WaitQueueId, ReadyQueue, CpuId) {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qid = nt.alloc_pi_queue().unwrap();
        (reg, nt, qid, ReadyQueue::new(0), cpu(0))
    }

    /// Приоритет задачи из теневого слова.
    fn prio_of(reg: &TaskRegistry<MockArch>, id: TaskId) -> usize {
        reg.shadow(id).map(|s| s.prio).unwrap()
    }

    #[test]
    fn lock_acquire_gives_lock_then_already_holder() {
        let (reg, nt, qid, mut q, me) = lock_env();
        let t = running_task(&reg, &mut q, me, 10);
        assert_eq!(nt.lock_acquire(&reg, qid, me, t).unwrap(), LockOutcome::Acquired);
        assert_eq!(
            nt.lock_acquire(&reg, qid, me, t).unwrap(),
            LockOutcome::AlreadyHolder,
            "блокировка не рекурсивна"
        );
        assert_eq!(nt.lock_holder(qid), Some(t));
        assert_eq!(reg.shadow(t).map(|s| s.state), Some(SH_RUNNING), "держатель не паркуется");
    }

    #[test]
    fn lock_acquire_parks_and_reports_holder() {
        let (reg, nt, qid, mut q, me) = lock_env();
        let holder = running_task(&reg, &mut q, me, 20);
        let waiter = running_task(&reg, &mut q, me, 10);
        nt.lock_acquire(&reg, qid, me, holder).unwrap();
        assert_eq!(
            nt.lock_acquire(&reg, qid, me, waiter).unwrap(),
            LockOutcome::Parked { holder },
            "ждущий обязан узнать, кого бустить"
        );
        assert_eq!(reg.blocked_queue(waiter), Some(qid));
        assert_eq!(reg.shadow(waiter).map(|s| s.state), Some(SH_BLOCKED));
    }

    #[test]
    fn lock_release_hands_off_to_best_waiter() {
        let (reg, nt, qid, mut q, me) = lock_env();
        let holder = running_task(&reg, &mut q, me, 20);
        let low = running_task(&reg, &mut q, me, 15);
        let high = running_task(&reg, &mut q, me, 5);
        nt.lock_acquire(&reg, qid, me, holder).unwrap();
        nt.lock_acquire(&reg, qid, me, low).unwrap();
        nt.lock_acquire(&reg, qid, me, high).unwrap();

        assert_eq!(
            nt.lock_release(&reg, qid, me, holder, &mut q).unwrap(),
            LockRelease { released: true, woken: Some(high) },
            "блокировка передаётся старшему ждущему, а не освобождается"
        );
        assert_eq!(nt.lock_holder(qid), Some(high), "handoff атомарен под локом очереди");

        // перехватить блокировку у преемника нельзя, даже если он ещё не исполнялся
        let barger = running_task(&reg, &mut q, me, 1);
        assert_eq!(
            nt.lock_acquire(&reg, qid, me, barger).unwrap(),
            LockOutcome::Parked { holder: high },
            "barging исключён: шустрая задача встаёт в дерево"
        );
    }

    #[test]
    fn lock_release_by_non_holder_is_refused() {
        let (reg, nt, qid, mut q, me) = lock_env();
        let a = running_task(&reg, &mut q, me, 10);
        let b = running_task(&reg, &mut q, me, 20);
        nt.lock_acquire(&reg, qid, me, a).unwrap();
        assert_eq!(
            nt.lock_release(&reg, qid, me, b, &mut q).unwrap(),
            LockRelease { released: false, woken: None }
        );
        assert_eq!(nt.lock_holder(qid), Some(a), "чужой unlock не снимает блокировку");
    }

    #[test]
    fn lock_release_with_no_waiters_frees_the_lock() {
        let (reg, nt, qid, mut q, me) = lock_env();
        let t = running_task(&reg, &mut q, me, 10);
        nt.lock_acquire(&reg, qid, me, t).unwrap();
        assert_eq!(
            nt.lock_release(&reg, qid, me, t, &mut q).unwrap(),
            LockRelease { released: true, woken: None }
        );
        assert_eq!(nt.lock_holder(qid), None);
        let u = running_task(&reg, &mut q, me, 5);
        assert_eq!(nt.lock_acquire(&reg, qid, me, u).unwrap(), LockOutcome::Acquired);
    }

    #[test]
    fn lock_acquire_steals_from_dead_holder() {
        let (reg, nt, qid, mut q, me) = lock_env();
        let dead = running_task(&reg, &mut q, me, 10);
        let next = running_task(&reg, &mut q, me, 20);
        nt.lock_acquire(&reg, qid, me, dead).unwrap();
        // держатель умер, не отпустив блокировку; kill-пути в ядре пока нет
        reg.exit(me, dead).unwrap();
        assert_eq!(reg.route(dead), None);
        assert_eq!(
            nt.lock_acquire(&reg, qid, me, next).unwrap(),
            LockOutcome::Acquired,
            "блокировка перехватывается у мёртвого держателя"
        );
        assert_eq!(nt.lock_holder(qid), Some(next));
    }

    #[test]
    fn lock_release_skips_reaped_waiter() {
        let (reg, nt, qid, mut q, me) = lock_env();
        let holder = running_task(&reg, &mut q, me, 20);
        let doomed = running_task(&reg, &mut q, me, 5);
        let survivor = running_task(&reg, &mut q, me, 10);
        nt.lock_acquire(&reg, qid, me, holder).unwrap();
        nt.lock_acquire(&reg, qid, me, doomed).unwrap();
        nt.lock_acquire(&reg, qid, me, survivor).unwrap();
        // reap — единственный безопасный способ убрать припаркованную задачу
        nt.reap(&reg, me, doomed, &mut q).unwrap();
        let rel = nt.lock_release(&reg, qid, me, holder, &mut q).unwrap();
        assert_eq!(rel.woken, Some(survivor), "умерший ждущий не получает блокировку");
        assert_eq!(nt.lock_holder(qid), Some(survivor));
    }

    #[test]
    fn chained_pi_boost_reorders_the_outer_tree() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 0, Box::new(NoKick));
        let qa = nt.alloc_pi_queue().unwrap();
        let qb = nt.alloc_pi_queue().unwrap();
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);

        // M держит A; L держит B и ждёт A; N ждёт A; H ждёт B.
        let m = running_task(&reg, &mut q, me, 15);
        let l = running_task(&reg, &mut q, me, 20);
        let n = running_task(&reg, &mut q, me, 10);
        let h = running_task(&reg, &mut q, me, 5);

        assert_eq!(nt.lock_acquire(&reg, qa, me, m).unwrap(), LockOutcome::Acquired);
        assert_eq!(nt.lock_acquire(&reg, qb, me, l).unwrap(), LockOutcome::Acquired);
        assert_eq!(nt.lock_acquire(&reg, qa, me, l).unwrap(), LockOutcome::Parked { holder: m });
        assert_eq!(nt.lock_acquire(&reg, qa, me, n).unwrap(), LockOutcome::Parked { holder: m });
        assert_eq!(nt.lock_acquire(&reg, qb, me, h).unwrap(), LockOutcome::Parked { holder: l });

        // H (prio 5) ждёт B, которым владеет L (prio 20) — буст держателя.
        // Буст делается СНАРУЖИ лока очереди, поэтому change_prio сам находит
        // ВНЕШНЕЕ дерево (A), где припаркован L, и переставляет запись в нём.
        assert!(
            nt.boost(&reg, l, prio_of(&reg, h)).unwrap(),
            "L припаркован в дереве A — дерево обязано переставиться"
        );
        assert_eq!(reg.shadow(l).map(|s| s.prio), Some(5));

        // До буста минимумом дерева A был N (prio 10); после — L (prio 5),
        // хотя L встал в дерево позже и с худшим приоритетом.
        assert_eq!(
            nt.wake_best(&reg, qa, me, &mut q).unwrap().woken,
            Some(l),
            "цепочечный PI: буст держателя B дотянулся до внешнего дерева A"
        );
    }
}
