use alloc::vec::Vec;
use core::marker::PhantomData;
use slotmap::new_key_type;

use crate::anon::{AnonMap, AnonOwner};
use crate::capability::*;
use crate::traits::{
    arch::Arch,
    vm::{MapError, MemoryFlags, PageSize, PhysicalAddress, VirtualAddress, VirtualMemory},
};
// ---------- Идентификаторы ----------

new_key_type! {
    pub struct ProcessId;

    /// Ключ глобального реестра задач. SlotMap стабилен, пока карта одна;
    /// живучесть ссылок наружу даёт version в ключе (см. shadow-слово
    /// реестра): устаревший TaskId отклоняется по несовпадению версии.
    pub struct TaskId;
}

/// Id очереди ожидания: индекс слота (младшие [`WaitQueueId::INDEX_BITS`]
/// бит) + поколение слота (следующие 24 бита). Слоты переиспользуются
/// (правка 2026-12-08: монотонные id исчерпывали 256 очередей за
/// несколько десятков каналов); поколение растёт при каждом
/// освобождении, поэтому id, переживший очередь (кап sync-объекта,
/// привязка IRQ/EXIT_BIND, копия в кадре сисколла), разрешается в
/// отказ, а не в чужую очередь (CWE-672). Весь id укладывается в
/// 48-битный индекс `object_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WaitQueueId(pub usize);

impl WaitQueueId {
    /// Бит индекса слота.
    pub const INDEX_BITS: u32 = 24;
    const INDEX_MASK: usize = (1 << Self::INDEX_BITS) - 1;
    /// Маска поколения (24 бита — id целиком в 48 битах).
    pub const GENERATION_MASK: u32 = (1 << 24) - 1;

    /// Id слота `index` в поколении `generation`.
    pub const fn new(index: usize, generation: u32) -> Self {
        WaitQueueId(
            (index & Self::INDEX_MASK)
                | (((generation & Self::GENERATION_MASK) as usize) << Self::INDEX_BITS),
        )
    }

    /// Индекс слота.
    pub const fn index(self) -> usize {
        self.0 & Self::INDEX_MASK
    }

    /// Поколение слота.
    pub const fn generation(self) -> u32 {
        ((self.0 >> Self::INDEX_BITS) as u32) & Self::GENERATION_MASK
    }
}

// ---------- Задача ----------

#[derive(Debug)]
pub enum TaskState {
    /// Создана (task.retype), но ещё не настроена и не запущена:
    /// в очередь планировщика не попадает до task.start.
    Init,
    Ready,
    Running,
    Blocked {
        queue: WaitQueueId,
    },
    /// Остановлена фолтом (шаг 24, «fault как сообщение»): юзерский фолт
    /// при живом fault-bind — задача заморожена до решения супервизора
    /// (`TASK_RESUME`: продолжить / продолжить с новым rip / убить).
    /// Ни в одной очереди не стоит (как Init); детали фолта — в полях
    /// `fault_*` записи задачи (читает `TASK_FAULT_INFO`).
    Faulted {
        vector: u32,
        errcode: u64,
    },
    Zombie {
        code: u32,
    }, // ждёт, пока родитель заберёт код выхода
}

/// Цель нотификации о событии задачи (шаг 24: EXIT_BIND/FAULT_BIND).
///
/// По образцу IRQ_BIND: событие будит хендл сна ИЛИ кладёт бейдж в
/// канал. Род цели выбирается типом хендла при привязке (SyncKObj →
/// разбудить, ChannelKObj → сообщение); бейдж различает задачи при
/// одной очереди/канале супервизора на все сервисы (Zircon-модель).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotifyTarget {
    /// Разбудить хендл сна: (wait-очередь, бейдж слова).
    Sleep(WaitQueueId, usize),
    /// Положить сообщение в канал: (object id канала, бейдж).
    Channel(usize, usize),
}

impl NotifyTarget {
    /// Наложить бейдж привязки (шаг 24): резолв цели не знает бейджа —
    /// его кладёт вызывающий сисколл поверх готовой цели.
    pub fn set_badge(&mut self, badge: usize) {
        match self {
            Self::Sleep(_, b) => *b = badge,
            Self::Channel(_, b) => *b = badge,
        }
    }
}

/// A one-shot exit binding. Channel bindings reserve a delivery slot
/// when installed, so task teardown does not allocate or lose the event.
pub enum ExitBinding {
    Sleep(WaitQueueId, usize),
    Channel(crate::channel::ExitReservation, usize),
}

/// Слово о смерти задачи в сообщении/бейдже EXIT_BIND (шаг 24).
/// Клад рода — отдельные СТАРШИЕ биты (60/61/62 — попарно непересекающиеся),
/// полезная нагрузка — младшие 60 бит:
/// * `TASK_DEATH_EXIT  | статус` — добровольный TASK_EXIT(статус);
/// * `TASK_DEATH_KILL` — убита TASK_KILL/TASK_GROUP_KILL/RESUME(kill);
/// * `TASK_DEATH_FAULT | вектор` — добита фолтом без fault-bind.
pub const TASK_DEATH_EXIT: usize = 1 << 60;
pub const TASK_DEATH_KILL: usize = 1 << 61;
pub const TASK_DEATH_FAULT: usize = 1 << 62;

pub struct Task<A: Arch> {
    pub owner: ProcessId,
    pub state: TaskState,

    pub kernel_stack: VirtualAddress,
    pub user_stack: VirtualAddress,
    pub tls: VirtualAddress,

    /// Per-task result slot: будильщик (sync.signal/IRQ) кладёт бейдж
    /// сюда до пробуждения, проснувшийся сискол читает при возврате
    /// (доставка Waiter.badge на пути сна).
    pub wake_result: usize,

    /// Шаг 24 (TASK_KILL): жёлтый флаг «казнь назначена». Выставляется
    /// под локом реестра ВМЕСТЕ с постановкой запроса в kill-очередь (или,
    /// для бегущей на чужом ядре задачи, — безопасной точкой её ядра).
    /// После флага:
    /// * выбор из ready-очередей задачу пропускает (pop видит флаг и не
    ///   легализует её в Running — окно «убирают уже бегущую» закрыто);
    /// * TASK_START/TASK_RESUME/TASK_SET_PRIO/WORKER_RECALL честно
    ///   отклоняются (задача приговорена);
    /// * ядро-точка жертвы (выход из сисколла) и таймер-вытеснение
    ///   (safe-point) доводят приговор до kill_task.
    pub kill_pending: bool,

    /// Шаг 24 (WORKER_RECALL): жёлтый флаг «отзыв воркера». Аналогичен
    /// `kill_pending`, но безопасная точка вместо казни снимает верхнюю
    /// ступень стека донатов (снимок кадра возвращается, заём группы
    /// приёмника возмещается, CR3 — к процессу предыдущего уровня).
    pub recall_pending: bool,

    /// Детали фолта остановленной задачи (шаг 24): адрес фолта (#PF —
    /// CR2, прочие векторы — 0) и rip точки отказа. Заполняются при
    /// переходе в `Faulted`, читаются `TASK_FAULT_INFO`, гасятся при
    /// `TASK_RESUME`/смерти.
    pub fault_addr: u64,
    pub fault_rip: u64,

    /// Шаг 24: слово смерти для EXIT_BIND ([`TASK_DEATH_*`] + причина).
    /// Пишется точкой, назначающей смерть (TASK_EXIT — статус,
    /// TASK_KILL/GROUP_KILL — KILL, фолт-хук без bind — вектор); читает
    /// kill-путь, доставляя подписку. 0 — смерти ещё не назначали.
    pub death_word: usize,

    /// Шаг 24 (TASK_EXIT_BIND): цель нотификации о смерти — любая
    /// смерть задачи (exit/kill/fault) будит хендл сна или кладёт
    /// бейдж в канал (слово — `death_word`, бейдж — бейдж привязки).
    /// `None` — подписки нет (смерть молчит).
    pub death_bind: Option<ExitBinding>,
    /// Шаг 24 (TASK_FAULT_BIND): цель сообщения о фолте — фолт ВМЕСТО
    /// kill переводит задачу в `Faulted` и будит обработчик. `None` —
    /// фолт убивает задачу (прежний контракт п.6).
    pub fault_bind: Option<NotifyTarget>,

    /// Шаг 15 (IPC): parked-restart протокол. Сисколл, который припаркован
    /// с этим полем, при пробуждении НЕ получает бейдж в кадр
    /// (преамбула диспетчера кадр не трогает — номер и аргументы сисколла
    /// должны пережить переисполнение), а ядро-точка переисполняет ВЕСЬ
    /// сисколл с тем же кадром. Так блокирующий IPC_SEND/IPC_RECV
    /// дожимается до результата без возврата «retry»-кода юзерспейсу.
    /// `None` — семантика SLEEP_WAIT (бейдж = результат, И4).
    ///
    /// The queue it parked in. A wake takes one waiter out, for one message
    /// or one free place; a task that ends without having used it owes the
    /// wake to the next waiter (`NotificationTable::pass_turn`).
    pub ipc_turn: Option<WaitQueueId>,

    /// `TASK_INTERRUPT` (2026-12-11): прерывание ожидания, защёлка.
    /// Ставится вызовом; снимается тем прерываемым ожиданием
    /// (SLEEP_WAIT/FUTEX_WAIT/IPC_SEND/IPC_RECV), которое её забрало,
    /// — паркуется ли задача уже или только собирается. Одно прерывание
    /// ломает одно ожидание.
    pub intr_pending: bool,

    /// PLAN 5.3 (2026-12-11): upcall потока — точка входа/альтернативный
    /// стек (`THREAD_UPCALL_SET`); `kick_pending` — есть толчок
    /// (`TASK_KICK`), `upcall_blocked` — поток уже в обработчике.
    pub upcall: crate::upcall::UpcallCfg,
    pub kick_pending: bool,
    pub upcall_blocked: bool,

    /// Шаг 23 (URPC): стек донатов воркера. Пуст — воркер исполняется в
    /// своём процессе; непуст — воркер «одолжен» чужим адресным
    /// пространствам (эффективный процесс — вершина стека, см.
    /// [`Task::effective_proc`]). Уровень — сохранённый пользовательский
    /// кадр (`TaskFrame::save_user_snapshot`) + контекст-процессы
    /// перехода. Пользовательские данные переноса НЕ несут: они живут в
    /// общей памяти (кольцо URPC), кадр — только адресация и регистры.
    pub donations: DonationStack<A>,

    pub ctx: A::Context,
}

// ---------- Донат воркера (шаг 23, URPC) ----------

/// Потолок глубины цепочки донатов (A → B → C). Каждый уровень — заём
/// в группе приёмника и сохранённый кадр в записи задачи; без потолка
/// злонамеренный сервер мог бы штормить миграции и займы бесконечно.
pub const MAX_DONATION_DEPTH: usize = 2;

/// Одна ступень доната: что и куда вернуть.
///
/// * `saved` — снимок пользовательского кадра НА МОМЕНТЕ доната
///   (восстановится `SYS_IPC_WORKER_RETURN`-ом: воркер продолжится с той
///   же точки, rax = статус возврата);
/// * `from_proc` — эффективный процесс, в котором воркер находился до
///   доната (его AS восстановит CR3 при возврате; для вложенных донатов
///   это предыдущий приёмник, не владелец);
/// * `target_proc` — приёмник этой ступени: его группа держит заём
///   (`TG_QUOTA_LOANS`), его upcall-точку исполняет воркер.
pub struct DonateFrame<A: Arch> {
    pub saved: A::Context,
    /// Эффективный процесс ДО доната (куда вернёмся).
    pub from_proc: ProcessId,
    /// Приёмник ступени (чья группа заряжена заёмом).
    pub target_proc: ProcessId,
}

/// Стек донатов фиксированной глубины ([`MAX_DONATION_DEPTH`]):
/// без кучи — запись задачи живёт в slab-плитке реестра.
pub struct DonationStack<A: Arch> {
    frames: [Option<DonateFrame<A>>; MAX_DONATION_DEPTH],
    len: usize,
}

impl<A: Arch> DonationStack<A> {
    /// Пустой стек.
    pub const fn new() -> Self {
        Self {
            frames: [None, None],
            len: 0,
        }
    }

    /// Число активных ступеней.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Стек пуст — воркер у себя.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Положить ступень. `Err(frame)` — глубина исчерпана
    /// (отказ `IPC_DONATE_DEPTH` у вызывающего).
    pub fn push(&mut self, frame: DonateFrame<A>) -> Result<(), DonateFrame<A>> {
        if self.len >= MAX_DONATION_DEPTH {
            return Err(frame);
        }
        self.frames[self.len] = Some(frame);
        self.len += 1;
        Ok(())
    }

    /// Снять верхнюю ступень (возврат воркера — один уровень).
    pub fn pop(&mut self) -> Option<DonateFrame<A>> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        self.frames[self.len].take()
    }

    /// Активные ступени (kill-путь возвращает займы всех уровней).
    pub fn iter(&self) -> impl Iterator<Item = &DonateFrame<A>> {
        self.frames[..self.len].iter().flatten()
    }

    /// Вершина стека — приёмник ТЕКУЩЕГО уровня доната.
    pub fn top(&self) -> Option<&DonateFrame<A>> {
        (self.len > 0)
            .then(|| self.frames[self.len - 1].as_ref())
            .flatten()
    }
}

// ---------- Переходы состояний ----------

/// Единственная точка записи TaskState: легальность перехода проверяется
/// debug_assert'ом. Раньше состояния писались из Core::reschedule/park/
/// task_exit, kernel::sync_signal, wake_waiter_local и teardown'а
/// с разбросанными matches!-проверками; неверный переход ловится теперь
/// в одном месте (аудит п.8).
impl<A: Arch> Task<A> {
    /// Шаг 24: конструктор по умолчанию (нулевые адреса/флаги, состояние
    /// `Init`, кадр по умолчанию) — точки спавна ядра и моки не перечисляют
    /// растущее поле руками. `owner` — процесс-владелец (счётчики, квоты
    /// и kill-путь — по нему).
    pub fn new(owner: ProcessId) -> Self {
        Self {
            owner,
            state: TaskState::Init,
            kernel_stack: VirtualAddress::new(0),
            user_stack: VirtualAddress::new(0),
            tls: VirtualAddress::new(0),
            wake_result: 0,
            kill_pending: false,
            recall_pending: false,
            fault_addr: 0,
            fault_rip: 0,
            death_word: 0,
            death_bind: None,
            fault_bind: None,
            ipc_turn: None,
            intr_pending: false,
            upcall: crate::upcall::UpcallCfg { entry: 0, alt_base: 0, alt_len: 0 },
            kick_pending: false,
            upcall_blocked: false,
            donations: DonationStack::new(),
            ctx: A::Context::default(),
        }
    }

    /// task.start: Init → Ready (задача входит в политику планирования).
    pub fn transition_init_to_ready(&mut self) {
        debug_assert!(
            matches!(self.state, TaskState::Init),
            "запуск не-Init задачи: {:?}",
            self.state
        );
        self.state = TaskState::Ready;
    }

    /// Диспетчер выбрал задачу: Ready → Running.
    pub fn transition_ready_to_running(&mut self) {
        debug_assert!(
            matches!(self.state, TaskState::Ready),
            "запуск не-Ready задачи: {:?}",
            self.state
        );
        self.state = TaskState::Running;
    }

    /// Вытеснение: Running → Ready (кадр сохранён).
    pub fn transition_running_to_ready(&mut self) {
        debug_assert!(
            matches!(self.state, TaskState::Running),
            "вытеснение не-Running задачи: {:?}",
            self.state
        );
        self.state = TaskState::Ready;
    }

    /// Park: Running → Blocked (токен изъят; flip будильщика возвращал
    /// Ready до этого шага — такой гонки переход здесь уже не видит).
    pub fn transition_running_to_blocked(&mut self, queue: WaitQueueId) {
        debug_assert!(
            matches!(self.state, TaskState::Running),
            "блокировка не-Running задачи: {:?}",
            self.state
        );
        self.wake_result = 0; // чистый slot: будильщик запишет бейдж
        self.state = TaskState::Blocked { queue };
    }

    /// Пробуждение (signal/IRQ/пробуждённый waiter): Blocked/Ready → Ready.
    pub fn transition_to_ready(&mut self) {
        debug_assert!(
            matches!(self.state, TaskState::Blocked { .. } | TaskState::Ready),
            "пробуждение не-Blocked/Ready задачи: {:?}",
            self.state
        );
        self.state = TaskState::Ready;
    }

    /// Шаг 24 (fault как сообщение): Running → Faulted. Вызывает фолт-хук
    /// на ядре жертвы (единственный записывающий — её CPU); детали фолта
    /// копируются отдельно (`fault_addr`/`fault_rip` + вектор/errcode в
    /// состоянии) ДО ухода в idle — запись дальше никто не исполняет.
    pub fn transition_running_to_faulted(&mut self, vector: u32, errcode: u64) {
        debug_assert!(
            matches!(self.state, TaskState::Running),
            "фолт-остановка не-Running задачи: {:?}",
            self.state
        );
        self.state = TaskState::Faulted { vector, errcode };
    }

    /// Шаг 24 (TASK_RESUME): Faulted → Ready. Сверяет именно Faulted —
    /// возобновление не-остановленной задачи (гонка с повторным фолтом
    /// или смертью) — ошибка вызывающего, а не перезапись состояния.
    /// Вызывающий обязан вернуть задачу в планировщик (enqueue на home).
    pub fn transition_faulted_to_ready(&mut self) {
        debug_assert!(
            matches!(self.state, TaskState::Faulted { .. }),
            "возобновление не-Faulted задачи: {:?}",
            self.state
        );
        self.state = TaskState::Ready;
    }

    /// task.exit: Running → Zombie (код выхода ждёт task.reap).
    pub fn transition_running_to_zombie(&mut self, code: u32) {
        debug_assert!(
            matches!(self.state, TaskState::Running),
            "завершение не-Running задачи: {:?}",
            self.state
        );
        self.state = TaskState::Zombie { code };
    }

    /// Можно ли войти в upcall СЕЙЧАС. Нет, пока воркер одолжен чужому
    /// процессу: upcall донора — адрес в ЕГО пространстве, прыжок туда
    /// исполнил бы чужой код с правами приёмника.
    pub fn upcall_open(&self) -> bool {
        self.upcall.entry != 0
            && !self.upcall_blocked
            && !self.kill_pending
            && self.donations.is_empty()
    }

    /// Ждёт ли толчок, который можно доставить сейчас.
    pub fn kick_ready(&self) -> bool {
        self.kick_pending && self.upcall_open()
    }

    /// Эффективный процесс исполнения (шаг 23, URPC): вершина стека
    /// донатов или владелец. Это процесс, чьи кап-таблицы резолвит каждый
    /// сисколл воркера и чей AS грузит преамбула диспетчера (CR3);
    /// счётчики задач, квоты и kill остаются за ВЛАДЕЛЬЦЕМ (`owner`) —
    /// заём не меняет принадлежность воркера.
    pub fn effective_proc(&self) -> ProcessId {
        self.donations
            .top()
            .map(|f| f.target_proc)
            .unwrap_or(self.owner)
    }
}

// ---------- Capabilities ----------

/// Типизированный индекс: CapId<Thread> нельзя спутать с CapId<Endpoint>.
pub struct CapId<O: KernelObjectIndex>(usize, PhantomData<fn() -> O>);

impl<O: KernelObjectIndex> Clone for CapId<O> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<O: KernelObjectIndex> Copy for CapId<O> {}
impl<O: KernelObjectIndex> CapId<O> {
    pub const fn new(i: usize) -> Self {
        Self(i, PhantomData)
    }

    /// Числовой хендл для ABI сисколов (монотонный ID пер-типовой таблицы).
    pub const fn index(self) -> usize {
        self.0
    }

    /// Полный хендл ABI: (тип KOBJ << 48) | монотонный индекс.
    ///
    /// Раскладка совпадает с `crate::capability::encode_object_id`, но
    /// ПРОСТРАНСТВО имён другое: это индекс пер-типовой таблицы капов
    /// процесса, а не слот глобального реестра объектов.
    pub const fn handle(self) -> usize {
        crate::capability::encode_object_id(O::OBJID, self.0)
    }
}

/// Предел монотонного ID: младшие 48 бит хендла ABI (старшие 16 —
/// тип KOBJ у ВСЕХ хендлов, включая возврат process.retype). 2^48
/// вставок на тип ≈ девять лет непрерывного минтинга при 10^6/с;
/// при достижении — честный отказ (TableExhausted), не алиасинг.
pub const CAP_ID_LIMIT: u64 = 1 << 48;

/// Тип KOBJ из хендла ABI капа (старшие 16 бит).
pub const fn cap_handle_type(handle: usize) -> usize {
    crate::capability::decode_object_type(handle)
}

/// Индекс пер-типовой таблицы из хендла ABI капа (младшие 48 бит).
pub const fn cap_handle_index(handle: usize) -> usize {
    crate::capability::decode_object_index(handle)
}

/// Хендл ABI капа -> типизированный `CapId`.
///
/// Несовпадение типа — `CapError::InvalidType`, а не повод искать кап дальше:
/// индексные пространства owned/refs разных типов независимы, и «угадывание»
/// типа дало бы алиасинг чужого капа. Индекс структурно ограничен маской
/// в 48 бит, поэтому всегда меньше `CAP_ID_LIMIT` — отдельная проверка предела
/// здесь не нужна (честный отказ по нему даёт `ObjectTable::insert`).
pub const fn cap_id_from_handle<O: KernelObjectIndex>(
    handle: usize,
) -> Result<CapId<O>, CapError> {
    if cap_handle_type(handle) != O::OBJID {
        return Err(CapError::InvalidType);
    }
    Ok(CapId::new(cap_handle_index(handle)))
}


/// Таблица одного типа: значения, адресованные монотонными ID. Счётчик
/// `next_id` только растёт — изъятый ID никогда не перевыдаётся, поэтому
/// устаревший хендл мёртв навсегда, безо всяких поколений и их предела
/// в 65 536 переиспользований на слот (прежняя схема, Д-15).
struct KindTable<T> {
    map: CapEntries<T>,
    next_id: u64,
}

// Monotonic IDs append; lookup remains logarithmic. Removing entries
// shifts the tail instead of allocating B-tree nodes. A temporary take
// reserves an invisible entry (None) until the cross-lock operation ends.
struct CapEntries<T> {
    entries: Vec<(u64, Option<T>)>,
}

impl<T> CapEntries<T> {
    fn new() -> Self { Self { entries: Vec::new() } }
    fn index(&self, id: &u64) -> Result<usize, usize> {
        self.entries.binary_search_by_key(id, |(key, _)| *key)
    }
    fn get(&self, id: &u64) -> Option<&T> {
        self.entries.get(self.index(id).ok()?)?.1.as_ref()
    }
    fn get_mut(&mut self, id: &u64) -> Option<&mut T> {
        let i = self.index(id).ok()?;
        self.entries[i].1.as_mut()
    }
    fn remove(&mut self, id: &u64) -> Option<T> {
        let i = self.index(id).ok()?;
        self.entries[i].1.as_ref()?;
        self.entries.remove(i).1
    }
    fn take_pending(&mut self, id: &u64) -> Option<T> {
        let i = self.index(id).ok()?;
        self.entries[i].1.take()
    }
    fn finish_pending(&mut self, id: &u64) -> bool {
        let Ok(i) = self.index(id) else { return false };
        if self.entries[i].1.is_some() { return false; }
        self.entries.remove(i);
        true
    }
    /// True iff the insertion occupies a new (not previously reserved) slot.
    fn insert(&mut self, id: u64, value: T) -> Result<bool, CapError> {
        match self.index(&id) {
            Ok(i) => {
                self.entries[i].1 = Some(value);
                Ok(false)
            }
            Err(i) => {
                crate::fallible::reserve(&mut self.entries, 1).map_err(|_| CapError::OutOfMemory)?;
                self.entries.insert(i, (id, Some(value)));
                Ok(true)
            }
        }
    }
    fn len(&self) -> usize { self.entries.len() }
    fn iter(&self) -> impl Iterator<Item = (&u64, &T)> {
        self.entries.iter().filter_map(|(id, val)| val.as_ref().map(|v| (id, v)))
    }
    fn values(&self) -> impl Iterator<Item = &T> { self.iter().map(|(_, v)| v) }
    fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.entries.iter_mut().filter_map(|(_, v)| v.as_mut())
    }
    fn retain(&mut self, mut pred: impl FnMut(&u64, &T) -> bool) {
        self.entries.retain(|(id, v)| v.as_ref().is_none_or(|v| pred(id, v)));
    }
}

impl<T> KindTable<T> {
    fn new() -> Self { Self { map: CapEntries::new(), next_id: 0 } }
}

/// Одна таблица на каждый тип объекта. Считает живые записи: квота
/// пер-процессных слотов (п.20) держится здесь, а не в сисколл-слое —
/// обойти её нельзя ни mint-ом, ни grant-ом.
pub struct ObjectTable<T> {
    kinds: Vec<KindTable<T>>,
    /// Квота живых записей (вставка сверх — `CapError::Limit`).
    limit: usize,
    /// Число занятых записей, включая временно изъятые под откат.
    used: usize,
}

/// Квота таблицы капов процесса по умолчанию (на каждую из owned/refs).
/// Защита от распухания TCB одной задачей (план 3.6.2); init получает
/// отдельную, большую квоту из boot-цепочки.
pub const DEFAULT_CAP_QUOTA: usize = 256;

/// Потолок кап-таблиц процесса группы без явного `TG_QUOTA_CAPS`
/// (правка 2026-12-08): дальше рост ограничен бюджетом памяти группы,
/// этот предел — только защита от переполнения счётчиков.
pub const CAP_QUOTA_MAX: usize = 1 << 20;
/// Свободных слотов меньше этого — таблицы растут до следующей операции
/// (запас покрывает одно IPC-сообщение с капами и mint-цепочку).
pub const CAP_LOW_WATER: usize = 32;
/// Шаг роста кап-таблиц (слотов на каждую из owned/refs).
pub const CAP_GROW_SLOTS: usize = 128;
/// Консервативная оценка цены слота с запасом на рост массива.
pub const CAP_SLOT_BYTES: usize = 128;

/// Страниц бюджета за `slots` слотов в обеих таблицах (owned + refs).
pub const fn cap_slots_pages(slots: usize) -> u64 {
    ((slots * 2 * CAP_SLOT_BYTES).div_ceil(4096)) as u64
}

impl<T> Default for ObjectTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ObjectTable<T> {
    /// Таблица с пустым KindTable на каждый тип закрытого реестра
    /// (`crate::kobject::OBJECT_TYPE_COUNT`) и квотой по умолчанию.
    pub fn new() -> Self {
        Self::new_capped(DEFAULT_CAP_QUOTA)
    }

    /// Таблица с заданной квотой живых записей (init — из boot-цепочки).
    pub fn new_capped(limit: usize) -> Self {
        Self::try_new_capped(limit).expect("boot/test capability tables")
    }

    /// Allocate the per-kind directory before exposing a new process.
    /// Each sorted array is initially empty; there is only one allocation.
    pub fn try_new_capped(limit: usize) -> Result<Self, MapError> {
        let mut kinds = Vec::new();
        kinds.try_reserve_exact(crate::kobject::OBJECT_TYPE_COUNT)
            .map_err(|_| MapError::OutOfMemory)?;
        for kind in 0..crate::kobject::OBJECT_TYPE_COUNT {
            let mut table = KindTable::new();
            // Type 0 is IRQ: handle 0 means "no cap" in IPC.
            if kind == crate::kobject::IRQKObj::OBJID {
                table.next_id = 1;
            }
            kinds.push(table);
        }
        Ok(Self { kinds, limit, used: 0 })
    }

    /// Текущая квота живых записей (для диагностики/тестов).
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Число живых записей по всем видам.
    pub fn used(&self) -> usize {
        self.used
    }

    /// Поднять/опустить квоту (boot-цепочка для init; в рантайме — только
    /// вниз: расширение чужой квоты — политика, не механика).
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
    }

    pub fn get<O: KernelObjectIndex>(&self, id: CapId<O>) -> Option<&T> {
        let kind = self.kinds.get(O::OBJID)?;
        kind.map.get(&(id.0 as u64))
    }

    /// Изъять значение по ID. Отдельная сверка хендла не нужна: ID
    /// уникален навсегда, изъятый ID мёртв — повторный take
    /// (устаревший хендл) даёт None.
    pub fn take<O: KernelObjectIndex>(&mut self, id: CapId<O>) -> Option<T> {
        let kind = self.kinds.get_mut(O::OBJID)?;
        let taken = kind.map.remove(&(id.0 as u64));
        if taken.is_some() {
            self.used -= 1;
        }
        taken
    }

    /// Вставить значение под свежим монотонным ID (добавление в конец
    /// отсортированного массива);
    /// отказы — исчерпание квоты живых записей ([`CapError::Limit`], п.20)
    /// и 2^48 ID пер-типового пространства (TableExhausted).
    pub fn insert<O: KernelObjectIndex>(&mut self, v: T) -> Result<CapId<O>, CapError> {
        if self.used >= self.limit {
            return Err(CapError::Limit);
        }
        let kind = self.kinds.get_mut(O::OBJID).ok_or(CapError::InvalidType)?;
        let id = kind.next_id;
        if id >= CAP_ID_LIMIT {
            return Err(CapError::TableExhausted);
        }
        kind.map.insert(id, v)?;
        kind.next_id += 1;
        self.used += 1;
        Ok(CapId::new(id as usize))
    }

    /// Detach without freeing the slot. Replacing this ID cannot allocate,
    /// even if another thread fills the remaining quota before rollback.
    fn take_pending_raw(&mut self, object_type: usize, index: usize) -> Option<T> {
        self.kinds.get_mut(object_type)?.map.take_pending(&(index as u64))
    }

    fn finish_pending_raw(&mut self, object_type: usize, index: usize) {
        if let Some(kind) = self.kinds.get_mut(object_type)
            && kind.map.finish_pending(&(index as u64))
        {
            self.used -= 1;
        }
    }

    /// Вернуть значение на место изъятия (откат неудачной операции).
    ///
    /// Контракт: только как undo `take` того же ID в той же критической
    /// секции. С монотонными ID это безопасно, и хендл капа остаётся
    /// жив: перевыдать уже выданный ID нельзя (`next_id` не
    /// возвращается), поэтому откат не пересекается ни с будущими
    /// mint, ни с чужими хендлами. В слотовой схеме откат поднимал
    /// поколение и убивал хендл отправителя.
    pub fn replace<O: KernelObjectIndex>(&mut self, id: CapId<O>, v: T) -> Result<(), CapError> {
        let kind = self.kinds.get_mut(O::OBJID).ok_or(CapError::InvalidType)?;
        if kind.map.insert(id.0 as u64, v)? {
            self.used += 1; // откат изъятия — запись снова жива
        }
        Ok(())
    }

    /// Borrow live values without copying the table (also used by teardown
    /// under memory pressure).
    pub fn values_of_type_iter(&self, object_type: usize) -> impl Iterator<Item = &T> {
        self.kinds.get(object_type).into_iter().flat_map(|k| k.map.values())
    }

    pub fn values_of_type(&self, object_type: usize) -> Vec<&T> {
        self.values_of_type_iter(object_type).collect()
    }

    // ---------- Тип-стёртый доступ (только перенос капов в IPC) ----------
    //
    // Индекс вида приходит числом из хендла ABI, а не из типа-параметра:
    // сообщение канала несёт капы разных типов разом. Семантика ровно та же,
    // что у типизированных `get`/`take`/`replace`/`insert`; типизированные пути
    // остаются единственными везде, где тип известен статически.

    /// Прочитать значение по нетипизированному хендлу.
    pub fn get_raw(&self, object_type: usize, index: usize) -> Option<&T> {
        let kind = self.kinds.get(object_type)?;
        kind.map.get(&(index as u64))
    }

    /// Изъять значение по нетипизированному хендлу.
    pub fn take_raw(&mut self, object_type: usize, index: usize) -> Option<T> {
        let kind = self.kinds.get_mut(object_type)?;
        let taken = kind.map.remove(&(index as u64));
        if taken.is_some() {
            self.used -= 1;
        }
        taken
    }

    /// Вернуть значение на место изъятия под тем же индексом (откат переноса).
    pub fn replace_raw(
        &mut self,
        object_type: usize,
        index: usize,
        v: T,
    ) -> Result<(), CapError> {
        let kind = self.kinds.get_mut(object_type).ok_or(CapError::InvalidType)?;
        if kind.map.insert(index as u64, v)? {
            self.used += 1;
        }
        Ok(())
    }

    /// Вставить значение под свежим монотонным ID; вернуть индекс.
    pub fn insert_raw(&mut self, object_type: usize, v: T) -> Result<usize, CapError> {
        if self.used >= self.limit {
            return Err(CapError::Limit);
        }
        let kind = self.kinds.get_mut(object_type).ok_or(CapError::InvalidType)?;
        let id = kind.next_id;
        if id >= CAP_ID_LIMIT {
            return Err(CapError::TableExhausted);
        }
        kind.map.insert(id, v)?;
        kind.next_id += 1;
        self.used += 1;
        Ok(id as usize)
    }
    /// Обойти живые записи одного вида (только чтение).
    pub fn for_each_in_kind_ref<O: KernelObjectIndex>(&self, mut f: impl FnMut(&T)) {
        let Some(kind) = self.kinds.get(O::OBJID) else {
            return;
        };
        for v in kind.map.values() {
            f(v);
        }
    }

    /// Обойти все живые записи одного вида (перекрёстные операции).
    pub fn for_each_in_kind<O: KernelObjectIndex>(&mut self, mut f: impl FnMut(&mut T)) {
        let Some(kind) = self.kinds.get_mut(O::OBJID) else {
            return;
        };
        for v in kind.map.values_mut() {
            f(v);
        }
    }

    /// In-place revocation; it must be possible to remove capabilities
    /// without allocating a list of the entries being removed.
    pub fn remove_where(
        &mut self,
        object_type: usize,
        mut pred: impl FnMut(&T) -> bool,
    ) -> usize {
        let Some(kind) = self.kinds.get_mut(object_type) else { return 0 };
        let before = kind.map.len();
        kind.map.retain(|_, value| !pred(value));
        let removed = before - kind.map.len();
        self.used -= removed;
        removed
    }

}

// ---------- Процесс ----------

/// Upcall-точка процесса (шаг 23, URPC): адрес входа и стек, на которые
/// ядро заводит ДОНАТ-воркер (`SYS_IPC_WORKER_DONATE`). Регистрирует
/// процесс САМ (своим же сисколлом) — донор не может впрыгнуть в
/// произвольный адрес чужой памяти: точка назначена приёмником. Стек —
/// готовый стек рантайма приёмника (кольцо URPC живёт в общей памяти,
/// сюда приходит только «воркер за работой»).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpcEntry {
    /// Точка входа (обязана быть выровнена на 16 — контракт трамплина).
    pub entry: usize,
    /// Стек приёмника для входа.
    pub stack: usize,
}

pub struct Process<A: Arch> {
    vm: A::Vm, // без Box, если не разделяется
    owned: ObjectTable<CapabilityData>,
    refs: ObjectTable<CapabilityReference>,
    /// Число живых задач процесса (п.7 доработка): точка spawn'а ядра
    /// ОБЯЗАНА звать [`Self::tasks_inc`], kill — [`Self::tasks_dec`];
    /// ноль на dec — «последняя задача умерла» — сигнал kill-пути на
    /// `ProcessTable::destroy`. Доступ только под PC-локом ячейки.
    tasks: usize,
    ever_attached: bool,
    /// Группа задач (шаг 22): object id записи `TaskGroupTable`, либо
    /// `None` — процесс вне группового учёта (boot-легаси; все процессы
    /// юзерспейса заводятся через `AS_CREATE` и группу имеют).
    /// Миграции нет: перенос живого процесса потребовал бы пересписания
    /// всех его зарядов (отдельный шаг, если понадобится).
    group: Option<usize>,
    /// Upcall-точка доната (шаг 23): `None` — донаты в процесс
    /// невозможны (`IPC_NO_UPCALL` у донора). Пишется только самим
    /// процессом (`SYS_IPC_UPCALL_REGISTER`) под PC-локом ячейки.
    ipc_entry: Option<IpcEntry>,
    /// Анонимная память AS (`MEM_ANON`/`MEM_MOVE`, правка 2026-12-08):
    /// экстенты, чьи страницы принадлежат этому адресному пространству
    /// и возвращаются пулу при `MEM_UNMAP` или разборе AS. См.
    /// [`crate::anon`].
    anon: AnonMap,
    /// Резервы адресов (`MEM_RESERVE`, PLAN 5.4): страница коммитится
    /// при первом касании. Внутри резерва присутствуют только
    /// закоммиченные анонимные страницы — см. [`crate::reserve`].
    reserves: crate::reserve::ReserveMap,
    /// Потолок роста кап-таблиц (правка 2026-12-08): `limit` таблиц
    /// растёт кусками [`CAP_GROW_SLOTS`] до этого значения, каждый кусок
    /// оплачен страницами бюджета памяти группы (`TG_QUOTA_MEM`).
    /// Ноль (или потолок ≤ лимита) — рост выключен, квота фиксирована.
    cap_ceiling: usize,
    /// Страниц, списанных с группы за рост кап-таблиц: возвращаются
    /// группе при `ProcessTable::destroy`.
    cap_pages: u64,
}

impl<A: Arch> Default for Process<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Arch> Process<A> {
    /// Новый процесс: пустые таблицы владения и ссылок.
    pub fn new() -> Self {
        Self {
            vm: A::new_vm(),
            owned: ObjectTable::new(),
            refs: ObjectTable::new(),
            tasks: 0,
            ever_attached: false,
            group: None,
            ipc_entry: None,
            anon: AnonMap::new(),
            reserves: crate::reserve::ReserveMap::new(),
            cap_ceiling: 0,
            cap_pages: 0,
        }
    }
    /// Процесс с уже существующим адресным пространством.
    ///
    /// Нужен точке входа ядра: корневой процесс наследует AS bootloader'а
    /// через `Arch::claim_current(cr3)`, а не получает свежий `A::new_vm()`.
    /// Тесты пользуются тем же конструктором, чтобы наблюдать отображения
    /// своего мока.
    ///
    /// Обходом точки контроля W^X это не является: конструктор лишь выбирает,
    /// ЧЕМ является AS процесса. Все отображения по-прежнему идут через
    /// [`Self::map_user`], и mutable-доступа к `vm` наружу нет (прежний
    /// `vm_mut` удалён именно поэтому).
    pub fn with_vm(vm: A::Vm) -> Self {
        Self {
            vm,
            owned: ObjectTable::new(),
            refs: ObjectTable::new(),
            tasks: 0,
            ever_attached: false,
            group: None,
            ipc_entry: None,
            anon: AnonMap::new(),
            reserves: crate::reserve::ReserveMap::new(),
            cap_ceiling: 0,
            cap_pages: 0,
        }
    }

    /// v3 (п.19): процесс с большой квотой слотов (boot-цепочка для init:
    /// сид-капы всей таблицы ресурсов + стартовая раздача).
    pub fn with_vm_and_quota(vm: A::Vm, per_table: usize) -> Self {
        Self {
            vm,
            owned: ObjectTable::new_capped(per_table),
            refs: ObjectTable::new_capped(per_table),
            tasks: 0,
            ever_attached: false,
            group: None,
            ipc_entry: None,
            anon: AnonMap::new(),
            reserves: crate::reserve::ReserveMap::new(),
            cap_ceiling: 0,
            cap_pages: 0,
        }
    }

    /// Шаг 22: процесс-член группы задач (квота кап-таблиц — дефолтная,
    /// [`DEFAULT_CAP_QUOTA`]; квоту группы применяет `AS_CREATE` через
    /// [`Self::with_vm_group_quota`]). Группа — object id записи
    /// `TaskGroupTable`; заряд PROCS за нового члена списывает вызывающий
    /// (симметрия: возврат — kill-путь по полю группы умершего).
    pub fn with_vm_and_group(vm: A::Vm, group: usize) -> Self {
        Self {
            vm,
            owned: ObjectTable::new(),
            refs: ObjectTable::new(),
            tasks: 0,
            ever_attached: false,
            group: Some(group),
            ipc_entry: None,
            anon: AnonMap::new(),
            reserves: crate::reserve::ReserveMap::new(),
            cap_ceiling: 0,
            cap_pages: 0,
        }
    }

    /// Шаг 22: процесс-член группы с наследованной квотой кап-таблиц
    /// (`TG_QUOTA_CAPS` группы; UNLIMITED → [`DEFAULT_CAP_QUOTA`]).
    /// Заряд PROCS — тоже на вызывающем (как у `with_vm_and_group`).
    pub fn with_vm_group_quota(vm: A::Vm, group: usize, ceiling: usize) -> Self {
        Self::try_with_vm_group_quota(vm, group, ceiling).expect("boot/test process tables")
    }

    /// AS_CREATE is fallible even after the page-table root was allocated.
    /// If either capability directory fails, retire that fresh VM explicitly.
    pub fn try_with_vm_group_quota(vm: A::Vm, group: usize, ceiling: usize) -> Result<Self, MapError> {
        Self::try_with_vm_group_quota_using(
            vm, group, ceiling, ObjectTable::try_new_capped, ObjectTable::try_new_capped,
        )
    }

    fn try_with_vm_group_quota_using(
        mut vm: A::Vm,
        group: usize,
        ceiling: usize,
        make_owned: impl FnOnce(usize) -> Result<ObjectTable<CapabilityData>, MapError>,
        make_refs: impl FnOnce(usize) -> Result<ObjectTable<CapabilityReference>, MapError>,
    ) -> Result<Self, MapError> {
        let start = ceiling.min(DEFAULT_CAP_QUOTA);
        let tables = make_owned(start).and_then(|owned| make_refs(start).map(|refs| (owned, refs)));
        let (owned, refs) = match tables {
            Ok(tables) => tables,
            Err(e) => {
                vm.teardown();
                return Err(e);
            }
        };
        Ok(Self {
            vm, owned, refs,
            tasks: 0,
            ever_attached: false,
            group: Some(group),
            ipc_entry: None,
            anon: AnonMap::new(),
            reserves: crate::reserve::ReserveMap::new(),
            cap_ceiling: ceiling,
            cap_pages: 0,
        })
    }

    /// Зарегистрировать upcall-точку доната (шаг 23): только сам процесс
    /// (`SYS_IPC_UPCALL_REGISTER`), повторная регистрация перезаписывает
    /// (обновление рантайма). Гейт прав не нужен — операция над СОБОЙ.
    pub fn set_ipc_entry(&mut self, entry: IpcEntry) {
        self.ipc_entry = Some(entry);
    }

    /// Текущая upcall-точка (`None` — донаты в процесс невозможны).
    pub fn ipc_entry(&self) -> Option<IpcEntry> {
        self.ipc_entry
    }

    /// Группа задач процесса (шаг 22): `None` — вне группового учёта.
    pub fn group(&self) -> Option<usize> {
        self.group
    }

    /// Квота кап-слотов процесса (на каждую таблицу owned/refs).
    /// Поднять можно только на boot (init); в рантайме — только вниз.
    pub fn set_cap_quota(&mut self, per_table: usize) {
        self.owned.set_limit(per_table);
        self.refs.set_limit(per_table);
        // Явная квота — жёсткая: рост из бюджета выключен.
        self.cap_ceiling = 0;
    }

    /// Нужен ли рост кап-таблиц (правка 2026-12-08): у процесса группы
    /// свободных слотов в одной из таблиц меньше [`CAP_LOW_WATER`], а
    /// потолок не достигнут. `Some((group, slots, pages))` — сколько
    /// слотов добавить каждой таблице и сколько страниц списать группе.
    pub fn cap_growth_wanted(&self) -> Option<(usize, usize, u64)> {
        let group = self.group?;
        let limit = self.owned.limit();
        if limit >= self.cap_ceiling {
            return None;
        }
        let free = (limit - self.owned.used().min(limit))
            .min(self.refs.limit().saturating_sub(self.refs.used()));
        if free >= CAP_LOW_WATER {
            return None;
        }
        let slots = CAP_GROW_SLOTS.min(self.cap_ceiling - limit);
        Some((group, slots, cap_slots_pages(slots)))
    }

    /// Применить оплаченный рост: обе таблицы +`slots`, учёт страниц.
    pub fn cap_grow(&mut self, slots: usize, pages: u64) {
        self.owned.set_limit(self.owned.limit() + slots);
        self.refs.set_limit(self.refs.limit() + slots);
        self.cap_pages += pages;
    }

    /// Страниц бюджета группы, оплативших рост кап-таблиц (возврат при
    /// разборе процесса).
    pub fn cap_pages_charged(&self) -> u64 {
        self.cap_pages
    }

    /// Текущая квота кап-таблиц владения (диагностика/тесты; refs — той же
    /// величины: обе ставятся парой).
    pub fn cap_quota(&self) -> usize {
        self.owned.limit()
    }

    /// Задача заспавнена в этот процесс (п.7): счётчик живых задач + 1.
    /// Обязан вызываться точкой spawn'а ядра под PC-локом ячейки.
    pub fn tasks_inc(&mut self) {
        self.ever_attached = true;
        self.tasks = self.tasks.saturating_add(1);
    }

    /// Задача умерла (п.7): счётчик - 1; `Some(())` — это была ПОСЛЕДНЯЯ,
    /// kill-путь обязан сделать `ProcessTable::destroy` (капы дропнутся).
    /// `None` — задачи ещё живы (или счётчик уже ноль — повторный dec).
    pub fn tasks_dec(&mut self) -> Option<()> {
        if self.tasks == 0 {
            // Повторный dec (двойной kill-путь) — не уводить в underflow.
            return None;
        }
        self.tasks -= 1;
        (self.tasks == 0).then_some(())
    }

    /// A loader can abandon this process directly until a context is
    /// attached. After that, the task's exit owns process teardown.
    pub(crate) fn is_unstarted(&self) -> bool {
        !self.ever_attached
    }

    /// Число живых задач (диагностика/тесты).
    pub fn tasks_alive(&self) -> usize {
        self.tasks
    }

    /// Записать владение (ядро выдаёт сид-набор и объекты ядра).
    pub fn insert_owned<O: KernelObjectIndex>(
        &mut self,
        data: CapabilityData,
    ) -> Result<CapId<O>, CapError> {
        self.owned.insert::<O>(data)
    }

    /// Выдать ссылку из владения в свою таблицу `refs`.
    ///
    /// Источник и результат — один тип `O`, поэтому перепутать типы
    /// источника и ссылки невозможно: это ошибка компиляции. Тип
    /// ограничен [`Referenceable`] — не каждый объект выдаёт ссылки.
    pub fn mint_reference<O: KernelObjectIndex + Referenceable + TypeRights>(
        &mut self,
        source: CapId<O>,
        rights: Rights,
        badge: Option<usize>,
    ) -> Result<CapId<O>, CapError> {
        // Сужение монотонно: права ссылки не выходят за набор типа
        // (владелец несёт весь набор типа).
        if (rights & !<O as TypeRights>::RIGHTS) != Rights::empty() {
            return Err(CapError::RightsMismatch);
        }
        let data = self.owned.get(source).ok_or(CapError::NotFound)?;
        // Предел числа ссылок: переполнение счётчика не допускается
        // (заворот в ноль означал бы «объект свободен»).
        if !data.try_add_reference() {
            return Err(CapError::ReferenceLimit);
        }
        match self
            .refs
            .insert::<O>(CapabilityReference::narrow(data, rights, badge))
        {
            Ok(id) => Ok(id),
            Err(err) => {
                data.remove_reference();
                Err(err)
            }
        }
    }

    /// Передать ссылку в таблицу `refs` другого процесса.
    ///
    /// Связка «источник → ссылка» всё так же один тип `O`; процессы
    /// должны быть различны (два `&mut` одного процесса не пройдут
    /// проверку заимствований).
    pub fn grant_reference<O: KernelObjectIndex + Referenceable + TypeRights>(
        source: CapId<O>,
        from: &mut Self,
        to: &mut Self,
        rights: Rights,
        badge: Option<usize>,
    ) -> Result<CapId<O>, CapError> {
        if (rights & !<O as TypeRights>::RIGHTS) != Rights::empty() {
            return Err(CapError::RightsMismatch);
        }
        let data = from.owned.get(source).ok_or(CapError::NotFound)?;
        if !data.try_add_reference() {
            return Err(CapError::ReferenceLimit);
        }
        match to
            .refs
            .insert::<O>(CapabilityReference::narrow(data, rights, badge))
        {
            Ok(id) => Ok(id),
            Err(err) => {
                data.remove_reference();
                Err(err)
            }
        }
    }

    /// Отчеканить ссылку из ссылки (ABI сисколов: хендл пользователя —
    /// запись в `refs`). Сужение дважды монотонно: новые права —
    /// подмножество и набора типа, и прав источника; источник обязан
    /// нести MINT. Счётчик ссылок — на владельческой записи объекта.
    pub fn mint_from_reference<O: KernelObjectIndex + Referenceable + TypeRights>(
        &mut self,
        source: CapId<O>,
        rights: Rights,
        badge: Option<usize>,
    ) -> Result<CapId<O>, CapError> {
        if (rights & !<O as TypeRights>::RIGHTS) != Rights::empty() {
            return Err(CapError::RightsMismatch);
        }
        let src = self.refs.get(source).ok_or(CapError::NotFound)?;
        if !src.rights().contains(Rights::MINT) {
            return Err(CapError::RightsMismatch);
        }
        if (rights & !src.rights()) != Rights::empty() {
            return Err(CapError::RightsMismatch);
        }
        let object_id = src.referenced_object;
        let derived = src.derive(rights, badge);

        // Счётчик ссылок живёт на владельческой записи объекта
        let mut added = false;
        let mut found = false;
        self.owned.for_each_in_kind::<O>(|d| {
            if !found && d.referenced_object == object_id {
                found = true;
                added = d.try_add_reference();
            }
        });
        if !found {
            return Err(CapError::NotFound);
        }
        if !added {
            return Err(CapError::ReferenceLimit);
        }

        match self
            .refs
            .insert::<O>(derived)
        {
            Ok(id) => Ok(id),
            Err(err) => {
                let mut rolled_back = false;
                self.owned.for_each_in_kind::<O>(|d| {
                    if !rolled_back && d.referenced_object == object_id {
                        d.remove_reference();
                        rolled_back = true;
                    }
                });
                Err(err)
            }
        }
    }

    /// Передать ссылку в другой процесс (sys-cap.grant): источник обязан
    /// нести TRANSFER (право передачи авторитета); новые права —
    /// подмножество прав источника и набора типа. Счётчик ссылок — на
    /// владельческой записи объекта в источнике.
    ///
    /// Вызывающий держит оба пер-процессных лока (порядок — возрастание
    /// pid, см. `ProcessTable::with_two_processes`); `self` и `to`
    /// различны (самопередача — это mint, сискол её отсекает).
    pub fn grant_from_reference<O: KernelObjectIndex + Referenceable + TypeRights>(
        &mut self,
        source: CapId<O>,
        to: &mut Self,
        rights: Rights,
        badge: Option<usize>,
    ) -> Result<CapId<O>, CapError> {
        if (rights & !<O as TypeRights>::RIGHTS) != Rights::empty() {
            return Err(CapError::RightsMismatch);
        }
        let src = self.refs.get(source).ok_or(CapError::NotFound)?;
        if !src.rights().contains(Rights::TRANSFER) {
            return Err(CapError::RightsMismatch);
        }
        if (rights & !src.rights()) != Rights::empty() {
            return Err(CapError::RightsMismatch);
        }
        let object_id = src.referenced_object;
        let derived = src.derive(rights, badge);

        // Счётчик ссылок живёт на владельческой записи объекта
        let mut added = false;
        let mut found = false;

        self.owned.for_each_in_kind::<O>(|d| {
            if !found && d.referenced_object == object_id {
                found = true;
                added = d.try_add_reference();
            }
        });
        if !found {
            return Err(CapError::NotFound);
        }
        if !added {
            return Err(CapError::ReferenceLimit);
        }

        match to
            .refs
            .insert::<O>(derived)
        {
            Ok(id) => Ok(id),
            Err(err) => {
                let mut rolled_back = false;
                self.owned.for_each_in_kind::<O>(|d| {
                    if !rolled_back && d.referenced_object == object_id {
                        d.remove_reference();
                        rolled_back = true;
                    }
                });
                Err(err)
            }
        }
    }

    pub fn owned_cap<O: KernelObjectIndex>(&self, id: CapId<O>) -> Option<&CapabilityData> {
        self.owned.get(id)
    }

    pub fn ref_cap<O: KernelObjectIndex>(&self, id: CapId<O>) -> Option<&CapabilityReference> {
        self.refs.get(id)
    }

    pub fn remove_owned_capability<O: KernelObjectIndex>(
        &mut self,
        id: CapId<O>,
    ) -> Result<CapabilityData, CapError> {
        let data = self.owned.take(id).ok_or(CapError::NotFound)?;
        // Инвалидация выданных ссылок ждёт epoch-механизма; пока отзывать
        // владение можно только без живых ссылок — иначе ссылки стали бы
        // висячими (CWE-672: операция на отозванном ресурсе).
        if data.reference_count() > 1 {
            self.owned.replace::<O>(id, data)?;
            return Err(CapError::HasReferences);
        }
        Ok(data)
    }

    /// v3/п.20: изъять владельческую запись БЕЗ проверки ссылок — путь revoke
    /// (ссылки гасит глобальный sweep сразу после; проверка HasReferences
    /// тут смысла не имеет — отозвать и есть смысл операции).
    pub fn take_owned_capability<O: KernelObjectIndex>(
        &mut self,
        id: CapId<O>,
    ) -> Option<CapabilityData> {
        self.owned.take(id)
    }

    /// Шаг 22: вернуть изъятую владельческую запись на место (undo
    /// [`Self::take_owned_capability`] тем же индексом — контракт
    /// `ObjectTable::replace`, критическая секция та же). Путь: отказ
    /// `TASK_GROUP_DESTROY` по не-пустой группе обязан вернуть кап.
    pub fn restore_owned_capability<O: KernelObjectIndex>(
        &mut self,
        id: CapId<O>,
        data: CapabilityData,
    ) {
        let _ = self.owned.replace::<O>(id, data);
    }

    /// v3/п.20: гасить ВСЕ ссылки на объект в этом процессе (revoke-sweep).
    /// Возвращает число изъятых. Тип-стёртый — вызывается из ProcessTable.
    pub fn remove_refs_by_object_raw(&mut self, object_type: usize, object_id: usize) -> usize {
        self.refs
            .remove_where(object_type, |r| r.object_id() == object_id)
    }

    /// Изъять ссылку БЕЗ декремента источника: декремент делает ядро
    /// глобальным поиском владельческой записи (cap.destroy после
    /// межпроцессного grant — запись-источник в другом процессе).
    pub fn take_reference<O: KernelObjectIndex>(
        &mut self,
        id: CapId<O>,
    ) -> Option<CapabilityReference> {
        self.refs.take(id)
    }

    /// For a release/revoke which can fail after the process lock is dropped.
    pub fn take_owned_pending<O: KernelObjectIndex>(&mut self, id: CapId<O>) -> Option<CapabilityData> {
        self.owned.take_pending_raw(O::OBJID, id.index())
    }

    pub fn remove_owned_pending<O: KernelObjectIndex>(&mut self, id: CapId<O>) -> Result<CapabilityData, CapError> {
        let cap = self.owned.get(id).ok_or(CapError::NotFound)?;
        if cap.reference_count() > 1 {
            return Err(CapError::HasReferences);
        }
        self.take_owned_pending(id).ok_or(CapError::NotFound)
    }

    pub fn finish_owned_pending<O: KernelObjectIndex>(&mut self, id: CapId<O>) {
        self.owned.finish_pending_raw(O::OBJID, id.index());
    }

    /// Вернуть изъятую ссылку на место (откат кап-передачи: справа
    /// TRANSFER не нашёлся / таблица получателя отказала). Откат
    /// возвращает кап под тем же ID — хендл отправителя остаётся жив.
    pub fn restore_reference<O: KernelObjectIndex>(
        &mut self,
        id: usize,
        reference: CapabilityReference,
    ) -> Result<(), CapError> {
        self.refs.replace::<O>(CapId::new(id), reference)
    }

    /// Перенести ссылку в другой процесс (кап-в-сообщении): refcount
    /// владельческой записи НЕ меняется (переезд, не копия); источник
    /// теряет ID — он больше никогда не перевыдаётся. TRANSFER обязателен.
    pub fn move_reference<O: KernelObjectIndex + Referenceable + TypeRights>(
        &mut self,
        id: usize,
        to: &mut Self,
    ) -> Result<CapId<O>, CapError> {
        let reference = self
            .refs
            .take::<O>(CapId::new(id))
            .ok_or(CapError::NotFound)?;
        if !reference.rights().contains(Rights::TRANSFER) {
            // Вернуть на место: тот же ID, хендл отправителя жив
            self.refs.replace::<O>(CapId::new(id), reference)?;
            return Err(CapError::RightsMismatch);
        }
        match to.refs.insert::<O>(reference) {
            Ok(new_id) => Ok(new_id),
            Err(err) => {
                self.refs.replace::<O>(CapId::new(id), reference)?;
                Err(err)
            }
        }
    }

    /// Confine a freshly minted range reference before exposing its handle.
    pub fn restrict_range_reference<O: KernelObjectIndex>(
        &mut self,
        id: CapId<O>,
        base: usize,
        len: usize,
    ) -> Result<(), CapError> {
        let kind = self
            .refs
            .kinds
            .get_mut(O::OBJID)
            .ok_or(CapError::InvalidType)?;
        let reference = kind.map.get_mut(&(id.0 as u64)).ok_or(CapError::NotFound)?;
        reference.set_range_bounds(base, len);
        Ok(())
    }

    /// Вставить готовую ссылку (кап, приехавший из сообщения канала;
    /// refcount уже учтён — переезд, не копия). Возвращает монотонный
    /// ID для хендла ABI.
    pub fn insert_reference_value<O: KernelObjectIndex>(
        &mut self,
        reference: CapabilityReference,
    ) -> Result<CapId<O>, CapError> {
        self.refs.insert::<O>(reference)
    }

    /// Вставить ссылку на объект, владельческая запись которого живёт в
    /// другом процессе (mint/grant из granted-ссылки: глобальный инкремент
    /// уже выполнен ProcessTable::increment_source_except). Права обязаны
    /// быть подмножеством набора типа; сужение относительно источника
    /// проверено вызывающей стороной до отката на этот путь.
    pub fn mint_foreign_reference<O: KernelObjectIndex + TypeRights>(
        &mut self,
        rights: Rights,
        object_id: usize,
        badge: Option<usize>,
    ) -> Result<CapId<O>, CapError> {
        if (rights & !<O as TypeRights>::RIGHTS) != Rights::empty() {
            return Err(CapError::RightsMismatch);
        }
        self.insert_reference_value::<O>(CapabilityReference::raw(rights, object_id, badge))
    }

    /// Изъять ссылку по ID хендла ABI: ID монотонный, изъятый ID мёртв
    /// навсегда — устаревший хендл не изымает «текущего жильца».
    pub fn take_reference_checked<O: KernelObjectIndex>(
        &mut self,
        id: usize,
    ) -> Option<CapabilityReference> {
        self.refs.take::<O>(CapId::new(id))
    }
    // ---------- Перенос ссылок между процессами (IPC) ----------
    //
    // Нетипизированные, потому что сообщение канала несёт капы разных видов
    // разом. Счётчик ссылок при переносе НЕ меняется: это move, а не copy.

    /// Права ссылки по нетипизированному хендлу.
    ///
    /// Право `TRANSFER` обязан проверить отправитель ДО изъятия: ни
    /// `take_ref_raw`, ни типизированный `take_reference` не проверяют ничего.
    pub fn ref_rights_raw(&self, object_type: usize, index: usize) -> Option<Rights> {
        self.refs.get_raw(object_type, index).map(|r| r.rights())
    }

    /// Изъять ссылку по нетипизированному хендлу БЕЗ изменения счётчика.
    ///
    /// Счётчик владельческой записи остаётся прежним, потому что ссылка
    /// продолжает жить — теперь in-flight в очереди канала. Отсюда жёсткая
    /// обязанность: in-flight ссылка должна либо доехать до приёмника
    /// (`insert_ref_raw`), либо быть списанной через
    /// `ProcessTable::decrement_source`. Иначе счётчик владельца навсегда
    /// останется завышенным, а `remove_owned_capability` — заблокированным
    /// `HasReferences`.
    pub fn take_ref_pending_raw(&mut self, object_type: usize, index: usize) -> Option<CapabilityReference> {
        self.refs.take_pending_raw(object_type, index)
    }

    pub fn finish_ref_pending_raw(&mut self, object_type: usize, index: usize) {
        self.refs.finish_pending_raw(object_type, index);
    }

    pub fn take_ref_raw(&mut self, object_type: usize, index: usize) -> Option<CapabilityReference> {
        self.refs.take_raw(object_type, index)
    }

    /// Вернуть переносимую ссылку на место под тем же индексом (откат переноса).
    ///
    /// Хендл отправителя остаётся жив: монотонный индекс не переиздаётся.
    pub fn restore_ref_raw(
        &mut self,
        object_type: usize,
        index: usize,
        reference: CapabilityReference,
    ) -> Result<(), CapError> {
        self.refs.replace_raw(object_type, index, reference)
    }

    /// Вставить перенесённую ссылку; вернуть её новый индекс (приём из IPC).
    ///
    /// Валидации нет намеренно: значение уже проверено на стороне отправителя,
    /// а счётчик учтён самим переносом (см. `take_ref_raw`).
    pub fn insert_ref_raw(
        &mut self,
        object_type: usize,
        reference: CapabilityReference,
    ) -> Result<usize, CapError> {
        self.refs.insert_raw(object_type, reference)
    }

    /// Шаг 24 (кап-в-сообщении, копия): создать дубликат ссылки для
    /// отправки в сообщении — БЕЗ вставки в какую-либо таблицу (ссылка
    /// «в полёте»). Возврат — (ссылка, локально_ли_инкрементирован).
    ///
    /// * owned-источник (`owned_source == true`): счётчик +1 здесь же
    ///   (запись жива в этой таблице); ссылка несёт ПОЛНЫЙ набор прав
    ///   типа (бейджа нет — как у `mint_reference` из владения).
    /// * ref-источник: права/бейдж сохраняются, источник обязан нести
    ///   `MINT` (attenuation); запись-владелец ищется СНАЧАЛА локально
    ///   (mint из granted-ссылки тому же процессу), затем — глобально
    ///   (`ProcessTable::increment_source_raw`) вызывающим.
    ///
    /// `None` — хендл не резолвится (нет записи) или счётчик источника
    /// исчерпан (переполнение не заворачиваем в ноль).
    pub fn copy_cap_raw(
        &self,
        object_type: usize,
        index: usize,
        owned_source: bool,
    ) -> Option<(CapabilityReference, bool)> {
        if owned_source {
            // Права типа — по реестру (полный набор владения).
            let rights = crate::kobject::type_rights_of(object_type)?;
            let data = self.owned.get_raw(object_type, index)?;
            if !data.try_add_reference() {
                return None;
            }
            Some((
                CapabilityReference::raw(rights, data.object_id(), None),
                true,
            ))
        } else {
            let reference = *self.refs.get_raw(object_type, index)?;
            if !reference.rights().contains(Rights::MINT) {
                return None;
            }
            // Локальная запись-владелец (mint из ссылки своего процесса):
            // если нет — глобальный инкремент на вызывающем.
            let Some(kind) = self.owned.kinds.get(object_type) else {
                return Some((reference, false));
            };
            for data in kind.map.values() {
                if data.referenced_object == reference.object_id() {
                    if !data.try_add_reference() {
                        return None;
                    }
                    return Some((reference, true));
                }
            }
            Some((reference, false))
        }
    }

    /// Шаг 24 (CAP_INFO): данные записи владения по нетипизированному
    /// хендлу — (object id, счётчик держателей). None — записи нет.
    pub fn owned_cap_raw(
        &self,
        object_type: usize,
        index: usize,
    ) -> Option<(usize, usize)> {
        let data = self.owned.get_raw(object_type, index)?;
        Some((data.object_id(), data.reference_count()))
    }

    /// Шаг 24 (CAP_INFO): данные ссылки по нетипизированному хендлу —
    /// (права, object id, бейдж). None — записи нет.
    pub fn ref_cap_raw(
        &self,
        object_type: usize,
        index: usize,
    ) -> Option<(Rights, usize, Option<usize>)> {
        let r = self.refs.get_raw(object_type, index)?;
        Some((r.rights(), r.object_id(), r.badge()))
    }

    /// Число живых ссылок на объект в ЭТОМ процессе (глобальный подсчёт
    /// — ProcessTable::count_refs).
    pub fn count_refs_by_object<O: KernelObjectIndex>(&self, object_id: usize) -> usize {
        let mut count = 0usize;
        self.refs.for_each_in_kind_ref::<O>(|r| {
            if r.referenced_object == object_id {
                count += 1;
            }
        });
        count
    }

    /// Убрать владельческую запись по объекту (epoch-lite: последняя
    /// ссылка закрыта — запись больше не нужна). true — нашлась.
    pub fn remove_owned_by_object<O: KernelObjectIndex>(&mut self, object_id: usize) -> bool {
        let Some(kind) = self.owned.kinds.get(O::OBJID) else {
            return false;
        };
        let Some(key) = kind
            .map
            .iter()
            .find(|(_, d)| d.referenced_object == object_id)
            .map(|(k, _)| *k)
        else {
            return false;
        };
        self.owned.take::<O>(CapId::new(key as usize)).is_some()
    }

    /// Уменьшить счётчик владельческой записи объекта (глобальный
    /// декремент, шаг ProcessTable::decrement_source). `Some(осталось)` —
    /// запись нашлась (сколько держателей у неё осталось, с владельцем).
    pub fn decrement_owned_reference<O: KernelObjectIndex>(&mut self, object_id: usize) -> Option<usize> {
        let mut left = None;
        self.owned.for_each_in_kind::<O>(|d| {
            if left.is_none() && d.referenced_object == object_id {
                left = Some(d.remove_reference());
            }
        });
        left
    }

    /// Шаг 24 (хендлы-в-сообщении): типо-стёртый инкремент счётчика
    /// записи-владельца в таблице owned этого процесса (глобальный
    /// `ProcessTable::increment_source_raw` обходит процессы и зовёт
    /// это). `true` — запись нашлась и счётчик увеличен.
    pub fn increment_owned_raw(&mut self, object_type: usize, object_id: usize) -> bool {
        let Some(kind) = self.owned.kinds.get_mut(object_type) else {
            return false;
        };
        let mut done = false;
        for d in kind.map.values_mut() {
            if !done && d.referenced_object == object_id {
                done = d.try_add_reference();
            }
        }
        done
    }

    /// Жива ли владельческая запись объекта в этой таблице (без инкремента):
    /// приём ссылки в полёте сверяет с ней отзыв/смерть владельца.
    pub fn owns_raw(&self, object_type: usize, object_id: usize) -> bool {
        self.owned.kinds.get(object_type).is_some_and(|kind| {
            kind.map.values().any(|d| d.referenced_object == object_id)
        })
    }

    /// Шаг 24 (хендлы-в-сообщении): типо-стёртый декремент счётчика
    /// записи-владельца в таблице owned этого процесса (глобальный
    /// `ProcessTable::decrement_source_raw` обходит процессы и зовёт
    /// это). `Some(осталось)` — запись нашлась и счётчик уменьшен.
    pub fn decrement_owned_raw(&mut self, object_type: usize, object_id: usize) -> Option<usize> {
        let kind = self.owned.kinds.get_mut(object_type)?;
        let mut left = None;
        for d in kind.map.values_mut() {
            if left.is_none() && d.referenced_object == object_id {
                left = Some(d.remove_reference());
            }
        }
        left
    }

    /// Увеличить счётчик владельческой записи объекта (глобальный
    /// инкремент, симметрично decrement_owned_reference: mint/grant из
    /// granted-ссылки, когда запись-источник в другом процессе).
    /// false — записи нет или счётчик исчерпан.
    pub fn increment_owned_reference<O: KernelObjectIndex>(&mut self, object_id: usize) -> bool {
        let mut done = false;
        self.owned.for_each_in_kind::<O>(|d| {
            if !done && d.referenced_object == object_id {
                done = d.try_add_reference();
            }
        });
        done
    }

    pub fn remove_referenced_capability<O: KernelObjectIndex>(
        &mut self,
        id: CapId<O>,
    ) -> Result<CapabilityReference, CapError> {
        let reference = self.refs.take(id).ok_or(CapError::NotFound)?;
        // Уменьшить счётчик записи-источника: пока ищем только в своём
        // owned (межпроцессное уменьшение — с глобальным реестром объектов).
        let mut done = false;
        self.owned.for_each_in_kind::<O>(|d| {
            if !done && d.referenced_object == reference.referenced_object {
                d.remove_reference();
                done = true;
            }
        });
        Ok(reference)
    }

    // ---------- Задачи ----------

    /// All live references, borrowed from the process (OBJID, ID, object).
    /// The removed process is private to teardown so no snapshot is needed.
    pub fn refs_iter(&self) -> impl Iterator<Item = (usize, usize, usize)> + '_ {
        self.refs.kinds.iter().enumerate().flat_map(|(objid, kind)| {
            kind.map.iter().map(move |(id, r)| (objid, *id as usize, r.referenced_object))
        })
    }

    pub fn refs_snapshot(&self) -> Vec<(usize, usize, usize)> {
        self.refs_iter().collect()
    }

    /// Адресное пространство процесса (трансляция — валидация буферов).
    ///
    /// Доступа на запись наружу нет намеренно: единственный санкционированный
    /// путь отобразить user-память — [`Self::map_user`]. Иначе политику W^X
    /// (`MemoryFlags::for_rights`) обошли бы вызовом `vm.map(..)` с
    /// произвольными флагами — в том числе из сисколл-крейта `system_impl`.
    pub fn vm(&self) -> &A::Vm {
        &self.vm
    }

    /// п.10 (шаг 11): разрушить AS процесса — вернуть учтённые служебные
    /// кадры (таблицы, корень) пулу. Вызывается kill-каскадом, когда
    /// последняя задача процесса умерла; листовые кадры данных живут за
    /// капами диапазонов (см. [`VirtualMemory::teardown`]).
    ///
    /// Отдельный метод (а не `vm_mut`): разрушение — санкционированный
    /// единственный мутатор AS вне map-политики, и он виден в ревью.
    pub fn teardown_vm(&mut self) -> usize {
        self.vm.teardown()
    }

    /// Живые object id owned-капов вида `O` (kill-каскад п.7/п.10:
    /// снять записи SPACES умирающего процесса — aspace.rs требует
    /// «запись AS обязан снимать kill-путь»).
    pub fn owned_object_ids_iter<O: KernelObjectIndex>(&self) -> impl Iterator<Item = usize> + '_ {
        self.owned.values_of_type_iter(O::OBJID).map(|d| d.object_id())
    }

    pub fn owned_object_ids<O: KernelObjectIndex>(&self) -> Vec<usize> {
        self.owned_object_ids_iter::<O>().collect()
    }

    // ---------- Отображение user-памяти ----------

    /// Отобразить физический диапазон в адресное пространство процесса.
    ///
    /// Единственная точка отображения user-памяти: проверяет право `MAP`,
    /// длину и выравнивание, переводит права капа во флаги страницы через
    /// `MemoryFlags::for_rights` (политика W^X) и отдаёт диапазон адресному
    /// пространству. `VirtualMemory::map` контрактно атомарен: при ошибке
    /// таблицы не изменяются.
    ///
    /// Принимает физический адрес, а не кап: реестра кернельных объектов ещё
    /// нет, поэтому будущий сисколл-слой сам резолвит кап `FrameRangeKObj`,
    /// проверяет права держателя и вызывает этот метод.
    pub fn map_user(
        &mut self,
        va: VirtualAddress,
        phys: PhysicalAddress,
        len: usize,
        page: PageSize,
        rights: Rights,
    ) -> Result<(), MapError> {
        self.map_user_attr(va, phys, len, page, rights, crate::frames::CacheAttr::Wb)
    }

    /// v3 (п.19): отобразить диапазон с типом памяти `cache` — его
    /// выбирает сисколл-слой ([`CacheAttr::effective`]): атрибут
    /// диапазона из res_desc или более сильный по запросу
    /// («enforcement — в MMU, не в сисколлах», план 3.6.1/3.6.5).
    ///
    /// Pool memory mapped with another type than writeback has had its
    /// direct-map alias retyped before ([`crate::frames::FrameTable::begin_retype`]).
    pub fn map_user_attr(
        &mut self,
        va: VirtualAddress,
        phys: PhysicalAddress,
        len: usize,
        page: PageSize,
        rights: Rights,
        cache: crate::frames::CacheAttr,
    ) -> Result<(), MapError> {
        if !rights.contains(Rights::MAP) {
            return Err(MapError::PermissionDenied);
        }
        let granule = page.bytes();
        if len == 0 || !len.is_multiple_of(granule) {
            return Err(MapError::InvalidLength);
        }
        if !va.as_usize().is_multiple_of(granule) || !phys.as_usize().is_multiple_of(granule) {
            return Err(MapError::NotAligned);
        }
        if self.reserves.overlaps(va.as_usize(), len) {
            return Err(MapError::AlreadyMapped);
        }
        let flags = MemoryFlags::for_rights(rights)? | cache.flags();
        self.vm.map(va, phys, len, page, flags)
    }

    /// Разорвать отображение `[va, va + len)` и инвалидировать TLB.
    ///
    /// `flush` вызывается только после `unmap` — по контракту
    /// `VirtualMemory::flush` после `map` он не требуется: выданный заново
    /// из пула диапазон был инвалидирован при своём `unmap`.
    pub fn unmap_user(
        &mut self,
        va: VirtualAddress,
        len: usize,
    ) -> Result<PhysicalAddress, MapError> {
        let phys = self.vm.unmap(va, len)?;
        self.vm.flush(va, len);
        Ok(phys)
    }

    /// [`Self::unmap_user`] for the revoke sweep: never refuses for want
    /// of a frame to split a large leaf, it drops the leaf whole
    /// ([`VirtualMemory::unmap_covering`]). A revoked range must not stay
    /// mapped.
    pub fn unmap_user_covering(
        &mut self,
        va: VirtualAddress,
        len: usize,
    ) -> Result<PhysicalAddress, MapError> {
        let phys = self.vm.unmap_covering(va, len)?;
        self.vm.flush(va, len);
        Ok(phys)
    }

    /// `MEM_ANON`/`MEM_MOVE`: отобразить анонимные кадры `phys` подряд с
    /// `va` (writeback) и записать экстент за `owner`. Физически смежные
    /// кадры идут одним `map`. Отказ — снятие уже отображённого префикса:
    /// таблицы и учёт как до вызова, кадры остаются вызывающему.
    pub fn map_anon(
        &mut self,
        va: VirtualAddress,
        phys: &[PhysicalAddress],
        rights: Rights,
        owner: AnonOwner,
    ) -> Result<(), MapError> {
        let page = PageSize::Kb4.bytes();
        if phys.is_empty() {
            return Err(MapError::InvalidLength);
        }
        if !va.as_usize().is_multiple_of(page) {
            return Err(MapError::NotAligned);
        }
        let len = phys
            .len()
            .checked_mul(page)
            .ok_or(MapError::InvalidLength)?;
        va.as_usize().checked_add(len).ok_or(MapError::OutOfRegion)?;
        if self.reserves.overlaps(va.as_usize(), len) {
            return Err(MapError::AlreadyMapped);
        }
        self.map_anon_raw(va, phys, len, rights, owner)
    }

    /// [`Self::map_anon`] без проверки резервов (коммит — единственный,
    /// кто кладёт страницы внутрь резерва).
    fn map_anon_raw(
        &mut self,
        va: VirtualAddress,
        phys: &[PhysicalAddress],
        len: usize,
        rights: Rights,
        owner: AnonOwner,
    ) -> Result<(), MapError> {
        let page = PageSize::Kb4.bytes();
        let flags = MemoryFlags::for_rights(rights.union(Rights::MAP))?
            | crate::frames::CacheAttr::Wb.flags();
        self.anon.prepare_insert(va.as_usize(), len, owner)?;
        let mut i = 0;
        while i < phys.len() {
            let mut j = i + 1;
            while j < phys.len() && phys[j].as_usize() == phys[j - 1].as_usize() + page {
                j += 1;
            }
            let at = VirtualAddress::new(va.as_usize() + i * page);
            if let Err(e) = self.vm.map(at, phys[i], (j - i) * page, PageSize::Kb4, flags) {
                if i > 0 {
                    let _ = self.vm.unmap_covering(va, i * page);
                    self.vm.flush(va, i * page);
                }
                return Err(e);
            }
            i = j;
        }
        self.anon.insert_prepared(va.as_usize(), len, owner);
        Ok(())
    }

    /// Install an eager snapshot one 4 KiB page at a time. The caller
    /// owns all frames and charges until success. Reserve worst-case
    /// extent growth up front; undo in reverse order so even a page
    /// bridging two old extents can be removed without further growth.
    pub fn map_anon_snapshot(
        &mut self,
        layout: &[(usize, Rights)],
        frames: &[(PhysicalAddress, AnonOwner)],
    ) -> Result<(), MapError> {
        if layout.len() != frames.len() {
            return Err(MapError::InvalidLength);
        }
        self.anon.prepare_move_growth(layout.len())?;
        let page = PageSize::Kb4.bytes();
        for (index, (&(va, rights), &(phys, owner))) in layout.iter().zip(frames).enumerate() {
            if let Err(error) = self.map_anon(VirtualAddress::new(va), &[phys], rights, owner) {
                for &(mapped, _) in layout[..index].iter().rev() {
                    // Exactly one 4 KiB leaf was installed here, under
                    // this process lock. Its unmap requires no split
                    // frame, and the prepared extent array has room
                    // for every intermediate (reverse-order) state.
                    self.unmap_user(VirtualAddress::new(mapped), page)
                        .expect("snapshot owns the just-installed 4 KiB leaf");
                    self.anon.remove_prepared(mapped, page);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Снять `[va, va + len)` (`MEM_UNMAP`, `MEM_MOVE`) и собрать
    /// анонимные страницы интервала в `freed` (физадрес + владелец):
    /// их возвращает пулу вызывающий — после барьера shootdown. Кадры
    /// капов не трогаются (живут за своими капами). Отказ — `freed` и
    /// таблицы как до вызова.
    pub fn unmap_user_collect(
        &mut self,
        va: VirtualAddress,
        len: usize,
        freed: &mut Vec<(PhysicalAddress, AnonOwner)>,
    ) -> Result<(), MapError> {
        let page = PageSize::Kb4.bytes();
        let mark = freed.len();
        self.anon.prepare_remove(va.as_usize(), len)?;
        let count = self.anon.pieces_iter(va.as_usize(), len)
            .try_fold(0usize, |sum, p| sum.checked_add(p.len.div_ceil(page)))
            .ok_or(MapError::OutOfMemory)?;
        crate::fallible::reserve(freed, count)?;
        for piece in self.anon.pieces_iter(va.as_usize(), len) {
            for off in (0..piece.len).step_by(page) {
                match self.vm.translate(VirtualAddress::new(piece.va + off)) {
                    Some((phys, _)) => freed.push((phys, piece.owner)),
                    None => {
                        freed.truncate(mark);
                        return Err(MapError::NotMapped);
                    }
                }
            }
        }
        if let Err(e) = self.unmap_user(va, len) {
            freed.truncate(mark);
            return Err(e);
        }
        self.anon.remove_prepared(va.as_usize(), len);
        Ok(())
    }

    /// Transfer anonymous memory while the caller holds both process
    /// locks (one for an intra-process move). The quota callback runs
    /// after all extent storage is reserved, before the VM transaction.
    /// The caller refunds the charge if the VM refuses the move.
    pub fn move_anon_to<E: From<MapError>>(
        &mut self,
        mut dst: Option<&mut Self>,
        src_va: usize,
        dst_va: usize,
        len: usize,
        rights: Rights,
        charge: impl FnOnce(&[crate::anon::AnonPiece]) -> Result<(), E>,
    ) -> Result<Vec<crate::anon::AnonPiece>, E> {
        let page = PageSize::Kb4.bytes();
        let src_end = src_va.checked_add(len).ok_or(MapError::OutOfRegion)?;
        let dst_end = dst_va.checked_add(len).ok_or(MapError::OutOfRegion)?;
        if len == 0 || !len.is_multiple_of(page) {
            return Err(MapError::InvalidLength.into());
        }
        if !src_va.is_multiple_of(page) || !dst_va.is_multiple_of(page) {
            return Err(MapError::NotAligned.into());
        }
        if dst.is_none() && src_va < dst_end && dst_va < src_end {
            return Err(MapError::AlreadyMapped.into());
        }
        let flags = MemoryFlags::for_rights(rights.union(Rights::MAP))?
            | crate::frames::CacheAttr::Wb.flags();
        if !self.anon.covers(src_va, len) {
            return Err(MapError::NotMapped.into());
        }
        let target = dst.as_deref().unwrap_or(self);
        if self.reserves.overlaps(src_va, len) || target.reserves.overlaps(dst_va, len) {
            return Err(MapError::AlreadyMapped.into());
        }
        target.vm.check_unmapped_user(VirtualAddress::new(dst_va), len)?;
        let group = target.group;
        let mut pieces = Vec::new();
        for piece in self.anon.pieces_iter(src_va, len) {
            crate::fallible::reserve(&mut pieces, 1)?;
            pieces.push(piece);
        }
        if let Some(target) = dst.as_deref_mut() {
            self.anon.prepare_remove(src_va, len)?;
            target.anon.prepare_move_growth(pieces.len())?;
        } else {
            // Both changes share one array: a cut may split an existing
            // extent in two, then each destination piece adds one.
            self.anon.prepare_move_growth(pieces.len() + 1)?;
        }
        charge(&pieces)?;

        // Architecturally atomic on error. No metadata mutation or
        // allocation follows a failed VM transaction.
        self.vm.move_pages(
            dst.as_deref_mut().map(|p| &mut p.vm),
            VirtualAddress::new(src_va),
            VirtualAddress::new(dst_va),
            len,
            flags,
        )?;
        self.anon.remove_prepared(src_va, len);
        let target = dst.unwrap_or(self);
        for piece in &pieces {
            let owner = AnonOwner { group, ..piece.owner };
            target.anon.insert_prepared(dst_va + (piece.va - src_va), piece.len, owner);
        }
        Ok(pieces)
    }

    /// Покрыт ли `[va, va + len)` анонимной памятью этого AS целиком.
    pub fn anon_covers(&self, va: usize, len: usize) -> bool {
        self.anon.covers(va, len)
    }

    /// Учёт анонимной памяти (диагностика, тесты).
    pub fn anon(&self) -> &AnonMap {
        &self.anon
    }

    /// Отображён ли `[va, va + len)` целиком (каждая страница).
    pub fn range_mapped(&self, va: usize, len: usize) -> bool {
        let page = PageSize::Kb4.bytes();
        let Some(end) = va.checked_add(len) else { return false };
        (va..end)
            .step_by(page)
            .all(|at| self.vm.translate(VirtualAddress::new(at)).is_some())
    }

    /// Свободен ли `[va, va + len)` целиком (ни одного отображения).
    pub fn range_unmapped(&self, va: usize, len: usize) -> bool {
        let page = PageSize::Kb4.bytes();
        let Some(end) = va.checked_add(len) else { return false };
        (va..end)
            .step_by(page)
            .all(|at| self.vm.translate(VirtualAddress::new(at)).is_none())
    }

    /// Разбор AS (kill-путь): изъять всю анонимную память, отдав каждую
    /// страницу `f` (физадрес + владелец). Звать ДО [`Self::teardown_vm`]
    /// — после него физадресов уже не прочесть.
    pub fn drain_anon(&mut self, mut f: impl FnMut(PhysicalAddress, AnonOwner)) {
        let page = PageSize::Kb4.bytes();
        for piece in self.anon.drain_iter() {
            for off in (0..piece.len).step_by(page) {
                if let Some((phys, _)) = self.vm.translate(VirtualAddress::new(piece.va + off)) {
                    f(phys, piece.owner);
                }
            }
        }
    }

    /// Шаг 24 (MEM_PROTECT): смена прав на месте и инвалидация TLB
    /// (`VirtualMemory::protect` + `flush`). Шов пейджера отсутствует
    /// (моки без protect) — честный отказ `UnsupportedSize`, а не путь
    /// «unmap + map» с окном без отображения.
    pub fn protect_user(
        &mut self,
        va: VirtualAddress,
        len: usize,
        rights: Rights,
    ) -> Result<(), MapError> {
        // W^X и кодировку прав решает единственная точка перевода —
        // `for_rights`; MAP в наборе — как у map_user (политика шва).
        let flags = MemoryFlags::for_rights(rights.union(Rights::MAP))?;
        if !self.reserves.overlaps(va.as_usize(), len) {
            return self.vm.protect(va, len, flags);
        }
        // A present x86 user leaf is readable even without WRITE/EXEC.
        // Do not accept a no-access reservation change which would deny
        // future faults but silently leave committed pages readable.
        if !rights.intersects(Rights::READ | Rights::WRITE | Rights::EXEC) {
            return Err(MapError::PermissionDenied);
        }
        let plan = self.reserves.plan_protect(va.as_usize(), len, rights)?;
        self.vm.protect_sparse(va, len, flags)?;
        self.reserves.apply_protect(&plan, rights);
        Ok(())
    }

    /// Reserve an unmapped user interval under the process lock.
    pub fn reserve(
        &mut self,
        va: usize,
        len: usize,
        rights: Rights,
        owner: AnonOwner,
        pool_serial: u64,
    ) -> Result<(), MapError> {
        MemoryFlags::for_rights(rights.union(Rights::MAP))?;
        if self.reserves.overlaps(va, len) {
            return Err(MapError::AlreadyMapped);
        }
        self.vm.check_unmapped_user(VirtualAddress::new(va), len)?;
        if self.reserves.occupied_count() >= crate::reserve::MAX_RESERVES {
            return Err(MapError::OutOfMemory);
        }
        if !self.reserves.insert(va, len, crate::reserve::Reserve { owner, pool_serial, rights })? {
            return Err(MapError::AlreadyMapped);
        }
        Ok(())
    }

    pub fn begin_unreserve(
        &mut self,
        va: usize,
        len: usize,
    ) -> Result<Option<Vec<crate::reserve::ReservePiece>>, MapError> {
        self.reserves.begin_remove(va, len)
    }

    /// Detach one live run from a retiring reservation. An ordinary
    /// unmap may have removed pages since the preceding batch.
    pub fn unreserve_batch(
        &mut self,
        va: usize,
        len: usize,
        max_bytes: usize,
        freed: &mut Vec<(PhysicalAddress, AnonOwner)>,
    ) -> Result<bool, MapError> {
        let Some(piece) = self.anon.first_piece(va, len) else { return Ok(false) };
        self.unmap_user_collect(VirtualAddress::new(piece.va), piece.len.min(max_bytes), freed)?;
        Ok(true)
    }

    pub fn finish_unreserve(&mut self, pieces: &[crate::reserve::ReservePiece], restore: bool) {
        self.reserves.finish_remove(pieces, restore);
    }

    /// Резерв, которому принадлежит адрес (#PF-путь).
    pub fn reserve_at(&self, addr: usize) -> Option<crate::reserve::ReservePiece> {
        self.reserves.at(addr)
    }

    /// Install the rebased reservations after copying committed pages into
    /// a suspended child. The caller has checked that the destination had no
    /// reservations and that its committed pages match this layout.
    pub fn install_snapshot_reservations(&mut self, reserves: crate::reserve::ReserveMap) {
        debug_assert!(self.reserves.is_empty());
        self.reserves = reserves;
    }

    /// Резервы (диагностика, тесты).
    pub fn reserves(&self) -> &crate::reserve::ReserveMap {
        &self.reserves
    }

    /// Install a charged page using the reservation read under this same
    /// process lock. The caller holds the lock from lookup through install.
    pub fn commit_anon(
        &mut self,
        va: usize,
        phys: PhysicalAddress,
        reserve: crate::reserve::Reserve,
    ) -> Result<(), MapError> {
        if self.reserves.at(va).map(|piece| piece.reserve) != Some(reserve) {
            return Err(MapError::NotMapped);
        }
        let page = PageSize::Kb4.bytes();
        self.map_anon_raw(VirtualAddress::new(va), &[phys], page, reserve.rights, reserve.owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kobject::{
        FrameRangeKObj, MemoryPoolKObj, SyncKObj, TaskKObj, OBJECT_TYPE_COUNT,
    };
    use crate::mock::{MockVm, TestArch};

    fn process() -> Process<TestArch> {
        //possibly incorrect
        Process::new()
    }

    #[test]
    fn anon_map_metadata_oom_precedes_vm_mapping() {
        let (vm, state) = MockVm::new(0);
        let mut p = Process::<TestArch>::with_vm(vm);
        let owner = AnonOwner { pool: 1, group: None };
        let va = VirtualAddress::new(0x1000);
        let frames = [PhysicalAddress::new(0x8000)];
        crate::fallible::fail_next_growth();
        assert_eq!(p.map_anon(va, &frames, Rights::READ, owner), Err(MapError::OutOfMemory));
        assert_eq!(state.lock().unwrap().calls, 0);
        assert_eq!(p.anon().bytes(), 0);
        p.map_anon(va, &frames, Rights::READ, owner).unwrap();
        assert_eq!(p.anon().bytes(), 4096);
    }

    #[test]
    fn anon_snapshot_metadata_oom_precedes_first_mapping() {
        let (vm, state) = MockVm::new(0);
        let mut p = Process::<TestArch>::with_vm(vm);
        let owner = AnonOwner { pool: 1, group: None };
        let layout = [(0x2000, Rights::READ), (0x9000, Rights::WRITE)];
        let frames = [(PhysicalAddress::new(0x8000), owner), (PhysicalAddress::new(0xa000), owner)];
        crate::fallible::fail_next_growth();
        assert_eq!(p.map_anon_snapshot(&layout, &frames), Err(MapError::OutOfMemory));
        assert_eq!(state.lock().unwrap().calls, 0);
        assert_eq!(p.anon().bytes(), 0);
        p.map_anon_snapshot(&layout, &frames).unwrap();
        assert_eq!(p.anon().bytes(), 8192);
    }

    #[test]
    fn anon_snapshot_unwinds_a_bridge_between_existing_extents() {
        let (vm, state) = MockVm::new(0);
        let mut p = Process::<TestArch>::with_vm(vm);
        let owner = AnonOwner { pool: 1, group: Some(2) };
        for (va, phys) in [(0x1000, 0x8000), (0x3000, 0xa000), (0x8000, 0xf000)] {
            p.map_anon(VirtualAddress::new(va), &[PhysicalAddress::new(phys)], Rights::READ, owner).unwrap();
        }
        let before = state.lock().unwrap().entries.clone();
        // The first page bridges the old extents. The second creates a
        // new extent, the third map fails.
        let layout = [(0x2000, Rights::WRITE), (0x5000, Rights::READ), (0x6000, Rights::READ)];
        let frames = [
            (PhysicalAddress::new(0x9000), owner), (PhysicalAddress::new(0xb000), owner),
            (PhysicalAddress::new(0xc000), owner),
        ];
        state.lock().unwrap().fail_on_call = 6;
        // Reserve the batch's capacity, then refuse any new growth.
        // Reverse-order rollback must not consume that failure hook.
        p.anon.prepare_move_growth(layout.len()).unwrap();
        crate::fallible::fail_next_growth();
        assert_eq!(p.map_anon_snapshot(&layout, &frames), Err(MapError::OutOfMemory));
        assert_eq!(state.lock().unwrap().calls, 6);
        assert_eq!(state.lock().unwrap().entries, before);
        assert_eq!(p.anon().extents(), 3);
        assert_eq!(p.anon().bytes(), 3 * 4096);
        assert_eq!(state.lock().unwrap().flushes, alloc::vec![(0x5000, 4096), (0x2000, 4096)]);
        // A fresh Vec still triggers the hook: there was no growth
        // during the failed map or its rollback.
        assert_eq!(crate::fallible::reserve(&mut Vec::<usize>::new(), 1), Err(MapError::OutOfMemory));
        p.map_anon_snapshot(&layout, &frames).unwrap();
        assert_eq!(p.anon().bytes(), 6 * 4096);
    }

    #[test]
    fn anon_move_metadata_oom_precedes_quota_and_vm_changes() {
        let (vm, src_state) = MockVm::new(0);
        let mut src = Process::<TestArch>::with_vm(vm);
        let (vm, dst_state) = MockVm::new(0);
        let mut dst = Process::<TestArch>::with_vm(vm);
        let owner = AnonOwner { pool: 1, group: None };
        let src_va = 0x1000;
        let dst_va = 0x4000;
        src.map_anon(VirtualAddress::new(src_va), &[PhysicalAddress::new(0x8000)], Rights::READ, owner).unwrap();
        let before = src_state.lock().unwrap().entries.clone();
        for n in 0..2 {
            // First allocation: source piece list. Second: target extents.
            crate::fallible::fail_growth_after(n);
            let result = src.move_anon_to(Some(&mut dst), src_va, dst_va, 4096, Rights::WRITE, |_| -> Result<(), MapError> {
                panic!("quota must not be touched before metadata reservation")
            });
            assert!(matches!(result, Err(MapError::OutOfMemory)));
            assert_eq!(src_state.lock().unwrap().entries, before);
            assert!(dst_state.lock().unwrap().entries.is_empty());
            assert_eq!(src.anon().bytes(), 4096);
            assert_eq!(dst.anon().bytes(), 0);
        }
    }

    #[test]
    fn anon_unmap_buffer_oom_preserves_mapping_and_owner() {
        let (vm, state) = MockVm::new(0);
        let mut p = Process::<TestArch>::with_vm(vm);
        let owner = AnonOwner { pool: 1, group: None };
        let va = VirtualAddress::new(0x1000);
        let frames = [PhysicalAddress::new(0x8000)];
        p.map_anon(va, &frames, Rights::READ, owner).unwrap();
        let mut freed = Vec::new();
        crate::fallible::fail_next_growth();
        assert_eq!(p.unmap_user_collect(va, 4096, &mut freed), Err(MapError::OutOfMemory));
        assert_eq!(state.lock().unwrap().entries.len(), 1);
        assert_eq!(p.anon().bytes(), 4096);
        assert!(freed.is_empty());
        p.unmap_user_collect(va, 4096, &mut freed).unwrap();
        assert!(state.lock().unwrap().entries.is_empty());
        assert_eq!(p.anon().bytes(), 0);
        assert_eq!(freed, alloc::vec![(frames[0], owner)]);
    }

    #[test]
    fn cap_growth_failure_does_not_consume_id_or_quota() {
        let mut t = ObjectTable::<u32>::new_capped(2);
        crate::fallible::fail_next_growth();
        assert!(matches!(t.insert::<TaskKObj>(1), Err(CapError::OutOfMemory)));
        assert_eq!(t.used(), 0);
        let id = t.insert::<TaskKObj>(2).unwrap();
        assert_eq!(id.index(), 0);
        assert_eq!(t.get(id), Some(&2));
        assert_eq!(t.used(), 1);
    }

    #[test]
    fn failed_ref_growth_rolls_back_source_count() {
        let mut p = process();
        let cap = p.insert_owned::<SyncKObj>(CapabilityData::new(10)).unwrap();
        crate::fallible::fail_next_growth();
        assert!(matches!(p.mint_reference(cap, Rights::WAIT, None), Err(CapError::OutOfMemory)));
        assert_eq!(p.refs.used(), 0);
        assert_eq!(p.owned_cap(cap).unwrap().reference_count(), 1);
        let r = p.mint_reference(cap, Rights::WAIT, None).unwrap();
        assert_eq!(r.index(), 0);
        assert_eq!(p.owned_cap(cap).unwrap().reference_count(), 2);
    }

    #[test]
    fn pending_cap_preserves_slot_and_quota_until_commit() {
        let mut t = ObjectTable::<u32>::new_capped(2);
        let a = t.insert::<TaskKObj>(1).unwrap();
        assert_eq!(t.take_pending_raw(TaskKObj::OBJID, a.index()), Some(1));
        assert!(t.get(a).is_none());
        assert_eq!(t.used(), 1);
        let b = t.insert::<TaskKObj>(2).unwrap();
        assert!(matches!(t.insert::<TaskKObj>(3), Err(CapError::Limit)));
        let cap = t.kinds[TaskKObj::OBJID].map.entries.capacity();
        t.replace(a, 1).unwrap();
        assert_eq!(t.kinds[TaskKObj::OBJID].map.entries.capacity(), cap);
        assert_eq!(t.used(), 2);
        assert_eq!(t.get(a), Some(&1));
        assert_eq!(t.get(b), Some(&2));
        assert_eq!(t.take_pending_raw(TaskKObj::OBJID, a.index()), Some(1));
        t.finish_pending_raw(TaskKObj::OBJID, a.index());
        assert_eq!(t.used(), 1);
        let c = t.insert::<TaskKObj>(3).unwrap();
        assert!(c.index() > b.index());
        assert!(t.get(a).is_none());
    }

    #[test]
    fn new_process_retires_vm_if_either_cap_directory_fails() {
        for fail_owned in [true, false] {
            let (vm, state) = MockVm::new(0);
            let result = Process::<TestArch>::try_with_vm_group_quota_using(
                vm, 9, 64,
                |limit| {
                    if fail_owned { Err(MapError::OutOfMemory) }
                    else { ObjectTable::try_new_capped(limit) }
                },
                |_| {
                    assert!(!fail_owned, "do not allocate refs after owned failed");
                    Err(MapError::OutOfMemory)
                },
            );
            assert!(matches!(result, Err(MapError::OutOfMemory)));
            assert_eq!(state.lock().unwrap().teardowns, 1);
        }
    }

    #[test]
    fn revoke_reclaims_reference_slots_and_preserves_unrelated_refs() {
        let (vm, _) = MockVm::new(0);
        let mut p = Process::<TestArch>::with_vm_and_quota(vm, 3);
        let a = p.insert_reference_value::<SyncKObj>(
            CapabilityReference::raw(Rights::WAIT, 10, None)).unwrap();
        let b = p.insert_reference_value::<SyncKObj>(
            CapabilityReference::raw(Rights::WAIT, 20, None)).unwrap();
        let c = p.insert_reference_value::<SyncKObj>(
            CapabilityReference::raw(Rights::WAIT, 10, None)).unwrap();
        assert_eq!(p.remove_refs_by_object_raw(SyncKObj::OBJID, 10), 2);
        assert_eq!(p.remove_refs_by_object_raw(SyncKObj::OBJID, 10), 0);
        assert!(p.ref_cap(a).is_none() && p.ref_cap(c).is_none());
        assert_eq!(p.ref_cap(b).unwrap().object_id(), 20);
        assert_eq!(p.refs_iter().count(), 1);
        for id in [30, 40] {
            p.insert_reference_value::<SyncKObj>(
                CapabilityReference::raw(Rights::WAIT, id, None)).unwrap();
        }
        assert_eq!(p.refs.used(), 3);
        assert!(matches!(p.insert_reference_value::<SyncKObj>(
            CapabilityReference::raw(Rights::WAIT, 50, None)), Err(CapError::Limit)));
    }

    /// п.7: счётчик живых задач — инкременты спавна и dec'ы kill-пути;
    /// dec до нуля — «последняя задача», дальше — молчание (не underflow).
    #[test]
    fn task_counter_spawncount_and_last_signal() {
        let mut p = process();
        assert_eq!(p.tasks_alive(), 0);
        assert_eq!(p.tasks_dec(), None, "пустой процесс: dec — не последний (ноль уже)");
        for _ in 0..3 {
            p.tasks_inc();
        }
        assert_eq!(p.tasks_alive(), 3);
        assert_eq!(p.tasks_dec(), None);
        assert_eq!(p.tasks_alive(), 2);
        assert_eq!(p.tasks_dec(), None);
        assert_eq!(p.tasks_dec(), Some(()), "последняя задача — сигнал на destroy");
        assert_eq!(p.tasks_alive(), 0);
        assert_eq!(
            p.tasks_dec(),
            None,
            "повторный dec после нуля — underflow нет"
        );
        // Возрождение: новые задачи после опустошения считаются честно.
        p.tasks_inc();
        assert_eq!(p.tasks_alive(), 1);
        assert_eq!(p.tasks_dec(), Some(()));
    }

    /// Монотонные ID: изъятый ID никогда не перевыдаётся — устаревший
    /// хендл мёртв навсегда, сколько циклов take+insert ни делай.
    /// Прежняя схема (Д-15): wrap поколения u16 через 65 536 циклов
    /// оживлял древний хендл — 70 000 циклов перекрывают тот предел.
    #[test]
    fn monotonic_ids_never_reuse() {
        let mut t: ObjectTable<u32> = ObjectTable::new();

        let first = t.insert::<TaskKObj>(0xDEAD).unwrap();
        assert_eq!(first.index(), 0);

        // Циклы изъятия+вставки: ID строго растут — ни одного повтора
        let mut prev = first.index();
        for _ in 0..70_000 {
            let v = t
                .take::<TaskKObj>(CapId::new(prev))
                .expect("текущий ID обязан изыматься");
            let id = t.insert::<TaskKObj>(v).unwrap();
            assert_eq!(
                id.index(),
                prev + 1,
                "ID монотонны: без пропусков и повторов"
            );
            prev = id.index();
        }

        // Древний хендл (ID 0) не оживает никогда
        assert!(t.get::<TaskKObj>(CapId::new(0)).is_none());
        assert!(t.take::<TaskKObj>(CapId::new(0)).is_none());
    }

    /// Предел таблицы — честный отказ, а не алиасинг: при 2^48
    /// выданных ID вставка возвращает TableExhausted, живые записи
    /// остаются достижимы под своими ID.
    #[test]
    fn table_exhaustion_is_visible_not_aliasing() {
        let mut t: ObjectTable<u32> = ObjectTable::new();
        let live = t.insert::<TaskKObj>(0xDEAD).unwrap();

        // Счётчик придвинуто к пределу (2^48 вставок не гонять)
        t.kinds.get_mut(TaskKObj::OBJID).unwrap().next_id = CAP_ID_LIMIT - 1;
        let last = t.insert::<TaskKObj>(0xBEEF).unwrap();
        assert_eq!(last.index() as u64, CAP_ID_LIMIT - 1);

        assert_eq!(
            t.insert::<TaskKObj>(0xCAFE).err(),
            Some(CapError::TableExhausted)
        );

        // Живые ID при исчерпании не затронуты
        assert_eq!(t.get::<TaskKObj>(live), Some(&0xDEAD));
        assert!(t.take::<TaskKObj>(last).is_some());
    }

    /// Откат (undo take) возвращает кап под тем же ID — хендл жив
    /// (в слотовой схеме откат поднимал поколение и убивал хендл).
    #[test]
    fn rollback_keeps_handle_alive() {
        let mut t: ObjectTable<u32> = ObjectTable::new();
        let id = t.insert::<TaskKObj>(0xDEAD).unwrap();

        let v = t.take::<TaskKObj>(id).unwrap();
        t.replace::<TaskKObj>(id, v).unwrap();

        // Тот же ID всё ещё адресует значение
        assert_eq!(t.get::<TaskKObj>(id), Some(&0xDEAD));
        assert!(t.take::<TaskKObj>(id).is_some());
    }
    #[test]
    fn mint_reference_narrows_and_counts() {
        let mut p = process();
        let cap = p
            .insert_owned::<TaskKObj>(CapabilityData::new(0x1000))
            .unwrap();

        let r1 = p.mint_reference(cap, Rights::TRANSFER, None).unwrap();
        let r2 = p.mint_reference(cap, Rights::TRANSFER, None).unwrap();

        assert!(p.ref_cap(r1).is_some());
        assert!(p.ref_cap(r2).is_some());
        // владелец + две ссылки
        assert_eq!(p.owned_cap(cap).unwrap().reference_count(), 3);
    }

    #[test]
    fn grant_moves_reference_between_processes() {
        let mut a = process();
        let mut b = process();
        let cap = a
            .insert_owned::<MemoryPoolKObj>(CapabilityData::new(0x2000))
            .unwrap();

        let r = Process::grant_reference(cap, &mut a, &mut b, Rights::TRANSFER, None).unwrap();

        assert!(a.ref_cap(r).is_none());
        assert!(b.ref_cap(r).is_some());
        assert_eq!(a.owned_cap(cap).unwrap().reference_count(), 2);
    }

    #[test]
    fn mint_missing_source_fails() {
        let mut p = process();
        let missing: CapId<TaskKObj> = CapId::new(999);
        assert!(matches!(
            p.mint_reference(missing, Rights::TRANSFER, None),
            Err(CapError::NotFound)
        ));
    }

    #[test]
    fn mint_narrows_rights_monotonically() {
        let mut p = process();
        let cap = p
            .insert_owned::<TaskKObj>(CapabilityData::new(0x1000))
            .unwrap();

        // Подмножество прав типа: разрешено, ссылка получает суженный набор
        let r = p.mint_reference(cap, Rights::READ, None).unwrap();
        assert_eq!(p.ref_cap(r).unwrap().rights(), Rights::READ);

        // WRITE — в наборе типа TaskKObj (конфигурация задачи)
        let r = p.mint_reference(cap, Rights::WRITE, None).unwrap();
        assert_eq!(p.ref_cap(r).unwrap().rights(), Rights::WRITE);

        // Право вне набора типа — отказ (нарушено монотонное сужение)
        assert!(matches!(
            p.mint_reference(cap, Rights::EXEC, None),
            Err(CapError::RightsMismatch)
        ));
    }

    #[test]
    fn remove_owned_refuses_while_references_outstanding() {
        let mut p = process();
        let cap = p
            .insert_owned::<TaskKObj>(CapabilityData::new(0x1000))
            .unwrap();
        let r = p.mint_reference(cap, Rights::TRANSFER, None).unwrap();

        // Есть живая ссылка: отзывать владение нельзя (висячие ссылки)
        assert!(matches!(
            p.remove_owned_capability::<TaskKObj>(cap),
            Err(CapError::HasReferences)
        ));
        // Запись вернулась на место
        assert!(p.owned_cap(cap).is_some());

        p.remove_referenced_capability::<TaskKObj>(r).unwrap();
        assert!(p.remove_owned_capability::<TaskKObj>(cap).is_ok());
        assert!(p.owned_cap(cap).is_none());
    }

    #[test]
    fn reference_count_tracks_reference_removal() {
        let mut p = process();
        let cap = p
            .insert_owned::<TaskKObj>(CapabilityData::new(0x1000))
            .unwrap();
        let r1 = p.mint_reference(cap, Rights::TRANSFER, None).unwrap();
        let r2 = p.mint_reference(cap, Rights::TRANSFER, None).unwrap();
        assert_eq!(p.owned_cap(cap).unwrap().reference_count(), 3);

        p.remove_referenced_capability::<TaskKObj>(r1).unwrap();
        assert_eq!(p.owned_cap(cap).unwrap().reference_count(), 2);

        p.remove_referenced_capability::<TaskKObj>(r2).unwrap();
        assert_eq!(p.owned_cap(cap).unwrap().reference_count(), 1);
    }
    // ---------- Граница: политика W^X и choke point отображения ----------

    #[test]
    fn map_user_refuses_write_with_exec() {
        let (vm, state) = MockVm::new(0);
        let mut p: Process<TestArch> = Process::with_vm(vm);
        let rwx = Rights::READ
            .union(Rights::WRITE)
            .union(Rights::EXEC)
            .union(Rights::MAP);
        assert_eq!(
            p.map_user(
                VirtualAddress::new(0x1000),
                PhysicalAddress::new(0x2000),
                4096,
                PageSize::Kb4,
                rwx
            ),
            Err(MapError::PermissionDenied),
            "RWX-отображение обязана отвергнуть политика W^X"
        );
        assert!(
            state.lock().unwrap().entries.is_empty(),
            "отказ не должен оставлять записей в таблицах"
        );
    }

    #[test]
    fn map_user_translates_rights_into_page_flags() {
        let (vm, state) = MockVm::new(0);
        let mut p: Process<TestArch> = Process::with_vm(vm);
        let map_at = |p: &mut Process<TestArch>, va, phys, rights| {
            p.map_user(
                VirtualAddress::new(va),
                PhysicalAddress::new(phys),
                4096,
                PageSize::Kb4,
                rights,
            )
            .unwrap()
        };
        map_at(&mut p, 0x1000, 0x10_0000, Rights::READ.union(Rights::MAP));
        map_at(
            &mut p,
            0x2000,
            0x11_0000,
            Rights::READ.union(Rights::WRITE).union(Rights::MAP),
        );
        map_at(
            &mut p,
            0x3000,
            0x12_0000,
            Rights::READ.union(Rights::EXEC).union(Rights::MAP),
        );

        let st = state.lock().unwrap();
        assert_eq!(
            st.entries[0].3,
            MemoryFlags::READ_ONLY.union(MemoryFlags::NO_EXEC),
            "READ: только чтение, без исполнения"
        );
        assert_eq!(
            st.entries[1].3,
            MemoryFlags::NO_EXEC,
            "READ|WRITE: запись без исполнения"
        );
        assert_eq!(
            st.entries[2].3,
            MemoryFlags::READ_ONLY,
            "READ|EXEC: исполнение без записи"
        );
    }

    #[test]
    fn map_user_validates_rights_length_and_alignment() {
        let (vm, state) = MockVm::new(0);
        let mut p: Process<TestArch> = Process::with_vm(vm);
        let ok = Rights::READ.union(Rights::MAP);
        let va = VirtualAddress::new(0x1000);
        let phys = PhysicalAddress::new(0x2000);

        assert_eq!(
            p.map_user(va, phys, 4096, PageSize::Kb4, Rights::READ),
            Err(MapError::PermissionDenied),
            "без права MAP отображать нельзя"
        );
        assert_eq!(
            p.map_user(va, phys, 0, PageSize::Kb4, ok),
            Err(MapError::InvalidLength)
        );
        assert_eq!(
            p.map_user(va, phys, 4097, PageSize::Kb4, ok),
            Err(MapError::InvalidLength),
            "длина обязана быть кратной грануле"
        );
        assert_eq!(
            p.map_user(VirtualAddress::new(0x1001), phys, 4096, PageSize::Kb4, ok),
            Err(MapError::NotAligned),
            "виртуальный адрес обязан быть выровнен по грануле"
        );
        assert_eq!(
            p.map_user(va, PhysicalAddress::new(0x2001), 4096, PageSize::Kb4, ok),
            Err(MapError::NotAligned),
            "физический адрес обязан быть выровнен по грануле"
        );
        assert!(
            state.lock().unwrap().entries.is_empty(),
            "ни одна проверка не должна доходить до таблиц"
        );
    }

    #[test]
    fn unmap_user_flushes_after_unmap() {
        let (vm, state) = MockVm::new(0);
        let mut p: Process<TestArch> = Process::with_vm(vm);
        let rw = Rights::READ.union(Rights::WRITE).union(Rights::MAP);
        p.map_user(
            VirtualAddress::new(0x1000),
            PhysicalAddress::new(0x2000),
            8192,
            PageSize::Kb4,
            rw,
        )
        .unwrap();

        let phys = p.unmap_user(VirtualAddress::new(0x1000), 8192).unwrap();
        assert_eq!(phys, PhysicalAddress::new(0x2000));
        let st = state.lock().unwrap();
        assert_eq!(
            st.flushes,
            vec![(0x1000usize, 8192usize)],
            "unmap обязан инвалидировать TLB диапазона"
        );
        assert!(st.entries.is_empty());
    }

    #[test]
    fn map_user_propagates_allocator_failure() {
        let (vm, state) = MockVm::new(1);
        let mut p: Process<TestArch> = Process::with_vm(vm);
        assert_eq!(
            p.map_user(
                VirtualAddress::new(0x1000),
                PhysicalAddress::new(0x2000),
                4096,
                PageSize::Kb4,
                Rights::READ.union(Rights::MAP)
            ),
            Err(MapError::OutOfMemory)
        );
        assert!(
            state.lock().unwrap().entries.is_empty(),
            "при ошибке отображения таблицы не изменяются"
        );
    }

    // ---------- Хендл ABI капа ----------

    #[test]
    fn handle_packs_type_in_high_16_bits() {
        let id = CapId::<SyncKObj>::new(5);
        assert_eq!(
            id.handle(),
            (SyncKObj::OBJID << 48) | 5,
            "тип KOBJ обязан жить в старших 16 битах хендла"
        );
        assert_eq!(cap_handle_type(id.handle()), SyncKObj::OBJID);
        assert_eq!(cap_handle_index(id.handle()), 5);
    }

    #[test]
    fn from_handle_rejects_foreign_type_not_aliasing() {
        // индекс 5 может быть жив в таблице SyncKObj, но хендл помечен как
        // TaskKObj: резолв обязан отказать, а не достать чужой кап
        let foreign = CapId::<TaskKObj>::new(5).handle();
        assert!(
            matches!(
                cap_id_from_handle::<SyncKObj>(foreign),
                Err(CapError::InvalidType)
            ),
            "чужой тип в хендле не должен резолвиться в кап"
        );
    }

    #[test]
    fn handle_index_roundtrips() {
        for index in [0usize, 1, 7, 0xFFFF_FFFF_FFFF] {
            let id = CapId::<FrameRangeKObj>::new(index);
            let back = cap_id_from_handle::<FrameRangeKObj>(id.handle()).unwrap();
            assert_eq!(back.index(), index, "индекс обязан пережить упаковку");
        }
    }

    // ---------- Тип-стёртый перенос ссылок (IPC) ----------

    #[test]
    fn raw_paths_roundtrip_index_and_value() {
        let mut p = process();
        let owned = p
            .insert_owned::<SyncKObj>(CapabilityData::new(0x6000))
            .unwrap();
        let r = p.mint_reference(owned, Rights::WAIT, None).unwrap();
        let kind = SyncKObj::OBJID;
        let index = r.index();

        assert_eq!(p.ref_rights_raw(kind, index), Some(Rights::WAIT));
        let taken = p.take_ref_raw(kind, index).expect("ссылка жива");
        assert_eq!(taken.object_id(), 0x6000);
        assert!(p.ref_rights_raw(kind, index).is_none(), "после изъятия ссылки нет");

        let new_index = p.insert_ref_raw(kind, taken).unwrap();
        assert_eq!(p.ref_rights_raw(kind, new_index), Some(Rights::WAIT));
    }

    #[test]
    fn raw_take_does_not_touch_refcount() {
        let mut p = process();
        let owned = p
            .insert_owned::<SyncKObj>(CapabilityData::new(0x6000))
            .unwrap();
        let r = p.mint_reference(owned, Rights::WAIT, None).unwrap();
        assert_eq!(p.owned_cap(owned).unwrap().reference_count(), 2);

        let taken = p.take_ref_raw(SyncKObj::OBJID, r.index()).unwrap();
        assert_eq!(
            p.owned_cap(owned).unwrap().reference_count(),
            2,
            "перенос не копирует ссылку: счётчик не меняется"
        );
        p.restore_ref_raw(SyncKObj::OBJID, r.index(), taken).unwrap();
        assert_eq!(p.owned_cap(owned).unwrap().reference_count(), 2);
    }

    #[test]
    fn raw_restore_keeps_same_index() {
        let mut p = process();
        let owned = p
            .insert_owned::<SyncKObj>(CapabilityData::new(0x6000))
            .unwrap();
        let r = p.mint_reference(owned, Rights::WAIT, None).unwrap();
        let taken = p.take_ref_raw(SyncKObj::OBJID, r.index()).unwrap();
        p.restore_ref_raw(SyncKObj::OBJID, r.index(), taken)
            .unwrap();
        assert_eq!(
            p.ref_cap(r).map(|x| x.rights()),
            Some(Rights::WAIT),
            "хендл отправителя обязан остаться живым после отката"
        );
    }

    #[test]
    fn raw_rejects_unknown_object_type() {
        let mut p = process();
        assert!(p.ref_rights_raw(OBJECT_TYPE_COUNT, 0).is_none());
        assert!(p.take_ref_raw(OBJECT_TYPE_COUNT, 0).is_none());
        let r = CapabilityReference::raw(Rights::WAIT, 0x6000, None);
        assert_eq!(
            p.insert_ref_raw(OBJECT_TYPE_COUNT, r),
            Err(CapError::InvalidType)
        );
        assert_eq!(
            p.restore_ref_raw(OBJECT_TYPE_COUNT, 0, r),
            Err(CapError::InvalidType)
        );
    }

    #[test]
    fn ref_rights_raw_matches_typed_view() {
        let mut p = process();
        let owned = p
            .insert_owned::<SyncKObj>(CapabilityData::new(0x6000))
            .unwrap();
        let rights = Rights::WAIT.union(Rights::SIGNAL);
        let r = p.mint_reference(owned, rights, None).unwrap();
        assert_eq!(
            p.ref_rights_raw(SyncKObj::OBJID, r.index()),
            p.ref_cap(r).map(|x| x.rights()),
            "нетипизированный доступ не должен расходиться с типизированным"
        );
        // тот же индекс в чужом виде — не алиас: там просто ничего нет
        assert!(p.ref_rights_raw(TaskKObj::OBJID, r.index()).is_none());
    }
}
