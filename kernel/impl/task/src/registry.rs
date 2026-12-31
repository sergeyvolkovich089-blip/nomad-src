//! Глобальный реестр задач: директория (SlotMap под одним локом) +
//! атомарное слово состояния на слот для lock-free wake.
//!
//! Разделение ролей (цель — DAW-нагрузка на 128 ядрах без конвоев на
//! общем локе):
//!
//! * `Mutex<SlotMap>` — истина для СТРУКТУРЫ: тело записи (`Task<A>`,
//!   home, prio), spawn/exit/migrate, owner-мутации через
//!   [`TaskRegistry::with_task_mut`]. Эти операции редки относительно
//!   контекст-свитчей: горячий путь свитча touches только per-CPU
//!   ready-очередь и кэш текущей задачи у диспетчера.
//! * `shadow: Vec<AtomicU64>` — по слову на слот, упаковка
//!   `[version:32 | prio:20 | cpu:8 | state:4]`. Истина для lock-free
//!   чтений и пробуждений: [`TaskRegistry::route`],
//!   [`TaskRegistry::shadow`], [`TaskRegistry::try_wake`] не берут лок.
//!
//! Семантика слова — wake-токен: оно сигнал/фильтр, а не дубль тела
//! записи. [`TaskRegistry::try_wake`] делает CAS Blocked→Ready прямо по
//! слову и возвращает home — вызывающий кладёт задачу в ready-очередь
//! этого ядра; home-ядро уже под локом сверяет тело записи и легализует
//! переход. Гонка «wake против exit» безвредна: enqueue упрётся в
//! отсутствующую запись и будет выброшен.
//!
//! Version в слове берётся из SlotMap-ключа: после `exit` слот может быть
//! переиспользован с version+1, и все lock-free операции по устаревшему
//! `TaskId` отклоняются без обращения к директории.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};

use attachable_slab_allocator::{SlabBox, SlabCache, locks::SpinLock};
use carbon::local::Carry;
use intrusive_collections::{LinkedListLink, RBTreeLink};
use slotmap::{Key, KeyData, SlotMap};
use ksync::Mutex;

use system_types::task::{ProcessId, Task, TaskId, TaskState, WaitQueueId};
use system_types::traits::arch::{Arch, TaskFrame};
use system_types::traits::irq::CpuId;

// ---------- Теневое слово ----------

/// Коды состояний в теневом слове (порядок повторяет [`TaskState`]).
pub const SH_FREE: u32 = 0;
pub const SH_INIT: u32 = 1;
pub const SH_READY: u32 = 2;
pub const SH_RUNNING: u32 = 3;
pub const SH_BLOCKED: u32 = 4;
pub const SH_ZOMBIE: u32 = 5;
/// Шаг 24 (fault как сообщение): остановлена фолтом, ждёт TASK_RESUME.
pub const SH_FAULTED: u32 = 6;

/// Поля слова: `[version:32 | prio:20 | cpu:8 | state:4]`.
const CPU_BITS: u32 = 8;
const PRIO_BITS: u32 = 20;
/// Преяд CPU, адресуемых теневым словом (128-ядерная цель влезает).
pub const MAX_REGISTRY_CPUS: usize = 1 << CPU_BITS;
/// Потолок приоритета в теневом слове; значения выше насыщаются до
/// потолка — тень эвристика/сигнал, бо́льшая точность не нужна.
pub const MAX_SHADOW_PRIO: usize = (1 << PRIO_BITS) - 1;

fn pack_word(state: u32, cpu: CpuId, prio: usize, version: u32) -> u64 {
    (state as u64)
        | (((cpu.as_u32() as u64) & ((1 << CPU_BITS) - 1)) << 4)
        | (((prio as u64).min((1 << PRIO_BITS) - 1)) << (4 + CPU_BITS))
        | ((version as u64) << 32)
}

fn unpack_word(w: u64) -> (u32, u32, usize, u32) {
    (
        (w & 0xF) as u32,
        ((w >> 4) & ((1 << CPU_BITS) - 1)) as u32,
        ((w >> (4 + CPU_BITS)) & ((1 << PRIO_BITS) - 1)) as usize,
        (w >> 32) as u32,
    )
}

fn state_code(state: &TaskState) -> u32 {
    match state {
        TaskState::Init => SH_INIT,
        TaskState::Ready => SH_READY,
        TaskState::Running => SH_RUNNING,
        TaskState::Blocked { .. } => SH_BLOCKED,
        TaskState::Faulted { .. } => SH_FAULTED,
        TaskState::Zombie { .. } => SH_ZOMBIE,
    }
}

/// Индекс теневого слота из ключа (низ 32 бит упаковки KeyData).
pub(crate) fn slot_of(id: TaskId) -> usize {
    id.data().as_ffi() as u32 as usize
}

/// Версия ключа (верх 32 бит упаковки KeyData) — тег живучести слова.
fn version_of(id: TaskId) -> u32 {
    (id.data().as_ffi() >> 32) as u32
}

// ---------- Записи, ошибки, результат wake ----------

/// Запись директории: задача плюс планировочные поля, публикуемые в тень.
pub struct TaskRecord<A: Arch> {
    /// Собственный ключ — хранится, чтобы публикация тени не зависела от
    /// того, кто её вызывает.
    pub id: TaskId,
    pub task: Task<A>,
    /// Виртуальный приоритет (ключ ready-очереди); попадает в тень при
    /// каждой публикации. Boost (priority inheritance) перезаписывает
    /// это поле; `base_prio` хранит исходное значение для unboost.
    pub prio: usize,
    /// Базовый приоритет задачи: не меняется бустами, `unboost`
    /// возвращает `prio` к нему.
    pub base_prio: usize,
    /// Домашний CPU: единственное ядро, которому разрешены мутации.
    pub home: CpuId,
    /// Интрузивная связка wait-очереди нотификаций: запись стоит максимум
    /// в одной очереди (TaskState::Blocked хранит один queue-id).
    /// Управление — только под локом своей очереди
    /// ([`crate::notification`]); удаление записи из очереди ОБЯЗАНО
    /// предшествовать освобождению (см. [`TaskRegistry::exit`]).
    pub(crate) wait_link: LinkedListLink,
    /// Интрузивный узел приоритетной (PI) очереди — [`RBTreeLink`]:
    /// дерево упорядочено по `prio`, поэтому смена приоритета требует
    /// снятия и повторной вставки (см. `TaskDescriptor` в
    /// `system_types::traits::scheduler`). Второй узел нужен именно
    /// потому, что задача может одновременно ждать в FIFO-очереди
    /// нотификаций и стоять в PI-очереди мьютекса: разные контейнеры —
    /// разные связки.
    pub(crate) pi_link: RBTreeLink,
    /// Монотонный штамп постановки в PI-очередь: второй компонент ключа,
    /// разруливает равные приоритеты в FIFO-порядок.
    pub(crate) pi_stamp: u64,
    /// Park counter: bumped each time the task parks in a FIFO wait
    /// queue ([`crate::notification::NotificationTable::wait`]). An alarm
    /// remembers the value of the wait it belongs to; a later wait on
    /// the same queue has a different one, so a stale alarm is inert.
    pub(crate) wait_seq: u64,
    /// The kernel alarm armed for the current wait (`at == 0`: none).
    /// Owned by the kernel's alarm module; cleared when the alarm fires
    /// or is cancelled on wake.
    pub alarm: AlarmCookie,
}

/// Where a task's pending alarm lives: the CPU whose deadline map
/// holds it, its deadline and the wait it belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlarmCookie {
    pub cpu: u32,
    pub at: u64,
    pub seq: u64,
}

impl AlarmCookie {
    pub const NONE: AlarmCookie = AlarmCookie { cpu: 0, at: 0, seq: 0 };

    pub fn is_set(&self) -> bool {
        self.at != 0
    }
}

/// Размер slab-плитки под записи (степень двойки). В плитку должны
/// влезать заголовок slab'а и ≥2 записи — при разрастании
/// `A::Context` константу поднять (проверяется compile-time assert'ом
/// крейта).
pub const RECORD_SLAB_BYTES: usize = 4096;

/// Запись задачи в slab'е: адрес стабилен (запись не переезжает при
/// росте директории — предусловие интрузивных очередей), возврат слота
/// O(1) с любого ядра (`SlabBox` находит свой slab маской выравнивания).
pub type RecordBox<A> = SlabBox<TaskRecord<A>, SpinLock, RECORD_SLAB_BYTES>;

#[derive(Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Директория заполнена — честный отказ вместо перевыдачи сверх
    /// предела.
    Exhausted,
    /// Задача приписана другому ядру: сначала [`TaskRegistry::route`].
    NotOwner { home: Option<CpuId> },
    /// В директории нет такой записи (ещё не создана или уже удалена).
    Unknown(TaskId),
    /// Задача уже не Running, но её CPU ещё на её стеке
    /// ([`TaskFrame::on_cpu`]): повторить через мгновение.
    OnCpu(TaskId),
}

/// Исход lock-free пробуждения ([`TaskRegistry::try_wake`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeOutcome {
    /// CAS Blocked→Ready прошёл: вызывающий обязан отдать задачу в
    /// ready-очередь ядра `home` (enqueue легализует переход под локом).
    Awoke { home: CpuId },
    /// Слово живое, но задача не в Blocked — пробуждать нечего.
    NotBlocked,
    /// Слово пустое или версия не совпала (устаревший/мёртвый id) —
    /// при необходимости уточнить под локом ([`TaskRegistry::home`]).
    Unknown,
}

/// Снимок теневого слова для балансировщика (lock-free чтение).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowInfo {
    pub state: u32,
    pub home: CpuId,
    pub prio: usize,
}

// ---------- Реестр ----------

/// Содержимое под директорным локом: карта id → slab-бокс записи и сам
/// slab-кэш. `map` объявлена ПЕРЕД `cache`: Drop идёт по порядку полей,
/// записи возвращаются в slab до освобождения master-плитки.
struct RegistryInner<A: Arch> {
    map: SlotMap<TaskId, RecordBox<A>>,
    cache: SlabCache<TaskRecord<A>, SpinLock, RECORD_SLAB_BYTES>,
}

pub struct TaskRegistry<A: Arch> {
    /// Директория: один лок на СТРУКТУРНЫЕ операции (spawn/exit/
    /// migrate/мутации записей). В проде — глобальный статик; hot path
    /// контекст-свитча и wake сюда не заходят.
    inner: Mutex<RegistryInner<A>>,
    /// Теневые слова, индекс = слот SlotMap. Живучесть индекса
    /// гарантирована тем, что `spawn` не пускает len() выше max_tasks,
    /// а SlotMap выдаёт новый слот только когда free-список пуст.
    shadow: Vec<AtomicU64>,
    /// Бейджи нотификаций на слот (seL4-стиль: будильщик накапливает
    /// биты до пробуждения, home-ядро забирает их при выборе задачи).
    /// Лок слота связывает проверку поколения, запись бейджа и смену
    /// владельца слота. Директорный лок для доставки не нужен.
    badges: Vec<Mutex<usize>>,
    max_tasks: usize,
    /// What the scheduler keeps of a task that is in no queue.
    sched: Vec<SchedCell>,
    cpus: Vec<CpuCell>,
}

/// The scheduler's state of a sleeping or moving task ([`Carry`]), by
/// registry slot. Only the task's home CPU writes and reads it, under
/// its queue lock; the mailbox hands it over with the task. Atomics keep
/// a late reader harmless: the id tells it the cell is not its task's.
struct SchedCell {
    id: AtomicU64,
    lag_ns: AtomicI64,
    deadline: AtomicI64,
    left: AtomicI64,
    at: AtomicI64,
    burst_ns: AtomicI64,
}

/// What the CPUs tell each other about one of them: a cache line each.
#[repr(align(64))]
struct CpuCell {
    /// The weight of its busy tasks, waiting ones included.
    load: AtomicU32,
    /// A task in its queue has a new priority.
    new_prio: AtomicBool,
}

/// The load of a CPU that has not come up: nobody gives it work.
const LOAD_OFFLINE: u32 = u32::MAX;

impl<A: Arch> TaskRegistry<A> {
    pub fn new(cpu_count: usize, max_tasks: usize) -> Self {
        assert!(
            cpu_count > 0 && cpu_count <= MAX_REGISTRY_CPUS,
            "cpu_count {cpu_count} вне диапазона 1..={MAX_REGISTRY_CPUS}"
        );
        Self {
            inner: Mutex::new(RegistryInner {
                // All of it at once: growing would copy the map under the lock.
                map: SlotMap::with_capacity_and_key(max_tasks),
                // Master-плитка slab'а аллоцируется сразу; OOM на старте
                // ядра — честная паника, деградировать некуда.
                cache: SlabCache::new().expect("task registry: slab master"),
            }),
            // SlotMap держит сентинел в слоте 0: пользовательские
            // индексы — 1..=max_tasks, поэтому слов на единицу больше.
            shadow: (0..max_tasks + 1).map(|_| AtomicU64::new(0)).collect(),
            badges: (0..max_tasks + 1).map(|_| Mutex::new(0)).collect(),
            max_tasks,
            sched: (0..max_tasks + 1)
                .map(|_| SchedCell {
                    id: AtomicU64::new(0),
                    lag_ns: AtomicI64::new(0),
                    deadline: AtomicI64::new(0),
                    left: AtomicI64::new(0),
                    at: AtomicI64::new(0),
                    burst_ns: AtomicI64::new(0),
                })
                .collect(),
            cpus: (0..cpu_count)
                .map(|_| CpuCell { load: AtomicU32::new(LOAD_OFFLINE), new_prio: AtomicBool::new(false) })
                .collect(),
        }
    }

    /// Публикация теневого слова из записи (Release: читатели слова
    /// видят тело записи, согласованное с этим состоянием).
    fn publish(&self, rec: &TaskRecord<A>) {
        let word = &self.shadow[slot_of(rec.id)];
        let (state, _, prio, version) = unpack_word(word.load(Ordering::Relaxed));
        word.store(
            pack_word(
                state_code(&rec.task.state),
                rec.home,
                rec.prio,
                version_of(rec.id),
            ),
            Ordering::Release,
        );
        // Its queue holds it by the old one: here, so that no path that
        // changes a priority can forget to say so.
        if matches!(state, SH_READY | SH_RUNNING)
            && version == version_of(rec.id)
            && prio != rec.prio.min(MAX_SHADOW_PRIO)
            && let Some(cpu) = self.cpus.get(rec.home.as_u32() as usize)
        {
            cpu.new_prio.store(true, Ordering::Release);
        }
    }

    /// Whether a task in the queue of `cpu` has got a new priority since
    /// the last call: the shadow has it already.
    pub fn take_new_prio(&self, cpu: CpuId) -> bool {
        self.cpus.get(cpu.as_u32() as usize).is_some_and(|cell| {
            cell.new_prio.load(Ordering::Relaxed) && cell.new_prio.swap(false, Ordering::Acquire)
        })
    }

    /// Зарегистрировать задачу на данном CPU. Запись живёт в slab'е:
    /// O(1) аллокация, стабильный адрес (нужен интрузивным очередям),
    /// возврат слота при `exit` с любого ядра.
    pub fn spawn(&self, cpu: CpuId, task: Task<A>, prio: usize) -> Result<TaskId, RegistryError> {
        let id = self.spawn_hidden(cpu, task, prio)?;
        self.reveal(id);
        Ok(id)
    }

    /// As [`Self::spawn`], but [`Self::next_task`] passes the task by until
    /// [`Self::reveal`]. A group kill takes any task it finds apart: one
    /// whose process does not count it yet must not be found.
    pub fn spawn_hidden(&self, cpu: CpuId, task: Task<A>, prio: usize) -> Result<TaskId, RegistryError> {
        let mut inner = self.inner.lock();
        if inner.map.len() >= self.max_tasks {
            return Err(RegistryError::Exhausted);
        }
        // OOM slab'а = директория не может принять запись: честный отказ.
        let bx = inner.cache.alloc().map_err(|_| RegistryError::Exhausted)?;
        // SAFETY: слот приходит из free-list неинициализированным
        // (инициализирующего API у SlabBox нет); конструируем запись
        // `ptr::write` ровно один раз и до любого чтения слота — после
        // этого `Drop` у `SlabBox` корректно разрушит её и вернёт слот.
        // id кладём заглушкой: настоящий ключ даст insert, поправим следом.
        unsafe {
            core::ptr::write(
                bx.as_ptr(),
                TaskRecord {
                    id: TaskId::default(),
                    task,
                    prio,
                    base_prio: prio,
                    home: cpu,
                    wait_link: LinkedListLink::new(),
                    pi_link: RBTreeLink::new(),
                    pi_stamp: 0,
                    wait_seq: 0,
                    alarm: AlarmCookie::NONE,
                },
            );
        }
        let id = inner.map.insert(bx);
        inner.map[id].id = id;
        // До публикации lock-free читатели видят ноль и получают None —
        // «задачи ещё нет». Бейдж гасим до неё: слот мог остаться от
        // прошлой жизни.
        *self.badges[slot_of(id)].lock() = 0;
        Ok(id)
    }

    /// Lets the others find the task ([`Self::spawn_hidden`]).
    pub fn reveal(&self, id: TaskId) {
        let _ = self.update_task(id, |_| {});
    }

    /// Lock-free: домашний CPU из теневого слова. None — слово пустое или
    /// версия не совпала (устаревший id).
    pub fn route(&self, id: TaskId) -> Option<CpuId> {
        self.read_shadow(id).map(|info| info.home)
    }

    /// Lock-free снимок слова: None при пустом/устаревшем слове.
    pub fn shadow(&self, id: TaskId) -> Option<ShadowInfo> {
        self.read_shadow(id)
    }

    fn read_shadow(&self, id: TaskId) -> Option<ShadowInfo> {
        let cell = self.shadow.get(slot_of(id))?;
        let w = cell.load(Ordering::Acquire);
        let (state, cpu, prio, ver) = unpack_word(w);
        if state == SH_FREE || ver != version_of(id) {
            return None;
        }
        Some(ShadowInfo {
            state,
            home: CpuId::new(cpu),
            prio,
        })
    }

    /// Авторитетный home под локом (слово может отставать; пользоваться
    /// только когда lock-free чтения недостаточно).
    pub fn home(&self, id: TaskId) -> Option<CpuId> {
        self.inner.lock().map.get(id).map(|rec| rec.home)
    }

    /// Read-only: в какой очереди припаркована задача (None — не
    /// заблокирована / нет записи). Без owner-проверки: чтение чужой
    /// записи безопасно (лок директории), нужно межъядерным путям
    /// вроде priority inheritance.
    pub fn blocked_queue(&self, id: TaskId) -> Option<WaitQueueId> {
        match self.inner.lock().map.get(id)?.task.state {
            TaskState::Blocked { queue } => Some(queue),
            _ => None,
        }
    }

    /// Records an alarm for the task's current wait: only if the task is
    /// still parked in `queue`. Returns the wait's sequence number and
    /// the alarm cookie it replaces (to cancel). `None`: the task is no
    /// longer parked there (woken already) — no alarm is needed.
    pub fn arm_alarm(
        &self,
        id: TaskId,
        queue: WaitQueueId,
        cpu: u32,
        at: u64,
    ) -> Option<(u64, AlarmCookie)> {
        let mut inner = self.inner.lock();
        let rec = inner.map.get_mut(id)?;
        if !matches!(rec.task.state, TaskState::Blocked { queue: q } if q == queue) {
            return None;
        }
        let seq = rec.wait_seq;
        let prev = core::mem::replace(&mut rec.alarm, AlarmCookie { cpu, at: at.max(1), seq });
        Some((seq, prev))
    }

    /// Takes the task's alarm cookie (cancel on wake). No-op result for
    /// a task without an alarm.
    pub fn take_alarm(&self, id: TaskId) -> AlarmCookie {
        let mut inner = self.inner.lock();
        inner
            .map
            .get_mut(id)
            .map(|rec| core::mem::take(&mut rec.alarm))
            .unwrap_or_default()
    }

    /// Межъядерное обновление записи БЕЗ owner-проверки — для путей,
    /// которые inherently кросс-ядерные (priority-inheritance boost:
    /// будящий поднимает приоритет владельца на СВОЁМ ядре, а владелец
    /// живёт на своём). Безопасность даёт лок директории; легальность
    /// переходов состояния — по-прежнему за методами [`Task`]. Тень
    /// републикуется на выходе.
    pub fn update_task(
        &self,
        id: TaskId,
        f: impl FnOnce(&mut TaskRecord<A>),
    ) -> Result<(), RegistryError> {
        let mut inner = self.inner.lock();
        let rec = inner.map.get_mut(id).ok_or(RegistryError::Unknown(id))?;
        f(rec);

        self.publish(rec);
        Ok(())
    }

    /// Owner-доступ к записи с повторной публикацией тени на выходе
    /// (переходы состояний — через методы [`Task`], реестр их фиксирует).
    /// Только домашнее ядро: чужое получает [`RegistryError::NotOwner`].
    pub fn with_task_mut(
        &self,
        cpu: CpuId,
        id: TaskId,
        f: impl FnOnce(&mut TaskRecord<A>),
    ) -> Result<(), RegistryError> {
        let mut inner = self.inner.lock();
        
        let rec = inner.map.get_mut(id).ok_or(RegistryError::Unknown(id))?;

        if rec.home != cpu {
            return Err(RegistryError::NotOwner {
                home: Some(rec.home),
            });
        }

        f(rec);

        self.publish(rec);
        Ok(())
    }

    /// Lock-free пробуждение: CAS Blocked→Ready по теневому слову, лок не
    /// берётся. Тело записи не трогается — home-ядро легализует переход
    /// под локом, когда заберёт задачу из своей ready-очереди (wake-
    /// токен). Awoke обязывает вызывающего сделать enqueue в очередь
    /// `home`; при Unknown — уточнить [`TaskRegistry::home`] под локом.
    pub fn try_wake(&self, id: TaskId) -> WakeOutcome {
        let Some(cell) = self.shadow.get(slot_of(id)) else {
            return WakeOutcome::Unknown;
        };
        let ver = version_of(id);
        loop {
            let w = cell.load(Ordering::Acquire);
            let (state, cpu, prio, wver) = unpack_word(w);
            if state == SH_FREE || wver != ver {
                return WakeOutcome::Unknown;
            }
            if state != SH_BLOCKED {
                return WakeOutcome::NotBlocked;
            }
            let next = pack_word(SH_READY, CpuId::new(cpu), prio, ver);
            match cell.compare_exchange_weak(w, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return WakeOutcome::Awoke {
                        home: CpuId::new(cpu),
                    };
                }
                // Слово изменили (публикация под локом или чужой wake) —
                // перечитать и решить заново.
                Err(_) => continue,
            }
        }
    }

    /// Доставить бейдж, если слот всё ещё принадлежит указанной задаче.
    pub fn post_badge(&self, id: TaskId, badge: usize) -> bool {
        self.with_badge(id, |word| *word |= badge).is_some()
    }

    /// Забрать накопленный бейдж при выборе задачи из ready-очереди.
    pub fn take_badge(&self, id: TaskId) -> usize {
        self.with_badge(id, core::mem::take).unwrap_or(0)
    }

    fn with_badge<T>(&self, id: TaskId, f: impl FnOnce(&mut usize) -> T) -> Option<T> {
        let slot = slot_of(id);
        let mut badge = self.badges.get(slot)?.lock();
        let (state, _, _, version) = unpack_word(self.shadow[slot].load(Ordering::Acquire));
        if state == SH_FREE || version != version_of(id) {
            return None;
        }
        Some(f(&mut badge))
    }

    /// Миграция = переставить поле home: запись физически не переезжает
    /// (директория глобальная). В проде вызывается на owner-ядре как
    /// обработчик StealReq — owner сам снимает задачу со своей ready-
    /// очереди до миграции, иначе нарушится приватность очереди.
    pub fn migrate(&self, from: CpuId, id: TaskId, to: CpuId) -> Result<(), RegistryError> {
        let mut inner = self.inner.lock();
        let rec = inner.map.get_mut(id).ok_or(RegistryError::Unknown(id))?;
        if rec.home != from {
            return Err(RegistryError::NotOwner {
                home: Some(rec.home),
            });
        }
        if matches!(rec.task.state, TaskState::Blocked { .. } | TaskState::Faulted { .. }) {
            // Спящую/фолтнувшую задачу не крадут: токен пробуждения уже
            // летит на home, и enqueue нашёл бы задачу ушедшей — потеря
            // пробуждения (аудит 2026-12-19). Отказ — steal вернёт её в L1.
            return Err(RegistryError::NotOwner { home: Some(rec.home) });
        }
        if rec.task.ctx.on_cpu() {
            // Новый CPU запустил бы задачу на стеке, который прежний ещё
            // не покинул, с недописанным kernel_rsp.
            return Err(RegistryError::OnCpu(id));
        }
        rec.home = to;

        self.publish(rec);

        Ok(())
    }

    /// Keeps `carry` for the task until [`Self::load_sched`]. Home CPU only.
    pub fn save_sched(&self, id: TaskId, carry: Carry) {
        let Some(cell) = self.sched.get(slot_of(id)) else { return };
        cell.lag_ns.store(carry.lag_ns, Ordering::Relaxed);
        cell.deadline.store(carry.deadline, Ordering::Relaxed);
        cell.left.store(carry.left, Ordering::Relaxed);
        cell.at.store(carry.at, Ordering::Relaxed);
        cell.burst_ns.store(carry.burst_ns, Ordering::Relaxed);
        cell.id.store(id.data().as_ffi(), Ordering::Release);
    }

    /// What was kept for the task; nothing yet for a new one.
    pub fn load_sched(&self, id: TaskId) -> Carry {
        match self.sched.get(slot_of(id)) {
            Some(cell) if cell.id.load(Ordering::Acquire) == id.data().as_ffi() => Carry {
                lag_ns: cell.lag_ns.load(Ordering::Relaxed),
                deadline: cell.deadline.load(Ordering::Relaxed),
                left: cell.left.load(Ordering::Relaxed),
                at: cell.at.load(Ordering::Relaxed),
                burst_ns: cell.burst_ns.load(Ordering::Relaxed),
            },
            _ => Carry::default(),
        }
    }

    /// Publishes the weight of the busy tasks of a CPU.
    pub fn set_load(&self, cpu: CpuId, load: u32) {
        if let Some(cell) = self.cpus.get(cpu.as_u32() as usize) {
            cell.load.store(load.min(LOAD_OFFLINE - 1), Ordering::Relaxed);
        }
    }

    /// The CPU with the least to run, `me` left out, and that weight.
    /// Among equals the next one after `me`: each CPU has its turn.
    pub fn least_loaded(&self, me: CpuId) -> Option<(CpuId, u32)> {
        let (me, all) = (me.as_u32() as usize, self.cpus.len());
        (me + 1..me + all)
            .map(|cpu| cpu % all)
            .map(|cpu| (CpuId::new(cpu as u32), self.cpus[cpu].load.load(Ordering::Relaxed)))
            .filter(|&(_, load)| load != LOAD_OFFLINE)
            .min_by_key(|&(_, load)| load)
    }

    /// The live tasks, one after another: the first whose number is above
    /// `after` (0 — from the start) and the process that owns it. Every
    /// step takes the lock for itself, so a task may be gone, or a new one
    /// be there, by the time the caller looks: who acts on an answer
    /// checks it again.
    pub fn next_task(&self, after: usize) -> Option<(usize, TaskId, ProcessId)> {
        (after + 1..self.shadow.len()).find_map(|number| {
            let (state, _, _, version) = unpack_word(self.shadow[number].load(Ordering::Acquire));
            if state == SH_FREE {
                return None;
            }
            let id = TaskId::from(KeyData::from_ffi((version as u64) << 32 | number as u64));
            self.inner.lock().map.get(id).map(|rec| (number, id, rec.task.owner))
        })
    }

    /// Шаг 24 (TASK_KILL): то же без owner-проверки — казнь
    /// НЕ-исполняющейся задачи из kill-очереди с ЛЮБОГО ядра. Запись
    /// никем не исполняется (kill_pending держит выбор мимо неё); её
    /// кадр и стек свободны, когда погас `on_cpu`, до того —
    /// [`RegistryError::OnCpu`].
    pub fn exit_any(&self, id: TaskId) -> Result<RecordBox<A>, RegistryError> {
        let mut inner = self.inner.lock();
        let rec = inner.map.get(id).ok_or(RegistryError::Unknown(id))?;
        if matches!(rec.task.state, TaskState::Running) {
            // Исполняющуюся с чужого ядра убивает её собственный CPU
            // (safe-point); сюда такие не попадают — страховка.
            return Err(RegistryError::NotOwner { home: Some(rec.home) });
        }
        if rec.task.ctx.on_cpu() {
            return Err(RegistryError::OnCpu(id));
        }
        let bx = inner.map.remove(id).expect("только что была");
        debug_assert!(
            !bx.wait_link.is_linked() && !bx.pi_link.is_linked(),
            "exit_any припаркованной задачи: используйте NotificationTable::reap_any"
        );
        let mut badge = self.badges[slot_of(id)].lock();
        self.shadow[slot_of(id)].store(0, Ordering::Release);
        *badge = 0;
        Ok(bx)
    }

    /// Удалить запись (reap после Zombie): слот освобождается, слово
    /// гасится, устаревшие id отклоняются версией. Возвращает slab-бокс
    /// записи: вызвавший читает из неё нужное (стеки, ctx — по ссылкам)
    /// и дропает — Drop разрушает `Task` и возвращает слот в slab, с
    /// любого ядра (location-independent free).
    ///
    /// ВНИМАНИЕ: низкоуровневый примитив. Если задача припаркована в
    /// wait-очереди, её интрузивный узел обязан быть отцеплен ДО
    /// освобождения записи — используйте
    /// [`crate::notification::NotificationTable::reap`], который делает
    /// unlink сам. Прямой `exit` припаркованной задачи оставляет в
    /// списке висящий узел (debug-сборка ловит это assert'ом).
    pub fn exit(&self, cpu: CpuId, id: TaskId) -> Result<RecordBox<A>, RegistryError> {
        let mut inner = self.inner.lock();
        let rec = inner.map.get(id).ok_or(RegistryError::Unknown(id))?;
        if rec.home != cpu {
            return Err(RegistryError::NotOwner {
                home: Some(rec.home),
            });
        }

        let bx = inner.map.remove(id).expect("только что была");
        debug_assert!(
            !bx.wait_link.is_linked() && !bx.pi_link.is_linked(),
            "exit припаркованной задачи: используйте NotificationTable::reap"
        );
        // Гасим ПОСЛЕ удаления: конкурентный try_wake до этой точки мог
        // вернуть Awoke — вызванный им enqueue упрётся в отсутствующую
        // запись и будет выброшен, потеря невозможна.
        let mut badge = self.badges[slot_of(id)].lock();
        self.shadow[slot_of(id)].store(0, Ordering::Release);
        *badge = 0;

        Ok(bx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockArch, cpu, task};
    use system_types::task::WaitQueueId;

    #[test]
    fn stale_id_cannot_read_or_write_a_reused_slots_badge() {
        let registry = TaskRegistry::<MockArch>::new(1, 1);
        let old = registry.spawn(cpu(0), task(), 1).unwrap();
        assert!(registry.post_badge(old, 0x10));
        drop(registry.exit_any(old).unwrap());
        let new = registry.spawn(cpu(0), task(), 1).unwrap();
        assert_eq!(slot_of(old), slot_of(new));
        assert_ne!(old, new);
        assert_eq!(registry.take_badge(new), 0);
        assert!(registry.post_badge(new, 0x20));
        assert!(!registry.post_badge(old, 0x40));
        assert_eq!(registry.take_badge(old), 0);
        assert_eq!(registry.take_badge(new), 0x20);
    }

    #[test]
    fn spawn_routes_and_shadows() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(4, 16);
        let id = r.spawn(cpu(2), task(), 7).unwrap();
        assert_eq!(r.route(id), Some(cpu(2)));
        assert_eq!(
            r.shadow(id),
            Some(ShadowInfo {
                state: SH_INIT,
                home: cpu(2),
                prio: 7
            })
        );
        assert_eq!(r.home(id), Some(cpu(2)));
    }

    #[test]
    fn owner_access_rejects_foreign_core() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(4, 16);
        let id = r.spawn(cpu(1), task(), 3).unwrap();
        assert_eq!(
            r.with_task_mut(cpu(0), id, |_| ()),
            Err(RegistryError::NotOwner { home: Some(cpu(1)) })
        );
        assert_eq!(
            r.migrate(cpu(0), id, cpu(2)),
            Err(RegistryError::NotOwner { home: Some(cpu(1)) })
        );
        assert_eq!(
            r.exit(cpu(3), id).err(),
            Some(RegistryError::NotOwner { home: Some(cpu(1)) })
        );
    }

    #[test]
    fn state_change_republishes_shadow() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(4, 16);
        let id = r.spawn(cpu(0), task(), 5).unwrap();
        let q = WaitQueueId(9);
        r.with_task_mut(cpu(0), id, |rec| {
            rec.task.transition_init_to_ready();
            rec.prio = 4;
        })
        .unwrap();
        assert_eq!(r.shadow(id).map(|s| (s.state, s.prio)), Some((SH_READY, 4)));
        r.with_task_mut(cpu(0), id, |rec| {
            rec.task.transition_ready_to_running();
        })
        .unwrap();
        assert_eq!(r.shadow(id).map(|s| s.state), Some(SH_RUNNING));
        r.with_task_mut(cpu(0), id, |rec| {
            rec.task.transition_running_to_blocked(q);
        })
        .unwrap();
        assert_eq!(r.shadow(id).map(|s| s.state), Some(SH_BLOCKED));
    }

    #[test]
    fn lock_free_wake_flow() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(4, 16);
        let id = r.spawn(cpu(3), task(), 2).unwrap();
        let q = WaitQueueId(1);
        r.with_task_mut(cpu(3), id, |rec| {
            rec.task.transition_init_to_ready();
            rec.task.transition_ready_to_running();
            rec.task.transition_running_to_blocked(q);
        })
        .unwrap();
        // Wake без лока: слово Blocked→Ready, home отдаётся вызывающему.
        assert_eq!(r.try_wake(id), WakeOutcome::Awoke { home: cpu(3) });
        assert_eq!(r.shadow(id).map(|s| s.state), Some(SH_READY));
        // Повторный wake — уже не Blocked (дедуп шторма).
        assert_eq!(r.try_wake(id), WakeOutcome::NotBlocked);
        // Тело записи пока отстаёт (wake-токен): home легализует переход.
        r.with_task_mut(cpu(3), id, |rec| {
            assert!(matches!(rec.task.state, TaskState::Blocked { .. }));
            rec.task.transition_to_ready();
        })
        .unwrap();
        assert_eq!(r.shadow(id).map(|s| s.state), Some(SH_READY));
    }

    #[test]
    fn wake_requires_blocked() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(4, 16);
        let id = r.spawn(cpu(0), task(), 1).unwrap();
        assert_eq!(r.try_wake(id), WakeOutcome::NotBlocked);
        r.with_task_mut(cpu(0), id, |rec| {
            rec.task.transition_init_to_ready();
        })
        .unwrap();
        assert_eq!(r.try_wake(id), WakeOutcome::NotBlocked);
    }

    #[test]
    fn exit_clears_registry_and_slot_never_reused() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(4, 16);
        let id = r.spawn(cpu(1), task(), 1).unwrap();
        let rec = r.exit(cpu(1), id).unwrap();
        assert!(matches!(rec.task.state, TaskState::Init));
        drop(rec); // слот возвращается в slab
        assert_eq!(r.route(id), None);
        assert_eq!(r.shadow(id), None);
        assert_eq!(r.home(id), None);
        assert_eq!(r.try_wake(id), WakeOutcome::Unknown);
        // SlotMap переиспользует слот с version+1: старый id мёртв
        // навсегда, новый жив.
        let id2 = r.spawn(cpu(1), task(), 2).unwrap();
        assert_eq!(r.route(id2), Some(cpu(1)));
        assert_eq!(r.route(id), None);
        assert_eq!(r.try_wake(id), WakeOutcome::Unknown);
    }

    #[test]
    fn migrate_moves_home_only() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(4, 16);
        let id = r.spawn(cpu(0), task(), 2).unwrap();
        r.migrate(cpu(0), id, cpu(3)).unwrap();
        // Запись та же (id не меняется), home переставлен, тень обновлена.
        assert_eq!(r.route(id), Some(cpu(3)));
        assert_eq!(r.home(id), Some(cpu(3)));
        assert_eq!(
            r.with_task_mut(cpu(0), id, |_| ()),
            Err(RegistryError::NotOwner { home: Some(cpu(3)) })
        );
        r.with_task_mut(cpu(3), id, |rec| {
            assert!(matches!(rec.task.state, TaskState::Init));
            assert_eq!(rec.prio, 2);
        })
        .unwrap();
    }

    /// The state alone does not free a task: while its CPU is on its
    /// stack the record neither goes away nor changes hands.
    #[test]
    fn a_task_still_on_its_cpu_is_neither_reaped_nor_migrated() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(4, 16);
        let id = r.spawn(cpu(0), task(), 2).unwrap();
        r.with_task_mut(cpu(0), id, |rec| {
            rec.task.transition_init_to_ready();
            rec.task.ctx.on_cpu = true;
        })
        .unwrap();
        assert_eq!(r.migrate(cpu(0), id, cpu(1)), Err(RegistryError::OnCpu(id)));
        assert_eq!(r.exit_any(id).err(), Some(RegistryError::OnCpu(id)));
        assert_eq!(r.home(id), Some(cpu(0)));
        r.with_task_mut(cpu(0), id, |rec| rec.task.ctx.on_cpu = false).unwrap();
        r.migrate(cpu(0), id, cpu(1)).unwrap();
        assert!(r.exit_any(id).is_ok());
    }

    #[test]
    fn records_do_not_move_across_growth() {
        // Инвариант для интрузивных очередей (фаза 2): адрес записи
        // стабилен, пока она жива — рост директории и новые slab-плитки
        // записи не перекладывают.
        let r: TaskRegistry<MockArch> = TaskRegistry::new(2, 512);
        let first = r.spawn(cpu(0), task(), 1).unwrap();
        let mut p1 = core::ptr::null::<TaskRecord<MockArch>>();
        r.with_task_mut(cpu(0), first, |rec| p1 = rec as *const _)
            .unwrap();
        // Рост: больше записей, чем влезает в одну плитку 4096B.
        for i in 0..300usize {
            r.spawn(cpu(i as u32 % 2), task(), i % 64).unwrap();
        }
        let mut p2 = core::ptr::null::<TaskRecord<MockArch>>();
        r.with_task_mut(cpu(0), first, |rec| p2 = rec as *const _)
            .unwrap();
        assert_eq!(p1, p2, "запись переехала — интрузивность сломается");
    }

    #[test]
    fn directory_exhaustion_is_honest() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(2, 3);
        for _ in 0..3 {
            r.spawn(cpu(0), task(), 0).unwrap();
        }
        assert_eq!(r.spawn(cpu(0), task(), 0), Err(RegistryError::Exhausted));
    }

    #[test]
    fn prio_above_shadow_ceiling_is_clamped() {
        let r: TaskRegistry<MockArch> = TaskRegistry::new(2, 4);
        let id = r.spawn(cpu(0), task(), MAX_SHADOW_PRIO + 123).unwrap();
        assert_eq!(r.shadow(id).map(|s| s.prio), Some(MAX_SHADOW_PRIO));
    }

    #[test]
    fn mt_spawn_wake_exit_storm() {
        use alloc::sync::Arc;
        let reg = Arc::new(TaskRegistry::<MockArch>::new(4, 4096));
        std::thread::scope(|s| {
            for t in 0..4u32 {
                let reg = reg.clone();
                s.spawn(move || {
                    let me = cpu(t);
                    let mut ids = Vec::new();
                    for i in 0..250usize {
                        ids.push(reg.spawn(me, task(), i % 64).unwrap());
                    }
                    for (n, &id) in ids.iter().enumerate() {
                        // Свои задачи: маршрутизация, переходы, lock-free wake.
                        assert_eq!(reg.route(id), Some(me));
                        let q = WaitQueueId(n);
                        reg.with_task_mut(me, id, |rec| {
                            rec.task.transition_init_to_ready();
                            rec.task.transition_ready_to_running();
                            rec.task.transition_running_to_blocked(q);
                        })
                        .unwrap();
                        assert_eq!(reg.try_wake(id), WakeOutcome::Awoke { home: me });
                        assert_eq!(reg.try_wake(id), WakeOutcome::NotBlocked);
                        // Легализация home-ядром.
                        reg.with_task_mut(me, id, |rec| rec.task.transition_to_ready())
                            .unwrap();
                    }
                    for &id in &ids {
                        reg.exit(me, id).unwrap();
                        assert_eq!(reg.route(id), None);
                    }
                });
            }
        });
    }
}
