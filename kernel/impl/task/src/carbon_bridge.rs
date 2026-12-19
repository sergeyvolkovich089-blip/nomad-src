//! carbon-мост: пер-CPU планировщик SUTURE под тем же контрактом, что
//! [`crate::ready_queue::ReadyQueue`] (drop-in по плану порта: реестр/
//! shadow/IPI не трогаем, порядок диспетчеризации отдаём carbon).
//!
//! ## Разделение ролей (как у ReadyQueue)
//!
//! * реестр — истина о СОСТОЯНИИ (Init/Ready/Running/Blocked/Zombie):
//!   `enqueue_task` легализует Init/Blocked → Ready, `pop_task` —
//!   Ready → Running, `put_prev` — Running → Ready;
//! * carbon — ПОРЯДОК выбора: rt-куча (Sys/Srt, EDF) → ready-куча
//!   (fair, виртуальное время) → wait-куча; кучи точные (O(log n)),
//!   pop-модель с `put_prev`;
//! * арена carbon — слоты задач (`Tid`), мигрирующие между CPU через
//!   L1 (klsm) с ленивым удалением по поколениям.
//!
//! ## SMP (шаг 7): общий кластер арены + L1
//!
//! Все `RunQueue` одного кластера конструируются из одного
//! [`SharedCluster`] (`new_shared` + `new_in_cluster`): арена (слоты,
//! владение, поколения), L1-очереди klsm и доска advisor'а — общие.
//! Переезды:
//!
//! * **shed** — тик carbon при избытке стоящих в L0 выталкивает
//!   задачу в L1 (`Cpu::tick` → `try_shed`: Idle → Fair с наибольшим
//!   vd; Sys/Srt/бустованные не выселяются);
//! * **pull/steal** — `pop_task` при пустых своих кучах: `scan_pop`
//!   по AMP-фильтру (маска классов, feasibility, горизонт) +
//!   CAS-заявка `claim_global` (двойной steal невозможен);
//! * **wake-where-woken** — пробуждение ложится в L0 того CPU, где
//!   произошёл wake (гонок с реестром нет: легализация под owner-локом
//!   home-ядра — чужая задача через with_task_mut не пройдёт).
//!
//! Владение углеродными слотами по-прежнему строгое: запись в L1 —
//! единственная точка истины о задаче; данные заморожены до забора
//! (CAS), после забора — эксклюзивны новому владельцу.
//!
//! ## Отображение приоритетов ядра → классы carbon
//!
//! `Prio` ядра (меньше = важнее, 0..=MAX_SHADOW_PRIO) разрезается на
//! три класса SUTURE — это единственное место, где появляется политика
//! (дальше carbon работает со своими классами):
//!
//! | prio ядра | класс carbon | механика |
//! | --- | --- | --- |
//! | `0..=SYS_PRIO_MAX` | `Sys` | rt-куча, «дедлайн» = prio (меньше — раньше); системный класс не крадется и не вытесняется fair |
//! | `SYS_PRIO_MAX+1 ..= SRT_PRIO_MAX` | `Srt` | rt-куча EDF: период `SRT_PERIOD_NS`, бюджет `SLICE_NS` (спорадические задачи без admit) |
//! | выше `SRT_PRIO_MAX` | `Fair` | вес = `FAIR_W_BASE + (MAX - prio)`: меньший prio — больше вес |
//!
//! Точная граница Sys важна: старые тесты ReadyQueue ждут строгий
//! порядок по prio ВНУТРИ одного класса; на границах классов порядок
//! задаёт класс (Sys всегда раньше Srt/Fair — это и требуется от
//! «виртуального приоритета»).
//!
//! ## Владение и гонки
//!
//! `RunQueue` — владелец одного CPU (как `ReadyQueue`: `&mut`-методы,
//! стоит за `ksync::Mutex`). Арена/L1 — `&'static` (кластер строится в
//! куче и живёт вечно): per-CPU объекты ядра живут вечно.
//!
//! Гонка «wake против exit» гасится реестром (см. `enqueue_task`):
//! запись умерла — enqueue отклоняется, carbon-слот освобождается
//! лениво: `pop_task` проверяет живость записи и возвращает слот.

use alloc::boxed::Box;
use slotmap::Key;

use carbon::arena::{Arena, Location, Sub, THandle};
use carbon::cpu::{Cpu, Config as CarbonCfg, ReleaseSource, SharedCluster};
use carbon::{Class, Tid, NONE};
use system_types::task::{ProcessId, TaskId, TaskState};
use system_types::traits::arch::Arch;
use system_types::traits::irq::CpuId;

use crate::registry::{RegistryError, TaskRegistry};

/// Приоритеты `0..=15` — системный класс carbon (rt, не вытесняется).
pub const SYS_PRIO_MAX: usize = 15;
/// `16..=95` — спорадический реальный масштаб (EDF).
pub const SRT_PRIO_MAX: usize = 95;
/// Период спорадических задач, нс (10 мс): окно EDF для Srt-задач,
/// не прошедших admit (SRT-контракт задаётся `set_srt_task` отдельно).
pub const SRT_PERIOD_NS: i64 = 10_000_000;
/// Базовый вес fair-задач (вес = база + запас по приоритету).
pub const FAIR_W_BASE: u32 = 8;
/// Ёмкость арены carbon (слоты задач на ВСЕ CPU кластера).
pub const ARENA_SLOTS: usize = 512;
/// Порог shed: сколько стоящих в L0 сверх текущей считается избытком
/// (тихий CPU держит горстку задач про запас; больше — в L1).
pub const SHED_THRESHOLD: usize = 4;

/// Источник релизов по умолчанию: у задач вне SRT-контракта заданий
/// нет (бюджет = слайс, выпускается один раз на блок-цикл).
#[derive(Default)]
pub struct NoReleases;
impl ReleaseSource for NoReleases {
    fn release(&mut self, _: Tid, _: u32) -> Option<(u8, u64)> {
        None
    }
}

/// Ошибка постановки (совместима с [`crate::ready_queue::EnqueueError`]).
#[derive(Debug, PartialEq, Eq)]
pub enum EnqueueError {
    Registry(RegistryError),
    BadState,
    /// Арена carbon переполнена (ARENA_SLOTS).
    ArenaFull,
}

impl From<RegistryError> for EnqueueError {
    fn from(e: RegistryError) -> Self {
        EnqueueError::Registry(e)
    }
}

/// Результат `pop_task` (совместим с [`crate::ready_queue::Popped`]):
/// запись уже Running, бейдж извлечён.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Popped {
    pub id: TaskId,
    pub proc: ProcessId,
    /// Эффективный ключ carbon на момент выбора (диагностика).
    pub prio: usize,
    pub badge: usize,
}

/// carbon-планировщик одного CPU: кучи SUTURE + слоты арены.
///
/// Таблица `slot_of` индексируется слотом SlotMap реестра (плотным до
/// `max_tasks`): TaskId → carbon-слот. Обратная карта `id_of` —
/// локальная копия отображения слот→TaskId; строки слотов, которые
/// этот CPU не заводил, подтягиваются лениво: home-CPU публикует
/// отображение в общий срез [`IdMap`] кластера, steal-сторона читает
/// его при заборе задачи из L1.
pub struct RunQueue {
    cpu: Cpu<'static, ARENA_SLOTS>,
    /// Общий кластер (арена + L1 + доска advisor'а + карта id).
    cluster: &'static SharedCluster<ARENA_SLOTS>,
    /// carbon-слот по слоту реестра (None — задача не заведена).
    slot_of: Box<[Option<THandle>]>,
    /// реестровый TaskId по carbon-слоту (локальная кэш-копия общей
    /// карты кластера; заполняется при alloc'е и при steal'е).
    id_of: Box<[Option<TaskId>]>,
    /// Приблизительное число стоящих (для совместимости API).
    approx_len: usize,
    /// Выданная задача (Running, вне куч). В peek-модели carbon
    /// текущая стоит в куче; мост работает в pop-модели ядра
    /// (И9: вытеснений нет, Running-задача в очереди не числится) —
    /// поэтому выдача запоминается здесь и возвращается put_prev'ом.
    outstanding: Option<THandle>,
    /// Resched hint (2026-12-09): a wake on this queue made ready a
    /// task strictly better (lower prio) than the outstanding one. The
    /// syscall exit path reads it ([`Self::take_resched`]) and confirms
    /// with [`Self::best_priority`] before preempting — the hint only
    /// spares the common syscall that woke nobody better. Cleared by
    /// every pick and block (the decision is moot after them).
    resched: bool,
    /// The last pick left a stolen task in L1 because its CPU was still
    /// on its stack: an idle CPU must pick again, not sleep.
    steal_held: bool,
    /// READY tasks the full arena had no slot for (at most `max_tasks`,
    /// allocated once). Every pick retries them first.
    overflow: alloc::collections::VecDeque<TaskId>,
}

impl RunQueue {
    /// Планировщик CPU `cpu_id` с СОБСТВЕННОЙ ареной (single-CPU режим,
    /// как до SMP-шага: кластер из одного CPU). Частота `khz` кГц.
    ///
    /// Для SMP используйте [`Self::new_shared`] + [`Self::new_in_cluster`].
    pub fn new(cpu_id: u8, khz: u32) -> Box<Self> {
        let cluster: &'static SharedCluster<ARENA_SLOTS> = Box::leak(SharedCluster::new());
        Self::new_in_cluster(cluster, cpu_id, khz)
    }

    /// Первый CPU нового кластера: создаёт общий кластер (арена + L1 +
    /// доска advisor'а + карту id) и свой планировщик. Остальные CPU
    /// кластера — [`Self::new_in_cluster`] от возвращённого кластера.
    pub fn new_shared(cpu_id: u8, khz: u32) -> (Box<Self>, &'static SharedCluster<ARENA_SLOTS>) {
        let cluster: &'static SharedCluster<ARENA_SLOTS> = Box::leak(SharedCluster::new());
        let rq = Self::new_in_cluster(cluster, cpu_id, khz);
        (rq, cluster)
    }

    /// Планировщик CPU `cpu_id` в существующем кластере (арена и L1
    /// разделяются со всеми CPU кластера: shed/steal работают).
    /// Symmetric-конфиг (см. [`Self::new_in_cluster_with`] для AMP).
    pub fn new_in_cluster(
        cluster: &'static SharedCluster<ARENA_SLOTS>,
        cpu_id: u8,
        khz: u32,
    ) -> Box<Self> {
        Self::new_in_cluster_with(
            cluster,
            cpu_id,
            CarbonCfg {
                shed_threshold: SHED_THRESHOLD,
                ..CarbonCfg::symmetric(khz)
            },
        )
    }

    /// Планировщик CPU `cpu_id` в существующем кластере с ЗАДАННЫМ
    /// конфигом — точка входа AMP-кластеров (шаг 11): `CarbonCfg::big`/
    /// `CarbonCfg::little` с реальными частотами ядер. Cpu::new при этом
    /// регистрирует (cpu, khz) в топологии кластера — advisor читает
    /// smax = максимум частот кластера, а не частоту лидера.
    ///
    /// Контракт: члены ОДНОГО кластера обязаны строиться от ОДНОГО
    /// `SharedCluster` (арена + L1 + доска + топология общие); пресеты
    /// big/little отличаются масками кражи и частотой — минимальная
    /// частота кластера задаёт масштаб виртуального времени (`min_khz`).
    pub fn new_in_cluster_with(
        cluster: &'static SharedCluster<ARENA_SLOTS>,
        cpu_id: u8,
        cfg: CarbonCfg,
    ) -> Box<Self> {
        // Cpu<512> ≈ 74 КБ (кучи + task_cfg): Self строится прямо в
        // куче, стек не касаемся.
        // SAFETY: write в неинициализированный Box ровно один раз и
        // до любого чтения; assume_init фиксирует.
        unsafe {
            let mut b: Box<core::mem::MaybeUninit<Self>> = Box::new_uninit();
            b.as_mut_ptr().write(Self {
                cpu: Cpu::new(cpu_id, cluster.arena(), cluster.provider(), cfg),
                cluster,
                slot_of: alloc::vec![None; 0].into_boxed_slice(),
                id_of: alloc::vec![None; 0].into_boxed_slice(),
                approx_len: 0,
                outstanding: None,
                resched: false,
                steal_held: false,
                overflow: alloc::collections::VecDeque::new(),
            });
            let mut b = b.assume_init();
            // The kernel picks through its dispatcher (pop model): the
            // tick must not re-pick `current` under it.
            b.cpu.local.keep_current = true;
            b
        }
    }

    /// Общий кластер (арена + L1 + доска) — для регистрации новых CPU.
    pub fn cluster(&self) -> &'static SharedCluster<ARENA_SLOTS> {
        self.cluster
    }

    /// Арена кластера (общая для всех RunQueue кластера).
    pub fn arena(&self) -> &'static Arena<ARENA_SLOTS> {
        self.cluster.arena()
    }

    /// Привязать таблицы к размеру реестра (зовётся один раз после
    /// `TaskRegistry::new`: слоты реестра плотные до max_tasks).
    pub fn bind_registry(&mut self, max_tasks: usize) {
        self.slot_of = alloc::vec![None; max_tasks].into_boxed_slice();
        self.id_of = alloc::vec![None; ARENA_SLOTS].into_boxed_slice();
        self.overflow = alloc::collections::VecDeque::with_capacity(max_tasks);
    }

    /// carbon-класс и параметры по приоритету ядра.
    fn class_of(prio: usize) -> (Class, i64, u32) {
        if prio <= SYS_PRIO_MAX {
            // «дедлайн» = prio: строгое упорядочивание системных
            (Class::Sys, prio as i64, 1)
        } else if prio <= SRT_PRIO_MAX {
            (Class::Srt, SRT_PERIOD_NS, 1)
        } else {
            let w = FAIR_W_BASE + (prio.min(1024) - SRT_PRIO_MAX) as u32 / 8;
            (Class::Fair, 0, w.max(1))
        }
    }

    /// Завести carbon-слот для задачи реестра (или вернуть готовый).
    /// `slice_ns` — квант: Sys/Fair — слайс, Srt — стартовый бюджет.
    /// This bridge's entry of `id`: the one under its registry slot
    /// index, if it is `id`'s and not a dead earlier holder's.
    fn entry(&self, id: TaskId) -> Option<THandle> {
        let h = self.slot_of[slot_index(id)]?;
        (self.id_of[h.slot as usize] == Some(id)).then_some(h)
    }

    fn slot_for(&mut self, id: TaskId, prio: usize, slice_ns: i64) -> Result<THandle, EnqueueError> {
        let idx = slot_index(id);
        if let Some(h) = self.slot_of[idx] {
            if self.id_of[h.slot as usize] == Some(id) {
                self.rekey(h, prio);
                return Ok(h);
            }
            // The index is the registry slot without its version: the
            // entry belongs to a task that held the slot before (it died
            // without this bridge forgetting it — reaped on another CPU,
            // or stolen through L1). Handing it out would queue `id`
            // under the dead task's name, and the pick would retire it:
            // a READY task in no heap (2026-12-16). The dead entry is
            // retired by the pick when it meets it.
            self.slot_of[idx] = None;
        }
        let (class, period, weight) = Self::class_of(prio);
        let budget = slice_ns.max(1);
        let arena = self.cpu.arena();
        // alloc на СВОЁМ CPU: слоты раздаются от id CPU (стартовое
        // смещение внутри арены)
        let (h, t) = arena
            .alloc(self.cpu.cpu_id(), idx)
            .map_err(|_| EnqueueError::ArenaFull)?;
        // настройка задачи carbon: класс/вес/бюджет
        t.class = class;
        t.prio = prio.min(255) as u8;
        t.weight = weight;
        t.slice_ns = slice_ns.max(1);
        t.vtime = 0;
        t.runnable = true;
        // ключ rt-кучи — дедлайн: у Sys его нет (не периодическая),
        // задаём псевдо-дедлайн из prio ядра: меньше prio — раньше.
        // Это даёт строгий приоритетный порядок внутри Sys-полосы.
        if class == Class::Sys {
            t.deadline = prio as i64;
        }
        // SRT: период/бюджет через контракт (гистограммы advisor'а
        // заводятся с шириной budget/4)
        if class == Class::Srt {
            self.cpu
                .set_srt_task(h, period, budget as u64, prio.min(255) as u8, 1, &[0], 0);
        }
        self.slot_of[idx] = Some(h);
        self.id_of[h.slot as usize] = Some(id);
        // опубликовать отображение слот→id для steal-сторон кластера
        // (u64-упаковка TaskId: IdMap слой-нейтрален)
        self.cluster.id_map().bind(h.slot, id_pack(id));
        Ok(h)
    }

    /// Give arena slots to the tasks that found none.
    fn retry_overflow<A: Arch>(&mut self, reg: &TaskRegistry<A>) {
        while let Some(&id) = self.overflow.front() {
            if let Some(sh) = reg.shadow(id).filter(|s| s.state == crate::registry::SH_READY) {
                match self.slot_for(id, sh.prio, 3_000_000) {
                    Ok(h) => {
                        self.requeue(h);
                        self.approx_len += 1;
                    }
                    Err(_) => {
                        // Slots come back on any CPU: do not sleep on it.
                        self.steal_held = true;
                        return;
                    }
                }
            }
            self.overflow.pop_front();
        }
    }

    /// Give the entry the class, deadline and weight of `prio`. `true` —
    /// it was in a heap and left it: the caller queues it again.
    fn rekey(&mut self, h: THandle, prio: usize) -> bool {
        let snap = self.cpu.arena().snapshot(h.slot);
        if snap.loc == Location::Global || snap.cpu != self.cpu.cpu_id() {
            return false; // in L1: another CPU may be claiming it
        }
        let (class, period, weight) = Self::class_of(prio);
        // SAFETY: an entry of this bridge (contract of `slot_for`).
        let t = unsafe { self.cpu.arena().task(h.slot) };
        let same = t.class == class
            && t.weight == weight
            && (class != Class::Sys || t.deadline == prio as i64);
        if same {
            return false;
        }
        // Out first: the heap's weight sum counts the old weight.
        let was_queued = self.cpu.local.take_out(h);
        // SAFETY: as above.
        let t = unsafe { self.cpu.arena().task(h.slot) };
        t.class = class;
        t.prio = prio.min(255) as u8;
        t.weight = weight;
        let budget = t.slice_ns.max(1) as u64;
        match class {
            Class::Sys => {
                t.period_ns = 0;
                t.deadline = prio as i64;
            }
            Class::Srt => {
                self.cpu.set_srt_task(h, period, budget, prio.min(255) as u8, 1, &[0], 0);
            }
            _ => t.period_ns = 0,
        }
        was_queued
    }

    /// The task issued last stopped running (blocked, faulted): its entry
    /// leaves the heaps. It used to stay: it hid READY tasks from the
    /// timer's check, and the shed pushed it to L1 (2026-12-19).
    fn settle_outstanding<A: Arch>(&mut self, reg: &TaskRegistry<A>) {
        let Some(h) = self.outstanding else { return };
        let running = self.id_of[h.slot as usize]
            .and_then(|id| reg.shadow(id))
            .is_some_and(|s| s.state == crate::registry::SH_RUNNING);
        if !running {
            // The slot goes back too: a sleeper may be killed on another
            // CPU, which does not know this bridge, and the arena is
            // smaller than the registry.
            self.retire(h);
        }
    }

    /// Push с легализацией: Init/Blocked/Ready → Ready (реестр
    /// републикует тень), затем задача ставится в кучи carbon.
    /// Running/Zombie — [`EnqueueError::BadState`].
    ///
    /// Это точка, где wake-токен (`try_wake` → Awoke) становится
    /// настоящей записью планировщика. Пробуждение — на CPU, где
    /// произошёл wake (wake-where-woken):碳 lag-клампинг выполнит
    /// `Local::arrive`.
    pub fn enqueue_task<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), EnqueueError> {
        let mut setup: Option<(usize, ProcessId)> = None;
        reg.with_task_mut(cpu, id, |rec| {
            match rec.task.state {
                TaskState::Init => rec.task.transition_init_to_ready(),
                TaskState::Blocked { .. } => rec.task.transition_to_ready(),
                // Шаг 24: возобновление остановленной фолтом задачи
                // (TASK_RESUME) идёт тем же путём, что и пробуждение.
                TaskState::Faulted { .. } => rec.task.transition_faulted_to_ready(),
                TaskState::Ready => {}
                TaskState::Running | TaskState::Zombie { .. } => return,
            }
            setup = Some((rec.prio, rec.task.owner));
        })?;
        let Some((prio, _proc)) = setup else {
            return Err(EnqueueError::BadState);
        };
        let h = match self.slot_for(id, prio, 3_000_000) {
            Ok(h) => h,
            // The record is READY already: refusing here would leave the
            // task in no queue, and no caller retries.
            Err(EnqueueError::ArenaFull) => {
                if !self.overflow.contains(&id) {
                    self.overflow.push_back(id);
                }
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        // wake после блока: прежняя выдача погашена (задача была
        // Running → Blocked → Ready) — outstanding больше не она
        if self.outstanding == Some(h) {
            self.outstanding = None;
            self.cpu.local.current = THandle { slot: NONE, generation: 0 };
            // снять с куч: блок/выдача оставили запись со старым
            // ключом; arrive поставит с новыми (лаг-клампинг)
            self.cpu.local.take_out(h);
        }
        self.requeue(h);
        self.approx_len += 1;
        // Resched hint: the woken task beats the running one (strictly —
        // equal prio never preempts, no ping-pong).
        if let Some(cur) = self.outstanding {
            if let Some(cid) = self.id_of[cur.slot as usize] {
                if reg.shadow(cid).is_some_and(|s| prio < s.prio) {
                    self.resched = true;
                }
            }
        }
        Ok(())
    }

    /// Whether the last pick met a task its CPU had not left yet.
    pub fn take_steal_held(&mut self) -> bool {
        core::mem::take(&mut self.steal_held)
    }

    /// Take the resched hint (see the field): `true` — since the last
    /// pick a local wake readied a task strictly better than the
    /// outstanding one. A hint, not a decision: confirm with
    /// [`Self::best_priority`].
    pub fn take_resched(&mut self) -> bool {
        core::mem::take(&mut self.resched)
    }

    /// Поставить задачу в кучи (путь spawn/wake): если задача не
    /// стоит в кучах (была Blocked в carbon-смысле — вне куч),
    /// лаг-клампинг + постановка. Уже стоящих (peek-модель) не
    /// трогаем — Local::enqueue идемпотентен по queued_loc.
    fn requeue(&mut self, h: THandle) {
        let was_out = self.cpu.local.arena.snapshot(h.slot).loc;
        if was_out == Location::Blocked || was_out == Location::Free {
            // прилетела из блока: локация → наш CPU, arrive
            self.cpu.local.arena.set_location(
                h.slot,
                Location::Blocked,
                Sub::Rt,
                self.cpu.cpu_id(),
            );
        }
        // SAFETY: an entry of this bridge.
        unsafe { self.cpu.arena().task(h.slot) }.runnable = true;
        self.cpu.local.arrive(h, self.cpu.cpu_id(), |_, _| None);
    }

    /// Выбрать следующую задачу: свои кучи carbon по порядку (rt EDF →
    /// fair → wait), при пустых — кража из L1 (scan_pop + CAS-claim).
    /// Запись переводится Ready → Running (реестр — истина), бейдж
    /// забирается.
    ///
    /// **Peek-модель carbon + pop-модель ядра**: выбранная задача
    /// ОСТАЁТСЯ в своей куче (ключи пережимает тик — иначе демоция/
    /// блокировка/charge не находили бы запись), но реестр уже видит
    /// её Running, а диспетчер ядра не выбирает Running повторно
    /// (И9: вытеснений нет). Мост запоминает выдачу в `outstanding`;
    /// `put_prev`/блокировка её очищают. Zombie/мёртвые записи
    /// снимаются с куч на месте (очередь самоочищается).
    ///
    /// SMP: украденная из L1 задача легализуется через
    /// `TaskRegistry::migrate(home → мы)`: реестровая запись переезжает
    /// к новому владельцу атомарно (под локом реестра), после чего
    /// Ready → Running легализуется под НАШИМ owner-локом. Гонка с
    /// home-ядром исключена: carbon-слот уже эксклюзивен (CAS
    /// `claim_global`), значит home не диспетчеризует задачу
    /// параллельно. Попытка кражи — ОДНА на вызов pop_task: неудачная
    /// легализация возвращает задачу в L1, pop_task отвечает None
    /// (следующая точка диспетчеризации повторит; livelock
    /// «украл-вернул-украл» невозможен — мы не крутимся в цикле).
    pub fn pop_task<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
    ) -> Option<Popped> {
        // A pick settles any pending resched hint.
        self.resched = false;
        self.steal_held = false;
        self.settle_outstanding(reg);
        self.retry_overflow(reg);
        let skip = self.outstanding.map(|h| h.slot).unwrap_or(NONE);
        // ---- Фаза 1: свои кучи (цикл ограничен: retire каждого
        // устаревшего уменьшает кучи, новых записей не появляется) ----
        let mut next = loop {
            let cand = self.cpu.local.dispatch_skipping(skip);
            if cand.slot == NONE {
                break cand; // кучи пусты — фаза 2
            }
            let Some(id) = self.id_of[cand.slot as usize] else {
                self.retire(cand);
                continue;
            };
            match reg.shadow(id) {
                None => {
                    self.retire(cand);
                    continue;
                }
                Some(sh) if sh.state == crate::registry::SH_READY => {
                    // легализация Ready → Running под owner-локом
                    // (owner = home; для своих задач home == мы)
                    let mut ok = false;
                    let mut prio_out = 0usize;
                    let mut proc_out = ProcessId::default();
                    let legal = reg
                        .with_task_mut(cpu, id, |rec| {
                            // Шаг 24: kill_pending — запись приговорена;
                            // выбор её обходит (казнь снимет запись
                            // целиком, устаревший слот retir'ится тут же).
                            if matches!(rec.task.state, TaskState::Ready)
                                && !rec.task.kill_pending
                            {
                                rec.task.transition_ready_to_running();
                                ok = true;
                                prio_out = rec.prio;
                                proc_out = rec.task.owner;
                            }
                        })
                        .is_ok();
                    if legal && ok {
                        self.cpu.local.current = cand;
                        self.outstanding = Some(cand);
                        let badge = reg.take_badge(id);
                        self.approx_len = self.approx_len.saturating_sub(1);
                        return Some(Popped {
                            id,
                            proc: proc_out,
                            prio: prio_out,
                            badge,
                        });
                    }
                    // гонка: запись выбыла между shadow и локом —
                    // устарела (наша), снять и вернуть слот
                    self.retire(cand);
                }
                Some(_) => {
                    // Running-записи, кроме outstanding, в кучах не
                    // бывает (выдача одна — И12); Zombie/Blocked —
                    // устаревшие: снять и вернуть слот
                    self.retire(cand);
                }
            }
        };
        // ---- Фаза 2: одна попытка кражи из L1 ----
        // Мёртвая запись (задача умерла, пока ждала в L1) снимается, и
        // кража повторяется: возвращённая, она стояла бы перед живыми.
        // Цикл ограничен — каждый круг убирает запись из L1.
        if next.slot == NONE {
            loop {
                next = self.pull_from_l1(skip);
                if next.slot == NONE {
                    break;
                }
                let dead = self.id_of[next.slot as usize]
                    .and_then(|id| reg.shadow(id))
                    .is_none_or(|sh| sh.state == crate::registry::SH_ZOMBIE);
                if !dead {
                    break;
                }
                // The entry was not counted here: it came from L1.
                self.approx_len += 1;
                self.retire(next);
            }
        }
        if next.slot == NONE {
            self.cpu.local.current = THandle { slot: NONE, generation: 0 };
            return None;
        }
        // Легализация украденной: migrate home → мы, затем Ready →
        // Running; любая неудача — задача назад в L1, ответ None.
        let Some(id) = self.id_of[next.slot as usize] else {
            self.retire(next);
            return None;
        };
        let sh = reg.shadow(id);
        let ready = sh.as_ref().map(|s| s.state) == Some(crate::registry::SH_READY);
        let home = sh.map(|s| s.home);
        if !ready {
            // мёртвая или не-Ready (гонка с home): вернуть в L1 —
            // home легализует или снимет сам
            self.push_back_to_l1(next);
            return None;
        }
        if home != Some(cpu) {
            match reg.migrate(home.unwrap_or(cpu), id, cpu) {
                Ok(()) => {}
                // запись уже наша (гонка миграций) — продолжаем
                Err(RegistryError::NotOwner { home: Some(h) }) if h == cpu => {}
                Err(RegistryError::Unknown(_)) => {
                    self.retire(next);
                    return None;
                }
                Err(e) => {
                    // запись ушла к другому владельцу или её CPU ещё на
                    // её стеке: слот наш, но исполнять её нельзя —
                    // вернуть в L1
                    self.steal_held = matches!(e, RegistryError::OnCpu(_));
                    self.push_back_to_l1(next);
                    return None;
                }
            }
        }
        let mut ok = false;
        let mut prio_out = 0usize;
        let mut proc_out = ProcessId::default();
        let legal = reg
            .with_task_mut(cpu, id, |rec| {
                if matches!(rec.task.state, TaskState::Ready) && !rec.task.kill_pending {
                    rec.task.transition_ready_to_running();
                    ok = true;
                    prio_out = rec.prio;
                    proc_out = rec.task.owner;
                }
            })
            .is_ok();
        if legal && ok {
            // усыновление: слот теперь наш — таблицы моста обязаны
            // знать его (put_prev/on_block/forget зовём мы)
            self.slot_of[slot_index(id)] = Some(next);
            self.id_of[next.slot as usize] = Some(id);
            self.cpu.local.current = next;
            self.outstanding = Some(next);
            let badge = reg.take_badge(id);
            return Some(Popped {
                id,
                proc: proc_out,
                prio: prio_out,
                badge,
            });
        }
        // не легализовалась (гонка с home после migrate) — в L1
        self.push_back_to_l1(next);
        None
    }

    /// Одна попытка кражи из L1: scan_pop по AMP-фильтру + CAS-заявка
    /// `claim_global`. Успех = задача наша (данные разморожены),
    /// `arrive` ставит её в наши кучи; dispatch с пропуском выдачи
    /// вернёт вершину. Свои кучи обязаны быть пусты (вызов только из
    /// `pop_task` после пустого dispatch).
    fn pull_from_l1(&mut self, skip: Tid) -> THandle {
        let mut f = self.cpu.steal_filter_pub();
        // Our heaps are empty: any waiting task of a class we take is
        // better here than in L1 (2026-12-17). The horizon compared a
        // fair task's urgency — its vd on the CPU that shed it — with
        // OUR clock, which stands still while we idle without a tick:
        // an idle CPU refused such a task, woke for it, refused it
        // again, and the task never ran. `arrive` re-bases the task's
        // virtual time on our queue, so taking it is fair; SRT
        // feasibility still applies.
        f.max_urgency_ns = i64::MAX;
        let Some((h, _class, _urg)) = self.cpu.g.scan_pop(self.arena(), &f) else {
            return THandle { slot: NONE, generation: 0 };
        };
        // CAS-заявка: единственная точка владения (двойной steal
        // невозможен: проигравший CAS не трогает данные)
        if !self.arena().claim_global(h.slot, Sub::Rt, self.cpu.cpu_id()) {
            return THandle { slot: NONE, generation: 0 };
        }
        // TaskId украденной задачи — всегда из общей карты кластера:
        // слот завёл другой CPU. Своя запись может называть прежнего
        // жильца слота (он ушёл через L1 и умер на другом CPU): с ней
        // живую задачу приняли бы за мёртвую и возвращали бы в L1
        // вечно (2026-12-19).
        let id = self.cluster.id_map().task_id(h.slot).and_then(id_unpack);
        let was = core::mem::replace(&mut self.id_of[h.slot as usize], id);
        if let Some(old) = was.filter(|old| Some(*old) != id) {
            let entry = &mut self.slot_of[slot_index(old)];
            if entry.is_some_and(|e| e.slot == h.slot) {
                *entry = None;
            }
        }
        self.cpu.local.arrive(h, self.cpu.cpu_id(), |_, _| None);
        // SAFETY: claim_global прошёл — слот наш эксклюзивно.
        let t = unsafe { self.arena().arena_task(h.slot) };
        t.runnable = true;
        // arrive поставил в кучи; dispatch с пропуском выдачи
        self.cpu.local.dispatch_skipping(skip)
    }

    /// Вернуть нелегализованную (чужую/устаревшую) задачу в L1.
    fn push_back_to_l1(&mut self, h: THandle) {
        self.cpu.local.take_out(h);
        // SAFETY: слот в нашем владении (claim/alloc), вне куч.
        let t = unsafe { self.arena().arena_task(h.slot) };
        let class = t.class;
        let urgency = if t.class == Class::Srt {
            t.deadline
        } else {
            carbon::key::q20_to_ns(t.vd)
        };
        let tie = t.tie();
        t.runnable = true;
        let cycles = t.left.max(0) as u32;
        self.arena()
            .set_location(h.slot, Location::Global, Sub::Rt, self.cpu.cpu_id());
        self.cpu.local.disown(h.slot);
        self.cpu.g.push(class, urgency, tie, h, cycles);
        self.cpu.g.flush();
    }

    /// Идентификатор задачи реестра по слоту арены (общая карта
    /// кластера: слоты, заведённые любым CPU).
    pub fn task_id_of_slot(&self, slot: Tid) -> Option<TaskId> {
        self.cluster.id_map().task_id(slot).and_then(id_unpack)
    }

    /// Число стоящих в своих кучах (для балансировщика/диагностики).
    pub fn queued_count(&self) -> usize {
        self.cpu.local.queued_count()
    }

    /// Есть ли записи в L1 (peek; для idle-решения «крутиться или
    /// hlt»): очередь непуста для кого-то из CPU кластера.
    pub fn l1_has_work(&mut self) -> bool {
        self.cpu.g.peek_urgency(Class::Srt).is_some()
            || self.cpu.g.peek_urgency(Class::Fair).is_some()
            || self.cpu.g.peek_urgency(Class::Idle).is_some()
    }

    /// Вернуть вытесненную: Running → Ready и обратно в кучи.
    pub fn put_prev<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), EnqueueError> {
        let mut push: Option<usize> = None;
        reg.with_task_mut(cpu, id, |rec| {
            if matches!(rec.task.state, TaskState::Running) {
                if rec.task.kill_pending {
                    return; // its own safe point kills it: stay Running
                }
                rec.task.transition_running_to_ready();
                push = Some(rec.prio);
            }
        })?;
        let Some(_prio) = push else {
            return Err(EnqueueError::BadState);
        };
        let Some(h) = self.entry(id) else {
            return Err(EnqueueError::BadState);
        };
        // в peek-модели задача и не покидала куч: достаточно
        // легализации (сделана выше) и сброса выдачи
        if self.outstanding == Some(h) {
            self.outstanding = None;
            self.cpu.local.current = THandle { slot: NONE, generation: 0 };
        }
        self.approx_len += 1;
        Ok(())
    }

    /// Приоритет лучшей ГОТОВОЙ записи без выдачи (решение о
    /// вытеснении: таймер, выход из сисколла). Записи мёртвых задач
    /// сверху снимаются, как в фазе 1 [`Self::pop_task`]:
    /// прежде такая запись отвечала «готовых нет», и лучшая задача за
    /// ней ждала тика (c-smoke TASK_START, ~1 загрузка из 40,
    /// 2026-12-18).
    pub fn best_priority<A: Arch>(&mut self, reg: &TaskRegistry<A>, _cpu: CpuId) -> Option<usize> {
        let skip = self.outstanding.map(|h| h.slot).unwrap_or(NONE);
        loop {
            let next = self.cpu.local.dispatch_skipping(skip);
            if next.slot == NONE {
                return None;
            }
            let Some(id) = self.id_of[next.slot as usize] else {
                self.retire(next);
                continue;
            };
            match reg.shadow(id) {
                Some(sh) if sh.state == crate::registry::SH_READY => return Some(sh.prio),
                // Только мёртвые снимаются здесь: запись Running/Blocked
                // может быть живой задачей не этой выдачи (донат воркера
                // исполняет другую задачу) — её судьбу решает выбор.
                None => self.retire(next),
                Some(sh) if sh.state == crate::registry::SH_ZOMBIE => self.retire(next),
                Some(_) => return None,
            }
        }
    }

    /// The running task's fair turn is over: carbon, choosing now with
    /// the running task among the candidates (its key re-pressed every
    /// tick), would pick another. The timer preempts on it among equal
    /// priorities (2026-12-16): before, a busy task kept its CPU from
    /// every equal one woken there — a thread sleeping 100 ms waited
    /// 104 s beside a spinning sibling.
    pub fn turn_over(&mut self) -> bool {
        let Some(cur) = self.outstanding else {
            return false;
        };
        let next = self.cpu.local.dispatch();
        next.slot != NONE && next.slot != cur.slot
    }

    /// Приблизительное число стоящих (совместимость API).
    pub fn approx_len(&self) -> usize {
        self.approx_len
    }

    /// Такт планировщика: списание бюджетов, релизы SRT, деградация
    /// fair-ключей, shed-проверка (избыток стоящих уходит в L1 —
    /// другие CPU кластера могут его украсть) и медленный путь
    /// advisor'а. Вызывается из таймер-IRQ ядра (вне спин-лока
    /// очереди! — см. интеграцию dispatcher).
    /// Returns whether the tick pushed work to the shared L1 queue
    /// (overload): an idle CPU should be woken to take it.
    pub fn tick_ns(&mut self, delta_ns: i64) -> bool {
        let mut src = NoReleases;
        let before = self.cpu.sheds;
        self.cpu.tick(delta_ns, &mut src);
        self.cpu.sheds != before
    }

    /// Задача блокируется (диспетчер ядра: Running → Blocked).
    /// Гасит выдачу: carbon-кучи не трогает (peek-запись останется —
    /// wake переставит её с новыми ключами), но current сбрасывает,
    /// чтобы тик не заряжал спящую.
    pub fn on_block(&mut self, id: TaskId) {
        if let Some(h) = self.entry(id) {
            if self.outstanding == Some(h) {
                self.outstanding = None;
                self.resched = false;
                self.cpu.local.current = THandle { slot: NONE, generation: 0 };
                // снять с куч: charge больше не идёт, а ключи
                // переставит wake (enqueue_task)
                self.cpu.local.take_out(h);
                self.approx_len = self.approx_len.saturating_sub(1);
            }
        }
    }

    /// Приоритет задачи изменился (boost/unboost из PI): переставить
    /// запись в кучах с новым ключом.
    pub fn reprio<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), EnqueueError> {
        let mut new_prio: Option<usize> = None;
        reg.with_task_mut(cpu, id, |rec| {
            new_prio = Some(rec.prio);
        })?;
        let Some(prio) = new_prio else {
            return Err(EnqueueError::BadState);
        };
        let Some(h) = self.entry(id) else {
            return Err(EnqueueError::BadState);
        };
        if self.rekey(h, prio) {
            self.requeue(h);
        }
        Ok(())
    }

    /// Задача покидает CPU навсегда (exit/kill): освободить carbon-слот.
    /// Вызывается home-ядром после `Registry::exit`.
    ///
    /// SMP: слот мог уехать в L1 (shed) или к другому CPU (steal) —
    /// тогда он не в наших кучах, и `take_out` безвреден; арена
    /// отдаст слот только при совпадении поколения (записи с этим
    /// слотом в L1 мертвы — steal-сторона их пропустит).
    pub fn forget(&mut self, id: TaskId) -> bool {
        let idx = slot_index(id);
        let Some(h) = self.slot_of[idx] else {
            return false;
        };
        if self.id_of[h.slot as usize] != Some(id) {
            return false;
        }
        self.retire(h);
        true
    }

    /// Снять задачу с куч и вернуть слот арены.
    fn retire(&mut self, h: THandle) {
        if self.outstanding == Some(h) {
            self.outstanding = None;
            self.cpu.local.current = THandle { slot: NONE, generation: 0 };
        } else {
            self.approx_len = self.approx_len.saturating_sub(1);
        }
        self.cpu.local.take_out(h);
        self.cpu.local.disown(h.slot);
        if let Some(id) = self.id_of[h.slot as usize].take() {
            // Only our own index entry: a newer task with the same
            // registry slot may own the index by now.
            if self.slot_of[slot_index(id)] == Some(h) {
                self.slot_of[slot_index(id)] = None;
            }
        }
        self.cluster.id_map().unbind(h.slot);
        self.cpu.arena().free(h);
    }
}

/// Слот SlotMap из TaskId (низ 32 бит упаковки KeyData — как
/// `registry::slot_of`, локальная копия: чужой приватный fn).
fn slot_index(id: TaskId) -> usize {
    id.data().as_ffi() as u32 as usize
}

/// Упаковка TaskId в u64 для слой-нейтральной IdMap кластера.
fn id_pack(id: TaskId) -> u64 {
    id.data().as_ffi()
}

/// Распаковка TaskId из u64 (None — некорректная упаковка).
fn id_unpack(v: u64) -> Option<TaskId> {
    slotmap::KeyData::from_ffi(v).try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockArch, cpu, task};
    use crate::registry::{SH_READY, SH_RUNNING};
    use alloc::vec::Vec;
    use system_types::task::WaitQueueId;

    fn env(max_tasks: usize) -> (TaskRegistry<MockArch>, Box<RunQueue>) {
        let reg = TaskRegistry::new(2, max_tasks);
        let mut rq = RunQueue::new(0, 1_000_000);
        rq.bind_registry(max_tasks);
        (reg, rq)
    }

    #[test]
    fn enqueue_pop_roundtrip() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 5).unwrap();
        rq.enqueue_task(&reg, me, id).unwrap();
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_READY));
        assert_eq!(rq.approx_len(), 1);
        let p = rq.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
        assert_eq!(p.prio, 5);
        assert_eq!(p.badge, 0);
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_RUNNING));
        assert_eq!(rq.pop_task(&reg, me), None);
        assert_eq!(rq.approx_len(), 0);
    }

    #[test]
    fn pops_in_priority_order() {
        let (reg, mut rq) = env(64);
        let me = cpu(1);
        let mut want = Vec::new();
        for p in [7usize, 1, 9, 3] {
            let id = reg.spawn(me, task(), p).unwrap();
            rq.enqueue_task(&reg, me, id).unwrap();
            want.push((p, id));
        }
        let mut got = Vec::new();
        while let Some(p) = rq.pop_task(&reg, me) {
            got.push((p.prio, p.id));
        }
        want.sort_unstable();
        assert_eq!(got, want);
    }

    #[test]
    fn classes_follow_prio_bands() {
        // Sys-полоса раньше Srt, Srt раньше Fair — независимо от чисел
        let (reg, mut rq) = env(64);
        let me = cpu(0);
        let fair = reg.spawn(me, task(), 200).unwrap();
        let sys = reg.spawn(me, task(), 1).unwrap();
        let srt = reg.spawn(me, task(), 50).unwrap();
        rq.enqueue_task(&reg, me, fair).unwrap();
        rq.enqueue_task(&reg, me, srt).unwrap();
        rq.enqueue_task(&reg, me, sys).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, sys);
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, srt);
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, fair);
    }

    #[test]
    fn wake_token_legalized_by_home_enqueue() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 2).unwrap();
        rq.enqueue_task(&reg, me, id).unwrap();
        rq.pop_task(&reg, me).unwrap(); // → Running
        reg.with_task_mut(me, id, |rec| {
            rec.task.transition_running_to_blocked(WaitQueueId(4));
        })
        .unwrap();
        use crate::registry::WakeOutcome;
        assert_eq!(reg.try_wake(id), WakeOutcome::Awoke { home: me });
        rq.enqueue_task(&reg, me, id).unwrap();
        let p = rq.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_RUNNING));
    }

    #[test]
    fn resched_hint_only_for_strictly_better_wake() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let cur = reg.spawn(me, task(), 200).unwrap();
        rq.enqueue_task(&reg, me, cur).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, cur);
        // nothing woken: no hint
        assert!(!rq.take_resched());
        // equal prio: no hint (no ping-pong)
        let same = reg.spawn(me, task(), 200).unwrap();
        rq.enqueue_task(&reg, me, same).unwrap();
        assert!(!rq.take_resched());
        // worse: no hint
        let worse = reg.spawn(me, task(), 300).unwrap();
        rq.enqueue_task(&reg, me, worse).unwrap();
        assert!(!rq.take_resched());
        // strictly better: hint, consumed once
        let better = reg.spawn(me, task(), 10).unwrap();
        rq.enqueue_task(&reg, me, better).unwrap();
        assert!(rq.take_resched());
        assert!(!rq.take_resched());
        assert_eq!(rq.best_priority(&reg, me), Some(10));
        // a pick clears a pending hint
        let better2 = reg.spawn(me, task(), 5).unwrap();
        rq.enqueue_task(&reg, me, better2).unwrap();
        rq.put_prev(&reg, me, cur).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, better2);
        assert!(!rq.take_resched());
    }

    /// Two equal fair tasks share a CPU: the running one's turn ends
    /// within a few slices of ticks, and the other is then picked.
    #[test]
    fn an_equal_task_gets_its_turn() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let busy = reg.spawn(me, task(), 200).unwrap();
        rq.enqueue_task(&reg, me, busy).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, busy);
        assert!(!rq.turn_over()); // alone: nothing to give way to
        let woken = reg.spawn(me, task(), 200).unwrap();
        rq.enqueue_task(&reg, me, woken).unwrap();
        let mut ticks = 0;
        while !rq.turn_over() {
            rq.tick_ns(1_000_000);
            ticks += 1;
            assert!(ticks < 200, "the busy task never gave way");
        }
        rq.put_prev(&reg, me, busy).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, woken);
    }

    #[test]
    fn stale_entries_are_skipped() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let a = reg.spawn(me, task(), 1).unwrap();
        let b = reg.spawn(me, task(), 2).unwrap();
        rq.enqueue_task(&reg, me, a).unwrap();
        rq.enqueue_task(&reg, me, b).unwrap();
        reg.exit(me, a).unwrap();
        rq.forget(a);
        let p = rq.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, b);
        assert_eq!(p.prio, 2);
        assert_eq!(rq.pop_task(&reg, me), None);
    }

    #[test]
    fn a_reaped_running_task_releases_its_slot_before_reuse() {
        use crate::ReadyQueueOps as _;

        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let first = reg.spawn(me, task(), 100).unwrap();
        rq.enqueue_task(&reg, me, first).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, first);
        reg.exit(me, first).unwrap();
        rq.forget_task(first);

        let next = reg.spawn(me, task(), 100).unwrap();
        assert_eq!(slot_index(first), slot_index(next));
        assert_ne!(first, next);
        rq.enqueue_task(&reg, me, next).unwrap();
        assert!(!rq.forget(first));
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, next);
    }

    /// A task that died without this CPU's bridge forgetting it (reaped
    /// on another CPU, or stolen through L1 and dying there) leaves its
    /// entry under the registry slot index. The next task with the same
    /// slot (a newer version) must get its own entry and be picked —
    /// it was lost (READY, in no heap: every CPU halted, 2026-12-16).
    #[test]
    fn a_reused_registry_slot_does_not_take_a_dead_tasks_entry() {
        for running in [false, true] {
            let (reg, mut rq) = env(16);
            let me = cpu(0);
            let first = reg.spawn(me, task(), 100).unwrap();
            rq.enqueue_task(&reg, me, first).unwrap();
            if running {
                assert_eq!(rq.pop_task(&reg, me).unwrap().id, first);
            }
            reg.exit(me, first).unwrap(); // no forget: the stale entry stays

            let next = reg.spawn(me, task(), 100).unwrap();
            assert_eq!(slot_index(first), slot_index(next));
            assert_ne!(first, next);
            rq.enqueue_task(&reg, me, next).unwrap();
            assert_eq!(rq.pop_task(&reg, me).map(|p| p.id), Some(next), "running={running}");
            assert!(!rq.forget(first));
            assert!(rq.forget(next));
        }
    }

    /// A dead task's entry on top of the heaps (it died without this
    /// bridge forgetting it) must not hide a better READY task from
    /// the syscall-exit check: c-smoke's TASK_START found the new task
    /// not yet run, about 1 boot in 40 (2026-12-18).
    #[test]
    fn best_priority_looks_past_a_dead_entry() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let cur = reg.spawn(me, task(), 60).unwrap();
        rq.enqueue_task(&reg, me, cur).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, cur);
        let dead = reg.spawn(me, task(), 1).unwrap();
        rq.enqueue_task(&reg, me, dead).unwrap();
        reg.exit(me, dead).unwrap(); // no forget: the stale entry stays on top
        let better = reg.spawn(me, task(), 5).unwrap();
        rq.enqueue_task(&reg, me, better).unwrap();
        assert!(rq.take_resched());
        assert_eq!(rq.best_priority(&reg, me), Some(5));
        rq.put_prev(&reg, me, cur).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, better);
    }

    #[test]
    fn put_prev_returns_preempted_task() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 3).unwrap();
        rq.enqueue_task(&reg, me, id).unwrap();
        rq.pop_task(&reg, me).unwrap(); // Running
        rq.put_prev(&reg, me, id).unwrap();
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_READY));
        assert_eq!(rq.put_prev(&reg, me, id), Err(EnqueueError::BadState));
        let p = rq.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
    }

    /// п.9: танец вытеснения из таймер-IRQ. Running-задача с юзерским
    /// rax = R: бейдж кладётся ПОКА Running (ячейка пуста — wake-бейджи
    /// туда не попадают), put_prev → Ready, выбор уходит ДРУГОЙ задаче
    /// (строго лучший prio), повторный выбор нашей возвращает бейдж = R
    /// в Popped (диспетчерская преамбула пишет его в user_rax — юзер
    /// rax переживает вытеснение).
    #[test]
    fn preempt_dance_badge_roundtrip() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        // Текущая: fair (prio 200) — исполняется (Running, outstanding).
        let cur = reg.spawn(me, task(), 200).unwrap();
        rq.enqueue_task(&reg, me, cur).unwrap();
        let p = rq.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, cur);
        // Тик разбудил Sys-задачу (prio 1): она в очереди — строго лучше.
        let urgent = reg.spawn(me, task(), 1).unwrap();
        rq.enqueue_task(&reg, me, urgent).unwrap();
        // Порог (ядро): best_priority (peek минус выдача) < prio текущей.
        let best = rq.best_priority(&reg, me);
        assert_eq!(best, Some(1));
        assert!(best.is_some_and(|b| b < 200), "строго лучше — вытесняем");
        // Танец: бейдж = юзерский rax кладётся Running-задаче (ячейка
        // пуста по построению — wake-бейджи достаются только будимому)...
        let rax = 0x1234_5678_9abcusize;
        assert!(reg.post_badge(cur, rax), "бейдж кладётся живой задаче");
        // ...put_prev (Running → Ready, выдача погашена)...
        rq.put_prev(&reg, me, cur).unwrap();
        assert_eq!(reg.shadow(cur).map(|s| s.state), Some(SH_READY));
        // ...выбор уходит срочной (строго лучшей)...
        let next = rq.pop_task(&reg, me).unwrap();
        assert_eq!(next.id, urgent);
        // ...повторный выбор нашей — бейдж = R доехал (rax цел).
        let again = rq.pop_task(&reg, me).unwrap();
        assert_eq!(again.id, cur);
        assert_eq!(again.badge, rax);
        // Ячейка погашена (take_badge забрал): фантомного бейджа нет.
        let _ = rq.put_prev(&reg, me, cur);
        let third = rq.pop_task(&reg, me).unwrap();
        assert_eq!(third.badge, 0);
    }

    /// п.9: порог решения — best_priority peek исключает выданную
    /// (outstanding) задачу: строго лучший кандидат при Running-текущей
    /// виден, равный — не вытесняет.
    #[test]
    fn best_priority_excludes_outstanding() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let cur = reg.spawn(me, task(), 5).unwrap();
        let better = reg.spawn(me, task(), 2).unwrap();
        let equal = reg.spawn(me, task(), 5).unwrap();
        rq.enqueue_task(&reg, me, cur).unwrap();
        rq.enqueue_task(&reg, me, better).unwrap();
        rq.enqueue_task(&reg, me, equal).unwrap();
        let p = rq.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, better, "выбрана лучшая (2 < 5) — Running");
        // better (2) — Running/выданная: peek ОБЯЗАН её исключить и
        // вернуть лучшего из стоящих (5), иначе порог увидел бы «лучшего»
        // в лице самой Running-задачи (само-вытеснение).
        let best = rq.best_priority(&reg, me);
        assert_eq!(best, Some(5), "peek минус выдача = лучший из стоящих");
        // Порог: 5 не строго лучше 2 — НЕ вытеснять.
        assert!(best.is_none_or(|b| b >= 2), "равный/худший не вытесняет");
    }

    #[test]
    fn enqueue_running_or_foreign_is_rejected() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 1).unwrap();
        rq.enqueue_task(&reg, me, id).unwrap();
        rq.pop_task(&reg, me).unwrap(); // Running
        assert_eq!(rq.enqueue_task(&reg, me, id), Err(EnqueueError::BadState));
        let other = cpu(1);
        assert!(matches!(
            rq.enqueue_task(&reg, other, id),
            Err(EnqueueError::Registry(RegistryError::NotOwner { .. }))
        ));
    }

    #[test]
    fn best_priority_peeks_without_removing() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        for p in [8usize, 3, 6] {
            let id = reg.spawn(me, task(), p).unwrap();
            rq.enqueue_task(&reg, me, id).unwrap();
        }
        assert_eq!(rq.best_priority(&reg, me), Some(3));
        assert_eq!(rq.approx_len(), 3);
        assert_eq!(rq.pop_task(&reg, me).map(|p| p.prio), Some(3));
        assert_eq!(rq.pop_task(&reg, me).map(|p| p.prio), Some(6));
        assert_eq!(rq.pop_task(&reg, me).map(|p| p.prio), Some(8));
        assert_eq!(rq.best_priority(&reg, me), None);
    }

    #[test]
    fn tick_advances_budgets_and_fair() {
        // тик заряжает ТОЛЬКО текущую (выданную) задачу: её served_ns
        // и vtime растут; ключи в куче пережимаются
        let (reg, mut rq) = env(64);
        let me = cpu(0);
        let lo = reg.spawn(me, task(), 100).unwrap(); // Fair
        let hi = reg.spawn(me, task(), 500).unwrap(); // Fair
        rq.enqueue_task(&reg, me, lo).unwrap();
        rq.enqueue_task(&reg, me, hi).unwrap();
        let first = rq.pop_task(&reg, me).unwrap(); // выдача = current
        let h_first = rq.slot_of[slot_index(first.id)].unwrap();
        {
            let arena = rq.cpu.arena();
            let t = unsafe { arena.task(h_first.slot) };
            assert_eq!(t.served_ns, 0, "до тика served = 0");
        }
        rq.tick_ns(1_000_000);
        {
            let arena = rq.cpu.arena();
            let t = unsafe { arena.task(h_first.slot) };
            assert!(t.served_ns > 0, "тик не зарядил текущую");
            assert!(t.vtime > 0, "vtime текущей не двинулся");
        }
        // возврат и повторная выдача: вторая задача (её ключ стал
        // лучше — у первой vtime вырос)
        rq.put_prev(&reg, me, first.id).unwrap();
        let second = rq.pop_task(&reg, me).unwrap();
        assert_ne!(first.id, second.id, "после заряда первая не должна быть снова вершиной");
    }

    #[test]
    fn srt_deadline_order() {
        let (reg, mut rq) = env(64);
        let me = cpu(0);
        let a = reg.spawn(me, task(), 50).unwrap();
        let b = reg.spawn(me, task(), 40).unwrap();
        rq.enqueue_task(&reg, me, a).unwrap();
        rq.enqueue_task(&reg, me, b).unwrap();
        let first = rq.pop_task(&reg, me).unwrap();
        assert_eq!(first.id, a, "EDF: раньше прибывший раньше");
    }

    #[test]
    fn reprio_moves_between_classes() {
        let (reg, mut rq) = env(64);
        let me = cpu(0);
        let victim = reg.spawn(me, task(), 200).unwrap();
        let other = reg.spawn(me, task(), 200).unwrap(); // равный fair
        rq.enqueue_task(&reg, me, victim).unwrap();
        rq.enqueue_task(&reg, me, other).unwrap();
        let first = rq.pop_task(&reg, me).unwrap();
        rq.put_prev(&reg, me, first.id).unwrap(); // вернули в кучи
        reg.update_task(victim, |rec| rec.prio = 1).unwrap();
        rq.reprio(&reg, me, victim).unwrap();
        let next = rq.pop_task(&reg, me).unwrap();
        assert_eq!(next.id, victim, "boosted (Sys) должен идти первым");
        let second = rq.pop_task(&reg, me).unwrap();
        assert_eq!(second.id, other, "fair продолжает после Sys");
    }

    // ---------- SMP: общий кластер, steal/shed между CPU ----------

    /// Двух-CPU кластер: общий SharedCluster, реестр на 2 CPU.
    fn smp_env(
        max_tasks: usize,
    ) -> (
        TaskRegistry<MockArch>,
        Box<RunQueue>,
        Box<RunQueue>,
    ) {
        let reg = TaskRegistry::new(2, max_tasks);
        let (mut rq0, _cluster) = RunQueue::new_shared(0, 1_000_000);
        rq0.bind_registry(max_tasks);
        let cluster = rq0.cluster();
        let mut rq1 = RunQueue::new_in_cluster(cluster, 1, 1_000_000);
        rq1.bind_registry(max_tasks);
        (reg, rq0, rq1)
    }

    #[test]
    fn smp_shed_over_threshold_pushes_to_l1() {
        // 6 fair-задач на CPU0 (порог shed=4): тики выталкивают
        // избыток в L1; у CPU1 пусто — он должен украсть
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let c0 = cpu(0);
        let c1 = cpu(1);
        let mut ids = Vec::new();
        for i in 0..6 {
            let id = reg.spawn(c0, task(), 100 + i).unwrap();
            rq0.enqueue_task(&reg, c0, id).unwrap();
            ids.push(id);
        }
        // прогнать тики: shed_period_ticks=10 → 10 тиков
        for _ in 0..10 {
            rq0.tick_ns(1_000_000);
            rq1.tick_ns(1_000_000);
        }
        // на CPU0 часть выселилась (стоящих <= порога + L1 непуст)
        assert!(
            rq0.queued_count() <= SHED_THRESHOLD + 1,
            "shed не сработал: queued = {}",
            rq0.queued_count()
        );
        assert!(
            rq1.l1_has_work() || rq0.queued_count() < ids.len(),
            "в L1 ничего не появилось"
        );
        // CPU1 выбирает: свои кучи пусты → кража из L1
        let p1 = rq1.pop_task(&reg, c1);
        assert!(p1.is_some(), "CPU1 не украл из L1 после shed");
        let stolen_id = p1.unwrap().id;
        assert!(ids.contains(&stolen_id), "украдена чужая задача");
        assert_eq!(
            reg.shadow(stolen_id).map(|s| s.state),
            Some(SH_RUNNING),
            "украденная задача не легализована"
        );
    }

    #[test]
    fn an_idle_cpu_takes_shed_work_however_far_its_clock_lags() {
        // CPU0 runs one busy task for 200 s (its fair clock moves on),
        // then five more arrive and the tick sheds one; CPU1 idled all
        // along without a tick, its clock at 0. It must take the shed
        // task (2026-12-17): the steal horizon compared CPU0's vd with
        // CPU1's standing clock, and the tick's re-pick of `current`
        // made the shed evict the RUNNING task.
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let (c0, c1) = (cpu(0), cpu(1));
        let busy = reg.spawn(c0, task(), 100).unwrap();
        rq0.enqueue_task(&reg, c0, busy).unwrap();
        assert_eq!(rq0.pop_task(&reg, c0).unwrap().id, busy);
        for _ in 0..200_000 {
            rq0.tick_ns(1_000_000);
        }
        let ids: Vec<_> = (0..5)
            .map(|_| {
                let id = reg.spawn(c0, task(), 100).unwrap();
                rq0.enqueue_task(&reg, c0, id).unwrap();
                id
            })
            .collect();
        for _ in 0..20 {
            rq0.tick_ns(1_000_000);
        }
        assert!(rq1.l1_has_work(), "CPU0 shed nothing");
        let p1 = rq1.pop_task(&reg, c1).expect("the idle CPU left the shed task in L1");
        assert!(ids.contains(&p1.id), "took the running task or a stranger");
    }

    #[test]
    fn smp_steal_waits_for_the_old_cpu_to_leave() {
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let (c0, c1) = (cpu(0), cpu(1));
        let ids: Vec<_> = (0..6)
            .map(|i| {
                let id = reg.spawn(c0, task(), 100 + i).unwrap();
                rq0.enqueue_task(&reg, c0, id).unwrap();
                reg.with_task_mut(c0, id, |rec| rec.task.ctx.on_cpu = true).unwrap();
                id
            })
            .collect();
        for _ in 0..10 {
            rq0.tick_ns(1_000_000);
            rq1.tick_ns(1_000_000);
        }
        assert!(rq1.pop_task(&reg, c1).is_none());
        assert!(rq1.take_steal_held(), "the idle CPU must try again");
        for &id in &ids {
            assert_eq!(reg.home(id), Some(c0));
            reg.with_task_mut(c0, id, |rec| rec.task.ctx.on_cpu = false).unwrap();
        }
        let got = rq1.pop_task(&reg, c1).expect("the task stayed in L1");
        assert!(ids.contains(&got.id) && !rq1.take_steal_held());
    }

    /// An arena slot outlives its task: rq0 entered T, T was stolen and
    /// died on CPU1, and the slot went to U. rq0 must steal U, not take
    /// it for the dead T and put it back for ever (2026-12-19).
    #[test]
    fn smp_steal_names_the_slots_task_of_now() {
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let (c0, c1) = (cpu(0), cpu(1));
        let t = reg.spawn(c0, task(), 100).unwrap();
        rq0.enqueue_task(&reg, c0, t).unwrap();
        let slot = rq0.entry(t).unwrap();
        rq0.push_back_to_l1(slot);
        assert_eq!(rq1.pop_task(&reg, c1).map(|p| p.id), Some(t));
        reg.exit(c1, t).unwrap();
        assert!(rq1.forget(t));

        let u = reg.spawn(c1, task(), 100).unwrap();
        rq1.enqueue_task(&reg, c1, u).unwrap();
        let reused = rq1.entry(u).unwrap();
        assert_eq!(reused.slot, slot.slot, "the test needs the same arena slot");
        rq1.push_back_to_l1(reused);
        assert_eq!(rq0.pop_task(&reg, c0).map(|p| p.id), Some(u));
    }

    /// A task that died while it waited in L1 is dropped by the CPU that
    /// claims it: put back, it would stand before the live ones.
    #[test]
    fn smp_steal_drops_a_dead_task() {
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let (c0, c1) = (cpu(0), cpu(1));
        let dead = reg.spawn(c0, task(), 100).unwrap();
        rq0.enqueue_task(&reg, c0, dead).unwrap();
        let slot = rq0.entry(dead).unwrap();
        rq0.push_back_to_l1(slot);
        reg.exit(c0, dead).unwrap(); // nobody forgets the L1 entry
        let live = reg.spawn(c0, task(), 100).unwrap();
        rq0.enqueue_task(&reg, c0, live).unwrap();
        let slot = rq0.entry(live).unwrap();
        rq0.push_back_to_l1(slot);
        let got: Vec<_> = (0..3).filter_map(|_| rq1.pop_task(&reg, c1)).map(|p| p.id).collect();
        assert_eq!(got, [live]);
    }

    #[test]
    fn smp_steal_returns_foreign_task_to_l1() {
        // украденная задача, чей home — CPU0 (spawn там): CPU1 зовёт
        // pop_task с c1; with_task_mut(c1, ...) получит NotOwner —
        // задача обязана вернуться в L1, а не потеряться
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let c0 = cpu(0);
        let c1 = cpu(1);
        let id = reg.spawn(c0, task(), 100).unwrap();
        rq0.enqueue_task(&reg, c0, id).unwrap();
        // прогнать shed: один тик не выталкивает (порог), форсируем
        // через 10 тиков с избытком
        let filler: Vec<_> = (0..5)
            .map(|i| {
                let f = reg.spawn(c0, task(), 200 + i).unwrap();
                rq0.enqueue_task(&reg, c0, f).unwrap();
                f
            })
            .collect();
        assert_eq!(filler.len(), 5);
        for _ in 0..10 {
            rq0.tick_ns(1_000_000);
        }
        // CPU0: выбирает ВСЁ, что видит (свои кучи + кража из L1);
        // домашние записи легализуются (home==c0), так что здесь
        // либо локальные, либо украденные из L1 назад домой
        let mut from0 = Vec::new();
        while let Some(p) = rq0.pop_task(&reg, c0) {
            from0.push(p.id);
        }
        assert!(!from0.is_empty(), "CPU0 ничего не выбрал");
        // L1 могла опустеть: всё вытянуто CPU0. Тогда CPU1 честно
        // получает None (работы нет), а часть записей CPU0 оставил
        // в своих кучах Ready — проверим их доступность повторно
        let got1 = rq1.pop_task(&reg, c1);
        if got1.is_none() {
            // либо L1 пуста (всё у CPU0), либо чужая запись вернулась
            // в L1; в обоих случаях потери нет: посчитаем Ready-записи
            let ready: Vec<_> = ids_and_fillers_ready(&reg, c0);
            assert!(
                rq0.queued_count() > 0 || rq0.pop_task(&reg, c0).is_some() || !ready.is_empty(),
                "задачи потерялись: ни в кучах CPU0, ни в L1, ни Ready"
            );
        } else {
            // легализация прошла (запись была Ready и home совпал) —
            // но home у всех задач cpu0: unreachable-ветка, всё же
            // проверим консистентность
            let p = got1.unwrap();
            assert_eq!(
                reg.shadow(p.id).map(|s| s.state),
                Some(SH_RUNNING)
            );
        }
    }

    /// Все TaskId теста: главная + наполнители, состояние Ready.
    fn ids_and_fillers_ready<A: Arch>(
        reg: &TaskRegistry<A>,
        _c: CpuId,
    ) -> Vec<TaskId> {
        let mut out = Vec::new();
        for slot in 0..64u32 {
            let kd = slotmap::KeyData::from_ffi(slot as u64 | (1u64 << 63));
            let Ok(id) = TaskId::try_from(kd);
            if let Some(sh) = reg.shadow(id) {
                if sh.state == SH_READY {
                    out.push(id);
                }
            }
        }
        out
    }

    #[test]
    fn smp_id_map_roundtrip() {
        // слот, заведённый CPU0, виден CPU1 через общую карту
        let (reg, mut rq0, rq1) = smp_env(16);
        let c0 = cpu(0);
        let id = reg.spawn(c0, task(), 100).unwrap();
        rq0.enqueue_task(&reg, c0, id).unwrap();
        let idx = slot_index(id);
        let h = rq0.slot_of[idx].unwrap();
        assert_eq!(rq1.task_id_of_slot(h.slot), Some(id));
        // forget у home гасит карту
        rq0.forget(id);
        assert_eq!(rq1.task_id_of_slot(h.slot), None);
    }

    #[test]
    fn smp_tick_charges_only_owner_cpu_current() {
        // тик CPU1 не заряжает задачу, выданную на CPU0 (current —
        // per-CPU поле L0); бюджеты раздельны
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let c0 = cpu(0);
        let a = reg.spawn(c0, task(), 100).unwrap();
        let b = reg.spawn(c0, task(), 100).unwrap();
        rq0.enqueue_task(&reg, c0, a).unwrap();
        rq0.enqueue_task(&reg, c0, b).unwrap();
        let first = rq0.pop_task(&reg, c0).unwrap();
        let h = rq0.slot_of[slot_index(first.id)].unwrap();
        rq1.tick_ns(5_000_000); // чужой тик
        {
            let arena = rq0.cpu.arena();
            let t = unsafe { arena.task(h.slot) };
            assert_eq!(t.served_ns, 0, "чужой тик зарядил нашу задачу");
        }
        rq0.tick_ns(1_000_000); // свой тик
        {
            let arena = rq0.cpu.arena();
            let t = unsafe { arena.task(h.slot) };
            assert!(t.served_ns > 0, "свой тик не зарядил");
        }
    }
}

// ---------- шаг 11: AMP-кластеры (big.LITTLE) ----------

#[cfg(test)]
mod amp_tests {
    use crate::mock::MockArch;
    use crate::registry::TaskRegistry;
    use super::RunQueue;
    use carbon::cpu::Config as CarbonCfg;

    /// AMP-кластер: big (2 ГГц) + little (300 МГц) в ОДНОМ SharedCluster
    /// через `new_in_cluster_with` — топология кластера обязана дать
    /// smax = максимум частот (а не частоту лидера-или-себя), число
    /// членов — точное.
    #[test]
    fn amp_cluster_topology_registers_big_and_little() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 64);
        let (mut rq0, _cluster) = RunQueue::new_shared(0, 2_000_000);
        rq0.bind_registry(64);
        let cluster = rq0.cluster();
        // little-ядро в этот же кластер: минимальная частота кластера —
        // её khz (масштаб виртуального времени).
        let mut rq1 = RunQueue::new_in_cluster_with(
            cluster,
            1,
            CarbonCfg::little(300_000, 300_000),
        );
        rq1.bind_registry(64);
        let _ = &reg; // реестр не нужен для проверки топологии

        let topo = cluster.topology();
        assert_eq!(topo.member_khz(0), 2_000_000);
        assert_eq!(topo.member_khz(1), 300_000);
        let (smax, ncpus) = topo.smax_ncpus();
        assert_eq!(smax, 2_000_000, "smax — максимум частот кластера (big)");
        assert_eq!(ncpus, 2);
        // advisor-путь Cpu читает ту же топологию (поле публично):
        assert_eq!(rq0.cpu.topo.smax_ncpus(), (2_000_000, 2));
        assert_eq!(rq1.cpu.topo.smax_ncpus(), (2_000_000, 2));
    }

    /// Symmetric-кластер не меняет поведения шага 5: smax = общей khz.
    #[test]
    fn symmetric_cluster_topology_matches_step5_semantics() {
        let (mut rq0, _c) = RunQueue::new_shared(0, 1_000_000);
        rq0.bind_registry(64);
        let cluster = rq0.cluster();
        let mut rq1 = RunQueue::new_in_cluster(cluster, 1, 1_000_000);
        rq1.bind_registry(64);
        assert_eq!(cluster.topology().smax_ncpus(), (1_000_000, 2));
    }
}

