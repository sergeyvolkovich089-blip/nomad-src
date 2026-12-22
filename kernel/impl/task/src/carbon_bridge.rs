//! carbon-мост: пер-CPU планировщик SUTURE под тем же контрактом, что
//! [`crate::ready_queue::ReadyQueue`] (drop-in по плану порта: реестр/
//! shadow/IPI не трогаем, порядок диспетчеризации отдаём carbon).
//!
//! ## Разделение ролей (как у ReadyQueue)
//!
//! * реестр — истина о СОСТОЯНИИ (Init/Ready/Running/Blocked/Zombie):
//!   `enqueue_task` легализует Init/Blocked → Ready, `pop_task` —
//!   Ready → Running, `put_prev` — Running → Ready;
//! * carbon — ПОРЯДОК: rt-куча (Sys/Srt, EDF) → ready-куча (fair,
//!   виртуальное время) → wait-куча.
//!
//! ## Одна политика (2026-12-22)
//!
//! Кому достаётся CPU, решает carbon — и когда выбирают следующую
//! задачу, и когда спрашивают, пора ли текущей уступить
//! ([`RunQueue::must_yield`], подсказка [`RunQueue::take_resched`]).
//! Раньше вытеснение сравнивало числа приоритета: занятая задача 100 не
//! пускала на свой CPU ни одну с числом больше, а веса и бюджеты carbon
//! на это не влияли.
//!
//! ## Время
//!
//! Часы ([`RunQueue::set_clock`]) у всех CPU одни, и отработанное
//! списывается при каждом переключении. Списание по тику платило тем,
//! кого он застал: задача, засыпавшая перед тиком, не платила ничего.
//!
//! ## Сон и переезд
//!
//! Слот арены есть только у стоящих задач. Кредит или долг, срок и
//! остаток бюджета уснувшей лежат в реестре ([`Carry`]) и возвращаются с
//! ней — на любой CPU.
//!
//! ## SMP
//!
//! Задача стоит в очереди ровно одного CPU (её home). Ждущую занятый CPU
//! отдаёт сам ([`RunQueue::spread`]): свободному — не позже следующего
//! тика, а если свободных нет — наименее загруженному. Передача идёт
//! через почтовый ящик пробуждений. Общая очередь L1 (klsm) мостом не
//! используется: из неё брали только CPU без своей работы, и при занятых
//! CPU задача оставалась в ней навсегда.
//!
//! ## Отображение приоритетов ядра → классы carbon
//!
//! `Prio` ядра: меньше — важнее, 0..=MAX_SHADOW_PRIO ([`params`]):
//!
//! | prio ядра | класс carbon | механика |
//! | --- | --- | --- |
//! | `0..=SYS_PRIO_MAX` | `Sys` | rt-куча, «дедлайн» = prio (меньше — раньше) |
//! | `SYS_PRIO_MAX+1 ..= SRT_PRIO_MAX` | `Srt` | rt-куча, EDF: период от 2 до 10 мс (важнее — короче), бюджет 30 % периода; сверх него — как fair с наибольшим весом |
//! | выше `SRT_PRIO_MAX` | `Fair` | вес 1024, каждые 16 ступеней вдвое меньше, не ниже 8 |
//!
//! Sys и Srt вместе получают не больше 80 % окна, пока ждёт fair
//! (`carbon::RT_LIMIT_NS`).
//!
//! ## Владение и гонки
//!
//! `RunQueue` — владелец одного CPU (как `ReadyQueue`: `&mut`-методы,
//! стоит за `ksync::Mutex`). Арена — `&'static`, общая: слоты раздают
//! все CPU, каждый трогает только свои.
//!
//! Гонка «wake против exit» гасится реестром (см. `enqueue_task`):
//! запись умерла — enqueue отклоняется, carbon-слот освобождается
//! лениво: `pop_task` проверяет живость записи и возвращает слот.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use slotmap::Key;

use carbon::arena::{Arena, THandle};
use carbon::cpu::{Config as CarbonCfg, Cpu, SharedCluster};
use carbon::local::Carry;
use carbon::units::ns_to_cyc;
use carbon::{Class, NONE, Tid};
use system_types::task::{ProcessId, TaskId, TaskState};
use system_types::traits::arch::Arch;
use system_types::traits::irq::CpuId;

use crate::registry::{RegistryError, SH_RUNNING, SH_ZOMBIE, TaskRegistry};

/// Приоритеты `0..=15` — системный класс carbon.
pub const SYS_PRIO_MAX: usize = 15;
/// `16..=95` — мягкий реальный масштаб (EDF с бюджетом).
pub const SRT_PRIO_MAX: usize = 95;
/// The period of the most and of the least important real-time task.
pub const SRT_PERIOD_MIN_NS: i64 = 2_000_000;
pub const SRT_PERIOD_MAX_NS: i64 = 10_000_000;
/// A fair task's request: how long it keeps the CPU among its equals.
pub const SLICE_NS: i64 = 3_000_000;
/// The weights of the most and of the least important fair task.
pub const WEIGHT_MAX: u32 = 1024;
pub const WEIGHT_MIN: u32 = 8;
/// So many steps of priority halve the weight.
const WEIGHT_HALF: u32 = 16;
/// Ёмкость арены carbon (слоты стоящих задач на ВСЕ CPU кластера).
pub const ARENA_SLOTS: usize = 512;
/// A task that has waited this long is worth moving to another CPU. One
/// just woken by the running task usually gets this CPU in a moment: the
/// waker is about to wait for its answer.
pub const MOVE_AFTER_NS: i64 = 500_000;
/// With no CPU idle, how often a CPU compares its load with the others'.
const BALANCE_TICKS: u32 = 16;

/// What a priority means to carbon.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Params {
    class: Class,
    weight: u32,
    period_ns: i64,
    budget_ns: i64,
}

fn params(prio: usize) -> Params {
    if prio <= SYS_PRIO_MAX {
        return Params { class: Class::Sys, weight: WEIGHT_MAX, period_ns: 0, budget_ns: 0 };
    }
    if prio <= SRT_PRIO_MAX {
        let step = (SRT_PERIOD_MAX_NS - SRT_PERIOD_MIN_NS) / (SRT_PRIO_MAX - SYS_PRIO_MAX - 1) as i64;
        let period_ns = SRT_PERIOD_MIN_NS + step * (prio - SYS_PRIO_MAX - 1) as i64;
        return Params {
            class: Class::Srt,
            weight: WEIGHT_MAX,
            period_ns,
            budget_ns: period_ns * 3 / 10,
        };
    }
    let steps = (WEIGHT_MAX / WEIGHT_MIN).ilog2() * WEIGHT_HALF;
    let down = ((prio - SRT_PRIO_MAX - 1) as u64).min(steps as u64) as u32;
    let top = WEIGHT_MAX >> (down / WEIGHT_HALF);
    let weight = top - top / 2 * (down % WEIGHT_HALF) / WEIGHT_HALF;
    Params { class: Class::Fair, weight, period_ns: 0, budget_ns: 0 }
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
    /// Приоритет записи на момент выбора (диагностика).
    pub prio: usize,
    pub badge: usize,
}

/// carbon-планировщик одного CPU: кучи SUTURE + слоты арены.
///
/// Таблица `slot_of` индексируется слотом SlotMap реестра (плотным до
/// `max_tasks`): TaskId → carbon-слот; `id_of` — обратная карта. Обе
/// называют только задачи, стоящие на этом CPU.
pub struct RunQueue {
    cpu: Cpu<'static, ARENA_SLOTS>,
    /// Общий кластер (арена).
    cluster: &'static SharedCluster<ARENA_SLOTS>,
    /// carbon-слот по слоту реестра (None — задача не стоит здесь).
    slot_of: Box<[Option<THandle>]>,
    /// реестровый TaskId по carbon-слоту.
    id_of: Box<[Option<TaskId>]>,
    /// Выданная задача (Running). В peek-модели carbon она остаётся в
    /// своей куче; мост помнит её здесь, `put_prev` или уход со стоянки
    /// возвращают.
    outstanding: Option<THandle>,
    /// Resched hint (2026-12-09): a wake on this queue readied a task
    /// that takes the CPU at once (`Local::preempts`). The syscall exit
    /// and the interrupt handlers read it ([`Self::take_resched`]) — it
    /// spares the common wake a look at the queue. Cleared by every pick.
    resched: bool,
    /// READY tasks the full arena had no slot for (at most `max_tasks`,
    /// allocated once). Every pick retries them first.
    overflow: VecDeque<TaskId>,
    /// The clock of all CPUs, ns. Without one (tests) time moves only
    /// with [`Self::tick_ns`].
    clock: Option<fn() -> i64>,
    /// Ticks since the load was last compared ([`BALANCE_TICKS`]).
    ticks: u32,
}

impl RunQueue {
    /// Планировщик CPU `cpu_id` с СОБСТВЕННОЙ ареной (single-CPU режим).
    /// Частота `khz` кГц.
    ///
    /// Для SMP используйте [`Self::new_shared`] + [`Self::new_in_cluster`].
    pub fn new(cpu_id: u8, khz: u32) -> Box<Self> {
        let cluster: &'static SharedCluster<ARENA_SLOTS> = Box::leak(SharedCluster::new());
        Self::new_in_cluster(cluster, cpu_id, khz)
    }

    /// Первый CPU нового кластера: создаёт общий кластер и свой
    /// планировщик. Остальные CPU кластера — [`Self::new_in_cluster`] от
    /// возвращённого кластера.
    pub fn new_shared(cpu_id: u8, khz: u32) -> (Box<Self>, &'static SharedCluster<ARENA_SLOTS>) {
        let cluster: &'static SharedCluster<ARENA_SLOTS> = Box::leak(SharedCluster::new());
        let rq = Self::new_in_cluster(cluster, cpu_id, khz);
        (rq, cluster)
    }

    /// Планировщик CPU `cpu_id` в существующем кластере.
    /// Symmetric-конфиг (см. [`Self::new_in_cluster_with`] для AMP).
    pub fn new_in_cluster(
        cluster: &'static SharedCluster<ARENA_SLOTS>,
        cpu_id: u8,
        khz: u32,
    ) -> Box<Self> {
        Self::new_in_cluster_with(cluster, cpu_id, CarbonCfg::symmetric(khz))
    }

    /// Планировщик CPU `cpu_id` в существующем кластере с ЗАДАННЫМ
    /// конфигом — точка входа AMP-кластеров (шаг 11): `CarbonCfg::big`/
    /// `CarbonCfg::little` с реальными частотами ядер. Cpu::new при этом
    /// регистрирует (cpu, khz) в топологии кластера.
    ///
    /// Контракт: члены ОДНОГО кластера обязаны строиться от ОДНОГО
    /// `SharedCluster` (арена и топология общие).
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
                outstanding: None,
                resched: false,
                overflow: VecDeque::new(),
                clock: None,
                ticks: 0,
            });
            let mut b = b.assume_init();
            // The kernel picks through its dispatcher (pop model): the
            // tick must not re-pick `current` under it.
            b.cpu.local.keep_current = true;
            b
        }
    }

    /// Общий кластер (арена) — для регистрации новых CPU.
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
        self.overflow = VecDeque::with_capacity(max_tasks);
    }

    /// Gives the queue its clock: nanoseconds, the same on every CPU.
    pub fn set_clock(&mut self, clock: fn() -> i64) {
        self.clock = Some(clock);
        self.cpu.local.now = clock();
    }

    /// Charges the running task up to this moment; the answer is the
    /// time by this queue's clock.
    pub fn sync(&mut self) -> i64 {
        if let Some(clock) = self.clock {
            self.cpu.local.advance_to(clock());
        }
        self.cpu.local.now
    }

    /// This bridge's entry of `id`: the one under its registry slot
    /// index, if it is `id`'s and not a dead earlier holder's.
    fn entry(&self, id: TaskId) -> Option<THandle> {
        let h = self.slot_of[slot_index(id)]?;
        (self.id_of[h.slot as usize] == Some(id)).then_some(h)
    }

    fn handle(&self, slot: Tid) -> THandle {
        THandle { slot, generation: self.cpu.arena().snapshot(slot).generation }
    }

    /// The state of the task behind an arena slot, `None` — no such task.
    fn state_of<A: Arch>(&self, reg: &TaskRegistry<A>, slot: Tid) -> Option<u32> {
        reg.shadow(self.id_of[slot as usize]?).map(|s| s.state)
    }

    /// Gives a READY task an arena slot and queues it.
    fn admit<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        id: TaskId,
        prio: usize,
    ) -> Result<THandle, EnqueueError> {
        let idx = slot_index(id);
        let (h, _) = self
            .cpu
            .arena()
            .alloc(self.cpu.cpu_id(), idx % ARENA_SLOTS)
            .map_err(|_| EnqueueError::ArenaFull)?;
        // The index is the registry slot without its version: an entry
        // already there belongs to a task that held the slot before and
        // died without this bridge forgetting it. The pick retires it.
        self.slot_of[idx] = Some(h);
        self.id_of[h.slot as usize] = Some(id);
        self.place(h, prio, reg.load_sched(id));
        Ok(h)
    }

    /// Queues the entry with the class, weight and budget of `prio`.
    fn place(&mut self, h: THandle, prio: usize, carry: Carry) {
        let p = params(prio);
        let budget = ns_to_cyc(p.budget_ns, self.cpu.local.khz);
        // SAFETY: an entry of this bridge, in no heap.
        let t = unsafe { self.cpu.arena().task(h.slot) };
        t.class = p.class;
        t.prio = prio.min(255) as u8;
        t.weight = p.weight;
        t.slice_ns = SLICE_NS;
        t.period_ns = p.period_ns;
        t.budget = budget;
        t.demoted = false;
        t.job_done = true;
        if p.class == Class::Sys {
            t.deadline = prio as i64;
        }
        let me = self.cpu.cpu_id();
        self.cpu.local.join(h, me, carry);
    }

    /// Moves a queued entry to the class and weight of a new `prio`.
    fn rekey(&mut self, h: THandle, prio: usize) {
        let p = params(prio);
        // SAFETY: an entry of this bridge.
        let t = unsafe { self.cpu.arena().task(h.slot) };
        let same = t.class == p.class
            && t.weight == p.weight
            && t.period_ns == p.period_ns
            && (p.class != Class::Sys || t.deadline == prio as i64);
        if same {
            return;
        }
        let came_at = t.came_at;
        let carry = self.cpu.local.leave(h);
        self.place(h, prio, carry);
        // SAFETY: as above.
        unsafe { self.cpu.arena().task(h.slot) }.came_at = came_at;
        if self.outstanding == Some(h) {
            self.cpu.local.current = h;
        }
    }

    /// Queues by their new priority the tasks that got one since the last
    /// look: `TASK_SET_PRIO` on another CPU and the priority inheritance
    /// write only the record.
    fn follow_prio<A: Arch>(&mut self, reg: &TaskRegistry<A>) {
        if !reg.take_new_prio(CpuId::new(self.cpu.cpu_id() as u32)) {
            return;
        }
        // From the end: a moved entry comes back as the last one.
        for i in (0..self.cpu.local.owned().len()).rev() {
            let slot = self.cpu.local.owned()[i];
            let task = self.id_of[slot as usize].and_then(|id| reg.shadow(id));
            if let Some(task) = task {
                self.rekey(self.handle(slot), task.prio);
            }
        }
    }

    /// Give arena slots to the tasks that found none.
    fn retry_overflow<A: Arch>(&mut self, reg: &TaskRegistry<A>) {
        while let Some(&id) = self.overflow.front() {
            let ready = reg.shadow(id).filter(|s| s.state == crate::registry::SH_READY);
            if let Some(sh) = ready
                && self.entry(id).is_none()
                && self.admit(reg, id, sh.prio).is_err()
            {
                return;
            }
            self.overflow.pop_front();
        }
    }

    /// The task issued last stopped running (blocked, faulted): its entry
    /// leaves the heaps and the arena — a sleeper may be killed on another
    /// CPU, which does not know this bridge, and the arena is smaller than
    /// the registry. What the scheduler owes it stays in the registry.
    fn settle_outstanding<A: Arch>(&mut self, reg: &TaskRegistry<A>) {
        let Some(h) = self.outstanding else { return };
        let state = self.state_of(reg, h.slot);
        if state == Some(SH_RUNNING) {
            return;
        }
        let id = self.id_of[h.slot as usize];
        let carry = self.cpu.local.sleep(h);
        self.free(h);
        if let (Some(id), Some(_)) = (id, state) {
            reg.save_sched(id, carry);
        }
    }

    /// Push с легализацией: Init/Blocked/Ready → Ready (реестр
    /// републикует тень), затем задача ставится в кучи carbon.
    /// Running/Zombie — [`EnqueueError::BadState`].
    ///
    /// Это точка, где wake-токен (`try_wake` → Awoke) становится
    /// настоящей записью планировщика.
    pub fn enqueue_task<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), EnqueueError> {
        let mut setup: Option<usize> = None;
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
            setup = Some(rec.prio);
        })?;
        let Some(prio) = setup else {
            return Err(EnqueueError::BadState);
        };
        self.sync();
        let h = match self.entry(id) {
            // It stopped and was woken before this CPU picked another task.
            Some(h) if self.outstanding == Some(h) => {
                self.outstanding = None;
                let carry = self.cpu.local.sleep(h);
                self.place(h, prio, carry);
                h
            }
            // Queued already (a second wake): only its priority may be new.
            Some(h) => {
                self.rekey(h, prio);
                h
            }
            None => match self.admit(reg, id, prio) {
                Ok(h) => h,
                // The record is READY already: refusing here would leave
                // the task in no queue, and no caller retries.
                Err(_) => {
                    if !self.overflow.contains(&id) {
                        self.overflow.push_back(id);
                    }
                    return Ok(());
                }
            },
        };
        self.resched |= self.cpu.local.preempts(h.slot);
        Ok(())
    }

    /// Take the resched hint (see the field): since the last pick a wake
    /// on this queue readied a task that should have the CPU now.
    pub fn take_resched(&mut self) -> bool {
        core::mem::take(&mut self.resched)
    }

    /// Выбрать следующую задачу: rt (EDF) → fair → wait. Запись
    /// переводится Ready → Running (реестр — истина), бейдж забирается.
    ///
    /// **Peek-модель carbon + pop-модель ядра**: выбранная задача
    /// ОСТАЁТСЯ в своей куче (её ключи пережимает тик), но реестр уже
    /// видит её Running. Мост запоминает выдачу в `outstanding`.
    /// Zombie/мёртвые записи снимаются с куч на месте.
    pub fn pop_task<A: Arch>(&mut self, reg: &TaskRegistry<A>, cpu: CpuId) -> Option<Popped> {
        self.sync();
        // A pick settles any pending resched hint.
        self.resched = false;
        self.settle_outstanding(reg);
        self.follow_prio(reg);
        self.retry_overflow(reg);
        let skip = self.outstanding.map_or(NONE, |h| h.slot);
        // Цикл ограничен: каждый круг либо выдаёт задачу, либо убирает
        // запись из кучи.
        loop {
            let cand = self.cpu.local.dispatch_skipping(skip);
            if cand.slot == NONE {
                self.cpu.local.current = cand;
                return None;
            }
            let Some((id, prio, proc)) = self.issue(reg, cpu, cand) else {
                self.retire(cand);
                continue;
            };
            self.cpu.local.start(cand);
            self.outstanding = Some(cand);
            return Some(Popped { id, proc, prio, badge: reg.take_badge(id) });
        }
    }

    /// Ready → Running under the owner's lock. `None` — the entry is
    /// stale: the task is dead, condemned (`kill_pending`: the kill queue
    /// takes the record) or not READY.
    fn issue<A: Arch>(
        &self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        h: THandle,
    ) -> Option<(TaskId, usize, ProcessId)> {
        let id = self.id_of[h.slot as usize]?;
        if reg.shadow(id)?.state != crate::registry::SH_READY {
            return None;
        }
        let mut out = None;
        reg.with_task_mut(cpu, id, |rec| {
            if matches!(rec.task.state, TaskState::Ready) && !rec.task.kill_pending {
                rec.task.transition_ready_to_running();
                out = Some((id, rec.prio, rec.task.owner));
            }
        })
        .ok()?;
        out
    }

    /// Число ждущих на этом CPU (без исполняющейся).
    pub fn approx_len(&self) -> usize {
        let out = usize::from(self.outstanding.is_some());
        self.cpu.local.queued_count().saturating_sub(out) + self.overflow.len()
    }

    /// Вернуть вытесненную: Running → Ready, место в кучах — по тому,
    /// что она получила.
    pub fn put_prev<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), EnqueueError> {
        self.step_down(reg, cpu, id, false)
    }

    /// The same for `TASK_YIELD`: the task gives up the rest of its turn.
    pub fn yield_prev<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), EnqueueError> {
        self.step_down(reg, cpu, id, true)
    }

    fn step_down<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        id: TaskId,
        yields: bool,
    ) -> Result<(), EnqueueError> {
        // The entry first: a task made READY without one is in no queue
        // and never runs again.
        if self.outstanding.is_none() || self.entry(id) != self.outstanding {
            return Err(EnqueueError::BadState);
        }
        let mut ready = false;
        reg.with_task_mut(cpu, id, |rec| {
            // A condemned one stays Running: its own safe point kills it.
            if matches!(rec.task.state, TaskState::Running) && !rec.task.kill_pending {
                rec.task.transition_running_to_ready();
                ready = true;
            }
        })?;
        if !ready {
            return Err(EnqueueError::BadState);
        }
        self.sync();
        if yields {
            self.cpu.local.yield_turn();
        }
        self.cpu.local.stop();
        self.outstanding = None;
        Ok(())
    }

    /// Whether the running task must give the CPU away: the question of
    /// every tick. Entries of dead tasks at the head answer for nobody
    /// and leave.
    pub fn must_yield<A: Arch>(&mut self, reg: &TaskRegistry<A>) -> bool {
        self.sync();
        self.follow_prio(reg);
        let skip = self.outstanding.map_or(NONE, |h| h.slot);
        while let Some(slot) = self.cpu.local.best(skip) {
            if self.state_of(reg, slot).is_some_and(|s| s != SH_ZOMBIE) {
                break;
            }
            self.retire(self.handle(slot));
        }
        self.cpu.local.must_yield()
    }

    /// Такт планировщика: списание текущей и новые периоды SRT.
    pub fn tick(&mut self) {
        self.sync();
        self.ticks = self.ticks.saturating_add(1);
        let arena = self.cpu.arena();
        self.cpu.local.tick(0, self.cpu.id, |slot, _| {
            // SAFETY: the tick releases only this CPU's own tasks.
            Some((0, unsafe { arena.task(slot) }.budget))
        });
    }

    /// A tick of a queue without a clock: `delta_ns` have passed.
    pub fn tick_ns(&mut self, delta_ns: i64) {
        self.cpu.local.advance(delta_ns);
        self.tick();
    }

    /// Shares out the waiting tasks at the end of an interrupt: one to
    /// each CPU of the mask `idle`; with none idle, now and then one to a
    /// CPU that has less to do. `post` hands a task to its new CPU
    /// ([`crate::notification::NotificationTable::defer_wake`]).
    ///
    /// A task leaves if it has waited [`MOVE_AFTER_NS`], or came at
    /// `since` or later: an interrupt woke it, and the running task has
    /// nothing to do with it.
    pub fn spread<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        idle: u64,
        since: i64,
        mut post: impl FnMut(TaskId, CpuId),
    ) {
        self.sync();
        let mut left = idle;
        while left != 0 {
            let to = CpuId::new(left.trailing_zeros());
            left &= left - 1;
            let Some(id) = self.give(reg, cpu, to, since) else { break };
            post(id, to);
        }
        if self.ticks < BALANCE_TICKS {
            return;
        }
        let load = self.cpu.local.busy_weight();
        reg.set_load(cpu, load);
        // The one that has been here the longest goes: the tasks take
        // turns, and three equal ones on two CPUs get two thirds each. If
        // it is running, one of the next ticks finds it waiting.
        let oldest = self.cpu.local.oldest_busy();
        let runs = oldest == self.outstanding.map(|h| h.slot);
        if runs && self.ticks < 2 * BALANCE_TICKS {
            return;
        }
        let ticks = core::mem::take(&mut self.ticks);
        let Some(slot) = oldest.filter(|_| !runs && idle == 0) else { return };
        // SAFETY: an entry of this bridge.
        let weight = unsafe { self.cpu.arena().task(slot) }.weight;
        // A difference of one task's weight turns around with the move.
        let to = reg.least_loaded(cpu).filter(|(_, least)| load >= least.saturating_add(weight / 2));
        let Some((to, least)) = to else { return };
        let Some(id) = self.move_to(reg, cpu, slot, to) else {
            // It has just lost this CPU, and its stack is still in use:
            // the next tick asks again.
            self.ticks = ticks;
            return;
        };
        // The others see the move at once, not at the next comparison.
        reg.set_load(cpu, load - weight);
        reg.set_load(to, least.saturating_add(weight));
        post(id, to);
    }

    /// Moves the longest waiting task that may leave to CPU `to`.
    fn give<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        to: CpuId,
        since: i64,
    ) -> Option<TaskId> {
        loop {
            let slot = self.cpu.local.longest_waiting(MOVE_AFTER_NS, since)?;
            let moved = self.move_to(reg, cpu, slot, to);
            // A dead one has left the queue: the next one is asked.
            if moved.is_some() || self.id_of[slot as usize].is_some() {
                return moved;
            }
        }
    }

    /// Takes a waiting task off this queue for CPU `to`. `None` — it
    /// cannot go yet (its stack is in use), or was dead and is dropped.
    fn move_to<A: Arch>(
        &mut self,
        reg: &TaskRegistry<A>,
        cpu: CpuId,
        slot: Tid,
        to: CpuId,
    ) -> Option<TaskId> {
        let id = self.id_of[slot as usize];
        match id.map(|id| reg.migrate(cpu, id, to)) {
            Some(Ok(())) => {
                let carry = self.retire(self.handle(slot));
                reg.save_sched(id?, carry);
                id
            }
            None | Some(Err(RegistryError::Unknown(_))) => {
                self.retire(self.handle(slot));
                None
            }
            Some(Err(_)) => None,
        }
    }

    /// Приоритет задачи изменился (boost/unboost из PI, TASK_SET_PRIO):
    /// переставить запись в кучах с новым ключом.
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
        let (Some(prio), Some(h)) = (new_prio, self.entry(id)) else {
            return Err(EnqueueError::BadState);
        };
        self.sync();
        self.rekey(h, prio);
        self.resched |= self.cpu.local.preempts(h.slot);
        Ok(())
    }

    /// Задача покидает CPU навсегда (exit/kill): освободить carbon-слот.
    /// Вызывается home-ядром после `Registry::exit`.
    pub fn forget(&mut self, id: TaskId) -> bool {
        let Some(h) = self.entry(id) else {
            return false;
        };
        self.retire(h);
        true
    }

    /// Снять задачу с куч и вернуть слот арены.
    fn retire(&mut self, h: THandle) -> Carry {
        let carry = self.cpu.local.leave(h);
        self.free(h);
        carry
    }

    /// Вернуть слот арены задачи, которой в кучах уже нет.
    fn free(&mut self, h: THandle) {
        if self.outstanding == Some(h) {
            self.outstanding = None;
        }
        if let Some(id) = self.id_of[h.slot as usize].take() {
            // Only our own index entry: a newer task with the same
            // registry slot may own the index by now.
            if self.slot_of[slot_index(id)] == Some(h) {
                self.slot_of[slot_index(id)] = None;
            }
        }
        self.cpu.arena().free(h);
    }
}

/// Слот SlotMap из TaskId (низ 32 бит упаковки KeyData — как
/// `registry::slot_of`, локальная копия: чужой приватный fn).
fn slot_index(id: TaskId) -> usize {
    id.data().as_ffi() as u32 as usize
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
        assert!(rq.must_yield(&reg));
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
        rq.tick_ns(50_000_000);
        assert!(!rq.must_yield(&reg)); // alone: nothing to give way to
        let woken = reg.spawn(me, task(), 200).unwrap();
        rq.enqueue_task(&reg, me, woken).unwrap();
        let mut ticks = 0;
        while !rq.must_yield(&reg) {
            rq.tick_ns(1_000_000);
            ticks += 1;
            assert!(ticks < 4, "the busy task did not give way");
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
    fn a_dead_entry_does_not_hide_a_better_task() {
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
        assert!(rq.must_yield(&reg));
        rq.put_prev(&reg, me, cur).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, better);

        // Alone with a dead entry, the running task keeps the CPU.
        let dead = reg.spawn(me, task(), 1).unwrap();
        rq.enqueue_task(&reg, me, dead).unwrap();
        reg.exit(me, dead).unwrap();
        reg.exit(me, cur).unwrap();
        assert!(!rq.must_yield(&reg));
        assert_eq!(rq.approx_len(), 0);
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
        assert!(rq.must_yield(&reg), "строго лучше — вытесняем");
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

    /// The question counts the running task in: nobody yields to himself,
    /// to an equal system task or to a less important one.
    #[test]
    fn must_yield_only_to_a_better_one() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let ids: Vec<_> = [5usize, 2, 5]
            .map(|p| {
                let id = reg.spawn(me, task(), p).unwrap();
                rq.enqueue_task(&reg, me, id).unwrap();
                id
            })
            .into();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, ids[1]);
        for _ in 0..20 {
            rq.tick_ns(1_000_000);
            assert!(!rq.must_yield(&reg));
        }
        assert_eq!(rq.approx_len(), 2, "asking takes nothing out");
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
        assert_eq!(first.id, b, "у более важной период короче — срок раньше");
        let c = reg.spawn(me, task(), 50).unwrap();
        rq.tick_ns(1_000_000);
        rq.enqueue_task(&reg, me, c).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, a, "EDF: раньше прибывший раньше");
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

    // ---------- SMP: общий кластер, раздача ждущих задач ----------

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

    /// `n` equal fair tasks on CPU 0; the first of them runs.
    fn crowd(reg: &TaskRegistry<MockArch>, rq0: &mut RunQueue, n: usize) -> Vec<TaskId> {
        let ids: Vec<_> = (0..n)
            .map(|_| {
                let id = reg.spawn(cpu(0), task(), 100).unwrap();
                rq0.enqueue_task(reg, cpu(0), id).unwrap();
                id
            })
            .collect();
        assert_eq!(rq0.pop_task(reg, cpu(0)).unwrap().id, ids[0]);
        ids
    }

    /// What `spread` gives away to the CPUs of `idle`.
    fn given(reg: &TaskRegistry<MockArch>, rq: &mut RunQueue, idle: u64, since: i64) -> Vec<(TaskId, u32)> {
        let mut out = Vec::new();
        rq.spread(reg, cpu(0), idle, since, |id, to| out.push((id, to.as_u32())));
        out
    }

    #[test]
    fn a_waiting_task_goes_to_an_idle_cpu() {
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let ids = crowd(&reg, &mut rq0, 3);
        // Just woken by the running task: its waker is about to wait.
        assert_eq!(given(&reg, &mut rq0, 0b10, i64::MAX), []);
        rq0.tick_ns(1_000_000);
        // One to each idle CPU: the one that has waited longest.
        assert_eq!(given(&reg, &mut rq0, 0b10, i64::MAX), [(ids[1], 1)]);
        assert_eq!(reg.home(ids[1]), Some(cpu(1)));
        rq1.enqueue_task(&reg, cpu(1), ids[1]).unwrap();
        assert_eq!(rq1.pop_task(&reg, cpu(1)).unwrap().id, ids[1]);
        assert_eq!(rq0.approx_len(), 1);
        // Woken by an interrupt: there is nothing to wait for.
        assert_eq!(given(&reg, &mut rq0, 0b10, 0), [(ids[2], 1)]);
        assert_eq!(given(&reg, &mut rq0, 0b10, 0), [], "the running task stays");
    }

    #[test]
    fn a_task_whose_stack_is_in_use_stays() {
        let (reg, mut rq0, _rq1) = smp_env(64);
        let ids = crowd(&reg, &mut rq0, 2);
        let on_cpu = |on: bool| reg.with_task_mut(cpu(0), ids[1], |r| r.task.ctx.on_cpu = on).unwrap();
        on_cpu(true);
        rq0.tick_ns(1_000_000);
        assert_eq!(given(&reg, &mut rq0, 0b10, 0), []);
        assert_eq!(reg.home(ids[1]), Some(cpu(0)));
        on_cpu(false);
        assert_eq!(given(&reg, &mut rq0, 0b10, 0), [(ids[1], 1)]);
    }

    /// An arena slot outlives its task: T left CPU 0 and died on CPU 1,
    /// and the slot went to U, which came to CPU 0.
    #[test]
    fn a_reused_arena_slot_names_its_task_of_now() {
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let (c0, c1) = (cpu(0), cpu(1));
        let t = crowd(&reg, &mut rq0, 2)[1];
        let slot = rq0.entry(t).unwrap();
        assert_eq!(given(&reg, &mut rq0, 0b10, 0), [(t, 1)]);
        assert!(rq0.entry(t).is_none());
        rq1.enqueue_task(&reg, c1, t).unwrap();
        assert_eq!(rq1.pop_task(&reg, c1).map(|p| p.id), Some(t));
        reg.exit(c1, t).unwrap();
        assert!(rq1.forget(t));

        let u = reg.spawn(c0, task(), 5).unwrap();
        rq0.enqueue_task(&reg, c0, u).unwrap();
        assert_eq!(rq0.entry(u).unwrap().slot, slot.slot, "the test needs the same arena slot");
        assert_eq!(rq0.pop_task(&reg, c0).map(|p| p.id), Some(u));
        assert!(!rq0.forget(t));
    }

    #[test]
    fn a_dead_task_is_dropped_and_the_next_one_goes() {
        let (reg, mut rq0, _rq1) = smp_env(64);
        let ids = crowd(&reg, &mut rq0, 3);
        reg.exit(cpu(0), ids[1]).unwrap(); // nobody forgets the entry
        assert_eq!(given(&reg, &mut rq0, 0b10, 0), [(ids[2], 1)]);
        assert_eq!(rq0.approx_len(), 0);
    }

    /// With nobody idle, a CPU with more to do gives one away; equal
    /// loads stay as they are.
    #[test]
    fn a_crowded_cpu_gives_to_a_lighter_one() {
        let (reg, mut rq0, mut rq1) = smp_env(64);
        let ids = crowd(&reg, &mut rq0, 3);
        let own = reg.spawn(cpu(1), task(), 100).unwrap();
        rq1.enqueue_task(&reg, cpu(1), own).unwrap();
        assert_eq!(rq1.pop_task(&reg, cpu(1)).unwrap().id, own);
        let (mut rqs, mut running) = ([rq0, rq1], [ids[0], own]);
        let mut moves = Vec::new();
        for ms in 0..10 * BALANCE_TICKS {
            for c in 0..2 {
                let me = cpu(c as u32);
                rqs[c].tick_ns(1_000_000);
                let mut gone = None;
                rqs[c].spread(&reg, me, 0, i64::MAX, |id, to| gone = Some((id, to)));
                if let Some((id, to)) = gone {
                    rqs[to.as_u32() as usize].enqueue_task(&reg, to, id).unwrap();
                    moves.push((ms, id, to));
                }
                if rqs[c].must_yield(&reg) {
                    rqs[c].put_prev(&reg, me, running[c]).unwrap();
                    running[c] = rqs[c].pop_task(&reg, me).unwrap().id;
                }
            }
        }
        // Three and one become two and two, once and for all.
        let [(ms, id, to)] = moves[..] else { panic!("{moves:?}") };
        assert!(ms <= 2 * BALANCE_TICKS && ids.contains(&id) && to == cpu(1));
    }

    // ---------- what a priority means ----------

    #[test]
    fn a_more_important_task_weighs_more() {
        assert_eq!(params(96).weight, WEIGHT_MAX);
        assert_eq!(params(112).weight, WEIGHT_MAX / 2);
        assert_eq!(params(128).weight, WEIGHT_MAX / 4);
        for prio in 0..2000 {
            let (a, b) = (params(prio), params(prio + 1));
            assert!(a.weight >= b.weight && b.weight >= WEIGHT_MIN, "prio {prio}");
            assert!(b.class != Class::Srt || a.class != Class::Srt || a.period_ns < b.period_ns);
        }
        assert_eq!(params(208).weight, WEIGHT_MIN);
        assert_eq!(params(SYS_PRIO_MAX + 1).period_ns, SRT_PERIOD_MIN_NS);
        assert!(params(SRT_PRIO_MAX).period_ns <= SRT_PERIOD_MAX_NS);
        assert!(params(SRT_PRIO_MAX).period_ns > SRT_PERIOD_MAX_NS * 9 / 10);
    }

    /// A task that yields waits for somebody, of any class.
    #[test]
    fn a_yield_lets_everybody_else_run() {
        for prio in [50usize, 100] {
            let (reg, mut rq) = env(16);
            let me = cpu(0);
            let spinner = reg.spawn(me, task(), prio).unwrap();
            rq.enqueue_task(&reg, me, spinner).unwrap();
            assert_eq!(rq.pop_task(&reg, me).unwrap().id, spinner);
            let holder = reg.spawn(me, task(), 200).unwrap();
            rq.enqueue_task(&reg, me, holder).unwrap();
            rq.tick_ns(10_000);
            rq.yield_prev(&reg, me, spinner).unwrap();
            assert_eq!(rq.pop_task(&reg, me).unwrap().id, holder, "prio {prio}");
            assert_eq!(reg.shadow(spinner).map(|s| s.state), Some(SH_READY));
            // Nobody else is left: the spinner goes on.
            reg.exit(me, holder).unwrap();
            rq.forget(holder);
            for _ in 0..3 {
                assert_eq!(rq.pop_task(&reg, me).unwrap().id, spinner);
                rq.yield_prev(&reg, me, spinner).unwrap();
            }
        }
    }

    /// A condemned task is killed at its own safe point, still Running:
    /// made READY, it would be in no queue.
    #[test]
    fn a_condemned_task_does_not_step_down() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 100).unwrap();
        rq.enqueue_task(&reg, me, id).unwrap();
        rq.pop_task(&reg, me).unwrap();
        reg.with_task_mut(me, id, |r| r.task.kill_pending = true).unwrap();
        assert_eq!(rq.put_prev(&reg, me, id), Err(EnqueueError::BadState));
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_RUNNING));
        assert!(rq.entry(id).is_some());
        // Without an entry the state stays too.
        rq.forget(id);
        reg.with_task_mut(me, id, |r| r.task.kill_pending = false).unwrap();
        assert_eq!(rq.put_prev(&reg, me, id), Err(EnqueueError::BadState));
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_RUNNING));
    }

    /// A nap does not give a new budget: 1 ms after a full use of it the
    /// real-time task is still behind a fair one.
    #[test]
    fn a_nap_does_not_renew_the_budget() {
        let (reg, mut rq) = env(16);
        let me = cpu(0);
        let server = reg.spawn(me, task(), 90).unwrap();
        let app = reg.spawn(me, task(), 100).unwrap();
        rq.enqueue_task(&reg, me, server).unwrap();
        rq.enqueue_task(&reg, me, app).unwrap();
        let nap = |rq: &mut RunQueue, ns: i64| {
            reg.with_task_mut(me, server, |r| r.task.transition_running_to_blocked(WaitQueueId(1))).unwrap();
            assert_eq!(rq.pop_task(&reg, me).unwrap().id, app);
            rq.tick_ns(ns);
            reg.try_wake(server);
            rq.enqueue_task(&reg, me, server).unwrap();
        };
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, server);
        rq.tick_ns(1_000_000); // a third of its budget
        nap(&mut rq, 1_000_000);
        assert!(rq.take_resched(), "it has budget left");
        rq.put_prev(&reg, me, app).unwrap();
        assert_eq!(rq.pop_task(&reg, me).unwrap().id, server);
        rq.tick_ns(2_500_000); // the rest of it
        nap(&mut rq, 1_000_000);
        assert!(!rq.take_resched(), "the nap gave it a new budget");
        rq.tick_ns(10_000_000); // the next period
        assert!(rq.must_yield(&reg));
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

