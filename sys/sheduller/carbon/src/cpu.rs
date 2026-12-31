//! Оркестрация: один `Cpu` на ядро, `GHandleProvider` — общая арена + L1.
//!
//! Протокол «wake-where-woken»: пробуждаемая задача ставится в L0 того
//! CPU, на котором произошёл wake (не бегает за home), а не-текущие
//! избыточные задачи выталкиваются в L1 (shed) и становятся доступными
//! для steal. Диспетчер одного CPU:
//!
//! ```text
//! pick_next():
//!   1. local.dispatch()            — свои кучи, точный порядок
//!   2. если пусто — g.scan_pop()   — AMP-фильтр (маска классов,
//!      feasibility на своей частоте, горизонт) + claim_global (CAS)
//! ```
//!
//! **AMP (big.LITTLE):** у CPU есть своя частота и маска краж. Пресеты:
//! * `Config::big()` — крадёт SRT+Fair, но **не Idle** (фон остаётся
//!   LITTLE, не мешает кешу big и не греет его зря);
//! * `Config::little()` — крадёт Fair+Idle и **только выполнимый SRT**
//!   (`cyc_to_ns(budget, little_khz) <= slack`);
//! * `Config::symmetric()` — всё, кроме Sys (его в L1 не бывает).
//!
//! Placement-shed: LITTLE, получив (wake/spawn) невыполнимый на ней
//! SRT, немедленно выталкивает его в L1 — big заберёт (feasibility
//! big-фильтра пропустит). Это не перегрузочный shed, а размещение.
//!
//! Shed (перегрузка): раз в K тиков, если стоящих в L0 больше порога,
//! выталкивается одна задача (`shed_victim`: Idle → Fair с наибольшим
//! vd; Sys/Srt не выселяются перегрузкой — их дедлайны чувствительны
//! к чужому кешу; размещенческий shed для SRT — отдельный путь).
//!
//! Протокол владения (строгий, иначе данные задачи гоняются):
//!
//! * слот в `Local`-кучах ⇒ только CPU-владелец пишет `task[i]`;
//! * переезд в L1 ⇒ единственная запись о задаче в `Global`; данные
//!   заморожены до забора (payload несёт budget_cycles — feasibility
//!   читает запись, не данные задачи);
//! * забор из L1 ⇒ **только** успех `arena::claim_global` (CAS
//!   Global→Local) даёт эксклюзивное владение данными; проигравший
//!   CAS выбрасывает запись (двойной steal невозможен).

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arena::{AllocError, Arena, Location, Sub, THandle};
use crate::global::{AdviceBoard, ClusterTopology, Global, GHandle, StealFilter};
use crate::local::Local;
use crate::units::cyc_to_ns;
use crate::{Class, ClassMask, Tid, NONE};

/// Параметры SMP-планировщика одного CPU.
#[derive(Clone, Debug)]
pub struct Config {
    /// Раз в сколько тиков смотреть на shed.
    pub shed_period_ticks: u32,
    /// Сколько стоящих в L0 сверх одного (текущая) считается избытком.
    pub shed_threshold: usize,
    /// Как далеко в будущее воровать из L1 (нс от now).
    pub steal_horizon_ns: i64,
    /// Моя частота, кГц (для feasibility и списания бюджета).
    pub khz: u32,
    /// Минимальная частота кластера, кГц (масштаб виртуального времени).
    pub min_khz: u32,
    /// Какие классы этот CPU вправе забирать из L1.
    pub steal_mask: ClassMask,
    /// Заряд PI-буста, нс: сколько времени держатель может исполняться
    /// с чужой срочностью, прежде чем буст истечёт (страховка от
    /// безбюджетного вечного буста).
    pub pi_charge_ns: i64,
    /// Раз в сколько ЗАВЕРШЁННЫХ заданий запускать медленный путь
    /// advisor'а (0 — advisor отключён; по прототипу — «не на каждом
    /// переключении»).
    pub advisor_every_jobs: u32,
}

impl Config {
    /// big-ядро: срочное и честное, но не фон (Idle — работа LITTLE).
    pub fn big(khz: u32, min_khz: u32) -> Self {
        Self {
            shed_period_ticks: 10,
            shed_threshold: 4,
            steal_horizon_ns: 20_000_000,
            khz,
            min_khz,
            steal_mask: ClassMask::SRT | ClassMask::FAIR,
            pi_charge_ns: 5_000_000,
            advisor_every_jobs: 8,
        }
    }

    /// LITTLE-ядро: честное и фон; SRT — только через feasibility.
    pub fn little(khz: u32, min_khz: u32) -> Self {
        Self {
            shed_period_ticks: 10,
            shed_threshold: 2,
            steal_horizon_ns: 20_000_000,
            khz,
            min_khz,
            steal_mask: ClassMask::FAIR | ClassMask::IDLE | ClassMask::SRT,
            pi_charge_ns: 5_000_000,
            advisor_every_jobs: 8,
        }
    }

    /// Симметричная SMP: всё, что есть в L1 (Sys там не бывает).
    pub fn symmetric(khz: u32) -> Self {
        Self::big(khz, khz)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::symmetric(1_000_000)
    }
}

/// Источник заданий: (слот, индекс) -> (тип, бюджет циклов).
/// `None` — заданий больше нет (задача исчерпала источник).
pub trait ReleaseSource {
    fn release(&mut self, slot: Tid, job_index: u32) -> Option<(u8, u64)>;
}

impl<F> ReleaseSource for F
where
    F: FnMut(Tid, u32) -> Option<(u8, u64)>,
{
    fn release(&mut self, slot: Tid, job_index: u32) -> Option<(u8, u64)> {
        self(slot, job_index)
    }
}

/// Пустой источник (задачи без периодических заданий).
pub struct NoJobs;
impl ReleaseSource for NoJobs {
    fn release(&mut self, _: Tid, _: u32) -> Option<(u8, u64)> {
        None
    }
}

/// Конфигурация SRT-задачи для advisor'а (per-slot, живёт в Cpu —
/// владелец задачи; при миграции задачи таблицу перестраивает её
/// медленный путь уже у нового владельца: лестницы публикуются на
/// доску, бюджеты возвращает решение лидера).
#[derive(Clone, Copy)]
pub struct TaskCfg {
    pub slot: Tid,
    /// Число типов и GOP-паттерн (по прототипу).
    pub types: u8,
    pub pat: [u8; 16],
    pub pat_len: u8,
    pub off: u8,
    pub prio: u8,
    pub weight: u32,
    /// Последние бюджеты от лидера (по типам).
    pub budget: [u64; 4],
    /// Есть данные (false — ячейка свободна).
    pub live: bool,
}

impl TaskCfg {
    const fn empty() -> Self {
        Self {
            slot: NONE,
            types: 1,
            pat: [0; 16],
            pat_len: 1,
            off: 0,
            prio: 0,
            weight: 1,
            budget: [0; 4],
            live: false,
        }
    }

    /// Тип задания по индексу (как Cfg::ty_at).
    pub fn ty_at(&self, j: u32) -> usize {
        let len = if self.pat_len == 0 { 1 } else { self.pat_len as usize };
        let idx = ((j as usize) + self.off as usize) % len;
        self.pat[idx.min(15)] as usize
    }
}

/// Один CPU: L0 + хэндл L1 + per-slot конфиги advisor'а.
pub struct Cpu<'a, const N: usize> {
    pub id: u8,
    pub local: Local<'a, N>,
    pub g: GHandle<'a>,
    /// Доска advisor'а — общая для кластера (из GHandleProvider).
    pub board: &'static AdviceBoard,
    /// Топология кластера (шаг 11, AMP): частоты членов; smax для
    /// медленного пути advisor'а читается отсюда, а не из своего cfg.
    pub topo: &'static ClusterTopology,
    cfg: Config,
    tick_count: u32,
    /// Счётчик завершённых заданий (для периодичности advisor'а).
    jobs_done: u32,
    /// Tasks pushed to L1 by overload so far (wrapping). The kernel
    /// compares it around a tick to wake an idle CPU for them.
    pub sheds: u32,
    /// Per-slot конфиги SRT-задач (advisor). Индекс — слот арены;
    /// владелец задачи = владелец строки (контракт арены).
    task_cfg: Box<[TaskCfg; N]>,
    /// Смещение имени: task_cfg индексируется слотом.
    _marker: core::marker::PhantomData<&'a ()>,
}

/// Ошибка API уровня CPU.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SmpError {
    Alloc(AllocError),
    /// Слот не принадлежит этому CPU.
    NotOwner,
    /// Задача не в состоянии, допускающем операцию.
    BadState,
}

impl From<AllocError> for SmpError {
    fn from(e: AllocError) -> Self {
        SmpError::Alloc(e)
    }
}

impl<'a, const N: usize> Cpu<'a, N> {
    pub fn new(
        id: u8,
        arena: &'a Arena<N>,
        global: &'a GHandleProvider,
        cfg: Config,
    ) -> Self {
        let mut local = Local::new(arena, cfg.min_khz);
        local.khz = cfg.khz;
        // Вход в кластер (шаг 11, AMP): регистрируем (cpu, khz) в
        // топологии — advisor'ы всех CPU будут читать smax кластера,
        // а не собственную частоту (в symmetric совпадает; big.LITTLE —
        // нет). Повторное создание того же cpu перезаписывает слот.
        let topo = global.topology();
        topo.register(id, cfg.khz);
        Self {
            id,
            local,
            g: global.provider(id),
            board: global.board(),
            topo,
            cfg,
            tick_count: 0,
            jobs_done: 0,
            sheds: 0,
            task_cfg: crate::boxed_array(TaskCfg::empty()),
            _marker: core::marker::PhantomData,
        }
    }

    /// Создать задачу на этом CPU (домашний запуск).
    pub fn spawn(
        &mut self,
        arena: &'a Arena<N>,
        class: Class,
        prio: u8,
        weight: u32,
        slice_ns: i64,
    ) -> Result<THandle, SmpError> {
        let start = self.id as usize; // разные CPU начинают с разных слотов
        let (h, t) = arena.alloc(self.id, start).map_err(SmpError::Alloc)?;
        t.class = class;
        t.prio = prio;
        t.weight = if weight == 0 { 1 } else { weight };
        t.slice_ns = slice_ns;
        t.vtime = self.local.v;
        t.home = self.id;
        t.last_cpu = self.id;
        t.runnable = true;
        Ok(h)
    }

    /// Поставить (уже созданную где-то) задачу в работу на этом CPU.
    ///
    /// Это точка интеграции wake (wake-where-woken: будильщик зовёт на
    /// СВОЁМ CPU). Порядок строгий:
    ///
    /// 1. Guard: если задача не в Global и не наша — не трогаем
    ///    (владение чужих L0-куч не оспаривается);
    /// 2. Если в Global — CAS-заявка (`take_from_global_for_wake`);
    ///    проиграли — задача уже уехала к другому, выходим;
    /// 3. Placement-shed: SRT, невыполнимый на нашей частоте, уходит в
    ///    L1 немедленно (big его заберёт), не встраиваясь в наши кучи;
    /// 4. Иначе — обычный `Local::arrive` (лаг-клампинг, catch-up
    ///    релизов, постановка в кучи).
    pub fn arrive(&mut self, h: THandle, src: &mut impl ReleaseSource) {
        let snap = self.local.arena.snapshot(h.slot);
        if snap.generation != h.generation || snap.loc == Location::Free {
            return; // мёртвый хэндл
        }
        if snap.loc == Location::Global {
            // заявка на задачу из общего буфера; проигравший CAS —
            // задача уже забрана (scan_pop + claim у другого CPU)
            if !self
                .local
                .arena
                .take_from_global_for_wake(h.slot, self.id)
            {
                return;
            }
        } else if snap.loc != Location::Blocked || snap.cpu != self.id {
            // чужая задача в L0/BLOCKED другого владельца: не ours
            return;
        }
        // placement-shed: невыполнимый здесь SRT — сразу в L1
        let t = unsafe { self.local.arena.task(h.slot) };
        if t.class == Class::Srt && t.period_ns > 0 {
            let need = cyc_to_ns(t.budget, self.cfg.khz);
            let slack = (t.deadline - self.local.now).max(0);
            if need > slack {
                self.push_global(h.slot, t.left.max(0) as u32);
                return;
            }
        }
        self.local.arrive(h, self.id, |s, j| {
            // сначала TaskCfg (advisor), затем внешний источник
            let c = &self.task_cfg[s as usize];
            if c.live {
                let ty = c.ty_at(j).min(3);
                return Some((ty as u8, c.budget[ty]));
            }
            src.release(s, j)
        });
        let t = unsafe { self.local.arena.task(h.slot) };
        t.runnable = true;
    }

    /// Выгрузить слот в L1 (общий код shed/placement). Ключ — текущее
    /// состояние задачи; cycles — остаток бюджета (для feasibility).
    fn push_global(&mut self, slot: Tid, cycles: u32) {
        let generation = self.local.arena.snapshot(slot).generation;
        let h = THandle { slot, generation };
        if !self.local.take_out(h) {
            // не стояла в кучах (placement-shed зовёт до enqueue) —
            // это нормально, задача нигде больше не числится
        }
        let t = unsafe { self.local.arena.task(slot) };
        let class = t.class;
        let urgency = if t.class == Class::Srt {
            t.deadline
        } else {
            crate::key::q20_to_ns(t.vd)
        };
        let tie = t.tie();
        t.runnable = true;
        self.local
            .arena
            .set_location(slot, Location::Global, Sub::Rt, self.id);
        self.local.disown(slot);
        self.g.push(class, urgency, tie, h, cycles);
    }

    /// Заблокировать текущую задачу (ушла в сон).
    pub fn block(&mut self, h: THandle) {
        if !self.local.arena.is_live(h) {
            return;
        }
        let t = unsafe { self.local.arena.task(h.slot) };
        t.runnable = false;
        self.local.block(h, self.id);
    }

    /// Завершить задание текущей задачи; возвращает циклы задания.
    /// Циклы уходят в гистограмму (внутри local), счётчик заданий
    /// питает периодичность advisor'а.
    pub fn finish_job(&mut self, h: THandle) -> u64 {
        if !self.local.arena.is_live(h) {
            return 0;
        }
        let cyc = self.local.finish_job(h, self.id);
        self.jobs_done = self.jobs_done.wrapping_add(1);
        cyc
    }

    /// Задать SRT-требования задаче + зарегистрировать её конфиг для
    /// advisor'а (типы, GOP-паттерн, приоритет). Гистограммы заводятся
    /// с шириной бина ~ ожидаемого бюджета.
    pub fn set_srt_task(
        &mut self,
        h: THandle,
        period_ns: i64,
        budget_cycles: u64,
        prio: u8,
        types: u8,
        pat: &[u8],
        off: u8,
    ) {
        if !self.local.arena.is_live(h) {
            return;
        }
        let mut p = [0u8; 16];
        let plen = pat.len().min(16) as u8;
        p[..plen as usize].copy_from_slice(&pat[..plen as usize]);
        self.task_cfg[h.slot as usize] = TaskCfg {
            slot: h.slot,
            types: types.clamp(1, 4),
            pat: p,
            pat_len: if plen == 0 { 1 } else { plen },
            off,
            prio,
            weight: unsafe { self.local.arena.task(h.slot) }.weight.max(1),
            budget: [budget_cycles, 0, 0, 0],
            live: true,
        };
        // ширина бина: бюджет первого типа / 4 (квантили не липнут)
        let width = (budget_cycles / 4).max(1);
        self.local
            .set_srt(h.slot, period_ns, budget_cycles, width);
    }

    /// Конфиг задачи (advisor) — для тестов и интеграции.
    pub fn task_cfg(&self, slot: Tid) -> Option<&TaskCfg> {
        let c = &self.task_cfg[slot as usize];
        if c.live { Some(c) } else { None }
    }

    /// Мутируемый конфиг задачи (интеграция с ядром / тесты).
    pub fn task_cfg_mut(&mut self, slot: Tid) -> Option<&mut TaskCfg> {
        let c = &mut self.task_cfg[slot as usize];
        if c.live { Some(c) } else { None }
    }

    /// Арена кластера (общая для CPU: слоты/владение/генерации).
    /// Интеграция с task_manager: аллокация слотов под задачи реестра.
    pub fn arena(&self) -> &'a Arena<N> {
        self.local.arena
    }

    /// Идентификатор CPU.
    pub fn cpu_id(&self) -> u8 {
        self.id
    }

    /// Собрать AMP-фильтр кражи для этого CPU сейчас.
    pub fn steal_filter(&self) -> StealFilter {
        StealFilter {
            mask: self.cfg.steal_mask,
            khz: self.cfg.khz,
            // верхняя граница окна для записей без явного дедлайна
            slack_ns: self.cfg.steal_horizon_ns,
            max_urgency_ns: self.local.now + self.cfg.steal_horizon_ns,
            now_ns: self.local.now,
        }
    }

    /// Публичный доступ к фильтру (интеграция с ядром / тесты).
    pub fn steal_filter_pub(&self) -> StealFilter {
        self.steal_filter()
    }

    /// Выбрать следующую задачу на исполнение. Порядок: свои кучи,
    /// затем L1 с AMP-фильтром и CAS-заявкой. Переводит выбранную
    /// в Running.
    pub fn pick_next(&mut self, src: &mut impl ReleaseSource) -> Option<THandle> {
        // 1. свои
        let mut next = self.local.dispatch();
        if next.slot == NONE {
            // 2. общий буфер по AMP-политике
            let f = self.steal_filter();
            match self.g.scan_pop(self.local.arena, &f) {
                Some((h, _class, _urg)) => {
                    // CAS-заявка: единственная точка владения
                    if self.local.arena.claim_global(h.slot, Sub::Rt, self.id) {
                        self.local.arrive(h, self.id, |s, j| {
                            let c = &self.task_cfg[s as usize];
                            if c.live {
                                let ty = c.ty_at(j).min(3);
                                return Some((ty as u8, c.budget[ty]));
                            }
                            src.release(s, j)
                        });
                        let t = unsafe { self.local.arena.task(h.slot) };
                        t.runnable = true;
                        next = self.local.dispatch();
                    }
                    // проиграли CAS — запись была мертва, попробуем в
                    // следующий тик (контентия на общую очередь)
                }
                None => {}
            }
        }
        if next.slot != NONE {
            self.local.current = next;
            // peek-модель: задача ОСТАЁТСЯ в своей куче (ключи пережимает
            // тик), здесь только слово арены. `queued` не трогаем —
            // иначе dequeue/block демоции/блокировки не находили бы
            // запись в куче и оставляли фантом (баг шага 3).
            self.local
                .arena
                .set_location(next.slot, Location::Local, Sub::Running, self.id);
            Some(next)
        } else {
            self.local.current = THandle { slot: NONE, generation: 0 };
            None
        }
    }

    /// Такт. Порядок: заряд, релизы, shed-проверка, slow-path
    /// advisor'а (по счётчику заданий, не тиков — «раз в N заданий из
    /// task-контекста»), публикация L1.
    pub fn tick(&mut self, delta_ns: i64, src: &mut impl ReleaseSource) {
        // release-путь: сначала TaskCfg (advisor), затем внешний
        // источник (фолбэк для незарегистрированных задач). Замыкание
        // захватывает &self.task_cfg (disjoint от &mut self.local,
        // edition 2024) — задача наша, её релизы тикает владелец
        self.local
            .tick(delta_ns, self.id, |s, j| {
                let c = &self.task_cfg[s as usize];
                if c.live {
                    let ty = c.ty_at(j).min(3);
                    return Some((ty as u8, c.budget[ty]));
                }
                src.release(s, j)
            });
        self.tick_count = self.tick_count.wrapping_add(1);
        if self.cfg.shed_period_ticks > 0
            && self.tick_count % self.cfg.shed_period_ticks == 0
        {
            self.try_shed();
        }
        // медленный путь advisor'а: раз в N завершённых заданий
        if self.cfg.advisor_every_jobs > 0
            && self.jobs_done != 0
            && self.jobs_done % self.cfg.advisor_every_jobs == 0
        {
            // smax — МАКСИМУМ частот кластера (шаг 11, AMP-кластеры):
            // читаем топологию, собранную при входе CPU; в symmetric
            // это совпадает с собственной khz (поведение шага 5), в
            // big.LITTLE — частота big. Пустая топология (CPU вне доски
            // или сборка кластера) — фолбэк прежней формулы.
            let (smax, ncpus) = self.topo.smax_ncpus();
            let smax = if smax != 0 {
                smax
            } else {
                self.cfg.khz.max(self.cfg.min_khz)
            };
            let ncpus = if ncpus != 0 { ncpus } else { 1 };
            self.advisor_slow(smax, ncpus);
        }
        self.g.flush();
    }

    /// Выталкивание избыточной задачи в L1 (перегрузка).
    fn try_shed(&mut self) {
        if self.local.queued_count() <= self.cfg.shed_threshold {
            return;
        }
        let Some(victim) = self.local.shed_victim() else {
            return;
        };
        // cycles для feasibility: у Fair/Idle бюджет не смыслен — 0
        self.push_global(victim, 0);
        self.sheds = self.sheds.wrapping_add(1);
    }

    // ---------- advisor: медленный путь (шаг 5) ----------

    /// Медленный путь advisor'а: раз в `advisor_every_jobs` завершённых
    /// заданий. Две фазы:
    ///
    /// 1. **Публикация**: собрать лестницы квантилей своих SRT-задач
    ///    (гистограммы читаем по праву владельца) и опубликовать на
    ///    доску (seqlock, своя строка).
    /// 2. **Лидер** (CPU, захвативший лидерство; обычно 0): прочитать
    ///    строки всех CPU, прогнать `admit_from_ladders` (эластичный
    ///    допуск по ступеням вниз, пока суммарная утилизация <= 1 на
    ///    smax), опубликовать решение (потолок rho ступени + epoch).
    ///    Затем каждый применяет потолок к СВОИМ TaskCfg: бюджет типа
    ///    = квантиль гистограммы на итоговой ступени (пустая — не
    ///    трогаем). Release-путь (`tick`) раздаёт эти бюджеты.
    ///
    /// Порядок вызова: из `tick` (task-контекст, alloc разрешён, но
    /// здесь его нет — всё статично).
    pub fn advisor_slow(&mut self, smax_khz: u32, ncpus: u8) {
        if self.cfg.advisor_every_jobs == 0 {
            return;
        }
        // --- фаза 1: своя лестница на доску ---
        let mut pubdata = crate::advisor::Pub::new();
        for c in &self.task_cfg {
            if !c.live {
                continue;
            }
            if pubdata.n >= crate::advisor::MAX_PUB {
                break;
            }
            let t = unsafe { self.local.arena.task(c.slot) };
            let l = crate::advisor::Ladder {
                q: crate::advisor::Ladder::from_hists(&t.hist, c.types).q,
                types: c.types,
                period_ns: t.period_ns,
                prio: c.prio,
                weight: c.weight.max(1),
                pat: c.pat,
                pat_len: c.pat_len,
                off: c.off,
            };
            pubdata.ladders[pubdata.n] = l;
            pubdata.n += 1;
        }
        let board = self.board;
        {
            let row = board.pub_begin(self.id);
            *row = pubdata;
        }
        board.pub_end(self.id);

        // --- фаза 2: лидер ---
        // захват: если лидера нет — пробуем себя; если лидер мы —
        // продолжаем (CAS не нужен, мы уже владельцы)
        if board.leader_get() == crate::global::NONE_CPU {
            board.leader_take(self.id);
        }
        if board.leader_get() == self.id {
            // собрать лестницы всех CPU
            let mut all: alloc::vec::Vec<crate::advisor::Ladder> = alloc::vec::Vec::new();
            for cpu in 0..ncpus.min(crate::global::MAX_CPUS_BOARD as u8) {
                match board.pub_read(cpu) {
                    Some(p) => all.extend_from_slice(&p.ladders[..p.n]),
                    None => {
                        // публикация шла: лидер попробует на следующем
                        // slow-тике; решение не меняем (прошлое в силе)
                        return;
                    }
                }
            }
            let epoch = board.advice_read().epoch.wrapping_add(1);
            let (si, cfgs, util) = crate::advisor::admit_from_ladders(&all, 0, smax_khz);
            board.advice_write(crate::advisor::Advice {
                rho_step: si as u8,
                epoch,
                util_q20: util,
            });
            // применяем к СВОИМ задачам немедленно (у чужих применят
            // их slow-тики по advice_read). Не-лидер получает только
            // rho_step — душилку по слабости он воспроизведёт сам по
            // prio своих задач (см. apply_advice: локальный admit).
            self.apply_advice(si, &cfgs);
            return;
        }
        // не лидер: применить текущее решение к своим
        let adv = board.advice_read();
        self.apply_advice(adv.rho_step as usize, &[]);
    }

    /// Применить потолок rho к своим TaskCfg: бюджет типа = квантиль
    /// гистограммы на ступени (по праву владельца читаем гистограммы).
    ///
    /// `cfgs` — результат admit лидера (непуст только у самого лидера):
    /// по нему душим своих слабых точно так же, как лидер (admitted=
    /// false => бюджет 0 — задача вне гарантий, работает в fair).
    /// Не-лидер душилку воспроизведёт локальным admit по prio.
    fn apply_advice(&mut self, si: usize, cfgs: &[crate::advisor::Cfg]) {
        let si = si.min(crate::advisor::RHO_STEPS - 1);
        for c in &mut self.task_cfg {
            if !c.live {
                continue;
            }
            // 1) душилка: если задача выкинута admit'ом — бюджет 0
            //    (снимается с гарантий; L0 переведёт её в fair по
            //    исчерпании — demote как обычно)
            if let Some(x) = cfgs.iter().find(|x| {
                // сопоставление по (period, prio, weight): слоты у
                // лидера и у нас разные (задачи чужие), но тройка
                // (period_ns, prio, weight) идентифицирует cfg
                let t = unsafe { self.local.arena.task(c.slot) };
                x.period_ns == t.period_ns && x.prio == c.prio && x.weight == c.weight
            }) {
                if !x.admitted {
                    for b in c.budget.iter_mut() {
                        *b = 0;
                    }
                    continue;
                }
            }
            // 2) бюджеты — из своей лестницы на ступени si (владелец
            //    гистограмм — мы)
            let t = unsafe { self.local.arena.task(c.slot) };
            let l = crate::advisor::Ladder::from_hists(&t.hist, c.types);
            let b = l.budgets_at(si);
            for ty in 0..c.types as usize {
                if b[ty] > 0 {
                    c.budget[ty] = b[ty];
                }
            }
        }
    }

    /// Бюджет задания по TaskCfg (release-путь). `None` — задача не
    /// зарегистрирована (берётся из ReleaseSource, как раньше).
    pub fn cfg_budget(&self, slot: Tid, job_index: u32) -> Option<u64> {
        let c = &self.task_cfg[slot as usize];
        if !c.live {
            return None;
        }
        Some(c.budget[c.ty_at(job_index).min(3)])
    }

    /// Протянуть срочность: `waiter` блокируется на ресурсе, который
    /// держит `holder`. Дедлайн берётся из текущего задания waiter'а,
    /// заряд — `Config::pi_charge_ns`. Работает при любом расположении
    /// holder'а: наш L0 (применяем сразу), чужой L0 или L1 (сообщение
    /// уйдёт в PI-ячейку слота — применит текущий владелец в тике).
    pub fn propagate(&mut self, waiter: THandle, holder: THandle) {
        if waiter.slot == NONE || holder.slot == NONE || waiter.slot == holder.slot {
            return;
        }
        if !self.local.arena.is_live(waiter) {
            return; // waiter мёртв — тянуть нечего
        }
        let (to, deadline) = {
            let t = unsafe { self.local.arena.task(waiter.slot) };
            // цепочка: если waiter сам бустован — тянем лучший класс
            (t.effective_class().min(t.class), t.deadline)
        };
        let hsnap = self.local.arena.snapshot(holder.slot);
        if hsnap.generation != holder.generation || hsnap.loc == Location::Free {
            return; // держатель мёртв
        }
        if hsnap.loc == Location::Local && hsnap.cpu == self.id {
            self.local.pi_apply_direct(
                holder.slot,
                waiter.slot,
                waiter.slot,
                to,
                deadline,
                self.cfg.pi_charge_ns,
                self.id,
            );
        } else {
            // holder у другого владельца или в L1: ячейка слота.
            // Куда бы задача ни уехала — сообщение при ней.
            self.local.arena.pi_send_boost(
                holder.slot,
                waiter.slot,
                waiter.slot,
                to,
                deadline,
                self.cfg.pi_charge_ns,
            );
        }
    }

    /// Снять буст с держателя (waiter вышел из ожидания ресурса).
    /// Симметрично [`Self::propagate`]: локально или через ячейку.
    pub fn unpropagate(&mut self, waiter: THandle, holder: THandle) {
        if holder.slot == NONE {
            return;
        }
        let hsnap = self.local.arena.snapshot(holder.slot);
        if hsnap.generation != holder.generation || hsnap.loc == Location::Free {
            return;
        }
        if hsnap.loc == Location::Local && hsnap.cpu == self.id {
            self.local.pi_remove_direct(holder.slot, waiter.slot, self.id);
        } else {
            self.local.arena.pi_send_unboost(holder.slot, waiter.slot);
        }
    }
}

/// Обёртка-провайдер хэндлов L1 (по одному на CPU; владелец — Smp).
///
/// [`Global`] намеренно утекает через [`Box::leak`]: per-CPU объекты
/// ядра живут вечно — та же дисциплина, что у `task_manager::ReadyQueue`.
pub struct GHandleProvider {
    inner: &'static Global,
}

/// Карта «слот арены → внешний идентификатор задачи» (u64, 0 = нет).
///
/// Публикуется CPU, заводящим слот (`alloc` + bind), читается
/// steal-сторонами ПОСЛЕ `claim_global` (слот уже эксклюзивен — гонок
/// с bind/unbind нет: unbind делает только retire мёртвого слота, а
/// мёртвые записи L1 гасятся по поколению ещё в scan_pop).
///
/// Слой-нейтральность: carbon не знает про типы задач ядра —
/// упаковка/распаковка u64 остаётся за мостом (task_manager).
pub struct IdMap<const N: usize> {
    ids: [AtomicU64; N],
}

impl<const N: usize> IdMap<N> {
    /// Массив атомарок не Copy — строим поэлементно (как `arena_words`).
    fn zeros() -> [AtomicU64; N] {
        core::array::from_fn(|_| AtomicU64::new(0))
    }

    pub fn new() -> Self {
        Self { ids: Self::zeros() }
    }

    /// Опубликовать идентификатор жильца слота (вызывает заводящий CPU).
    pub fn bind(&self, slot: Tid, id: u64) {
        self.ids[slot as usize].store(id, Ordering::Release);
    }

    /// Снять идентификатор (слот освобождается).
    pub fn unbind(&self, slot: Tid) {
        self.ids[slot as usize].store(0, Ordering::Release);
    }

    /// Идентификатор жильца слота (0/None — не заведён или снят).
    pub fn task_id(&self, slot: Tid) -> Option<u64> {
        match self.ids[slot as usize].load(Ordering::Acquire) {
            0 => None,
            v => Some(v),
        }
    }
}

/// Кластерная обвязка: ОБЩИЕ арена + L1 на группу CPU (SMP-шаг 6.5).
///
/// Один `SharedCluster` создаётся на кластер (обычно — на машину):
/// все его CPU делят арену (слоты, владение, поколения) и L1-очереди
/// (klsm + доска advisor'а). Кража/вытеснение идут между CPU кластера
/// по протоколу carbon (лаг-клампинг, generations, CAS-claim).
///
/// Куча арены не должна касаться стека: конструируем прямо в куче
/// (`Box::new_uninit` + `write`), как `RunQueue` в task_manager.
pub struct SharedCluster<const N: usize> {
    arena: &'static Arena<N>,
    prov: &'static GHandleProvider,
    ids: IdMap<N>,
}

impl<const N: usize> SharedCluster<N> {
    /// Общий кластер на `n` CPU: арена `N` слотов + L1 + доска advisor'а.
    pub fn new() -> Box<Self> {
        // Арена — placement-инициализация прямо в куче (new_boxed):
        // by-value транзит массивов N=512 переполнял стек host-тестов.
        let arena: &'static Arena<N> = Arena::new_boxed();
        let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
        // SAFETY: write ровно один раз до любого чтения.
        unsafe {
            let mut b: Box<core::mem::MaybeUninit<Self>> = Box::new_uninit();
            b.as_mut_ptr().write(Self {
                arena,
                prov,
                ids: IdMap::new(),
            });
            b.assume_init()
        }
    }

    /// Общая арена кластера.
    pub fn arena(&self) -> &'static Arena<N> {
        self.arena
    }

    /// Хэндл L1 для CPU `id` (свой на каждый CPU, очереди общие).
    pub fn provider(&self) -> &'static GHandleProvider {
        self.prov
    }

    /// Топология кластера (шаг 11, AMP): частоты членов, smax для
    /// advisor'а. Заполняется при входе CPU ([`Cpu::new`]).
    pub fn topology(&self) -> &'static ClusterTopology {
        self.prov.topology()
    }

    /// Общая карта «слот → внешний id» (см. [`IdMap`]).
    pub fn id_map(&self) -> &IdMap<N> {
        &self.ids
    }
}

impl GHandleProvider {
    pub fn new() -> Box<Self> {
        let g: &'static Global = Box::leak(Global::new());
        Box::new(Self { inner: g })
    }

    pub fn provider(&self, _cpu: u8) -> GHandle<'static> {
        self.inner.handle()
    }

    /// Доска advisor'а (общая для всех CPU).
    pub fn board(&self) -> &'static AdviceBoard {
        &self.inner.board
    }

    /// Топология кластера (шаг 11, AMP): частоты членов, smax для
    /// advisor'а. Регистрация — в [`crate::cpu::Cpu::new`].
    pub fn topology(&self) -> &'static ClusterTopology {
        &self.inner.topo
    }
}
