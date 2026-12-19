//! L0: точное последовательное ядро SUTURE на одном CPU.
//!
//! Порт `Sched` из прототипа с сохранением семантики: три кучи
//! (rt / ready / wait), peek-модель (текущая задача ОСТАЁТСЯ в куче,
//! ключ пережимается каждый тик), целочисленное виртуальное время,
//! списание бюджета в циклах, лаг-клампинг, демоция перерасходовавших.
//!
//! Отличия от прототипа — намеренные:
//!
//! * задачи живут в общей [`crate::arena::Arena`], локальное ядро
//!   получает к ней `&` и работает со слотами, которыми владеет
//!   (контракт: только владелец трогает `task[i]`);
//! * множество задач динамическое (прибытие/убытие), вместо `0..used` —
//!   owned-набор: тик обходит только свои задачи, в т.ч. спящие
//!   (релизы периодов идут и пока задача блокирована);
//! * **фикс #1**: цикл релизов читает `next_release` заново на каждой
//!   итерации (в прототипе условие висело на устаревшей копии —
//!   бесконечный цикл, если `release_fn` всегда `Some`);
//! * **фикс #2**: `wsum` меняется только при успешном push/pop кучи
//!   (в прототипе вес добавлялся до push и протекал при отказе);
//! * **фикс #3**: `set_srt` сбрасывает `demoted`/`job_done` и ставит
//!   дедлайны от `now` (в прототипе наследовалось состояние слота);
//! * прибытие задачи (`arrive`) догоняет пропущенные релизы — это же
//!   делает `wake` для спящих: миссы считаются при любых обстоятельствах.

use crate::arena::{Arena, Location, Sub, THandle};
use crate::heap::Heap;
use crate::key::Key;
use crate::task::Task;
use crate::{Class, DEMOTE_SLICE_NS, FP, MAX_LAG, NONE, Tid};

/// Локальное ядро одного CPU. `N` — ёмкость арен (и каждой кучи).
pub struct Local<'a, const N: usize> {
    pub arena: &'a Arena<N>,
    /// SYS + SRT (не демоционированные): ключ = абсолютный дедлайн.
    rt: Heap<Key, N>,
    /// Честные с лагом >= 0: ключ = виртуальный дедлайн.
    ready: Heap<Key, N>,
    /// Честные с лагом < 0: ключ = v_i (порядок правомочности).
    wait: Heap<Key, N>,
    /// Слоты, которыми владеет этот CPU (включая спящих: их периоды
    /// тикают). Неотсортированный массив: приход/уход редки.
    owned: [Tid; N],
    owned_len: usize,
    /// V(t) честного класса этого CPU, Q20.
    pub v: i64,
    /// Сумма весов честных (ready + wait + текущая, если честная).
    pub wsum: u32,
    pub now: i64,
    /// Текущая задача (в куче остаётся, здесь — только запомненный слот).
    pub current: THandle,
    pub khz: u32,
    pub min_khz: u32,
    /// Поколение на момент последнего dispatch (защита от free/realloc).
    pub current_gen: u32,
    /// The pop model (a kernel that picks through its own dispatcher and
    /// sets `current` itself): the tick charges `current` and leaves it
    /// be. Off — carbon's own model, where the tick picks the next one.
    /// With the tick re-picking under a pop-model kernel, `current` named
    /// a waiting task: the tick charged it instead of the running one,
    /// and the shed skipped it and pushed the RUNNING task to L1, where
    /// no CPU could take it (2026-12-17).
    pub keep_current: bool,
}

impl<'a, const N: usize> Local<'a, N> {
    pub fn new(arena: &'a Arena<N>, min_khz: u32) -> Self {
        Self {
            arena,
            rt: Heap::new(),
            ready: Heap::new(),
            wait: Heap::new(),
            owned: [NONE; N],
            owned_len: 0,
            v: 0,
            wsum: 0,
            now: 0,
            current: THandle { slot: NONE, generation: 0 },
            current_gen: 0,
            keep_current: false,
            khz: min_khz,
            min_khz,
        }
    }

    // ---------- владение ----------

    /// Зарегистрировать прибывший слот в owned-наборе (idempotent).
    fn own(&mut self, slot: Tid) {
        if !self.owned[..self.owned_len].contains(&slot) {
            debug_assert!(self.owned_len < N, "owned overflow");
            if self.owned_len < N {
                self.owned[self.owned_len] = slot;
                self.owned_len += 1;
            }
        }
    }

    /// Убрать слот из owned-набора (задача ушла на другой CPU / вышла).
    pub fn disown(&mut self, slot: Tid) {
        if let Some(p) = self.owned[..self.owned_len].iter().position(|&s| s == slot) {
            self.owned[p] = self.owned[self.owned_len - 1];
            self.owned_len -= 1;
        }
    }

    #[inline]
    fn t(&self, slot: Tid) -> &Task {
        // SAFETY: контракт L0 — слот принадлежит этому CPU.
        unsafe { self.arena.task(slot) }
    }

    #[inline]
    fn tmut(&mut self, slot: Tid) -> &mut Task {
        // SAFETY: контракт L0 — слот принадлежит этому CPU.
        unsafe { self.arena.task(slot) }
    }

    // ---------- ключи ----------

    fn fair_key(t: &Task) -> Key {
        Key { a: t.vd, b: t.tie() }
    }

    fn recompute_vd(&mut self, slot: Tid) {
        let (q, w, bias_ns, vtime) = {
            let t = self.t(slot);
            (
                if t.demoted { DEMOTE_SLICE_NS } else { t.slice_ns },
                t.weight.max(1),
                t.bias_ns,
                t.vtime,
            )
        };
        let inc = (q as i128 * FP as i128 / w as i128) as i64;
        let bias = (bias_ns as i128 * FP as i128 / w as i128) as i64;
        self.tmut(slot).vd = vtime + inc + bias;
    }

    // ---------- очереди ----------

    /// Поставить задачу в подходящую кучу (если ещё не стоит) и
    /// легализовать owned/местоположение. Вызов только владельцем.
    pub fn enqueue(&mut self, h: THandle, cpu: u8) {
        let slot = h.slot;
        if !self.arena.is_live(h) {
            return;
        }
        self.own(slot);
        let queued = self.t(slot).queued_loc();
        if queued.is_some() {
            return;
        }
        let is_fair = self.t(slot).is_fair_now();
        if !is_fair {
            let t = self.t(slot);
            // ключ rt-кучи: эффективный дедлайн (учитывает бусты)
            let k = Key { a: t.effective_deadline(), b: t.tie() };
            if self.rt.push(k, slot) {
                self.tmut(slot).set_queued_loc(Some(Sub::Rt));
                self.arena.set_location(slot, Location::Local, Sub::Rt, cpu);
            }
            return;
        }
        self.recompute_vd(slot);
        let (vt, k) = {
            let t = self.t(slot);
            (
                t.vtime,
                if t.vtime <= self.v {
                    Self::fair_key(t)
                } else {
                    Key { a: t.vtime, b: t.tie() }
                },
            )
        };
        if vt <= self.v {
            if self.ready.push(k, slot) {
                self.tmut(slot).set_queued_loc(Some(Sub::Ready));
                self.wsum += self.t(slot).weight.max(1);
                self.arena.set_location(slot, Location::Local, Sub::Ready, cpu);
            }
        } else if self.wait.push(k, slot) {
            self.tmut(slot).set_queued_loc(Some(Sub::Wait));
            self.wsum += self.t(slot).weight.max(1);
            self.arena.set_location(slot, Location::Local, Sub::Wait, cpu);
        }
    }

    /// Снять задачу со всех локальных куч. `false` — не стояла.
    pub fn dequeue(&mut self, h: THandle) -> bool {
        let slot = h.slot;
        let Some(sub) = self.t(slot).queued_loc() else {
            return false;
        };
        match sub {
            Sub::Rt => {
                self.rt.remove(slot);
            }
            Sub::Ready | Sub::Wait => {
                if sub == Sub::Ready {
                    self.ready.remove(slot);
                } else {
                    self.wait.remove(slot);
                }
                self.wsum = self.wsum.saturating_sub(self.t(slot).weight.max(1));
            }
            Sub::Running => {}
        }
        self.tmut(slot).set_queued_loc(None);
        true
    }

    // ---------- API: жизненный цикл ----------

    /// Прибытие задачи на этот CPU (spawn или миграция из L1 / чужого
    /// wake). Догоняет пропущенные релизы (миссы), клампит лаг.
    pub fn arrive<F>(&mut self, h: THandle, cpu: u8, mut release_fn: F)
    where
        F: FnMut(Tid, u32) -> Option<(u8, u64)>,
    {
        // лаг: не давать новоприбывшему копить больше MAX_LAG кредита
        {
            let floor = self.v - MAX_LAG;
            let t = self.tmut(h.slot);
            if t.vtime < floor {
                t.vtime = floor;
            }
            t.last_cpu = cpu;
            t.local_streak = 0;
        }
        // задача могла получить буст, пока была в L1 / у другого
        // владельца: применить до постановки в кучи
        self.pi_pump_slot(h.slot, cpu);
        self.process_releases(h, &mut release_fn);
        self.enqueue(h, cpu);
    }

    /// Пробуждение спящей задачи владельцем. Кредит ограничен MAX_LAG.
    /// Состояние задания не трогаем: незакрытое остаётся незакрытым,
    /// его закроет `finish_job` или релиз (мисс).
    pub fn wake<F>(&mut self, h: THandle, cpu: u8, mut release_fn: F)
    where
        F: FnMut(Tid, u32) -> Option<(u8, u64)>,
    {
        self.arrive(h, cpu, &mut release_fn);
    }

    /// Уход задачи в блок (сон). Снять с куч, помнить owned (периоды
    /// тикают дальше).
    pub fn block(&mut self, h: THandle, cpu: u8) {
        self.dequeue(h);
        if self.current.slot == h.slot {
            self.current = THandle { slot: NONE, generation: 0 };
        }
        self.arena.set_location(h.slot, Location::Blocked, Sub::Rt, cpu);
    }

    /// Задать SRT-требования (фикс #3: полный сброс состояния задания).
    /// `hist_width_cycles` — ширина бина гистограмм advisor'а: имеет
    /// смысл порядка ожидаемых бюджетов (в циклах), чтобы квантили не
    /// липли к первому бину; 0 → ширина 1.
    pub fn set_srt(
        &mut self,
        slot: Tid,
        period_ns: i64,
        budget_cycles: u64,
        hist_width_cycles: u64,
    ) {
        let now = self.now;
        let t = self.tmut(slot);
        t.class = Class::Srt;
        t.period_ns = period_ns;
        t.demoted = false;
        t.next_release = now;
        t.deadline = now + period_ns;
        t.left = budget_cycles as i64;
        t.budget = budget_cycles;
        t.job_done = true;
        t.job_cycles = 0;
        for h in &mut t.hist {
            *h = crate::advisor::Hist::new(hist_width_cycles);
        }
    }

    // ---------- механика ----------

    /// Списание тактов и времени. Только целые.
    fn charge(&mut self, slot: Tid, delta_ns: i64) {
        let khz = self.khz;
        let cyc = crate::units::ns_to_cyc(delta_ns, khz);
        let fair = self.t(slot).is_fair_now();
        {
            let t = self.tmut(slot);
            t.job_cycles += cyc;
            t.served_ns += delta_ns.unsigned_abs();
            if fair {
                t.vtime += (delta_ns as i128 * FP as i128 / t.weight.max(1) as i128) as i64;
            } else {
                t.left -= cyc as i64;
            }
            // буст списывается с ИНИЦИАТОРОВ (каждый pib-буст — свой
            // инициатор), не с держателя; владелец инициатора может
            // быть другим CPU — тогда заряд лежит в данных задачи,
            // которые трогать нельзя. Поэтому заряд инициатора на
            // ЧУЖОМ CPU не списывается здесь: он будет списан его
            // собственным тиком по своему полю (симметричный протокол
            // «владелец списывает своё»), а дедлайн-истечение буста
            // подхватит pi_pump.
            for b in &mut t.pib {
                if b.owner != NONE && b.charge_ns > 0 {
                    b.charge_ns -= delta_ns;
                    if b.charge_ns < 0 {
                        b.charge_ns = 0;
                    }
                }
            }
        }
        // бустованный не демоционируется: наследование важнее изоляции
        // (как только буст кончится — обычная демоция по исчерпанию)
        let boosted = self.t(slot).is_boosted();
        if !fair && !boosted && self.t(slot).left <= 0 && !self.t(slot).job_done {
            self.demote(slot);
        }
    }

    /// Перевод перерасходовавшего SRT в честный класс (изоляция).
    fn demote(&mut self, slot: Tid) {
        let h = THandle { slot, generation: self.arena.snapshot(slot).generation };
        self.dequeue(h);
        self.tmut(slot).demoted = true;
        let cpu = self.arena.snapshot(slot).cpu;
        self.enqueue(h, cpu);
    }

    /// V(t) продвигается только когда обслуживается честный класс.
    fn advance_v(&mut self, delta_ns: i64) {
        if self.wsum == 0 {
            return;
        }
        self.v += (delta_ns as i128 * FP as i128 / self.wsum as i128) as i64;
        // миграция: у неработающих честных лаг растёт, порядок = по v_i
        while let Some((k, id)) = self.wait.peek() {
            if k.a > self.v {
                break;
            }
            let generation = self.arena.snapshot(id).generation;
            self.wait.pop();
            let h = THandle { slot: id, generation };
            let cpu = self.arena.snapshot(id).cpu;
            self.dequeue(h);
            self.enqueue(h, cpu);
        }
    }

    /// Граница периода: пополнение бюджета, учёт промаха, новый выпуск.
    fn release(&mut self, h: THandle, ty: u8, budget: u64, cpu: u8) {
        let slot = h.slot;
        let was_demoted;
        let was_queued;
        {
            let t = self.tmut(slot);
            if !t.job_done {
                t.misses += 1;
            }
            was_demoted = t.demoted;
            was_queued = t.queued_loc().is_some();
            t.jobs += 1;
            t.job_index += 1;
            t.job_cycles = 0;
            t.job_type = ty;
            t.budget = budget;
            t.left = budget as i64;
            t.job_done = false;
            t.next_release += t.period_ns;
            t.deadline = t.next_release;
            t.demoted = false;
        }
        if was_queued || (was_demoted && self.t(slot).runnable_flag()) {
            // promote_back: снять со старого места и поставить заново
            self.dequeue(h);
            self.enqueue(h, cpu);
        } else if self.arena.snapshot(slot).loc == Location::Blocked
            || self.current.slot == slot
            || self.arena.snapshot(slot).loc == Location::Local
        {
            // спящая или текущая: локация не меняется, но if runnable —
            // переставить (текущая в куче уже стоит — ключи обновятся
            // тиком; спящая не ставится)
            if self.t(slot).runnable_flag() {
                self.enqueue(h, cpu);
            }
        }
    }

    /// Догнать пропущенные релизы задачи (фикс #1: свежее `next_release`
    /// на каждой итерации).
    fn process_releases<F>(&mut self, h: THandle, release_fn: &mut F)
    where
        F: FnMut(Tid, u32) -> Option<(u8, u64)>,
    {
        let slot = h.slot;
        let cpu = self.arena.snapshot(slot).cpu;
        let mut idx = self.t(slot).jobs;
        // период может быть ещё не задан (period_ns == 0) — тогда и
        // релизов нет; проверяем на каждой итерации, состояние живое
        while self.t(slot).period_ns > 0 && self.now >= self.t(slot).next_release {
            match release_fn(slot, idx) {
                Some((ty, b)) => {
                    self.release(h, ty, b, cpu);
                    idx += 1;
                }
                None => {
                    // источник кончился: сдвинуть next_release, чтобы не
                    // крутиться на каждом тике
                    let period = self.t(slot).period_ns;
                    let mut nr = self.t(slot).next_release;
                    let now = self.now;
                    while nr <= now {
                        nr += period;
                    }
                    self.tmut(slot).next_release = nr;
                    break;
                }
            }
        }
    }

    /// Конец задания: вернуть потраченные циклы (гистограмма — наверху).
    /// Конец задания: циклы уходят в гистограммуadvisor'а (шаг 5),
    /// задача блокируется до следующего релиза.
    pub fn finish_job(&mut self, h: THandle, cpu: u8) -> u64 {
        let cyc = self.t(h.slot).job_cycles;
        let ty = self.t(h.slot).job_type as usize;
        {
            let t = self.tmut(h.slot);
            t.job_done = true;
            if ty < crate::task::MAXT {
                t.hist[ty].add(cyc);
            }
        }
        self.block(h, cpu);
        cyc
    }

    /// Выбор следующего потока: O(log n) peek'и, ничего не извлекаем.
    pub fn dispatch(&mut self) -> THandle {
        if let Some((_, id)) = self.rt.peek() {
            let generation = self.arena.snapshot(id).generation;
            return THandle { slot: id, generation };
        }
        if let Some((_, id)) = self.ready.peek() {
            let generation = self.arena.snapshot(id).generation;
            return THandle { slot: id, generation };
        }
        // работосбережение: все переполучили, но простаивать нельзя
        if let Some((_, id)) = self.wait.peek() {
            let generation = self.arena.snapshot(id).generation;
            return THandle { slot: id, generation };
        }
        THandle { slot: NONE, generation: 0 }
    }

    /// Dispatch с пропуском `skip`-задачи (и только её): интеграция
    /// pop-модели ядра — выданная задача стоит в куче (peek-модель
    /// carbon: её ключи пережимает тик), но повторно выбираться не
    /// должна. Вершина-skip временно снимается и возвращается;
    /// пустые после этого кучи — честный провал в следующую по
    /// приоритету (rt → ready → wait).
    pub fn dispatch_skipping(&mut self, skip: Tid) -> THandle {
        if skip == NONE {
            return self.dispatch();
        }
        // (снята ли вершина, куда положить обратно): имя кучи, ключ
        let mut restored: Option<(u8, Key)> = None;
        let mut chosen: Option<Tid> = None;

        // rt: если вершина skip — снять, посмотреть глубже
        if let Some((k, id)) = self.rt.peek() {
            if id == skip {
                let _ = self.rt.pop();
                restored = Some((0, k));
                if let Some((_, id2)) = self.rt.peek() {
                    chosen = Some(id2);
                }
            } else {
                chosen = Some(id);
            }
        }
        // ready: только если rt не дал кандидата (пуст или весь skip)
        if chosen.is_none() {
            if let Some((k, id)) = self.ready.peek() {
                if id == skip {
                    let _ = self.ready.pop();
                    // skip мог быть снят и из rt — вторая снятая
                    // вершина здесь невозможна: задача стоит ровно в
                    // одной куче
                    debug_assert!(restored.is_none() || restored.map(|(h, _)| h) == Some(1).map(|x| x).filter(|_| false).map(|_| 0));
                    restored = Some((1, k));
                    if let Some((_, id2)) = self.ready.peek() {
                        chosen = Some(id2);
                    }
                } else {
                    chosen = Some(id);
                }
            }
        }
        // wait
        if chosen.is_none() {
            if let Some((k, id)) = self.wait.peek() {
                if id == skip {
                    let _ = self.wait.pop();
                    restored = Some((2, k));
                    if let Some((_, id2)) = self.wait.peek() {
                        chosen = Some(id2);
                    }
                } else {
                    chosen = Some(id);
                }
            }
        }
        // вернуть снятую вершину на место
        if let Some((h, k)) = restored {
            let id = skip;
            match h {
                0 => {
                    self.rt.push(k, id);
                }
                1 => {
                    self.ready.push(k, id);
                }
                _ => {
                    self.wait.push(k, id);
                }
            }
        }
        if let Some(id) = chosen {
            let generation = self.arena.snapshot(id).generation;
            return THandle { slot: id, generation };
        }
        THandle { slot: NONE, generation: 0 }
    }

    /// Такт таймера: `delta_ns` прошло с прошлого вызова.
    /// `release_fn(slot, job_index) -> Option<(тип, бюджет_циклов)>`.
    pub fn tick<F>(&mut self, delta_ns: i64, cpu: u8, mut release_fn: F)
    where
        F: FnMut(Tid, u32) -> Option<(u8, u64)>,
    {
        // 0. PI-накачка: применить входящие бусты/снятия ДО списаний,
        //    чтобы заряд тратился в этом же тике
        self.pi_pump(cpu);

        // 1. списать текущему
        if self.current.slot != NONE {
            let slot = self.current.slot;
            let fair = self.t(slot).is_fair_now();
            self.charge(slot, delta_ns);
            if fair {
                self.advance_v(delta_ns);
            }
            // expiry бустов текущей: заряд мог дойти до нуля в этом
            // тике — снимаем немедленно, не дожидаясь pi_pump
            self.pi_expire(slot, cpu);
        }
        self.now += delta_ns;

        // 2. выпуски заданий (обход только своих; фикс #1 — живое
        //    условие цикла, см. process_releases)
        let mut i = 0;
        while i < self.owned_len {
            let slot = self.owned[i];
            if self.t(slot).period_ns > 0 && self.now >= self.t(slot).next_release {
                let generation = self.arena.snapshot(slot).generation;
                self.process_releases(THandle { slot, generation }, &mut release_fn);
            }
            i += 1;
        }

        // 3. если текущий стал неправомочен — вернуть в wait,
        //    иначе пережать его ключ в готовой куче
        if self.current.slot != NONE {
            let slot = self.current.slot;
            if self.t(slot).is_fair_now() {
                let sub = self.t(slot).queued_loc();
                if self.t(slot).vtime > self.v && sub == Some(Sub::Ready) {
                    let generation = self.arena.snapshot(slot).generation;
                    let h = THandle { slot, generation };
                    self.dequeue(h);
                    self.enqueue(h, cpu);
                } else if sub == Some(Sub::Ready) {
                    let k = Self::fair_key(self.t(slot));
                    self.ready.update(slot, k);
                }
            } else if self.t(slot).queued_loc() == Some(Sub::Rt) {
                // rt-текущая: пережать ключ (заряд буста утёк —
                // эффективный дедлайн мог измениться)
                let k = Key { a: self.t(slot).effective_deadline(), b: self.t(slot).tie() };
                self.rt.update(slot, k);
            }
        }

        if !self.keep_current {
            self.current = self.dispatch();
            if self.current.slot != NONE {
                self.current_gen = self.current.generation;
            }
        }
    }

    // ---------- PI: протягивание срочности (шаг 4) ----------

    /// Применить буст непосредственно к задаче (только владелец).
    /// Переключает кучи при смене effective-класса. `ok` — применился.
    pub fn pi_apply_direct(
        &mut self,
        holder: Tid,
        owner: Tid,
        waiter: Tid,
        to: Class,
        deadline: i64,
        charge_ns: i64,
        cpu: u8,
    ) -> bool {
        if holder == NONE || waiter == NONE || owner == NONE {
            return false;
        }
        let h = THandle {
            slot: holder,
            generation: self.arena.snapshot(holder).generation,
        };
        let was_fair = self.t(holder).is_fair_now();
        let was_queued = self.t(holder).queued_loc();
        let p = crate::task::Pib {
            owner,
            waiter,
            to,
            deadline,
            charge_ns,
        };
        if !self.tmut(holder).pi_add(p) {
            return false; // pib переполнен — деградация PI, не ошибка
        }
        // бустованный не демоционируется: восстановить rt-механику,
        // если был демоционирован до буста (как старый propagate)
        self.tmut(holder).demoted = false;
        // списание бюджета при бусте: держатель получает «бесконечный»
        // бюджет до конца буста — изоляция не должна рвать наследование
        if !self.t(holder).is_fair_now() {
            self.tmut(holder).left = i64::MAX / 4;
        }
        let now_fair = self.t(holder).is_fair_now();
        if was_fair != now_fair || was_queued != self.t(holder).queued_loc() {
            // класс метафорически сменился: перекладка между rt/ready
            if was_queued.is_some() {
                self.dequeue(h);
            }
            if self.arena.snapshot(holder).loc != Location::Blocked {
                self.enqueue(h, cpu);
            }
        } else if was_queued == Some(Sub::Rt) {
            // остался rt: пережать ключ (дедлайн мог ужаться)
            let k = Key { a: self.t(holder).effective_deadline(), b: self.t(holder).tie() };
            self.rt.update(holder, k);
        }
        true
    }

    /// Снять буст по waiter'у (только владелец). Перекладка при
    /// возврате в fair-класс. `true` — был такой буст.
    pub fn pi_remove_direct(&mut self, holder: Tid, waiter: Tid, cpu: u8) -> bool {
        let h = THandle {
            slot: holder,
            generation: self.arena.snapshot(holder).generation,
        };
        let was_fair = self.t(holder).is_fair_now();
        let was_queued = self.t(holder).queued_loc();
        if !self.tmut(holder).pi_remove(waiter) {
            return false;
        }
        let now_fair = self.t(holder).is_fair_now();
        if was_fair != now_fair || was_queued != self.t(holder).queued_loc() {
            if was_queued.is_some() {
                self.dequeue(h);
            }
            if self.arena.snapshot(holder).loc != Location::Blocked {
                self.enqueue(h, cpu);
            }
        } else if was_queued == Some(Sub::Rt) {
            let k = Key { a: self.t(holder).effective_deadline(), b: self.t(holder).tie() };
            self.rt.update(holder, k);
        }
        true
    }

    /// Выкачать PI-ячейку слота и применить сообщения (только владелец).
    ///
    /// Self-heal: Boost для мёртвого/чужого waiter'а гасится (waiter
    /// вышел — слот реюзнут или поколение не совпало), Boost/Unboost
    /// для задачи вне владения игнорируется (не наша — ячейка чистится
    /// при новом alloc). Истёкшие по заряду бусты снимаются здесь же.
    pub fn pi_pump_slot(&mut self, slot: Tid, cpu: u8) {
        // тик может вызвать pi_pump для своей задачи; проверить живость
        let snap = self.arena.snapshot(slot);
        if snap.loc == Location::Free {
            return;
        }
        for m in self.arena.pi_take(slot) {
            match m {
                Some(crate::arena::PiMsg::Boost { owner, waiter, to, deadline, charge_ns }) => {
                    // self-heal: waiter должен быть жив и должен быть нашим
                    // (иначе буст от задачи, которая уже ушла/вышла)
                    let wsnap = self.arena.snapshot(waiter);
                    if waiter == NONE
                        || wsnap.loc == Location::Free
                        || (wsnap.loc == Location::Global)
                    {
                        continue; // мёртвый/гуляющий waiter: гасим
                    }
                    self.pi_apply_direct(slot, owner, waiter, to, deadline, charge_ns, cpu);
                }
                Some(crate::arena::PiMsg::Unboost { waiter }) => {
                    self.pi_remove_direct(slot, waiter, cpu);
                }
                None => {}
            }
        }
        // expiry: снять истёкшие по заряду бусты
        self.pi_expire(slot, cpu);
    }

    /// Снять истёкшие по заряду бусты задачи (только владелец).
    /// Вызывается из `pi_pump_slot` и из тика для текущей (её заряд
    /// тратится списанием — до следующего pump она не дождётся).
    pub fn pi_expire(&mut self, slot: Tid, cpu: u8) {
        if !self.t(slot).is_boosted() {
            return;
        }
        let expired: [Tid; crate::task::MAX_PIB] = {
            let mut out = [NONE; crate::task::MAX_PIB];
            let t = self.t(slot);
            for (i, b) in t.pib.iter().enumerate() {
                if b.owner != NONE && b.charge_ns <= 0 {
                    out[i] = b.waiter;
                }
            }
            out
        };
        for w in expired {
            if w != NONE {
                self.pi_remove_direct(slot, w, cpu);
            }
        }
    }

    /// Прокачать PI-ячейки всех своих задач + текущей (вызов в тике).
    pub fn pi_pump(&mut self, cpu: u8) {
        for i in 0..self.owned_len {
            let slot = self.owned[i];
            self.pi_pump_slot(slot, cpu);
        }
    }

    // ---------- метрики ----------

    /// Availability: потребление против выделения, в пермилях.
    pub fn availability(&self, slot: Tid) -> (u16, u16) {
        let t = self.t(slot);
        let total = self.wsum.max(1);
        let alloc = (t.weight as u64 * 1000 / total as u64) as u16;
        let consum = if self.now > 0 {
            (t.served_ns as u128 * 1000 / self.now as u128) as u16
        } else {
            0
        };
        (consum, alloc)
    }

    /// Есть ли готовая работа локально (для решения steal).
    pub fn has_runnable(&self) -> bool {
        !(self.rt.is_empty() && self.ready.is_empty() && self.wait.is_empty())
    }

    /// Число стоящих в кучах (для решения shed).
    pub fn queued_count(&self) -> usize {
        self.rt.len() + self.ready.len() + self.wait.len()
    }

    /// Снять конкретную задачу с куч для передачи в L1 (shed) или
    /// прямого переезда. Возвращает, стояла ли.
    pub fn take_out(&mut self, h: THandle) -> bool {
        self.dequeue(h)
    }

    /// Кандидат на выселение (shed): Idle первыми, затем Fair с
    /// наибольшим vd (наиболее обслуженные), Sys/Srt никогда; спящие
    /// не выселяются — их пробуждение идёт через wake со своим
    /// placement-решением, в L1 они не нужны. Бустованные не
    /// выселяются: чужая срочность не должна теряться при переезде
    /// (буст поедет с задачей через PI-ячейку, но кеш-локальность
    /// держателя важнее).
    pub fn shed_victim(&self) -> Option<Tid> {
        // линейный проход по owned: N мал, вызов редкий (раз в K слайсов)
        let mut best: Option<(u8, i64, Tid)> = None; // (класс-ранг, vd, slot)
        for &slot in &self.owned[..self.owned_len] {
            let t = self.t(slot);
            if self.current.slot == slot {
                continue; // текущую не выселяем
            }
            if !t.runnable {
                continue; // спящая: не кандидат
            }
            if t.is_boosted() {
                continue; // держит чужую срочность: не трогаем
            }
            let rank = match t.class {
                Class::Sys | Class::Srt => continue, // никогда
                Class::Idle => 0,
                Class::Fair => 1,
            };
            let better = match best {
                None => true,
                Some((br, bv, _)) => rank < br || (rank == br && t.vd > bv),
            };
            if better {
                best = Some((rank, t.vd, slot));
            }
        }
        best.map(|(_, _, s)| s)
    }
}
