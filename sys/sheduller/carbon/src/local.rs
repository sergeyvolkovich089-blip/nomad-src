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
//!   делает `wake` для спящих: миссы считаются при любых обстоятельствах;
//! * V(t) — среднее `v_i` по весам, а не интеграл от прошлого: приход и
//!   уход задачи с лагом сдвигают её (EEVDF, стратегия 1). Без этого
//!   долг ушедшей оставался кредитом у остальных, и каждый новичок
//!   вставал позади них (2026-12-22).

use crate::arena::{Arena, Location, Sub, THandle};
use crate::heap::Heap;
use crate::key::Key;
use crate::task::Task;
use crate::{Class, FP, LAG_NS, NONE, RT_LIMIT_NS, RT_WINDOW_NS, Tid};

/// V(t) past this is moved back to zero (see `Local::rebase`): in Q20 it
/// runs out of an i64 in hours, and the order of the tasks with it.
const V_REBASE: i64 = 1 << 60;

/// What a task keeps while it is in no queue: asleep, or on its way to
/// another CPU. Nothing here depends on the CPU it left.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Carry {
    /// Service the task is owed, ns; below zero — it got more than its share.
    pub lag_ns: i64,
    /// The end of its real-time period and the budget left in it, cycles.
    pub deadline: i64,
    pub left: i64,
    /// When it left the queue.
    pub at: i64,
    /// How long it usually runs before it sleeps, ns; 0 — not known.
    pub burst_ns: i64,
}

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
    /// Since the running task took the CPU another one has come, or its
    /// class has changed: its request no longer holds the others off
    /// (`must_yield`).
    contested: bool,
    /// The real-time service of the current window.
    rt_since: i64,
    rt_used: i64,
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
            contested: false,
            rt_since: 0,
            rt_used: 0,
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

    /// The tasks of this CPU, the running one included, in no order.
    pub fn owned(&self) -> &[Tid] {
        &self.owned[..self.owned_len]
    }

    // ---------- ключи ----------

    fn fair_key(t: &Task) -> Key {
        Key { a: t.vd, b: t.since }
    }

    /// Ключ wait-кучи: когда V(t) дойдёт до задачи.
    fn wait_key(t: &Task) -> Key {
        Key { a: t.vtime, b: t.since }
    }

    /// Ключ rt-кучи: эффективный дедлайн (учитывает бусты).
    fn rt_key(t: &Task) -> Key {
        Key { a: t.effective_deadline(), b: t.since }
    }

    /// Virtual time of `ns` of service at weight `w`.
    fn virt(ns: i64, w: u32) -> i64 {
        (ns as i128 * FP as i128 / w.max(1) as i128) as i64
    }

    fn recompute_vd(&mut self, slot: Tid) {
        let (q, w, bias_ns, vtime) = {
            let t = self.t(slot);
            (
                t.request_ns(),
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
        let weight = self.t(slot).weight.max(1);
        if !is_fair {
            let k = Self::rt_key(self.t(slot));
            if self.rt.push(k, slot) {
                self.tmut(slot).set_queued_loc(Some(Sub::Rt));
                self.arena.set_location(slot, Location::Local, Sub::Rt, cpu);
            }
            return;
        }
        let (v, others) = (self.v, self.wsum);
        // Virtual time stood still while the task was not fair (real-time,
        // boosted) or not here: the credit is limited.
        let floor = v.saturating_sub(Self::virt(Self::before_join(LAG_NS, weight, others), weight));
        let t = self.tmut(slot);
        if others > 0 {
            t.vtime = t.vtime.max(floor);
        }
        let vtime = t.vtime;
        // A request lasts until it is served: leaving the CPU halfway
        // does not send the task to the back.
        if vtime >= t.vd {
            self.recompute_vd(slot);
        }
        // The task moves V(t) towards itself; alone, it is owed nothing.
        let after = if others > 0 { v - Self::part(v - vtime, weight, others + weight) } else { vtime };
        if self.place_fair(slot, vtime <= after, cpu) {
            self.v = after;
            self.wsum += weight;
        }
    }

    /// `x * w / of`, rounded towards zero.
    fn part(x: i64, w: u32, of: u32) -> i64 {
        (x as i128 * w as i128 / of as i128) as i64
    }

    /// The service to be owed before joining the weights `others`, so
    /// that `lag` of it is left after: the join moves V(t).
    fn before_join(lag: i64, weight: u32, others: u32) -> i64 {
        lag.saturating_add(if others > 0 { Self::part(lag, weight, others) } else { 0 })
    }

    /// Puts a fair task into the heap of its side of V(t).
    fn place_fair(&mut self, slot: Tid, ready: bool, cpu: u8) -> bool {
        let t = self.t(slot);
        let (k, sub) = if ready { (Self::fair_key(t), Sub::Ready) } else { (Self::wait_key(t), Sub::Wait) };
        let heap = if ready { &mut self.ready } else { &mut self.wait };
        let done = heap.push(k, slot);
        if done {
            self.tmut(slot).set_queued_loc(Some(sub));
            self.arena.set_location(slot, Location::Local, sub, cpu);
        }
        done
    }

    /// Снять задачу со всех локальных куч. `false` — не стояла.
    pub fn dequeue(&mut self, h: THandle) -> bool {
        let slot = h.slot;
        let Some(sub) = self.t(slot).queued_loc() else {
            return false;
        };
        let weight = self.t(slot).weight.max(1);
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
                self.wsum = self.wsum.saturating_sub(weight);
                // V(t) stays the mean of those who are left.
                if self.wsum > 0 {
                    self.v += Self::part(self.v - self.t(slot).vtime, weight, self.wsum);
                }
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
        // кредит новоприбывшего ограничит enqueue (LAG_NS); запрос новый
        {
            let now = self.now;
            let t = self.tmut(h.slot);
            t.vd = t.vtime;
            t.since = now;
            t.came_at = now;
            t.last_cpu = cpu;
            t.local_streak = 0;
        }
        self.contested = true;
        // задача могла получить буст, пока была в L1 / у другого
        // владельца: применить до постановки в кучи
        self.pi_pump_slot(h.slot, cpu);
        self.process_releases(h, &mut release_fn);
        self.enqueue(h, cpu);
    }

    /// Пробуждение спящей задачи владельцем. Кредит ограничен LAG_NS.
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

    /// Puts on this CPU a task that was in no queue: a new one, one that
    /// woke, one from another CPU. A sleeper's debt runs off with the
    /// time it slept; its credit does not grow. Its request is as long as
    /// it usually runs, so a short job comes early (it costs nobody
    /// anything: a task that runs past its share is no longer eligible).
    pub fn join(&mut self, h: THandle, cpu: u8, c: Carry) {
        let (v, now, others) = (self.v, self.now, self.wsum);
        let t = self.tmut(h.slot);
        let weight = t.weight.max(1);
        let lag = if c.lag_ns < 0 {
            // At the rate it would have been owed service here.
            let slept = Self::part((now - c.at).max(0), weight, others + weight);
            c.lag_ns.saturating_add(slept).min(0)
        } else {
            c.lag_ns
        };
        t.vtime = v - Self::virt(Self::before_join(lag, weight, others), weight);
        t.vd = t.vtime; // a new request
        t.burst_ns = if c.burst_ns > 0 { c.burst_ns } else { i64::MAX };
        t.served_ns = 0; // counts from here: `request_ns`, `is_busy`
        t.since = now;
        t.came_at = now;
        t.last_cpu = cpu;
        t.local_streak = 0;
        t.runnable = true;
        if t.class == Class::Srt {
            // The constant-bandwidth rule: the period goes on with the
            // budget it has left, unless that is more than the task's
            // rate allows for the rest of it.
            let (rest, period) = (c.deadline - now, t.period_ns);
            let over = c.left as i128 * period as i128 > rest as i128 * t.budget as i128;
            let (deadline, left) = if rest <= 0 || rest > period || over {
                (now + period, t.budget as i64)
            } else {
                (c.deadline, c.left)
            };
            t.deadline = deadline;
            t.next_release = deadline;
            t.left = left;
            t.job_done = false;
            t.demoted = left <= 0;
        } else if t.class == Class::Fair {
            // A real-time task for a while (it inherited the priority of
            // one that waits for it) finds its period where it left it.
            (t.deadline, t.left) = (c.deadline, c.left);
        }
        self.contested = true;
        self.enqueue(h, cpu);
    }

    /// Takes the task off this CPU: it sleeps, moves, or changes class.
    /// The answer goes to the `join` that brings it back.
    pub fn leave(&mut self, h: THandle) -> Carry {
        let t = self.t(h.slot);
        let lag = (self.v - t.vtime) as i128 * t.weight.max(1) as i128 / FP as i128;
        // Virtual time stood still for a real-time task: it is owed nothing.
        let most = if t.is_fair_now() { LAG_NS } else { 0 };
        let carry = Carry {
            lag_ns: lag.clamp(-LAG_NS as i128, most as i128) as i64,
            deadline: t.deadline,
            left: t.left,
            at: self.now,
            burst_ns: if t.is_busy() { 0 } else { t.burst_ns },
        };
        self.dequeue(h);
        if self.current == h {
            self.current = THandle { slot: NONE, generation: 0 };
        }
        self.disown(h.slot);
        carry
    }

    /// [`Self::leave`] for a task that goes to sleep: how long it ran
    /// tells how long it will next time.
    pub fn sleep(&mut self, h: THandle) -> Carry {
        let t = self.t(h.slot);
        let ran = (t.served_ns as i64).min(t.slice_ns);
        let burst_ns = (t.burst_ns.min(t.slice_ns) + ran) / 2;
        Carry { burst_ns: burst_ns.max(1), ..self.leave(h) }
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
        // Among the fair ones it is owed nothing: virtual time stood
        // still for it while it was real-time.
        let v = self.v;
        let t = self.tmut(slot);
        t.demoted = true;
        t.vtime = t.vtime.max(v);
        t.vd = t.vtime;
        let cpu = self.arena.snapshot(slot).cpu;
        self.contested = true;
        self.enqueue(h, cpu);
    }

    /// `delta_ns` of the running task: its budget or virtual time, V(t),
    /// the real-time share, the clock.
    pub fn advance(&mut self, delta_ns: i64) {
        if self.current.slot != NONE {
            let slot = self.current.slot;
            let fair = self.t(slot).is_fair_now();
            self.charge(slot, delta_ns);
            if fair {
                self.advance_v(delta_ns);
            } else {
                self.rt_used += delta_ns;
            }
        }
        self.now += delta_ns;
        if self.now - self.rt_since >= RT_WINDOW_NS {
            self.rt_since = self.now;
            self.rt_used = 0;
        }
    }

    /// [`Self::advance`] by the clock all CPUs share: `now` is its reading.
    pub fn advance_to(&mut self, now: i64) {
        let delta = now - self.now;
        if delta > 0 {
            // Longer than a second is a machine that was stopped.
            self.advance(delta.min(1_000_000_000));
            self.now = now;
        }
    }

    /// V(t) продвигается только когда обслуживается честный класс.
    fn advance_v(&mut self, delta_ns: i64) {
        if self.wsum == 0 {
            return;
        }
        self.v += Self::virt(delta_ns, self.wsum);
        if self.v > V_REBASE {
            self.rebase();
        }
    }

    /// Moves V(t) back to zero and everything measured by it along.
    fn rebase(&mut self) {
        let base = core::mem::take(&mut self.v);
        for i in 0..self.owned_len {
            let t = self.tmut(self.owned[i]);
            t.vtime = t.vtime.saturating_sub(base);
            t.vd = t.vd.saturating_sub(base);
        }
        let back = |k: Key| Key { a: k.a.saturating_sub(base), b: k.b };
        self.ready.shift(back);
        self.wait.shift(back);
    }

    /// Puts the heads of the two fair heaps on their sides of V(t): it
    /// goes forward as the tasks are served, and back when one leaves in
    /// debt.
    fn sort_out(&mut self) {
        while let Some((k, id)) = self.wait.peek()
            && k.a <= self.v
        {
            self.wait.pop();
            self.place_fair(id, true, self.arena.snapshot(id).cpu);
        }
        while let Some((_, id)) = self.ready.peek()
            && self.t(id).vtime > self.v
        {
            self.ready.pop();
            self.place_fair(id, false, self.arena.snapshot(id).cpu);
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
            // The budget is checked at ticks: what ran over is paid here.
            t.left = budget as i64 + t.left.min(0);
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

    /// The queued task to run next, `skip` left out: real-time first, then
    /// the fair ones by virtual deadline, those owed service before those
    /// that had more than their share (работосбережение: простаивать
    /// нельзя). Past its limit real-time waits behind the fair ones until
    /// the window ends.
    pub fn best(&mut self, skip: Tid) -> Option<Tid> {
        self.sort_out();
        let top = |h: &Heap<Key, N>| h.peek_except(skip).map(|(_, id)| id);
        let rt = top(&self.rt);
        let fair = || top(&self.ready).or_else(|| top(&self.wait));
        if self.rt_used >= RT_LIMIT_NS { fair().or(rt) } else { rt.or_else(fair) }
    }

    fn handle(&self, slot: Option<Tid>) -> THandle {
        match slot {
            Some(slot) => THandle { slot, generation: self.arena.snapshot(slot).generation },
            None => THandle { slot: NONE, generation: 0 },
        }
    }

    /// Выбор следующего потока: O(1) peek'и, ничего не извлекаем.
    pub fn dispatch(&mut self) -> THandle {
        let next = self.best(NONE);
        self.handle(next)
    }

    /// Dispatch с пропуском `skip`-задачи (и только её): выданная задача
    /// стоит в куче (peek-модель carbon: её ключи пережимает тик), но
    /// повторно выбираться не должна.
    pub fn dispatch_skipping(&mut self, skip: Tid) -> THandle {
        let next = self.best(skip);
        self.handle(next)
    }

    /// `h`, chosen by the kernel's dispatcher, takes the CPU.
    pub fn start(&mut self, h: THandle) {
        self.current = h;
        self.contested = false;
        self.tmut(h.slot).since = self.now;
    }

    /// The running task leaves the CPU and waits for it again.
    pub fn stop(&mut self) {
        let slot = self.current.slot;
        if slot != NONE {
            self.settle();
            self.tmut(slot).since = self.now;
            self.rekey(slot);
            self.current = THandle { slot: NONE, generation: 0 };
        }
    }

    /// Puts the running task where its use of the CPU has brought it: a
    /// new real-time key, or the next request after a served one. A system
    /// task takes turns with its equals.
    pub fn settle(&mut self) {
        let slot = self.current.slot;
        if slot == NONE {
            return;
        }
        let now = self.now;
        let t = self.tmut(slot);
        if t.is_fair_now() {
            if t.vtime >= t.vd {
                t.since = now;
                self.recompute_vd(slot);
            }
        } else if now - t.since >= t.slice_ns {
            t.since = now;
        }
        self.rekey(slot);
    }

    /// Tells the heap the task's present key.
    fn rekey(&mut self, slot: Tid) {
        let t = self.t(slot);
        match t.queued_loc() {
            Some(Sub::Rt) => self.rt.update(slot, Self::rt_key(t)),
            Some(Sub::Ready) => self.ready.update(slot, Self::fair_key(t)),
            Some(Sub::Wait) => self.wait.update(slot, Self::wait_key(t)),
            _ => false,
        };
    }

    /// Whether the running task must give the CPU away (the question of
    /// every tick). A fair task keeps it for the length of its request,
    /// unless a better class waits or a task has come meanwhile.
    pub fn must_yield(&mut self) -> bool {
        let cur = self.current.slot;
        if cur == NONE {
            return self.best(NONE).is_some();
        }
        let t = self.t(cur);
        let turn = t.is_fair_now() && t.vtime < t.vd && !self.contested;
        self.settle();
        match self.best(NONE) {
            Some(b) if b != cur => !(turn && self.t(b).is_fair_now()),
            _ => false,
        }
    }

    /// Whether the arrival `slot` takes the CPU at once, without waiting
    /// for the tick: real-time from a fair task, the earlier deadline of
    /// two, a more important fair task that is owed service.
    pub fn preempts(&self, slot: Tid) -> bool {
        let cur = self.current.slot;
        if cur == NONE || cur == slot {
            return false;
        }
        let (a, c) = (self.t(slot), self.t(cur));
        match (a.queued_loc(), c.queued_loc()) {
            (Some(Sub::Rt), Some(Sub::Rt)) => Self::rt_key(a) < Self::rt_key(c),
            (Some(Sub::Rt), _) => self.rt_used < RT_LIMIT_NS,
            (Some(Sub::Ready), Some(Sub::Ready | Sub::Wait)) => a.weight > c.weight && a.vd < c.vd,
            _ => false,
        }
    }

    /// The running task gives up the rest of its turn as if it had used
    /// it: the budget of this period, then its request among the fair
    /// ones — whoever it waits for may be of any class. A system task
    /// goes behind its equals.
    pub fn yield_turn(&mut self) {
        let h = self.current;
        if h.slot == NONE {
            return;
        }
        let t = self.tmut(h.slot);
        if t.class == Class::Srt && !t.is_boosted() && !t.demoted {
            t.left = t.left.min(0);
            self.demote(h.slot);
        }
        if self.t(h.slot).is_fair_now() {
            let cpu = self.arena.snapshot(h.slot).cpu;
            self.dequeue(h);
            let t = self.tmut(h.slot);
            t.vtime = t.vtime.max(t.vd);
            self.enqueue(h, cpu);
        } else {
            self.tmut(h.slot).since = self.now;
            self.rekey(h.slot);
        }
    }

    /// Of the tasks that have waited `min_ns` or came at `since` or later
    /// the one that has waited longest: the one to give to another CPU.
    pub fn longest_waiting(&self, min_ns: i64, since: i64) -> Option<Tid> {
        let queued = self.owned[..self.owned_len].iter().copied();
        queued
            .filter(|&s| s != self.current.slot && self.t(s).queued_loc().is_some())
            .filter(|&s| {
                let at = self.t(s).since;
                self.now - at >= min_ns || at >= since
            })
            .min_by_key(|&s| self.t(s).since)
    }

    /// The queued tasks that use the CPU in earnest ([`Task::is_busy`]).
    fn busy(&self) -> impl Iterator<Item = Tid> + '_ {
        let queued = self.owned[..self.owned_len].iter().copied();
        queued.filter(|&s| self.t(s).queued_loc().is_some() && self.t(s).is_busy())
    }

    /// Their weight, the running one included: what the CPUs compare to
    /// share the work. Short jobs do not count: they come and go, and a
    /// heavy task would move away from each of them.
    pub fn busy_weight(&self) -> u32 {
        self.busy().map(|s| self.t(s).weight).sum()
    }

    /// The one of them that has been on this CPU the longest.
    pub fn oldest_busy(&self) -> Option<Tid> {
        self.busy().min_by_key(|&s| self.t(s).came_at)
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
        let ran = self.current.slot;
        self.advance(delta_ns);
        if ran != NONE {
            // expiry бустов текущей: заряд мог дойти до нуля в этом
            // тике — снимаем немедленно, не дожидаясь pi_pump
            self.pi_expire(ran, cpu);
        }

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

        // 3. место текущего после того, что он получил. A kernel with its
        // own dispatcher asks `must_yield`: settled here, a served request
        // would be renewed before the question.
        if !self.keep_current {
            self.settle();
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
            let k = Key { a: self.t(holder).effective_deadline(), b: self.t(holder).since };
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
            let k = Key { a: self.t(holder).effective_deadline(), b: self.t(holder).since };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;
    use std::vec::Vec;

    const MS: i64 = 1_000_000;

    /// xorshift64*: the same run every time.
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
        }
    }

    /// A queue under a kernel's dispatcher.
    struct Machine {
        q: Local<'static, 64>,
        asleep: Vec<(Class, u32, Carry)>,
        /// The order the tasks ran in, by their numbers.
        log: Vec<(usize, i64)>,
        number: [usize; 64],
        next: usize,
    }

    impl Machine {
        fn new(v: i64) -> Self {
            let arena: &'static Arena<64> = Box::leak(Box::new(Arena::new()));
            let mut q = Local::new(arena, 1_000_000);
            q.keep_current = true;
            q.v = v;
            Self { q, asleep: Vec::new(), log: Vec::new(), number: [0; 64], next: 0 }
        }

        fn join(&mut self, class: Class, weight: u32, c: Carry) {
            let (h, _) = self.q.arena.alloc(0, 0).unwrap();
            let t = self.q.tmut(h.slot);
            (t.class, t.weight, t.slice_ns) = (class, weight, 3 * MS);
            (t.period_ns, t.budget) = if class == Class::Srt { (8 * MS, 2_400_000) } else { (0, 0) };
            self.number[h.slot as usize] = self.next;
            self.next += 1;
            self.q.join(h, 0, c);
        }

        fn queued(&self) -> Vec<Tid> {
            self.q.owned[..self.q.owned_len].to_vec()
        }

        fn sleep(&mut self) {
            let h = self.q.current;
            let (class, weight) = (self.q.t(h.slot).class, self.q.t(h.slot).weight);
            let carry = self.q.sleep(h);
            self.q.arena.free(h);
            self.asleep.push((class, weight, carry));
        }

        fn wake(&mut self, i: usize) {
            let (class, weight, carry) = self.asleep.swap_remove(i);
            self.join(class, weight, carry);
        }

        fn pick(&mut self) {
            let next = self.q.dispatch();
            if next.slot != NONE {
                self.q.start(next);
                self.log.push((self.number[next.slot as usize], self.q.now));
            }
        }

        fn tick(&mut self, ns: i64) {
            self.q.tick(ns, 0, |_, _| Some((0, 2_400_000)));
        }

        /// The books balance: nobody is owed what nobody owes.
        fn check(&mut self) {
            let _ = self.q.best(NONE);
            let (mut lag, mut wsum) = (0i128, 0);
            for slot in self.queued() {
                let t = self.q.t(slot);
                if t.is_fair_now() {
                    wsum += t.weight;
                    lag += (self.q.v - t.vtime) as i128 * t.weight as i128;
                }
            }
            assert_eq!(wsum, self.q.wsum);
            assert!(lag.abs() / (FP as i128) <= 1_000, "the lags sum up to {} ns", lag / FP as i128);
            if let Some((_, slot)) = self.q.ready.peek() {
                assert!(self.q.t(slot).vtime <= self.q.v);
            }
            if let Some((_, slot)) = self.q.wait.peek() {
                assert!(self.q.t(slot).vtime > self.q.v);
                // Up to the rounding, somebody is always eligible.
                assert!(!self.q.ready.is_empty() || self.q.t(slot).vtime - self.q.v < FP);
            }
        }

        fn step(&mut self, r: &mut Rng) {
            if self.q.current.slot == NONE {
                self.pick();
            }
            self.tick(50_000 + r.below(950_000) as i64);
            let running = self.q.current.slot != NONE;
            match r.below(10) {
                0 | 1 if running => self.sleep(),
                2 | 3 if !self.asleep.is_empty() => {
                    let i = r.below(self.asleep.len() as u64) as usize;
                    self.wake(i);
                }
                4 if running => {
                    self.q.yield_turn();
                    self.q.stop();
                }
                _ => {}
            }
            if self.q.must_yield() {
                self.q.stop();
                self.pick();
            }
        }
    }

    fn crowd(m: &mut Machine, r: &mut Rng) {
        for i in 0..12 {
            let class = [Class::Fair, Class::Fair, Class::Srt][i % 3];
            m.join(class, 8 << r.below(8), Carry::default());
        }
    }

    /// V(t) is the mean of the tasks' virtual times whatever they do.
    #[test]
    fn the_lags_sum_up_to_zero() {
        for seed in 1..=8 {
            let (mut m, mut r) = (Machine::new(0), Rng(seed));
            crowd(&mut m, &mut r);
            for _ in 0..20_000 {
                m.step(&mut r);
                m.check();
            }
        }
    }

    /// A server that inherits a real-time priority with each request has
    /// one budget a period, not one a request.
    #[test]
    fn a_spell_as_a_fair_task_refills_no_budget() {
        let mut m = Machine::new(0);
        m.join(Class::Srt, 1024, Carry::default());
        m.pick();
        m.tick(MS);
        m.sleep();
        let (_, weight, before) = m.asleep.pop().unwrap();
        assert_eq!(before.left, 1_400_000);
        m.join(Class::Fair, weight, before);
        m.pick();
        m.tick(MS);
        m.sleep();
        let (_, _, after) = m.asleep.pop().unwrap();
        assert_eq!((after.deadline, after.left), (before.deadline, before.left));
    }

    /// Moving V(t) back to zero changes nobody's place.
    #[test]
    fn the_rebase_keeps_the_order() {
        let run = |v: i64| {
            let (mut m, mut r) = (Machine::new(v), Rng(7));
            crowd(&mut m, &mut r);
            for _ in 0..5_000 {
                m.step(&mut r);
                m.check();
            }
            (m.log, m.q.v)
        };
        let (plain, _) = run(0);
        let (moved, v) = run(V_REBASE - 1000 * FP);
        assert!(v < V_REBASE / 2, "V(t) was not moved");
        assert_eq!(plain, moved);
    }

    /// Two weeks of a busy CPU: the least weight makes V(t) run fastest.
    #[test]
    fn virtual_time_does_not_run_out() {
        let mut m = Machine::new(0);
        m.join(Class::Fair, 8, Carry::default());
        m.join(Class::Fair, 8, Carry::default());
        let mut ran = [0i64; 2];
        for _ in 0..14 * 24 * 3600 {
            if m.q.current.slot == NONE || m.q.must_yield() {
                m.q.stop();
                m.pick();
            }
            ran[m.number[m.q.current.slot as usize]] += 1;
            m.tick(1000 * MS);
        }
        m.check();
        assert!((ran[0] - ran[1]).abs() <= 1, "{ran:?} s");
    }
}
