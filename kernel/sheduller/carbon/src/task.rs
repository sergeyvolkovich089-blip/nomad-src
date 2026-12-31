//! Данные задачи. Как `Task` прототипа, плюс SMP-поля: `home` (ядро,
//! выпустившее), `last_cpu` (последний исполнитель), `tids` для трассировки.
//!
//! Буст (шаг 4): вместо одиночной метки держателя — массив активных
//! бустов `pib` (priority-inheritance blocks, до 4: столько же, сколько
//! типов заданий MAXT). Каждый буст несёт своего инициатора (waiter),
//! дедлайн его задания и собственный заряд времени — держатель может
//! удерживать ресурсы для нескольких ждущих одновременно, и списание
//! идёт с каждого инициатора независимо. Эффективный класс держателя
//! **вычисляется** (`effective_class`) из pib, а не перезаписывается:
//! класс-поле остаётся исходным, unboost не может его потерять.

use crate::{Class, Tid, NONE};

/// Максимальное число типов заданий на поток (как в прототипе).
pub const MAXT: usize = 4;

/// Максимальное число одновременно активных бустов на держателе.
pub const MAX_PIB: usize = 4;

/// Один активный буст приоритета на держателе.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pib {
    /// Инициатор цепочки: с него списывается заряд.
    pub owner: Tid,
    /// Прямой waiter (для снятия по конкретному wait_on).
    pub waiter: Tid,
    /// Класс инициатора (до чего бустим).
    pub to: Class,
    /// Дедлайн инициатора на момент буста (срочность тянется к держателю).
    pub deadline: i64,
    /// Заряд буста, нс; тратится на исполнении держателя.
    pub charge_ns: i64,
}

impl Pib {
    pub const fn empty() -> Self {
        Self {
            owner: NONE,
            waiter: NONE,
            to: Class::Idle,
            deadline: 0,
            charge_ns: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Task {
    pub class: Class,
    pub prio: u8,
    /// Приоритет в конвенции ядра: меньше — важнее (для advisor).
    pub weight: u32,
    /// Запрашиваемый квант: короче => раньше виртуальный дедлайн.
    pub slice_ns: i64,
    /// How long the task usually runs before it sleeps, ns; `i64::MAX` —
    /// not known. See [`Self::request_ns`].
    pub burst_ns: i64,
    /// Смещение батча, ограничено.
    pub bias_ns: i64,

    // ---- ось важности (fair) ----
    /// Виртуальное время v_i, Q20.
    pub vtime: i64,
    /// Виртуальный дедлайн, Q20.
    pub vd: i64,
    /// Полное обслуживание в нс — для тай-брейка и статистики.
    pub served_ns: u64,

    // ---- ось срочности (rt) ----
    pub period_ns: i64,
    /// Бюджет циклов на задание текущего типа.
    pub budget: u64,
    /// Остаток бюджета, циклов.
    pub left: i64,
    /// Абсолютный дедлайн, нс.
    pub deadline: i64,
    /// Следующий выпуск задания, нс.
    pub next_release: i64,
    /// Индекс выпущенного задания (для паттерна GOP).
    pub job_index: u32,
    pub job_type: u8,
    /// Циклов потрачено текущим заданием.
    pub job_cycles: u64,
    pub job_done: bool,
    /// Переведён в честный класс за перерасход (изоляция).
    pub demoted: bool,

    // ---- буст: массив активных наследований (шаг 4) ----
    /// Активные бусты. Пишет только владелец слота (данные задачи —
    /// эксклюзивны); транспорт между CPU — `arena::PiCell`.
    pub pib: [Pib; MAX_PIB],

    // ---- advisor: гистограммы исполнения (шаг 5) ----
    /// Гистограммы циклов по типам заданий. Ездят со слотом (данные
    /// задачи): пополняет текущий владелец в `finish_job`, читает
    /// медленный путь advisor'а (тоже владелец — конфликтов нет).
    pub hist: [crate::advisor::Hist; MAXT],

    // ---- SMP ----
    /// Ядро-эмитент задачи (для статистики/балансировки).
    pub home: u8,
    /// Последнее исполнявшее ядро.
    pub last_cpu: u8,
    /// Сколько заданий исполнено на этом CPU без перерыва
    /// (для решения «пора ли выгружать в L1»).
    pub local_streak: u32,

    // ---- состояние в L0 ----
    /// Готова ли исполняться (не спит).
    pub runnable: bool,
    /// Since when the task has been waiting for the CPU or, running, has
    /// had its present turn, ns. Equal keys go in this order: the least
    /// served first, as it was, let a newcomer hold the CPU against an
    /// equal system task until it caught up with all its past.
    pub since: i64,
    /// When it came to this CPU.
    pub came_at: i64,
    /// Где стоит в локальных кучах: 0 нигде, 1 rt, 2 ready, 3 wait,
    /// 4 running (зеркало `arena::Sub`, но Copy-примитив).
    pub queued: u8,

    // ---- статистика ----
    pub jobs: u32,
    pub misses: u32,
}

impl Task {
    pub const fn empty() -> Self {
        Self {
            class: Class::Idle,
            prio: 0,
            weight: 1,
            slice_ns: 3_000_000,
            burst_ns: i64::MAX,
            bias_ns: 0,
            vtime: 0,
            vd: 0,
            served_ns: 0,
            period_ns: 0,
            budget: 0,
            left: 0,
            deadline: 0,
            next_release: 0,
            job_index: 0,
            job_type: 0,
            job_cycles: 0,
            job_done: true,
            demoted: false,
            pib: [
                Pib::empty(),
                Pib::empty(),
                Pib::empty(),
                Pib::empty(),
            ],
            hist: [
                crate::advisor::Hist::new(1),
                crate::advisor::Hist::new(1),
                crate::advisor::Hist::new(1),
                crate::advisor::Hist::new(1),
            ],
            home: 0,
            last_cpu: 0,
            local_streak: 0,
            runnable: false,
            since: 0,
            came_at: 0,
            queued: 0,
            jobs: 0,
            misses: 0,
        }
    }

    /// Где стоит в кучах L0 (зеркало `arena::Sub`).
    #[inline]
    pub fn queued_loc(&self) -> Option<crate::arena::Sub> {
        match self.queued {
            0 => None,
            1 => Some(crate::arena::Sub::Rt),
            2 => Some(crate::arena::Sub::Ready),
            3 => Some(crate::arena::Sub::Wait),
            _ => Some(crate::arena::Sub::Running),
        }
    }

    /// Запомнить место в кучах L0 (None — нигде).
    #[inline]
    pub fn set_queued_loc(&mut self, sub: Option<crate::arena::Sub>) {
        self.queued = match sub {
            None => 0,
            Some(crate::arena::Sub::Rt) => 1,
            Some(crate::arena::Sub::Ready) => 2,
            Some(crate::arena::Sub::Wait) => 3,
            Some(crate::arena::Sub::Running) => 4,
        };
    }

    /// Готова ли исполняться (не спит и не вышла).
    #[inline]
    pub fn runnable_flag(&self) -> bool {
        self.runnable
    }

    /// The length of the task's next request, ns: after it woke as long
    /// as it usually runs, so a short job gets an early deadline; a task
    /// that has run longer than that asks for full slices.
    #[inline]
    pub fn request_ns(&self) -> i64 {
        let slice = if self.demoted { crate::DEMOTE_SLICE_NS } else { self.slice_ns };
        if self.served_ns as i64 >= self.burst_ns { slice } else { slice.min(self.burst_ns) }
    }

    /// Whether the task uses the CPU in earnest: it has run a full slice
    /// without a sleep, or nothing is known of it.
    #[inline]
    pub fn is_busy(&self) -> bool {
        self.burst_ns == i64::MAX || self.served_ns as i64 >= self.slice_ns
    }

    /// Тай-брейк очереди L1: наименее обслуженный, нормированный на вес,
    /// нс. Без множителя Q20: с ним число переполнялось за 2.4 часа работы.
    #[inline]
    pub fn tie(&self) -> i64 {
        (self.served_ns / self.weight.max(1) as u64) as i64
    }

    /// Fair-класс для механики локального ядра: честные, фоновые и
    /// демоционированные SRT обслуживаются по виртуальному времени.
    /// Буст учитывается: бустованная в Sys/Srt считается rt-классом.
    ///
    /// Метку `demoted` здесь не проверяли: перерасходовавшая SRT
    /// возвращалась в rt-кучу, и бюджет ничего не ограничивал (2026-12-22).
    #[inline]
    pub fn is_fair_now(&self) -> bool {
        match self.effective_class() {
            Class::Fair | Class::Idle => true,
            Class::Srt => self.demoted,
            Class::Sys => false,
        }
    }

    /// Есть ли активные бусты.
    #[inline]
    pub fn is_boosted(&self) -> bool {
        self.pib.iter().any(|b| b.owner != NONE && b.charge_ns > 0)
    }

    /// Лучший (наиболее срочный) активный буст: минимальный класс,
    /// затем минимальный дедлайн. `None` — активных нет.
    pub fn pi_best(&self) -> Option<&Pib> {
        let mut best: Option<&Pib> = None;
        for b in &self.pib {
            if b.owner == NONE || b.charge_ns <= 0 {
                continue;
            }
            best = Some(match best {
                None => b,
                Some(cur) => {
                    if (b.to, b.deadline) < (cur.to, b.deadline) {
                        b
                    } else {
                        cur
                    }
                }
            });
        }
        best
    }

    /// Эффективный класс с учётом бустов: min(класс, лучший буст).
    #[inline]
    pub fn effective_class(&self) -> Class {
        match self.pi_best() {
            Some(b) if b.to < self.class => b.to,
            _ => self.class,
        }
    }

    /// Ключ срочности для rt-кучи. Если активен буст в rt-класс —
    /// дедлайн лучшего буста (у fair-задачи собственного дедлайна
    /// rt-масштаба нет: vd живёт в другом масштабе). Иначе —
    /// собственный дедлайн (SRT/Sys).
    #[inline]
    pub fn effective_deadline(&self) -> i64 {
        match self.pi_best() {
            Some(b) if b.to < self.class => b.deadline,
            _ => self.deadline,
        }
    }

    /// Добавить буст. `false` — нет свободного слота или дубликат
    /// waiter'а (обновляется заряд/дедлайн существующего).
    pub fn pi_add(&mut self, p: Pib) -> bool {
        // дубликат waiter'а: обновить
        for b in &mut self.pib {
            if b.waiter == p.waiter && b.waiter != NONE {
                *b = p;
                return true;
            }
        }
        for b in &mut self.pib {
            if b.owner == NONE {
                *b = p;
                return true;
            }
        }
        false
    }

    /// Снять буст по waiter'у. `true` — был и снят.
    pub fn pi_remove(&mut self, waiter: Tid) -> bool {
        for b in &mut self.pib {
            if b.waiter == waiter && b.waiter != NONE {
                *b = Pib::empty();
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pi_add_remove_best() {
        let mut t = Task::empty();
        t.class = Class::Fair;
        // буст от SRT-waiter с дедлайном 100
        assert!(t.pi_add(Pib {
            owner: 3,
            waiter: 3,
            to: Class::Srt,
            deadline: 100,
            charge_ns: 1_000_000,
        }));
        assert!(t.is_boosted());
        assert_eq!(t.effective_class(), Class::Srt);
        assert_eq!(t.effective_deadline(), 100);
        // второй буст от Sys-waiter с дедлайном 50 — срочнее
        assert!(t.pi_add(Pib {
            owner: 4,
            waiter: 4,
            to: Class::Sys,
            deadline: 50,
            charge_ns: 1_000_000,
        }));
        assert_eq!(t.effective_class(), Class::Sys);
        assert_eq!(t.effective_deadline(), 50);
        // дубликат waiter'а — обновление, не новый слот
        assert!(t.pi_add(Pib {
            owner: 4,
            waiter: 4,
            to: Class::Srt,
            deadline: 200,
            charge_ns: 500,
        }));
        assert_eq!(t.effective_class(), Class::Srt);
        // снятие
        assert!(t.pi_remove(4));
        assert_eq!(t.effective_class(), Class::Srt);
        assert!(t.pi_remove(3));
        assert!(!t.is_boosted());
        assert_eq!(t.effective_class(), Class::Fair);
    }

    #[test]
    fn pi_overflow_keeps_first() {
        let mut t = Task::empty();
        for i in 0..MAX_PIB {
            assert!(t.pi_add(Pib {
                owner: i as Tid,
                waiter: i as Tid,
                to: Class::Srt,
                deadline: 100 + i as i64,
                charge_ns: 1_000,
            }));
        }
        // пятый не влезает
        assert!(!t.pi_add(Pib {
            owner: 9,
            waiter: 9,
            to: Class::Sys,
            deadline: 1,
            charge_ns: 1_000,
        }));
        // но дубликат обновляется
        assert!(t.pi_add(Pib {
            owner: 9,
            waiter: 0,
            to: Class::Sys,
            deadline: 1,
            charge_ns: 1_000,
        }));
        assert_eq!(t.effective_class(), Class::Sys);
    }

    #[test]
    fn charge_expiry_ignores_boost() {
        let mut t = Task::empty();
        t.class = Class::Fair;
        assert!(t.pi_add(Pib {
            owner: 3,
            waiter: 3,
            to: Class::Srt,
            deadline: 100,
            charge_ns: 0, // истёкший заряд — не активен
        }));
        assert!(!t.is_boosted());
        assert_eq!(t.effective_class(), Class::Fair);
    }

    #[test]
    fn fair_now_respects_boost() {
        let mut t = Task::empty();
        t.class = Class::Fair;
        assert!(t.is_fair_now());
        assert!(t.pi_add(Pib {
            owner: 1,
            waiter: 1,
            to: Class::Sys,
            deadline: 10,
            charge_ns: 100,
        }));
        assert!(!t.is_fair_now(), "бустованная в Sys не честная");
    }
}
