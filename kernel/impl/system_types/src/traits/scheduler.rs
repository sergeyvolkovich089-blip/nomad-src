// ---------- Планирование ----------

use super::irq::{CpuId, IPIClient};

/// Сущность, которую планирует шедуллер: читает приоритет и умеет
/// временный буст (наследование приоритетов при блокировке).
///
/// Буст задачи, стоящей В очереди, требует снятия и повторной вставки:
/// ключ очереди — приоритет, менять его на месте нельзя.
pub trait TaskDescriptor {
    /// Текущий виртуальный приоритет (меньше — выше).
    fn virtual_priority(&self) -> usize;

    /// Временный приоритет: поднять держателя блокировки, пока высокий
    /// приоритетный ждать не может.
    fn set_temporary_priority(&mut self, prio: usize);
}

/// Межъядерная балансировка — часть кастомной логики шедуллера:
/// механику даёт диспетчер (слот публикации, IPI), решение — за
/// шедуллером.
pub trait LoadBalancer {
    /// Решение балансировщика при пробуждении работы.
    fn on_wake(&mut self, priority: usize, cpu: CpuId) -> WakeDecision;

    /// Сравнение с опубликованной работой: побеждает ли лучшая работа
    /// ядра `cpu` при ничьей с источником `source`?
    fn wins(&self, best: usize, published: usize, source: CpuId, cpu: CpuId) -> bool;
}

/// Решение балансировщика при пробуждении работы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeDecision {
    /// Публикации и broadcast не нужно: работу исполняет ядро-источник.
    Local,
    /// Опубликовать (приоритет, источник) и разослать broadcast IPI
    /// остальным ядрам (свой бит диспетчер опускает).
    Broadcast,
}

/// Политика планирования одного CPU: очередь готовых работ и решения
/// по времени, плюс межъядерная балансировка ([`LoadBalancer`]).
/// Только решения — исполнение (running) и пробуждения принадлежат
/// диспетчеру, не политике.
pub trait LocalScheduler: LoadBalancer {
    type Task: TaskDescriptor;

    /// Готовая работа в очередь.
    fn enqueue(&mut self, task: Self::Task);

    /// Выбрать следующую работу; None — готовых нет (простой).
    fn pick_next(&mut self) -> Option<Self::Task>;

    /// Вернуть вытесненную работу в планировщик.
    fn put_prev(&mut self, task: Self::Task);

    /// Приоритет лучшей готовой работы — для сравнения с публикацией
    /// при пробуждении через IPI. None — готовых нет.
    fn best_priority(&self) -> Option<usize>;

    /// Тик периодического таймера (tick-режим): учёт времени и слайсов.
    /// true — пора перевыбрать задачу.
    fn on_tick(&mut self, ticks: u64) -> bool;

    /// Ближайший срок пробуждения политики (tickless): тики TimeSource
    /// от переданного `now`; None — сроков нет.
    fn next_deadline(&self, now: u64) -> Option<u64>;

    /// Истёк взведённый срок (tickless). true — пора перевыбрать.
    fn on_deadline(&mut self, now: u64) -> bool;
}

/// Per-CPU лицо шедуллера на reschedule-IPI: реакция — `execute_state`
/// из [`IPIClient`].
pub trait LocalSchedIo: IPIClient {}
