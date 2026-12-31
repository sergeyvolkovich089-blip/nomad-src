// ---------- Время и таймеры ----------

/// Ошибка запроса к таймеру.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerError {
    /// Режим не поддерживается этим таймером.
    Unsupported,
    /// Срок в прошлом: таймер не может сработать в прошлое.
    InPast,
    /// Срок слишком далеко: таймер не может столько отсчитать.
    TooFar,
}

/// Монотонный источник времени. Единица — тик собственной частоты.
pub trait TimeSource: Send + Sync {
    /// Текущее значение счётчика.
    fn now(&self) -> u64;

    /// Частота счётчика, тиков в секунду.
    fn frequency(&self) -> u64;
}

/// Одноразовый таймер (tickless): одно срабатывание на заданный
/// абсолютный срок. Прерывание таймера приходит через IRQ manager
/// как обычный клиент с guard'ом EOI.
pub trait OneShotTimer: Send + Sync {
    /// Взвести срабатывание в момент `at` (тики TimeSource).
    /// Повторный вызов перевзводит.
    fn set_deadline(&self, at: u64) -> Result<(), TimerError>;

    /// Снять взвод (если был).
    fn cancel(&self);
}

/// Периодический таймер (tick-режим): прерывание каждые `ticks` тиков.
pub trait PeriodicTimer: Send + Sync {
    /// Запустить период; повторный вызов перенастраивает.
    fn set_period(&self, ticks: u64) -> Result<(), TimerError>;

    /// Остановить (NO_HZ: тик гасится между дедлайнами).
    fn stop(&self);
}
