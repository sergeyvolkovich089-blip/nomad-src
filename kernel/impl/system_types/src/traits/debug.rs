// ---------- Ранний вывод ядра ----------

/// Приёмник вывода ядра (sys-debug.write): консоль/serial — реализация
/// обвязки. Ядро копирует блок из user-памяти через
/// [`crate::traits::usercopy::UserCopy`] и отдаёт сюда.
pub trait DebugSink: Send + Sync {
    /// Записать блок; возвращает число принятых байт.
    fn write(&self, bytes: &[u8]) -> usize;
}
