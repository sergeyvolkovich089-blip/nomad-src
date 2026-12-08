//! Ранний вывод ядра: COM1 (16550) через `uart_16550`, polled, без
//! прерываний. Реализация [`DebugSink`] для sys-debug и лог boot-цепочки;
//! [`core::fmt::Write`] — для баннера и паники.
//!
//! Порты COM1 жёстко зашиты (0x3F8): отладочный канал до полноценных
//! драйверов; конфигурация линии — задача загрузчика и будущего
//! serial-драйвера с капой `IOPortKObj`.
//!
//! Отказ самотеста UART (бывает на реальном железе) не глушит вывод:
//! паника ядра обязана уйти по проводам — fallback-писатель гоняет порты
//! напрямую через [`crate::ioport`].

use core::fmt::{self, Write as FmtWrite};

use ksync::Mutex;
use uart_16550::{Config, Uart16550Tty, backend::PioBackend};

use system_types::traits::debug::DebugSink;
use system_types::traits::ioport::PortIo as _;

const COM1: u16 = 0x3F8;

type Pio = Uart16550Tty<PioBackend>;

/// Порт поднимается лениво при первом выводе (`new_port` не const и
/// включает самотест). None после неудачного подъёма — пишет fallback.
static PORT: Mutex<Option<Pio>> = Mutex::new(None);

/// Fallback-писатель: сырые порты 16550 (THR/LSR) через PortIo. Не
/// инициализирует линию (делает это new_port); годится как аварийный
/// канал, если UART уже настроен загрузчиком.
fn fallback_write(bytes: &[u8]) {
    let lsr = 0x3F8 + 5;
    for &b in bytes {
        // LSR bit 5 = THR empty.
        while crate::ioport::PORT_IO.in8(lsr) & 0x20 == 0 {}
        crate::ioport::PORT_IO.out8(0x3F8, b);
    }
}

/// Доступ к порту; `f` получает настроенный tty, None — порт не поднялся.
fn with_port<R>(f: impl FnOnce(&mut Pio) -> R) -> Option<R> {
    let mut slot = PORT.lock();
    if slot.is_none() {
        // SAFETY: порты COM1 — отладочная линия ядра, никому больше не отданы.
        match unsafe { Uart16550Tty::new_port(COM1, Config::default()) } {
            Ok(u) => *slot = Some(u),
            Err(_) => return None,
        }
    }
    slot.as_mut().map(f)
}

/// Приёмник вывода ядра: serial. Реализации [`DebugSink`] и `fmt::Write`.
pub struct SerialSink;

impl SerialSink {
    /// Инициализация порта. Идемпотентно: boot-цепочка зовёт до первого
    /// вывода, повторные вызовы безвредны.
    pub fn init(&self) {
        with_port(|_| {});
    }
}

impl FmtWrite for SerialSink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        match with_port(|p| p.write_str(s)) {
            Some(Ok(())) => Ok(()),
            _ => {
                fallback_write(s.as_bytes());
                Ok(())
            }
        }
    }
}

impl DebugSink for SerialSink {
    fn write(&self, bytes: &[u8]) -> usize {
        // DebugSink отдаёт байты (sys-debug копирует user-буфер); serial —
        // строковый: невалидные байты замещаются, но число принятых байт
        // честно возвращается целиком (канал не теряет данные).
        let s = core::str::from_utf8(bytes).unwrap_or("…");
        match with_port(|p| p.write_str(s)) {
            Some(Ok(())) => bytes.len(),
            _ => {
                fallback_write(s.as_bytes());
                bytes.len()
            }
        }
    }
}

/// Глобальный serial ядра. Полон до кучи: boot-цепочка печатает баннер
/// до ALLOCATOR.
pub static SERIAL: SerialSink = SerialSink;

/// Печать строки без кучи (для паники и boot-баннера).
pub fn log(s: &str) {
    let mut sink = SerialSink;
    let _ = sink.write_str(s);
}
