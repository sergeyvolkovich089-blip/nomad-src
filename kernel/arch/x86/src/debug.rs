//! Ранний вывод ядра: COM1 (16550) polled, без
//! прерываний. Реализация [`DebugSink`] для sys-debug и лог boot-цепочки;
//! [`core::fmt::Write`] — для баннера и паники.
//!
//! Порты COM1 жёстко зашиты (0x3F8): отладочный канал до полноценных
//! драйверов; конфигурация линии — задача загрузчика и будущего
//! serial-драйвера с капой `IOPortKObj`.
//!
//! Отсутствующий или замолчавший порт не задерживает ядро: каждое
//! ожидание ограничено (экран и klog остаются).

use core::fmt::{self, Write as FmtWrite};

use ksync::Mutex;

use system_types::traits::debug::DebugSink;
use system_types::traits::ioport::PortIo as _;

const COM1: u16 = 0x3F8;

/// COM1 без единого бесконечного ожидания. Крейт `uart_16550` ждал
/// передатчик и loopback-эхо без предела, и порт, который не отвечает,
/// вешал ядро на первой же строке.
struct Pio;

/// Опросов LSR на байт: больше символа на 115200 (87 мкс; чтение порта
/// LPC — порядка 1 мкс).
const TX_TRIES: u32 = 2_000;

impl Pio {
    /// None — порта нет (нет ответа scratch-регистра).
    fn probe() -> Option<Pio> {
        // The host tests may not touch ports.
        if cfg!(test) {
            return None;
        }
        let io = &crate::ioport::PORT_IO;
        for pattern in [0x5A, 0xA5] {
            io.out8(COM1 + 7, pattern);
            if io.in8(COM1 + 7) != pattern {
                return None;
            }
        }
        io.out8(COM1 + 1, 0x00); // без прерываний
        io.out8(COM1 + 3, 0x80); // DLAB
        io.out8(COM1, 0x01); // 115200 — как у загрузчика
        io.out8(COM1 + 1, 0x00);
        io.out8(COM1 + 3, 0x03); // 8N1
        // FIFO на месте и не сброшен: в нём хвост строки загрузчика.
        io.out8(COM1 + 2, 0x01);
        io.out8(COM1 + 4, 0x0B); // DTR|RTS|OUT2
        Some(Pio)
    }

    /// `false` — передатчик не освободился.
    fn put(&mut self, b: u8) -> bool {
        let io = &crate::ioport::PORT_IO;
        for _ in 0..TX_TRIES {
            if io.in8(COM1 + 5) & 0x20 != 0 {
                io.out8(COM1, b);
                return true;
            }
        }
        false
    }

    /// Строку, на которой передатчик замолчал, бросаем целиком.
    fn write(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if b == b'\n' && !self.put(b'\r') {
                return;
            }
            if !self.put(b) {
                return;
            }
        }
    }
}

enum Port {
    Unprobed,
    Absent,
    Live(Pio),
}

/// Порт поднимается лениво при первом выводе.
static PORT: Mutex<Port> = Mutex::new(Port::Unprobed);

fn write_port(slot: &mut Port, s: &str) {
    if let Port::Unprobed = slot {
        *slot = Pio::probe().map_or(Port::Absent, Port::Live);
    }
    if let Port::Live(p) = slot {
        p.write(s);
    }
}

/// Приёмник вывода ядра: serial. Реализации [`DebugSink`] и `fmt::Write`.
pub struct SerialSink;

impl SerialSink {
    /// Инициализация порта. Идемпотентно: boot-цепочка зовёт до первого
    /// вывода, повторные вызовы безвредны.
    pub fn init(&self) {
        write_port(&mut PORT.lock(), "");
    }
}

impl FmtWrite for SerialSink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        crate::klog::push(s.as_bytes());
        write_port(&mut PORT.lock(), s);
        Ok(())
    }
}

impl DebugSink for SerialSink {
    fn write(&self, bytes: &[u8]) -> usize {
        // DebugSink отдаёт байты (sys-debug копирует user-буфер); serial —
        // строковый: невалидные байты замещаются, но число принятых байт
        // честно возвращается целиком (канал не теряет данные).
        let s = core::str::from_utf8(bytes).unwrap_or("…");
        crate::klog::push(s.as_bytes());
        write_port(&mut PORT.lock(), s);
        bytes.len()
    }
}

/// Sink for fatal paths (exception dumps, kernel panic): never waits on
/// the port lock for long. The CPU that faulted may itself hold it (a
/// fault inside a log write), or another CPU may hold it and never let
/// go: a dump stuck on that lock looked like a silent hang
/// (2026-12-09). After a bounded wait the bytes go straight to the
/// 16550 registers; a line may interleave with another CPU's output,
/// which beats losing the panic.
pub struct PanicSink;

/// For interrupt handlers: the kernel's log gets the text in any case,
/// the port only if it is free. The interrupted code may hold it.
pub fn log_from_interrupt(s: &str) {
    if s.is_empty() {
        return;
    }
    crate::klog::push(s.as_bytes());
    for _ in 0..1 << 12 {
        if let Some(mut slot) = PORT.try_lock() {
            return write_port(&mut slot, s);
        }
        core::hint::spin_loop();
    }
}

impl FmtWrite for PanicSink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        crate::klog::push(s.as_bytes());
        if !FATAL_RAW.load(core::sync::atomic::Ordering::Relaxed) {
            for _ in 0..PANIC_LOCK_TRIES {
                if let Some(mut slot) = PORT.try_lock() {
                    write_port(&mut slot, s);
                    return Ok(());
                }
                core::hint::spin_loop();
            }
            // The lock did not come: every later fatal write (this
            // dump's other pieces, another CPU's) goes raw at once.
            FATAL_RAW.store(true, core::sync::atomic::Ordering::Relaxed);
        }
        Pio.write(s);
        Ok(())
    }
}

/// Set once a fatal path gave up on the port lock.
static FATAL_RAW: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

const PANIC_LOCK_TRIES: usize = 1 << 20;

/// Глобальный serial ядра. Полон до кучи: boot-цепочка печатает баннер
/// до ALLOCATOR.
pub static SERIAL: SerialSink = SerialSink;

/// Печать строки без кучи (для паники и boot-баннера).
pub fn log(s: &str) {
    let mut sink = SerialSink;
    let _ = sink.write_str(s);
}
