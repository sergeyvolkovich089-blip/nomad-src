//! Номад-ядро: boot-цепочка (п.2) + Core<A> (п.3 — dispatcher).
//! Freestanding-часть (входы, паника) — в bin (`src/main.rs`), собранном
//! под `x86_64-unknown-none` с фичей `kernel-bin`; на host собирается
//! только эта lib (проверка типов цепочки без линковки).
#![no_std]

extern crate alloc;

/// A diagnostic trace line to serial, compiled only with the
/// `syscall-trace` feature (2026-12-09): serial is synchronous, and the
/// per-dispatch/per-preempt lines cost a format and a UART drain on
/// every context switch. `ktrace!("fmt", args…)`.
macro_rules! ktrace {
    ($($arg:tt)*) => {
        if cfg!(feature = "syscall-trace") {
            crate::boot::trace_args(format_args!($($arg)*));
        }
    };
}

pub mod alarm;
pub mod boot;
pub mod dispatcher;
pub mod kill;
pub mod kstack;
pub mod panic_screen;
pub mod dma;
pub mod spawn;
