//! Номад-ядро: boot-цепочка (п.2) + Core<A> (п.3 — dispatcher).
//! Freestanding-часть (входы, паника) — в bin (`src/main.rs`), собранном
//! под `x86_64-unknown-none` с фичей `kernel-bin`; на host собирается
//! только эта lib (проверка типов цепочки без линковки).
#![no_std]

extern crate alloc;

pub mod alarm;
pub mod boot;
pub mod dispatcher;
pub mod kill;
pub mod panic_screen;
pub mod dma;
pub mod spawn;
