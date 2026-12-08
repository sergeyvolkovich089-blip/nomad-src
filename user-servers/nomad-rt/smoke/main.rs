#![no_std]
#![no_main]
#![feature(thread_local)]

extern crate alloc;

use alloc::vec::Vec;
use core::cell::Cell;
use core::hint::black_box;
use core::panic::PanicInfo;
use nomad_rt::{SysResult, log, task, time};

nomad_rt::entry!(main);

#[thread_local]
static TLS: Cell<u64> = const { Cell::new(17) };

fn main() -> i32 {
    let SysResult::Ok(start) = time::time_now() else {
        panic!("TIME_NOW")
    };
    let tls = black_box(&TLS);
    let value = tls.get();
    tls.set(value + 1);
    let mut values = Vec::new();
    values.extend((0..black_box(256_u64)).map(|n| n + value));
    assert_eq!(values.iter().sum::<u64>(), 256 * (127 + 17) + 128);
    assert_eq!(TLS.get(), 18);
    assert!(matches!(time::time_now(), SysResult::Ok(now) if now >= start));
    log::log(b"RUST-SMOKE-OK");
    0
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    log::log(b"RUST-SMOKE-FAIL");
    task::task_exit(1)
}
