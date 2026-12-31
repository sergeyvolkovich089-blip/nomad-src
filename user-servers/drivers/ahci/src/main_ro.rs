//! The SATA disk driver that never sends a write.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod driver;

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    driver::run(arg0, true)
}
