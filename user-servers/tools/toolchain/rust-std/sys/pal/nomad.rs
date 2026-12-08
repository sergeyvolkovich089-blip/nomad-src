use crate::io;

#[cfg(not(test))]
core::arch::global_asm!(
    ".section .text._start,\"ax\",@progbits",
    ".p2align 4",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    "xor ebp, ebp",
    "and rsp, -16",
    "call {start}",
    "ud2",
    ".size _start, . - _start",
    start = sym start,
);

#[cfg(not(test))]
unsafe extern "C" fn start(tranche: usize) -> ! {
    unsafe extern "C" {
        fn main(argc: isize, argv: *const *const u8) -> i32;
    }

    // SAFETY: the Nomad loader passes the mapped read-only tranche in rdi.
    unsafe { nomad_rt::initialize(tranche) };
    // The arguments are exposed by sys::args directly from the birth blob.
    let status = unsafe { main(0, core::ptr::null()) };
    // SAFETY: main and runtime cleanup have returned. No Rust code resumes.
    unsafe { crate::sys::thread_local::destructors::run() };
    crate::rt::thread_cleanup();
    nomad_rt::exit(status)
}

pub unsafe fn init(_: isize, _: *const *const u8, _: u8) {}

pub unsafe fn cleanup() {}

pub fn unsupported<T>() -> io::Result<T> {
    Err(unsupported_err())
}

pub fn unsupported_err() -> io::Error {
    io::Error::UNSUPPORTED_PLATFORM
}

pub fn abort_internal() -> ! {
    nomad_rt::exit(134)
}
