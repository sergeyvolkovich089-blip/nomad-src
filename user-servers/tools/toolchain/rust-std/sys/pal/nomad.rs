use crate::io;

// `--cfg nomad_crt`: the program starts through crt1.o, which has all that
// is marked so here from libc (ports/compilers/rust/nomad-c).

#[cfg(not(any(test, nomad_crt)))]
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

/// The canary of C code linked into a Rust program (nomad-clang compiles
/// with the stack protector). A C program has these from its libc.
#[cfg(not(any(test, nomad_crt)))]
#[unsafe(no_mangle)]
static mut __stack_chk_guard: usize = 0;

#[cfg(not(any(test, nomad_crt)))]
#[unsafe(no_mangle)]
extern "C" fn __stack_chk_fail() -> ! {
    nomad_rt::console_write(b"stack smashing detected");
    abort_internal()
}

#[cfg(not(any(test, nomad_crt)))]
unsafe extern "C" fn start(tranche: usize) -> ! {
    unsafe extern "C" {
        fn main(argc: isize, argv: *const *const u8) -> i32;
    }

    // SAFETY: the Nomad loader passes the mapped read-only tranche in rdi.
    unsafe { nomad_rt::initialize(tranche) };
    let mut guard = [0; size_of::<usize>()];
    if nomad_rt::random_fill(&mut guard).is_err() {
        abort_internal();
    }
    // The first byte in memory stays 0: a string cannot run over it.
    guard[0] = 0;
    // SAFETY: no C code and no second thread runs yet.
    unsafe { __stack_chk_guard = usize::from_ne_bytes(guard) };
    // The arguments are exposed by sys::args directly from the birth blob.
    let status = unsafe { main(0, core::ptr::null()) };
    // SAFETY: main and runtime cleanup have returned. No Rust code resumes.
    unsafe { crate::sys::thread_local::destructors::run() };
    crate::rt::thread_cleanup();
    nomad_rt::exit_process(status)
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
    nomad_rt::exit_process(134)
}
