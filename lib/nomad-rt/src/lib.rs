#![no_std]
#![cfg(any(target_os = "nomad", all(target_os = "none", feature = "c-abi")))]

use core::sync::atomic::{AtomicUsize, Ordering};
use nomad::cap::{CapHandle, CapKind};
use nomad::host::OneOf;
use nomad::tranche::{ROLE_ARGV, ROLE_POOL, ROLE_SELF_AS, Tranche};

pub use libmalloc::global::System;
/// The process heap by its C verbs, for C code in a Rust program.
#[doc(hidden)]
pub use libmalloc::global as heap;
/// The system interface itself, for programs that need more than std.
pub use nomad;
pub use nomad::{SysResult, log, task, time};
pub mod alloc;
pub mod clock;
pub mod futex;
pub mod fs;
mod lock;
pub mod net;
pub mod process;
pub mod exec;
pub mod pipe;
pub mod relay;
pub mod shared;
pub mod stdio;
pub mod thread;
pub mod window;
#[cfg(feature = "c-abi")]
pub mod c;

#[doc(hidden)]
pub static TRANCHE_ADDRESS: OneOf<AtomicUsize> = OneOf::new(AtomicUsize::new(0));

/// The capabilities this program was started with.
pub fn tranche() -> Option<Tranche<'static>> {
    let address = TRANCHE_ADDRESS.load(Ordering::Acquire);
    if address == 0 {
        return None;
    }
    // The loader's read-only tranche remains mapped throughout the process.
    Tranche::parse(unsafe { core::slice::from_raw_parts(address as *const u8, 4096) })
}

/// Enter a single-threaded process from the Nomad loader and initialize its heap.
///
/// # Safety
/// `tranche_address` must be the read-only tranche page passed by the loader.
/// Call this once at process entry, before constructing threads or allocating.
#[doc(hidden)]
pub unsafe fn start(tranche_address: usize, main: fn() -> i32) -> ! {
    unsafe { initialize(tranche_address) };
    let status = main();
    stdio::finish();
    exit(status);
}

/// Set up the process heap and save the loader's birth information.
///
/// # Safety
/// Same as [`start`]. The page must remain mapped for the process lifetime.
pub unsafe fn initialize(tranche_address: usize) {
    let page = unsafe { core::slice::from_raw_parts(tranche_address as *const u8, 4096) };
    let Some(tranche) = Tranche::parse(page) else {
        task::task_exit(127);
    };
    let (Some(pool), Some(aspace)) = (tranche.first(ROLE_POOL), tranche.first(ROLE_SELF_AS)) else {
        task::task_exit(127);
    };
    if !libmalloc::global::init(
        CapHandle(pool.handle as usize),
        CapKind::Ref,
        CapHandle(aspace.handle as usize),
        CapKind::Ref,
    ) {
        exit(127);
    }
    adopt(tranche_address);
}

// The C CRT has already initialized the allocator when it calls this.
#[doc(hidden)]
pub fn adopt(tranche_address: usize) {
    TRANCHE_ADDRESS.store(tranche_address, Ordering::Release);
    let Some(birth) = birth() else { exit(127) };
    process::adopt(birth.cwd());
    if stdio::adopt(birth.stdio()).is_err() { exit(127); }
}

/// Ends the calling thread. The main one takes the program with it.
pub fn exit(status: i32) -> ! {
    task::task_exit(status as u8 as usize)
}

/// Ends the program, whichever of its threads says so.
pub fn exit_process(status: i32) -> ! {
    stdio::finish();
    if thread::is_spawned() {
        exec::exit(status);
        // Nobody to ask, and TASK_EXIT would end this thread alone.
        fault()
    }
    exit(status)
}

/// Ends the program as one that failed. Without a manager it is one of the
/// boot plan: srv-init starts it again after a fault, and takes an exit for
/// the program's own wish.
pub fn abort() -> ! {
    if exec::managed() {
        exit_process(134)
    }
    stdio::finish();
    fault()
}

/// Ends the program with all its threads.
fn fault() -> ! {
    // SAFETY: `ud2` only faults.
    unsafe { core::arch::asm!("ud2", options(noreturn, nomem, nostack)) }
}

pub fn birth() -> Option<nomad::birth::Birth<'static>> {
    nomad::birth::Birth::parse(birth_blob()).ok()
}

pub fn birth_args() -> impl Iterator<Item = &'static [u8]> {
    birth().into_iter().flat_map(|b| b.args())
}

pub fn birth_env() -> impl Iterator<Item = &'static [u8]> {
    birth().into_iter().flat_map(|b| b.env())
}

fn birth_blob() -> &'static [u8] {
    let address = TRANCHE_ADDRESS.load(Ordering::Acquire);
    if address == 0 {
        return &[];
    }
    // SAFETY: initialization retains the loader-provided page for process life.
    let page = unsafe { core::slice::from_raw_parts(address as *const u8, 4096) };
    let Some(entry) = Tranche::parse(page).and_then(|tranche| tranche.first(ROLE_ARGV)) else {
        return &[];
    };
    if entry.aux == 0 || entry.badge > nomad::birth::MAX_BLOB as u64 {
        return &[];
    }
    // SAFETY: ROLE_ARGV is the loader's immutable birth-blob mapping.
    unsafe { core::slice::from_raw_parts(entry.aux as *const u8, entry.badge as usize) }
}

pub fn random_fill(bytes: &mut [u8]) -> Result<(), u32> {
    nomad::random::fill(bytes)
}

/// Write a byte stream to the kernel console, whose records hold 31 bytes.
pub fn console_write(bytes: &[u8]) {
    for line in bytes.split(|&byte| byte == b'\n') {
        for chunk in line.chunks(31) {
            let mut words = [0; 4];
            for (index, &byte) in chunk.iter().enumerate() {
                words[index / 8] |=
                    usize::from(if byte == 0 { b'?' } else { byte }) << (8 * (index % 8));
            }
            let _ = nomad::syscall::syscall4(
                nomad::abi::SYS_LOG,
                words[0],
                words[1],
                words[2],
                words[3],
            );
        }
    }
}

/// Define `_start` and a process allocator. The supplied `fn() -> i32`
/// runs on the main thread and its return value becomes the exit status.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[global_allocator]
        static NOMAD_ALLOCATOR: $crate::System = $crate::System;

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
            start = sym nomad_rust_start,
        );

        unsafe extern "C" fn nomad_rust_start(tranche_address: usize) -> ! {
            unsafe { $crate::start(tranche_address, $main) }
        }
    };
}
