//! A Rust program with C++ in it (rustc with LLVM) starts through crt1.o
//! and links with libc.a and libc++.a, but not with libmalloc.a: that one
//! brings a native runtime of its own, and two runtimes in one program
//! would hand the same addresses to different threads and heaps. Here are
//! the symbols of libmalloc.a over the runtime that std stands on.
//!
//! The std must be built with `--cfg nomad_crt`: it leaves `_start` and
//! the stack protector's words to the C side.
#![feature(nomad_ext, rustc_private)]

// `c.rs` speaks of the runtime as `crate`.
use std::os::nomad::rt::*;

#[path = "../../../../../user-servers/nomad-rt/src/c.rs"]
mod c;

mod heap {
    use std::os::nomad::rt::{heap, nomad::cap::{CapHandle, CapKind}};

    #[unsafe(no_mangle)]
    pub extern "C" fn malloc(size: usize) -> *mut u8 { heap::malloc(size) }
    #[unsafe(no_mangle)]
    pub extern "C" fn calloc(n: usize, size: usize) -> *mut u8 { heap::calloc(n, size) }
    #[unsafe(no_mangle)]
    pub extern "C" fn realloc(p: *mut u8, size: usize) -> *mut u8 { heap::realloc(p, size) }
    #[unsafe(no_mangle)]
    pub extern "C" fn free(p: *mut u8) { heap::free(p) }
    #[unsafe(no_mangle)]
    pub extern "C" fn aligned_alloc(align: usize, size: usize) -> *mut u8 { heap::aligned_alloc(align, size) }
    #[unsafe(no_mangle)]
    pub extern "C" fn free_sized(p: *mut u8, _size: usize) { heap::free(p) }
    #[unsafe(no_mangle)]
    pub extern "C" fn free_aligned_sized(p: *mut u8, _align: usize, _size: usize) { heap::free(p) }

    /// crt1.o: the first word of the program.
    #[unsafe(no_mangle)]
    pub extern "C" fn __nomad_malloc_init(pool: u64, aspace: u64) -> i32 {
        let cap = |word: u64| CapHandle(word as usize);
        if heap::init(cap(pool), CapKind::Ref, cap(aspace), CapKind::Ref) { 0 } else { -1 }
    }
}

/// The program is static: no libraries to link before its constructors.
#[unsafe(no_mangle)]
pub extern "C" fn __nomad_link_startup(_tranche: u64) -> i32 { 0 }

/// The unwinder asks for the libraries' headers first, then for the
/// program's own.
#[unsafe(no_mangle)]
pub extern "C" fn __nomad_visit_startup_phdrs(_visit: usize, _data: usize, _result: usize) -> bool { false }

/// What std prints goes where the C++ side prints: into the shell's window.
pub fn open_window() {
    unsafe extern "C" {
        fn __nomad_sys_show(text: *const u8, n: usize);
        fn __nomad_sys_show_end();
    }
    static WINDOW: stdio::Console = stdio::Console {
        show: |bytes| unsafe { __nomad_sys_show(bytes.as_ptr(), bytes.len()) },
        finish: || unsafe { __nomad_sys_show_end() },
    };
    stdio::set_console(&WINDOW);
}
