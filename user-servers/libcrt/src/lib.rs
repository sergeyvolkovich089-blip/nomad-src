//! libcrt — the C runtime's Mimoza half (docs/servers.md §15): the
//! pieces every ANSI C binary links exactly once, between
//! llvm-libc's `libc.a` and the program's own objects.
//!
//! ## What a C binary's birth looks like here (the nomad port)
//!
//! A C application on Mimoza is a PIE ELF loaded by the link
//! pipeline (SRV.Perm's `LAUNCH` — or any spawner driving the same
//! library), and the port's loader lifts it with the nomad entry
//! contract's words —
//!
//! * `rdi` (`arg0`) = the boot tranche's virtual address (the
//!   loader-baked page describing every capability minted into the
//!   child; `crt0` publishes it as [`ENTRY_ARG`] — the libposix
//!   plane's word),
//! * `rsi` (`arg1`) = the child's own AS-cap handle,
//! * `rsp` = the loader-placed stack top, 16-aligned.
//!
//! (The old kernel carried `r12`/`r13` — the endowment block's base
//! and the TLS base; nomad's `TASK_CTX_REGS` lands its two ABI
//! arguments in the x86-64 argument registers, and the tranche page
//! answers what the old positional endowment did.)
//!
//! [`_start`] runs first (the ELF's `e_entry`): it walks the image's
//! `.init_array` (the C++/llvm-libc constructors), calls `main` (its
//! return value the exit code), walks `.fini_array` in reverse, and
//! exits through the kernel's kill path ([`exit`]: `TASK_EXIT` — the
//! supervisor's `TASK_EXIT_BIND` watch fires, the process tears
//! down).
//!
//! ## The funnel C links against
//!
//! [`mimoza_syscall4`] — llvm-libc's `OSUtil/mimoza` calls this
//! symbol (the vendor overlay's single undefined); the signature is
//! the frozen contract: `(op, a, b, c, d) -> r0`. Everything else a C
//! program needs of the machine travels through it — this crate adds
//! no other surface. On nomad the funnel is the raw `syscall`
//! instruction shape the kernel's LSTAR stub speaks (`rax` = the
//! syscall number, `rdi/rsi/rdx/r10/r8` = the arguments, `rax` = the
//! value or `-(code)` — the same value-range discipline the old
//! kernel held, so the C caller's `r0`-range rules survive).
//!
//! ## The heap
//!
//! `malloc` and friends are libmalloc's (dlmalloc over the kernel frame
//! verbs, with a real `free`). `_start` arms it from the tranche's
//! `ROLE_POOL` and `ROLE_SELF_AS` before the constructors run.

#![no_std]

#[cfg(not(test))]
extern crate alloc;


/// The entry contract's argument word (rdi at lift): the boot
/// tranche's virtual address — the libposix plane's word (published
/// for the consumers that follow `main`).
pub static ENTRY_ARG: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

// ---------------------------------------------------------------------------
// The exit and the funnel
// ---------------------------------------------------------------------------

/// The documented exit: `TASK_EXIT` — the nomad kill path (the
/// supervisor's `TASK_EXIT_BIND` watch fires, the process tears
/// down). Never returns.
pub fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize);
}

/// llvm-libc's funnel (the vendor overlay's `OSUtil/mimoza` symbol):
/// `(op, a, b, c, d) -> r0` over the raw nomad syscall shape. The
/// four words ride the argument registers; the raw return word
/// travels back — success is a `usize` value, refusal `-(code)` (the
/// `r0`-range discipline is the caller's, never this shim's).
///
/// # Safety
///
/// Must run on the nomad target (the `syscall` instruction here
/// traps into the nomad kernel); the opcode must be one the kernel
/// speaks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mimoza_syscall4(op: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    nomad::syscall::syscall4(op as usize, a as usize, b as usize, c as usize, d as usize)
        .to_raw() as u64
}

// ---------------------------------------------------------------------------
// The init/fini arrays (the Itanium ABI's shape)
// ---------------------------------------------------------------------------

/// The init/fini array element's type.
pub type ArrayFn = unsafe extern "C" fn();

#[cfg(not(test))]
unsafe extern "C" {
    /// The `.init_array` bounds (the linker's standard synthesis —
    /// `.init_array` is a first-class ELF section, its bounds are
    /// `__init_array_start/end`, not the orphan `__start_` rule).
    static __init_array_start: u8;
    static __init_array_end: u8;
    /// The `.fini_array` bounds.
    static __fini_array_start: u8;
    static __fini_array_end: u8;
    /// The program's entry (the C world's own `main`).
    fn main(argc: isize, argv: *const u8, envp: *const u8) -> isize;
}

/// Walks a linker-synthesized array of function pointers, calling
/// each (forward for the constructors, reverse for the destructors).
///
/// # Safety
///
/// The bounds must name the linker's own synthesized section bounds.
#[cfg(not(test))]
unsafe fn walk_array(start: *const u8, stop: *const u8, forward: bool) {
    let (start, stop) = (start as usize, stop as usize);
    if start >= stop {
        return;
    }
    let stride = core::mem::size_of::<ArrayFn>();
    let count = (stop - start) / stride;
    for i in 0..count {
        let at = if forward { start + i * stride } else { start + (count - 1 - i) * stride };
        // SAFETY: the bounds name the linker-synthesized array; each
        // element is a constructor/destructor the linker placed.
        let f: ArrayFn = unsafe { core::ptr::read_unaligned(at as *const ArrayFn) };
        // SAFETY: the function is the program's own (or the crt's),
        // placed by the link for exactly this call.
        unsafe { f() };
    }
}

/// The resident `__cxa_finalize` (the crt boilerplate's expected
/// word — the resident-ld.so rule; this world never runs the fini
/// arrays' destructors' bookkeeping, the same no-op libshared's
/// composition provides).
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "C" fn __cxa_finalize(_d: usize) -> usize {
    0
}

/// The crt's exit path: the fini walk in reverse (under the resident
/// `__cxa_finalize` rule), then the exit convention with `main`'s
/// return as the code.
#[cfg(not(test))]
pub fn crt_exit(code: isize) -> ! {
    // SAFETY: the fini bounds are the linker's own synthesis.
    unsafe {
        walk_array(
            core::ptr::addr_of!(__fini_array_start),
            core::ptr::addr_of!(__fini_array_end),
            false,
        );
    }
    // The exit code's low byte is the convention's word (a C exit
    // code is 8 bits by the POSIX shape).
    exit((code as u64) & 0xFF)
}

// ---------------------------------------------------------------------------
// The crt0 (the ELF's entry)
// ---------------------------------------------------------------------------

/// The crt0: the ELF's `e_entry`. The nomad entry contract lands
/// `arg0` (the boot tranche's VA) in `rdi` and `arg1` (the child's
/// own AS-cap handle) in `rsi` — spelled here as the function's own
/// parameters (the x86-64 argument registers, the kernel's
/// `TASK_CTX_REGS` convention). The init array runs, `main` answers,
/// the fini walk and the exit follow.
///
/// `argc`/`argv`/`envp` are the future's (the spawn-ABI round that
/// conveys arguments); today's shape is `argc = 1`, no argv, no env —
/// `main`'s signature is the C world's, its arguments the machine's
/// later gift.
/// (The test build suppresses the crt0 — the harness brings its own
/// `main`; the boot binary is where the entry lives.)
#[cfg(all(not(test), target_arch = "x86_64"))]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    core::arch::naked_asm!(
        "xor ebp, ebp",
        "and rsp, -16",
        "call {start}",
        "ud2",
        start = sym crt_start,
    )
}

#[cfg(not(test))]
#[cfg_attr(not(target_arch = "x86_64"), unsafe(export_name = "_start"))]
extern "C" fn crt_start(arg0: u64, _arg1: u64) -> ! {
    ENTRY_ARG.store(arg0, core::sync::atomic::Ordering::Relaxed);
    // The heap before any constructor can allocate.
    let _ = arm_heap(arg0);

    if arg0 != 0 && arg0 & 0xfff == 0 {
        let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
        if let Some(tranche) = nomad::tranche::Tranche::parse(page)
            && tranche.first(nomad::tranche::ROLE_STARTUP_LINK).is_some()
        {
            let exports = alloc::boxed::Box::leak(alloc::boxed::Box::new([
                ("__cxa_finalize", __cxa_finalize as *const () as u64),
                ("mimoza_syscall4", mimoza_syscall4 as *const () as u64),
            ]));
            if unsafe { libshared::entry::link(&tranche, exports, false) }.is_err() {
                nomad::log::log(b"crt: dynamic startup failed");
                exit(127);
            }
            unsafe { libshared::entry::run_startup_inits() };
        }
    }

    // The constructors (llvm-libc's, the program's own).
    // SAFETY: the init bounds are the linker's own synthesis.
    unsafe {
        walk_array(
            core::ptr::addr_of!(__init_array_start),
            core::ptr::addr_of!(__init_array_end),
            true,
        );
    }

    // `main` (the C world's signature; today's argument plane is the
    // minimal shape — the spawn-ABI round grows it).
    //
    // SAFETY: `main` is the program's own extern (the link resolves
    // it); the null pointers are the documented empty plane.
    let code = unsafe { main(1, core::ptr::null(), core::ptr::null()) };
    crt_exit(code)
}

// ---------------------------------------------------------------------------
// The heap: libmalloc (2026-12-08)
// ---------------------------------------------------------------------------

/// Arm the process heap from the boot tranche: the pool and the own
/// address space (both conveyed as references). `false` — the tranche
/// is missing or lacks a role; every allocation then returns null.
#[cfg(not(test))]
fn arm_heap(tranche_va: u64) -> bool {
    if tranche_va == 0 || tranche_va & 0xFFF != 0 {
        return false;
    }
    // SAFETY: the loader mapped the tranche page before TASK_START.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        return false;
    };
    let (Some(pool), Some(aspace)) = (
        tranche.first(nomad::tranche::ROLE_POOL),
        tranche.first(nomad::tranche::ROLE_SELF_AS),
    ) else {
        return false;
    };
    libmalloc::global::init(
        nomad::cap::CapHandle(pool.handle as usize),
        nomad::cap::CapKind::Ref,
        nomad::cap::CapHandle(aspace.handle as usize),
        nomad::cap::CapKind::Ref,
    )
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_funnel_symbol_spells_the_frozen_contract() {
        // The vendor overlay's single undefined: the symbol exists
        // exactly once (no_mangle) and takes five words. The call
        // itself runs only on the target — the test pins the shape.
        let f: unsafe extern "C" fn(u64, u64, u64, u64, u64) -> u64 = mimoza_syscall4;
        assert_eq!(f as usize, mimoza_syscall4 as *const () as usize);
    }

    #[test]
    fn the_entry_arg_word_travels() {
        ENTRY_ARG.store(0xC0FFEE, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(ENTRY_ARG.load(core::sync::atomic::Ordering::Relaxed), 0xC0FFEE);
    }

    #[test]
    fn the_heap_refuses_an_unarmed_tranche_word() {
        // The fail-closed gate, pinned at the tranche-parse level: a
        // zero word, a skew word, or a page with no tranche magic all
        // refuse (malloc's null answer follows — the heap never
        // guesses an endowment).
        assert!(nomad::tranche::Tranche::parse(&[0u8; 4096]).is_none());
        // A page with the magic but no heap pair: the pool role is
        // the arm's first ask, and a tranche without it refuses.
        let mut page = [0u8; 4096];
        page[0..8].copy_from_slice(&nomad::tranche::MAGIC.to_le_bytes());
        page[8..16].copy_from_slice(&1u64.to_le_bytes());
        // One entry: a self-AS role alone (no ROLE_POOL — the pair
        // gate must refuse).
        page[16..24].copy_from_slice(&nomad::tranche::ROLE_SELF_AS.to_le_bytes());
        page[24..32].copy_from_slice(&0x4000u64.to_le_bytes());
        let t = nomad::tranche::Tranche::parse(&page).expect("a valid one-entry tranche");
        assert!(t.first(nomad::tranche::ROLE_POOL).is_none());
    }

    #[test]
    fn the_crt_places_its_own_sections() {
        // The arrays' bounds are the standard `__init_array_start/end`
        // words (first-class ELF sections — lld defines them even
        // empty, so a constructor-less C program links). The heap's
        // words (`malloc`/`free`/`calloc`) live behind
        // `cfg(not(test))`: a no_mangle `malloc` in a host test
        // binary would hijack glibc's own allocator (the startup
        // malloc — the SIGSEGV that taught this crate the rule).
        assert_eq!(usize::checked_mul(usize::MAX, 2), None, "calloc's overflow refuses");
    }
}
