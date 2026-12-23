//! CPU-харденинг ядра (2026-12-10): SMEP, SMAP, UMIP — per-CPU биты
//! CR4, включаемые каждым CPU по CPUID.
//!
//! * SMEP (CR4.20): ядро не исполняет user-страницы — прыжок по
//!   подставленному юзером указателю становится #PF, а не исполнением.
//! * SMAP (CR4.21): ядро не читает/пишет user-страницы вне usercopy
//!   (`usercopy::raw_copy` открывает доступ STAC/CLAC на время копии).
//!   SFMASK снимает RFLAGS.AC на входе syscall, юзер его не пронесёт.
//! * UMIP (CR4.11): SGDT/SIDT/SLDT/SMSW/STR в ring3 — #GP (адреса
//!   таблиц ядра не утекают в юзер).

use core::arch::x86_64::__cpuid_count;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::fpu::{read_cr4, write_cr4};

/// Non-zero once CR4.SMAP is enabled; read by IDT entry stubs before `clac`.
#[unsafe(no_mangle)]
pub static NOMAD_SMAP_ENABLED: AtomicU8 = AtomicU8::new(0);

/// CR4.MCE.
const CR4_MCE: u64 = 1 << 6;
/// CR4.UMIP.
pub const CR4_UMIP: u64 = 1 << 11;
/// CR4.SMEP.
pub const CR4_SMEP: u64 = 1 << 20;
/// CR4.SMAP.
pub const CR4_SMAP: u64 = 1 << 21;

/// Включает на ЭТОМ CPU то, что он умеет; возвращает включённые биты.
pub fn init_cpu() -> u64 {
    // Without it a machine check does not reach its handler: the CPU
    // shuts down and the machine restarts without a word.
    if __cpuid_count(1, 0).edx & (1 << 7) != 0 {
        // SAFETY: the CPU has the bit; the handler is in the IDT, and
        // before the IDT is loaded the outcome is the same shutdown.
        unsafe { write_cr4(read_cr4() | CR4_MCE) };
    }
    // SAFETY: CPUID leaf 7 subleaf 0 — без побочных эффектов; max leaf
    // проверен leaf 0.
    let max = __cpuid_count(0, 0).eax;
    if max < 7 {
        return 0;
    }
    // SAFETY: см. выше.
    let l7 = __cpuid_count(7, 0);
    let mut bits = 0;
    if l7.ebx & (1 << 7) != 0 {
        bits |= CR4_SMEP;
    }
    if l7.ebx & (1 << 20) != 0 {
        bits |= CR4_SMAP;
    }
    if l7.ecx & (1 << 2) != 0 {
        bits |= CR4_UMIP;
    }
    if bits != 0 {
        // SAFETY: RMW поверх прочитанного CR4; биты поддержаны (CPUID),
        // ядро не исполняет и не трогает user-страницы вне usercopy.
        unsafe { write_cr4(read_cr4() | bits) };
        if bits & CR4_SMAP != 0 {
            NOMAD_SMAP_ENABLED.store(1, Ordering::Relaxed);
        }
    }
    bits
}

/// Строка для лога загрузки.
pub fn describe(bits: u64) -> &'static str {
    match (bits & CR4_SMEP != 0, bits & CR4_SMAP != 0, bits & CR4_UMIP != 0) {
        (true, true, true) => "SMEP+SMAP+UMIP",
        (true, true, false) => "SMEP+SMAP",
        (true, false, true) => "SMEP+UMIP",
        (true, false, false) => "SMEP",
        (false, true, true) => "SMAP+UMIP",
        (false, true, false) => "SMAP",
        (false, false, true) => "UMIP",
        (false, false, false) => "none",
    }
}
