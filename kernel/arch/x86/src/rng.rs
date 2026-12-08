//! Аппаратные источники энтропии x86 (2026-12-08): RDSEED и RDRAND.
//!
//! RDSEED — выход условного источника шума (полная энтропия на бит, по
//! спецификации Intel/AMD); RDRAND — выход DRBG, пересеваемого тем же
//! источником (ядро кредитует его наполовину). Оба могут временно
//! отказать (CF=0) — повтор ограничен. Наличие — по CPUID
//! (RDRAND: leaf 1 ECX[30]; RDSEED: leaf 7.0 EBX[18]): на CPU без
//! инструкции её исполнение — #UD.
//!
//! Только целочисленные регистры: вызывается из boot-пути ядра.

/// Сколько раз повторять инструкцию при CF=0 (рекомендация Intel — 10
/// для RDRAND; RDSEED отказывает чаще, ему — больше).
const RDRAND_RETRIES: usize = 10;
const RDSEED_RETRIES: usize = 64;

/// Есть ли RDRAND.
pub fn has_rdrand() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        raw_cpuid::native_cpuid::cpuid_count(1, 0).ecx & (1 << 30) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Есть ли RDSEED.
pub fn has_rdseed() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let max = raw_cpuid::native_cpuid::cpuid_count(0, 0).eax;
        max >= 7 && raw_cpuid::native_cpuid::cpuid_count(7, 0).ebx & (1 << 18) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Одно 64-битное слово RDSEED (`None` — нет инструкции или источник
/// исчерпан после повторов).
pub fn rdseed64() -> Option<u64> {
    if !has_rdseed() {
        return None;
    }
    for _ in 0..RDSEED_RETRIES {
        let (v, ok): (u64, u8);
        // SAFETY: инструкция есть (CPUID выше); пишет только регистры.
        unsafe {
            core::arch::asm!("rdseed {v}", "setc {ok}", v = out(reg) v, ok = out(reg_byte) ok,
                options(nomem, nostack));
        }
        if ok == 1 {
            return Some(v);
        }
        core::hint::spin_loop();
    }
    None
}

/// Одно 64-битное слово RDRAND.
pub fn rdrand64() -> Option<u64> {
    if !has_rdrand() {
        return None;
    }
    for _ in 0..RDRAND_RETRIES {
        let (v, ok): (u64, u8);
        // SAFETY: инструкция есть (CPUID выше); пишет только регистры.
        unsafe {
            core::arch::asm!("rdrand {v}", "setc {ok}", v = out(reg) v, ok = out(reg_byte) ok,
                options(nomem, nostack));
        }
        if ok == 1 {
            return Some(v);
        }
    }
    None
}
