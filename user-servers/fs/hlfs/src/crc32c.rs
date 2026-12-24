//! CRC32C (Castagnoli, полином 0x1EDC88320 / reflected 0x82F63B78).
//!
//! Стандартные параметры iSCSI/RFC 3720: init 0xFFFFFFFF, отражённый
//! алгоритм, финальный XOR 0xFFFFFFFF — тестовый вектор "123456789"
//! обязан давать 0xE3069283.
//!
//! Сумма считается у каждой страницы каждого чтения и записи, поэтому
//! её скорость — потолок скорости тома: на x86_64 с SSE4.2 работает
//! инструкция `crc32`, иначе — таблицы по 8 байт за шаг. Таблицы строятся
//! в `const`-контексте, рантайм-инициализации нет (no_std).

/// `[0]` — байтовая таблица (reflected, poly 0x82F63B78); `[k]` — вклад
/// байта, за которым в слове идут ещё `k` байт.
static TABLES: [[u32; 256]; 8] = build_tables();

const fn build_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0x82F6_3B78 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut i = 0usize;
        while i < 256 {
            let c = t[k - 1][i];
            t[k][i] = t[0][(c & 0xFF) as usize] ^ (c >> 8);
            i += 1;
        }
        k += 1;
    }
    t
}

fn word(bytes: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(bytes);
    u64::from_le_bytes(w)
}

/// Состояние `c` (без xorout) после `data` — таблицами.
fn update_tables(mut c: u32, data: &[u8]) -> u32 {
    let mut words = data.chunks_exact(8);
    for w in &mut words {
        let x = word(w) ^ c as u64;
        c = 0;
        let mut k = 0;
        while k < 8 {
            c ^= TABLES[7 - k][(x >> (8 * k)) as usize & 0xFF];
            k += 1;
        }
    }
    for &b in words.remainder() {
        c = TABLES[0][((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c
}

/// Инструкция `crc32`. Она работает на общих регистрах, поэтому годится и
/// цели без SSE (`x86_64-unknown-none`), где `target_feature` SSE4.2 не
/// включить: отсюда ассемблер, а не интринсик.
#[cfg(target_arch = "x86_64")]
mod hw {
    use core::sync::atomic::{AtomicU8, Ordering};

    /// Есть ли инструкция: 0 — ещё не спрашивали, 1 — нет, 2 — есть. Под
    /// гипервизором CPUID — выход из гостя, один на процесс.
    static HAVE: AtomicU8 = AtomicU8::new(0);

    pub fn have() -> bool {
        match HAVE.load(Ordering::Relaxed) {
            0 => {
                // SAFETY: CPUID есть на любом x86_64.
                #[allow(unused_unsafe)]
                let have = unsafe { core::arch::x86_64::__cpuid(1) }.ecx & (1 << 20) != 0;
                HAVE.store(1 + have as u8, Ordering::Relaxed);
                have
            }
            seen => seen == 2,
        }
    }

    /// Как [`super::update_tables`].
    ///
    /// # Safety
    /// У процессора есть инструкция ([`have`]).
    pub unsafe fn update(c: u32, data: &[u8]) -> u32 {
        let mut c = c as u64;
        let mut words = data.chunks_exact(8);
        for w in &mut words {
            // SAFETY: только регистры; флаги инструкция не меняет.
            unsafe {
                core::arch::asm!("crc32 {c}, {w}", c = inout(reg) c, w = in(reg) super::word(w),
                    options(pure, nomem, nostack, preserves_flags));
            }
        }
        let mut c = c as u32;
        for &b in words.remainder() {
            // SAFETY: то же.
            unsafe {
                core::arch::asm!("crc32 {c:e}, {b}", c = inout(reg) c, b = in(reg_byte) b,
                    options(pure, nomem, nostack, preserves_flags));
            }
        }
        c
    }
}

fn update(c: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if hw::have() {
        // SAFETY: инструкция есть.
        return unsafe { hw::update(c, data) };
    }
    update_tables(c, data)
}

/// Однократный CRC32C по буферу (init/xorout по RFC 3720).
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_chain(0, data)
}

/// Цепочка CRC (M2, §4.9): `crc32c_chain(crc32c(a), b) == crc32c(a ++ b)`.
/// Сквозной CRC по образам транзакции считается именно так.
pub fn crc32c_chain(prev: u32, data: &[u8]) -> u32 {
    !update(!prev, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Эталонная битовая реализация (по определению алгоритма).
    fn crc32c_bitwise(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                let bit = c & 1;
                c >>= 1;
                if bit != 0 {
                    c ^= 0x82F6_3B78;
                }
            }
        }
        c ^ 0xFFFF_FFFF
    }

    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn known_vectors() {
        // RFC 3720 / общеизвестные векторы CRC-32C.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0x00; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFF; 32]), 0x62A8_AB43);
        assert_eq!(crc32c(&(0u8..32).collect::<Vec<u8>>()), 0x46DD_794E);
        assert_eq!(crc32c(b""), 0x0);
    }

    #[test]
    fn chain_composes_like_concat() {
        let a: Vec<u8> = (0..77u8).collect();
        let b: Vec<u8> = (200..255u8).collect();
        let mut whole = a.clone();
        whole.extend_from_slice(&b);
        assert_eq!(crc32c_chain(crc32c(&a), &b), crc32c(&whole));
        // цепочка от нуля == обычный CRC; пустой шаг — тождество.
        assert_eq!(crc32c_chain(0, &a), crc32c(&a));
        assert_eq!(crc32c_chain(42, b""), 42);
    }

    /// Инструкция, таблицы и определение дают одно: короткие и страничные
    /// длины, любое выравнивание начала, любое начальное состояние.
    #[test]
    fn every_way_matches_the_definition() {
        let mut st: u64 = 0x9E37_79B9_7F4A_7C15;
        let buf: Vec<u8> = (0..4200).map(|_| xorshift(&mut st) as u8).collect();
        for len in (0..=64).chain([4095, 4096, 4097]) {
            for start in 0..9 {
                let data = &buf[start..start + len];
                let want = crc32c_bitwise(data);
                assert_eq!(!update_tables(!0, data), want, "tables, len={len} start={start}");
                assert_eq!(crc32c(data), want, "len={len} start={start}");
                #[cfg(target_arch = "x86_64")]
                if hw::have() {
                    let c = xorshift(&mut st) as u32;
                    // SAFETY: инструкция есть.
                    assert_eq!(unsafe { hw::update(c, data) }, update_tables(c, data), "len={len} start={start}");
                }
            }
        }
    }
}
