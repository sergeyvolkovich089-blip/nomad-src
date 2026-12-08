//! CRC32C (Castagnoli, полином 0x1EDC88320 / reflected 0x82F63B78).
//!
//! Стандартные параметры iSCSI/RFC 3720: init 0xFFFFFFFF, отражённый
//! алгоритм, финальный XOR 0xFFFFFFFF — тестовый вектор "123456789"
//! обязан давать 0xE3069283. Таблица строится в `const`-контексте,
//! рантайм-инициализации нет (no_std).

/// Таблица байтового CRC32C (reflected, poly 0x82F63B78).
pub static CRC32C_TABLE: [u32; 256] = build_table();

const fn build_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0x82F6_3B78 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

/// Однократный CRC32C по буферу (init/xorout по RFC 3720).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = CRC32C_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// Цепочка CRC (M2, §4.9): `crc32c_chain(crc32c(a), b) == crc32c(a ++ b)`.
/// Сквозной CRC по образам транзакции считается именно так.
pub fn crc32c_chain(prev: u32, data: &[u8]) -> u32 {
    let mut c = !prev;
    for &b in data {
        c = CRC32C_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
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

    #[test]
    fn table_matches_bitwise() {
        let mut st: u64 = 0x9E37_79B9_7F4A_7C15;
        for len in [1usize, 2, 3, 7, 8, 9, 64, 4096, 4097] {
            let mut buf = alloc::vec![0u8; len];
            for b in buf.iter_mut() {
                *b = (xorshift(&mut st) & 0xFF) as u8;
            }
            assert_eq!(crc32c(&buf), crc32c_bitwise(&buf), "len={len}");
        }
    }
}
