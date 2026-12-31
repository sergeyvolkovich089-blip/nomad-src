//! SipHash-1-3 (64-бит выход, ключ 128 бит) — хеш имён каталогов (§4.7).
//!
//! Ключ — UUID тома (соль), поэтому подбор коллизий имён внешним
//! злоумышленником бесперспективен. Реализация no_std, без зависимостей.

#[inline(always)]
fn rotl(x: u64, b: u32) -> u64 {
    x.rotate_left(b)
}

struct Sip {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
}

impl Sip {
    #[inline(always)]
    fn round(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = rotl(self.v1, 13);
        self.v1 ^= self.v0;
        self.v0 = rotl(self.v0, 32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = rotl(self.v3, 16);
        self.v3 ^= self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = rotl(self.v3, 21);
        self.v3 ^= self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = rotl(self.v1, 17);
        self.v1 ^= self.v2;
        self.v2 = rotl(self.v2, 32);
    }
}

/// SipHash-1-3 с ключом `key` по данным `data`.
pub fn siphash13(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
    let k1 = u64::from_le_bytes([key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15]]);
    let mut s = Sip {
        v0: k0 ^ 0x736f_6d65_7074_6575,
        v1: k1 ^ 0x646f_7261_6e64_6f6d,
        v2: k0 ^ 0x6c79_6765_6e65_7261,
        v3: k1 ^ 0x7465_6462_7974_6573,
    };

    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let m = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        s.v3 ^= m;
        s.round(); // c = 1 раунд на блок
        s.v0 ^= m;
    }
    let rem = chunks.remainder();
    let mut last = [0u8; 8];
    last[..rem.len()].copy_from_slice(rem);
    let m = ((data.len() as u64) & 0xFF) << 56 | u64::from_le_bytes(last);
    s.v3 ^= m;
    s.round();
    s.v0 ^= m;
    s.v2 ^= 0xFF;
    s.round();
    s.round();
    s.round(); // d = 3 финальных раунда
    s.v0 ^ s.v1 ^ s.v2 ^ s.v3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_keyed() {
        let k1 = [1u8; 16];
        let k2 = [2u8; 16];
        let a = siphash13(&k1, b"readme");
        assert_eq!(a, siphash13(&k1, b"readme"));
        assert_ne!(a, siphash13(&k2, b"readme"));
        // Разные длины — разные хеши (нет тривиальных коллизий длины).
        assert_ne!(siphash13(&k1, b""), siphash13(&k1, b"\0"));
        assert_ne!(siphash13(&k1, b"ab"), siphash13(&k1, b"abc"));
    }

    #[test]
    fn distribution_sanity() {
        // Восемь ближайших имён не дают вырожденных совпадений старших битов.
        let k = [7u8; 16];
        let mut seen = alloc::vec![];
        for i in 0..64u64 {
            let name = alloc::format!("name-{i}");
            let h = siphash13(&k, name.as_bytes());
            assert!(!seen.contains(&h));
            seen.push(h);
        }
    }
}
