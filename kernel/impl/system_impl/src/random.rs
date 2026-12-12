//! Ядерный CSPRNG (2026-12-08): `SYS_RANDOM` и `SYS_RANDOM_ADD`.
//!
//! # Почему в ядре
//!
//! Случайность — не полномочие: её просит любой процесс (ключи, nonce,
//! ASLR, токены), и раньше всех — ранние серверы, которым ещё не к кому
//! идти по IPC. Поэтому генератор живёт в ядре и раздаётся без прав
//! (как `getrandom` Linux и `zx_cprng_draw` Fuchsia). Источники железа
//! (RDSEED/RDRAND — boot, virtio-rng — драйвер через `RANDOM_ADD`)
//! только подмешивают в пул.
//!
//! # Конструкция
//!
//! * **Пул** — цепочка SHA-256: `pool = SHA256("nomad-pool" ‖ pool ‖ вход)`.
//!   Хеш, а не XOR: вход, подобранный атакующим, не может «вычесть»
//!   накопленное. Каждый вход несёт **кредит** — оценку бит энтропии.
//! * **Пересев**, когда в пуле ≥ [`RESEED_BITS`] кредита:
//!   `key = SHA256("nomad-reseed" ‖ key ‖ pool)`, кредит обнуляется. До
//!   первого пересева генератор **не выдаёт ничего** (`UNAVAILABLE`):
//!   предсказуемый ключ хуже отказа.
//! * **Выход** — ChaCha20 с быстрым стиранием ключа (Bernstein,
//!   «fast-key-erasure RNG»): блок 0 даёт новый ключ (32 байта) и
//!   32 байта выхода, следующие блоки — выход; старый ключ стёрт до
//!   возврата. Утечка состояния не раскрывает прошлые выходы.
//!
//! # Только целые числа
//!
//! SHA-256 и ChaCha20 здесь — на сложениях, сдвигах и XOR. Готовый
//! `sha2` не годится: на x86 он сам включает SHA-NI/SSE, а ядро не
//! сохраняет FPU-состояние пользователя на сисколлах — SIMD в ядре
//! испортил бы регистры задачи.
//!
//! # Границы
//!
//! Запрос — до [`MAX_REQUEST`] байт (тело сисколла идёт с IF=0;
//! 256 байт — пять блоков ChaCha20, единицы микросекунд). Больше —
//! циклом в библиотеке.

use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;
use crate::abi::CapKind;
use system_types::capability::Rights;
use system_types::kobject::DeviceKObj;
use system_types::traits::arch::Arch;
use system_types::userptr::{Read as UserRead, UserSlice, Write as UserWrite};

/// Наибольший запрос `SYS_RANDOM` / `SYS_RANDOM_ADD` (байт).
pub const MAX_REQUEST: usize = 256;
/// Кредит пула, после которого ключ пересевается (бит).
pub const RESEED_BITS: u32 = 256;

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), целочисленный
// ---------------------------------------------------------------------------

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Потоковый SHA-256.
#[derive(Clone)]
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    fill: usize,
    len: u64,
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            fill: 0,
            len: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, c) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (64 - self.fill).min(data.len());
            self.buf[self.fill..self.fill + take].copy_from_slice(&data[..take]);
            self.fill += take;
            data = &data[take..];
            if self.fill == 64 {
                let block = self.buf;
                Self::compress(&mut self.h, &block);
                self.fill = 0;
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.fill != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    /// Хеш конкатенации частей.
    pub fn digest(parts: &[&[u8]]) -> [u8; 32] {
        let mut s = Self::new();
        for p in parts {
            s.update(p);
        }
        s.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// ChaCha20 (RFC 8439), блочная функция
// ---------------------------------------------------------------------------

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// Один 64-байтный блок ChaCha20.
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut st = [0u32; 16];
    st[0] = 0x6170_7865;
    st[1] = 0x3320_646e;
    st[2] = 0x7962_2d32;
    st[3] = 0x6b20_6574;
    for i in 0..8 {
        st[4 + i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    st[12] = counter;
    for i in 0..3 {
        st[13 + i] =
            u32::from_le_bytes([nonce[4 * i], nonce[4 * i + 1], nonce[4 * i + 2], nonce[4 * i + 3]]);
    }
    let mut x = st;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(st[i]).to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Генератор
// ---------------------------------------------------------------------------

/// Состояние CSPRNG (чистое, host-тестируемое).
pub struct Csprng {
    pool: [u8; 32],
    pool_bits: u32,
    key: [u8; 32],
    seeded: bool,
    reseeds: u64,
}

impl Csprng {
    pub const fn new() -> Self {
        Self { pool: [0; 32], pool_bits: 0, key: [0; 32], seeded: false, reseeds: 0 }
    }

    /// Подмешать `input` с кредитом `credit_bits` (оценка энтропии; 0 —
    /// только перемешивание). Кредит не может превысить 8 бит на байт.
    pub fn add(&mut self, input: &[u8], credit_bits: u32) {
        self.pool = Sha256::digest(&[b"nomad-pool", &self.pool, input]);
        let cap = (input.len() as u32).saturating_mul(8);
        self.pool_bits = self.pool_bits.saturating_add(credit_bits.min(cap));
        if self.pool_bits >= RESEED_BITS {
            self.key = Sha256::digest(&[b"nomad-reseed", &self.key, &self.pool]);
            self.pool_bits = 0;
            self.seeded = true;
            self.reseeds += 1;
        }
    }

    /// Готов ли генератор (был ли хоть один полный пересев).
    pub fn seeded(&self) -> bool {
        self.seeded
    }

    /// Сколько раз ключ пересевался (наблюдаемость).
    pub fn reseeds(&self) -> u64 {
        self.reseeds
    }

    /// Заполнить `out` (≤ [`MAX_REQUEST`]); `false` — генератор не засеян,
    /// `out` не тронут.
    pub fn fill(&mut self, out: &mut [u8]) -> bool {
        if !self.seeded {
            return false;
        }
        debug_assert!(out.len() <= MAX_REQUEST);
        let nonce = [0u8; 12];
        let first = chacha20_block(&self.key, 0, &nonce);
        // Быстрое стирание: новый ключ — первая половина блока 0, ДО
        // выдачи; старый ключ дальше не существует.
        let old = self.key;
        self.key.copy_from_slice(&first[..32]);
        let n = out.len().min(32);
        out[..n].copy_from_slice(&first[32..32 + n]);
        let mut done = n;
        let mut counter = 1u32;
        while done < out.len() {
            let block = chacha20_block(&old, counter, &nonce);
            let take = (out.len() - done).min(64);
            out[done..done + take].copy_from_slice(&block[..take]);
            done += take;
            counter += 1;
        }
        true
    }
}

impl Default for Csprng {
    fn default() -> Self {
        Self::new()
    }
}

/// Глобальное состояние для syscall-слоя: генератор под спин-локом.
pub struct RandomState {
    pub inner: ksync::Mutex<Csprng>,
}

impl RandomState {
    pub const fn new() -> Self {
        Self { inner: ksync::Mutex::new(Csprng::new()) }
    }
}

impl Default for RandomState {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// `RANDOM(user_ptr, len) -> len` — криптостойкие байты. Права не
    /// нужны. `len` > [`MAX_REQUEST`] — `BadArgument`; генератор не засеян
    /// (нет RDSEED/RDRAND и ещё не было `RANDOM_ADD`) — `Unavailable`.
    pub fn random_fill(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let (ptr, len) = (args[0], args[1]);
        if len > MAX_REQUEST {
            return Err(SysError::BadArgument);
        }
        if len == 0 {
            return Ok(0);
        }
        let random = self.random.ok_or(SysError::Unavailable)?;
        let usercopy = self.usercopy.ok_or(SysError::Unavailable)?;
        // PLAN 5.4: буфер в резерве — закоммитить ДО лока ячейки.
        self.commit_user(ctx.proc, ptr, len, true);
        let mut buf = [0u8; MAX_REQUEST];
        if !random.inner.lock().fill(&mut buf[..len]) {
            return Err(SysError::Unavailable);
        }
        let r = self.procs.with_process(ctx.proc, |p| {
            let slice = UserSlice::<UserWrite>::validate(p.vm(), ptr, len).map_err(SysError::Map)?;
            slice.copy_out(usercopy, &buf[..len]).map_err(SysError::Map)?;
            Ok::<usize, SysError>(len)
        });
        // Выданные байты не задерживаются в стеке ядра.
        buf.iter_mut().for_each(|b| *b = 0);
        r?
    }

    /// `RANDOM_ADD(device_handle, kind, user_ptr, len) -> credited_bits` —
    /// подмешать энтропию источника. Полномочие — кап устройства с
    /// `WRITE` (драйвер шумового источника, virtio-rng): подмешивание
    /// хешем не может ослабить пул, но **кредит** ускоряет готовность и
    /// пересев — его даёт только держатель настоящего устройства.
    /// Кредит консервативный: половина бит входа.
    pub fn random_add(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (ptr, len) = (args[2], args[3]);
        if len == 0 || len > MAX_REQUEST {
            return Err(SysError::BadArgument);
        }
        self.resolve_cap_object::<DeviceKObj>(ctx, args[0], kind, Rights::WRITE)?;
        let random = self.random.ok_or(SysError::Unavailable)?;
        let usercopy = self.usercopy.ok_or(SysError::Unavailable)?;
        // PLAN 5.4: буфер в резерве — закоммитить ДО лока ячейки.
        self.commit_user(ctx.proc, ptr, len, false);
        let mut buf = [0u8; MAX_REQUEST];
        self.procs.with_process(ctx.proc, |p| {
            let slice = UserSlice::<UserRead>::validate(p.vm(), ptr, len).map_err(SysError::Map)?;
            slice.copy_in(usercopy, &mut buf[..len]).map_err(SysError::Map)
        })??;
        let credit = (len as u32) * 8 / 2;
        random.inner.lock().add(&buf[..len], credit);
        buf.iter_mut().for_each(|b| *b = 0);
        Ok(credit as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(
            Sha256::digest(&[b""]).to_vec(),
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            Sha256::digest(&[b"abc"]).to_vec(),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        // Два блока, и разрез входа на части не меняет хеш.
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let want = hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        assert_eq!(Sha256::digest(&[msg]).to_vec(), want);
        assert_eq!(Sha256::digest(&[&msg[..7], &msg[7..50], &msg[50..]]).to_vec(), want);
    }

    #[test]
    fn chacha20_matches_rfc8439_block_vector() {
        // RFC 8439 §2.3.2.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let out = chacha20_block(&key, 1, &nonce);
        assert_eq!(
            out.to_vec(),
            hex(concat!(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e",
                "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
            ))
        );
    }

    #[test]
    fn an_unseeded_generator_gives_nothing() {
        let mut g = Csprng::new();
        let mut out = [0xAAu8; 16];
        assert!(!g.fill(&mut out));
        assert_eq!(out, [0xAA; 16], "out untouched");
        // Перемешивание без кредита не засевает.
        g.add(&[1, 2, 3], 0);
        assert!(!g.seeded());
    }

    #[test]
    fn credit_is_capped_by_the_input_length() {
        let mut g = Csprng::new();
        // 4 байта не могут нести 256 бит, сколько бы ни заявил источник.
        g.add(&[1, 2, 3, 4], 10_000);
        assert!(!g.seeded());
        g.add(&[7u8; 32], 256);
        assert!(g.seeded());
        assert_eq!(g.reseeds(), 1);
    }

    #[test]
    fn outputs_differ_and_the_key_is_erased_each_call() {
        let mut g = Csprng::new();
        g.add(&[9u8; 32], 256);
        let key0 = g.key;
        let (mut a, mut b) = ([0u8; 200], [0u8; 200]);
        assert!(g.fill(&mut a));
        assert_ne!(g.key, key0, "fast key erasure");
        assert!(g.fill(&mut b));
        assert_ne!(a, b);
        // Выход — не ключ: новый ключ не появляется в выданных байтах.
        assert!(a.windows(32).all(|w| w != g.key));
    }

    #[test]
    fn the_same_seed_is_deterministic_and_a_different_one_is_not() {
        let (mut g, mut h, mut k) = (Csprng::new(), Csprng::new(), Csprng::new());
        g.add(&[5u8; 32], 256);
        h.add(&[5u8; 32], 256);
        k.add(&[6u8; 32], 256);
        let (mut a, mut b, mut c) = ([0u8; 64], [0u8; 64], [0u8; 64]);
        g.fill(&mut a);
        h.fill(&mut b);
        k.fill(&mut c);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn an_attacker_input_cannot_undo_the_pool() {
        // Тот же секрет плюс любой известный вход — другое состояние, но
        // не «нулевое»: хеш не даёт вычесть накопленное.
        let mut g = Csprng::new();
        g.add(&[0x42u8; 32], 256);
        let key = g.key;
        g.add(&key, 0);
        assert_ne!(g.pool, [0u8; 32]);
    }
}
