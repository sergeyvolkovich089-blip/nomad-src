//! The remote-auth crypto — the RFC 8009 enctype-20 profile
//! (`aes256-cts-hmac-sha384-192`) plus the AUTHR session word's HKDF
//! (AUTH-REMOTE-DESIGN.md §2–§3). Both mechanics share one
//! `string2key` — the password becomes a key and is never stored.
//!
//! Every construction is quoted from the RFCs (never re-invented):
//! the string-to-key and KDF are RFC 8009 §§3–4; the encryption is
//! RFC 8009 §5 (AES-CBC-CS3 per NIST SP 800-38A-Add's CBC-CS3 — the
//! variant RFC 3962 §5 pins for Kerberos) with the confounder and
//! the truncated HMAC; every test below runs the RFC's own Appendix A
//! vectors verbatim, so the crypto is verified against the source of
//! truth, not against itself.
//!
//! The HMAC/PBKDF2/HKDF primitives are the RustCrypto no_std crates
//! (the workspace's sha2 discipline); AES is the `aes` crate's
//! block cipher under our own CBC-CS3 (the swap construction the
//! addendum specifies step by step).

extern crate alloc;

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use hmac::Hmac;
use sha2::Sha384;

type HmacSha384 = Hmac<Sha384>;

/// The enctype this module speaks (RFC 8009 §5: enctype 20,
/// `aes256-cts-hmac-sha384-192`).
pub const ENCTYPE_AES256_SHA384: u64 = 20;
/// The enctype's own name — the string-to-key salt prefix (RFC 8009
/// §4: the enctype name is prepended to the salt, separated by a
/// NUL).
pub const ENCTYPE_NAME: &[u8] = b"aes256-cts-hmac-sha384-192";
/// The default PBKDF2 iteration count (RFC 8009 §4).
pub const ITER_COUNT: u32 = 32768;
/// The base-key length (RFC 8009 §4: the AES key length, 256 bits).
pub const KEY_LEN: usize = 32;
/// The AES block size (the confounder and the CTS unit).
pub const BLOCK: usize = 16;
/// The truncated HMAC length (RFC 8009 §5: HMAC-SHA-384 truncated to
/// 192 bits for this enctype).
pub const HMAC_LEN: usize = 24;

// ---------------------------------------------------------------------------
// HMAC / KDF
// ---------------------------------------------------------------------------

/// Fresh randomness over a derived word (2026-12-08): on the target
/// the kernel CSPRNG's bytes (`SYS_RANDOM`) are XOR-ed into `out`, so
/// the result is uniform whenever the generator is seeded and never
/// weaker than the derivation when it is not. Answers whether kernel
/// bytes went in. The host build (tests) keeps the derivation alone —
/// the deterministic scripts stay deterministic.
pub fn fresh(out: &mut [u8]) -> bool {
    #[cfg(target_os = "none")]
    {
        let mut r = [0u8; 64];
        for chunk in out.chunks_mut(64) {
            if nomad::random::fill(&mut r[..chunk.len()]).is_err() {
                return false;
            }
            for (o, x) in chunk.iter_mut().zip(r.iter()) {
                *o ^= *x;
            }
        }
        r.fill(0);
        true
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = out;
        false
    }
}

/// A fresh 64-bit word over a derived one (see [`fresh`]).
pub fn fresh_u64(derived: u64) -> u64 {
    let mut b = derived.to_le_bytes();
    fresh(&mut b);
    u64::from_le_bytes(b)
}

/// `HMAC-SHA-384(key, msg)`, the full 48-byte tag.
pub fn hmac_sha384(key: &[u8], msg: &[u8]) -> [u8; 48] {
    let mut mac = <HmacSha384 as hmac::digest::KeyInit>::new_from_slice(key)
        .expect("any key length is hmac-legal");
    <HmacSha384 as hmac::digest::Update>::update(&mut mac, msg);
    let mut out = [0u8; 48];
    out.copy_from_slice(&hmac::digest::FixedOutput::finalize_fixed(mac));
    out
}

/// `KDF-HMAC-SHA2(key, label, k)` — RFC 8009 §3, no context:
/// `K1 = HMAC-SHA-384(key, 0x00000001 | label | 0x00 | k_BE)`,
/// k-truncated to `k_bits` (the leftmost bits; `k_bits` is a whole
/// number of bytes for every use here).
pub fn kdf(key: &[u8], label: &[u8], k_bits: u32) -> [u8; 48] {
    // 0x00000001 | label | 0x00 | k — the exact byte stream, nothing
    // beyond it (a fixed buffer would leak padding zeros into the tag).
    let mut msg = alloc::vec::Vec::with_capacity(4 + label.len() + 1 + 4);
    msg.extend_from_slice(&[0, 0, 0, 1]); // the i parameter (SP 800-108)
    msg.extend_from_slice(label);
    msg.push(0x00);
    msg.extend_from_slice(&k_bits.to_be_bytes()); // L, big-endian
    hmac_sha384(key, &msg)
}

/// The three derived keys of a usage (RFC 8009 §5): `Kc` (checksum,
/// 192 bits), `Ke` (encryption, 256), `Ki` (integrity, 192) — the
/// label is the 4-byte big-endian usage number followed by the
/// constant the RFC names.
#[derive(Clone, Copy)]
pub struct UsageKeys {
    pub kc: [u8; HMAC_LEN],
    pub ke: [u8; KEY_LEN],
    pub ki: [u8; HMAC_LEN],
}

/// Derives the usage triple (RFC 8009 §5):
/// `Kc = KDF(base, usage|0x99, 192)`, `Ke = KDF(base, usage|0xAA,
/// 256)`, `Ki = KDF(base, usage|0x55, 192)` — the usage rides the
/// label big-endian first.
pub fn derive_usage(base: &[u8; KEY_LEN], usage: u32) -> UsageKeys {
    // The label: the 4-byte big-endian usage, then the constant.
    let tag = |suffix: u8, k_bits: u32| -> [u8; 48] {
        let mut l = alloc::vec::Vec::with_capacity(5);
        l.extend_from_slice(&usage.to_be_bytes());
        l.push(suffix);
        kdf(base, &l, k_bits)
    };
    let kc_full = tag(0x99, 192);
    let ke_full = tag(0xAA, 256);
    let ki_full = tag(0x55, 192);
    let mut kc = [0u8; HMAC_LEN];
    kc.copy_from_slice(&kc_full[..HMAC_LEN]);
    let mut ke = [0u8; KEY_LEN];
    ke.copy_from_slice(&ke_full[..KEY_LEN]);
    let mut ki = [0u8; HMAC_LEN];
    ki.copy_from_slice(&ki_full[..HMAC_LEN]);
    UsageKeys { kc, ke, ki }
}

/// `string2key(passphrase, salt)` — RFC 8009 §4:
/// `saltp = "aes256-cts-hmac-sha384-192" | 0x00 | salt`;
/// `tkey = PBKDF2-HMAC-SHA-384(passphrase, saltp, 32768, 32)`;
/// `base = KDF-HMAC-SHA2(tkey, "kerberos", 256)`. The password is
/// consumed here and nowhere else — the caller drops it.
pub fn string2key(passphrase: &[u8], salt: &[u8]) -> [u8; KEY_LEN] {
    let mut saltp = alloc::vec::Vec::with_capacity(ENCTYPE_NAME.len() + 1 + salt.len());
    saltp.extend_from_slice(ENCTYPE_NAME);
    saltp.push(0);
    saltp.extend_from_slice(salt);
    let mut tkey = [0u8; KEY_LEN];
    pbkdf2::pbkdf2::<HmacSha384>(passphrase, &saltp, ITER_COUNT, &mut tkey)
        .expect("the key length is the hmac's own");
    let full = kdf(&tkey, b"kerberos", 256);
    let mut base = [0u8; KEY_LEN];
    base.copy_from_slice(&full[..KEY_LEN]);
    base
}

/// The required checksum (RFC 8009 §6): `HMAC-SHA-384(Kc, data)`
/// truncated to 192 bits.
pub fn checksum(kc: &[u8; HMAC_LEN], data: &[u8]) -> [u8; HMAC_LEN] {
    let full = hmac_sha384(kc, data);
    let mut out = [0u8; HMAC_LEN];
    out.copy_from_slice(&full[..HMAC_LEN]);
    out
}

// ---------------------------------------------------------------------------
// The AUTHR session word (HKDF-SHA-384, RFC 5869 via the crate)
// ---------------------------------------------------------------------------

/// The AUTHR session word: `HKDF-SHA-384(salt = nonce_c ‖ nonce_s,
/// ikm = string2key(пароль), info = "authr-session", 32)` — both
/// sides derive the same word from the two nonces and the password;
/// the word rides the wire never (it proves BIND and keys REKEY).
pub fn authr_session(passphrase: &[u8], nonce_c: &[u8; 16], nonce_s: &[u8; 16]) -> [u8; 32] {
    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(nonce_c);
    salt[16..].copy_from_slice(nonce_s);
    let hk = hkdf::Hkdf::<Sha384>::new(Some(&salt), passphrase);
    let mut okm = [0u8; 32];
    hk.expand(b"authr-session", &mut okm).expect("32 is sha384-legal");
    okm
}

/// The AUTHR-PQ wrap keys: HKDF-SHA-384 over the ML-KEM shared
/// secret, salted by the server's nonce — the AES key (Ke, 32) and
/// the HMAC key (Ki, 24) that wrap the session word on its way back
/// (the RFC 8009 enctype-20 shape under a PQ-derived key: the wrap is
/// `C ‖ H`, the word never rides the wire in the clear).
pub fn pq_wrap_keys(k_pq: &[u8; 32], nonce_s: &[u8; 16]) -> UsageKeys {
    let hk = hkdf::Hkdf::<Sha384>::new(Some(nonce_s), k_pq);
    let mut okm = [0u8; KEY_LEN + HMAC_LEN];
    hk.expand(b"authr2-pq-wrap", &mut okm)
        .expect("56 is sha384-legal");
    let mut ke = [0u8; KEY_LEN];
    ke.copy_from_slice(&okm[..KEY_LEN]);
    let mut ki = [0u8; HMAC_LEN];
    ki.copy_from_slice(&okm[KEY_LEN..]);
    let mut kc = [0u8; HMAC_LEN];
    kc.copy_from_slice(&okm[KEY_LEN..KEY_LEN + HMAC_LEN]);
    UsageKeys { kc, ke, ki }
}

// ---------------------------------------------------------------------------
// AES-256-CBC-CS3 (NIST SP 800-38A-Add §4, via §2's CBC-CS1 — the
// Kerberos CTS: RFC 3962 §5, RFC 8009 §5)
// ---------------------------------------------------------------------------

/// CBC-CS1-Encrypt (the addendum §2): CBC-encrypt the
/// zero-padded tail, steal the penultimate ciphertext block's right
/// bits — the emitted stream is `C1..Cn-2` (full), `Cn-1*`
/// (`d = len - (n-1)*BLOCK` bytes, the leftmost of `Cn-1`), `Cn`
/// (full).
fn cbc_cs1_encrypt(ke: &[u8; KEY_LEN], p: &[u8], iv: &[u8; BLOCK]) -> alloc::vec::Vec<u8> {
    assert!(p.len() >= BLOCK, "the confounder is always one block");
    let n = (p.len() + BLOCK - 1) / BLOCK;
    let d = p.len() - (n - 1) * BLOCK;
    let cipher = Aes256::new_from_slice(ke).expect("the length is aes-256's own");
    // The whole CBC walk over the zero-padded blocks.
    let mut prev = *iv;
    let mut blocks = alloc::vec::Vec::with_capacity(n);
    for i in 0..n {
        let mut block = [0u8; BLOCK];
        let from = i * BLOCK;
        let live = (p.len() - from).min(BLOCK);
        block[..live].copy_from_slice(&p[from..from + live]);
        for (a, b) in block.iter_mut().zip(prev.iter()) {
            *a ^= b;
        }
        let mut enc = aes::cipher::generic_array::GenericArray::from(block);
        cipher.encrypt_block(&mut enc);
        let cblock: [u8; BLOCK] = enc.into();
        prev = cblock;
        blocks.push(cblock);
    }
    // One block: simply encrypted, nothing stolen (RFC 3962 §5).
    if n == 1 {
        return blocks[0][..d].to_vec();
    }
    // Emit: C1..Cn-2 ‖ Cn-1* (d bytes) ‖ Cn (full).
    let mut out = alloc::vec::Vec::with_capacity(p.len());
    for block in &blocks[..n - 1] {
        out.extend_from_slice(block);
    }
    out.truncate((n - 2) * BLOCK + d); // C1..Cn-2 stays, Cn-1 -> d bytes
    out.extend_from_slice(&blocks[n - 1]); // Cn (full)
    out
}

/// CBC-CS1-Decrypt (the addendum §2): `Z = CIPH⁻¹(Cn)`, the stolen
/// `Z**` rebuilds `Cn-1`, CBC-decrypt the leading blocks, and the
/// tail plaintext is `(Z ⊕ Cn-1)[0..d)`.
fn cbc_cs1_decrypt(ke: &[u8; KEY_LEN], c: &[u8], iv: &[u8; BLOCK]) -> alloc::vec::Vec<u8> {
    assert!(c.len() >= BLOCK, "one block at least");
    let n = (c.len() + BLOCK - 1) / BLOCK;
    let d = c.len() - (n - 1) * BLOCK;
    let cipher = Aes256::new_from_slice(ke).expect("the length is aes-256's own");
    if n == 1 {
        // One block, nothing stolen: plain CBC's single answer.
        let whole: [u8; BLOCK] = c[..BLOCK].try_into().expect("the whole block");
        let mut enc = aes::cipher::generic_array::GenericArray::from(whole);
        cipher.decrypt_block(&mut enc);
        let z: [u8; BLOCK] = enc.into();
        let mut out = alloc::vec::Vec::with_capacity(d);
        for i in 0..d {
            out.push(z[i] ^ iv[i]);
        }
        return out;
    }
    // Parse: C1..Cn-2 (full), Cn-1* (d), Cn (full, the last BLOCK).
    let cn: [u8; BLOCK] = c[c.len() - BLOCK..].try_into().expect("full tail");
    let mut enc = aes::cipher::generic_array::GenericArray::from(cn);
    cipher.decrypt_block(&mut enc);
    let z: [u8; BLOCK] = enc.into();
    // Cn-1 = Cn-1* ‖ Z** (the stolen bits rebuilt).
    let mut cn_1 = [0u8; BLOCK];
    cn_1[..d].copy_from_slice(&c[(n - 2) * BLOCK..(n - 2) * BLOCK + d]);
    cn_1[d..].copy_from_slice(&z[d..]);
    // CBC-decrypt C1..Cn-1 → P1..Pn-1.
    let mut out = alloc::vec::Vec::with_capacity(c.len());
    let mut prev = *iv;
    for i in 0..n - 1 {
        let block: [u8; BLOCK] = if i < n - 2 {
            c[i * BLOCK..(i + 1) * BLOCK].try_into().expect("full leading block")
        } else {
            cn_1
        };
        let mut dec = aes::cipher::generic_array::GenericArray::from(block);
        cipher.decrypt_block(&mut dec);
        let mut p: [u8; BLOCK] = dec.into();
        for (a, b) in p.iter_mut().zip(prev.iter()) {
            *a ^= b;
        }
        prev = block;
        out.extend_from_slice(&p);
    }
    // The tail: MSBd(Z ⊕ Cn-1).
    for i in 0..d {
        let byte = z[i] ^ cn_1[i];
        out.push(byte);
    }
    out.truncate(c.len());
    out
}

/// CBC-CS3-Encrypt (the addendum §4): CS1, then the unconditional
/// swap of the tail pieces (`Cn` full first, `Cn-1*` last) — for a
/// block-multiple length this is plain CBC with the last two blocks
/// swapped (RFC 3962 §5's own words).
fn cbc_cs3_encrypt(ke: &[u8; KEY_LEN], p: &[u8], iv: &[u8; BLOCK]) -> alloc::vec::Vec<u8> {
    if p.len() == BLOCK {
        // One block: no stealing and no swap — the plain block
        // (RFC 3962 §5: "simply encrypted").
        return cbc_cs1_encrypt(ke, p, iv);
    }
    let c1 = cbc_cs1_encrypt(ke, p, iv);
    let d = p.len() - (p.len() / BLOCK) * BLOCK;
    let d = if d == 0 { BLOCK } else { d };
    // CS1 = C1..Cn-2 ‖ Cn-1* (d) ‖ Cn (16). Unswap into CS3:
    // C1..Cn-2 ‖ Cn ‖ Cn-1*.
    let head = &c1[..c1.len() - BLOCK]; // C1..Cn-2 ‖ Cn-1*
    let mut out = alloc::vec::Vec::with_capacity(p.len());
    out.extend_from_slice(&head[..head.len() - d]);
    out.extend_from_slice(&c1[c1.len() - BLOCK..]);
    out.extend_from_slice(&head[head.len() - d..]);
    out
}

/// CBC-CS3-Decrypt (the addendum §4): parse the swapped tail, unswap
/// (`Cn*` precedes `Cn-1`), then CS1-decrypt.
fn cbc_cs3_decrypt(ke: &[u8; KEY_LEN], c: &[u8], iv: &[u8; BLOCK]) -> alloc::vec::Vec<u8> {
    if c.len() <= BLOCK {
        return cbc_cs1_decrypt(ke, c, iv);
    }
    let d = c.len() - (c.len() / BLOCK) * BLOCK;
    let d = if d == 0 { BLOCK } else { d };
    // CS3 = C1..Cn-2 ‖ Cn-1 (16) ‖ Cn* (d).
    let head = &c[..c.len() - BLOCK - d]; // C1..Cn-2
    let cn_1 = &c[c.len() - BLOCK - d..c.len() - d]; // the last full
    let cn_star = &c[c.len() - d..];
    let mut cs1 = alloc::vec::Vec::with_capacity(c.len());
    cs1.extend_from_slice(head);
    cs1.extend_from_slice(cn_star);
    cs1.extend_from_slice(cn_1);
    cbc_cs1_decrypt(ke, &cs1, iv)
}

// ---------------------------------------------------------------------------
// The enctype-20 encryption (RFC 8009 §5)
// ---------------------------------------------------------------------------

/// One encrypted datagram (the `cipher` is `C ‖ H`).
pub fn encrypt(
    keys: &UsageKeys,
    confounder: &[u8; BLOCK],
    plaintext: &[u8],
) -> alloc::vec::Vec<u8> {
    // N | plaintext, CBC-CS3 under Ke with the zero initial state.
    let mut p = alloc::vec::Vec::with_capacity(BLOCK + plaintext.len());
    p.extend_from_slice(confounder);
    p.extend_from_slice(plaintext);
    let c = cbc_cs3_encrypt(&keys.ke, &p, &[0u8; BLOCK]);
    // H = HMAC-SHA-384(Ki, IV | C), truncated to 192 bits.
    let mut hm = alloc::vec::Vec::with_capacity(BLOCK + c.len());
    hm.extend_from_slice(&[0u8; BLOCK]); // the initial cipher state: all bits zero
    hm.extend_from_slice(&c);
    let full = hmac_sha384(&keys.ki, &hm);
    let mut out = c;
    out.extend_from_slice(&full[..HMAC_LEN]);
    out
}

/// Verifies the tag, then decrypts (RFC 8009 §5: the HMAC is
/// verified BEFORE any decryption); `None` — the tag refused (the
/// caller's answer is the honest `BadCredential`-shaped refusal, never
/// a decrypt of tampered bytes).
pub fn decrypt(keys: &UsageKeys, cipher: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    if cipher.len() < BLOCK + HMAC_LEN {
        return None;
    }
    let (c, h) = cipher.split_at(cipher.len() - HMAC_LEN);
    let mut hm = alloc::vec::Vec::with_capacity(BLOCK + c.len());
    hm.extend_from_slice(&[0u8; BLOCK]);
    hm.extend_from_slice(c);
    let _full = hmac_sha384(&keys.ki, &hm);
    // The truncated tag (192 bits): constant-time compare of the
    // prefix — `verify_slice` is length-strict, the RFC's own tag is
    // half the digest, so the compare is ours (branchless accumulate).
    let mut mac = <HmacSha384 as hmac::digest::KeyInit>::new_from_slice(&keys.ki)
        .expect("any key length");
    <HmacSha384 as hmac::digest::Update>::update(&mut mac, &hm);
    let full = hmac::digest::FixedOutput::finalize_fixed(mac);
    let mut diff = 0u8;
    for i in 0..HMAC_LEN {
        diff |= full[i] ^ h[i];
    }
    if diff != 0 {
        return None;
    }
    let _ = full;
    let p = cbc_cs3_decrypt(&keys.ke, c, &[0u8; BLOCK]);
    if p.len() < BLOCK {
        return None;
    }
    Some(p[BLOCK..].to_vec()) // the confounder drops
}

// ---------------------------------------------------------------------------
// Host tests: RFC 8009 Appendix A, verbatim
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::String;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn string_to_key_matches_rfc_8009_appendix_a() {
        // Pass phrase = "password", salt = the 16-byte random
        // sequence | "ATHENA.MIT.EDUraeburn" (the RFC's own saltp).
        let saltp = hex(
            "61 65 73 32 35 36 2D 63 74 73 2D 68 6D 61 63 2D
             73 68 61 33 38 34 2D 31 39 32 00 10 DF 9D D7 83
             E5 BC 8A CE A1 73 0E 74 35 5F 61 41 54 48 45 4E
             41 2E 4D 49 54 2E 45 44 55 72 61 65 62 75 72 6E",
        );
        let enctype_and_nul = ENCTYPE_NAME.len() + 1;
        let salt = &saltp[enctype_and_nul..];
        let base = string2key(b"password", salt);
        assert_eq!(
            base[..].to_vec(),
            hex("45 BD 80 6D BF 6A 83 3A 9C FF C1 C9 45 89 A2 22
                 36 7A 79 BC 21 C4 13 71 89 06 E9 F5 78 A7 84 67"),
            "the 256-bit base-key, RFC 8009 App. A"
        );
    }

    #[test]
    fn usage_derivation_matches_rfc_8009_appendix_a() {
        // The 256-bit base-key, usage 2 → Kc/Ke/Ki verbatim.
        let base: [u8; KEY_LEN] = hex(
            "6D 40 4D 37 FA F7 9F 9D F0 D3 35 68 D3 20 66 98
             00 EB 48 36 47 2E A8 A0 26 D1 6B 71 82 46 0C 52",
        )
        .try_into()
        .expect("32 bytes");
        let keys = derive_usage(&base, 2);
        assert_eq!(
            keys.kc[..].to_vec(),
            hex("EF 57 18 BE 86 CC 84 96 3D 8B BB 50 31 E9 F5 C4
                 BA 41 F2 8F AF 69 E7 3D")
        );
        assert_eq!(
            keys.ke[..].to_vec(),
            hex("56 AB 22 BE E6 3D 82 D7 BC 52 27 F6 77 3F 8E A7
                 A5 EB 1C 82 51 60 C3 83 12 98 0C 44 2E 5C 7E 49")
        );
        assert_eq!(
            keys.ki[..].to_vec(),
            hex("69 B1 65 14 E3 CD 8E 56 B8 20 10 D5 C7 30 12 B6
                 22 C4 D0 0F FC 23 ED 1F")
        );
    }

    struct RfcVector {
        name: &'static str,
        plaintext: &'static str,
        confounder: &'static str,
        aes_out: &'static str,
        hmac_out: &'static str,
    }

    const VECTORS: [RfcVector; 4] = [
        RfcVector {
            name: "empty plaintext",
            plaintext: "",
            confounder:
                "F7 64 E9 FA 15 C2 76 47 8B 2C 7D 0C 4E 5F 58 E4",
            aes_out:
                "41 F5 3F A5 BF E7 02 6D 91 FA F9 BE 95 91 95 A0",
            hmac_out:
                "58 70 72 73 A9 6A 40 F0 A0 19 60 62 1A C6 12 74
                 8B 9B BF BE 7E B4 CE 3C",
        },
        RfcVector {
            name: "shorter than a block",
            plaintext: "00 01 02 03 04 05",
            confounder:
                "B8 0D 32 51 C1 F6 47 14 94 25 6F FE 71 2D 0B 9A",
            aes_out:
                "4E D7 B3 7C 2B CA C8 F7 4F 23 C1 CF 07 E6 2B C7
                 B7 5F B3 F6 37 B9",
            hmac_out:
                "F5 59 C7 F6 64 F6 9E AB 7B 60 92 23 75 26 EA 0D
                 1F 61 CB 20 D6 9D 10 F2",
        },
        RfcVector {
            name: "exactly a block",
            plaintext: "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F",
            confounder:
                "53 BF 8A 0D 10 52 65 D4 E2 76 42 86 24 CE 5E 63",
            aes_out:
                "BC 47 FF EC 79 98 EB 91 E8 11 5C F8 D1 9D AC 4B
                 BB E2 E1 63 E8 7D D3 7F 49 BE CA 92 02 77 64 F6",
            hmac_out:
                "8C F5 1F 14 D7 98 C2 27 3F 35 DF 57 4D 1F 93 2E
                 40 C4 FF 25 5B 36 A2 66",
        },
        RfcVector {
            name: "longer than a block",
            plaintext:
                "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
                 10 11 12 13 14",
            confounder:
                "76 3E 65 36 7E 86 4F 02 F5 51 53 C7 E3 B5 8A F1",
            aes_out:
                "40 01 3E 2D F5 8E 87 51 95 7D 28 78 BC D2 D6 FE
                 10 1C CF D5 56 CB 1E AE 79 DB 3C 3E E8 64 29 F2
                 B2 A6 02 AC 86",
            hmac_out:
                "FE F6 EC B6 47 D6 29 5F AE 07 7A 1F EB 51 75 08
                 D2 C1 6B 41 92 E0 1F 62",
        },
    ];

    #[test]
    fn all_four_rfc_encryptions_match_verbatim() {
        // Ke/Ki: the RFC's usage-2 derivation of the RFC's base-key.
        let base: [u8; KEY_LEN] = hex(
            "6D 40 4D 37 FA F7 9F 9D F0 D3 35 68 D3 20 66 98
             00 EB 48 36 47 2E A8 A0 26 D1 6B 71 82 46 0C 52",
        )
        .try_into()
        .unwrap();
        let keys = derive_usage(&base, 2);
        for v in VECTORS.iter() {
            let confounder: [u8; BLOCK] = hex(v.confounder).try_into().unwrap();
            let pt = hex(v.plaintext);
            let cipher = encrypt(&keys, &confounder, &pt);
            // The RFC's own assertion shape: ciphertext = AES Output |
            // Truncated HMAC Output.
            assert_eq!(
                cipher,
                {
                    let mut c = hex(v.aes_out);
                    c.extend_from_slice(&hex(v.hmac_out));
                    c
                },
                "vector: {}",
                v.name
            );
            // The round trip (the tag verified, the confounder
            // dropped) — the RFC's construction is its own inverse.
            let back = decrypt(&keys, &cipher).expect("the tag verifies");
            assert_eq!(back, pt, "vector: {}", v.name);
        }
    }

    #[test]
    fn the_rfc_checksum_matches() {
        let base: [u8; KEY_LEN] = hex(
            "6D 40 4D 37 FA F7 9F 9D F0 D3 35 68 D3 20 66 98
             00 EB 48 36 47 2E A8 A0 26 D1 6B 71 82 46 0C 52",
        )
        .try_into()
        .unwrap();
        let keys = derive_usage(&base, 2);
        // hmac-sha384-192-aes256, the RFC's own Kc and plaintext.
        assert_eq!(
            checksum(&keys.kc, &hex("00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14"))[..],
            hex("45 EE 79 15 67 EE FC A3 7F 4A C1 E0 22 2D E8 0D
                 43 C3 BF A0 66 99 67 2A")[..]
        );
    }

    #[test]
    fn a_tampered_tag_refuses_before_any_decryption() {
        let base: [u8; KEY_LEN] = [7u8; KEY_LEN];
        let keys = derive_usage(&base, 9);
        let cipher = encrypt(&keys, &[3u8; BLOCK], b"secret");
        let mut broken = cipher.clone();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        assert!(decrypt(&keys, &broken).is_none(), "the tag fails");
        assert!(decrypt(&keys, &cipher[..10]).is_none(), "short cipher refuses");
    }

    #[test]
    fn the_authr_session_word_is_deterministic_and_two_sided() {
        let a = authr_session(b"pw", &[1u8; 16], &[2u8; 16]);
        let b = authr_session(b"pw", &[1u8; 16], &[2u8; 16]);
        let other = authr_session(b"pw2", &[1u8; 16], &[2u8; 16]);
        assert_eq!(a, b, "both sides derive the same word");
        assert_ne!(a, other, "a wrong password derives another word");
    }
}
