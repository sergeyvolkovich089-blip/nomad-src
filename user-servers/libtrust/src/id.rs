//! Key identifiers and the purpose bits.

use sha2::{Digest, Sha256};

/// Ed25519, the one algorithm this build verifies.
pub const ALG_ED25519: u16 = 1;

/// The purpose bits of a certificate (keys.nidl `PURPOSE_*`).
pub mod purpose {
    pub const APP_SIGN: u32 = 1;
    pub const TOKEN_ISSUE: u32 = 2;
    pub const FS_WRAP: u32 = 4;
    /// May certify other keys.
    pub const CA: u32 = 8;
    /// Counts only while the developer mode is on.
    pub const DEV: u32 = 16;
    /// May sign developer-mode statements and key rotations.
    pub const KEY_ROTATE: u32 = 32;
    pub const LICENSE_ISSUE: u32 = 64;
    /// Every bit this build knows.
    pub const ALL: u32 = 0x7F;
}

/// A key's full identifier: `SHA-256(alg ‖ pubkey)` (alg as 2 bytes,
/// little-endian). The short form (HLFS `key_id`, token claims) is its
/// first eight bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeyId(pub [u8; 32]);

impl KeyId {
    /// The fingerprint of a public key.
    pub fn of(alg: u16, pubkey: &[u8; 32]) -> KeyId {
        let mut h = Sha256::new();
        h.update(alg.to_le_bytes());
        h.update(pubkey);
        KeyId(h.finalize().into())
    }

    /// The eight-byte form: the first eight bytes, little-endian.
    pub fn short(&self) -> u64 {
        u64::from_le_bytes(self.0[..8].try_into().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_depends_on_alg_and_key() {
        let k = [7u8; 32];
        assert_ne!(KeyId::of(1, &k), KeyId::of(2, &k));
        assert_ne!(KeyId::of(1, &k), KeyId::of(1, &[8u8; 32]));
        assert_eq!(KeyId::of(1, &k), KeyId::of(1, &k));
    }

    #[test]
    fn short_is_the_first_eight_bytes() {
        let id = KeyId::of(1, &[1u8; 32]);
        assert_eq!(&id.short().to_le_bytes(), &id.0[..8]);
    }
}
