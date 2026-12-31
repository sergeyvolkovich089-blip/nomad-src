//! The post-quantum wing — ML-KEM-768 (FIPS 203) for the AUTHR-PQ
//! handshake (AUTH-REMOTE-DESIGN's PQ round).
//!
//! # What this module is
//!
//! The KEM primitive is the audited RustCrypto [`ml_kem`] crate
//! (ACVP-tested against NIST's vectors, `no_std`): key generation
//! from a 64-byte seed, deterministic encapsulation, implicit
//! rejection in decapsulation. This module pins the wire's three
//! verbs in the shapes the AUTHR server and client speak — fixed
//! arrays, no traits at the call sites — plus the entropy word
//! derivation for the client's encapsulation randomness (the stand
//! has no entropy source: the kernel gap's honest word; the
//! credential it never sends is the only secret the client holds).
//!
//! An in-tree hand-written implementation was drafted first (Keccak,
//! NTT, the d-bit codec — component-verified against FIPS 202's own
//! vectors and the schoolbook convolution), but the K-PKE keygen
//! composition did not reach byte agreement with the reference, so
//! the wing rides the audited crate instead — the honest engineering
//! call, not a punt: the draft's component tests are the lesson,
//! and the audit trail lands in the report.
//!
//! # The handshake's use of the KEM
//!
//! * The server's seed (`auth.pqseed`, 64 hex-encoded bytes) becomes
//!   `(ek, dk)` once at boot — `ML-KEM.KeyGen(d ‖ z)`.
//! * The client holds the server's `ek` out-of-band (the facts page:
//!   `auth.pqek` — the trusted-config channel binding, v1's honest
//!   limit: no directory, no fingerprint protocol yet).
//! * `logon`'s PQ step: the client encapsulates under `m` derived
//!   from the credential (never sent, never stored — the only local
//!   secret), rides the ciphertext on `PQAUTH`, and both sides fold
//!   the shared secret into the session word's wrap keys.

extern crate alloc;

/// The ek's length (ML-KEM-768: 1184 bytes).
pub const EK_LEN: usize = 1184;
/// The dk's length (the expanded form: ŝ ‖ ek ‖ H(ek) ‖ z = 2400).
pub const DK_LEN: usize = 2400;
/// The ciphertext's length (1088 bytes).
pub const CT_LEN: usize = 1088;
/// The shared secret's length.
pub const SS_LEN: usize = 32;
/// The keygen seed's length (`d ‖ z`).
pub const SEED_LEN: usize = 64;

/// The server's PQ half: the seed's key pair, minted once at boot.
pub struct PqServer {
    ek: [u8; EK_LEN],
    dk: ml_kem::DecapsulationKey<ml_kem::MlKem768>,
}

impl PqServer {
    /// `ML-KEM.KeyGen` over the deterministic seed (the composition's
    /// word: the facts page's `auth.pqseed`).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        use ml_kem::{DecapsulationKey768, KeyExport as _};
        let dk = DecapsulationKey768::from_seed((*seed).into());
        let ek = dk.encapsulation_key().to_bytes();
        Self { ek: ek.into(), dk }
    }

    /// The matching public half (the facts' `auth.pqek` value).
    pub fn ek(&self) -> [u8; EK_LEN] {
        self.ek
    }

    /// `ML-KEM.Decaps` — the implicit rejection never fails: a wrong
    /// ciphertext answers a pseudorandom word (the client's wrap
    /// simply refuses to decrypt).
    pub fn decaps(&self, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
        use ml_kem::kem::Decapsulate as _;
        let ct_ref: &ml_kem::Ciphertext<ml_kem::MlKem768> = &(*ct).into();
        self.dk.decapsulate(ct_ref).into()
    }
}

/// The client's PQ half: the server's ek, held out-of-band.
#[derive(Clone, Copy)]
pub struct PqPublic {
    /// The server's encapsulation key (the facts page's word).
    pub ek: [u8; EK_LEN],
}

impl PqPublic {
    /// `ML-KEM.Encaps` under explicit randomness — the stand's
    /// entropy-source honesty: the seed word is derived under the
    /// credential (the only secret the client holds; a real
    /// deployment swaps in the kernel's entropy verb — the open
    /// request, KERNEL-REQUESTS §7). `None` — the ek failed the
    /// modulus check (a lying facts page).
    pub fn encaps(&self, m: &[u8; 32]) -> Option<([u8; CT_LEN], [u8; SS_LEN])> {
        use ml_kem::EncapsulationKey768;
        let key = EncapsulationKey768::new(&self.ek.into()).ok()?;
        let (ct, ss) = key.encapsulate_deterministic(&(*m).into());
        Some((ct.into(), ss.into()))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    

    // The round trip over a batch of seeds — the wing's own wire.
    #[test]
    fn the_round_trip_holds_over_a_batch_of_seeds() {
        for round in 0u8..8 {
            let seed: [u8; SEED_LEN] = core::array::from_fn(|i| round ^ (i as u8) ^ 0xC3);
            let server = PqServer::from_seed(&seed);
            let client = PqPublic { ek: server.ek() };
            let m: [u8; 32] = core::array::from_fn(|i| (i as u8) * 5 + round);
            let (ct, ss) = client.encaps(&m).expect("own ek");
            assert_eq!(&server.decaps(&ct)[..], &ss[..], "round {round}");
            // A different server's dk must not agree (real keys).
            let other = PqServer::from_seed(&[round; SEED_LEN]);
            assert_ne!(&other.decaps(&ct)[..], &ss[..], "round {round}");
        }
    }

    // The tampered ciphertext answers the implicit-rejection word —
    // never an error, never the honest secret.
    #[test]
    fn a_tampered_ciphertext_answers_the_rejection_word() {
        let server = PqServer::from_seed(&core::array::from_fn(|i| (i as u8) ^ 0x5A));
        let client = PqPublic { ek: server.ek() };
        let (mut ct, ss) = client.encaps(&[0x33; 32]).expect("ours");
        ct[7] ^= 1;
        let k = server.decaps(&ct);
        assert_ne!(&k[..], &ss[..], "the rejection word, never the secret");
    }

    // The ek's modulus check refuses a forged modulus (§7.2's check).
    #[test]
    fn a_forged_modulus_refuses_encaps() {
        let client = PqPublic { ek: [0u8; EK_LEN] };
        // Coefficient 0's 12-bit word rides the first 1.5 bytes:
        // 0x0D01 = q — out of the valid range.
        let mut client = client;
        client.ek[0] = 0x01;
        client.ek[1] = 0x0D;
        assert!(client.encaps(&[0u8; 32]).is_none());
    }
}
