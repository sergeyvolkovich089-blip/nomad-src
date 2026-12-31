//! The certificate: a fixed 512-byte record (the `Cert` struct of
//! keys.nidl), signed by its issuer over the first 448 bytes.
//!
//! ```text
//!   0  u16  version (1)        2  u16  alg           4  u32  purpose
//!   8  u64  not_before        16  u64  not_after     24  u8   path_len
//!  25..32   reserved, zero
//!  32  [32] issuer_id         64  [32] subject_id    96  [32] pubkey
//! 128  [320] constraints (TLV: key u16, flags u16, len u16, value;
//!            key 0 ends the list, the rest is zero)
//! 448  [64] signature over bytes 0..448
//! ```
//!
//! Times are nanoseconds since the 1601 anchor, like HLFS token `exp`.

use crate::id::{KeyId, ALG_ED25519};
use crate::TrustError;

/// The wire length.
pub const CERT_LEN: usize = 512;
/// The signed prefix.
const SIGNED_LEN: usize = 448;
const CONSTRAINTS_OFF: usize = 128;
const CONSTRAINTS_LEN: usize = 320;
/// The certificate layout version.
pub const VERSION: u16 = 1;

/// Constraint keys this build understands.
pub mod constraint {
    /// The server a token or license is for.
    pub const AUD: u16 = 1;
    /// The application id the key is bound to.
    pub const APP_ID: u16 = 2;
    /// A path prefix the key may act under.
    pub const PATH_PREFIX: u16 = 3;
    /// The flag bit: refuse the certificate if the key is unknown.
    pub const MUST_UNDERSTAND: u16 = 1;
}

/// A decoded certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cert {
    pub version: u16,
    pub alg: u16,
    pub purpose: u32,
    pub not_before: u64,
    pub not_after: u64,
    pub path_len: u8,
    pub issuer_id: KeyId,
    pub subject_id: KeyId,
    pub pubkey: [u8; 32],
    pub constraints: [u8; CONSTRAINTS_LEN],
    pub signature: [u8; 64],
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn id_at(b: &[u8], at: usize) -> KeyId {
    KeyId(b[at..at + 32].try_into().unwrap())
}

/// One constraint of a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constraint<'a> {
    pub key: u16,
    pub flags: u16,
    pub value: &'a [u8],
}

/// Walks the constraint list; stops at key 0 or the first malformed
/// entry (use [`Cert::from_bytes`], which has already refused those).
pub struct Constraints<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Constraints<'a> {
    type Item = Constraint<'a>;

    fn next(&mut self) -> Option<Constraint<'a>> {
        if self.rest.len() < 6 {
            return None;
        }
        let key = u16_at(self.rest, 0);
        if key == 0 {
            return None;
        }
        let flags = u16_at(self.rest, 2);
        let len = u16_at(self.rest, 4) as usize;
        if self.rest.len() < 6 + len {
            return None;
        }
        let value = &self.rest[6..6 + len];
        self.rest = &self.rest[6 + len..];
        Some(Constraint { key, flags, value })
    }
}

/// Refuses a malformed list: an entry that overruns the field, a
/// non-zero byte after the terminator, an unknown critical key.
fn validate_constraints(list: &[u8]) -> Result<(), TrustError> {
    let mut at = 0;
    loop {
        if list.len() - at < 6 {
            // No room for another header: the rest must be zero.
            return if list[at..].iter().all(|&b| b == 0) { Ok(()) } else { Err(TrustError::BadFormat) };
        }
        let key = u16_at(list, at);
        if key == 0 {
            return if list[at..].iter().all(|&b| b == 0) { Ok(()) } else { Err(TrustError::BadFormat) };
        }
        let flags = u16_at(list, at + 2);
        let len = u16_at(list, at + 4) as usize;
        if at + 6 + len > list.len() {
            return Err(TrustError::BadFormat);
        }
        let known = matches!(key, constraint::AUD | constraint::APP_ID | constraint::PATH_PREFIX);
        if !known && flags & constraint::MUST_UNDERSTAND != 0 {
            return Err(TrustError::UnknownCritical);
        }
        at += 6 + len;
    }
}

impl Cert {
    /// Decodes and checks the *form*: length, version, canonical
    /// reserved bytes, a well-formed constraint list. It does not check
    /// the signature or the dates (that is the chain's job).
    pub fn from_bytes(b: &[u8]) -> Result<Cert, TrustError> {
        if b.len() != CERT_LEN {
            return Err(TrustError::BadFormat);
        }
        let version = u16_at(b, 0);
        if version != VERSION {
            return Err(TrustError::BadFormat);
        }
        if b[25..32].iter().any(|&x| x != 0) {
            return Err(TrustError::BadFormat);
        }
        let mut constraints = [0u8; CONSTRAINTS_LEN];
        constraints.copy_from_slice(&b[CONSTRAINTS_OFF..CONSTRAINTS_OFF + CONSTRAINTS_LEN]);
        validate_constraints(&constraints)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&b[SIGNED_LEN..CERT_LEN]);
        Ok(Cert {
            version,
            alg: u16_at(b, 2),
            purpose: u32_at(b, 4),
            not_before: u64_at(b, 8),
            not_after: u64_at(b, 16),
            path_len: b[24],
            issuer_id: id_at(b, 32),
            subject_id: id_at(b, 64),
            pubkey: b[96..128].try_into().unwrap(),
            constraints,
            signature,
        })
    }

    /// The wire form.
    pub fn to_bytes(&self) -> [u8; CERT_LEN] {
        let mut b = [0u8; CERT_LEN];
        b[0..2].copy_from_slice(&self.version.to_le_bytes());
        b[2..4].copy_from_slice(&self.alg.to_le_bytes());
        b[4..8].copy_from_slice(&self.purpose.to_le_bytes());
        b[8..16].copy_from_slice(&self.not_before.to_le_bytes());
        b[16..24].copy_from_slice(&self.not_after.to_le_bytes());
        b[24] = self.path_len;
        b[32..64].copy_from_slice(&self.issuer_id.0);
        b[64..96].copy_from_slice(&self.subject_id.0);
        b[96..128].copy_from_slice(&self.pubkey);
        b[CONSTRAINTS_OFF..CONSTRAINTS_OFF + CONSTRAINTS_LEN].copy_from_slice(&self.constraints);
        b[SIGNED_LEN..].copy_from_slice(&self.signature);
        b
    }

    /// The constraints, in order.
    pub fn constraints(&self) -> Constraints<'_> {
        Constraints { rest: &self.constraints }
    }

    /// The first constraint with `key`.
    pub fn constraint(&self, key: u16) -> Option<&[u8]> {
        self.constraints().find(|c| c.key == key).map(|c| c.value)
    }

    /// Does `subject_id` really fingerprint the certificate's own key?
    pub fn subject_matches(&self) -> bool {
        self.subject_id == KeyId::of(self.alg, &self.pubkey)
    }

    /// Verifies the signature under the issuer's public key.
    pub fn verify_signature(&self, issuer_pubkey: &[u8; 32]) -> Result<(), TrustError> {
        if self.alg != ALG_ED25519 {
            return Err(TrustError::BadAlg);
        }
        let bytes = self.to_bytes();
        verify_ed25519(issuer_pubkey, &bytes[..SIGNED_LEN], &self.signature)
    }

    /// A certificate to be signed: the subject's fields, the
    /// signature empty.
    #[cfg(any(test, feature = "sign"))]
    pub fn unsigned(
        issuer: KeyId,
        subject_pubkey: [u8; 32],
        purpose: u32,
        not_before: u64,
        not_after: u64,
        path_len: u8,
    ) -> Cert {
        Cert {
            version: VERSION,
            alg: ALG_ED25519,
            purpose,
            not_before,
            not_after,
            path_len,
            issuer_id: issuer,
            subject_id: KeyId::of(ALG_ED25519, &subject_pubkey),
            pubkey: subject_pubkey,
            constraints: [0; CONSTRAINTS_LEN],
            signature: [0; 64],
        }
    }

    /// Appends a constraint (the list must have room).
    #[cfg(any(test, feature = "sign"))]
    pub fn push_constraint(&mut self, key: u16, flags: u16, value: &[u8]) -> Result<(), TrustError> {
        let mut at = 0;
        while at + 6 <= CONSTRAINTS_LEN && u16_at(&self.constraints, at) != 0 {
            at += 6 + u16_at(&self.constraints, at + 4) as usize;
        }
        if at + 6 + value.len() > CONSTRAINTS_LEN || value.len() > u16::MAX as usize {
            return Err(TrustError::BadFormat);
        }
        self.constraints[at..at + 2].copy_from_slice(&key.to_le_bytes());
        self.constraints[at + 2..at + 4].copy_from_slice(&flags.to_le_bytes());
        self.constraints[at + 4..at + 6].copy_from_slice(&(value.len() as u16).to_le_bytes());
        self.constraints[at + 6..at + 6 + value.len()].copy_from_slice(value);
        Ok(())
    }

    /// Signs the certificate with the issuer's secret key.
    #[cfg(any(test, feature = "sign"))]
    pub fn sign(&mut self, issuer_secret: &ed25519_compact::SecretKey) {
        let bytes = self.to_bytes();
        self.signature = *issuer_secret.sign(&bytes[..SIGNED_LEN], None);
    }
}

/// One Ed25519 verification of a message under a public key, every
/// refusal a `BadSignature`.
pub fn verify_ed25519(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), TrustError> {
    let key = ed25519_compact::PublicKey::from_slice(pubkey).map_err(|_| TrustError::BadSignature)?;
    let sig = ed25519_compact::Signature::from_slice(sig).map_err(|_| TrustError::BadSignature)?;
    key.verify(msg, &sig).map_err(|_| TrustError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::testkit::*;
    use crate::id::purpose;

    #[test]
    fn roundtrip_and_layout() {
        let (root, leaf) = (kp(1), kp(2));
        let mut c = cert(&root, &leaf, purpose::APP_SIGN | purpose::CA, 3);
        c.push_constraint(constraint::APP_ID, 0, b"org.example.app").unwrap();
        c.push_constraint(constraint::PATH_PREFIX, 0, b"/home/").unwrap();
        c.sign(&root.sk);
        let b = c.to_bytes();
        assert_eq!(b.len(), CERT_LEN);
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 1);
        assert_eq!(b[24], 3);
        assert_eq!(&b[32..64], &id(&root).0);
        assert_eq!(&b[64..96], &id(&leaf).0);
        assert_eq!(&b[96..128], &pubkey(&leaf));
        let back = Cert::from_bytes(&b).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.constraint(constraint::APP_ID), Some(&b"org.example.app"[..]));
        assert_eq!(back.constraint(constraint::PATH_PREFIX), Some(&b"/home/"[..]));
        assert_eq!(back.constraint(constraint::AUD), None);
        assert_eq!(back.constraints().count(), 2);
        assert!(back.verify_signature(&pubkey(&root)).is_ok());
        assert!(back.verify_signature(&pubkey(&leaf)).is_err());
    }

    #[test]
    fn the_form_is_strict() {
        let (root, leaf) = (kp(1), kp(2));
        let good = cert(&root, &leaf, purpose::APP_SIGN, 0).to_bytes();
        assert!(Cert::from_bytes(&good[..511]).is_err());
        let mut v = good;
        v[0] = 2;
        assert_eq!(Cert::from_bytes(&v), Err(TrustError::BadFormat));
        let mut r = good;
        r[26] = 1; // reserved must be zero
        assert_eq!(Cert::from_bytes(&r), Err(TrustError::BadFormat));
        // Garbage after the list terminator.
        let mut g = good;
        g[CONSTRAINTS_OFF + 100] = 9;
        assert_eq!(Cert::from_bytes(&g), Err(TrustError::BadFormat));
        // An entry that overruns the field.
        let mut o = good;
        o[CONSTRAINTS_OFF..CONSTRAINTS_OFF + 2].copy_from_slice(&1u16.to_le_bytes());
        o[CONSTRAINTS_OFF + 4..CONSTRAINTS_OFF + 6].copy_from_slice(&400u16.to_le_bytes());
        assert_eq!(Cert::from_bytes(&o), Err(TrustError::BadFormat));
    }

    #[test]
    fn unknown_constraints_are_skipped_unless_critical() {
        let (root, leaf) = (kp(1), kp(2));
        let mut c = cert(&root, &leaf, purpose::APP_SIGN, 0);
        c.push_constraint(0x4000, 0, b"future").unwrap();
        assert!(Cert::from_bytes(&c.to_bytes()).is_ok());
        c.push_constraint(0x4001, constraint::MUST_UNDERSTAND, b"must").unwrap();
        assert_eq!(Cert::from_bytes(&c.to_bytes()), Err(TrustError::UnknownCritical));
    }

    #[test]
    fn the_constraint_list_has_a_limit() {
        let (root, leaf) = (kp(1), kp(2));
        let mut c = cert(&root, &leaf, purpose::APP_SIGN, 0);
        assert!(c.push_constraint(constraint::AUD, 0, &[1u8; 300]).is_ok());
        assert_eq!(c.push_constraint(constraint::AUD, 0, &[1u8; 300]), Err(TrustError::BadFormat));
        // Full to the brim still decodes.
        let mut full = cert(&root, &leaf, purpose::APP_SIGN, 0);
        full.push_constraint(constraint::AUD, 0, &[1u8; 314]).unwrap();
        assert!(Cert::from_bytes(&full.to_bytes()).is_ok());
    }
}
