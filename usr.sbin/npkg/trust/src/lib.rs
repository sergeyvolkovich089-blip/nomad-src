//! Trust, certificate chain verification, and `TrustOracle` seam for `npkg`.
//!
//! Byte-for-byte compatible with Nomad OS `libtrust` (`user-servers/libtrust`)
//! and `proto/keys.nidl` (`KEYS.md` §2.2):
//! - `KeyId = SHA-256(alg_le16 || pubkey)` (32B full, low 8B LE short id)
//! - Fixed 512-byte `Cert` layout signed over bytes `0..448`
//! - Purpose intersection, `CA` + `path_len`, validity window ±30s skew,
//!   revocation list, and `DEV` anchor gated on `dev_mode`.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use npkg_format::{ALG_ED25519, CERT_LEN, FormatError, MAX_CHAIN, Reader, SIG_BYTES, Writer};
use npkg_format::archive::{PackageArchive, PackageSignature};
use npkg_format::manifest::sidecar_signing_message;

pub const CERT_VERSION: u16 = 1;
const SIGNED_LEN: usize = 448;
const CONSTRAINTS_OFF: usize = 128;
const CONSTRAINTS_LEN: usize = 320;

/// Clock skew tolerated at certificate validity boundaries (matches `srv-keys`).
pub const SKEW_NS: u64 = 30_000_000_000;

/// Magic for persisted `LocalTrustOracle` database (`NTRST1`).
pub const TRUST_DB_MAGIC: [u8; 6] = *b"NTRST1";
pub const TRUST_DB_VERSION: u16 = 1;

/// Exact certificate purposes matching `libtrust::purpose` and `keys.nidl`.
pub mod purpose {
    pub const APP_SIGN: u32 = 1;
    pub const TOKEN_ISSUE: u32 = 2;
    pub const FS_WRAP: u32 = 4;
    pub const CA: u32 = 8;
    pub const DEV: u32 = 16;
    pub const KEY_ROTATE: u32 = 32;
    pub const LICENSE_ISSUE: u32 = 64;
}

/// Exact certificate TLV constraint keys matching `libtrust::cert::constraint`.
pub mod constraint {
    pub const AUD: u16 = 1;
    pub const APP_ID: u16 = 2;
    pub const PATH_PREFIX: u16 = 3;
    pub const MUST_UNDERSTAND: u16 = 1;
}

/// 32-byte key fingerprint: `SHA-256(alg_le16 || pubkey)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(pub [u8; 32]);

impl KeyId {
    pub const ZERO: Self = Self([0; 32]);

    pub fn of(alg: u16, pubkey: &[u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(alg.to_le_bytes());
        h.update(pubkey);
        Self(h.finalize().into())
    }

    pub fn short_id(&self) -> u64 {
        u64::from_le_bytes(self.0[..8].try_into().unwrap())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustError {
    BadFormat,
    BadAlg,
    BadSignature,
    Expired,
    NotYetValid,
    Revoked,
    NoAnchor,
    PurposeDenied,
    NotCa,
    ChainTooDeep,
    UnknownCritical,
    NoClock,
    Transport,
}

impl core::fmt::Display for TrustError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadFormat => f.write_str("malformed certificate or frame"),
            Self::BadAlg => f.write_str("unsupported signature algorithm"),
            Self::BadSignature => f.write_str("invalid signature"),
            Self::Expired => f.write_str("certificate expired"),
            Self::NotYetValid => f.write_str("certificate not yet valid"),
            Self::Revoked => f.write_str("key or certificate revoked"),
            Self::NoAnchor => f.write_str("no matching trust anchor"),
            Self::PurposeDenied => f.write_str("required purpose denied"),
            Self::NotCa => f.write_str("issuer is not a valid CA or path_len exceeded"),
            Self::ChainTooDeep => f.write_str("certificate chain exceeds MAX_CHAIN (7)"),
            Self::UnknownCritical => f.write_str("unknown critical certificate constraint"),
            Self::NoClock => f.write_str("wall clock unavailable for certificate check"),
            Self::Transport => f.write_str("trust server transport error"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constraint<'a> {
    pub key: u16,
    pub flags: u16,
    pub value: &'a [u8],
}

pub struct Constraints<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Constraints<'a> {
    type Item = Constraint<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.len() < 6 {
            return None;
        }
        let key = u16::from_le_bytes([self.rest[0], self.rest[1]]);
        if key == 0 {
            return None;
        }
        let flags = u16::from_le_bytes([self.rest[2], self.rest[3]]);
        let len = u16::from_le_bytes([self.rest[4], self.rest[5]]) as usize;
        if self.rest.len() < 6 + len {
            return None;
        }
        let value = &self.rest[6..6 + len];
        self.rest = &self.rest[6 + len..];
        Some(Constraint { key, flags, value })
    }
}

fn validate_constraints(list: &[u8]) -> Result<(), TrustError> {
    let mut at = 0;
    loop {
        if list.len() - at < 6 {
            return if list[at..].iter().all(|&b| b == 0) {
                Ok(())
            } else {
                Err(TrustError::BadFormat)
            };
        }
        let key = u16::from_le_bytes([list[at], list[at + 1]]);
        if key == 0 {
            return if list[at..].iter().all(|&b| b == 0) {
                Ok(())
            } else {
                Err(TrustError::BadFormat)
            };
        }
        let flags = u16::from_le_bytes([list[at + 2], list[at + 3]]);
        let len = u16::from_le_bytes([list[at + 4], list[at + 5]]) as usize;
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

/// Fixed 512-byte Nomad OS certificate matching `libtrust::Cert`.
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
    pub signature: [u8; SIG_BYTES],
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

impl Cert {
    pub fn from_bytes(b: &[u8]) -> Result<Self, TrustError> {
        if b.len() != CERT_LEN {
            return Err(TrustError::BadFormat);
        }
        let version = u16_at(b, 0);
        if version != CERT_VERSION {
            return Err(TrustError::BadFormat);
        }
        if b[25..32].iter().any(|&x| x != 0) {
            return Err(TrustError::BadFormat);
        }
        let mut constraints = [0u8; CONSTRAINTS_LEN];
        constraints.copy_from_slice(&b[CONSTRAINTS_OFF..CONSTRAINTS_OFF + CONSTRAINTS_LEN]);
        validate_constraints(&constraints)?;
        let mut signature = [0u8; SIG_BYTES];
        signature.copy_from_slice(&b[SIGNED_LEN..CERT_LEN]);
        Ok(Self {
            version,
            alg: u16_at(b, 2),
            purpose: u32_at(b, 4),
            not_before: u64_at(b, 8),
            not_after: u64_at(b, 16),
            path_len: b[24],
            issuer_id: KeyId(b[32..64].try_into().unwrap()),
            subject_id: KeyId(b[64..96].try_into().unwrap()),
            pubkey: b[96..128].try_into().unwrap(),
            constraints,
            signature,
        })
    }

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

    pub fn constraints(&self) -> Constraints<'_> {
        Constraints { rest: &self.constraints }
    }

    pub fn constraint(&self, key: u16) -> Option<&[u8]> {
        self.constraints().find(|c| c.key == key).map(|c| c.value)
    }

    pub fn subject_matches(&self) -> bool {
        self.subject_id == KeyId::of(self.alg, &self.pubkey)
    }

    pub fn verify_signature(&self, issuer_pubkey: &[u8; 32]) -> Result<(), TrustError> {
        if self.alg != ALG_ED25519 {
            return Err(TrustError::BadAlg);
        }
        let bytes = self.to_bytes();
        verify_ed25519(issuer_pubkey, &bytes[..SIGNED_LEN], &self.signature)
    }

    #[cfg(any(test, feature = "sign"))]
    pub fn unsigned(
        issuer_id: KeyId,
        subject_pubkey: [u8; 32],
        purpose: u32,
        not_before: u64,
        not_after: u64,
        path_len: u8,
    ) -> Self {
        Self {
            version: CERT_VERSION,
            alg: ALG_ED25519,
            purpose,
            not_before,
            not_after,
            path_len,
            issuer_id,
            subject_id: KeyId::of(ALG_ED25519, &subject_pubkey),
            pubkey: subject_pubkey,
            constraints: [0; CONSTRAINTS_LEN],
            signature: [0; SIG_BYTES],
        }
    }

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

    #[cfg(any(test, feature = "sign"))]
    pub fn sign(&mut self, issuer_seed: &[u8; 32]) {
        use ed25519_compact::{KeyPair, Seed};
        let kp = KeyPair::from_seed(Seed::new(*issuer_seed));
        let bytes = self.to_bytes();
        let sig = kp.sk.sign(&bytes[..SIGNED_LEN], None);
        self.signature.copy_from_slice(&sig[..]);
    }
}

pub fn verify_ed25519(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; SIG_BYTES]) -> Result<(), TrustError> {
    let key = ed25519_compact::PublicKey::from_slice(pubkey).map_err(|_| TrustError::BadSignature)?;
    let sig = ed25519_compact::Signature::from_slice(sig).map_err(|_| TrustError::BadSignature)?;
    key.verify(msg, &sig).map_err(|_| TrustError::BadSignature)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub key_id: KeyId,
    pub alg: u16,
    pub pubkey: [u8; 32],
    pub purpose: u32,
    /// `0` means no expiry.
    pub not_after: u64,
    pub path_len: u8,
}

impl Anchor {
    pub fn new(pubkey: [u8; 32], purpose: u32, not_after: u64, path_len: u8) -> Self {
        Self {
            key_id: KeyId::of(ALG_ED25519, &pubkey),
            alg: ALG_ED25519,
            pubkey,
            purpose,
            not_after,
            path_len,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustVerdict {
    pub epoch: u64,
    pub allowed_purposes: u32,
    pub via_dev: bool,
    pub signer_id: KeyId,
    /// Leaf-first list of verified `KeyId`s ending at the trust anchor.
    pub chain_ids: Vec<KeyId>,
}

/// Abstract trust oracle implemented by `LocalTrustOracle` (host/tests)
/// and `NomadKeysOracle` (`srv-keys` IPC on Nomad OS).
pub trait TrustOracle {
    fn epoch_and_devmode(&self) -> Result<(u64, bool), TrustError>;

    /// Verifies `msg` signed by `sig` for `required_purpose`.
    /// When `certs` is empty, `signer` may be `KeyId::ZERO` to try any active anchor.
    fn verify_message(
        &self,
        required_purpose: u32,
        msg: &[u8],
        sig: &[u8; SIG_BYTES],
        signer: KeyId,
        certs: &[[u8; CERT_LEN]],
        now_ns: Option<u64>,
    ) -> Result<TrustVerdict, TrustError>;

    /// Checks whether a specific key ID is currently revoked.
    fn is_revoked(&self, key_id: KeyId) -> bool;

    /// Checks whether a short key id is active for `required_purpose`.
    fn query_short_key(&self, short_id: u64, required_purpose: u32) -> Result<(u64, u32), TrustError>;

    /// Verifies a `.npk` package signature.
    fn verify_package_sig(
        &self,
        digest: &[u8; 32],
        sig: &PackageSignature,
        now_ns: Option<u64>,
    ) -> Result<TrustVerdict, TrustError> {
        let msg = PackageArchive::signing_message(digest);
        let signer = if sig.certs.is_empty() {
            KeyId(sig.signer_key_id)
        } else {
            let leaf = Cert::from_bytes(&sig.certs[0])?;
            if leaf.subject_id.0 != sig.signer_key_id {
                return Err(TrustError::BadSignature);
            }
            leaf.subject_id
        };
        self.verify_message(purpose::APP_SIGN, &msg, &sig.sig, signer, &sig.certs, now_ns)
    }

    /// Verifies a Nomad executable sidecar (`SHA-256(image) || SHA-256(manifest)`).
    fn verify_app_sidecar(
        &self,
        image_bytes: &[u8],
        manifest_text: &[u8],
        sig: &[u8; SIG_BYTES],
        certs: &[[u8; CERT_LEN]],
        now_ns: Option<u64>,
    ) -> Result<TrustVerdict, TrustError> {
        let msg = sidecar_signing_message(image_bytes, manifest_text);
        self.verify_message(purpose::APP_SIGN, &msg, sig, KeyId::ZERO, certs, now_ns)
    }
}

type VerifiedChain = (u32, bool, KeyId, Vec<KeyId>, [u8; 32]);

/// In-process `libtrust`-compatible trust store with epoch tracking and persistence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalTrustOracle {
    pub anchors: Vec<Anchor>,
    pub revoked: Vec<KeyId>,
    pub epoch: u64,
    pub dev_mode: bool,
}

impl LocalTrustOracle {
    pub fn new(anchors: Vec<Anchor>, dev_mode: bool) -> Self {
        Self {
            anchors,
            revoked: Vec::new(),
            epoch: 1,
            dev_mode,
        }
    }

    pub fn add_anchor(&mut self, anchor: Anchor) {
        self.anchors.retain(|a| a.key_id != anchor.key_id);
        self.anchors.push(anchor);
        self.epoch = self.epoch.saturating_add(1);
    }

    pub fn revoke(&mut self, key_id: KeyId) {
        if !self.revoked.contains(&key_id) {
            self.revoked.push(key_id);
            self.epoch = self.epoch.saturating_add(1);
        }
    }

    pub fn set_dev_mode(&mut self, on: bool) {
        if self.dev_mode != on {
            self.dev_mode = on;
            self.epoch = self.epoch.saturating_add(1);
        }
    }

    fn anchor_active(&self, a: &Anchor, now_ns: u64) -> bool {
        if self.revoked.contains(&a.key_id) {
            return false;
        }
        if a.purpose & purpose::DEV != 0 && !self.dev_mode {
            return false;
        }
        if a.not_after != 0 && now_ns > a.not_after.saturating_add(SKEW_NS) {
            return false;
        }
        true
    }

    fn verify_chain_internal(
        &self,
        raw_certs: &[[u8; CERT_LEN]],
        required_purpose: u32,
        now_ns: u64,
    ) -> Result<VerifiedChain, TrustError> {
        if raw_certs.is_empty() {
            return Err(TrustError::BadFormat);
        }
        if raw_certs.len() > MAX_CHAIN {
            return Err(TrustError::ChainTooDeep);
        }
        let mut certs = Vec::with_capacity(raw_certs.len());
        for raw in raw_certs {
            let c = Cert::from_bytes(raw)?;
            if c.alg != ALG_ED25519 {
                return Err(TrustError::BadAlg);
            }
            if !c.subject_matches() {
                return Err(TrustError::BadSignature);
            }
            if self.revoked.contains(&c.subject_id) {
                return Err(TrustError::Revoked);
            }
            if c.not_after == 0 || now_ns > c.not_after.saturating_add(SKEW_NS) {
                return Err(TrustError::Expired);
            }
            if now_ns.saturating_add(SKEW_NS) < c.not_before {
                return Err(TrustError::NotYetValid);
            }
            certs.push(c);
        }

        let leaf = &certs[0];
        let mut allowed = leaf.purpose;
        let mut chain_ids = Vec::with_capacity(certs.len() + 1);
        chain_ids.push(leaf.subject_id);

        // Check intermediate links: certs[i] must be issued & signed by certs[i + 1].
        // Number of CA intermediates below certs[i + 1] is `i`.
        for i in 0..certs.len() - 1 {
            let child = &certs[i];
            let issuer = &certs[i + 1];
            if child.issuer_id != issuer.subject_id {
                return Err(TrustError::BadFormat);
            }
            if issuer.purpose & purpose::CA == 0 {
                return Err(TrustError::NotCa);
            }
            if (i as u8) > issuer.path_len {
                return Err(TrustError::NotCa);
            }
            child.verify_signature(&issuer.pubkey)?;
            allowed &= issuer.purpose;
            chain_ids.push(issuer.subject_id);
        }

        // Top certificate must be issued by an active trust anchor.
        let top = certs.last().unwrap();
        let anchor = self
            .anchors
            .iter()
            .find(|a| a.key_id == top.issuer_id)
            .ok_or(TrustError::NoAnchor)?;
        if self.revoked.contains(&anchor.key_id) {
            return Err(TrustError::Revoked);
        }
        if !self.anchor_active(anchor, now_ns) {
            return Err(if anchor.purpose & purpose::DEV != 0 && !self.dev_mode {
                TrustError::NoAnchor
            } else {
                TrustError::Expired
            });
        }
        if anchor.purpose & purpose::CA == 0 {
            return Err(TrustError::NotCa);
        }
        let ca_intermediates = (certs.len() - 1) as u8;
        if ca_intermediates > anchor.path_len {
            return Err(TrustError::NotCa);
        }
        top.verify_signature(&anchor.pubkey)?;
        allowed &= anchor.purpose;
        chain_ids.push(anchor.key_id);

        if allowed & required_purpose != required_purpose {
            return Err(TrustError::PurposeDenied);
        }
        let via_dev = anchor.purpose & purpose::DEV != 0;
        Ok((allowed, via_dev, leaf.subject_id, chain_ids, leaf.pubkey))
    }

    /// Encodes the trust database (`NTRST1`) for persistence on host CLI.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        w.put_bytes(&TRUST_DB_MAGIC);
        w.put_u16(TRUST_DB_VERSION);
        w.put_u64(self.epoch);
        w.put_u8(u8::from(self.dev_mode));
        let acount = u16::try_from(self.anchors.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u16(acount);
        for a in &self.anchors {
            w.put_bytes(&a.key_id.0);
            w.put_u16(a.alg);
            w.put_bytes(&a.pubkey);
            w.put_u32(a.purpose);
            w.put_u64(a.not_after);
            w.put_u8(a.path_len);
        }
        let rcount = u16::try_from(self.revoked.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u16(rcount);
        for id in &self.revoked {
            w.put_bytes(&id.0);
        }
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        if r.take_array::<6>()? != TRUST_DB_MAGIC {
            return Err(FormatError::BadMagic);
        }
        if r.take_u16()? != TRUST_DB_VERSION {
            return Err(FormatError::UnsupportedVersion);
        }
        let epoch = r.take_u64()?;
        let dev_mode = match r.take_u8()? {
            0 => false,
            1 => true,
            _ => return Err(FormatError::BadFileKind),
        };
        let acount = r.take_u16()? as usize;
        if acount > 256 {
            return Err(FormatError::TooLarge);
        }
        let mut anchors = Vec::with_capacity(acount);
        for _ in 0..acount {
            let key_id = KeyId(r.take_array::<32>()?);
            let alg = r.take_u16()?;
            if alg != ALG_ED25519 {
                return Err(FormatError::BadAlg);
            }
            let pubkey = r.take_array::<32>()?;
            if key_id != KeyId::of(alg, &pubkey) {
                return Err(FormatError::BadDigest);
            }
            let purpose = r.take_u32()?;
            let not_after = r.take_u64()?;
            let path_len = r.take_u8()?;
            anchors.push(Anchor { key_id, alg, pubkey, purpose, not_after, path_len });
        }
        let rcount = r.take_u16()? as usize;
        if rcount > 4096 {
            return Err(FormatError::TooLarge);
        }
        let mut revoked = Vec::with_capacity(rcount);
        for _ in 0..rcount {
            revoked.push(KeyId(r.take_array::<32>()?));
        }
        r.finish()?;
        Ok(Self { anchors, revoked, epoch, dev_mode })
    }
}

impl TrustOracle for LocalTrustOracle {
    fn epoch_and_devmode(&self) -> Result<(u64, bool), TrustError> {
        Ok((self.epoch, self.dev_mode))
    }

    fn verify_message(
        &self,
        required_purpose: u32,
        msg: &[u8],
        sig: &[u8; SIG_BYTES],
        signer: KeyId,
        certs: &[[u8; CERT_LEN]],
        now_ns: Option<u64>,
    ) -> Result<TrustVerdict, TrustError> {
        if !certs.is_empty() {
            let now = now_ns.ok_or(TrustError::NoClock)?;
            let (allowed_purposes, via_dev, signer_id, chain_ids, leaf_pk) =
                self.verify_chain_internal(certs, required_purpose, now)?;
            verify_ed25519(&leaf_pk, msg, sig)?;
            return Ok(TrustVerdict {
                epoch: self.epoch,
                allowed_purposes,
                via_dev,
                signer_id,
                chain_ids,
            });
        }

        // Direct anchor signature: anchors with `not_after == 0` work even without a wall clock.
        let now = now_ns.unwrap_or(u64::MAX);
        if signer != KeyId::ZERO {
            let anchor = self
                .anchors
                .iter()
                .find(|a| a.key_id == signer)
                .ok_or(TrustError::NoAnchor)?;
            if self.revoked.contains(&anchor.key_id) {
                return Err(TrustError::Revoked);
            }
            if anchor.purpose & purpose::DEV != 0 && !self.dev_mode {
                return Err(TrustError::NoAnchor);
            }
            if anchor.not_after != 0 && now_ns.is_none() {
                return Err(TrustError::NoClock);
            }
            if !self.anchor_active(anchor, now) {
                return Err(TrustError::Expired);
            }
            if anchor.purpose & required_purpose != required_purpose {
                return Err(TrustError::PurposeDenied);
            }
            verify_ed25519(&anchor.pubkey, msg, sig)?;
            return Ok(TrustVerdict {
                epoch: self.epoch,
                allowed_purposes: anchor.purpose,
                via_dev: anchor.purpose & purpose::DEV != 0,
                signer_id: anchor.key_id,
                chain_ids: alloc::vec![anchor.key_id],
            });
        }

        let mut saw_revoked = false;
        for anchor in &self.anchors {
            if anchor.purpose & required_purpose != required_purpose {
                continue;
            }
            if anchor.purpose & purpose::DEV != 0 && !self.dev_mode {
                continue;
            }
            if anchor.not_after != 0 && (now_ns.is_none() || now > anchor.not_after.saturating_add(SKEW_NS)) {
                continue;
            }
            if verify_ed25519(&anchor.pubkey, msg, sig).is_ok() {
                if self.revoked.contains(&anchor.key_id) {
                    saw_revoked = true;
                    continue;
                }
                return Ok(TrustVerdict {
                    epoch: self.epoch,
                    allowed_purposes: anchor.purpose,
                    via_dev: anchor.purpose & purpose::DEV != 0,
                    signer_id: anchor.key_id,
                    chain_ids: alloc::vec![anchor.key_id],
                });
            }
        }
        Err(if saw_revoked {
            TrustError::Revoked
        } else {
            TrustError::BadSignature
        })
    }

    fn is_revoked(&self, key_id: KeyId) -> bool {
        self.revoked.contains(&key_id)
    }

    fn query_short_key(&self, short_id: u64, required_purpose: u32) -> Result<(u64, u32), TrustError> {
        let anchor = self
            .anchors
            .iter()
            .find(|a| a.key_id.short_id() == short_id)
            .ok_or(TrustError::NoAnchor)?;
        if self.revoked.contains(&anchor.key_id) {
            return Err(TrustError::Revoked);
        }
        if anchor.purpose & purpose::DEV != 0 && !self.dev_mode {
            return Err(TrustError::NoAnchor);
        }
        if required_purpose != 0 && anchor.purpose & required_purpose != required_purpose {
            return Err(TrustError::PurposeDenied);
        }
        Ok((self.epoch, anchor.purpose))
    }
}

/// Returns the Ed25519 public key for a 32-byte seed.
#[cfg(any(test, feature = "sign"))]
pub fn pubkey_of_seed(seed: &[u8; 32]) -> [u8; 32] {
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(*seed));
    kp.pk[..].try_into().unwrap()
}

/// Signs `msg` with an Ed25519 seed.
#[cfg(any(test, feature = "sign"))]
pub fn sign_ed25519(seed: &[u8; 32], msg: &[u8]) -> [u8; SIG_BYTES] {
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(*seed));
    let sig = kp.sk.sign(msg, None);
    sig[..].try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 14_000_000_000_000_000_000;
    const DAY: u64 = 86_400 * 1_000_000_000;

    fn make_chain() -> (LocalTrustOracle, [u8; 32], [u8; 512], [u8; 512], KeyId) {
        let root_seed = [1u8; 32];
        let inter_seed = [2u8; 32];
        let leaf_seed = [3u8; 32];

        let root_pk = pubkey_of_seed(&root_seed);
        let inter_pk = pubkey_of_seed(&inter_seed);
        let leaf_pk = pubkey_of_seed(&leaf_seed);

        let root = Anchor::new(root_pk, purpose::APP_SIGN | purpose::CA | purpose::KEY_ROTATE, 0, 2);
        let mut inter = Cert::unsigned(
            root.key_id,
            inter_pk,
            purpose::APP_SIGN | purpose::CA,
            NOW - DAY,
            NOW + 30 * DAY,
            1,
        );
        inter.sign(&root_seed);

        let mut leaf = Cert::unsigned(
            inter.subject_id,
            leaf_pk,
            purpose::APP_SIGN,
            NOW - DAY,
            NOW + 7 * DAY,
            0,
        );
        leaf.sign(&inter_seed);

        let oracle = LocalTrustOracle::new(alloc::vec![root], false);
        (oracle, leaf_seed, leaf.to_bytes(), inter.to_bytes(), inter.subject_id)
    }

    #[test]
    fn chain_verification_and_revocation() {
        let (mut oracle, leaf_seed, leaf, inter, inter_id) = make_chain();
        let msg = b"hello nomad";
        let sig = sign_ed25519(&leaf_seed, msg);

        let verdict = oracle
            .verify_message(purpose::APP_SIGN, msg, &sig, KeyId::ZERO, &[leaf, inter], Some(NOW))
            .unwrap();
        assert_eq!(verdict.chain_ids.len(), 3);
        assert!(!verdict.via_dev);
        assert_eq!(verdict.allowed_purposes, purpose::APP_SIGN);

        // Wrong purpose denied.
        assert_eq!(
            oracle.verify_message(purpose::TOKEN_ISSUE, msg, &sig, KeyId::ZERO, &[leaf, inter], Some(NOW)),
            Err(TrustError::PurposeDenied)
        );

        // Expired denied.
        assert_eq!(
            oracle.verify_message(
                purpose::APP_SIGN,
                msg,
                &sig,
                KeyId::ZERO,
                &[leaf, inter],
                Some(NOW + 10 * DAY)
            ),
            Err(TrustError::Expired)
        );

        // Revoking intermediate invalidates the chain and bumps epoch.
        let prev_epoch = oracle.epoch;
        oracle.revoke(inter_id);
        assert_eq!(oracle.epoch, prev_epoch + 1);
        assert_eq!(
            oracle.verify_message(purpose::APP_SIGN, msg, &sig, KeyId::ZERO, &[leaf, inter], Some(NOW)),
            Err(TrustError::Revoked)
        );
    }

    #[test]
    fn dev_anchor_respects_dev_mode_and_db_roundtrips() {
        let dev_seed = [9u8; 32];
        let dev_pk = pubkey_of_seed(&dev_seed);
        let dev_anchor = Anchor::new(dev_pk, purpose::APP_SIGN | purpose::CA | purpose::DEV, 0, 1);
        let mut oracle = LocalTrustOracle::new(alloc::vec![dev_anchor], false);

        let msg = b"dev-build";
        let sig = sign_ed25519(&dev_seed, msg);
        assert_eq!(
            oracle.verify_message(purpose::APP_SIGN, msg, &sig, dev_anchor.key_id, &[], None),
            Err(TrustError::NoAnchor)
        );

        oracle.set_dev_mode(true);
        let v = oracle
            .verify_message(purpose::APP_SIGN, msg, &sig, dev_anchor.key_id, &[], None)
            .unwrap();
        assert!(v.via_dev);

        let enc = oracle.encode().unwrap();
        let dec = LocalTrustOracle::decode(&enc).unwrap();
        assert_eq!(dec, oracle);
    }

    #[test]
    fn unknown_critical_constraint_rejected() {
        let root_seed = [1u8; 32];
        let leaf_seed = [2u8; 32];
        let root = Anchor::new(pubkey_of_seed(&root_seed), purpose::APP_SIGN | purpose::CA, 0, 1);
        let mut cert = Cert::unsigned(
            root.key_id,
            pubkey_of_seed(&leaf_seed),
            purpose::APP_SIGN,
            NOW - DAY,
            NOW + DAY,
            0,
        );
        cert.push_constraint(99, constraint::MUST_UNDERSTAND, b"x").unwrap();
        cert.sign(&root_seed);
        assert_eq!(Cert::from_bytes(&cert.to_bytes()), Err(TrustError::UnknownCritical));
    }

    #[test]
    fn path_len_and_skew_enforced() {
        let root_seed = [1u8; 32];
        let c1_seed = [2u8; 32];
        let c2_seed = [3u8; 32];
        let leaf_seed = [4u8; 32];
        let root = Anchor::new(pubkey_of_seed(&root_seed), purpose::APP_SIGN | purpose::CA, 0, 1);
        let mut c1 = Cert::unsigned(root.key_id, pubkey_of_seed(&c1_seed), purpose::APP_SIGN | purpose::CA, NOW, NOW + DAY, 1);
        c1.sign(&root_seed);
        let mut c2 = Cert::unsigned(c1.subject_id, pubkey_of_seed(&c2_seed), purpose::APP_SIGN | purpose::CA, NOW, NOW + DAY, 0);
        c2.sign(&c1_seed);
        let mut leaf = Cert::unsigned(c2.subject_id, pubkey_of_seed(&leaf_seed), purpose::APP_SIGN, NOW, NOW + DAY, 0);
        leaf.sign(&c2_seed);

        let oracle = LocalTrustOracle::new(alloc::vec![root], false);
        let sig = sign_ed25519(&leaf_seed, b"m");
        // 2 CA intermediates exceeds root.path_len == 1.
        assert_eq!(
            oracle.verify_message(
                purpose::APP_SIGN,
                b"m",
                &sig,
                KeyId::ZERO,
                &[leaf.to_bytes(), c2.to_bytes(), c1.to_bytes()],
                Some(NOW + 1000)
            ),
            Err(TrustError::NotCa)
        );
        // Clock skew tolerance (±30s): NOW - 20s succeeds, NOW - 60s fails.
        let mut short_leaf = Cert::unsigned(root.key_id, pubkey_of_seed(&leaf_seed), purpose::APP_SIGN, NOW, NOW + DAY, 0);
        short_leaf.sign(&root_seed);
        assert!(oracle
            .verify_message(purpose::APP_SIGN, b"m", &sig, KeyId::ZERO, &[short_leaf.to_bytes()], Some(NOW - 20_000_000_000))
            .is_ok());
        assert_eq!(
            oracle.verify_message(purpose::APP_SIGN, b"m", &sig, KeyId::ZERO, &[short_leaf.to_bytes()], Some(NOW - 60_000_000_000)),
            Err(TrustError::NotYetValid)
        );
    }
}
