//! Persistent installation signature & capability audit receipt (`NRCP1`).
//!
//! Recorded for every installed derivation under `/apps/.db/receipts/<store-id>.receipt`
//! and mirrored onto the `nomad.pkg.receipt` fork of `pkg.meta`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::archive::PackageKind;
use crate::{
    ALG_ED25519, FormatError, MAX_CHAIN, RECEIPT_MAGIC, RECEIPT_VERSION, Reader, SIG_BYTES,
    Writer, sha256,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum InstallVerdict {
    Verified = 1,
    VerifiedDev = 2,
}

impl InstallVerdict {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Verified),
            2 => Ok(Self::VerifiedDev),
            _ => Err(FormatError::BadFileKind),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::VerifiedDev => "VERIFIED_DEV",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExeSignatureAudit {
    pub rel_path: String,
    pub image_sha256: [u8; 32],
    pub manifest_sha256: [u8; 32],
    pub manifest_sig: [u8; SIG_BYTES],
    pub rights_mask: u64,
    pub fs_handles: u32,
    pub posix_root: bool,
    pub lib_pins: Vec<(String, [u8; 32])>,
    pub plugin_dirs: Vec<String>,
    pub signer_key_id: [u8; 32],
    pub via_dev: bool,
    pub verdict: InstallVerdict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReceipt {
    pub store_id: String,
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub package_digest: [u8; 32],
    pub installed_at_ns: u64,
    pub installed_by: String,
    pub sig_alg: u16,
    pub signer_key_id: [u8; 32],
    pub short_key_id: u64,
    pub cert_chain_ids: Vec<[u8; 32]>,
    pub signature: [u8; SIG_BYTES],
    pub purpose_mask: u32,
    pub via_dev: bool,
    pub verified_epoch: u64,
    pub verdict: InstallVerdict,
    pub executables: Vec<ExeSignatureAudit>,
    /// Optional local audit countersignature over the receipt body SHA-256.
    pub audit_signer_pubkey: Option<[u8; 32]>,
    pub audit_signature: Option<[u8; SIG_BYTES]>,
}

impl InstallReceipt {
    fn encode_body(&self) -> Result<Vec<u8>, FormatError> {
        if self.sig_alg != ALG_ED25519 {
            return Err(FormatError::BadAlg);
        }
        if self.cert_chain_ids.len() > MAX_CHAIN + 1 {
            return Err(FormatError::TooManyCerts);
        }
        let mut w = Writer::new();
        w.put_bytes(&RECEIPT_MAGIC);
        w.put_u16(RECEIPT_VERSION);
        w.put_str(&self.store_id)?;
        w.put_str(&self.name)?;
        w.put_str(&self.version)?;
        w.put_u8(self.kind as u8);
        w.put_bytes(&self.package_digest);
        w.put_u64(self.installed_at_ns);
        w.put_str(&self.installed_by)?;
        w.put_u16(self.sig_alg);
        w.put_bytes(&self.signer_key_id);
        w.put_u64(self.short_key_id);
        w.put_u8(self.cert_chain_ids.len() as u8);
        for id in &self.cert_chain_ids {
            w.put_bytes(id);
        }
        w.put_bytes(&self.signature);
        w.put_u32(self.purpose_mask);
        w.put_u8(u8::from(self.via_dev));
        w.put_u64(self.verified_epoch);
        w.put_u8(self.verdict as u8);

        let exe_count = u16::try_from(self.executables.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u16(exe_count);
        for exe in &self.executables {
            w.put_str(&exe.rel_path)?;
            w.put_bytes(&exe.image_sha256);
            w.put_bytes(&exe.manifest_sha256);
            w.put_bytes(&exe.manifest_sig);
            w.put_u64(exe.rights_mask);
            w.put_u32(exe.fs_handles);
            w.put_u8(u8::from(exe.posix_root));
            let pcount = u16::try_from(exe.lib_pins.len()).map_err(|_| FormatError::TooLarge)?;
            w.put_u16(pcount);
            for (name, pin) in &exe.lib_pins {
                w.put_str(name)?;
                w.put_bytes(pin);
            }
            let dcount = u16::try_from(exe.plugin_dirs.len()).map_err(|_| FormatError::TooLarge)?;
            w.put_u16(dcount);
            for dir in &exe.plugin_dirs {
                w.put_str(dir)?;
            }
            w.put_bytes(&exe.signer_key_id);
            w.put_u8(u8::from(exe.via_dev));
            w.put_u8(exe.verdict as u8);
        }
        Ok(w.into_vec())
    }

    /// Computes the body SHA-256 digest used for self-integrity and optional countersignature.
    pub fn body_digest(&self) -> Result<[u8; 32], FormatError> {
        Ok(sha256(&self.encode_body()?))
    }

    /// Adds an optional local audit Ed25519 countersignature.
    #[cfg(any(test, feature = "sign"))]
    pub fn countersign(&mut self, seed: &[u8; 32]) -> Result<(), FormatError> {
        use ed25519_compact::{KeyPair, Seed};
        let digest = self.body_digest()?;
        let kp = KeyPair::from_seed(Seed::new(*seed));
        let sig = kp.sk.sign(digest, None);
        let pk: [u8; 32] = kp.pk[..].try_into().map_err(|_| FormatError::BadSignature)?;
        let sb: [u8; SIG_BYTES] = sig[..].try_into().map_err(|_| FormatError::BadSignature)?;
        self.audit_signer_pubkey = Some(pk);
        self.audit_signature = Some(sb);
        Ok(())
    }

    /// Encodes the receipt with trailing body SHA-256 and optional audit countersignature.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let body = self.encode_body()?;
        let digest = sha256(&body);
        let mut w = Writer::with_capacity(body.len() + 32 + 1 + 96);
        w.put_bytes(&body);
        w.put_bytes(&digest);
        match (self.audit_signer_pubkey, self.audit_signature) {
            (Some(pk), Some(sig)) => {
                w.put_u8(1);
                w.put_bytes(&pk);
                w.put_bytes(&sig);
            }
            (None, None) => w.put_u8(0),
            _ => return Err(FormatError::BadSignature),
        }
        Ok(w.into_vec())
    }

    /// Decodes a receipt and checks its self-integrity digest (and countersignature if present).
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let magic = r.take_array::<5>()?;
        if magic != RECEIPT_MAGIC {
            return Err(FormatError::BadMagic);
        }
        let version = r.take_u16()?;
        if version != RECEIPT_VERSION {
            return Err(FormatError::UnsupportedVersion);
        }
        let store_id = String::from(r.take_str()?);
        let name = String::from(r.take_str()?);
        let version_s = String::from(r.take_str()?);
        let kind = PackageKind::from_u8(r.take_u8()?)?;
        let package_digest = r.take_array::<32>()?;
        let installed_at_ns = r.take_u64()?;
        let installed_by = String::from(r.take_str()?);
        let sig_alg = r.take_u16()?;
        if sig_alg != ALG_ED25519 {
            return Err(FormatError::BadAlg);
        }
        let signer_key_id = r.take_array::<32>()?;
        let short_key_id = r.take_u64()?;
        let chain_len = r.take_u8()? as usize;
        if chain_len > MAX_CHAIN + 1 {
            return Err(FormatError::TooManyCerts);
        }
        let mut cert_chain_ids = Vec::with_capacity(chain_len);
        for _ in 0..chain_len {
            cert_chain_ids.push(r.take_array::<32>()?);
        }
        let signature = r.take_array::<SIG_BYTES>()?;
        let purpose_mask = r.take_u32()?;
        let via_dev = match r.take_u8()? {
            0 => false,
            1 => true,
            _ => return Err(FormatError::BadFileKind),
        };
        let verified_epoch = r.take_u64()?;
        let verdict = InstallVerdict::from_u8(r.take_u8()?)?;

        let exe_count = r.take_u16()? as usize;
        if exe_count > 1024 {
            return Err(FormatError::TooLarge);
        }
        let mut executables = Vec::with_capacity(exe_count);
        for _ in 0..exe_count {
            let rel_path = String::from(r.take_str()?);
            let image_sha256 = r.take_array::<32>()?;
            let manifest_sha256 = r.take_array::<32>()?;
            let manifest_sig = r.take_array::<SIG_BYTES>()?;
            let rights_mask = r.take_u64()?;
            let fs_handles = r.take_u32()?;
            let posix_root = match r.take_u8()? {
                0 => false,
                1 => true,
                _ => return Err(FormatError::BadFileKind),
            };
            let pcount = r.take_u16()? as usize;
            if pcount > 128 {
                return Err(FormatError::TooLarge);
            }
            let mut lib_pins = Vec::with_capacity(pcount);
            for _ in 0..pcount {
                let n = String::from(r.take_str()?);
                let p = r.take_array::<32>()?;
                lib_pins.push((n, p));
            }
            let dcount = r.take_u16()? as usize;
            if dcount > 32 {
                return Err(FormatError::TooLarge);
            }
            let mut plugin_dirs = Vec::with_capacity(dcount);
            for _ in 0..dcount {
                plugin_dirs.push(String::from(r.take_str()?));
            }
            let esigner = r.take_array::<32>()?;
            let evia_dev = match r.take_u8()? {
                0 => false,
                1 => true,
                _ => return Err(FormatError::BadFileKind),
            };
            let everdict = InstallVerdict::from_u8(r.take_u8()?)?;
            executables.push(ExeSignatureAudit {
                rel_path,
                image_sha256,
                manifest_sha256,
                manifest_sig,
                rights_mask,
                fs_handles,
                posix_root,
                lib_pins,
                plugin_dirs,
                signer_key_id: esigner,
                via_dev: evia_dev,
                verdict: everdict,
            });
        }

        let body_end = r.pos();
        let stored_digest = r.take_array::<32>()?;
        let computed = sha256(&bytes[..body_end]);
        if stored_digest != computed {
            return Err(FormatError::BadDigest);
        }

        let (audit_signer_pubkey, audit_signature) = match r.take_u8()? {
            0 => (None, None),
            1 => {
                let pk = r.take_array::<32>()?;
                let sig = r.take_array::<SIG_BYTES>()?;
                let key = ed25519_compact::PublicKey::from_slice(&pk)
                    .map_err(|_| FormatError::BadSignature)?;
                let sig_obj = ed25519_compact::Signature::from_slice(&sig)
                    .map_err(|_| FormatError::BadSignature)?;
                key.verify(stored_digest, &sig_obj)
                    .map_err(|_| FormatError::BadSignature)?;
                (Some(pk), Some(sig))
            }
            _ => return Err(FormatError::BadFileKind),
        };
        r.finish()?;

        Ok(Self {
            store_id,
            name,
            version: version_s,
            kind,
            package_digest,
            installed_at_ns,
            installed_by,
            sig_alg,
            signer_key_id,
            short_key_id,
            cert_chain_ids,
            signature,
            purpose_mask,
            via_dev,
            verified_epoch,
            verdict,
            executables,
            audit_signer_pubkey,
            audit_signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_roundtrip_and_countersignature() {
        let mut r = InstallReceipt {
            store_id: String::from("0123456789abcdef-calc-1.0.0"),
            name: String::from("calc"),
            version: String::from("1.0.0"),
            kind: PackageKind::App,
            package_digest: [0x11; 32],
            installed_at_ns: 1_000_000_000,
            installed_by: String::from("alice"),
            sig_alg: ALG_ED25519,
            signer_key_id: [0x22; 32],
            short_key_id: 0x2222_2222_2222_2222,
            cert_chain_ids: alloc::vec![[0x22; 32], [0x33; 32]],
            signature: [0x44; 64],
            purpose_mask: 1,
            via_dev: false,
            verified_epoch: 5,
            verdict: InstallVerdict::Verified,
            executables: alloc::vec![ExeSignatureAudit {
                rel_path: String::from("bin/calc"),
                image_sha256: [0x55; 32],
                manifest_sha256: [0x66; 32],
                manifest_sig: [0x77; 64],
                rights_mask: 1,
                fs_handles: 256,
                posix_root: false,
                lib_pins: alloc::vec![(String::from("libmath.so"), [0x88; 32])],
                plugin_dirs: alloc::vec![String::from("/apps/calc/plugins")],
                signer_key_id: [0x22; 32],
                via_dev: false,
                verdict: InstallVerdict::Verified,
            }],
            audit_signer_pubkey: None,
            audit_signature: None,
        };
        r.countersign(&[7u8; 32]).unwrap();
        let enc = r.encode().unwrap();
        let dec = InstallReceipt::decode(&enc).unwrap();
        assert_eq!(dec, r);

        let mut bad = enc;
        bad[20] ^= 0xff;
        assert!(InstallReceipt::decode(&bad).is_err());
    }
}
