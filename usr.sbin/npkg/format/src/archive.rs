//! Canonical `.npk` package archive format.
//!
//! `App`, `Library`, `Widget`, `Datatype` and `Theme` packages, installed under `/apps`.
//! Every archive carries a deterministic SHA-256 content digest and an Ed25519
//! `PackageSignature` (with optional `libtrust` 512-byte certificate chain).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::{
    ALG_ED25519, CERT_LEN, FORKS_PER_FILE_MAX, FormatError, MANIFEST_FORK, MAX_CHAIN, NPK_MAGIC,
    NPK_SIGN_DOMAIN, NPK_VERSION, Reader, SIG_BYTES, Writer, fork_fits, make_store_id, sha256, validate_fork_name, validate_pkg_name,
    validate_rel_path, validate_version,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PackageKind {
    App = 1,
    Library = 2,
    Widget = 3,
    Datatype = 4,
    Theme = 5,
}

impl PackageKind {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::App),
            2 => Ok(Self::Library),
            3 => Ok(Self::Widget),
            4 => Ok(Self::Datatype),
            5 => Ok(Self::Theme),
            _ => Err(FormatError::BadPackageKind),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Library => "library",
            Self::Widget => "widget",
            Self::Datatype => "datatype",
            Self::Theme => "theme",
        }
    }

    pub fn parse(word: &str) -> Option<Self> {
        [Self::App, Self::Library, Self::Widget, Self::Datatype, Self::Theme].into_iter().find(|k| k.as_str() == word)
    }

    pub const fn is_profile_kind(self) -> bool {
        matches!(self, Self::App | Self::Widget)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FileKind {
    Executable = 1,
    SharedLib = 2,
    Asset = 3,
    Plugin = 4,
}

impl FileKind {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Executable),
            2 => Ok(Self::SharedLib),
            3 => Ok(Self::Asset),
            4 => Ok(Self::Plugin),
            _ => Err(FormatError::BadFileKind),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepSpec {
    pub name: String,
    pub version: String,
    pub expected_store_hash: Option<[u8; 32]>,
    pub soname_pins: Vec<(String, [u8; 32])>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageMeta {
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub description: String,
    pub deps: Vec<DepSpec>,
}

impl PackageMeta {
    pub fn validate(&self) -> Result<(), FormatError> {
        validate_pkg_name(&self.name)?;
        validate_version(&self.version)?;
        if self.description.len() > 256 || self.description.bytes().any(|b| b == 0) {
            return Err(FormatError::TooLarge);
        }
        for dep in &self.deps {
            validate_pkg_name(&dep.name)?;
            validate_version(&dep.version)?;
            for (soname, _) in &dep.soname_pins {
                validate_pkg_name(soname)?;
            }
        }
        Ok(())
    }

    pub fn encode_bytes(&self) -> Result<Vec<u8>, FormatError> {
        self.validate()?;
        let mut w = Writer::new();
        w.put_str(&self.name)?;
        w.put_str(&self.version)?;
        w.put_u8(self.kind as u8);
        w.put_str(&self.description)?;
        let dep_count = u16::try_from(self.deps.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u16(dep_count);
        for dep in &self.deps {
            w.put_str(&dep.name)?;
            w.put_str(&dep.version)?;
            match dep.expected_store_hash {
                Some(h) => {
                    w.put_u8(1);
                    w.put_bytes(&h);
                }
                None => w.put_u8(0),
            }
            let pin_count =
                u16::try_from(dep.soname_pins.len()).map_err(|_| FormatError::TooLarge)?;
            w.put_u16(pin_count);
            for (soname, pin) in &dep.soname_pins {
                w.put_str(soname)?;
                w.put_bytes(pin);
            }
        }
        Ok(w.into_vec())
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let name = String::from(r.take_str()?);
        let version = String::from(r.take_str()?);
        let kind = PackageKind::from_u8(r.take_u8()?)?;
        let description = String::from(r.take_str()?);
        let dep_count = r.take_u16()? as usize;
        if dep_count > 128 {
            return Err(FormatError::TooLarge);
        }
        let mut deps = Vec::with_capacity(dep_count);
        for _ in 0..dep_count {
            let dname = String::from(r.take_str()?);
            let dver = String::from(r.take_str()?);
            let expected_store_hash = match r.take_u8()? {
                0 => None,
                1 => Some(r.take_array::<32>()?),
                _ => return Err(FormatError::BadFileKind),
            };
            let pin_count = r.take_u16()? as usize;
            if pin_count > 128 {
                return Err(FormatError::TooLarge);
            }
            let mut soname_pins = Vec::with_capacity(pin_count);
            for _ in 0..pin_count {
                let s = String::from(r.take_str()?);
                let pin = r.take_array::<32>()?;
                soname_pins.push((s, pin));
            }
            deps.push(DepSpec {
                name: dname,
                version: dver,
                expected_store_hash,
                soname_pins,
            });
        }
        let meta = Self { name, version, kind, description, deps };
        meta.validate()?;
        Ok(meta)
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let meta = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(meta)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveFile {
    pub rel_path: String,
    pub kind: FileKind,
    pub sha256: [u8; 32],
    pub data: Vec<u8>,
    pub manifest_sidecar: Option<Vec<u8>>,
    /// Additional flat named forks (GiraffaDesktop `file.mf`, state icons, resources).
    pub extra_forks: Vec<(String, Vec<u8>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageSignature {
    pub alg: u16,
    pub signer_key_id: [u8; 32],
    pub sig: [u8; SIG_BYTES],
    pub certs: Vec<[u8; CERT_LEN]>,
}

impl PackageSignature {
    pub fn encode_bytes(&self) -> Result<Vec<u8>, FormatError> {
        if self.alg != ALG_ED25519 {
            return Err(FormatError::BadAlg);
        }
        if self.certs.len() > MAX_CHAIN {
            return Err(FormatError::TooManyCerts);
        }
        let mut w = Writer::with_capacity(2 + 32 + 64 + 1 + self.certs.len() * CERT_LEN);
        w.put_u16(self.alg);
        w.put_bytes(&self.signer_key_id);
        w.put_bytes(&self.sig);
        w.put_u8(self.certs.len() as u8);
        for cert in &self.certs {
            w.put_bytes(cert);
        }
        Ok(w.into_vec())
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let alg = r.take_u16()?;
        if alg != ALG_ED25519 {
            return Err(FormatError::BadAlg);
        }
        let signer_key_id = r.take_array::<32>()?;
        let sig = r.take_array::<SIG_BYTES>()?;
        let cert_count = r.take_u8()? as usize;
        if cert_count > MAX_CHAIN {
            return Err(FormatError::TooManyCerts);
        }
        let mut certs = Vec::with_capacity(cert_count);
        for _ in 0..cert_count {
            certs.push(r.take_array::<CERT_LEN>()?);
        }
        Ok(Self { alg, signer_key_id, sig, certs })
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let sig = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(sig)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageArchive {
    pub meta: PackageMeta,
    pub files: Vec<ArchiveFile>,
    pub signature: PackageSignature,
}

impl PackageArchive {
    /// Validates metadata, file paths, uniqueness, extra forks, kind rules, and SHA-256 digests.
    pub fn validate_contents(&self) -> Result<(), FormatError> {
        self.meta.validate()?;
        let mut seen = BTreeSet::new();
        let mut has_datatype_plugin = false;
        for f in &self.files {
            validate_rel_path(&f.rel_path)?;
            // Guard against sneaky prefix names colliding with internal /apps directories.
            let first = f.rel_path.split('/').next().unwrap_or("");
            if matches!(first, ".store" | ".db" | ".datatypes" | ".themes") {
                return Err(FormatError::ForbiddenSystemPath);
            }
            if !seen.insert(f.rel_path.as_str()) {
                return Err(FormatError::DuplicatePath);
            }
            if sha256(&f.data) != f.sha256 {
                return Err(FormatError::BadDigest);
            }
            if let Some(sc) = &f.manifest_sidecar {
                let _ = crate::manifest::split_sidecar(sc)?;
                if !fork_fits(MANIFEST_FORK, sc.len()) {
                    return Err(FormatError::ForkTooLarge);
                }
            }
            if f.extra_forks.len() + usize::from(f.manifest_sidecar.is_some()) > FORKS_PER_FILE_MAX {
                return Err(FormatError::TooManyForks);
            }
            if f.kind == FileKind::Executable && f.manifest_sidecar.is_none() {
                return Err(FormatError::BadManifest("executable missing signed manifest sidecar"));
            }
            // Themes are strictly data-only (no executable or shared code).
            if self.meta.kind == PackageKind::Theme
                && matches!(f.kind, FileKind::Executable | FileKind::SharedLib)
            {
                return Err(FormatError::BadPackageKind);
            }
            if matches!(f.kind, FileKind::SharedLib | FileKind::Plugin) {
                has_datatype_plugin = true;
            }
            // Validate extra named forks (GiraffaDesktop `file.mf`, state icons, resources).
            let mut seen_forks = BTreeSet::new();
            for (fname, fdata) in &f.extra_forks {
                validate_fork_name(fname)?;
                if !seen_forks.insert(fname.as_str()) {
                    return Err(FormatError::DuplicateFork);
                }
                if !fork_fits(fname, fdata.len()) {
                    return Err(FormatError::ForkTooLarge);
                }
            }
        }
        if self.meta.kind == PackageKind::Datatype && !has_datatype_plugin {
            return Err(FormatError::BadPackageKind);
        }
        if self.signature.alg != ALG_ED25519 {
            return Err(FormatError::BadAlg);
        }
        if self.signature.certs.len() > MAX_CHAIN {
            return Err(FormatError::TooManyCerts);
        }
        Ok(())
    }

    /// Canonical SHA-256 digest covering metadata and sorted file entries (excluding outer signature).
    pub fn compute_digest(&self) -> Result<[u8; 32], FormatError> {
        self.meta.validate()?;
        let meta_bytes = self.meta.encode_bytes()?;
        let mut sorted: Vec<&ArchiveFile> = self.files.iter().collect();
        sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let mut h = Sha256::new();
        h.update(NPK_MAGIC);
        h.update(NPK_VERSION.to_le_bytes());
        h.update((meta_bytes.len() as u32).to_le_bytes());
        h.update(&meta_bytes);
        h.update((sorted.len() as u32).to_le_bytes());
        for f in sorted {
            h.update((f.rel_path.len() as u16).to_le_bytes());
            h.update(f.rel_path.as_bytes());
            h.update([f.kind as u8]);
            h.update(f.sha256);
            h.update((f.data.len() as u64).to_le_bytes());
            match &f.manifest_sidecar {
                Some(sc) => {
                    h.update([1u8]);
                    h.update(sha256(sc));
                    h.update((sc.len() as u32).to_le_bytes());
                }
                None => h.update([0u8]),
            }
            let mut sorted_forks: Vec<&(String, Vec<u8>)> = f.extra_forks.iter().collect();
            sorted_forks.sort_by(|a, b| a.0.cmp(&b.0));
            h.update((sorted_forks.len() as u16).to_le_bytes());
            for (fname, fdata) in sorted_forks {
                h.update((fname.len() as u16).to_le_bytes());
                h.update(fname.as_bytes());
                h.update(sha256(fdata));
                h.update((fdata.len() as u32).to_le_bytes());
            }
        }
        Ok(h.finalize().into())
    }

    /// Domain-separated message signed by the package author/publisher key:
    /// `SHA-256(domain) || digest`.
    ///
    /// Exactly the 64 bytes `srv-keys` `VERIFY` takes. The halves are placed as
    /// in a sidecar (`SHA-256(image) || SHA-256(manifest)`), and the first one
    /// keeps the two apart: no ELF image hashes to it.
    pub fn signing_message(digest: &[u8; 32]) -> [u8; 64] {
        let mut msg = [0u8; 64];
        msg[..32].copy_from_slice(&sha256(NPK_SIGN_DOMAIN));
        msg[32..].copy_from_slice(digest);
        msg
    }

    /// Computes `<hash16>-<name>-<version>`.
    pub fn store_id(&self) -> Result<String, FormatError> {
        Ok(make_store_id(&self.compute_digest()?, &self.meta.name, &self.meta.version))
    }

    /// Signs the archive in place with the publisher's Ed25519 seed and certificate chain.
    #[cfg(any(test, feature = "sign"))]
    pub fn sign(
        &mut self,
        seed: &[u8; 32],
        certs: Vec<[u8; CERT_LEN]>,
    ) -> Result<[u8; 32], FormatError> {
        use ed25519_compact::{KeyPair, Seed};
        if certs.len() > MAX_CHAIN {
            return Err(FormatError::TooManyCerts);
        }
        let kp = KeyPair::from_seed(Seed::new(*seed));
        let mut idh = Sha256::new();
        idh.update(ALG_ED25519.to_le_bytes());
        idh.update(&kp.pk[..]);
        let signer_key_id: [u8; 32] = idh.finalize().into();

        let digest = self.compute_digest()?;
        let msg = Self::signing_message(&digest);
        let sig = kp.sk.sign(msg, None);
        let sig_bytes: [u8; SIG_BYTES] = sig[..].try_into().map_err(|_| FormatError::BadSignature)?;
        self.signature = PackageSignature {
            alg: ALG_ED25519,
            signer_key_id,
            sig: sig_bytes,
            certs,
        };
        Ok(digest)
    }

    /// Encodes the `.npk` archive into canonical bytes.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        self.validate_contents()?;
        let meta_bytes = self.meta.encode_bytes()?;
        let digest = self.compute_digest()?;
        let sig_bytes = self.signature.encode_bytes()?;

        let mut w = Writer::new();
        w.put_bytes(&NPK_MAGIC);
        w.put_u16(NPK_VERSION);
        w.put_u16(0); // reserved
        w.put_bytes(&digest);
        w.put_len_bytes(&meta_bytes)?;

        let file_count = u32::try_from(self.files.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u32(file_count);
        for f in &self.files {
            w.put_str(&f.rel_path)?;
            w.put_u8(f.kind as u8);
            w.put_bytes(&f.sha256);
            w.put_len_bytes(&f.data)?;
            match &f.manifest_sidecar {
                Some(sc) => {
                    w.put_u8(1);
                    w.put_len_bytes(sc)?;
                }
                None => w.put_u8(0),
            }
            let fcount = u16::try_from(f.extra_forks.len()).map_err(|_| FormatError::TooLarge)?;
            w.put_u16(fcount);
            for (fname, fdata) in &f.extra_forks {
                w.put_str(fname)?;
                w.put_len_bytes(fdata)?;
            }
        }
        w.put_bytes(&sig_bytes);
        Ok(w.into_vec())
    }

    /// Decodes a `.npk` archive, verifying structural integrity, digests, and path safety.
    /// Does NOT verify trust/certificates (that is `TrustOracle`'s job).
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let magic = r.take_array::<4>()?;
        if magic != NPK_MAGIC {
            return Err(FormatError::BadMagic);
        }
        let version = r.take_u16()?;
        if version != NPK_VERSION {
            return Err(FormatError::UnsupportedVersion);
        }
        let reserved = r.take_u16()?;
        if reserved != 0 {
            return Err(FormatError::BadMagic);
        }
        let header_digest = r.take_array::<32>()?;
        let meta_bytes = r.take_len_bytes()?;
        let meta = PackageMeta::decode_exact(meta_bytes)?;

        let file_count = r.take_u32()? as usize;
        if file_count > 10_000 {
            return Err(FormatError::TooLarge);
        }
        let mut files = Vec::with_capacity(file_count);
        for _ in 0..file_count {
            let rel_path = String::from(r.take_str()?);
            let kind = FileKind::from_u8(r.take_u8()?)?;
            let expected_hash = r.take_array::<32>()?;
            let data = r.take_len_bytes()?.to_vec();
            let manifest_sidecar = match r.take_u8()? {
                0 => None,
                1 => Some(r.take_len_bytes()?.to_vec()),
                _ => return Err(FormatError::BadFileKind),
            };
            let fork_count = r.take_u16()? as usize;
            if fork_count > FORKS_PER_FILE_MAX {
                return Err(FormatError::TooManyForks);
            }
            let mut extra_forks = Vec::with_capacity(fork_count);
            for _ in 0..fork_count {
                let fname = String::from(r.take_str()?);
                let fdata = r.take_len_bytes()?.to_vec();
                extra_forks.push((fname, fdata));
            }
            files.push(ArchiveFile {
                rel_path,
                kind,
                sha256: expected_hash,
                data,
                manifest_sidecar,
                extra_forks,
            });
        }
        let signature = PackageSignature::decode_from(&mut r)?;
        r.finish()?;

        let archive = Self { meta, files, signature };
        archive.validate_contents()?;
        if archive.compute_digest()? != header_digest {
            return Err(FormatError::BadDigest);
        }
        Ok(archive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Manifest, RIGHT_FS, sign_sidecar};

    #[test]
    fn archive_roundtrip_and_tamper_detection() {
        let exe = crate::elf::build_test_elf(None, &["libmath.so"], b"exe-v1");
        let mf = Manifest {
            name: String::from("calc"),
            rights: RIGHT_FS,
            fs_handles: 0,
            posix_root: false,
            libs: alloc::vec![crate::manifest::LibPin {
                name: String::from("libmath.so"),
                pin: [0x11; 32],
            }],
            plugin_dirs: Vec::new(),
        };
        let xml = mf.to_xml().unwrap();
        let sc = sign_sidecar(&exe, &xml, &[9u8; 32]).unwrap();

        let mut pkg = PackageArchive {
            meta: PackageMeta {
                name: String::from("calc"),
                version: String::from("1.0.0"),
                kind: PackageKind::App,
                description: String::from("isolated calculator"),
                deps: Vec::new(),
            },
            files: alloc::vec![ArchiveFile {
                rel_path: String::from("bin/calc"),
                kind: FileKind::Executable,
                sha256: sha256(&exe),
                data: exe,
                manifest_sidecar: Some(sc),
                extra_forks: alloc::vec![
                    (String::from("file.mf"), b"[app]\nid = \"calc\"\nname = \"Calc\"\n".to_vec()),
                    (String::from("idle.svg"), b"<svg/>".to_vec()),
                ],
            }],
            signature: PackageSignature {
                alg: ALG_ED25519,
                signer_key_id: [0; 32],
                sig: [0; 64],
                certs: Vec::new(),
            },
        };
        pkg.sign(&[9u8; 32], Vec::new()).unwrap();
        let encoded = pkg.encode().unwrap();
        let decoded = PackageArchive::decode(&encoded).unwrap();
        assert_eq!(decoded, pkg);

        // Tampering with a single byte must fail decode.
        let mut tampered = encoded.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(PackageArchive::decode(&tampered).is_err());

        // Trailing bytes rejected.
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(PackageArchive::decode(&trailing), Err(FormatError::TrailingBytes));
    }

    #[test]
    fn archive_rejects_system_package_kind_and_escape_paths() {
        let mut pkg = PackageArchive {
            meta: PackageMeta {
                name: String::from("bad"),
                version: String::from("1.0.0"),
                kind: PackageKind::App,
                description: String::new(),
                deps: Vec::new(),
            },
            files: alloc::vec![ArchiveFile {
                rel_path: String::from(".store/evil"),
                kind: FileKind::Asset,
                sha256: sha256(b"x"),
                data: b"x".to_vec(),
                manifest_sidecar: None,
                extra_forks: Vec::new(),
            }],
            signature: PackageSignature {
                alg: ALG_ED25519,
                signer_key_id: [0; 32],
                sig: [0; 64],
                certs: Vec::new(),
            },
        };
        assert_eq!(pkg.encode(), Err(FormatError::ForbiddenSystemPath));

        pkg.files[0].rel_path = String::from("../system/kernel.elf");
        assert_eq!(pkg.encode(), Err(FormatError::BadPath));

        // Corrupt package kind byte on the wire (e.g., 9 = "System").
        assert_eq!(PackageKind::from_u8(9), Err(FormatError::BadPackageKind));

        // Theme must reject executable/shared code.
        let theme_bad = PackageArchive {
            meta: PackageMeta {
                name: String::from("dark"),
                version: String::from("1.0.0"),
                kind: PackageKind::Theme,
                description: String::new(),
                deps: Vec::new(),
            },
            files: alloc::vec![ArchiveFile {
                rel_path: String::from("lib/evil.so"),
                kind: FileKind::SharedLib,
                sha256: sha256(b"so"),
                data: b"so".to_vec(),
                manifest_sidecar: None,
                extra_forks: Vec::new(),
            }],
            signature: pkg.signature,
        };
        assert_eq!(theme_bad.encode(), Err(FormatError::BadPackageKind));
    }

    #[test]
    fn signing_message_is_the_64_bytes_srv_keys_verifies() {
        let msg = PackageArchive::signing_message(&[7u8; 32]);
        assert_eq!(msg.len(), 64);
        assert_eq!(msg[..32], sha256(NPK_SIGN_DOMAIN));
        assert_eq!(msg[32..], [7u8; 32]);
    }

    #[test]
    fn forks_are_held_to_what_srv_fs_stores() {
        let mut pkg = PackageArchive {
            meta: PackageMeta {
                name: String::from("icons"),
                version: String::from("1.0.0"),
                kind: PackageKind::App,
                description: String::new(),
                deps: Vec::new(),
            },
            files: alloc::vec![ArchiveFile {
                rel_path: String::from("res/logo.svg"),
                kind: FileKind::Asset,
                sha256: sha256(b"x"),
                data: b"x".to_vec(),
                manifest_sidecar: None,
                extra_forks: Vec::new(),
            }],
            signature: PackageSignature {
                alg: ALG_ED25519,
                signer_key_id: [0; 32],
                sig: [0; 64],
                certs: Vec::new(),
            },
        };
        let room = crate::FORK_PAGE - "idle.svg".len() - 1;
        pkg.files[0].extra_forks = alloc::vec![(String::from("idle.svg"), alloc::vec![b'i'; room])];
        assert_eq!(pkg.validate_contents(), Ok(()));
        pkg.files[0].extra_forks[0].1.push(b'i');
        assert_eq!(pkg.validate_contents(), Err(FormatError::ForkTooLarge));

        pkg.files[0].extra_forks =
            (0..FORKS_PER_FILE_MAX).map(|i| (alloc::format!("f{i}"), Vec::new())).collect();
        assert_eq!(pkg.validate_contents(), Ok(()));
        // `nomad.manifest` takes one of the 64 names.
        pkg.files[0].manifest_sidecar = Some(alloc::vec![b'm'; SIG_BYTES + 1]);
        assert_eq!(pkg.validate_contents(), Err(FormatError::TooManyForks));
    }
}
