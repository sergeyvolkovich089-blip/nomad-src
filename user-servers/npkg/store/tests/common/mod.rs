//! Keys and packages for the tests.

#![allow(dead_code)]

use npkg_format::archive::{ArchiveFile, DepSpec, FileKind, PackageArchive, PackageKind, PackageMeta, PackageSignature};
use npkg_format::elf::build_test_elf;
use npkg_format::manifest::{LibPin, Manifest, sign_sidecar};
use npkg_format::{ALG_ED25519, sha256};
use npkg_store::InstallOptions;
use npkg_trust::{Anchor, Cert, LocalTrustOracle, purpose, pubkey_of_seed};

pub const NOW: u64 = 14_000_000_000_000_000_000;
pub const DAY: u64 = 86_400 * 1_000_000_000;

pub struct Keys {
    pub leaf_seed: [u8; 32],
    pub dev_seed: [u8; 32],
    pub inter_cert: Cert,
    pub leaf_cert: Cert,
    pub oracle: LocalTrustOracle,
}

impl Keys {
    pub fn new(dev_mode: bool) -> Self {
        let root_seed = [1u8; 32];
        let inter_seed = [2u8; 32];
        let leaf_seed = [3u8; 32];
        let dev_seed = [9u8; 32];

        let root_anchor = Anchor::new(
            pubkey_of_seed(&root_seed),
            purpose::APP_SIGN | purpose::CA | purpose::KEY_ROTATE,
            0,
            2,
        );
        let dev_anchor = Anchor::new(
            pubkey_of_seed(&dev_seed),
            purpose::APP_SIGN | purpose::CA | purpose::DEV,
            0,
            1,
        );

        let mut inter_cert = Cert::unsigned(
            root_anchor.key_id,
            pubkey_of_seed(&inter_seed),
            purpose::APP_SIGN | purpose::CA,
            NOW - DAY,
            NOW + 30 * DAY,
            1,
        );
        inter_cert.sign(&root_seed);

        let mut leaf_cert = Cert::unsigned(
            inter_cert.subject_id,
            pubkey_of_seed(&leaf_seed),
            purpose::APP_SIGN,
            NOW - DAY,
            NOW + 7 * DAY,
            0,
        );
        leaf_cert.sign(&inter_seed);

        let oracle = LocalTrustOracle::new(vec![root_anchor, dev_anchor], dev_mode);
        Self { leaf_seed, dev_seed, inter_cert, leaf_cert, oracle }
    }

    pub fn chain(&self) -> Vec<[u8; 512]> {
        vec![self.leaf_cert.to_bytes(), self.inter_cert.to_bytes()]
    }

    pub fn sign_opts(&self, allow_dev: bool) -> InstallOptions {
        InstallOptions {
            now_ns: Some(NOW),
            installed_by: "alice".into(),
            write_compat_mf: true,
            allow_dev_signed: allow_dev,
            audit_sign_seed: None,
        }
    }
}

pub fn empty_sig() -> PackageSignature {
    PackageSignature {
        alg: ALG_ED25519,
        signer_key_id: [0; 32],
        sig: [0; 64],
        certs: Vec::new(),
    }
}

pub fn build_lib_pkg(
    name: &str,
    version: &str,
    soname: &str,
    needed: &[&str],
    payload: &[u8],
    sign_seed: &[u8; 32],
    certs: Vec<[u8; 512]>,
) -> (Vec<u8>, [u8; 32]) {
    let bytes = build_test_elf(Some(soname), needed, payload);
    let hash = sha256(&bytes);
    let mut pkg = PackageArchive {
        meta: PackageMeta {
            name: name.into(),
            version: version.into(),
            kind: PackageKind::Library,
            description: format!("{name} {version}"),
            deps: Vec::new(),
        },
        files: vec![ArchiveFile {
            rel_path: format!("lib/{soname}"),
            kind: FileKind::SharedLib,
            sha256: hash,
            data: bytes,
            manifest_sidecar: None,
            extra_forks: Vec::new(),
        }],
        signature: empty_sig(),
    };
    pkg.sign(sign_seed, certs).unwrap();
    (pkg.encode().unwrap(), hash)
}

#[allow(clippy::too_many_arguments)]
pub fn build_app_pkg_with_forks(
    kind: PackageKind,
    name: &str,
    version: &str,
    needed: &[&str],
    pins: &[(&str, [u8; 32])],
    rights: u64,
    payload: &[u8],
    extra_forks: Vec<(String, Vec<u8>)>,
    sign_seed: &[u8; 32],
    certs: Vec<[u8; 512]>,
) -> Vec<u8> {
    let exe = build_test_elf(None, needed, payload);
    let mf = Manifest {
        name: name.into(),
        rights,
        fs_handles: 256,
        posix_root: false,
        libs: pins
            .iter()
            .map(|(n, p)| LibPin { name: (*n).into(), pin: *p })
            .collect(),
        plugin_dirs: Vec::new(),
    };
    let xml = mf.to_xml().unwrap();
    let sc = sign_sidecar(&exe, &xml, sign_seed).unwrap();
    let mut pkg = PackageArchive {
        meta: PackageMeta {
            name: name.into(),
            version: version.into(),
            kind,
            description: format!("{name} {version}"),
            deps: Vec::new(),
        },
        files: vec![ArchiveFile {
            rel_path: format!("bin/{name}"),
            kind: FileKind::Executable,
            sha256: sha256(&exe),
            data: exe,
            manifest_sidecar: Some(sc),
            extra_forks,
        }],
        signature: empty_sig(),
    };
    pkg.sign(sign_seed, certs).unwrap();
    pkg.encode().unwrap()
}

#[allow(clippy::too_many_arguments)]
pub fn build_app_pkg(
    name: &str,
    version: &str,
    needed: &[&str],
    pins: &[(&str, [u8; 32])],
    rights: u64,
    payload: &[u8],
    sign_seed: &[u8; 32],
    certs: Vec<[u8; 512]>,
) -> Vec<u8> {
    build_app_pkg_with_forks(
        PackageKind::App, name, version, needed, pins, rights, payload, Vec::new(), sign_seed, certs,
    )
}

/// A package of plain files, signed: a datatype or a theme.
pub fn build_data_pkg(
    kind: PackageKind,
    name: &str,
    version: &str,
    files: &[(&str, FileKind, &[u8])],
    keys: &Keys,
) -> Vec<u8> {
    build_dep_pkg(kind, name, version, files, &[], keys)
}

/// The same with dependencies, by name and version.
pub fn build_dep_pkg(
    kind: PackageKind,
    name: &str,
    version: &str,
    files: &[(&str, FileKind, &[u8])],
    deps: &[(&str, &str)],
    keys: &Keys,
) -> Vec<u8> {
    let mut pkg = PackageArchive {
        meta: PackageMeta {
            name: name.into(),
            version: version.into(),
            kind,
            description: format!("{name} {version}"),
            deps: deps
                .iter()
                .map(|(name, version)| DepSpec {
                    name: (*name).into(),
                    version: (*version).into(),
                    expected_store_hash: None,
                    soname_pins: Vec::new(),
                })
                .collect(),
        },
        files: files
            .iter()
            .map(|(rel_path, kind, data)| ArchiveFile {
                rel_path: (*rel_path).into(),
                kind: *kind,
                sha256: sha256(data),
                data: data.to_vec(),
                manifest_sidecar: None,
                extra_forks: Vec::new(),
            })
            .collect(),
        signature: empty_sig(),
    };
    pkg.sign(&keys.leaf_seed, keys.chain()).unwrap();
    pkg.encode().unwrap()
}
