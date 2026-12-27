//! Main Nix-like package store engine (`StoreEngine`).
//!
//! Supports all 5 Nomad/GiraffaDesktop package kinds strictly under `/apps`:
//! - `App` / `Widget` -> `/apps/<name>/` (with `nomad.manifest`, `file.mf`, icon forks, isolated `lib/`)
//! - `Library`        -> `/apps/.store/<hash16>-<name>-<version>/` (coexisting versions)
//! - `Datatype`       -> `/apps/.datatypes/<plugin>` (GiraffaDesktop `.datatype` C ABI v1)
//! - `Theme`          -> `/apps/.themes/<name>/` (data-only HTML/CSS/assets)

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use npkg_format::archive::{FileKind, PackageArchive, PackageKind};
use npkg_format::desktop::DesktopMeta;
use npkg_format::elf::{inspect_elf64, is_elf};
use npkg_format::manifest::{LibPin, parse_manifest, split_sidecar};
use npkg_format::receipt::{ExeSignatureAudit, InstallReceipt, InstallVerdict};
use npkg_format::{
    APPS_ROOT, DATATYPES_DIR, DB_DIR, GENERATIONS_DIR, GIRAFFA_MANIFEST_FORK, MANIFEST_FORK,
    RECEIPT_FORK, RECEIPTS_DIR, STATE_DB_PATH, STORE_DIR, THEMES_DIR, ensure_apps_scoped_path,
    hex_encode, sha256,
};
use npkg_trust::{Cert, KeyId, TrustError, TrustOracle, purpose};

use crate::StoreError;
use crate::fs::{FsError, PkgFs};
use crate::launcher::{LaunchSpec, PkgLauncher};
use crate::state::{
    ActiveApp, DesktopRecord, GenerationSnapshot, ProvidedLib, StoreRecord, StoreState,
};

#[derive(Clone, Debug)]
pub struct InstallOptions {
    pub now_ns: Option<u64>,
    pub installed_by: String,
    pub write_compat_mf: bool,
    pub allow_dev_signed: bool,
    pub audit_sign_seed: Option<[u8; 32]>,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            now_ns: None,
            installed_by: String::from("system"),
            write_compat_mf: true,
            allow_dev_signed: false,
            audit_sign_seed: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TxnOptions {
    pub install: InstallOptions,
    pub dry_run: bool,
}

#[derive(Clone, Debug)]
pub enum TxnAction {
    Install(Vec<u8>),
    Remove(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxnReport {
    pub dry_run: bool,
    pub generation: Option<u64>,
    pub installed: Vec<InstallReceipt>,
    pub removed: Vec<String>,
    pub planned_capabilities: Vec<(String, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntryInfo {
    pub rel_path: String,
    pub active_path: Option<String>,
    pub sha256: [u8; 32],
    pub forks: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerInfo {
    pub store_id: String,
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub matched_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvidesMatch {
    pub store_id: String,
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub capability: String,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiresEntry {
    pub soname_or_dep: String,
    pub pin: Option<[u8; 32]>,
    pub resolved_store_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectReport {
    pub store_id: String,
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub description: String,
    pub package_digest: [u8; 32],
    pub signer_key_id: KeyId,
    pub chain_ids: Vec<KeyId>,
    pub via_dev: bool,
    pub verified_epoch: u64,
    pub executables: Vec<ExeSignatureAudit>,
    pub provided_libs: Vec<ProvidedLib>,
    pub missing_pins: Vec<(String, [u8; 32])>,
    pub desktop: Option<DesktopRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcReport {
    pub removed_store_ids: Vec<String>,
    pub kept_store_ids: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub checked_files: usize,
    pub failures: Vec<String>,
}

impl VerifyReport {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditState {
    Ok,
    EpochDrift,
    DevSigned,
    Expired,
    Revoked,
    Tampered,
}

impl AuditState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::EpochDrift => "EPOCH_DRIFT",
            Self::DevSigned => "DEV_SIGNED",
            Self::Expired => "EXPIRED",
            Self::Revoked => "REVOKED",
            Self::Tampered => "TAMPERED",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub store_id: String,
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub signer_key_id: KeyId,
    pub installed_epoch: u64,
    pub live_epoch: u64,
    pub via_dev: bool,
    pub state: AuditState,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditReport {
    pub live_epoch: u64,
    pub dev_mode: bool,
    pub entries: Vec<AuditEntry>,
}

impl AuditReport {
    pub fn has_critical_issues(&self) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(e.state, AuditState::Revoked | AuditState::Tampered | AuditState::Expired))
    }
}

struct VerifiedInstallPlan {
    store_id: String,
    digest: [u8; 32],
    receipt: InstallReceipt,
    provided_libs: Vec<ProvidedLib>,
    resolved_deps: Vec<String>,
    pinned_closure: Vec<(String, String, [u8; 32])>,
    executables: Vec<String>,
    file_hashes: Vec<(String, [u8; 32])>,
    file_forks: Vec<(String, Vec<String>)>,
    desktop: Option<DesktopRecord>,
    datatype_plugins: Vec<String>,
    theme_name: Option<String>,
}

type PendingLibEntry = (String, String, Vec<String>);

struct PendingLibIndex {
    libs: BTreeMap<(String, [u8; 32]), PendingLibEntry>,
}

impl PendingLibIndex {
    fn new() -> Self {
        Self {
            libs: BTreeMap::new(),
        }
    }

    fn record_archive(&mut self, store_id: &str, archive: &PackageArchive, provided: &[ProvidedLib]) {
        for p in provided {
            if let Some(f) = archive.files.iter().find(|f| f.rel_path == p.rel_path) {
                let needed = if is_elf(&f.data) {
                    inspect_elf64(&f.data).map(|e| e.needed).unwrap_or_default()
                } else {
                    Vec::new()
                };
                self.libs.insert(
                    (p.soname.clone(), p.sha256),
                    (String::from(store_id), p.rel_path.clone(), needed),
                );
            }
        }
    }
}

pub struct StoreEngine<F: PkgFs, T: TrustOracle> {
    pub fs: F,
    pub trust: T,
    state: StoreState,
}

impl<F: PkgFs, T: TrustOracle> StoreEngine<F, T> {
    pub fn new(fs: F, trust: T) -> Self {
        Self {
            fs,
            trust,
            state: StoreState::new(),
        }
    }

    pub fn state(&self) -> &StoreState {
        &self.state
    }

    pub fn init(&mut self) -> Result<(), StoreError> {
        for dir in [
            APPS_ROOT,
            STORE_DIR,
            DB_DIR,
            RECEIPTS_DIR,
            GENERATIONS_DIR,
            DATATYPES_DIR,
            THEMES_DIR,
        ] {
            ensure_apps_scoped_path(dir)?;
            self.fs.mkdir_p(dir)?;
        }
        // Only a missing file means a fresh store: a failed read must never
        // replace the database with an empty one.
        match self.fs.read_file(STATE_DB_PATH) {
            Ok(bytes) => {
                self.state = StoreState::decode(&bytes)
                    .map_err(|e| StoreError::CorruptState(format!("state.db: {e}")))?;
                Ok(())
            }
            Err(FsError::NotFound) => self.persist_state(),
            Err(e) => Err(e.into()),
        }
    }

    pub fn inspect(&self, archive_bytes: &[u8], now_ns: Option<u64>) -> Result<InspectReport, StoreError> {
        let archive = PackageArchive::decode(archive_bytes)?;
        let digest = archive.compute_digest()?;
        let store_id = archive.store_id()?;
        let verdict = self.trust.verify_package_sig(&digest, &archive.signature, now_ns)?;

        let mut executables = Vec::new();
        let mut provided_libs = Vec::new();
        let mut missing_pins = Vec::new();
        let mut desktop = None;

        for f in &archive.files {
            if f.kind == FileKind::Executable {
                let sc = f
                    .manifest_sidecar
                    .as_deref()
                    .ok_or(npkg_format::FormatError::BadManifest("missing executable sidecar"))?;
                let (mf_text, mf_sig) = split_sidecar(sc)?;
                let mf = parse_manifest(mf_text)?;
                let exe_verdict = self.trust.verify_app_sidecar(
                    &f.data,
                    mf_text,
                    &mf_sig,
                    &archive.signature.certs,
                    now_ns,
                )?;
                if is_elf(&f.data) {
                    let elf = inspect_elf64(&f.data)?;
                    for need in &elf.needed {
                        if !mf.libs.iter().any(|p| p.name == *need) {
                            return Err(StoreError::UndeclaredNeeded {
                                exe_or_lib: f.rel_path.clone(),
                                needed: need.clone(),
                            });
                        }
                    }
                }
                for pin in &mf.libs {
                    if self.find_store_lib(&pin.name, &pin.pin).is_none() {
                        missing_pins.push((pin.name.clone(), pin.pin));
                    }
                }
                if desktop.is_none() {
                    desktop = extract_desktop_meta(f, archive.meta.kind == PackageKind::Widget);
                }
                executables.push(ExeSignatureAudit {
                    rel_path: f.rel_path.clone(),
                    image_sha256: sha256(&f.data),
                    manifest_sha256: sha256(mf_text),
                    manifest_sig: mf_sig,
                    rights_mask: mf.rights,
                    fs_handles: mf.fs_handles,
                    posix_root: mf.posix_root,
                    lib_pins: mf.libs.iter().map(|p| (p.name.clone(), p.pin)).collect(),
                    plugin_dirs: mf.plugin_dirs.clone(),
                    signer_key_id: exe_verdict.signer_id.0,
                    via_dev: exe_verdict.via_dev,
                    verdict: if exe_verdict.via_dev {
                        InstallVerdict::VerifiedDev
                    } else {
                        InstallVerdict::Verified
                    },
                });
            } else if f.kind == FileKind::SharedLib && archive.meta.kind != PackageKind::Datatype {
                let soname = extract_soname(&f.rel_path, &f.data)?;
                provided_libs.push(ProvidedLib {
                    soname,
                    rel_path: f.rel_path.clone(),
                    sha256: f.sha256,
                });
            }
        }

        Ok(InspectReport {
            store_id,
            name: archive.meta.name,
            version: archive.meta.version,
            kind: archive.meta.kind,
            description: archive.meta.description,
            package_digest: digest,
            signer_key_id: verdict.signer_id,
            chain_ids: verdict.chain_ids,
            via_dev: verdict.via_dev,
            verified_epoch: verdict.epoch,
            executables,
            provided_libs,
            missing_pins,
            desktop,
        })
    }

    pub fn install(
        &mut self,
        archive_bytes: &[u8],
        opts: &InstallOptions,
    ) -> Result<InstallReceipt, StoreError> {
        let report = self.execute_txn(
            &[TxnAction::Install(archive_bytes.to_vec())],
            &TxnOptions {
                install: opts.clone(),
                dry_run: false,
            },
        )?;
        report
            .installed
            .into_iter()
            .next()
            .ok_or_else(|| StoreError::CorruptState(String::from("missing install receipt")))
    }

    /// Executes an atomic multi-package transaction (`rpm -Uvh a.npk lib.npk` / `--test`).
    pub fn execute_txn(
        &mut self,
        actions: &[TxnAction],
        opts: &TxnOptions,
    ) -> Result<TxnReport, StoreError> {
        let mut installs = Vec::new();
        let mut removes = Vec::new();
        for action in actions {
            match action {
                TxnAction::Install(bytes) => {
                    let archive = PackageArchive::decode(bytes)?;
                    installs.push(archive);
                }
                TxnAction::Remove(name) => removes.push(name.clone()),
            }
        }

        for name in &removes {
            if !self.state.active_apps.contains_key(name)
                && !self.state.active_datatypes.contains_key(name)
                && !self.state.active_themes.contains_key(name)
            {
                return Err(StoreError::NotFound(format!("package '{name}'")));
            }
        }

        installs.sort_by_key(|a| match a.meta.kind {
            PackageKind::Library => 0u8,
            PackageKind::Datatype => 1,
            PackageKind::Theme => 2,
            PackageKind::Widget => 3,
            PackageKind::App => 4,
        });

        let mut pending = PendingLibIndex::new();
        let mut pending_meta_records: Vec<(String, String, [u8; 32], String)> = Vec::new();
        let mut plans: Vec<(PackageArchive, VerifiedInstallPlan)> = Vec::with_capacity(installs.len());

        for archive in installs {
            let plan = self.validate_and_plan_with_pending(
                &archive,
                &opts.install,
                &pending,
                &pending_meta_records,
            )?;
            if archive.meta.kind == PackageKind::Library {
                pending.record_archive(&plan.store_id, &archive, &plan.provided_libs);
            }
            pending_meta_records.push((
                archive.meta.name.clone(),
                archive.meta.version.clone(),
                plan.digest,
                plan.store_id.clone(),
            ));
            plans.push((archive, plan));
        }

        let planned_capabilities: Vec<(String, u64)> = plans
            .iter()
            .filter(|(a, _)| a.meta.kind.is_profile_kind())
            .map(|(a, p)| {
                let mask = p
                    .receipt
                    .executables
                    .iter()
                    .fold(0u64, |acc, e| acc | e.rights_mask);
                (a.meta.name.clone(), mask)
            })
            .collect();

        if opts.dry_run {
            return Ok(TxnReport {
                dry_run: true,
                generation: None,
                installed: plans.into_iter().map(|(_, p)| p.receipt).collect(),
                removed: removes,
                planned_capabilities,
            });
        }

        let prev_state = self.state.clone();
        let mut installed_receipts = Vec::with_capacity(plans.len());
        let mut newly_staged_stores = Vec::new();
        let mut activated_any_profile = false;

        let commit_res: Result<Option<u64>, StoreError> = (|| {
            for (archive, plan) in &plans {
                let store_path = format!("{STORE_DIR}/{}", plan.store_id);
                ensure_apps_scoped_path(&store_path)?;
                if !self.fs.exists(&store_path) {
                    let staging = format!("{STORE_DIR}/.staging-{}", plan.store_id);
                    ensure_apps_scoped_path(&staging)?;
                    if self.fs.exists(&staging) {
                        let _ = self.fs.remove_dir_all(&staging);
                    }
                    if let Err(e) = self.write_store_staging(&staging, archive, plan) {
                        let _ = self.fs.remove_dir_all(&staging);
                        return Err(e);
                    }
                    if let Err(e) = self.fs.rename(&staging, &store_path) {
                        let _ = self.fs.remove_dir_all(&staging);
                        return Err(e.into());
                    }
                    newly_staged_stores.push(plan.store_id.clone());
                }

                let receipt_bytes = plan.receipt.encode()?;
                let receipt_path = format!("{RECEIPTS_DIR}/{}.receipt", plan.store_id);
                self.write_atomic(&receipt_path, &receipt_bytes)?;
                let pkg_meta_path = format!("{store_path}/pkg.meta");
                // The fork is a convenience copy: a receipt too long for one
                // stays in the receipts directory only.
                if self.fs.exists(&pkg_meta_path)
                    && npkg_format::fork_fits(RECEIPT_FORK, receipt_bytes.len())
                {
                    self.fs.xset(&pkg_meta_path, RECEIPT_FORK, &receipt_bytes)?;
                    self.fs.fsync(&pkg_meta_path)?;
                }

                self.state.store.insert(
                    plan.store_id.clone(),
                    StoreRecord {
                        store_id: plan.store_id.clone(),
                        name: archive.meta.name.clone(),
                        version: archive.meta.version.clone(),
                        kind: archive.meta.kind,
                        description: archive.meta.description.clone(),
                        package_digest: plan.digest,
                        deps: plan.resolved_deps.clone(),
                        provided_libs: plan.provided_libs.clone(),
                        executables: plan.executables.clone(),
                        pinned_closure: plan.pinned_closure.clone(),
                        file_hashes: plan.file_hashes.clone(),
                        file_forks: plan.file_forks.clone(),
                        desktop: plan.desktop.clone(),
                        datatype_plugins: plan.datatype_plugins.clone(),
                        theme_name: plan.theme_name.clone(),
                    },
                );
                installed_receipts.push(plan.receipt.clone());
            }

            let generation = self.state.next_generation;
            for (archive, plan) in &plans {
                match archive.meta.kind {
                    PackageKind::App | PackageKind::Widget => {
                        let active = ActiveApp {
                            app_name: archive.meta.name.clone(),
                            store_id: plan.store_id.clone(),
                            version: archive.meta.version.clone(),
                            generation,
                            lib_closure: plan.pinned_closure.clone(),
                            executables: plan.executables.clone(),
                        };
                        self.materialize_app_profile(&active, opts.install.write_compat_mf)?;
                        self.state.active_apps.insert(archive.meta.name.clone(), active);
                        activated_any_profile = true;
                    }
                    PackageKind::Datatype => {
                        self.materialize_datatype(&plan.store_id, &plan.datatype_plugins)?;
                        self.state
                            .active_datatypes
                            .insert(archive.meta.name.clone(), plan.store_id.clone());
                        activated_any_profile = true;
                    }
                    PackageKind::Theme => {
                        let tname = plan.theme_name.as_deref().unwrap_or(&archive.meta.name);
                        self.materialize_theme(&plan.store_id, tname)?;
                        self.state
                            .active_themes
                            .insert(String::from(tname), plan.store_id.clone());
                        activated_any_profile = true;
                    }
                    PackageKind::Library => {}
                }
            }

            for name in &removes {
                self.deactivate_by_name(name)?;
                activated_any_profile = true;
            }

            if activated_any_profile {
                let note = build_txn_note(&plans, &removes);
                let g = self.commit_generation(opts.install.now_ns.unwrap_or(0), &note)?;
                Ok(Some(g))
            } else {
                self.persist_state()?;
                Ok(None)
            }
        })();

        match commit_res {
            Ok(generation) => Ok(TxnReport {
                dry_run: false,
                generation,
                installed: installed_receipts,
                removed: removes,
                planned_capabilities,
            }),
            Err(e) => {
                self.state = prev_state;
                for sid in newly_staged_stores {
                    let _ = self.fs.remove_dir_all(&format!("{STORE_DIR}/{sid}"));
                    let _ = self.fs.remove_file(&format!("{RECEIPTS_DIR}/{sid}.receipt"));
                }
                Err(e)
            }
        }
    }

    pub fn remove(&mut self, name: &str, now_ns: Option<u64>) -> Result<(), StoreError> {
        let _ = self.execute_txn(
            &[TxnAction::Remove(String::from(name))],
            &TxnOptions {
                install: InstallOptions {
                    now_ns,
                    ..InstallOptions::default()
                },
                dry_run: false,
            },
        )?;
        Ok(())
    }

    pub fn list_apps(&self) -> Vec<&ActiveApp> {
        self.state.active_apps.values().collect()
    }

    pub fn list_store(&self) -> Vec<&StoreRecord> {
        self.state.store.values().collect()
    }

    pub fn active_datatypes(&self) -> &BTreeMap<String, String> {
        &self.state.active_datatypes
    }

    pub fn active_themes(&self) -> &BTreeMap<String, String> {
        &self.state.active_themes
    }

    pub fn info(&self, name_or_id: &str) -> Option<&StoreRecord> {
        if let Some(rec) = self.state.store.get(name_or_id) {
            return Some(rec);
        }
        if let Some(active) = self.state.active_apps.get(name_or_id) {
            return self.state.store.get(&active.store_id);
        }
        if let Some(sid) = self.state.active_datatypes.get(name_or_id) {
            return self.state.store.get(sid);
        }
        if let Some(sid) = self.state.active_themes.get(name_or_id) {
            return self.state.store.get(sid);
        }
        self.state.store.values().find(|r| r.name == name_or_id)
    }

    pub fn receipt(&self, name_or_id: &str) -> Result<InstallReceipt, StoreError> {
        let store_id = self
            .info(name_or_id)
            .map(|r| r.store_id.clone())
            .ok_or_else(|| StoreError::NotFound(String::from(name_or_id)))?;
        let path = format!("{RECEIPTS_DIR}/{store_id}.receipt");
        let bytes = self.fs.read_file(&path)?;
        Ok(InstallReceipt::decode(&bytes)?)
    }

    // -----------------------------------------------------------------------
    // RPM-style queries
    // -----------------------------------------------------------------------

    pub fn query_files(&self, name_or_id: &str) -> Result<Vec<FileEntryInfo>, StoreError> {
        let rec = self
            .info(name_or_id)
            .ok_or_else(|| StoreError::NotFound(String::from(name_or_id)))?;
        let mut out = Vec::with_capacity(rec.file_hashes.len());
        for (rel, hash) in &rec.file_hashes {
            let active_path = match rec.kind {
                PackageKind::App | PackageKind::Widget
                    if self.state.active_apps.get(&rec.name).is_some_and(|a| a.store_id == rec.store_id) =>
                {
                    Some(format!("{APPS_ROOT}/{}/{rel}", rec.name))
                }
                PackageKind::Datatype
                    if self.state.active_datatypes.get(&rec.name).is_some_and(|s| *s == rec.store_id) =>
                {
                    rel.rsplit('/').next().map(|f| format!("{DATATYPES_DIR}/{f}"))
                }
                PackageKind::Theme => {
                    let tname = rec.theme_name.as_deref().unwrap_or(&rec.name);
                    if self.state.active_themes.get(tname).is_some_and(|s| *s == rec.store_id) {
                        Some(format!("{THEMES_DIR}/{tname}/{rel}"))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let forks = rec
                .file_forks
                .iter()
                .find(|(r, _)| r == rel)
                .map(|(_, f)| f.clone())
                .unwrap_or_default();
            out.push(FileEntryInfo {
                rel_path: rel.clone(),
                active_path,
                sha256: *hash,
                forks,
            });
        }
        Ok(out)
    }

    pub fn query_owner(&self, path: &str) -> Result<Option<OwnerInfo>, StoreError> {
        ensure_apps_scoped_path(path)?;
        if let Some(rest) = path.strip_prefix(&format!("{STORE_DIR}/"))
            && let Some(sid) = rest.split('/').next()
            && let Some(rec) = self.state.store.get(sid)
        {
            return Ok(Some(OwnerInfo {
                store_id: rec.store_id.clone(),
                name: rec.name.clone(),
                version: rec.version.clone(),
                kind: rec.kind,
                matched_path: String::from(path),
            }));
        }
        if let Some(file) = path.strip_prefix(&format!("{DATATYPES_DIR}/")) {
            for sid in self.state.active_datatypes.values() {
                if let Some(rec) = self.state.store.get(sid)
                    && rec.datatype_plugins.iter().any(|p| p == file)
                {
                    return Ok(Some(OwnerInfo {
                        store_id: rec.store_id.clone(),
                        name: rec.name.clone(),
                        version: rec.version.clone(),
                        kind: rec.kind,
                        matched_path: String::from(path),
                    }));
                }
            }
            return Ok(None);
        }
        if let Some(rest) = path.strip_prefix(&format!("{THEMES_DIR}/"))
            && let Some((tname, rel)) = rest.split_once('/')
            && let Some(sid) = self.state.active_themes.get(tname)
            && let Some(rec) = self.state.store.get(sid)
            && rec.file_hashes.iter().any(|(r, _)| r == rel)
        {
            return Ok(Some(OwnerInfo {
                store_id: rec.store_id.clone(),
                name: rec.name.clone(),
                version: rec.version.clone(),
                kind: rec.kind,
                matched_path: String::from(path),
            }));
        }
        if let Some(rest) = path.strip_prefix(&format!("{APPS_ROOT}/"))
            && let Some((app_name, rel)) = rest.split_once('/')
            && let Some(active) = self.state.active_apps.get(app_name)
            && let Some(rec) = self.state.store.get(&active.store_id)
        {
            if rec.file_hashes.iter().any(|(r, _)| r == rel) {
                return Ok(Some(OwnerInfo {
                    store_id: rec.store_id.clone(),
                    name: rec.name.clone(),
                    version: rec.version.clone(),
                    kind: rec.kind,
                    matched_path: String::from(path),
                }));
            }
            if let Some(soname) = rel.strip_prefix("lib/")
                && let Some((_, lib_sid, _)) = active.lib_closure.iter().find(|(s, _, _)| s == soname)
                && let Some(lib_rec) = self.state.store.get(lib_sid)
            {
                return Ok(Some(OwnerInfo {
                    store_id: lib_rec.store_id.clone(),
                    name: lib_rec.name.clone(),
                    version: lib_rec.version.clone(),
                    kind: lib_rec.kind,
                    matched_path: String::from(path),
                }));
            }
        }
        Ok(None)
    }

    pub fn query_provides(&self, capability: &str) -> Vec<ProvidesMatch> {
        let mut out = Vec::new();
        for rec in self.state.store.values() {
            let active = self.is_record_active(rec);
            let mut push = |cap: String| {
                out.push(ProvidesMatch {
                    store_id: rec.store_id.clone(),
                    name: rec.name.clone(),
                    version: rec.version.clone(),
                    kind: rec.kind,
                    capability: cap,
                    active,
                });
            };
            if rec.name == capability || rec.store_id == capability {
                push(format!("{}:{}", rec.kind.as_str(), rec.name));
            }
            for lib in &rec.provided_libs {
                if lib.soname == capability {
                    push(format!("lib:{}", lib.soname));
                }
            }
            if let Some(d) = &rec.desktop {
                if let Some(mime) = capability.strip_prefix("mime:") {
                    if d.accepts.iter().any(|m| m == mime) {
                        push(format!("mime:{mime}"));
                    }
                } else if d.accepts.iter().any(|m| m == capability) {
                    push(format!("mime:{capability}"));
                }
                if let Some(slot) = capability.strip_prefix("slot:")
                    && d.slots.iter().any(|s| s == slot)
                {
                    push(format!("slot:{slot}"));
                }
            }
            if let Some(dt) = capability.strip_prefix("datatype:")
                && rec.kind == PackageKind::Datatype
                && rec.name == dt
            {
                push(format!("datatype:{dt}"));
            }
            if let Some(th) = capability.strip_prefix("theme:")
                && rec.kind == PackageKind::Theme
                && rec.theme_name.as_deref() == Some(th)
            {
                push(format!("theme:{th}"));
            }
        }
        out
    }

    pub fn query_requires(&self, name_or_id: &str) -> Result<Vec<RequiresEntry>, StoreError> {
        let rec = self
            .info(name_or_id)
            .ok_or_else(|| StoreError::NotFound(String::from(name_or_id)))?;
        let mut out = Vec::new();
        for (soname, sid, hash) in &rec.pinned_closure {
            out.push(RequiresEntry {
                soname_or_dep: soname.clone(),
                pin: Some(*hash),
                resolved_store_id: sid.clone(),
            });
        }
        for dep in &rec.deps {
            if !out.iter().any(|r| r.resolved_store_id == *dep) {
                out.push(RequiresEntry {
                    soname_or_dep: dep.clone(),
                    pin: None,
                    resolved_store_id: dep.clone(),
                });
            }
        }
        Ok(out)
    }

    pub fn query_whatrequires(&self, target: &str) -> Vec<String> {
        let mut out = Vec::new();
        for app in self.state.active_apps.values() {
            let matches_closure = app.lib_closure.iter().any(|(soname, sid, _)| {
                soname == target
                    || sid == target
                    || self.state.store.get(sid).is_some_and(|r| r.name == target)
            });
            let matches_dep = self
                .state
                .store
                .get(&app.store_id)
                .is_some_and(|r| r.deps.iter().any(|d| d == target));
            if matches_closure || matches_dep {
                out.push(app.app_name.clone());
            }
        }
        out
    }

    pub fn generations(&self) -> Result<Vec<GenerationSnapshot>, StoreError> {
        let entries = self.fs.list_dir(GENERATIONS_DIR)?;
        let mut snaps = Vec::new();
        for entry in entries {
            if let Some(rest) = entry.strip_prefix("gen-")
                && rest.ends_with(".snapshot")
            {
                let path = format!("{GENERATIONS_DIR}/{entry}");
                let bytes = self.fs.read_file(&path)?;
                snaps.push(GenerationSnapshot::decode(&bytes)?);
            }
        }
        snaps.sort_by_key(|s| s.generation);
        Ok(snaps)
    }

    pub fn rollback(&mut self, target_gen: u64, now_ns: Option<u64>) -> Result<u64, StoreError> {
        let snap_path = format!("{GENERATIONS_DIR}/gen-{target_gen}.snapshot");
        if !self.fs.exists(&snap_path) {
            return Err(StoreError::GenerationNotFound(target_gen));
        }
        let snap = GenerationSnapshot::decode(&self.fs.read_file(&snap_path)?)?;

        for sid in snap
            .active_apps
            .values()
            .chain(snap.active_datatypes.values())
            .chain(snap.active_themes.values())
        {
            if !self.state.store.contains_key(sid)
                || !self.fs.exists(&format!("{STORE_DIR}/{sid}"))
            {
                return Err(StoreError::NotFound(format!("store derivation '{sid}' was collected")));
            }
        }

        let new_gen = self.state.next_generation;
        let apps_to_rm: Vec<String> = self
            .state
            .active_apps
            .keys()
            .filter(|n| !snap.active_apps.contains_key(*n))
            .cloned()
            .collect();
        for app in apps_to_rm {
            self.deactivate_by_name(&app)?;
        }
        let dts_to_rm: Vec<String> = self
            .state
            .active_datatypes
            .keys()
            .filter(|n| !snap.active_datatypes.contains_key(*n))
            .cloned()
            .collect();
        for dt in dts_to_rm {
            self.deactivate_by_name(&dt)?;
        }
        let themes_to_rm: Vec<String> = self
            .state
            .active_themes
            .keys()
            .filter(|n| !snap.active_themes.contains_key(*n))
            .cloned()
            .collect();
        for th in themes_to_rm {
            self.deactivate_by_name(&th)?;
        }

        for (app_name, sid) in &snap.active_apps {
            let rec = self
                .state
                .store
                .get(sid)
                .ok_or_else(|| StoreError::NotFound(sid.clone()))?
                .clone();
            let active = ActiveApp {
                app_name: app_name.clone(),
                store_id: sid.clone(),
                version: rec.version,
                generation: new_gen,
                lib_closure: rec.pinned_closure,
                executables: rec.executables,
            };
            self.materialize_app_profile(&active, true)?;
            self.state.active_apps.insert(app_name.clone(), active);
        }
        for (dt_name, sid) in &snap.active_datatypes {
            let plugins = self
                .state
                .store
                .get(sid)
                .ok_or_else(|| StoreError::NotFound(sid.clone()))?
                .datatype_plugins
                .clone();
            self.materialize_datatype(sid, &plugins)?;
            self.state.active_datatypes.insert(dt_name.clone(), sid.clone());
        }
        for (th_name, sid) in &snap.active_themes {
            self.materialize_theme(sid, th_name)?;
            self.state.active_themes.insert(th_name.clone(), sid.clone());
        }

        let note = format!("rollback to gen-{target_gen}");
        self.commit_generation(now_ns.unwrap_or(0), &note)
    }

    pub fn gc(&mut self, keep_generations: usize) -> Result<GcReport, StoreError> {
        let mut reachable = BTreeSet::new();
        let mut work = Vec::new();

        for app in self.state.active_apps.values() {
            if reachable.insert(app.store_id.clone()) {
                work.push(app.store_id.clone());
            }
        }
        for sid in self
            .state
            .active_datatypes
            .values()
            .chain(self.state.active_themes.values())
        {
            if reachable.insert(sid.clone()) {
                work.push(sid.clone());
            }
        }

        let gens = self.generations()?;
        let start = gens.len().saturating_sub(keep_generations);
        for snap in &gens[start..] {
            for sid in snap
                .active_apps
                .values()
                .chain(snap.active_datatypes.values())
                .chain(snap.active_themes.values())
            {
                if reachable.insert(sid.clone()) {
                    work.push(sid.clone());
                }
            }
        }

        for snap in &gens[..start] {
            let p = format!("{GENERATIONS_DIR}/gen-{}.snapshot", snap.generation);
            if self.fs.exists(&p) {
                let _ = self.fs.remove_file(&p);
            }
        }

        while let Some(sid) = work.pop() {
            if let Some(rec) = self.state.store.get(&sid) {
                for dep in &rec.deps {
                    if reachable.insert(dep.clone()) {
                        work.push(dep.clone());
                    }
                }
                for (_, lib_sid, _) in &rec.pinned_closure {
                    if reachable.insert(lib_sid.clone()) {
                        work.push(lib_sid.clone());
                    }
                }
            }
        }

        let all_ids: Vec<String> = self.state.store.keys().cloned().collect();
        let mut removed = Vec::new();
        for sid in all_ids {
            if !reachable.contains(&sid) {
                let dir = format!("{STORE_DIR}/{sid}");
                ensure_apps_scoped_path(&dir)?;
                if self.fs.exists(&dir) {
                    self.fs.remove_dir_all(&dir)?;
                }
                let rcpt = format!("{RECEIPTS_DIR}/{sid}.receipt");
                if self.fs.exists(&rcpt) {
                    let _ = self.fs.remove_file(&rcpt);
                }
                self.state.store.remove(&sid);
                removed.push(sid);
            }
        }

        self.persist_state()?;
        Ok(GcReport {
            removed_store_ids: removed,
            kept_store_ids: self.state.store.len(),
        })
    }

    pub fn verify(&self, app_filter: Option<&str>) -> Result<VerifyReport, StoreError> {
        let mut checked_files = 0usize;
        let mut failures = Vec::new();

        for rec in self.state.store.values() {
            if let Some(filter) = app_filter
                && rec.name != filter
                && rec.store_id != filter
                && !self.state.active_apps.get(filter).is_some_and(|a| a.store_id == rec.store_id)
            {
                continue;
            }
            for (rel, expected_hash) in &rec.file_hashes {
                let path = format!("{STORE_DIR}/{}/files/{rel}", rec.store_id);
                checked_files += 1;
                match self.fs.read_file(&path) {
                    Ok(bytes) => {
                        if sha256(&bytes) != *expected_hash {
                            failures.push(format!("hash mismatch: {path}"));
                        }
                    }
                    Err(e) => failures.push(format!("missing {path}: {e}")),
                }
            }
        }

        for app in self.state.active_apps.values() {
            if let Some(filter) = app_filter
                && app.app_name != filter
            {
                continue;
            }
            let Some(rec) = self.state.store.get(&app.store_id) else {
                failures.push(format!("active app '{}' references missing store id '{}'", app.app_name, app.store_id));
                continue;
            };
            for (rel, expected_hash) in &rec.file_hashes {
                let path = format!("{APPS_ROOT}/{}/{rel}", app.app_name);
                checked_files += 1;
                match self.fs.read_file(&path) {
                    Ok(bytes) => {
                        if sha256(&bytes) != *expected_hash {
                            failures.push(format!("profile hash mismatch: {path}"));
                        }
                    }
                    Err(e) => failures.push(format!("profile missing {path}: {e}")),
                }
            }
            for exe in &app.executables {
                let path = format!("{APPS_ROOT}/{}/{exe}", app.app_name);
                if let Err(e) = self.fs.xget(&path, MANIFEST_FORK) {
                    failures.push(format!("missing {MANIFEST_FORK} fork on {path}: {e}"));
                }
            }
            for (soname, _lib_sid, expected_hash) in &app.lib_closure {
                let path = format!("{APPS_ROOT}/{}/lib/{soname}", app.app_name);
                checked_files += 1;
                match self.fs.read_file(&path) {
                    Ok(bytes) => {
                        if sha256(&bytes) != *expected_hash {
                            failures.push(format!("isolated lib pin mismatch: {path}"));
                        }
                    }
                    Err(e) => failures.push(format!("isolated lib missing {path}: {e}")),
                }
            }
        }

        if app_filter.is_none() {
            for (dt_name, sid) in &self.state.active_datatypes {
                if let Some(rec) = self.state.store.get(sid) {
                    for plugin in &rec.datatype_plugins {
                        let path = format!("{DATATYPES_DIR}/{plugin}");
                        checked_files += 1;
                        let expected = rec
                            .file_hashes
                            .iter()
                            .find(|(r, _)| r.rsplit('/').next() == Some(plugin.as_str()))
                            .map(|(_, h)| *h);
                        match (self.fs.read_file(&path), expected) {
                            (Ok(bytes), Some(exp)) if sha256(&bytes) == exp => {}
                            (Ok(_), Some(_)) => failures.push(format!("datatype hash mismatch: {path} ({dt_name})")),
                            _ => failures.push(format!("datatype missing: {path} ({dt_name})")),
                        }
                    }
                }
            }
            for (th_name, sid) in &self.state.active_themes {
                if let Some(rec) = self.state.store.get(sid) {
                    for (rel, exp) in &rec.file_hashes {
                        let path = format!("{THEMES_DIR}/{th_name}/{rel}");
                        checked_files += 1;
                        match self.fs.read_file(&path) {
                            Ok(bytes) if sha256(&bytes) == *exp => {}
                            Ok(_) => failures.push(format!("theme hash mismatch: {path}")),
                            Err(e) => failures.push(format!("theme missing {path}: {e}")),
                        }
                    }
                }
            }
        }

        Ok(VerifyReport { checked_files, failures })
    }

    pub fn audit(&self, now_ns: Option<u64>) -> Result<AuditReport, StoreError> {
        let (live_epoch, dev_mode) = self.trust.epoch_and_devmode()?;
        let mut entries = Vec::new();

        for rec in self.state.store.values() {
            let rcpt_path = format!("{RECEIPTS_DIR}/{}.receipt", rec.store_id);
            let rcpt_bytes = match self.fs.read_file(&rcpt_path) {
                Ok(b) => b,
                Err(e) => {
                    entries.push(AuditEntry {
                        store_id: rec.store_id.clone(),
                        name: rec.name.clone(),
                        version: rec.version.clone(),
                        kind: rec.kind,
                        signer_key_id: KeyId::ZERO,
                        installed_epoch: 0,
                        live_epoch,
                        via_dev: false,
                        state: AuditState::Tampered,
                        detail: format!("missing receipt: {e}"),
                    });
                    continue;
                }
            };
            let rcpt = match InstallReceipt::decode(&rcpt_bytes) {
                Ok(r) => r,
                Err(e) => {
                    entries.push(AuditEntry {
                        store_id: rec.store_id.clone(),
                        name: rec.name.clone(),
                        version: rec.version.clone(),
                        kind: rec.kind,
                        signer_key_id: KeyId::ZERO,
                        installed_epoch: 0,
                        live_epoch,
                        via_dev: false,
                        state: AuditState::Tampered,
                        detail: format!("corrupt receipt: {e}"),
                    });
                    continue;
                }
            };
            let sig_path = format!("{STORE_DIR}/{}/pkg.sig", rec.store_id);
            let sig_bytes = match self.fs.read_file(&sig_path) {
                Ok(b) => b,
                Err(e) => {
                    entries.push(AuditEntry {
                        store_id: rec.store_id.clone(),
                        name: rec.name.clone(),
                        version: rec.version.clone(),
                        kind: rec.kind,
                        signer_key_id: KeyId(rcpt.signer_key_id),
                        installed_epoch: rcpt.verified_epoch,
                        live_epoch,
                        via_dev: rcpt.via_dev,
                        state: AuditState::Tampered,
                        detail: format!("missing pkg.sig: {e}"),
                    });
                    continue;
                }
            };
            let sig = match npkg_format::archive::PackageSignature::decode_exact(&sig_bytes) {
                Ok(s) => s,
                Err(e) => {
                    entries.push(AuditEntry {
                        store_id: rec.store_id.clone(),
                        name: rec.name.clone(),
                        version: rec.version.clone(),
                        kind: rec.kind,
                        signer_key_id: KeyId(rcpt.signer_key_id),
                        installed_epoch: rcpt.verified_epoch,
                        live_epoch,
                        via_dev: rcpt.via_dev,
                        state: AuditState::Tampered,
                        detail: format!("corrupt pkg.sig: {e}"),
                    });
                    continue;
                }
            };

            let chain_revoked = rcpt
                .cert_chain_ids
                .iter()
                .any(|id| self.trust.is_revoked(KeyId(*id)));
            if chain_revoked {
                entries.push(AuditEntry {
                    store_id: rec.store_id.clone(),
                    name: rec.name.clone(),
                    version: rec.version.clone(),
                    kind: rec.kind,
                    signer_key_id: KeyId(rcpt.signer_key_id),
                    installed_epoch: rcpt.verified_epoch,
                    live_epoch,
                    via_dev: rcpt.via_dev,
                    state: AuditState::Revoked,
                    detail: String::from("a key in the receipt certificate chain is revoked"),
                });
                continue;
            }

            let recheck = self.trust.verify_package_sig(&rec.package_digest, &sig, now_ns);
            let (state, detail) = match recheck {
                Ok(v) if v.via_dev => (AuditState::DevSigned, String::from("verified via DEV anchor")),
                Ok(_) if rcpt.verified_epoch != live_epoch => (
                    AuditState::EpochDrift,
                    format!("installed at epoch {}, live epoch {}", rcpt.verified_epoch, live_epoch),
                ),
                Ok(_) => (AuditState::Ok, String::from("valid")),
                Err(TrustError::Revoked) => (AuditState::Revoked, String::from("signer or issuer revoked")),
                Err(TrustError::Expired) => (AuditState::Expired, String::from("certificate expired")),
                Err(TrustError::NoAnchor) if rcpt.via_dev && !dev_mode => (
                    AuditState::DevSigned,
                    String::from("DEV anchor is now inactive (dev mode off)"),
                ),
                Err(e) => (AuditState::Tampered, format!("re-verification failed: {e}")),
            };

            entries.push(AuditEntry {
                store_id: rec.store_id.clone(),
                name: rec.name.clone(),
                version: rec.version.clone(),
                kind: rec.kind,
                signer_key_id: KeyId(rcpt.signer_key_id),
                installed_epoch: rcpt.verified_epoch,
                live_epoch,
                via_dev: rcpt.via_dev,
                state,
                detail,
            });
        }

        Ok(AuditReport { live_epoch, dev_mode, entries })
    }

    pub fn prepare_launch(
        &self,
        app_name: &str,
        exe_name: Option<&str>,
        args: Vec<String>,
        env: Vec<String>,
        cwd: String,
        now_ns: Option<u64>,
    ) -> Result<LaunchSpec, StoreError> {
        let active = self
            .state
            .active_apps
            .get(app_name)
            .ok_or_else(|| StoreError::NotFound(format!("app '{app_name}'")))?;
        let rcpt = self.receipt(&active.store_id)?;
        if rcpt
            .cert_chain_ids
            .iter()
            .any(|id| self.trust.is_revoked(KeyId(*id)))
        {
            return Err(StoreError::Revoked(active.store_id.clone()));
        }
        let sig_bytes = self
            .fs
            .read_file(&format!("{STORE_DIR}/{}/pkg.sig", active.store_id))?;
        let sig = npkg_format::archive::PackageSignature::decode_exact(&sig_bytes)?;
        let rec = self
            .state
            .store
            .get(&active.store_id)
            .ok_or_else(|| StoreError::NotFound(active.store_id.clone()))?;
        self.trust
            .verify_package_sig(&rec.package_digest, &sig, now_ns)?;

        let exe_rel = match exe_name {
            Some(wanted) => active
                .executables
                .iter()
                .find(|e| *e == wanted || e.rsplit('/').next() == Some(wanted))
                .ok_or_else(|| StoreError::NotFound(format!("executable '{wanted}' in '{app_name}'")))?,
            None => active
                .executables
                .first()
                .ok_or_else(|| StoreError::NotFound(format!("no executable in '{app_name}'")))?,
        };
        let bin_path = format!("{APPS_ROOT}/{app_name}/{exe_rel}");
        if !self.fs.exists(&bin_path) {
            return Err(StoreError::NotFound(bin_path));
        }
        let lib_dir = format!("{APPS_ROOT}/{app_name}/lib");
        Ok(LaunchSpec {
            app_name: app_name.into(),
            store_id: active.store_id.clone(),
            bin_path,
            lib_dir,
            has_pinned_libs: !active.lib_closure.is_empty(),
            args,
            env,
            cwd,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run<L: PkgLauncher>(
        &self,
        launcher: &mut L,
        app_name: &str,
        exe_name: Option<&str>,
        args: Vec<String>,
        env: Vec<String>,
        cwd: String,
        now_ns: Option<u64>,
    ) -> Result<i32, StoreError> {
        let spec = self.prepare_launch(app_name, exe_name, args, env, cwd, now_ns)?;
        launcher.launch(&spec)
    }

    fn is_record_active(&self, rec: &StoreRecord) -> bool {
        match rec.kind {
            PackageKind::App | PackageKind::Widget => self
                .state
                .active_apps
                .get(&rec.name)
                .is_some_and(|a| a.store_id == rec.store_id),
            PackageKind::Datatype => self
                .state
                .active_datatypes
                .get(&rec.name)
                .is_some_and(|s| *s == rec.store_id),
            PackageKind::Theme => {
                let tname = rec.theme_name.as_deref().unwrap_or(&rec.name);
                self.state
                    .active_themes
                    .get(tname)
                    .is_some_and(|s| *s == rec.store_id)
            }
            PackageKind::Library => self
                .state
                .active_apps
                .values()
                .any(|a| a.lib_closure.iter().any(|(_, sid, _)| *sid == rec.store_id)),
        }
    }

    fn validate_and_plan_with_pending(
        &self,
        archive: &PackageArchive,
        opts: &InstallOptions,
        pending: &PendingLibIndex,
        pending_meta: &[(String, String, [u8; 32], String)],
    ) -> Result<VerifiedInstallPlan, StoreError> {
        let digest = archive.compute_digest()?;
        let store_id = archive.store_id()?;
        let pkg_verdict = self
            .trust
            .verify_package_sig(&digest, &archive.signature, opts.now_ns)?;
        if pkg_verdict.via_dev && !opts.allow_dev_signed {
            return Err(StoreError::DevModeRequired);
        }

        let mut exe_audits = Vec::new();
        let mut provided_libs = Vec::new();
        let mut executables = Vec::new();
        let mut file_hashes = Vec::new();
        let mut file_forks = Vec::new();
        let mut desktop: Option<DesktopRecord> = None;
        let mut datatype_plugins = Vec::new();
        let mut resolved_deps = BTreeSet::new();
        let mut closure_map: BTreeMap<String, (String, [u8; 32])> = BTreeMap::new();
        let mut declared_pins: BTreeMap<String, [u8; 32]> = BTreeMap::new();

        for f in &archive.files {
            file_hashes.push((f.rel_path.clone(), f.sha256));
            let mut fork_names: Vec<String> = f.extra_forks.iter().map(|(k, _)| k.clone()).collect();
            if f.manifest_sidecar.is_some() {
                fork_names.insert(0, String::from(MANIFEST_FORK));
            }
            if !fork_names.is_empty() {
                file_forks.push((f.rel_path.clone(), fork_names));
            }

            match f.kind {
                FileKind::Executable => {
                    let sc = f
                        .manifest_sidecar
                        .as_deref()
                        .ok_or(npkg_format::FormatError::BadManifest("executable missing sidecar"))?;
                    let (mf_text, mf_sig) = split_sidecar(sc)?;
                    let mf = parse_manifest(mf_text)?;
                    let exe_verdict = self.trust.verify_app_sidecar(
                        &f.data,
                        mf_text,
                        &mf_sig,
                        &archive.signature.certs,
                        opts.now_ns,
                    )?;
                    if exe_verdict.via_dev && !opts.allow_dev_signed {
                        return Err(StoreError::DevModeRequired);
                    }
                    let app_prefix = format!("{APPS_ROOT}/{}/", archive.meta.name);
                    for dir in &mf.plugin_dirs {
                        ensure_apps_scoped_path(dir)?;
                        if !dir.starts_with(&app_prefix) && dir != DATATYPES_DIR {
                            return Err(StoreError::ForbiddenPath(dir.clone()));
                        }
                    }
                    if is_elf(&f.data) {
                        let elf = inspect_elf64(&f.data)?;
                        for need in &elf.needed {
                            if !mf.libs.iter().any(|p| p.name == *need) {
                                return Err(StoreError::UndeclaredNeeded {
                                    exe_or_lib: f.rel_path.clone(),
                                    needed: need.clone(),
                                });
                            }
                        }
                    }
                    for pin in &mf.libs {
                        self.record_declared_pin(
                            &archive.meta.name,
                            pin,
                            pending,
                            &mut declared_pins,
                            &mut closure_map,
                            &mut resolved_deps,
                        )?;
                    }
                    if desktop.is_none() {
                        desktop = extract_desktop_meta(f, archive.meta.kind == PackageKind::Widget);
                    }
                    executables.push(f.rel_path.clone());
                    exe_audits.push(ExeSignatureAudit {
                        rel_path: f.rel_path.clone(),
                        image_sha256: sha256(&f.data),
                        manifest_sha256: sha256(mf_text),
                        manifest_sig: mf_sig,
                        rights_mask: mf.rights,
                        fs_handles: mf.fs_handles,
                        posix_root: mf.posix_root,
                        lib_pins: mf.libs.iter().map(|p| (p.name.clone(), p.pin)).collect(),
                        plugin_dirs: mf.plugin_dirs.clone(),
                        signer_key_id: exe_verdict.signer_id.0,
                        via_dev: exe_verdict.via_dev,
                        verdict: if exe_verdict.via_dev {
                            InstallVerdict::VerifiedDev
                        } else {
                            InstallVerdict::Verified
                        },
                    });
                }
                FileKind::SharedLib => {
                    if archive.meta.kind == PackageKind::Datatype {
                        let fname = f
                            .rel_path
                            .rsplit('/')
                            .next()
                            .ok_or(StoreError::Fs(FsError::InvalidPath))?;
                        datatype_plugins.push(String::from(fname));
                    } else {
                        let soname = extract_soname(&f.rel_path, &f.data)?;
                        provided_libs.push(ProvidedLib {
                            soname,
                            rel_path: f.rel_path.clone(),
                            sha256: f.sha256,
                        });
                    }
                }
                FileKind::Plugin => {
                    if archive.meta.kind == PackageKind::Datatype {
                        let fname = f
                            .rel_path
                            .rsplit('/')
                            .next()
                            .ok_or(StoreError::Fs(FsError::InvalidPath))?;
                        datatype_plugins.push(String::from(fname));
                    }
                }
                FileKind::Asset => {}
            }
        }

        for dep in &archive.meta.deps {
            let found = if let Some(expected_hash) = dep.expected_store_hash {
                self.state
                    .store
                    .values()
                    .find(|r| r.name == dep.name && r.version == dep.version && r.package_digest == expected_hash)
                    .map(|r| r.store_id.clone())
                    .or_else(|| {
                        pending_meta
                            .iter()
                            .find(|(n, v, h, _)| *n == dep.name && *v == dep.version && *h == expected_hash)
                            .map(|(_, _, _, sid)| sid.clone())
                    })
            } else {
                self.state
                    .store
                    .values()
                    .find(|r| r.name == dep.name && r.version == dep.version)
                    .map(|r| r.store_id.clone())
                    .or_else(|| {
                        pending_meta
                            .iter()
                            .find(|(n, v, _, _)| *n == dep.name && *v == dep.version)
                            .map(|(_, _, _, sid)| sid.clone())
                    })
            };
            let Some(dep_sid) = found else {
                return Err(StoreError::MissingDependency(format!("{}-{}", dep.name, dep.version)));
            };
            resolved_deps.insert(dep_sid);
        }

        let mut checked_libs = BTreeSet::new();
        let mut queue: Vec<(String, String, [u8; 32])> = closure_map
            .iter()
            .map(|(s, (sid, h))| (s.clone(), sid.clone(), *h))
            .collect();
        while let Some((soname, lib_sid, hash)) = queue.pop() {
            if !checked_libs.insert(lib_sid.clone()) {
                continue;
            }
            let needed = if let Some((_, _, pend_needed)) = pending.libs.get(&(soname.clone(), hash)) {
                pend_needed.clone()
            } else if let Some(rec) = self.state.store.get(&lib_sid) {
                let mut acc = Vec::new();
                for prov in &rec.provided_libs {
                    if prov.soname != soname {
                        continue;
                    }
                    let lib_path = format!("{STORE_DIR}/{lib_sid}/files/{}", prov.rel_path);
                    let lib_bytes = self.fs.read_file(&lib_path)?;
                    if is_elf(&lib_bytes) {
                        acc.extend(inspect_elf64(&lib_bytes)?.needed);
                    }
                }
                acc
            } else {
                Vec::new()
            };

            for need in needed {
                let Some(expected_pin) = declared_pins.get(&need).copied() else {
                    return Err(StoreError::UndeclaredNeeded {
                        exe_or_lib: format!("{lib_sid}:{soname}"),
                        needed: need,
                    });
                };
                if !closure_map.contains_key(&need) {
                    let pin = LibPin {
                        name: need.clone(),
                        pin: expected_pin,
                    };
                    self.record_declared_pin(
                        &archive.meta.name,
                        &pin,
                        pending,
                        &mut declared_pins,
                        &mut closure_map,
                        &mut resolved_deps,
                    )?;
                    if let Some((new_sid, new_h)) = closure_map.get(&need) {
                        queue.push((need, new_sid.clone(), *new_h));
                    }
                }
            }
        }

        let pinned_closure: Vec<(String, String, [u8; 32])> = closure_map
            .into_iter()
            .map(|(soname, (sid, hash))| (soname, sid, hash))
            .collect();

        let mut chain_ids: Vec<[u8; 32]> = pkg_verdict.chain_ids.iter().map(|k| k.0).collect();
        if chain_ids.is_empty() && !archive.signature.certs.is_empty() {
            for raw in &archive.signature.certs {
                if let Ok(c) = Cert::from_bytes(raw) {
                    chain_ids.push(c.subject_id.0);
                }
            }
        }

        let theme_name = (archive.meta.kind == PackageKind::Theme)
            .then(|| archive.meta.name.clone());

        let mut receipt = InstallReceipt {
            store_id: store_id.clone(),
            name: archive.meta.name.clone(),
            version: archive.meta.version.clone(),
            kind: archive.meta.kind,
            package_digest: digest,
            installed_at_ns: opts.now_ns.unwrap_or(0),
            installed_by: opts.installed_by.clone(),
            sig_alg: archive.signature.alg,
            signer_key_id: pkg_verdict.signer_id.0,
            short_key_id: pkg_verdict.signer_id.short_id(),
            cert_chain_ids: chain_ids,
            signature: archive.signature.sig,
            purpose_mask: pkg_verdict.allowed_purposes,
            via_dev: pkg_verdict.via_dev,
            verified_epoch: pkg_verdict.epoch,
            verdict: if pkg_verdict.via_dev {
                InstallVerdict::VerifiedDev
            } else {
                InstallVerdict::Verified
            },
            executables: exe_audits,
            audit_signer_pubkey: None,
            audit_signature: None,
        };
        if let Some(seed) = opts.audit_sign_seed {
            receipt_countersign(&mut receipt, &seed)?;
        }

        Ok(VerifiedInstallPlan {
            store_id,
            digest,
            receipt,
            provided_libs,
            resolved_deps: resolved_deps.into_iter().collect(),
            pinned_closure,
            executables,
            file_hashes,
            file_forks,
            desktop,
            datatype_plugins,
            theme_name,
        })
    }

    fn record_declared_pin(
        &self,
        app_name: &str,
        pin: &LibPin,
        pending: &PendingLibIndex,
        declared_pins: &mut BTreeMap<String, [u8; 32]>,
        closure_map: &mut BTreeMap<String, (String, [u8; 32])>,
        resolved_deps: &mut BTreeSet<String>,
    ) -> Result<(), StoreError> {
        if let Some(prev) = declared_pins.get(&pin.name)
            && *prev != pin.pin
        {
            return Err(StoreError::PinMismatch {
                path: format!("{app_name}: conflicting pins for '{}'", pin.name),
            });
        }
        declared_pins.insert(pin.name.clone(), pin.pin);

        let found = self
            .find_store_lib(&pin.name, &pin.pin)
            .or_else(|| {
                pending
                    .libs
                    .get(&(pin.name.clone(), pin.pin))
                    .map(|(sid, rel, _)| (sid.clone(), rel.clone()))
            });
        let Some((lib_sid, _rel)) = found else {
            return Err(StoreError::MissingLibraryPin {
                app: String::from(app_name),
                soname: pin.name.clone(),
                expected_hex: hex_encode(&pin.pin),
            });
        };
        resolved_deps.insert(lib_sid.clone());
        closure_map.insert(pin.name.clone(), (lib_sid, pin.pin));
        Ok(())
    }

    fn find_store_lib(&self, soname: &str, expected_sha256: &[u8; 32]) -> Option<(String, String)> {
        for rec in self.state.store.values() {
            for lib in &rec.provided_libs {
                if lib.soname == soname && lib.sha256 == *expected_sha256 {
                    return Some((rec.store_id.clone(), lib.rel_path.clone()));
                }
            }
        }
        None
    }

    fn write_store_staging(
        &mut self,
        staging: &str,
        archive: &PackageArchive,
        _plan: &VerifiedInstallPlan,
    ) -> Result<(), StoreError> {
        self.fs.mkdir_p(&format!("{staging}/files"))?;
        let meta_bytes = archive.meta.encode_bytes()?;
        let sig_bytes = archive.signature.encode_bytes()?;
        self.fs.write_file(&format!("{staging}/pkg.meta"), &meta_bytes)?;
        self.fs.write_file(&format!("{staging}/pkg.sig"), &sig_bytes)?;

        for f in &archive.files {
            let dst = format!("{staging}/files/{}", f.rel_path);
            ensure_apps_scoped_path(&dst)?;
            if let Some(parent) = parent_dir(&dst) {
                self.fs.mkdir_p(&parent)?;
            }
            self.fs.write_file(&dst, &f.data)?;
            if let Some(sc) = &f.manifest_sidecar {
                self.fs.xset(&dst, MANIFEST_FORK, sc)?;
            }
            for (fname, fdata) in &f.extra_forks {
                self.fs.xset(&dst, fname, fdata)?;
            }
            self.fs.fsync(&dst)?;
        }
        self.fs.fsync(&format!("{staging}/pkg.meta"))?;
        self.fs.fsync(&format!("{staging}/pkg.sig"))?;
        Ok(())
    }

    fn materialize_app_profile(
        &mut self,
        active: &ActiveApp,
        write_compat_mf: bool,
    ) -> Result<(), StoreError> {
        let rec = self
            .state
            .store
            .get(&active.store_id)
            .ok_or_else(|| StoreError::NotFound(active.store_id.clone()))?
            .clone();

        let app_dir = format!("{APPS_ROOT}/{}", active.app_name);
        let staging = format!("{APPS_ROOT}/.staging-{}", active.app_name);
        let prev = format!("{APPS_ROOT}/.prev-{}", active.app_name);
        ensure_apps_scoped_path(&app_dir)?;
        ensure_apps_scoped_path(&staging)?;
        ensure_apps_scoped_path(&prev)?;

        if self.fs.exists(&staging) {
            let _ = self.fs.remove_dir_all(&staging);
        }
        if self.fs.exists(&prev) {
            let _ = self.fs.remove_dir_all(&prev);
        }

        let stage_res: Result<(), StoreError> = (|| {
            self.fs.mkdir_p(&staging)?;
            self.fs.mkdir_p(&format!("{staging}/bin"))?;
            self.fs.mkdir_p(&format!("{staging}/lib"))?;

            for (rel, expected_hash) in &rec.file_hashes {
                let src = format!("{STORE_DIR}/{}/files/{rel}", active.store_id);
                let dst = format!("{staging}/{rel}");
                if let Some(parent) = parent_dir(&dst) {
                    self.fs.mkdir_p(&parent)?;
                }
                self.fs.copy_file(&src, &dst)?;
                let copied = self.fs.read_file(&dst)?;
                if sha256(&copied) != *expected_hash {
                    return Err(StoreError::PinMismatch { path: dst });
                }
                if let Ok(sc) = self.fs.xget(&src, MANIFEST_FORK) {
                    self.fs.xset(&dst, MANIFEST_FORK, &sc)?;
                    if write_compat_mf {
                        self.fs.write_file(&format!("{dst}.mf"), &sc)?;
                    }
                }
                if let Ok(forks) = self.fs.xlist(&src) {
                    for fk in forks {
                        if fk == MANIFEST_FORK || fk == RECEIPT_FORK {
                            continue;
                        }
                        if let Ok(data) = self.fs.xget(&src, &fk) {
                            self.fs.xset(&dst, &fk, &data)?;
                        }
                    }
                }
                self.fs.fsync(&dst)?;
            }

            for (soname, lib_sid, expected_hash) in &active.lib_closure {
                let Some(lib_rec) = self.state.store.get(lib_sid) else {
                    return Err(StoreError::NotFound(lib_sid.clone()));
                };
                let prov = lib_rec
                    .provided_libs
                    .iter()
                    .find(|l| l.soname == *soname && l.sha256 == *expected_hash)
                    .ok_or_else(|| StoreError::NotFound(format!("{lib_sid}:{soname}")))?;
                let src = format!("{STORE_DIR}/{lib_sid}/files/{}", prov.rel_path);
                let dst = format!("{staging}/lib/{soname}");
                self.fs.copy_file(&src, &dst)?;
                let copied = self.fs.read_file(&dst)?;
                if sha256(&copied) != *expected_hash {
                    return Err(StoreError::PinMismatch { path: dst });
                }
                self.fs.fsync(&dst)?;
            }

            let profile_bytes = active.encode_profile()?;
            let profile_path = format!("{staging}/.profile");
            self.fs.write_file(&profile_path, &profile_bytes)?;
            self.fs.fsync(&profile_path)?;
            Ok(())
        })();

        if let Err(e) = stage_res {
            let _ = self.fs.remove_dir_all(&staging);
            return Err(e);
        }

        let had_prev = self.fs.exists(&app_dir);
        if had_prev
            && let Err(e) = self.fs.rename(&app_dir, &prev)
        {
            let _ = self.fs.remove_dir_all(&staging);
            return Err(e.into());
        }
        if let Err(e) = self.fs.rename(&staging, &app_dir) {
            if had_prev {
                let _ = self.fs.rename(&prev, &app_dir);
            }
            let _ = self.fs.remove_dir_all(&staging);
            return Err(e.into());
        }
        if had_prev {
            let _ = self.fs.remove_dir_all(&prev);
        }
        Ok(())
    }

    fn materialize_datatype(&mut self, store_id: &str, plugins: &[String]) -> Result<(), StoreError> {
        let rec = self
            .state
            .store
            .get(store_id)
            .ok_or_else(|| StoreError::NotFound(String::from(store_id)))?
            .clone();
        self.fs.mkdir_p(DATATYPES_DIR)?;
        for plugin in plugins {
            let (rel, expected_hash) = rec
                .file_hashes
                .iter()
                .find(|(r, _)| r.rsplit('/').next() == Some(plugin.as_str()))
                .ok_or_else(|| StoreError::NotFound(plugin.clone()))?;
            let src = format!("{STORE_DIR}/{store_id}/files/{rel}");
            let dst = format!("{DATATYPES_DIR}/{plugin}");
            ensure_apps_scoped_path(&dst)?;
            self.fs.copy_file(&src, &dst)?;
            let copied = self.fs.read_file(&dst)?;
            if sha256(&copied) != *expected_hash {
                let _ = self.fs.remove_file(&dst);
                return Err(StoreError::PinMismatch { path: dst });
            }
            self.fs.fsync(&dst)?;
        }
        Ok(())
    }

    fn materialize_theme(&mut self, store_id: &str, theme_name: &str) -> Result<(), StoreError> {
        let rec = self
            .state
            .store
            .get(store_id)
            .ok_or_else(|| StoreError::NotFound(String::from(store_id)))?
            .clone();
        let target = format!("{THEMES_DIR}/{theme_name}");
        let staging = format!("{THEMES_DIR}/.staging-{theme_name}");
        ensure_apps_scoped_path(&target)?;
        ensure_apps_scoped_path(&staging)?;
        if self.fs.exists(&staging) {
            let _ = self.fs.remove_dir_all(&staging);
        }
        self.fs.mkdir_p(&staging)?;
        for (rel, expected_hash) in &rec.file_hashes {
            let src = format!("{STORE_DIR}/{store_id}/files/{rel}");
            let dst = format!("{staging}/{rel}");
            if let Some(parent) = parent_dir(&dst) {
                self.fs.mkdir_p(&parent)?;
            }
            self.fs.copy_file(&src, &dst)?;
            let copied = self.fs.read_file(&dst)?;
            if sha256(&copied) != *expected_hash {
                let _ = self.fs.remove_dir_all(&staging);
                return Err(StoreError::PinMismatch { path: dst });
            }
            self.fs.fsync(&dst)?;
        }
        if self.fs.exists(&target) {
            self.fs.remove_dir_all(&target)?;
        }
        self.fs.rename(&staging, &target)?;
        Ok(())
    }

    fn deactivate_by_name(&mut self, name: &str) -> Result<(), StoreError> {
        if self.state.active_apps.remove(name).is_some() {
            let app_dir = format!("{APPS_ROOT}/{name}");
            ensure_apps_scoped_path(&app_dir)?;
            if self.fs.exists(&app_dir) {
                self.fs.remove_dir_all(&app_dir)?;
            }
            return Ok(());
        }
        if let Some(sid) = self.state.active_datatypes.remove(name) {
            if let Some(rec) = self.state.store.get(&sid) {
                for plugin in &rec.datatype_plugins {
                    let p = format!("{DATATYPES_DIR}/{plugin}");
                    if self.fs.exists(&p) {
                        let _ = self.fs.remove_file(&p);
                    }
                }
            }
            return Ok(());
        }
        if self.state.active_themes.remove(name).is_some() {
            let tdir = format!("{THEMES_DIR}/{name}");
            ensure_apps_scoped_path(&tdir)?;
            if self.fs.exists(&tdir) {
                self.fs.remove_dir_all(&tdir)?;
            }
            return Ok(());
        }
        Err(StoreError::NotFound(format!("package '{name}'")))
    }

    fn commit_generation(&mut self, created_at_ns: u64, note: &str) -> Result<u64, StoreError> {
        let generation = self.state.next_generation;
        let snap = GenerationSnapshot {
            generation,
            created_at_ns,
            note: String::from(note),
            active_apps: self
                .state
                .active_apps
                .iter()
                .map(|(k, v)| (k.clone(), v.store_id.clone()))
                .collect(),
            active_datatypes: self.state.active_datatypes.clone(),
            active_themes: self.state.active_themes.clone(),
        };
        let path = format!("{GENERATIONS_DIR}/gen-{generation}.snapshot");
        self.write_atomic(&path, &snap.encode()?)?;
        self.state.current_generation = generation;
        self.state.next_generation = generation.saturating_add(1);
        self.persist_state()?;
        Ok(generation)
    }

    fn persist_state(&mut self) -> Result<(), StoreError> {
        let bytes = self.state.encode()?;
        self.write_atomic(STATE_DB_PATH, &bytes)
    }

    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<(), StoreError> {
        ensure_apps_scoped_path(path)?;
        let tmp = format!("{path}.tmp");
        self.fs.write_file(&tmp, data)?;
        self.fs.fsync(&tmp)?;
        if let Err(e) = self.fs.rename(&tmp, path) {
            let _ = self.fs.remove_file(&tmp);
            return Err(e.into());
        }
        self.fs.fsync(path)?;
        Ok(())
    }
}

fn build_txn_note(plans: &[(PackageArchive, VerifiedInstallPlan)], removes: &[String]) -> String {
    let mut parts = Vec::new();
    for (a, _) in plans {
        if a.meta.kind != PackageKind::Library {
            parts.push(format!("+{} {}", a.meta.name, a.meta.version));
        }
    }
    for r in removes {
        parts.push(format!("-{r}"));
    }
    if parts.is_empty() {
        String::from("txn")
    } else {
        parts.join(", ")
    }
}

fn extract_desktop_meta(file: &npkg_format::archive::ArchiveFile, force_widget: bool) -> Option<DesktopRecord> {
    let (_, bytes) = file
        .extra_forks
        .iter()
        .find(|(k, _)| k == GIRAFFA_MANIFEST_FORK)?;
    let text = core::str::from_utf8(bytes).ok()?;
    let dm = DesktopMeta::parse(text)?;
    Some(DesktopRecord {
        app_id: dm.id,
        display_name: dm.name,
        category: dm.category,
        accepts: dm.accepts,
        is_widget: dm.is_widget || force_widget,
        slots: dm.slots,
        has_settings: dm.has_settings,
    })
}

fn extract_soname(rel_path: &str, data: &[u8]) -> Result<String, StoreError> {
    if is_elf(data) {
        let info = inspect_elf64(data)?;
        if let Some(sn) = info.soname {
            return Ok(sn);
        }
    }
    rel_path
        .rsplit('/')
        .next()
        .map(String::from)
        .ok_or(StoreError::Fs(FsError::InvalidPath))
}

fn parent_dir(path: &str) -> Option<String> {
    let idx = path.rfind('/')?;
    if idx == 0 {
        None
    } else {
        Some(String::from(&path[..idx]))
    }
}

#[cfg(feature = "sign")]
fn receipt_countersign(receipt: &mut InstallReceipt, seed: &[u8; 32]) -> Result<(), StoreError> {
    receipt.countersign(seed)?;
    Ok(())
}

#[cfg(not(feature = "sign"))]
fn receipt_countersign(_receipt: &mut InstallReceipt, _seed: &[u8; 32]) -> Result<(), StoreError> {
    Err(StoreError::Trust(TrustError::PurposeDenied))
}

pub const fn can_sign_apps(purposes: u32) -> bool {
    purposes & purpose::APP_SIGN != 0
}
