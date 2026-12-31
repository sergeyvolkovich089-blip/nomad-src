//! Main Nix-like package store engine (`StoreEngine`).
//!
//! Supports all 5 Nomad/GiraffaDesktop package kinds strictly under `/apps`:
//! - `App` / `Widget` -> `/apps/<name>/` (with `nomad.manifest`, `file.mf`, icon forks, isolated `lib/`)
//! - `Library`        -> `/apps/.store/<hash16>-<name>-<version>/` (coexisting versions)
//! - `Datatype`       -> `/apps/.datatypes/<plugin>` (GiraffaDesktop `.datatype` C ABI v1)
//! - `Theme`          -> `/apps/.themes/<name>/` (data-only HTML/CSS/assets)

use alloc::boxed::Box;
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
    APPS_ROOT, DATATYPES_DIR, DB_DIR, DESKTOP_ENTRY, GENERATIONS_DIR, GIRAFFA_MANIFEST_FORK, MANIFEST_FORK,
    RECEIPT_FORK, RECEIPTS_DIR, STATE_DB_PATH, STORE_DIR, THEMES_DIR, ensure_apps_scoped_path,
    hex_encode, sha256,
};
use npkg_trust::{Cert, KeyId, TrustError, TrustOracle, purpose};

use crate::StoreError;
use crate::fs::{FsError, PkgFs};
use crate::launcher::{LaunchSpec, PkgLauncher};
use crate::progress::{Course, Monitor, Phase};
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

/// What [`StoreEngine::recover`] had to do. Nothing, as a rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverReport {
    /// Paths laid out again from the store.
    pub rebuilt: Vec<String>,
    /// Paths of packages that are not installed.
    pub removed: Vec<String>,
    /// What could not be put right, and why.
    pub failures: Vec<String>,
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
    /// `/apps` is known to follow `state`: no change goes ahead before this.
    settled: bool,
    pub(crate) course: Course,
}

impl<F: PkgFs, T: TrustOracle> StoreEngine<F, T> {
    pub fn new(fs: F, trust: T) -> Self {
        Self {
            fs,
            trust,
            state: StoreState::new(),
            settled: false,
            course: Course::new(),
        }
    }

    /// Who is told how far a change is, and may stop it.
    pub fn set_monitor(&mut self, monitor: Box<dyn Monitor>) {
        self.course.monitor = monitor;
    }

    /// Takes over a state read elsewhere (`StoreReader`).
    pub(crate) fn adopt(&mut self, state: StoreState) {
        self.state = state;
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
        // Only an empty store without a database is a fresh one: neither a
        // failed read nor a lost file may replace the database with nothing.
        match self.fs.read_file(STATE_DB_PATH) {
            Ok(bytes) => {
                self.state = StoreState::decode(&bytes)
                    .map_err(|e| StoreError::CorruptState(format!("state.db: {e}")))?;
                Ok(())
            }
            Err(FsError::NotFound) if self.fs.list_dir(STORE_DIR)?.is_empty() => {
                let fresh = self.state.encode()?;
                self.write_atomic(STATE_DB_PATH, &fresh)
            }
            Err(FsError::NotFound) => Err(StoreError::CorruptState(format!(
                "{STATE_DB_PATH} is missing, but {STORE_DIR} is not empty"
            ))),
            Err(e) => Err(e.into()),
        }
    }

    /// Finishes or undoes what a power cut or a failed step left half done, so
    /// that `/apps` is what the database on the disk says. Everything in it is
    /// a copy of the store, so everything can be made again.
    ///
    /// Only the one process that changes the store may call this: what it
    /// sweeps away could be another's work in progress.
    pub fn recover(&mut self) -> Result<RecoverReport, StoreError> {
        self.settled = false;
        self.course.set(Phase::Undo, 0);
        self.init()?;
        let mut report = RecoverReport::default();
        let state = self.state.clone();
        let wanted = views(&state);
        for (path, view) in &wanted {
            if self.is_current(path, view)? {
                continue;
            }
            match self.stage(path, view, &state, true).and_then(|()| self.place(path, true)) {
                Ok(()) => report.rebuilt.push(path.clone()),
                Err(e) => report.failures.push(format!("{path}: {e}")),
            }
        }
        for path in self.orphans(&wanted)? {
            match self.place(&path, false) {
                Ok(()) => report.removed.push(path),
                Err(e) => report.failures.push(format!("{path}: {e}")),
            }
        }
        // A view that could not be made keeps its earlier copy, if there is one.
        if report.failures.is_empty() {
            self.sweep()?;
            self.settled = true;
        }
        Ok(report)
    }

    /// Before a change. What cannot be made again (a damaged store entry) does
    /// not stand in the way: installing the package anew is the cure for it.
    fn settle(&mut self) -> Result<(), StoreError> {
        if !self.settled {
            self.recover()?;
        }
        Ok(())
    }

    pub fn inspect(&self, archive_bytes: &[u8], now_ns: Option<u64>) -> Result<InspectReport, StoreError> {
        let archive = PackageArchive::decode(archive_bytes)?;
        self.course.enter(Phase::Check, 0)?;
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
        if !opts.dry_run {
            self.settle()?;
        }
        let packages = actions.iter().filter(|a| matches!(a, TxnAction::Install(_))).count();
        self.course.enter(Phase::Check, packages as u64)?;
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
            self.course.step(1)?;
        }
        let (next, touched) = self.next_state(&plans, &removes)?;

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

        match self.apply_txn(&plans, &removes, next, &touched, &opts.install) {
            Ok(generation) => Ok(TxnReport {
                dry_run: false,
                generation,
                installed: plans.into_iter().map(|(_, p)| p.receipt).collect(),
                removed: removes,
                planned_capabilities,
            }),
            Err(e) => {
                // Not committed: the database on the disk says so, and what
                // it does not name goes.
                let _ = self.recover();
                Err(e)
            }
        }
    }

    /// What the database will say after the change, and the store entries that
    /// are to be laid out anew.
    fn next_state(
        &self,
        plans: &[(PackageArchive, VerifiedInstallPlan)],
        removes: &[String],
    ) -> Result<(StoreState, BTreeSet<String>), StoreError> {
        let mut next = self.state.clone();
        for (archive, plan) in plans {
            next.store.insert(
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
        }

        let generation = next.next_generation;
        let mut touched = BTreeSet::new();
        for (archive, plan) in plans {
            let name = &archive.meta.name;
            let sid = plan.store_id.clone();
            match archive.meta.kind {
                PackageKind::App | PackageKind::Widget => {
                    next.active_apps.insert(
                        name.clone(),
                        ActiveApp {
                            app_name: name.clone(),
                            store_id: sid.clone(),
                            version: archive.meta.version.clone(),
                            generation,
                            lib_closure: plan.pinned_closure.clone(),
                            executables: plan.executables.clone(),
                        },
                    );
                }
                PackageKind::Datatype => {
                    next.active_datatypes.insert(name.clone(), sid.clone());
                }
                PackageKind::Theme => {
                    let theme = plan.theme_name.as_ref().unwrap_or(name);
                    next.active_themes.insert(theme.clone(), sid.clone());
                }
                PackageKind::Library => continue,
            }
            touched.insert(sid);
        }
        for name in removes {
            deactivate(&mut next, name)?;
        }
        self.check_needs(&next, &touched)?;
        Ok((next, touched))
    }

    /// Refuses a change that leaves an active package without another one it
    /// was installed with. A newer version of what is needed will do.
    fn check_needs(&self, next: &StoreState, touched: &BTreeSet<String>) -> Result<(), StoreError> {
        let active = next.active_apps.values().map(|app| &app.store_id);
        for sid in active.chain(next.active_datatypes.values()).chain(next.active_themes.values()) {
            let Some(rec) = next.store.get(sid) else { continue };
            for need in rec.deps.iter().filter_map(|dep| next.store.get(dep)) {
                if is_active(next, need) {
                    continue;
                }
                if is_active(&self.state, need) {
                    return Err(StoreError::Needed { package: need.name.clone(), by: rec.name.clone() });
                }
                if touched.contains(sid) {
                    return Err(StoreError::MissingDependency(format!("{}-{}", need.name, need.version)));
                }
            }
        }
        Ok(())
    }

    /// Writes the packages into the store, then moves `/apps` over to them.
    fn apply_txn(
        &mut self,
        plans: &[(PackageArchive, VerifiedInstallPlan)],
        removes: &[String],
        next: StoreState,
        touched: &BTreeSet<String>,
        opts: &InstallOptions,
    ) -> Result<Option<u64>, StoreError> {
        let bytes = plans.iter().map(|(archive, _)| content_size(archive)).sum();
        self.course.enter(Phase::Store, bytes)?;
        for (archive, plan) in plans {
            self.write_store_entry(archive, plan)?;
        }

        // Libraries alone change nothing in `/apps`, so they make no generation.
        if touched.is_empty() && removes.is_empty() {
            self.course.enter(Phase::Switch, 0)?;
            self.commit(next)?;
            self.settled = true;
            return Ok(None);
        }
        let note = build_txn_note(plans, removes);
        self.switch(next, touched, opts.now_ns.unwrap_or(0), &note, opts.write_compat_mf).map(Some)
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

    /// Every package in use, of any kind, by name.
    pub fn list_active(&self) -> Vec<&StoreRecord> {
        let state = &self.state;
        let ids = state.active_apps.values().map(|app| &app.store_id);
        let mut out: Vec<_> = ids
            .chain(state.active_datatypes.values())
            .chain(state.active_themes.values())
            .filter_map(|sid| state.store.get(sid))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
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
                match self.fs.read_file(&path) {
                    Ok(bytes) => snaps.push(GenerationSnapshot::decode(&bytes)?),
                    // Collected while a `StoreReader` was listing.
                    Err(FsError::NotFound) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        snaps.sort_by_key(|s| s.generation);
        Ok(snaps)
    }

    pub fn rollback(&mut self, target_gen: u64, now_ns: Option<u64>) -> Result<u64, StoreError> {
        self.settle()?;
        self.course.enter(Phase::Check, 0)?;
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

        let mut next = self.state.clone();
        next.active_apps.clear();
        for (app_name, sid) in &snap.active_apps {
            // An app that stays as it is keeps the generation it came with.
            let active = match self.state.active_apps.get(app_name) {
                Some(same) if same.store_id == *sid => same.clone(),
                _ => {
                    let rec = self.record(sid)?;
                    ActiveApp {
                        app_name: app_name.clone(),
                        store_id: sid.clone(),
                        version: rec.version.clone(),
                        generation: next.next_generation,
                        lib_closure: rec.pinned_closure.clone(),
                        executables: rec.executables.clone(),
                    }
                }
            };
            next.active_apps.insert(app_name.clone(), active);
        }
        next.active_datatypes = snap.active_datatypes;
        next.active_themes = snap.active_themes;

        let note = format!("rollback to gen-{target_gen}");
        let done = self.switch(next, &BTreeSet::new(), now_ns.unwrap_or(0), &note, true);
        if done.is_err() {
            let _ = self.recover();
        }
        done
    }

    pub fn gc(&mut self, keep_generations: usize) -> Result<GcReport, StoreError> {
        self.settle()?;
        self.course.enter(Phase::Check, 0)?;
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

        // The database forgets the entries first: one that is named there and
        // gone from the disk could still be chosen for a new program.
        let mut next = self.state.clone();
        next.store.retain(|sid, _| reachable.contains(sid));
        let removed: Vec<String> =
            self.state.store.keys().filter(|sid| !reachable.contains(*sid)).cloned().collect();
        next.oldest_generation = gens.get(start).map_or(next.next_generation, |g| g.generation);
        self.course.enter(Phase::Sweep, 0)?;
        self.commit(next)?;
        // Collected already; what is left of it goes now or at the next chance.
        if self.sweep().is_ok() {
            self.settled = true;
        } else {
            self.recover()?;
        }
        Ok(GcReport {
            removed_store_ids: removed,
            kept_store_ids: self.state.store.len(),
        })
    }

    pub fn verify(&self, app_filter: Option<&str>) -> Result<VerifyReport, StoreError> {
        let mut checked_files = 0usize;
        let mut failures = Vec::new();
        self.course.enter(Phase::Check, self.state.store.len() as u64)?;

        for rec in self.state.store.values() {
            self.course.step(1)?;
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
        self.course.enter(Phase::Check, self.state.store.len() as u64)?;

        for rec in self.state.store.values() {
            self.course.step(1)?;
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
        let same = |sid: Option<&String>| sid == Some(&rec.store_id);
        match rec.kind {
            PackageKind::App | PackageKind::Widget => {
                same(self.state.active_apps.get(&rec.name).map(|app| &app.store_id))
            }
            PackageKind::Datatype => same(self.state.active_datatypes.get(&rec.name)),
            PackageKind::Theme => same(self.state.active_themes.get(theme_of(rec))),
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

    /// The package in the store, whole or not at all, and its receipt.
    fn write_store_entry(
        &mut self,
        archive: &PackageArchive,
        plan: &VerifiedInstallPlan,
    ) -> Result<(), StoreError> {
        let store_path = format!("{STORE_DIR}/{}", plan.store_id);
        ensure_apps_scoped_path(&store_path)?;
        // An entry that is there but damaged is written again: that is how a
        // package is repaired.
        let whole = self.state.store.contains_key(&plan.store_id)
            && plan.file_hashes.iter().all(|(rel, hash)| {
                self.fs
                    .read_file(&format!("{store_path}/files/{rel}"))
                    .is_ok_and(|data| sha256(&data) == *hash)
            });
        if whole {
            self.course.step(content_size(archive))?;
        } else {
            let staging = beside(&store_path, STAGING);
            self.clear(&staging)?;
            self.write_store_staging(&staging, archive)?;
            self.place(&store_path, true)?;
        }

        let receipt = plan.receipt.encode()?;
        self.write_atomic(&receipt_path(&plan.store_id), &receipt)?;
        // The fork is a convenience copy: a receipt too long for one stays in
        // the receipts directory only.
        if npkg_format::fork_fits(RECEIPT_FORK, receipt.len()) {
            self.fs.xset(&format!("{store_path}/pkg.meta"), RECEIPT_FORK, &receipt)?;
        }
        Ok(())
    }

    fn write_store_staging(
        &mut self,
        staging: &str,
        archive: &PackageArchive,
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
            self.course.step(f.data.len() as u64)?;
        }
        self.fs.fsync(&format!("{staging}/pkg.meta"))?;
        self.fs.fsync(&format!("{staging}/pkg.sig"))?;
        Ok(())
    }

    fn record(&self, store_id: &str) -> Result<&StoreRecord, StoreError> {
        self.state.store.get(store_id).ok_or_else(|| StoreError::NotFound(String::from(store_id)))
    }

    /// Moves `/apps` from the current state to `next` and makes a generation.
    ///
    /// The new copies are made beside the old ones first; then the database is
    /// replaced, and that is the change; then the copies only change places,
    /// which `recover` can do again at any time. `touched` names the store
    /// entries to lay out anew even where nothing differs.
    fn switch(
        &mut self,
        mut next: StoreState,
        touched: &BTreeSet<String>,
        now_ns: u64,
        note: &str,
        compat_mf: bool,
    ) -> Result<u64, StoreError> {
        let generation = next.next_generation;
        next.current_generation = generation;
        next.next_generation = generation.saturating_add(1);

        let old = views(&self.state);
        let new = views(&next);
        let mut changed: Vec<&String> = new
            .iter()
            .filter(|(path, view)| old.get(*path) != Some(*view) || touched.contains(view.store_id()))
            .map(|(path, _)| path)
            .collect();
        for path in &changed {
            if !old.contains_key(*path) && self.fs.exists(path) {
                return Err(StoreError::Conflict(format!("{path} exists and belongs to no package")));
            }
        }
        let parts = changed.iter().map(|path| parts(&new[*path], &next)).collect::<Result<Vec<_>, _>>()?;
        let bytes = parts.iter().flatten().map(|part| self.fs.file_size(&part.src).unwrap_or(0)).sum();
        self.course.enter(Phase::Stage, bytes)?;
        for path in &changed {
            self.stage(path, &new[*path], &next, compat_mf)?;
        }
        changed.extend(old.keys().filter(|path| !new.contains_key(*path)));

        let snap = GenerationSnapshot {
            generation,
            created_at_ns: now_ns,
            note: String::from(note),
            active_apps: next
                .active_apps
                .iter()
                .map(|(name, app)| (name.clone(), app.store_id.clone()))
                .collect(),
            active_datatypes: next.active_datatypes.clone(),
            active_themes: next.active_themes.clone(),
        };
        self.write_atomic(&snapshot_path(generation), &snap.encode()?)?;
        self.course.enter(Phase::Switch, changed.len() as u64)?;
        let prev = self.commit(next)?;

        let placed = changed.iter().try_for_each(|path| {
            self.place(path, new.contains_key(*path))?;
            self.course.step(1)
        });
        let Err(e) = placed else {
            self.settled = true;
            return Ok(generation);
        };
        // The change stands, a name did not follow. Once more, and if it still
        // does not, the earlier state comes back.
        if self.recover()?.failures.is_empty() {
            return Ok(generation);
        }
        self.write_atomic(STATE_DB_PATH, &prev.encode()?)?;
        Err(e)
    }

    /// Replaces the database, which is the moment a change happens, and gives
    /// back the earlier state. After a failure the disk decides whether it did.
    fn commit(&mut self, next: StoreState) -> Result<StoreState, StoreError> {
        let bytes = next.encode()?;
        self.settled = false;
        if let Err(e) = self.write_atomic(STATE_DB_PATH, &bytes) {
            let there = self.fs.read_file(STATE_DB_PATH).is_ok_and(|now| now == bytes);
            if !there {
                return Err(e);
            }
            if self.fs.fsync(STATE_DB_PATH).is_err() {
                let earlier = self.state.encode()?;
                let _ = self.write_atomic(STATE_DB_PATH, &earlier);
                return Err(e);
            }
        }
        Ok(core::mem::replace(&mut self.state, next))
    }

    /// Makes the copy of `view` beside `path`.
    fn stage(
        &mut self,
        path: &str,
        view: &View,
        state: &StoreState,
        compat_mf: bool,
    ) -> Result<(), StoreError> {
        let staging = beside(path, STAGING);
        ensure_apps_scoped_path(&staging)?;
        self.clear(&staging)?;
        let folders: &[&str] = match view {
            View::Plugin { .. } => &[],
            View::Theme { .. } => &[""],
            View::App(_) => &["/bin", "/lib"],
        };
        for folder in folders {
            self.fs.mkdir_p(&format!("{staging}{folder}"))?;
        }
        let parts = parts(view, state)?;
        for part in &parts {
            let dst = format!("{staging}{}", part.dst);
            let (manifest, size) = self.copy_checked(&part.src, &dst, &part.sha256)?;
            if let Some(manifest) = manifest.filter(|_| compat_mf && part.own) {
                self.fs.write_file(&format!("{dst}.mf"), &manifest)?;
            }
            self.course.step(size)?;
        }
        if let View::App(_) = view
            && let Some(entry) = self.desktop_entry(path, &parts)
        {
            self.fs.write_file(&format!("{staging}/{DESKTOP_ENTRY}"), entry.as_bytes())?;
        }
        // Last, so that a folder with the right profile is a whole one.
        if let Some(profile) = view.profile()? {
            let path = format!("{staging}/{PROFILE}");
            self.fs.write_file(&path, &profile)?;
            self.fs.fsync(&path)?;
        }
        Ok(())
    }

    /// What the desktop is told of the app at `path`; `None` for one that has
    /// no window.
    fn desktop_entry(&self, path: &str, parts: &[Part]) -> Option<String> {
        parts.iter().filter(|part| part.own).find_map(|part| {
            let fork = self.fs.xget(&part.src, GIRAFFA_MANIFEST_FORK).ok()?;
            let meta = DesktopMeta::parse(core::str::from_utf8(&fork).ok()?)?;
            Some(meta.to_entry(&format!("{path}{}", part.dst)))
        })
    }

    /// Copies a file of the store with its forks, but not one that has changed
    /// since it was installed. Gives back the manifest it carries and its size.
    fn copy_checked(
        &mut self,
        src: &str,
        dst: &str,
        expected: &[u8; 32],
    ) -> Result<(Option<Vec<u8>>, u64), StoreError> {
        if let Some(parent) = parent_dir(dst) {
            self.fs.mkdir_p(&parent)?;
        }
        self.fs.copy_file(src, dst)?;
        let data = self.fs.read_file(dst)?;
        if sha256(&data) != *expected {
            return Err(StoreError::PinMismatch { path: String::from(src) });
        }
        let mut manifest = None;
        for fork in self.fs.xlist(src)? {
            if fork == RECEIPT_FORK {
                continue;
            }
            let value = self.fs.xget(src, &fork)?;
            self.fs.xset(dst, &fork, &value)?;
            if fork == MANIFEST_FORK {
                manifest = Some(value);
            }
        }
        self.fs.fsync(dst)?;
        Ok((manifest, data.len() as u64))
    }

    /// Puts the copy made by `stage` in its place, or (`keep` false) takes away
    /// what is there. A folder leaves under another name before it is deleted:
    /// half of one must never stand where a program is looked for.
    fn place(&mut self, path: &str, keep: bool) -> Result<(), StoreError> {
        let staging = beside(path, STAGING);
        let retired = beside(path, RETIRED);
        ensure_apps_scoped_path(path)?;
        if self.fs.is_dir(path) {
            self.clear(&retired)?;
            self.fs.rename(path, &retired)?;
        } else if !keep && self.fs.exists(path) {
            self.fs.remove_file(path)?;
        }
        if keep {
            self.fs.rename(&staging, path)?;
        }
        self.clear(&retired)
    }

    fn clear(&mut self, path: &str) -> Result<(), StoreError> {
        ensure_apps_scoped_path(path)?;
        match self.fs.remove_dir_all(path) {
            Ok(()) | Err(FsError::NotFound) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether `path` holds `view`, whole. The profile is written last and the
    /// folder arrives by one rename, so the profile speaks for all of it;
    /// damage done later is `verify`'s business.
    fn is_current(&self, path: &str, view: &View) -> Result<bool, StoreError> {
        Ok(match view {
            View::Plugin { sha256: hash, .. } => {
                self.fs.read_file(path).is_ok_and(|data| sha256(&data) == *hash)
            }
            _ => {
                let found = self.fs.read_file(&format!("{path}/{PROFILE}")).ok();
                found.is_some() && found == view.profile()?
            }
        })
    }

    /// What packages put into `/apps` and no active one owns. Anything that
    /// did not come from a package is not ours to touch.
    fn orphans(&self, wanted: &BTreeMap<String, View>) -> Result<Vec<String>, StoreError> {
        let mut out = Vec::new();
        for dir in [APPS_ROOT, THEMES_DIR] {
            for name in self.fs.list_dir(dir)? {
                let path = format!("{dir}/{name}");
                if name.starts_with('.') || wanted.contains_key(&path) {
                    continue;
                }
                let profile = self.fs.read_file(&format!("{path}/{PROFILE}"));
                if profile.is_ok_and(|p| ActiveApp::decode_profile(&p).is_ok()) {
                    out.push(path);
                }
            }
        }
        for name in self.fs.list_dir(DATATYPES_DIR)? {
            let path = format!("{DATATYPES_DIR}/{name}");
            if name.starts_with('.') || wanted.contains_key(&path) {
                continue;
            }
            let hash = self.fs.read_file(&path).map(|data| sha256(&data));
            let ours = self.state.store.values().any(|rec| {
                rec.datatype_plugins.contains(&name)
                    && rec.file_hashes.iter().any(|(_, known)| hash.as_ref() == Ok(known))
            });
            if ours {
                out.push(path);
            }
        }
        Ok(out)
    }

    /// Deletes what the database does not name: unfinished copies, retired
    /// folders, store entries, receipts and generations of a change that did
    /// not happen or of a collection that was cut short.
    fn sweep(&mut self) -> Result<(), StoreError> {
        let mut waste = Vec::new();
        for dir in [APPS_ROOT, THEMES_DIR, DATATYPES_DIR] {
            for name in self.fs.list_dir(dir)? {
                if name.starts_with(STAGING) || name.starts_with(RETIRED) {
                    waste.push(format!("{dir}/{name}"));
                }
            }
        }
        for name in self.fs.list_dir(STORE_DIR)? {
            if !self.state.store.contains_key(&name) {
                waste.push(format!("{STORE_DIR}/{name}"));
            }
        }
        for name in self.fs.list_dir(RECEIPTS_DIR)? {
            if !name.strip_suffix(".receipt").is_some_and(|sid| self.state.store.contains_key(sid)) {
                waste.push(format!("{RECEIPTS_DIR}/{name}"));
            }
        }
        for name in self.fs.list_dir(GENERATIONS_DIR)? {
            let number = name.strip_prefix("gen-").and_then(|n| n.strip_suffix(".snapshot"));
            let kept = self.state.oldest_generation..=self.state.current_generation;
            if !number.and_then(|n| n.parse().ok()).is_some_and(|n: u64| kept.contains(&n)) {
                waste.push(format!("{GENERATIONS_DIR}/{name}"));
            }
        }
        waste.push(format!("{STATE_DB_PATH}.tmp"));
        waste.iter().try_for_each(|path| self.clear(path))
    }

    pub(crate) fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<(), StoreError> {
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

/// What stands in `/apps` for one active package.
#[derive(Clone, Debug, PartialEq, Eq)]
enum View {
    App(ActiveApp),
    Theme { store_id: String },
    Plugin { store_id: String, rel_path: String, sha256: [u8; 32] },
}

impl View {
    fn store_id(&self) -> &str {
        match self {
            Self::App(app) => &app.store_id,
            Self::Theme { store_id } | Self::Plugin { store_id, .. } => store_id,
        }
    }

    /// The mark of ours a folder carries; a plugin is a single file without one.
    fn profile(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(match self {
            Self::App(app) => Some(app.encode_profile()?),
            Self::Theme { store_id } => {
                let theme = ActiveApp { store_id: store_id.clone(), ..ActiveApp::default() };
                Some(theme.encode_profile()?)
            }
            Self::Plugin { .. } => None,
        })
    }
}

/// A file of a view: where it lies in the store and where it goes.
struct Part {
    src: String,
    /// Added to the path of the view; empty for a view that is one file.
    dst: String,
    sha256: [u8; 32],
    /// The package's own, not a library copied from another.
    own: bool,
}

/// The files `view` is made of.
fn parts(view: &View, state: &StoreState) -> Result<Vec<Part>, StoreError> {
    let record = |sid: &str| state.store.get(sid).ok_or_else(|| StoreError::NotFound(String::from(sid)));
    let own = |sid: &str| -> Result<Vec<Part>, StoreError> {
        let files = record(sid)?.file_hashes.iter();
        Ok(files
            .map(|(rel, hash)| Part {
                src: format!("{STORE_DIR}/{sid}/files/{rel}"),
                dst: format!("/{rel}"),
                sha256: *hash,
                own: true,
            })
            .collect())
    };
    match view {
        View::Plugin { store_id, rel_path, sha256 } => Ok(Vec::from([Part {
            src: format!("{STORE_DIR}/{store_id}/files/{rel_path}"),
            dst: String::new(),
            sha256: *sha256,
            own: true,
        }])),
        View::Theme { store_id } => own(store_id),
        View::App(app) => {
            let mut out = own(&app.store_id)?;
            for (soname, sid, hash) in &app.lib_closure {
                let lib = record(sid)?
                    .provided_libs
                    .iter()
                    .find(|l| l.soname == *soname && l.sha256 == *hash)
                    .ok_or_else(|| StoreError::NotFound(format!("{sid}:{soname}")))?;
                out.push(Part {
                    src: format!("{STORE_DIR}/{sid}/files/{}", lib.rel_path),
                    dst: format!("/lib/{soname}"),
                    sha256: *hash,
                    own: false,
                });
            }
            Ok(out)
        }
    }
}

fn theme_of(rec: &StoreRecord) -> &str {
    rec.theme_name.as_deref().unwrap_or(&rec.name)
}

/// Whether a package of this name is in use, in whatever version. A library
/// always is: each program has its own copy, so nobody misses it.
fn is_active(state: &StoreState, rec: &StoreRecord) -> bool {
    match rec.kind {
        PackageKind::App | PackageKind::Widget => state.active_apps.contains_key(&rec.name),
        PackageKind::Datatype => state.active_datatypes.contains_key(&rec.name),
        PackageKind::Theme => state.active_themes.contains_key(theme_of(rec)),
        PackageKind::Library => true,
    }
}

fn content_size(archive: &PackageArchive) -> u64 {
    archive.files.iter().map(|f| f.data.len() as u64).sum()
}

/// Everything `state` puts into `/apps`, by path.
fn views(state: &StoreState) -> BTreeMap<String, View> {
    let mut out = BTreeMap::new();
    for (name, app) in &state.active_apps {
        out.insert(format!("{APPS_ROOT}/{name}"), View::App(app.clone()));
    }
    for (name, store_id) in &state.active_themes {
        let view = View::Theme { store_id: store_id.clone() };
        out.insert(format!("{THEMES_DIR}/{name}"), view);
    }
    for store_id in state.active_datatypes.values() {
        let Some(rec) = state.store.get(store_id) else { continue };
        for plugin in &rec.datatype_plugins {
            let file = rec
                .file_hashes
                .iter()
                .find(|(rel, _)| rel.rsplit('/').next() == Some(plugin.as_str()));
            if let Some((rel_path, sha256)) = file {
                let view = View::Plugin {
                    store_id: store_id.clone(),
                    rel_path: rel_path.clone(),
                    sha256: *sha256,
                };
                out.insert(format!("{DATATYPES_DIR}/{plugin}"), view);
            }
        }
    }
    out
}

fn deactivate(state: &mut StoreState, name: &str) -> Result<(), StoreError> {
    if state.active_apps.remove(name).is_some()
        || state.active_datatypes.remove(name).is_some()
        || state.active_themes.remove(name).is_some()
    {
        return Ok(());
    }
    Err(StoreError::NotFound(format!("package '{name}'")))
}

const PROFILE: &str = ".profile";
const STAGING: &str = ".staging-";
const RETIRED: &str = ".prev-";

/// `/apps/x` with `.staging-` is `/apps/.staging-x`.
fn beside(path: &str, prefix: &str) -> String {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    format!("{dir}/{prefix}{name}")
}

fn snapshot_path(generation: u64) -> String {
    format!("{GENERATIONS_DIR}/gen-{generation}.snapshot")
}

fn receipt_path(store_id: &str) -> String {
    format!("{RECEIPTS_DIR}/{store_id}.receipt")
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
