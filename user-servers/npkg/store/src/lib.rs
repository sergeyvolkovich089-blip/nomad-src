//! Nix-like package store engine for Nomad OS (`npkg-store`).
//!
//! Strictly operates under `/apps` without symlinks or hardlinks (matching HLFS):
//! - Immutable derivations live in `/apps/.store/<hash16>-<name>-<version>/`
//! - Installation signature receipts live in `/apps/.db/receipts/<store-id>.receipt`
//! - Transactional generations live in `/apps/.db/generations/gen-<N>.snapshot`
//! - Active isolated profiles live in `/apps/<app>/` with materialized `lib/<soname>`
//!   intended to be bind-mounted over `/lib` via `FS_OP_MOUNT` at launch time.

#![no_std]

extern crate alloc;

pub mod engine;
pub mod fs;
pub mod launcher;
pub mod progress;
mod reader;
mod sources;
pub mod state;

use alloc::string::String;
use npkg_format::FormatError;
use npkg_trust::TrustError;

pub use engine::{
    AuditEntry, AuditReport, AuditState, FileEntryInfo, GcReport, InspectReport, InstallOptions,
    OwnerInfo, ProvidesMatch, RecoverReport, RequiresEntry, StoreEngine, TxnAction, TxnOptions, TxnReport,
    VerifyReport,
};
pub use fs::{FsError, MemFs, PkgFs};
pub use launcher::{LaunchSpec, MockLauncher, PkgLauncher};
pub use progress::{Monitor, Phase};
pub use reader::StoreReader;
pub use sources::{SOURCES_MAX, Source};
pub use state::{ActiveApp, DesktopRecord, GenerationSnapshot, ProvidedLib, StoreRecord, StoreState};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    Format(FormatError),
    Trust(TrustError),
    Fs(FsError),
    NotFound(String),
    MissingDependency(String),
    MissingLibraryPin {
        app: String,
        soname: String,
        expected_hex: String,
    },
    UndeclaredNeeded {
        exe_or_lib: String,
        needed: String,
    },
    PinMismatch {
        path: String,
    },
    DevModeRequired,
    Revoked(String),
    GenerationNotFound(u64),
    ForbiddenPath(String),
    CorruptState(String),
    LaunchFailed(String),
    Conflict(String),
    /// `by` stays and does not work without `package`.
    Needed {
        package: String,
        by: String,
    },
    /// Stopped by whoever asked for it; nothing has changed.
    Cancelled,
}

impl From<FormatError> for StoreError {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}

impl From<TrustError> for StoreError {
    fn from(e: TrustError) -> Self {
        Self::Trust(e)
    }
}

impl From<FsError> for StoreError {
    fn from(e: FsError) -> Self {
        Self::Fs(e)
    }
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Format(e) => write!(f, "format error: {e}"),
            Self::Trust(e) => write!(f, "trust error: {e}"),
            Self::Fs(e) => write!(f, "filesystem error: {e}"),
            Self::NotFound(s) => write!(f, "not found: {s}"),
            Self::MissingDependency(s) => write!(f, "missing dependency: {s}"),
            Self::MissingLibraryPin { app, soname, expected_hex } => {
                write!(f, "app '{app}' requires '{soname}' with sha256={expected_hex}, not found in /apps/.store")
            }
            Self::UndeclaredNeeded { exe_or_lib, needed } => {
                write!(f, "'{exe_or_lib}' has undeclared DT_NEEDED '{needed}' missing from manifest <lib> pins")
            }
            Self::PinMismatch { path } => write!(f, "SHA-256 pin mismatch at '{path}'"),
            Self::DevModeRequired => f.write_str("package signed by DEV anchor, but dev-signed installs are disabled"),
            Self::Revoked(s) => write!(f, "key revoked for '{s}'"),
            Self::GenerationNotFound(g) => write!(f, "generation {g} not found"),
            Self::ForbiddenPath(p) => write!(f, "forbidden path outside /apps: {p}"),
            Self::CorruptState(s) => write!(f, "corrupt store state: {s}"),
            Self::LaunchFailed(s) => write!(f, "launch failed: {s}"),
            Self::Conflict(s) => write!(f, "conflict: {s}"),
            Self::Needed { package, by } => write!(f, "'{package}' is needed by '{by}'"),
            Self::Cancelled => f.write_str("cancelled"),
        }
    }
}
