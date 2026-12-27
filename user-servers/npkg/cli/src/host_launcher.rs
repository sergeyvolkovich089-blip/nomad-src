//! Starts a package on the host: this process becomes the program, so whoever
//! started `npkg run` keeps waiting for the same process id.
//!
//! Nomad's loader refuses an image that is not the signed one, and a library
//! that is not the pinned one. A host has no such gate, so both are checked here.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use npkg_format::sha256;
use npkg_store::{FsError, LaunchSpec, PkgLauncher, StoreError, StoreState};

const LIB_PATH: &str = "LD_LIBRARY_PATH";

pub struct HostLauncher<'a> {
    root: PathBuf,
    state: &'a StoreState,
    args: &'a [OsString],
}

impl<'a> HostLauncher<'a> {
    pub fn new(root: &str, state: &'a StoreState, args: &'a [OsString]) -> Self {
        Self { root: PathBuf::from(root), state, args }
    }

    fn host(&self, vpath: &str) -> PathBuf {
        let joined = self.root.join(vpath.trim_start_matches('/'));
        // The program may change its folder: what it is given must not depend on it.
        std::path::absolute(&joined).unwrap_or(joined)
    }

    fn check(&self, vpath: &str, expected: &[u8; 32]) -> Result<(), StoreError> {
        let bytes = fs::read(self.host(vpath)).map_err(|e| StoreError::Fs(FsError::Io(format!("{vpath}: {e}"))))?;
        if sha256(&bytes) != *expected {
            return Err(StoreError::PinMismatch { path: vpath.into() });
        }
        Ok(())
    }

    fn check_image(&self, spec: &LaunchSpec) -> Result<(), StoreError> {
        let missing = || StoreError::NotFound(format!("record of {}", spec.bin_path));
        let app = self.state.active_apps.get(&spec.app_name).ok_or_else(missing)?;
        let files = &self.state.store.get(&spec.store_id).ok_or_else(missing)?.file_hashes;
        let (_, image) = files
            .iter()
            .find(|(rel, _)| spec.bin_path == format!("/apps/{}/{rel}", spec.app_name))
            .ok_or_else(missing)?;
        self.check(&spec.bin_path, image)?;
        for (soname, _, pinned) in &app.lib_closure {
            self.check(&format!("{}/{soname}", spec.lib_dir), pinned)?;
        }
        Ok(())
    }
}

impl PkgLauncher for HostLauncher<'_> {
    /// Returns only if the program could not be started.
    fn launch(&mut self, spec: &LaunchSpec) -> Result<i32, StoreError> {
        self.check_image(spec)?;
        let mut cmd = Command::new(self.host(&spec.bin_path));
        cmd.args(self.args);
        if spec.has_pinned_libs {
            cmd.env(LIB_PATH, lib_path(&self.host(&spec.lib_dir)));
        }
        let err = cmd.exec();
        Err(StoreError::LaunchFailed(format!("{}: {err}", spec.bin_path)))
    }
}

/// The app's pinned libraries first, then what the session had.
fn lib_path(own: &Path) -> OsString {
    let mut out = own.as_os_str().to_owned();
    if let Some(inherited) = env::var_os(LIB_PATH).filter(|v| !v.is_empty()) {
        out.push(":");
        out.push(inherited);
    }
    out
}
