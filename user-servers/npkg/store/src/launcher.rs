//! Launch seam for isolated `/apps/<app>` execution with per-session `/lib` bind-mount.

use alloc::string::String;
use alloc::vec::Vec;

use crate::StoreError;

/// Specification produced by `StoreEngine::prepare_launch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchSpec {
    pub app_name: String,
    pub store_id: String,
    pub bin_path: String,
    /// Path to the app's isolated library directory (`/apps/<app>/lib`),
    /// bind-mounted over `/lib` in the cloned FS session via `FS_OP_MOUNT`.
    pub lib_dir: String,
    pub has_pinned_libs: bool,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
}

pub trait PkgLauncher {
    fn launch(&mut self, spec: &LaunchSpec) -> Result<i32, StoreError>;
}

/// Test launcher that records every launch spec for assertions.
#[derive(Clone, Debug, Default)]
pub struct MockLauncher {
    pub launched: Vec<LaunchSpec>,
    pub exit_code: i32,
}

impl PkgLauncher for MockLauncher {
    fn launch(&mut self, spec: &LaunchSpec) -> Result<i32, StoreError> {
        self.launched.push(spec.clone());
        Ok(self.exit_code)
    }
}
