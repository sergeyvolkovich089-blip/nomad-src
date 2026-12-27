//! `PkgLauncher` over `srv-exec`.
//!
//! `npkg` is itself an application, so a launch conveys nothing: `srv-exec`
//! takes the caller's own FS session and pool, and gives the child a clone of
//! that session, namespace included. Binding `/apps/<app>/lib` over `/lib` here
//! is therefore what isolates the child's libraries.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use nomad::birth;
use npkg_store::{LaunchSpec, PkgLauncher, StoreError};
use permabi::{
    PM_OK, PM_OP_ARGV, PM_OP_ARGV_RESET, PM_OP_LAUNCH, PM_OP_WAIT, PM_PID_FIRST, PM_PID_MAX, PM_WAIT_FLAG_NOHANG,
};

use crate::real::{LANE_EXEC, NomadFs, Own, PageConn};

pub struct NomadLauncher<'a> {
    fs: &'a NomadFs,
    exec: PageConn,
}

fn failed(what: &str) -> StoreError {
    StoreError::LaunchFailed(String::from(what))
}

impl<'a> NomadLauncher<'a> {
    /// `fs` must be the process's own `fs` door: the child inherits its namespace.
    pub fn connect(fs: &'a NomadFs, exec_service: u64, own: Own) -> Option<Self> {
        Some(Self { fs, exec: PageConn::open(exec_service, own, LANE_EXEC)? })
    }

    fn call(&mut self, op: u64, a: u64, b: u64) -> Result<(u64, u64), StoreError> {
        match self.exec.exchange([op, a, b], None) {
            Some([_, PM_OK, r0, r1]) => Ok((r0, r1)),
            Some([_, status, detail, _]) => {
                Err(StoreError::LaunchFailed(format!("srv-exec op {op}: status {status}, detail {detail:#x}")))
            }
            None => Err(failed("no answer from srv-exec")),
        }
    }

    fn start(&mut self, blob: &[u8], image: u64) -> Result<u64, StoreError> {
        self.call(PM_OP_ARGV_RESET, 0, 0)?;
        for chunk in blob.chunks(16) {
            let mut row = [0u8; 16];
            row[..chunk.len()].copy_from_slice(chunk);
            let row = u128::from_le_bytes(row);
            self.call(PM_OP_ARGV, row as u64, (row >> 64) as u64)?;
        }
        // The manifest rides the image's own fork: one handle for both.
        let (pid, _) = self.call(PM_OP_LAUNCH, image, image)?;
        if !(PM_PID_FIRST..=PM_PID_MAX).contains(&pid) {
            return Err(failed("srv-exec answered no pid"));
        }
        Ok(pid)
    }
}

impl PkgLauncher for NomadLauncher<'_> {
    fn launch(&mut self, spec: &LaunchSpec) -> Result<i32, StoreError> {
        let args: Vec<&[u8]> = spec.args.iter().map(|s| s.as_bytes()).collect();
        let env: Vec<&[u8]> = spec.env.iter().map(|s| s.as_bytes()).collect();
        let mut blob = [0u8; permabi::PM_ARGV_MAX];
        let len = birth::encode(&args, &env, &spec.cwd, &mut blob)
            .map_err(|_| failed("arguments do not fit the launch record"))?;

        if spec.has_pinned_libs {
            self.fs.mount(&spec.lib_dir, "/lib")?;
        }
        let image = self.fs.open(&spec.bin_path)?;
        let started = self.start(&blob[..len], image);
        self.fs.close(image);
        let pid = match started {
            Ok(pid) => pid,
            Err(e) => {
                let _ = self.call(PM_OP_ARGV_RESET, 0, 0);
                return Err(e);
            }
        };
        loop {
            let (reaped, word) = self.call(PM_OP_WAIT, pid, PM_WAIT_FLAG_NOHANG)?;
            if reaped != 0 {
                return Ok((word & 0xff) as i32);
            }
            nomad::task::task_yield();
        }
    }
}
