//! Host filesystem adapter implementing `PkgFs` strictly inside a sandboxed root
//! directory, emulating Nomad OS named forks via `.forks/<file>/<fork-name>`
//! exactly like `srv-fs` does on FAT/exFAT volumes.

use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use npkg_store::{FsError, PkgFs};

const FORKS_DIR: &str = ".forks";

pub struct HostFs {
    root: PathBuf,
}

impl HostFs {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, FsError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| FsError::Io(e.to_string()))?;
        let canonical = fs::canonicalize(&root).map_err(|e| FsError::Io(e.to_string()))?;
        Ok(Self { root: canonical })
    }

    fn resolve(&self, vpath: &str) -> Result<PathBuf, FsError> {
        if !vpath.starts_with('/') || vpath.bytes().any(|b| b == 0) {
            return Err(FsError::InvalidPath);
        }
        let mut out = self.root.clone();
        for comp in Path::new(&vpath[1..]).components() {
            match comp {
                Component::Normal(c) => out.push(c),
                Component::CurDir => continue,
                _ => return Err(FsError::InvalidPath),
            }
        }
        Ok(out)
    }

    fn fork_dir(&self, vpath: &str) -> Result<PathBuf, FsError> {
        let target = self.resolve(vpath)?;
        let parent = target.parent().ok_or(FsError::InvalidPath)?;
        let name = target.file_name().ok_or(FsError::InvalidPath)?;
        Ok(parent.join(FORKS_DIR).join(name))
    }

    fn fork_path(&self, vpath: &str, fork_name: &str) -> Result<PathBuf, FsError> {
        if fork_name.is_empty()
            || fork_name.contains('/')
            || fork_name.contains('\0')
            || fork_name == "."
            || fork_name == ".."
        {
            return Err(FsError::InvalidPath);
        }
        Ok(self.fork_dir(vpath)?.join(fork_name))
    }
}

fn map_io(e: std::io::Error) -> FsError {
    match e.kind() {
        std::io::ErrorKind::NotFound => FsError::NotFound,
        std::io::ErrorKind::AlreadyExists => FsError::AlreadyExists,
        std::io::ErrorKind::NotADirectory => FsError::NotDir,
        std::io::ErrorKind::IsADirectory => FsError::NotFile,
        _ => FsError::Io(e.to_string()),
    }
}

impl PkgFs for HostFs {
    fn mkdir_p(&mut self, path: &str) -> Result<(), FsError> {
        let p = self.resolve(path)?;
        fs::create_dir_all(p).map_err(map_io)
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        let p = self.resolve(path)?;
        fs::read(p).map_err(map_io)
    }

    fn file_size(&self, path: &str) -> Result<u64, FsError> {
        let p = self.resolve(path)?;
        fs::metadata(p).map(|m| m.len()).map_err(map_io)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let p = self.resolve(path)?;
        let mut f = fs::File::create(p).map_err(map_io)?;
        f.write_all(data).map_err(map_io)?;
        Ok(())
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> Result<(), FsError> {
        let sp = self.resolve(src)?;
        let dp = self.resolve(dst)?;
        fs::copy(sp, dp).map_err(map_io)?;
        Ok(())
    }

    fn remove_file(&mut self, path: &str) -> Result<(), FsError> {
        let p = self.resolve(path)?;
        fs::remove_file(p).map_err(map_io)?;
        if let Ok(fd) = self.fork_dir(path)
            && fd.exists()
        {
            let _ = fs::remove_dir_all(fd);
        }
        Ok(())
    }

    fn remove_dir_all(&mut self, path: &str) -> Result<(), FsError> {
        let p = self.resolve(path)?;
        if p == self.root {
            return Err(FsError::InvalidPath);
        }
        if p.is_file() {
            return self.remove_file(path);
        }
        fs::remove_dir_all(p).map_err(map_io)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        let sp = self.resolve(from)?;
        let dp = self.resolve(to)?;
        fs::rename(&sp, &dp).map_err(map_io)?;
        // Move sidecar forks alongside regular files (directories carry their own .forks/).
        if dp.is_file()
            && let (Ok(sfd), Ok(dfd)) = (self.fork_dir(from), self.fork_dir(to))
            && sfd.exists()
        {
            if let Some(parent) = dfd.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::remove_dir_all(&dfd);
            let _ = fs::rename(sfd, dfd);
        }
        Ok(())
    }

    fn list_dir(&self, path: &str) -> Result<Vec<String>, FsError> {
        let p = self.resolve(path)?;
        let mut names = Vec::new();
        for entry in fs::read_dir(p).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == FORKS_DIR {
                continue;
            }
            names.push(name);
        }
        names.sort();
        Ok(names)
    }

    fn exists(&self, path: &str) -> bool {
        self.resolve(path).is_ok_and(|p| p.exists())
    }

    fn is_dir(&self, path: &str) -> bool {
        self.resolve(path).is_ok_and(|p| p.is_dir())
    }

    fn fsync(&mut self, path: &str) -> Result<(), FsError> {
        let p = self.resolve(path)?;
        let f = fs::File::open(p).map_err(map_io)?;
        f.sync_all().map_err(map_io)
    }

    fn xset(&mut self, path: &str, name: &str, data: &[u8]) -> Result<(), FsError> {
        if !self.exists(path) {
            return Err(FsError::NotFound);
        }
        if !npkg_format::fork_fits(name, data.len()) {
            return Err(FsError::ForkTooLarge);
        }
        let fp = self.fork_path(path, name)?;
        if let Some(parent) = fp.parent() {
            fs::create_dir_all(parent).map_err(map_io)?;
        }
        // On Nomad the manifest fork is what makes a file launchable; a Linux
        // host asks for the mode bit.
        #[cfg(unix)]
        if name == npkg_format::MANIFEST_FORK {
            use std::os::unix::fs::PermissionsExt;
            let target = self.resolve(path)?;
            let mode = fs::metadata(&target).map_err(map_io)?.permissions().mode();
            fs::set_permissions(&target, fs::Permissions::from_mode(mode | 0o111)).map_err(map_io)?;
        }
        let mut f = fs::File::create(fp).map_err(map_io)?;
        f.write_all(data).map_err(map_io)?;
        f.sync_all().map_err(map_io)
    }

    fn xget(&self, path: &str, name: &str) -> Result<Vec<u8>, FsError> {
        if !self.exists(path) {
            return Err(FsError::NotFound);
        }
        let fp = self.fork_path(path, name)?;
        match fs::read(fp) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(FsError::NoFork),
            Err(e) => Err(map_io(e)),
        }
    }

    fn xlist(&self, path: &str) -> Result<Vec<String>, FsError> {
        if !self.exists(path) {
            return Err(FsError::NotFound);
        }
        let fd = self.fork_dir(path)?;
        if !fd.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(fd).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            out.push(entry.file_name().to_string_lossy().into_owned());
        }
        out.sort();
        Ok(out)
    }

    fn xremove(&mut self, path: &str, name: &str) -> Result<(), FsError> {
        if !self.exists(path) {
            return Err(FsError::NotFound);
        }
        let fp = self.fork_path(path, name)?;
        match fs::remove_file(fp) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(FsError::NoFork),
            Err(e) => Err(map_io(e)),
        }
    }
}
