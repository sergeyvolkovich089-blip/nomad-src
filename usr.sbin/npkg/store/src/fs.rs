//! HLFS-compatible filesystem seam (`PkgFs`) — strictly NO symlinks, NO hardlinks.
//! Supports named forks (`xset`/`xget`/`xlist`/`xremove`), server-side copy (`copy_file`),
//! atomic rename, and `fsync`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    NotFound,
    AlreadyExists,
    NotDir,
    NotFile,
    NoFork,
    InvalidPath,
    /// `name NUL value` does not fit the page a fork is stored from.
    ForkTooLarge,
    Io(String),
}

impl core::fmt::Display for FsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotFound => f.write_str("file or directory not found"),
            Self::AlreadyExists => f.write_str("already exists"),
            Self::NotDir => f.write_str("not a directory"),
            Self::NotFile => f.write_str("not a file"),
            Self::NoFork => f.write_str("named fork not found"),
            Self::InvalidPath => f.write_str("invalid path"),
            Self::ForkTooLarge => f.write_str("fork exceeds 4096 bytes with its name"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

pub trait PkgFs {
    fn mkdir_p(&mut self, path: &str) -> Result<(), FsError>;
    fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError>;
    fn file_size(&self, path: &str) -> Result<u64, FsError> {
        Ok(self.read_file(path)?.len() as u64)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError>;
    fn copy_file(&mut self, src: &str, dst: &str) -> Result<(), FsError>;
    fn remove_file(&mut self, path: &str) -> Result<(), FsError>;
    /// Removes a folder with everything in it, or a single file.
    fn remove_dir_all(&mut self, path: &str) -> Result<(), FsError>;
    fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError>;
    fn list_dir(&self, path: &str) -> Result<Vec<String>, FsError>;
    fn exists(&self, path: &str) -> bool;
    fn is_dir(&self, path: &str) -> bool;
    fn fsync(&mut self, path: &str) -> Result<(), FsError>;
    /// Sets a named fork. Every implementation refuses what `srv-fs` would
    /// (`npkg_format::fork_fits`), so host tests see the same limit.
    fn xset(&mut self, path: &str, name: &str, data: &[u8]) -> Result<(), FsError>;
    fn xget(&self, path: &str, name: &str) -> Result<Vec<u8>, FsError>;
    fn xlist(&self, path: &str) -> Result<Vec<String>, FsError>;
    fn xremove(&mut self, path: &str, name: &str) -> Result<(), FsError>;
}

/// Normalizes an absolute path strictly for `MemFs`.
fn norm_path(path: &str) -> Result<String, FsError> {
    if !path.starts_with('/') || path.bytes().any(|b| b == 0) {
        return Err(FsError::InvalidPath);
    }
    if path == "/" {
        return Ok(String::from("/"));
    }
    let mut parts = Vec::new();
    for c in path.split('/') {
        if c.is_empty() {
            continue;
        }
        if c == "." || c == ".." {
            return Err(FsError::InvalidPath);
        }
        parts.push(c);
    }
    let mut out = String::new();
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

fn parent_of(norm: &str) -> Option<String> {
    if norm == "/" {
        return None;
    }
    let idx = norm.rfind('/')?;
    if idx == 0 {
        Some(String::from("/"))
    } else {
        Some(String::from(&norm[..idx]))
    }
}

#[derive(Clone, Debug)]
struct MemFile {
    data: Vec<u8>,
    forks: BTreeMap<String, Vec<u8>>,
}

/// In-memory HLFS-like filesystem for `no_std` unit & integration tests.
#[derive(Clone, Debug)]
pub struct MemFs {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, MemFile>,
    /// Optional prefix-matching fault injector for testing rollback atomicity.
    pub fail_write_prefix: Option<String>,
    pub fail_rename_prefix: Option<String>,
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemFs {
    pub fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::from("/"));
        Self {
            dirs,
            files: BTreeMap::new(),
            fail_write_prefix: None,
            fail_rename_prefix: None,
        }
    }
}

impl PkgFs for MemFs {
    fn mkdir_p(&mut self, path: &str) -> Result<(), FsError> {
        let norm = norm_path(path)?;
        if self.files.contains_key(&norm) {
            return Err(FsError::NotDir);
        }
        if norm == "/" {
            return Ok(());
        }
        let mut cur = String::new();
        for comp in norm[1..].split('/') {
            cur.push('/');
            cur.push_str(comp);
            if self.files.contains_key(&cur) {
                return Err(FsError::NotDir);
            }
            self.dirs.insert(cur.clone());
        }
        Ok(())
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        let norm = norm_path(path)?;
        if self.dirs.contains(&norm) {
            return Err(FsError::NotFile);
        }
        self.files
            .get(&norm)
            .map(|f| f.data.clone())
            .ok_or(FsError::NotFound)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let norm = norm_path(path)?;
        if let Some(prefix) = &self.fail_write_prefix
            && norm.starts_with(prefix.as_str())
        {
            return Err(FsError::Io(String::from("injected write failure")));
        }
        if self.dirs.contains(&norm) {
            return Err(FsError::NotFile);
        }
        if let Some(parent) = parent_of(&norm)
            && !self.dirs.contains(&parent)
        {
            return Err(FsError::NotFound);
        }
        let entry = self.files.entry(norm).or_insert_with(|| MemFile {
            data: Vec::new(),
            forks: BTreeMap::new(),
        });
        entry.data.clear();
        entry.data.extend_from_slice(data);
        Ok(())
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> Result<(), FsError> {
        let data = self.read_file(src)?;
        self.write_file(dst, &data)
    }

    fn remove_file(&mut self, path: &str) -> Result<(), FsError> {
        let norm = norm_path(path)?;
        if self.dirs.contains(&norm) {
            return Err(FsError::NotFile);
        }
        self.files.remove(&norm).map(|_| ()).ok_or(FsError::NotFound)
    }

    fn remove_dir_all(&mut self, path: &str) -> Result<(), FsError> {
        let norm = norm_path(path)?;
        if norm == "/" {
            return Err(FsError::InvalidPath);
        }
        if !self.dirs.contains(&norm) && !self.files.contains_key(&norm) {
            return Err(FsError::NotFound);
        }
        if self.files.contains_key(&norm) {
            self.files.remove(&norm);
            return Ok(());
        }
        let prefix = alloc::format!("{norm}/");
        self.dirs.retain(|d| d != &norm && !d.starts_with(&prefix));
        self.files.retain(|f, _| !f.starts_with(&prefix));
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        let src = norm_path(from)?;
        let dst = norm_path(to)?;
        if let Some(prefix) = &self.fail_rename_prefix
            && (src.starts_with(prefix.as_str()) || dst.starts_with(prefix.as_str()))
        {
            return Err(FsError::Io(String::from("injected rename failure")));
        }
        if let Some(parent) = parent_of(&dst)
            && !self.dirs.contains(&parent)
        {
            return Err(FsError::NotFound);
        }
        if let Some(file) = self.files.remove(&src) {
            if self.dirs.contains(&dst) {
                self.files.insert(src, file);
                return Err(FsError::NotFile);
            }
            self.files.insert(dst, file);
            return Ok(());
        }
        if self.dirs.contains(&src) {
            if self.files.contains_key(&dst) {
                return Err(FsError::NotDir);
            }
            if self.dirs.contains(&dst) {
                // Remove empty destination dir or refuse if non-empty.
                let dp = alloc::format!("{dst}/");
                let has_child = self.dirs.iter().any(|d| d.starts_with(&dp))
                    || self.files.keys().any(|f| f.starts_with(&dp));
                if has_child {
                    return Err(FsError::AlreadyExists);
                }
                self.dirs.remove(&dst);
            }
            let src_prefix = alloc::format!("{src}/");
            let move_dirs: Vec<String> = self
                .dirs
                .iter()
                .filter(|d| *d == &src || d.starts_with(&src_prefix))
                .cloned()
                .collect();
            for d in move_dirs {
                self.dirs.remove(&d);
                let tail = &d[src.len()..];
                self.dirs.insert(alloc::format!("{dst}{tail}"));
            }
            let move_files: Vec<(String, MemFile)> = self
                .files
                .iter()
                .filter(|(k, _)| k.starts_with(&src_prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (k, v) in move_files {
                self.files.remove(&k);
                let tail = &k[src.len()..];
                self.files.insert(alloc::format!("{dst}{tail}"), v);
            }
            return Ok(());
        }
        Err(FsError::NotFound)
    }

    fn list_dir(&self, path: &str) -> Result<Vec<String>, FsError> {
        let norm = norm_path(path)?;
        if !self.dirs.contains(&norm) {
            return Err(if self.files.contains_key(&norm) {
                FsError::NotDir
            } else {
                FsError::NotFound
            });
        }
        let prefix = if norm == "/" {
            String::from("/")
        } else {
            alloc::format!("{norm}/")
        };
        let mut names = BTreeSet::new();
        for d in &self.dirs {
            if let Some(rest) = d.strip_prefix(&prefix)
                && !rest.is_empty()
                && let Some(first) = rest.split('/').next()
            {
                names.insert(String::from(first));
            }
        }
        for f in self.files.keys() {
            if let Some(rest) = f.strip_prefix(&prefix)
                && !rest.is_empty()
                && let Some(first) = rest.split('/').next()
            {
                names.insert(String::from(first));
            }
        }
        Ok(names.into_iter().collect())
    }

    fn exists(&self, path: &str) -> bool {
        let Ok(norm) = norm_path(path) else {
            return false;
        };
        self.dirs.contains(&norm) || self.files.contains_key(&norm)
    }

    fn is_dir(&self, path: &str) -> bool {
        let Ok(norm) = norm_path(path) else {
            return false;
        };
        self.dirs.contains(&norm)
    }

    fn fsync(&mut self, path: &str) -> Result<(), FsError> {
        let norm = norm_path(path)?;
        if !self.dirs.contains(&norm) && !self.files.contains_key(&norm) {
            return Err(FsError::NotFound);
        }
        Ok(())
    }

    fn xset(&mut self, path: &str, name: &str, data: &[u8]) -> Result<(), FsError> {
        let norm = norm_path(path)?;
        let file = self.files.get_mut(&norm).ok_or(FsError::NotFound)?;
        if !npkg_format::fork_fits(name, data.len()) {
            return Err(FsError::ForkTooLarge);
        }
        file.forks.insert(String::from(name), data.to_vec());
        Ok(())
    }

    fn xget(&self, path: &str, name: &str) -> Result<Vec<u8>, FsError> {
        let norm = norm_path(path)?;
        let file = self.files.get(&norm).ok_or(FsError::NotFound)?;
        file.forks.get(name).cloned().ok_or(FsError::NoFork)
    }

    fn xlist(&self, path: &str) -> Result<Vec<String>, FsError> {
        let norm = norm_path(path)?;
        let file = self.files.get(&norm).ok_or(FsError::NotFound)?;
        Ok(file.forks.keys().cloned().collect())
    }

    fn xremove(&mut self, path: &str, name: &str) -> Result<(), FsError> {
        let norm = norm_path(path)?;
        let file = self.files.get_mut(&norm).ok_or(FsError::NotFound)?;
        file.forks.remove(name).map(|_| ()).ok_or(FsError::NoFork)
    }
}
