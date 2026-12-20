use crate::ffi::{OsStr, OsString};
use crate::path::{Path, PathBuf};
use crate::{fmt, io};

pub fn getcwd() -> io::Result<PathBuf> {
    let mut buf = [0u8; nomad_rt::fs::PAGE];
    let n = nomad_rt::process::cwd(&mut buf)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(PathBuf::from(unsafe { OsString::from_encoded_bytes_unchecked(buf[..n].to_vec()) }))
}

pub fn chdir(p: &Path) -> io::Result<()> {
    crate::sys::fs::nomad::change_dir(p)
}

// The native SDK uses colon-separated search paths and slash paths.
pub struct SplitPaths<'a>(crate::slice::Split<'a, u8, fn(&u8) -> bool>);

pub fn split_paths(paths: &OsStr) -> SplitPaths<'_> {
    SplitPaths(paths.as_encoded_bytes().split((|b: &u8| *b == b':') as fn(&u8) -> bool))
}
impl Iterator for SplitPaths<'_> {
    type Item = PathBuf;
    fn next(&mut self) -> Option<PathBuf> {
        self.0.next().map(|p| PathBuf::from(unsafe { OsString::from_encoded_bytes_unchecked(p.to_vec()) }))
    }
}
#[derive(Debug)]
pub struct JoinPathsError;
impl fmt::Display for JoinPathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("path segment contains separator ':'")
    }
}
impl crate::error::Error for JoinPathsError {}
pub fn join_paths<I: Iterator<Item = T>, T: AsRef<OsStr>>(paths: I) -> Result<OsString, JoinPathsError> {
    let mut out = Vec::new();
    for (i, path) in paths.enumerate() {
        let bytes = path.as_ref().as_encoded_bytes();
        if bytes.contains(&b':') { return Err(JoinPathsError); }
        if i > 0 { out.push(b':'); }
        out.extend_from_slice(bytes);
    }
    Ok(unsafe { OsString::from_encoded_bytes_unchecked(out) })
}
pub fn temp_dir() -> PathBuf {
    crate::env::var_os("TMPDIR").filter(|p| !p.is_empty()).map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}
pub fn home_dir() -> Option<PathBuf> {
    crate::env::var_os("HOME").filter(|p| !p.is_empty()).map(PathBuf::from)
}
pub fn current_exe() -> io::Result<PathBuf> {
    // argv[0] is caller-controlled, not a trustworthy executable path.
    crate::sys::pal::unsupported()
}
