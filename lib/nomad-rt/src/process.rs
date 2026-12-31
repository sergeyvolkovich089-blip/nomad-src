//! Process-local native path context shared by the language PALs.
//! Birth cwd is a name in the granted FS namespace, not extra authority.
use crate::fs::{PAGE, wire};
use crate::lock::Lock;
use nomad::host::OneOf;

pub(crate) struct Cwd { bytes: [u8; PAGE], len: usize }
pub(crate) static CWD: OneOf<Lock<Cwd>> = OneOf::new(Lock::new({
    let mut bytes = [0u8; PAGE];
    bytes[0] = b'/';
    Cwd { bytes, len: 1 }
}));

pub(crate) fn adopt(path: &str) {
    // Birth::parse already checked the canonical pathname shape.
    replace_cwd(path);
}

pub(crate) fn replace_cwd(path: &str) {
    debug_assert!(nomad::birth::valid_cwd(path));
    CWD.with(|c| {
        c.len = path.len();
        c.bytes[..c.len].copy_from_slice(path.as_bytes());
        c.bytes[c.len] = 0;
    });
}

/// Snapshot the process working directory. Output includes a NUL.
pub fn cwd(out: &mut [u8]) -> Result<usize, u64> {
    CWD.with(|c| {
        if out.len() <= c.len { return Err(wire::FS_E_BOUNDS); }
        out[..=c.len].copy_from_slice(&c.bytes[..=c.len]);
        Ok(c.len)
    })
}

/// Make a path absolute without cancelling any components (symlink/..).
pub fn absolute(path: &str, out: &mut [u8]) -> Result<usize, u64> {
    if path.is_empty() { return Err(wire::FS_E_NOT_FOUND); }
    if path.as_bytes().contains(&0) { return Err(wire::FS_E_BAD_PATH); }
    CWD.with(|c| {
        let prefix = if path.starts_with('/') { 0 } else { c.len };
        let sep = usize::from(prefix > 1);
        let n = prefix.checked_add(sep).and_then(|n| n.checked_add(path.len()))
            .ok_or(wire::FS_E_NAME_TOO_LONG)?;
        if n >= out.len() || n >= PAGE { return Err(wire::FS_E_NAME_TOO_LONG); }
        out[..prefix].copy_from_slice(&c.bytes[..prefix]);
        if sep != 0 { out[prefix] = b'/'; }
        out[prefix + sep..n].copy_from_slice(path.as_bytes());
        out[n] = 0;
        Ok(n)
    })
}
