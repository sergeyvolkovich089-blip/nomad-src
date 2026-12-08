//! The path plane — libposix's lexical half. The server refuses `.`
//! and `..` at its own boundary (a deliberate no-TOCTOU rule: it
//! never rewrites a wire path); the resolution is the **client's**
//! POSIX half, and it lives here.
//!
//! The rule is the lexical one (`. ` skipped, `..` pops the resolved
//! stack — the shape of naive path concatenation, musl's pre-kernel
//! half). The divergence from the full POSIX rule (`..` resolving
//! *physically* against symlinks, the openat walk) is documented in
//! docs/POSIX.md §3: intermediate symlink components are followed by
//! the server inside one step, so a `..` after a symlinked component
//! pops the *lexical* stack — the lexical rule is exact whenever the
//! path carries no symlink-before-`..` pairs, and the openat walk
//! round owns the rest.
//!
//! The limits are musl's (include/limits.h): `PATH_MAX` 4096,
//! `NAME_MAX` 255, `SYMLOOP_MAX` 40.

use crate::Errno;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The path budget (musl: 4096, NUL included in the count on Linux —
/// `ENAMETOOLONG` past it).
pub const PATH_MAX: usize = 4096;
/// One component's budget (musl: 255).
pub const NAME_MAX: usize = 255;
/// The trailing-symlink follow budget (musl: 40 → `ELOOP`).
pub const SYMLOOP_MAX: usize = 40;

/// One path's verdict: the resolved absolute components (no `.`,
/// no `..`, no empties — the lexical resolution's answer), or the
/// refusal (`ENOTDIR` when a `..` pops past the root, `EINVAL` for
/// an empty path, `ENAMETOOLONG` past either budget).
#[derive(Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The absolute path, retaining the leading `//` spelling of the root.
    pub abs: String,
}

/// Resolves `path` against `cwd` (the process's own absolute path,
/// `/`-led, already resolved itself): drops `.`, pops on `..`,
/// splits on `/`. A relative path rides `cwd`'s stack; an absolute
/// path starts its own.
pub fn resolve(path: &str, cwd: &str) -> Result<Resolved, Errno> {
    if path.is_empty() {
        return Err(Errno::InVal);
    }
    if path.len() >= PATH_MAX || cwd.len() >= PATH_MAX {
        return Err(Errno::NameTooLong);
    }
    let mut stack: Vec<&str> = Vec::new();
    let absolute = path.starts_with('/');
    let anchor = if absolute { path } else { cwd };
    let double_slash = anchor.starts_with("//") && !anchor.starts_with("///");
    if !absolute {
        for c in cwd.split('/').filter(|c| !c.is_empty()) {
            stack.push(c);
        }
    }
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                // A remote authority is the floor of its path. In
                // particular a remote lookup cannot become local here.
                if stack.len() != 1 || !stack[0].contains(':') {
                    stack.pop();
                }
            }
            c => {
                if c.len() > NAME_MAX {
                    return Err(Errno::NameTooLong);
                }
                stack.push(c);
            }
        }
    }
    // The two synthetic filesystems are routed by libposix and use a
    // single canonical prefix internally, including for //dev or //proc.
    let synthetic = matches!(stack.first(), Some(&"dev" | &"proc"));
    let mut abs = if double_slash && !synthetic {
        String::from("/")
    } else {
        String::new()
    };
    for c in &stack {
        abs.push('/');
        abs.push_str(c);
    }
    if stack.is_empty() {
        abs.push('/');
    }
    if abs.len() >= PATH_MAX {
        return Err(Errno::NameTooLong);
    }
    Ok(Resolved { abs })
}

/// Splits a resolved absolute path into `(parent, name)` — the
/// CREATE/REMOVE/RENAME plane's own split (the parent is `/`-led or
/// `/` itself; `name` is the final component). `/` itself refuses
/// `EINVAL` (there is no parent-of-root, no name-of-root).
pub fn split_parent(abs: &str) -> Result<(String, String), Errno> {
    debug_assert!(abs.starts_with('/'));
    if abs == "/" || abs == "//" {
        return Err(Errno::InVal);
    }
    let (parent, name) = match abs.rfind('/') {
        Some(0) => ("/", &abs[1..]),
        Some(1) if abs.starts_with("//") => ("//", &abs[2..]),
        Some(i) => (&abs[..i], &abs[i + 1..]),
        None => return Err(Errno::InVal),
    };
    Ok((parent.to_string(), name.to_string()))
}

/// Joins a parent path and one component (the trailing-symlink
/// follow's own walk: the target rides the link's parent).
pub fn join(parent: &str, name: &str) -> String {
    if parent == "/" || parent == "//" {
        format!("{parent}{name}")
    } else {
        format!("{parent}/{name}")
    }
}

/// `to_string` for the C surface (NUL-terminated, the length checked
/// against `PATH_MAX` by the caller — the conversion's own word).
pub fn to_cstring(s: &str) -> String {
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lexical resolution: `.` skipped, `..` popped, an absolute
    /// path ignoring the cwd, a relative riding it.
    #[test]
    fn the_lexical_resolution_drops_dots() {
        assert_eq!(resolve("/a/b/c", "/x").unwrap().abs, "/a/b/c");
        assert_eq!(resolve("b/c", "/a").unwrap().abs, "/a/b/c");
        assert_eq!(resolve("/a/./b//c", "/").unwrap().abs, "/a/b/c");
        assert_eq!(resolve("/a/b/../c", "/").unwrap().abs, "/a/c");
        assert_eq!(resolve("../c", "/a/b").unwrap().abs, "/a/c");
        // `..` past the root stays at the root (POSIX/Linux's rule).
        assert_eq!(resolve("../../c", "/").unwrap().abs, "/c");
        assert_eq!(resolve("..", "/a/b").unwrap().abs, "/a");
        assert_eq!(resolve("../..", "/a").unwrap().abs, "/");
        assert_eq!(resolve("/", "/a").unwrap().abs, "/");
        assert_eq!(resolve(".", "/a/b").unwrap().abs, "/a/b");
    }

    /// The budgets: `PATH_MAX`/`NAME_MAX` refuse `ENAMETOOLONG`, an
    /// empty path refuses `EINVAL`.
    #[test]
    fn the_budgets_refuse() {
        assert_eq!(resolve("", "/").unwrap_err(), Errno::InVal);
        let long_name = "a".repeat(NAME_MAX + 1);
        assert_eq!(
            resolve(&format!("/{long_name}"), "/").unwrap_err(),
            Errno::NameTooLong
        );
        let deep: String = (0..900).map(|i| format!("/dir{i}")).collect();
        assert!(deep.len() >= PATH_MAX);
        assert_eq!(resolve(&deep, "/").unwrap_err(), Errno::NameTooLong);
    }

    /// The parent split: the CREATE/REMOVE plane's own cut.
    #[test]
    fn the_parent_split() {
        assert_eq!(
            split_parent("/a/b/c").unwrap(),
            ("/a/b".to_string(), "c".to_string())
        );
        assert_eq!(
            split_parent("/top").unwrap(),
            ("/".to_string(), "top".to_string())
        );
        assert_eq!(split_parent("/").unwrap_err(), Errno::InVal);
    }

    /// The join: the symlink-follow's own walk.
    #[test]
    fn the_join_rides_the_parent() {
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(join("/a/b", "x"), "/a/b/x");
    }

    #[test]
    fn double_slash_survives_lookup_creation_and_cwd() {
        assert_eq!(
            resolve("//system/configs/fs.db", "/").unwrap().abs,
            "//system/configs/fs.db"
        );
        assert_eq!(
            resolve("../user/note", "//apps/system").unwrap().abs,
            "//apps/user/note"
        );
        assert_eq!(resolve("../../..", "//apps/user").unwrap().abs, "//");
        assert_eq!(resolve("///system", "//home").unwrap().abs, "/system");
        assert_eq!(
            split_parent("//home").unwrap(),
            ("//".into(), "home".into())
        );
        assert_eq!(split_parent("//"), Err(Errno::InVal));
        assert_eq!(join("//", "home"), "//home");
    }

    #[test]
    fn remote_paths_keep_their_authority_and_root_aliases_route_synthetic_paths() {
        assert_eq!(resolve("/9p:host:564/sub/../../note", "/").unwrap().abs, "/9p:host:564/note");
        assert_eq!(resolve("../note", "/9p:host:564").unwrap().abs, "/9p:host:564/note");
        assert_eq!(resolve("//dev/null", "/").unwrap().abs, "/dev/null");
        assert_eq!(resolve("//proc/mounts", "/").unwrap().abs, "/proc/mounts");
        assert_eq!(resolve("/flash/../tmp", "/").unwrap().abs, "/tmp");
    }
}
