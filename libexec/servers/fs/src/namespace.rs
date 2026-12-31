//! The VFS bind table ported from nvfs (the Plan 9
//! shape: every bind mounts `(prefix → root, backing)`; resolve picks
//! the longest prefix), with nvfs's "connection index" re-pointed at
//! the backend table: the namespace *is* the mount table.
//!
//! Bind semantics are v0.1's, exactly as nvfs shipped them: a rebind
//! of the same prefix replaces the previous binding ("instead"); union
//! stacks (before/after) are a later seam (nvfs's v0.2 roadmap item,
//! unchanged). `normalize` is the lexical filter it was in nvfs — it
//! drops `.`/`..` for *trusted* inputs (binding roots come from Init's
//! bind calls, not the wire); the walk plane rejects dot components at
//! the request boundary instead.
//!
//! In the full design this table is what a sessiond ticket would roam
//! (the namespace serializes into the ticket — the roaming template of
//! a per-process view); locally Init's wiring builds it per brand.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv6Addr;

/// The authority is one mount name. IPv6 host literals use brackets.
pub fn valid_authority(name: &str) -> bool {
    let Some((protocol, host_port)) = name.split_once(':') else {
        return false;
    };
    let Some((host, port)) = host_port.rsplit_once(':') else {
        return false;
    };
    let host_valid = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    };
    protocol
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && protocol
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
        && host_valid
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// Where it mounts, e.g. "/net" or "/" (normalized).
    pub prefix: String,
    /// The path inside the target backing, e.g. "/" or "/remote/net"
    /// (normalized).
    pub root: String,
    /// The backing's index in the server's backend table.
    pub backend: usize,
}

/// Canonicalize paths for the bind table. Both `//` and the compatibility
/// spelling `/` address the same root and use the same binding checks.
pub fn normalize(path: &str) -> String {
    let mut p = String::from("/");
    for c in path.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            continue;
        }
        if p.len() > 1 {
            p.push('/');
        }
        p.push_str(c);
    }
    p
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Namespace {
    bindings: Vec<Binding>,
    /// A stamp unique to this binding set (process-wide counter, fresh
    /// on every change): equal stamps mean equal bindings, so a cached
    /// listing that merged the mounts stays valid while it holds.
    epoch: u64,
}

static EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn next_epoch() -> u64 {
    EPOCH.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

impl Namespace {
    pub fn new() -> Self {
        Namespace {
            bindings: Vec::new(),
            epoch: next_epoch(),
        }
    }

    /// The binding set's stamp (see the field).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Component count of a prefix — the longest-prefix ordering key.
    fn depth(prefix: &str) -> usize {
        prefix.split('/').filter(|c| !c.is_empty()).count()
    }

    /// Add a binding. A rebind of the same prefix replaces the
    /// previous one ("instead" semantics — a service restart under the
    /// same name re-points the tree).
    pub fn bind(&mut self, prefix: &str, root: &str, backend: usize) {
        let prefix = normalize(prefix);
        let root = normalize(root);
        self.epoch = next_epoch();
        self.bindings.retain(|b| b.prefix != prefix);
        self.bindings.push(Binding {
            prefix,
            root,
            backend,
        });
        // deepest first: resolve is a linear scan then
        self.bindings
            .sort_by(|a, b| Self::depth(&b.prefix).cmp(&Self::depth(&a.prefix)));
    }

    pub fn unbind(&mut self, prefix: &str) -> bool {
        let prefix = normalize(prefix);
        self.epoch = next_epoch();
        let before = self.bindings.len();
        self.bindings.retain(|b| b.prefix != prefix);
        before != self.bindings.len()
    }

    pub fn bindings(&self) -> &[Binding] {
        &self.bindings
    }

    pub(crate) fn unbind_backend(&mut self, backend: usize) {
        self.epoch = next_epoch();
        self.bindings.retain(|b| b.backend != backend);
    }

    /// Resolve a path: the most specific binding that contains it, and
    /// the remainder below the prefix (`/` when the path *is* the
    /// prefix). Local paths fall back to the root binding.
    pub fn resolve(&self, path: &str) -> Option<(&Binding, String)> {
        let path = normalize(path);
        let first = component(&path);
        let authority = first.contains(':');
        if authority && !valid_authority(first) {
            return None;
        }
        for b in &self.bindings {
            // A remote address can resolve only through a binding of
            // its authority. It cannot fall through to a local file.
            if authority && component(&b.prefix) != first {
                continue;
            }
            if b.prefix == "/" {
                return Some((b, path));
            }
            if path == b.prefix {
                return Some((b, String::from("/")));
            }
            if path.starts_with(&alloc::format!("{}/", b.prefix)) {
                let rest = &path[b.prefix.len()..];
                return Some((b, String::from(rest)));
            }
        }
        None
    }
}

fn component(path: &str) -> &str {
    path[1..].split('/').next().unwrap_or("")
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn longest_prefix_wins() {
        let mut ns = Namespace::new();
        ns.bind("/", "/remote/root", 0);
        ns.bind("/net", "/remote/net", 1);
        ns.bind("/net/tcp", "/remote/tcp", 2);

        let (b, rest) = ns.resolve("/net/tcp/0/data").unwrap();
        assert_eq!(b.backend, 2);
        assert_eq!(rest, String::from("/0/data"));

        let (b, _) = ns.resolve("/net/udp").unwrap();
        assert_eq!(b.backend, 1);

        let (b, rest) = ns.resolve("/home/file.txt").unwrap();
        assert_eq!(b.backend, 0);
        assert_eq!(rest, String::from("/home/file.txt"));

        let (b, rest) = ns.resolve("/net").unwrap();
        assert_eq!(b.backend, 1);
        assert_eq!(rest, String::from("/"));
    }

    #[test]
    fn rebind_replaces() {
        let mut ns = Namespace::new();
        ns.bind("/x", "/a", 0);
        ns.bind("/x", "/b", 1);
        assert_eq!(ns.bindings().len(), 1);
        assert_eq!(ns.bindings()[0].root, String::from("/b"));
        assert!(ns.unbind("/x"));
        assert!(!ns.unbind("/x"));
    }

    #[test]
    fn normalize_paths() {
        assert_eq!(normalize("/a//b/"), String::from("/a/b"));
        // The lexical filter drops "." and ".." — for trusted prefixes
        // (bind roots); the walk plane rejects them at the boundary.
        assert_eq!(normalize("a/./b/../c"), String::from("/a/b/c"));
        assert_eq!(normalize("/"), String::from("/"));
        assert_eq!(normalize(""), String::from("/"));
    }

    #[test]
    fn resolve_without_root_binding() {
        let mut ns = Namespace::new();
        ns.bind("/x", "/r", 0);
        assert!(ns.resolve("/other").is_none());
    }

    #[test]
    fn depth_orders_the_scan() {
        let mut ns = Namespace::new();
        ns.bind("/", "/", 0);
        ns.bind("/net", "/rn", 1);
        // The deepest binding sits first — resolve's first hit wins.
        assert_eq!(ns.bindings()[0].prefix, String::from("/net"));
    }
}
