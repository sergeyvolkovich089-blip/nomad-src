//! The /proc emulation — the synthetic process tree. `/proc` does
//! not exist on any server (no process-registry plane exists in
//! nomad — the kernel's ProcessTable is internal, init's keeper
//! table is private), so this module IS the tree: the fixed nodes a
//! process can honestly answer about **itself**, plus the machine's
//! own facts. When the process round lands (the init ENUM plane or a
//! proper process server), the per-pid subtrees grow on this same
//! seam — the [`ProcFacts`] trait is the whole boundary.
//!
//! ```text
//! /proc/self/cmdline      NUL-separated argv (the Environ store's twin)
//! /proc/self/environ     NUL-separated envp (the Environ store's own row)
//! /proc/self/status      a named-column page (pid, cwd, fds — the
//!                         in-process words a tool wants)
//! /proc/self/            the dir itself
//! /proc/uptime           one line, seconds with two decimals
//! /proc/version          the build's own word
//! /proc/mounts           the namespace router's own table, texted
//! /proc/                 the dir itself
//! ```
//!
//! Every node is read-only (`EROFS` on the mutating words), every
//! read is generated at `read(2)` time (the sizes the stat plane
//! reports are the rendered lengths — the facts are snapshot-honest
//! for stat and byte-honest for read; the divergence between the
//! two is one fact-query apart and documented).
//!
//! **The honest scope**: no `/proc/<pid>` for other processes (no
//! pid plane), no `maps` (no mmap round yet), no `fd/` (the fd
//! table's own walk — the next round's item). The tree says what it
//! serves and serves what it says.

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::stat::{S_IFREG, Stat};
use crate::table::OpenFile;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The facts seam — everything the synthetic tree answers about the
/// process and the machine. The target's adapter draws on the
/// Environ store, the Clock plane and the namespace router's own
/// table; the host battery feeds a fake.
pub trait ProcFacts {
    /// `argv` as NUL-separated bytes (`cmdline`'s own shape).
    fn cmdline(&self) -> Vec<u8>;

    /// `envp` as NUL-separated bytes (`environ`'s own shape — the
    /// Environ store's render).
    fn environ(&self) -> Vec<u8>;

    /// The uptime in milliseconds (`uptime`'s own clock word).
    fn uptime_ms(&self) -> u64;

    /// The build's version word (`version`'s own line).
    fn version(&self) -> String;

    /// The mounted table, one line per mount (`mounts`' own row —
    /// the namespace router's text: `dev on /dev type devfs` …).
    fn mounts(&self) -> String;

    /// The self status page (the named columns below).
    fn status(&self) -> String;
}

/// One snapshot of the facts ([`Cx::facts`]).
pub struct Facts {
    pub cmdline: Vec<u8>,
    pub env: Vec<u8>,
    pub uptime_ms: u64,
    pub pid: u64,
    pub cwd: String,
    pub fds: usize,
}

impl ProcFacts for Facts {
    fn cmdline(&self) -> Vec<u8> {
        self.cmdline.clone()
    }
    fn environ(&self) -> Vec<u8> {
        self.env.clone()
    }
    fn uptime_ms(&self) -> u64 {
        self.uptime_ms
    }
    fn version(&self) -> String {
        format!("nomad libposix v2 (pid {})\n", self.pid)
    }
    fn mounts(&self) -> String {
        "none on /dev type devfs\nnone on /proc type procfs\n".to_string()
    }
    fn status(&self) -> String {
        format!("pid: {}\ncwd: {}\nfds: {}\n", self.pid, self.cwd, self.fds)
    }
}

/// An open file of `/proc`: every read renders it anew.
#[derive(Debug)]
pub struct ProcFile {
    path: String,
}

impl ProcFile {
    /// A fresh description of the file at `abs` ([`ProcFs::is_file`]).
    pub fn open(abs: &str, flags: i32, cx: &mut Cx) -> OpenFile {
        let node = Self { path: abs.to_string() };
        let file = OpenFile::object(node, fs::FS_KIND_FILE, flags);
        file.size.set(ProcFs.size_of(abs, &cx.facts()).unwrap_or(0));
        file
    }
}

impl FileOps for ProcFile {
    fn read(&self, file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        let bytes = ProcFs.render(&self.path, &cx.facts())?;
        let off = (file.cursor.get() as usize).min(bytes.len());
        let n = (bytes.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&bytes[off..off + n]);
        file.advance(n as u64);
        Ok(n)
    }

    fn write(&self, _file: &OpenFile, _cx: &mut Cx, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::RoFs)
    }

    fn stat(&self, _file: &OpenFile, cx: &mut Cx) -> Result<Stat, Errno> {
        ProcFs::file_stat(&self.path, &cx.facts())
    }

    fn poll(&self, _file: &OpenFile, _cx: &mut Cx) -> Ready {
        Ready { read: true, ..Ready::default() }
    }

    fn seekable(&self) -> bool {
        true
    }
}

/// The /proc tree: the facts seam's own renderer (no state of its
/// own — the facts are live queries, the tree is fixed).
pub struct ProcFs;

impl ProcFs {
    /// The born tree (stateless — every answer is a facts query).
    pub fn new() -> Self {
        ProcFs
    }

    /// The fixed top-level names (the readdir row of `/proc`).
    pub fn top_names() -> [&'static str; 4] {
        ["self", "uptime", "version", "mounts"]
    }

    /// The fixed `/proc/self` names (the readdir row of the subtree).
    pub fn self_names() -> [&'static str; 3] {
        ["cmdline", "environ", "status"]
    }

    /// Whether an absolute (resolved, no-dot) path names a file node
    /// of the tree (the router's own gate — dirs are the other half).
    pub fn is_file(path: &str) -> bool {
        matches!(
            path,
            "/proc/self/cmdline" | "/proc/self/environ" | "/proc/self/status" | "/proc/uptime"
                | "/proc/version" | "/proc/mounts"
        )
    }

    /// Whether the path is one of the tree's directories.
    pub fn is_dir(path: &str) -> bool {
        matches!(path, "/proc" | "/proc/self" | "/proc/" | "/proc/self/")
    }

    /// The whole path is mine? (the router's first word)
    pub fn under(path: &str) -> bool {
        path == "/proc" || path == "/proc/" || path.starts_with("/proc/")
    }

    /// One node's rendered bytes (the `read(2)` word — generated at
    /// read time, NUL-terminated the procfs way: `cmdline` and
    /// `environ` already carry their own separators, the text nodes
    /// get their trailing newline).
    pub fn render(&self, path: &str, facts: &dyn ProcFacts) -> Result<Vec<u8>, Errno> {
        let mut out = match path {
            "/proc/self/cmdline" => facts.cmdline(),
            "/proc/self/environ" => facts.environ(),
            "/proc/self/status" => facts.status().into_bytes(),
            "/proc/uptime" => {
                let ms = facts.uptime_ms();
                format!("{}.{:02}\n", ms / 1000, (ms % 1000) / 10).into_bytes()
            }
            "/proc/version" => facts.version().into_bytes(),
            "/proc/mounts" => facts.mounts().into_bytes(),
            _ => return Err(Errno::NoEnt),
        };
        if matches!(path, "/proc/uptime" | "/proc/version" | "/proc/mounts" | "/proc/self/status") {
            // The text nodes end in their newline already (the facts'
            // own contract); no extra NUL for the binaries' rows.
        } else if !out.is_empty() && !out.ends_with(b"\0") {
            out.push(0);
        }
        Ok(out)
    }

    /// One node's size (the stat plane's word — the rendered length;
    /// the `status` page's own honest divergence: a query apart).
    pub fn size_of(&self, path: &str, facts: &dyn ProcFacts) -> Result<u64, Errno> {
        Ok(self.render(path, facts)?.len() as u64)
    }

    /// The record of the file at `path`.
    pub fn file_stat(path: &str, facts: &dyn ProcFacts) -> Result<Stat, Errno> {
        Ok(Stat::from_synth(S_IFREG, Self::ino_of(path), 0, ProcFs.size_of(path, facts)?))
    }

    /// The names and kinds in a directory of the tree; `None` — no such
    /// directory.
    pub fn dir(path: &str) -> Option<Vec<(String, u8)>> {
        let names: &[(&str, u8)] = match path {
            "/proc" => &[
                ("self", fs::FS_KIND_DIR),
                ("uptime", fs::FS_KIND_FILE),
                ("version", fs::FS_KIND_FILE),
                ("mounts", fs::FS_KIND_FILE),
            ],
            "/proc/self" => &[
                ("cmdline", fs::FS_KIND_FILE),
                ("environ", fs::FS_KIND_FILE),
                ("status", fs::FS_KIND_FILE),
            ],
            _ => return None,
        };
        Some(names.iter().map(|&(name, kind)| (name.to_string(), kind)).collect())
    }

    /// The stable `st_ino` word (a per-boot constant per node — the
    /// tree is fixed, the identities are, too).
    pub fn ino_of(path: &str) -> u64 {
        let mut h: u64 = 0x9E37_79B9;
        for b in path.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        }
        h
    }

    /// The `/proc/<pid>` gate: only `self` is served — a numeric pid
    /// refuses `ENOENT` with the honest comment (no pid plane yet;
    /// the process round grows it on this seam).
    pub fn pid_dir(pid: &str) -> Result<(), Errno> {
        if pid == "self" {
            Ok(())
        } else {
            // No process registry exists to answer another pid's
            // subtree: ENOENT is the honest word, not EPERM — the
            // node itself does not exist on this machine.
            Err(Errno::NoEnt)
        }
    }
}

impl Default for ProcFs {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    

    /// The fake facts: fixed rows the tests read back.
    struct Fake {
        env: Vec<u8>,
    }

    impl ProcFacts for Fake {
        fn cmdline(&self) -> Vec<u8> {
            alloc::vec![b'p', 0, b'q', 0]
        }
        fn environ(&self) -> Vec<u8> {
            self.env.clone()
        }
        fn uptime_ms(&self) -> u64 {
            1234
        }
        fn version(&self) -> String {
            "nomad libposix v2".to_string()
        }
        fn mounts(&self) -> String {
            "none on /dev type devfs\nnone on /proc type procfs\n".to_string()
        }
        fn status(&self) -> String {
            "pid: 1\ncwd: /\n".to_string()
        }
    }

    /// The router gates: under(), the file nodes, the dirs.
    #[test]
    fn the_tree_is_the_rounds_own_shape() {
        assert!(ProcFs::under("/proc"));
        assert!(ProcFs::under("/proc/self/cmdline"));
        assert!(!ProcFs::under("/procx"));
        assert!(ProcFs::is_file("/proc/self/environ"));
        assert!(ProcFs::is_dir("/proc/self"));
        assert!(!ProcFs::is_file("/proc/self"));
    }

    /// The rendered words: binaries keep their NULs, the text nodes
    /// their newlines; the sizes match the renders.
    #[test]
    fn the_renders_are_the_reads() {
        let p = ProcFs::new();
        let facts = Fake { env: alloc::vec![b'A', b'=', b'1', 0] };
        let cmd = p.render("/proc/self/cmdline", &facts).unwrap();
        assert_eq!(cmd, alloc::vec![b'p', 0, b'q', 0]);
        let env = p.render("/proc/self/environ", &facts).unwrap();
        assert_eq!(env, alloc::vec![b'A', b'=', b'1', 0]);
        let up = p.render("/proc/uptime", &facts).unwrap();
        assert_eq!(up, b"1.23\n".to_vec());
        let m = p.render("/proc/mounts", &facts).unwrap();
        assert!(m.starts_with(b"none on /dev type devfs\n"));
        assert_eq!(p.size_of("/proc/uptime", &facts).unwrap(), 5);
        // An unknown node refuses ENOENT.
        assert_eq!(
            p.render("/proc/self/nope", &facts),
            Err(Errno::NoEnt)
        );
        // Another pid's subtree: the honest ENOENT.
        assert_eq!(ProcFs::pid_dir("7"), Err(Errno::NoEnt));
        assert!(ProcFs::pid_dir("self").is_ok());
    }
}
