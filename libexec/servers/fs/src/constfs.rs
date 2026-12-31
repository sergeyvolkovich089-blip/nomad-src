//! ConstFs — the zero-copy module backing: the seam-2 return
//! (fs-abi-v2.md §9), the "when zero copies matter more than
//! simplicity" day arriving.
//!
//! The loader grants SRV.FS one read-only module window per boot file
//! plus the config window that names them (`fs.file.N`/`fs.len.N` — the
//! pairing convention `dev.manifest.N` mirrors); every file therefore
//! lives at byte 0 of its **own** frame — page-aligned by construction.
//! This backing keeps exactly that shape and nothing else:
//!
//! * **no heap duplication** — the boot set is never copied into the
//!   server's arena (the seeded-RamFs mode-1 world spent ~½ MiB of
//!   permanent pool pages on a mirror of what the loader already
//!   granted); the composition root maps each module window **once**
//!   and hands the mapping here, and every read copies out of that
//!   mapping directly;
//! * **zero-copy windows** — [`window`](FsBackend::window) hands the
//!   dispatcher the file's `(frame, 0, len)` facts, so READ at a
//!   page-aligned offset answers the mode-1 sub-window and READ_WINDOW
//!   mints over the module's own pages: the client's `MEM_MAP(window)`
//!   lands the file's very bytes, no copy anywhere on the path;
//! * **immutable** — the mutation plane refuses with `ReadOnly` from
//!   the backing itself (the era's `Vfs::set_read_only` gate stays on
//!   top: policy and mechanism, both refusing the same word);
//! * **content identity, pre-computed** — file idents are SHA-256 over
//!   the mapped bytes, directory idents the same Merkle discipline
//!   RamFs speaks, all stamped once at construction: the tree is
//!   immutable, so the digests are too (the mode-2 disk backing's
//!   cached-ident problem does not exist here).
//!
//! The honest limits, kept from the module-window world: a file whose
//! frame tail beyond `fs.len.N` is **not** all zero loses its window
//! facts (the window contract's padding rule — READ fills the caller's
//! frame and READ_WINDOW materializes for that file; the loader's
//! zero-padded modules never notice), and a malformed or duplicate
//! pairing entry is **skipped** (the boot set is loader-baked; one bad
//! entry must not brick the file plane — the same containment the
//! seeded world's per-file seeding had).
//!
//! `ModuleFile::coverage` borrows the composition root's permanent
//! module mappings (host tests: leaked buffers) — the constructor runs
//! while they are alive and the backing keeps raw pointers, the
//! heap-and-windows discipline: mapped once, never unmapped, read for
//! the server's whole life.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::backend::{FsBackend, FsError, Kind, NodeId, NodeStat, WindowFacts};
use crate::contents::Contents;
use fs::StatVfs;

/// One boot file's placement: the pairing convention's N side, as the
/// composition root read it (the config window's `fs.file.N` path and
/// `fs.len.N` length) joined with the Nth module window the root
/// mapped permanently.
pub struct ModuleFile<'a> {
    /// The served path (validated per component; a bad one skips the
    /// file — the constructor's containment).
    pub path: &'a str,
    /// The module frame's capability id in the server's space — the
    /// loader's read-only window grant for this file. Built-in static files
    /// use VOID_CAP and are served through the copy path.
    pub frame: u64,
    /// The module window's whole mapped coverage (the permanent
    /// mapping; the file's bytes at its head).
    pub coverage: &'a [u8],
    /// The file's true byte length (`fs.len.N`, bounded by the
    /// coverage; the coverage itself when the table is silent).
    pub len: u64,
}

/// The arena node: a directory's children map or a file's placement.
struct Node {
    kind: Kind,
    children: BTreeMap<String, NodeId>,
    /// Files: the module frame's cap id.
    frame: u64,
    /// Files: the file's first byte in the permanent mapping (0 — the
    /// module convention; a future packed mirror would carry its own
    /// page-aligned offset here).
    ///
    /// # Safety invariant
    ///
    /// `ptr` is dereferenceable for `len` bytes for the backing's
    /// whole life (the permanent module mapping the constructor's
    /// caller guaranteed).
    ptr: *const u8,
    /// Files: the byte length.
    len: u64,
    /// Files: whether the frame's tail beyond `len` verified zero —
    /// only then does the node answer window facts (the padding rule).
    windows: bool,
    /// The pre-computed content identity (files: SHA-256; dirs: the
    /// Merkle root — both stamped at construction, immutable since).
    ident: [u8; fs::FS_IDENT_SIZE],
}

/// The immutable module backing over the loader's window grants.
pub struct ConstFs {
    nodes: Vec<Node>,
    contents: Contents,
}

fn file_ident(data: &[u8]) -> [u8; fs::FS_IDENT_SIZE] {
    Sha256::digest(data).into()
}

impl ConstFs {
    /// Builds the tree over the pairing entries. Placement is
    /// first-wins: a duplicate path, a path stepping through a file, or
    /// a malformed component skips that entry (the loader-bug
    /// containment — see the module docs); the backing that comes back
    /// serves whatever placed cleanly, an empty set included.
    pub fn new(files: &[ModuleFile<'_>]) -> Self {
        let mut nodes = Vec::from([Node {
            kind: Kind::Dir,
            children: BTreeMap::new(),
            frame: 0,
            ptr: core::ptr::null(),
            len: 0,
            windows: false,
            ident: [0; fs::FS_IDENT_SIZE],
        }]);
        for file in files {
            let comps: Vec<&str> =
                file.path.split('/').filter(|c| !c.is_empty()).collect();
            if comps.is_empty() || comps.iter().any(|&c| !fs::valid_component(c)) {
                continue; // malformed: contained, not fatal
            }
            // The parents, growing directories as needed; a file in the
            // way is the loader's bug — this entry skips.
            let mut cur = 0usize;
            let mut ok = true;
            for c in &comps[..comps.len() - 1] {
                match nodes[cur].children.get(*c).copied() {
                    Some(child) => {
                        if nodes[child].kind != Kind::Dir {
                            ok = false;
                            break;
                        }
                        cur = child;
                    }
                    None => {
                        let dir = Node {
                            kind: Kind::Dir,
                            children: BTreeMap::new(),
                            frame: 0,
                            ptr: core::ptr::null(),
                            len: 0,
                            windows: false,
                            ident: [0; fs::FS_IDENT_SIZE],
                        };
                        nodes.push(dir);
                        let id = nodes.len() - 1;
                        nodes[cur].children.insert(String::from(*c), id);
                        cur = id;
                    }
                }
            }
            if !ok {
                continue;
            }
            let name = comps[comps.len() - 1];
            if nodes[cur].children.contains_key(name) {
                continue; // duplicate: first wins
            }
            // The file's bytes and window facts: the length the table
            // stated (bounded by the mapping), the tail verified zero
            // for the padding rule.
            let len = (file.len as usize).min(file.coverage.len());
            let tail_zero = file.coverage[len..].iter().all(|&b| b == 0);
            let ident = file_ident(&file.coverage[..len]);
            nodes.push(Node {
                kind: Kind::File,
                children: BTreeMap::new(),
                frame: file.frame,
                ptr: file.coverage.as_ptr(),
                len: len as u64,
                windows: tail_zero && file.frame != fs::VOID_CAP,
                ident,
            });
            let id = nodes.len() - 1;
            nodes[cur].children.insert(String::from(name), id);
        }
        // The directory idents, bottom-up: the Merkle root over the
        // sorted (name, child-ident) pairs, exactly RamFs's discipline
        // — computed once, immutable since (RamFs recomputes per stat
        // because it mutates; this tree cannot).
        let mut fs_ = ConstFs { nodes, contents: Contents::new() };
        fs_.dir_ident(0);
        fs_
    }

    /// Stamps a directory's Merkle ident (recursively; the tree is
    /// built top-down and stamped bottom-up in one pass).
    fn dir_ident(&mut self, dir: NodeId) -> [u8; fs::FS_IDENT_SIZE] {
        let children: Vec<(String, NodeId)> = self.nodes[dir]
            .children
            .iter()
            .map(|(name, &id)| (name.clone(), id))
            .collect();
        let mut h = Sha256::new();
        for (name, child) in children {
            h.update(name.as_bytes());
            h.update([0u8]);
            let ident = match self.nodes[child].kind {
                // A file's ident is already stamped; a directory stamps
                // itself first (the recursion is acyclic — the tree grew
                // parents before children).
                Kind::File => self.nodes[child].ident,
                Kind::Dir => self.dir_ident(child),
                // The constructor plants no links (create_symlink keeps
                // the trait's Unsupported default) — the arm is the
                // exhaustiveness the third kind demands, not a code
                // path; a link's ident would ride the same field.
                Kind::Symlink => self.nodes[child].ident,
            };
            h.update(ident);
        }
        let root: [u8; fs::FS_IDENT_SIZE] = h.finalize().into();
        self.nodes[dir].ident = root;
        root
    }

    fn node_stat(&self, idx: NodeId) -> NodeStat {
        let n = &self.nodes[idx];
        NodeStat {
            kind: n.kind,
            // The tree is immutable: version 0 is the truth, not a
            // placeholder — nothing can ever bump it.
            version: 0,
            ident: n.ident,
            size: match n.kind {
                Kind::File => n.len,
                Kind::Dir => n.children.keys().filter(|k| k.as_str() != crate::server::FORK_DIR).count() as u64,
                // No link node ever exists here (the constructor plants
                // none) — the arm is exhaustiveness; a link's size would
                // ride the same field, the Stat contract's shape.
                Kind::Symlink => n.len,
            },
            mtime_ms: 0,
        }
    }

    /// The node's bytes (files only). The safety invariant is the
    /// constructor's: `ptr` names the permanent module mapping.
    fn file_bytes(&self, idx: NodeId) -> &[u8] {
        let n = &self.nodes[idx];
        debug_assert_eq!(n.kind, Kind::File);
        // SAFETY: the constructor guaranteed `ptr` dereferenceable for
        // `len` bytes for the backing's whole life (the permanent
        // module mapping — mapped once, never unmapped).
        unsafe { core::slice::from_raw_parts(n.ptr, n.len as usize) }
    }
}

impl FsBackend for ConstFs {
    fn link(&mut self, _dir: NodeId, _name: &str, _target: NodeId, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    fn root(&self) -> NodeId {
        0
    }

    fn content(&mut self, node: NodeId) -> Option<u64> {
        (node < self.nodes.len()).then(|| self.contents.of(node))
    }

    fn window(&self, node: NodeId) -> Option<WindowFacts> {
        let n = self.nodes.get(node)?;
        if n.kind != Kind::File || !n.windows {
            return None;
        }
        // The module convention: every file at byte 0 of its own frame.
        Some(WindowFacts { frame: n.frame, off: 0, len: n.len })
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<NodeId, FsError> {
        let n = self.nodes.get(dir).ok_or(FsError::NoFile)?;
        if n.kind != Kind::Dir {
            return Err(FsError::NotDir);
        }
        if name.contains('/') || name.is_empty() || name == "." || name == ".." {
            return Err(FsError::BadPath);
        }
        n.children.get(name).copied().ok_or(FsError::NoFile)
    }

    fn stat(&self, node: NodeId) -> Option<NodeStat> {
        self.nodes.get(node).map(|_| self.node_stat(node))
    }

    fn readdir(&self, dir: NodeId) -> Result<Vec<(String, NodeStat)>, FsError> {
        let n = self.nodes.get(dir).ok_or(FsError::NoFile)?;
        if n.kind != Kind::Dir {
            return Err(FsError::NotDir);
        }
        let mut out = Vec::new();
        for (name, &child) in &n.children {
            out.push((name.clone(), self.node_stat(child)));
        }
        Ok(out)
    }

    fn read(&self, node: NodeId, off: u64, out: &mut [u8]) -> Result<u32, FsError> {
        let n = self.nodes.get(node).ok_or(FsError::NoFile)?;
        if n.kind != Kind::File {
            return Err(FsError::NotFile);
        }
        let data = self.file_bytes(node);
        let off = (off as usize).min(data.len());
        let end = off.saturating_add(out.len()).min(data.len());
        out[..end - off].copy_from_slice(&data[off..end]);
        Ok((end - off) as u32)
    }

    fn write(&mut self, _node: NodeId, _off: u64, _data: &[u8], _now_ms: u64) -> Result<u32, FsError> {
        Err(FsError::ReadOnly)
    }

    fn create(
        &mut self,
        _dir: NodeId,
        _name: &str,
        _kind: Kind,
        _owner: &str,
        _now_ms: u64,
    ) -> Result<NodeId, FsError> {
        Err(FsError::ReadOnly)
    }

    fn remove(&mut self, _dir: NodeId, _name: &str, _now_ms: u64) -> Result<NodeId, FsError> {
        Err(FsError::ReadOnly)
    }

    fn statvfs(&self) -> Result<StatVfs, FsError> {
        // The boot set's own facts: the block budget is the module
        // windows' pages (one window per file — the pairing convention;
        // the content's page-rounded length), the node budget the tree
        // it grew. The free sides are zero **as truth, not as
        // unaccounted**: the tree is immutable, nothing is ever freed
        // and nothing can ever be planted — the honest answer to "how
        // full is /boot" is "completely, forever, by design".
        let pages: u64 = self
            .nodes
            .iter()
            .filter(|n| n.kind == Kind::File)
            .map(|n| n.len.div_ceil(fs::FS_PAGE_SIZE))
            .sum();
        Ok(StatVfs {
            block_size: fs::FS_PAGE_SIZE,
            blocks_total: pages,
            blocks_free: 0,
            nodes_total: self.nodes.len() as u64,
            nodes_free: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::backend::FsBackend;
    use alloc::boxed::Box;
    use alloc::vec;

    /// A leaked module window: the test's stand-in for the composition
    /// root's permanent mapping (Box::leak keeps the buffer alive for
    /// the backing's whole life, exactly the mapping's discipline).
    fn module(content: &[u8], pages: usize) -> &'static [u8] {
        let mut buf = content.to_vec();
        buf.resize(pages * 4096, 0);
        Box::leak(buf.into_boxed_slice())
    }

    fn entry<'a>(path: &'a str, frame: u64, coverage: &'a [u8], len: u64) -> ModuleFile<'a> {
        ModuleFile { path, frame, coverage, len }
    }

    #[test]
    fn the_tree_places_files_and_serves_reads() {
        let a = module(b"alpha bytes", 1);
        let b = module(&[7u8; 0x900], 1);
        let fs_ = ConstFs::new(&[
            entry("/boot/note.txt", 0x31, a, 11),
            entry("/boot/image.bin", 0x32, b, 0x900),
        ]);

        // The tree: /boot with two children.
        let root = fs_.root();
        let boot = fs_.lookup(root, "boot").unwrap();
        assert_eq!(fs_.stat(boot).unwrap().size, 2);
        let note = fs_.lookup(boot, "note.txt").unwrap();
        let image = fs_.lookup(boot, "image.bin").unwrap();
        assert_eq!(fs_.stat(note).unwrap().size, 11);
        assert_eq!(fs_.stat(image).unwrap().size, 0x900);

        // The idents: SHA-256 over the mapped bytes (files), the Merkle
        // root over sorted (name, ident) pairs (dirs) — RamFs's exact
        // discipline, stamped once.
        assert_eq!(fs_.stat(note).unwrap().ident, file_ident(b"alpha bytes"));
        let mut h = Sha256::new();
        h.update(b"image.bin");
        h.update([0u8]);
        h.update(file_ident(&[7u8; 0x900]));
        h.update(b"note.txt");
        h.update([0u8]);
        h.update(file_ident(b"alpha bytes"));
        let want: [u8; 32] = h.finalize().into();
        assert_eq!(fs_.stat(boot).unwrap().ident, want);

        // Reads copy straight out of the mapping, offsets and EOF
        // included.
        let mut out = [0u8; 5];
        assert_eq!(fs_.read(note, 6, &mut out).unwrap(), 5);
        assert_eq!(&out, b"bytes");
        assert_eq!(fs_.read(note, 11, &mut out).unwrap(), 0, "at EOF");
        let mut tail = [0u8; 0x20];
        assert_eq!(fs_.read(image, 0x8E0, &mut tail).unwrap(), 0x20);
        assert_eq!(tail, [7u8; 0x20]);

        // The version is 0 by truth: the tree cannot mutate.
        assert_eq!(fs_.stat(note).unwrap().version, 0);

        // A read of a directory refuses; a lookup through a file too.
        assert_eq!(fs_.read(boot, 0, &mut out), Err(FsError::NotFile));
        assert_eq!(fs_.lookup(note, "x"), Err(FsError::NotDir));
    }

    #[test]
    fn window_facts_follow_the_verified_zero_tail() {
        // A clean tail (the loader's zero padding) earns the facts.
        let clean = module(&[5u8; 0x1800], 2);
        let fs_ = ConstFs::new(&[entry("/a", 0x41, clean, 0x1800)]);
        let a = fs_.lookup(fs_.root(), "a").unwrap();
        assert_eq!(
            fs_.window(a),
            Some(WindowFacts { frame: 0x41, off: 0, len: 0x1800 })
        );

        // A dirty tail — the length's truth aside, the frame's tail is
        // not zero — loses them: the file serves the copy planes only.
        let mut dirty_content = vec![9u8; 0x1000];
        dirty_content.push(1); // the byte past the stated length
        let dirty = module(&dirty_content, 2);
        let fs_ = ConstFs::new(&[entry("/b", 0x42, dirty, 0x1000)]);
        let b = fs_.lookup(fs_.root(), "b").unwrap();
        assert_eq!(fs_.window(b), None);
        // The stated length still rules the read plane: the dirty byte
        // is tail, not content.
        let mut out = [0u8; 8];
        assert_eq!(fs_.read(b, 0xFF8, &mut out).unwrap(), 8);
        assert_eq!(out, [9u8; 8]);

        // Directories never answer facts.
        assert_eq!(fs_.window(fs_.root()), None);
    }

    #[test]
    fn the_mutation_plane_refuses_from_the_backing() {
        let a = module(b"const", 1);
        let mut fs_ = ConstFs::new(&[entry("/a", 0x51, a, 5)]);
        let root = fs_.root();
        let file = fs_.lookup(root, "a").unwrap();
        assert_eq!(
            fs_.write(file, 0, b"x", 0),
            Err(FsError::ReadOnly),
            "the backing itself refuses writes"
        );
        assert_eq!(
            fs_.create(root, "n", Kind::File, "boot", 0),
            Err(FsError::ReadOnly)
        );
        assert_eq!(fs_.remove(root, "a", 0), Err(FsError::ReadOnly));
    }

    #[test]
    fn bad_pairing_entries_are_contained_first_wins() {
        let a = module(b"first", 1);
        let dup = module(b"second", 1);
        let bad = module(b"x", 1);
        let through = module(b"y", 1);
        let fs_ = ConstFs::new(&[
            entry("/f", 0x61, a, 5),
            entry("/f", 0x62, dup, 6), // duplicate path: skipped
            entry("/dot/.", 0x63, bad, 1), // malformed component: skipped
            entry("/f/under", 0x64, through, 1), // steps through a file: skipped
            entry("/", 0x65, bad, 1),   // the root itself: skipped
        ]);
        // Only the first /f placed; nothing else exists.
        assert_eq!(fs_.stat(fs_.root()).unwrap().size, 1);
        let f = fs_.lookup(fs_.root(), "f").unwrap();
        assert_eq!(fs_.stat(f).unwrap().size, 5);
        let mut out = [0u8; 5];
        assert_eq!(fs_.read(f, 0, &mut out).unwrap(), 5);
        assert_eq!(&out, b"first");
        assert_eq!(fs_.lookup(f, "under"), Err(FsError::NotDir));
    }

    #[test]
    fn an_empty_set_serves_an_empty_root() {
        let fs_ = ConstFs::new(&[]);
        assert_eq!(fs_.stat(fs_.root()).unwrap().size, 0);
        assert_eq!(fs_.lookup(fs_.root(), "x"), Err(FsError::NoFile));
        assert!(fs_.readdir(fs_.root()).unwrap().is_empty());
    }
}
