//! RamFs — the in-memory demo backing, ported from nvfs's `ramfs`
//! (the arena of nodes with stable indices), re-based from path
//! arguments onto the [`FsBackend`] seam, and given content-derived
//! idents:
//!
//! - file ident = SHA-256(content) — the IPFS lesson: identity is
//!   *derived*, not issued, so it survives restarts (nvfs's honest
//!   v0.1 limit, "uuid is random per start", dissolves by
//!   construction);
//! - dir ident = SHA-256 over the sorted (name, child-ident) pairs —
//!   a git-style Merkle root: any change at any depth changes the
//!   root, which is what directory versions and future cache
//!   invalidation ride on;
//! - symlink ident = SHA-256(target bytes) — a link's content *is*
//!   its target (the same content-addressing rule, one more producer).
//!
//! ## Idents are cached, not recomputed (the v3 discipline)
//!
//! The ConstFs Merkle discipline is the reference (constfs.rs stamps
//! its immutable tree once at construction); RamFs mutates, so it
//! caches lazily instead: every node carries its ident plus a dirty
//! bit, every mutation (write, truncate, create, remove, rename in or
//! out) marks the node dirty and walks the `parent` edges marking
//! every ancestor dirty. A stat recomputes only a dirty node — and
//! the recompute cascades through the dirty subtree only, caching each
//! member clean as it goes. A clean stat is O(1) and stable across
//! calls; readdir stats children at O(children) instead of hashing
//! descendants. The dirty bit lives in a `Cell` because `stat` is
//! `&self` on the trait and the recompute must land somewhere — the
//! server is single-threaded (the crate's documented world), so a
//! Cell is the honest cache, no borrowing theater.
//!
//! ## Slots are reclaimed, with generations (the v3 discipline)
//!
//! nvfs's slots leaked on remove (ids never reused — the honest v0.1
//! note); v3 reclaims them POSIX-style. `remove` detaches the dentry
//! immediately but *keeps the node* (detached, payload intact): open
//! handles keep reading and writing an unlinked file until their last
//! close. The VFS layer counts open references per (backend, node)
//! above this seam and calls [`FsBackend::release`] on the last one —
//! RamFs frees the slot there (immediately after a remove with no
//! references, at the last close otherwise). A freed slot's
//! generation word bumps, so a stale `(node, generation)` Fid pair captured
//! before the free reads dead through `node_gen`/`validate` instead
//! of aliasing the slot's next tenant — the no-ABA guarantee the leak
//! used to buy, without the leak.
//!
//! Still deferred, honestly: atime updates at READ (the read plane
//! is `&self` on the trait — POSIX's own relatime deferral, one step
//! further: never), and block accounting (statvfs reports 0/0 blocks:
//! the pool's ceiling is not this backing's to count; the node counts
//! are real). The v4 attribute plane IS here: per-node mode/uid/gid
//! and the three times (the `owner` seam stays the disk era's policy),
//! the named attributes with the ABI's own budgets.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;
use sha2::{Digest, Sha256};

use crate::backend::{FsBackend, FsError, Kind, NodeId, NodeStat};
use crate::contents::Contents;
use fs::{AttrRow, AttrSet, StatVfs, TimeSet, FS_UTIME_OMIT, FS_XATTR_MAX_NAMES, FS_XATTR_MAX_VALUE};

/// The symlink hop budget (v3): resolution follows at most this many
/// links transitively; deeper chains (including cycles) refuse with
/// `BadPath` — the POSIX ELOOP answer, one wire word of it.
const SYMLINK_MAX_HOPS: u8 = 8;

/// The per-file size ceiling (64 MiB): `checked_add` guards the
/// arithmetic, but an honest-looking `TRUNCATE(u64::MAX)` or a huge
/// WRITE still walked straight into `Vec::resize` — an allocation
/// abort, the server's death (the 2026-11-14 audit, latent behind
/// the read-only gate). The smoke's envelope is kilobytes; a genuine
/// larger RamFs file is a deliberate constant change, not a client
/// word.
const RAMFS_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The POSIX metadata half of a node (v4, the attribute plane):
/// the permission word, the owner pair, the three times as
/// (sec, nsec). Deliberately separate from `mtime_ms` — that word is
/// the *qid's* mutation clock (the version discipline's own), these
/// are the POSIX words the client owns through SETATTR/SETTIME; every
/// content mutation stamps both, and a stamping helper keeps them
/// honest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NodeAttrs {
    /// Permission bits only (0..0o7777) — the kind half is the node's
    /// own and never settable (the SETATTR codec's own rule).
    mode: u32,
    uid: u32,
    gid: u32,
    atime: (u64, u64),
    mtime: (u64, u64),
    ctime: (u64, u64),
}

/// The (sec, nsec) pair a server clock word `now_ms` stamps.
fn stamp(now_ms: u64) -> (u64, u64) {
    (now_ms / 1000, (now_ms % 1000) * 1_000_000)
}

/// One arena slot: the generation guards stale (node, generation) Fid
/// pairs, the `Option` is the node itself (`None` — freed, reusable via
/// the free list).
struct Slot {
    generation: u64,
    node: Option<Node>,
}

struct Node {
    kind: Kind,
    children: BTreeMap<String, NodeId>,
    /// Files: the payload. Directories and symlinks: empty (a link's
    /// content lives in `target`).
    data: Vec<u8>,
    /// Symlinks: the target — a single component, relative to the
    /// link's parent dir (the wire's decode guarantees the shape; the
    /// resolver walks it inside `resolve_dir`).
    target: String,
    version: u64,
    mtime_ms: u64,
    /// The POSIX metadata half (v4) — see [`NodeAttrs`].
    attrs: NodeAttrs,
    /// The named attributes (v4): `user.*`-shaped keys, opaque values
    /// ≤ one frame each, ≤ 64 per node — the BTreeMap's own sorted row
    /// is the XLIST order.
    xattrs: BTreeMap<String, Vec<u8>>,
    /// The tree edge back up (the ident-invalidation walk uses it).
    /// `None` at the root — and on detached nodes, which is the point:
    /// a detached node's mutations must not dirty a tree it left.
    parent: Option<NodeId>,
    /// How many names reference the node (files and links; a directory
    /// has exactly one). The node detaches when the last name goes.
    nlink: u32,
    /// The parent directories of the names beyond the first (one entry
    /// per extra hard link; `parent` is the first name's directory).
    links: Vec<NodeId>,
    /// Removed while open references remained: the dentry is gone,
    /// the payload survives until the last handle closes (the release
    /// verb frees the slot only when this is set — an attached node's
    /// release is a plain close and a no-op).
    detached: bool,
    /// The cached identity (files: content; links: target; dirs: the
    /// Merkle over sorted (name, NUL, child-ident)). Cell: `stat` is
    /// `&self` on the trait; see the module doc.
    ident: Cell<[u8; fs::FS_IDENT_SIZE]>,
    /// Set by every mutation, cleared by the next ident recompute.
    ident_dirty: Cell<bool>,
}

pub struct RamFs {
    nodes: Vec<Slot>,
    /// Reusable slot ids (freed by `release`, popped by `create`) —
    /// the reclamation pool the leak used to skip.
    free: Vec<usize>,
    /// Leave forks to the core's emulation (tests of the `.forks`
    /// tree on a writable backing).
    emulated_forks: bool,
    contents: Contents,
}

/// A directory's entry count as clients see it: without the VFS's
/// hidden fork home (present when forks are emulated).
fn visible_children(n: &Node) -> u64 {
    (n.children.len() - usize::from(n.children.contains_key(crate::server::FORK_DIR))) as u64
}

fn file_ident(data: &[u8]) -> [u8; fs::FS_IDENT_SIZE] {
    Sha256::digest(data).into()
}

impl RamFs {
    pub fn new() -> Self {
        RamFs {
            nodes: Vec::from([Slot {
                generation: 0,
                node: Some(Node {
                    kind: Kind::Dir,
                    children: BTreeMap::new(),
                    data: Vec::new(),
                    target: String::new(),
                    version: 0,
                    mtime_ms: 0,
                    attrs: NodeAttrs {
                        mode: 0o777,
                        uid: 0,
                        gid: 0,
                        atime: (0, 0),
                        mtime: (0, 0),
                        ctime: (0, 0),
                    },
                    xattrs: BTreeMap::new(),
                    parent: None,
                    nlink: 1,
                    links: Vec::new(),
                    detached: false,
                    ident: Cell::new([0; fs::FS_IDENT_SIZE]),
                    ident_dirty: Cell::new(true),
                }),
            }]),
            free: Vec::new(),
            emulated_forks: false,
            contents: Contents::new(),
        }
    }

    /// The same backing answering `native_forks() == false`: the core
    /// keeps its forks in `.forks` (the FAT/HLFS path, testable).
    pub fn without_native_forks(mut self) -> Self {
        self.emulated_forks = true;
        self
    }

    /// The node, when its slot is alive (`None` — freed or never was;
    /// the stale-Fid guard's answer, never a stranger's bytes).
    fn live(&self, idx: NodeId) -> Result<&Node, FsError> {
        self.nodes
            .get(idx)
            .and_then(|s| s.node.as_ref())
            .ok_or(FsError::NoFile)
    }

    fn live_mut(&mut self, idx: NodeId) -> Result<&mut Node, FsError> {
        self.nodes
            .get_mut(idx)
            .and_then(|s| s.node.as_mut())
            .ok_or(FsError::NoFile)
    }

    /// Follows symlink *dir arguments* to the directory they name —
    /// the transitive resolver (v3). A path may step through a link:
    /// `lookup` calls this on every dir argument, so `/bin/sh` works
    /// when `/bin` is a link, while the FINAL component of a walk
    /// hands out the link node itself (READ on it is readlink, stat
    /// reports kind 2 — a handle can name a link, that is the point).
    /// Each followed link costs one hop; [`SYMLINK_MAX_HOPS`] deep
    /// (or cyclic) chains refuse `BadPath` — the ELOOP word. Targets
    /// resolve inside the link's parent dir: internal business, the
    /// core only ever sees node ids.
    fn resolve_dir(&self, mut idx: NodeId, mut hops: u8) -> Result<NodeId, FsError> {
        loop {
            let n = self.live(idx)?;
            match n.kind {
                Kind::Dir => return Ok(idx),
                Kind::File => return Err(FsError::NotDir),
                Kind::Symlink => {
                    hops += 1;
                    if hops > SYMLINK_MAX_HOPS {
                        return Err(FsError::BadPath);
                    }
                    // A detached link is unreachable through the tree
                    // (its dentry is gone); only a stale handle could
                    // get here, and it answers not-found.
                    let parent = n.parent.ok_or(FsError::NoFile)?;
                    let p = self.live(parent)?;
                    if p.kind != Kind::Dir {
                        return Err(FsError::NotDir);
                    }
                    // The v4 (POSIX) target walk: the whole chain from
                    // the link's parent — or from the root when
                    // absolute — every nested link costing its own
                    // hops. B.1 (2026-12-12): `.` skips, `..` steps to
                    // the PHYSICAL parent (the root is its own floor),
                    // so a dot-bearing body resolves like any path.
                    idx = {
                        let mut cur = if n.target.starts_with('/') {
                            self.root()
                        } else {
                            parent
                        };
                        for c in n.target.split('/').filter(|c| !c.is_empty()) {
                            match c {
                                "." => {}
                                ".." => {
                                    cur = self.live(cur)?.parent.unwrap_or(cur);
                                }
                                _ => {
                                    let child = self.lookup(cur, c)?;
                                    cur = self.resolve_dir(child, hops)?;
                                }
                            }
                        }
                        cur
                    };
                }
            }
        }
    }

    /// The lazy ident: a clean node answers its cache in O(1); a dirty
    /// node recomputes — files and links hash their content, a
    /// directory hashes the sorted (name, NUL, child-ident) pairs and
    /// pulls each child through this same path, so the cost lands on
    /// the dirty subtree only. Every member caches clean as computed.
    fn ident_of(&self, idx: NodeId) -> [u8; fs::FS_IDENT_SIZE] {
        let Some(n) = self.nodes.get(idx).and_then(|s| s.node.as_ref()) else {
            return [0; fs::FS_IDENT_SIZE];
        };
        if !n.ident_dirty.get() {
            return n.ident.get();
        }
        let fresh = match n.kind {
            Kind::File => file_ident(&n.data),
            Kind::Symlink => file_ident(n.target.as_bytes()),
            // The Merkle root: sorted (name, NUL, child-ident) records —
            // the children map is already name-sorted, the NUL keeps
            // names from bleeding into each other. A dirty child
            // recomputes on the pull, a clean one answers cached.
            Kind::Dir => {
                let mut h = Sha256::new();
                for (name, &child) in &n.children {
                    h.update(name.as_bytes());
                    h.update([0u8]);
                    h.update(self.ident_of(child));
                }
                h.finalize().into()
            }
        };
        n.ident.set(fresh);
        n.ident_dirty.set(false);
        fresh
    }

    /// Marks `idx` and every ancestor's ident dirty — the lazy
    /// recompute's trigger. A detached node stops the walk: it left
    /// the tree, its mutations are nobody's ancestors' business.
    fn mark_dirty(&mut self, idx: NodeId) {
        let mut cur = Some(idx);
        while let Some(i) = cur {
            let Some(slot) = self.nodes.get_mut(i) else { break };
            let Some(node) = slot.node.as_mut() else { break };
            node.ident_dirty.set(true);
            // A hard-linked file is named from several directories: each
            // extra parent's chain is dirtied too (a directory has no
            // extra parents, so the recursion is one level deep).
            let extra = core::mem::take(&mut node.links);
            for &p in &extra {
                self.mark_dirty(p);
            }
            if let Some(node) = self.nodes.get_mut(i).and_then(|s| s.node.as_mut()) {
                node.links = extra;
                cur = if node.detached { None } else { node.parent };
            } else {
                break;
            }
        }
    }

    /// Drops one name of `idx` that lived in `dir`: with names left the
    /// node stays attached (its first-parent edge moves to a surviving
    /// name); the last name detaches it.
    fn drop_name(&mut self, idx: NodeId, dir: NodeId) -> Result<(), FsError> {
        let node = self.live_mut(idx)?;
        node.nlink = node.nlink.saturating_sub(1);
        if node.nlink > 0 {
            if let Some(at) = node.links.iter().position(|&l| l == dir) {
                node.links.remove(at);
            } else if !node.links.is_empty() {
                node.parent = Some(node.links.remove(0));
            }
        } else {
            node.detached = true;
            node.parent = None;
            node.links.clear();
        }
        Ok(())
    }

    fn node_stat(&self, idx: NodeId) -> NodeStat {
        // The callers checked the slot (stat / node_gen) — but no
        // panics on a userspace-shaped id, ever: a dead slot answers a
        // zeroed record the caller's own check would have refused.
        let Some(n) = self.nodes.get(idx).and_then(|s| s.node.as_ref()) else {
            return NodeStat {
                kind: Kind::File,
                version: 0,
                ident: [0; fs::FS_IDENT_SIZE],
                size: 0,
                mtime_ms: 0,
            };
        };
        NodeStat {
            kind: n.kind,
            version: n.version,
            ident: self.ident_of(idx),
            size: match n.kind {
                Kind::File => n.data.len() as u64,
                Kind::Symlink => n.target.len() as u64,
                Kind::Dir => visible_children(n),
            },
            mtime_ms: n.mtime_ms,
        }
    }

    /// The name checks nvfs's `parent_and_name` made, kept as defence
    /// in depth (the core already refused the same shapes).
    fn check_name(name: &str) -> Result<(), FsError> {
        if name.contains('/') || name.is_empty() || name == "." || name == ".." {
            return Err(FsError::BadPath);
        }
        Ok(())
    }

    /// The shared birth path of files, dirs and links: resolve a
    /// symlink dir argument, refuse the taken name, plant the node
    /// (fresh slot or a recycled one — the generation rides the slot),
    /// bump the parent, dirty the ancestor chain.
    fn create_node(
        &mut self,
        dir: NodeId,
        name: &str,
        kind: Kind,
        target: String,
        owner: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError> {
        Self::check_name(name)?;
        let dir = self.resolve_dir(dir, 0)?;
        {
            let d = self.live(dir)?;
            if d.kind != Kind::Dir {
                return Err(FsError::NotDir);
            }
            if d.children.contains_key(name) {
                return Err(FsError::Exists);
            }
        }
        // `owner` stays the trait's seam (a disk backing's policy);
        // RamFs has no use for it and stores nothing — the uid/gid
        // row stays 0/0 until a SETATTR writes it.
        let _ = owner;
        let node = Node {
            kind,
            children: BTreeMap::new(),
            data: Vec::new(),
            target,
            version: 0,
            mtime_ms: now_ms,
            // POSIX clients set the mode of what they make (`open`'s, less
            // the umask). The others know of none: what they write may
            // well be a program.
            attrs: NodeAttrs {
                mode: match kind {
                    Kind::Dir => 0o777,
                    Kind::Symlink => 0o777,
                    Kind::File => 0o777,
                },
                uid: 0,
                gid: 0,
                atime: stamp(now_ms),
                mtime: stamp(now_ms),
                ctime: stamp(now_ms),
            },
            xattrs: BTreeMap::new(),
            parent: Some(dir),
            nlink: 1,
            links: Vec::new(),
            detached: false,
            ident: Cell::new([0; fs::FS_IDENT_SIZE]),
            ident_dirty: Cell::new(true),
        };
        // Slot allocation: the free list first (the recycled slot keeps
        // its generation — already bumped at free, so stale pairs read
        // dead against this new tenant), a fresh slot otherwise.
        let idx = match self.free.pop() {
            Some(i) => {
                let generation = self.nodes[i].generation;
                self.nodes[i] = Slot { generation, node: Some(node) };
                i
            }
            None => {
                self.nodes.push(Slot { generation: 0, node: Some(node) });
                self.nodes.len() - 1
            }
        };
        // A slot used again is another file.
        self.contents.changed(idx);
        let d = self.live_mut(dir)?;
        d.children.insert(String::from(name), idx);
        d.version = d.version.wrapping_add(1);
        d.mtime_ms = now_ms;
        self.mark_dirty(dir);
        Ok(idx)
    }
}

impl Default for RamFs {
    fn default() -> Self {
        Self::new()
    }
}

impl FsBackend for RamFs {
    fn root(&self) -> NodeId {
        0
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<NodeId, FsError> {
        let base = self.resolve_dir(dir, 0)?;
        let n = self.live(base)?;
        if n.kind != Kind::Dir {
            return Err(FsError::NotDir);
        }
        Self::check_name(name)?;
        // The final component does NOT resolve a link: the caller gets
        // the link node (readlink lives on READ, stat reports kind 2).
        // Intermediate steps resolve — they called lookup with the link
        // as a DIR argument, which resolve_dir already followed.
        n.children.get(name).copied().ok_or(FsError::NoFile)
    }

    fn stat(&self, node: NodeId) -> Option<NodeStat> {
        self.nodes.get(node)?.node.as_ref()?;
        Some(self.node_stat(node))
    }

    fn stat_brief(&self, node: NodeId) -> Option<NodeStat> {
        let n = self.nodes.get(node)?.node.as_ref()?;
        Some(NodeStat {
            kind: n.kind,
            version: n.version,
            ident: [0; fs::FS_IDENT_SIZE],
            size: match n.kind {
                Kind::File => n.data.len() as u64,
                Kind::Symlink => n.target.len() as u64,
                Kind::Dir => visible_children(n),
            },
            mtime_ms: n.mtime_ms,
        })
    }

    fn readdir(&self, dir: NodeId) -> Result<Vec<(String, NodeStat)>, FsError> {
        let base = self.resolve_dir(dir, 0)?;
        let n = self.live(base)?;
        if n.kind != Kind::Dir {
            return Err(FsError::NotDir);
        }
        let mut out = Vec::new();
        for (name, &child) in &n.children {
            // Cached idents: O(children) — the descendants are hashed
            // only when a write actually dirtied them, never per stat.
            out.push((name.clone(), self.node_stat(child)));
        }
        Ok(out)
    }

    fn read(&self, node: NodeId, off: u64, out: &mut [u8]) -> Result<u32, FsError> {
        let n = self.live(node)?;
        match n.kind {
            Kind::Dir => Err(FsError::NotFile),
            // On a symlink READ is readlink: the target's bytes.
            Kind::Symlink => {
                let data = n.target.as_bytes();
                let off = (off as usize).min(data.len());
                let end = off.saturating_add(out.len()).min(data.len());
                out[..end - off].copy_from_slice(&data[off..end]);
                Ok((end - off) as u32)
            }
            Kind::File => {
                let off = (off as usize).min(n.data.len());
                let end = off.saturating_add(out.len()).min(n.data.len());
                out[..end - off].copy_from_slice(&n.data[off..end]);
                Ok((end - off) as u32)
            }
        }
    }

    fn write(&mut self, node: NodeId, off: u64, data: &[u8], now_ms: u64) -> Result<u32, FsError> {
        {
            let n = self.live(node)?;
            match n.kind {
                Kind::File => {}
                // A link's content is its target: rewrite the link by
                // creating it anew, never by writing through it.
                Kind::Symlink => return Err(FsError::Unsupported),
                Kind::Dir => return Err(FsError::NotFile),
            }
        }
        // An offset whose end wraps the address space is a bad word,
        // not a sparse file (fail-closed, no panic on the server path).
        // The size ceiling: `checked_add` alone still handed an honest
        // word's absurd end to `Vec::resize` — an allocation abort (the
        // 2026-11-14 audit).
        let off = off as usize;
        let end = off.checked_add(data.len()).ok_or(FsError::BadPath)?;
        if end as u64 > RAMFS_MAX_FILE_BYTES {
            return Err(FsError::BadPath);
        }
        self.contents.changed(node);
        let n = self.live_mut(node)?;
        if end > n.data.len() {
            // A refused growth is the client's ENOSPC, never an
            // allocation abort of the whole server (2026-12-09: a 3 MiB
            // copy into /tmp killed srv-fs).
            n.data.try_reserve(end - n.data.len()).map_err(|_| FsError::NoSpace)?;
            n.data.resize(end, 0);
        }
        n.data[off..end].copy_from_slice(data);
        n.version = n.version.wrapping_add(1);
        n.mtime_ms = now_ms;
        // The POSIX words ride the content mutation (v4): mtime and
        // ctime stamp, atime untouched (the read plane's own word —
        // see the module doc's deferral note).
        n.attrs.mtime = stamp(now_ms);
        n.attrs.ctime = stamp(now_ms);
        self.mark_dirty(node);
        Ok(data.len() as u32)
    }

    fn truncate(&mut self, node: NodeId, new_size: u64, now_ms: u64) -> Result<(), FsError> {
        {
            let n = self.live(node)?;
            match n.kind {
                Kind::File => {}
                Kind::Symlink => return Err(FsError::Unsupported),
                Kind::Dir => return Err(FsError::NotFile),
            }
        }
        self.contents.changed(node);
        let n = self.live_mut(node)?;
        // Down and up; growth zero-fills (the sparse-write rule). The
        // size ceiling: the pre-fix resize handed an absurd word to the
        // allocator — an abort, the server's death (the 2026-11-14
        // audit; the comment's "dies in the allocator" was the bug, not
        // the mitigation).
        if new_size > RAMFS_MAX_FILE_BYTES {
            return Err(FsError::BadPath);
        }
        n.data.resize(new_size as usize, 0);
        // Truncate counts as a mutation: version bumps, ident recomputes.
        n.version = n.version.wrapping_add(1);
        n.mtime_ms = now_ms;
        n.attrs.mtime = stamp(now_ms);
        n.attrs.ctime = stamp(now_ms);
        self.mark_dirty(node);
        Ok(())
    }

    fn create(
        &mut self,
        dir: NodeId,
        name: &str,
        kind: Kind,
        owner: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError> {
        // A link is born through create_symlink (its target rides that
        // verb's frame) — a symlink kind here is a malformed word.
        if kind == Kind::Symlink {
            return Err(FsError::BadPath);
        }
        self.create_node(dir, name, kind, String::new(), owner, now_ms)
    }

    fn create_symlink(
        &mut self,
        dir: NodeId,
        name: &str,
        target: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError> {
        // The body is a POSIX path (dots legal since B.1, 2026-12-12;
        // the wire's decode guarantees the shape, re-checked here,
        // defence in depth).
        if !fs::valid_symlink_body(target) {
            return Err(FsError::BadPath);
        }
        self.create_node(dir, name, Kind::Symlink, String::from(target), owner, now_ms)
    }

    fn remove(&mut self, dir: NodeId, name: &str, now_ms: u64) -> Result<NodeId, FsError> {
        let idx = {
            let base = self.resolve_dir(dir, 0)?;
            let d = self.live(base)?;
            if d.kind != Kind::Dir {
                return Err(FsError::NotDir);
            }
            Self::check_name(name)?;
            let idx = d.children.get(name).copied().ok_or(FsError::NoFile)?;
            let child = self.live(idx)?;
            if child.kind == Kind::Dir && !child.children.is_empty() {
                return Err(FsError::DirNotEmpty);
            }
            idx
        };
        // The POSIX unlink: the dentry detaches NOW (the name is gone,
        // the parent's version and ident move), but the node stays —
        // detached with its payload — for the open handles that still
        // name it. The slot is `release`'s business: the VFS layer
        // calls it when the last open reference closes (immediately,
        // when none ever did).
        let d = self.live_mut(dir)?;
        d.children.remove(name);
        d.version = d.version.wrapping_add(1);
        d.mtime_ms = now_ms;
        self.drop_name(idx, dir)?;
        self.mark_dirty(dir);
        self.mark_dirty(idx);
        Ok(idx)
    }

    fn release(&mut self, node: NodeId) {
        // Reclaim only a DETACHED node: an attached node's release is
        // a plain close (the tree still names it). A reused slot is
        // safe by construction — the detached flag travels with the
        // node, never with the id.
        let reclaim = matches!(
            self.nodes.get(node).map(|s| s.node.as_ref().map(|n| n.detached)),
            Some(Some(true))
        );
        if reclaim {
            if let Some(slot) = self.nodes.get_mut(node) {
                slot.node = None;
                // The generation bumps at free: a stale (node,
                // generation) pair — a Fid captured before the free —
                // reads dead against the slot's next tenant. The
                // no-ABA guarantee the old leak bought, without the
                // leak.
                slot.generation = slot.generation.wrapping_add(1);
            }
            self.free.push(node);
        }
    }

    fn content(&mut self, node: NodeId) -> Option<u64> {
        self.live(node).is_ok().then(|| self.contents.of(node))
    }

    fn node_gen(&self, node: NodeId) -> Option<u64> {
        self.nodes
            .get(node)
            .filter(|s| s.node.is_some())
            .map(|s| s.generation)
    }

    fn rename(
        &mut self,
        old_dir: NodeId,
        old_name: &str,
        new_dir: NodeId,
        new_name: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError> {
        Self::check_name(old_name)?;
        Self::check_name(new_name)?;
        let old_dir = self.resolve_dir(old_dir, 0)?;
        let new_dir = self.resolve_dir(new_dir, 0)?;
        let moved = self
            .live(old_dir)?
            .children
            .get(old_name)
            .copied()
            .ok_or(FsError::NoFile)?;
        // Same dir, same name: POSIX succeeds cheaply (a no-op).
        if old_dir == new_dir && old_name == new_name {
            return Ok(moved);
        }
        // The loop guard (the core checks it by path; the backend
        // re-checks by tree edges — a rename into the moved subtree
        // would build a cycle the parent walks could never exit).
        let mut cur = Some(new_dir);
        while let Some(c) = cur {
            if c == moved {
                return Err(FsError::BadPath);
            }
            cur = self.live(c)?.parent;
        }
        // The target may be replaced (POSIX rename): a non-empty dir
        // refuses; anything else detaches exactly like a remove — the
        // core releases it when its last open reference closes.
        let overwritten = self.live(new_dir)?.children.get(new_name).copied();
        if let Some(ex) = overwritten {
            let ex_node = self.live(ex)?;
            if ex_node.kind == Kind::Dir && !ex_node.children.is_empty() {
                return Err(FsError::DirNotEmpty);
            }
        }
        // Renaming a name onto another name of the same node (two hard
        // links): POSIX does nothing.
        if overwritten == Some(moved) {
            return Ok(moved);
        }
        if let Some(ex) = overwritten {
            self.drop_name(ex, new_dir)?;
        }
        {
            let old = self.live_mut(old_dir)?;
            old.children.remove(old_name);
        }
        let new = self.live_mut(new_dir)?;
        new.children.insert(String::from(new_name), moved);
        new.version = new.version.wrapping_add(1);
        new.mtime_ms = now_ms;
        {
            // The moved name's edge goes from the old directory to the
            // new one (the first-parent slot or one of the extra links).
            let moved_node = self.live_mut(moved)?;
            if moved_node.parent == Some(old_dir) {
                moved_node.parent = Some(new_dir);
            } else if let Some(at) = moved_node.links.iter().position(|&l| l == old_dir) {
                moved_node.links[at] = new_dir;
            }
            moved_node.detached = false;
        }
        // Both parents' names changed (children maps mutated) — a
        // same-directory rename is one mutation, one bump.
        if old_dir != new_dir {
            let old = self.live_mut(old_dir)?;
            old.version = old.version.wrapping_add(1);
            old.mtime_ms = now_ms;
        }
        self.mark_dirty(old_dir);
        self.mark_dirty(new_dir);
        Ok(moved)
    }

    fn link(&mut self, dir: NodeId, name: &str, target: NodeId, now_ms: u64) -> Result<(), FsError> {
        Self::check_name(name)?;
        let dir = self.resolve_dir(dir, 0)?;
        {
            let d = self.live(dir)?;
            if d.kind != Kind::Dir {
                return Err(FsError::NotDir);
            }
            if d.children.contains_key(name) {
                return Err(FsError::Exists);
            }
            let t = self.live(target)?;
            if t.kind == Kind::Dir {
                return Err(FsError::NotFile);
            }
            if t.detached {
                return Err(FsError::NoFile);
            }
        }
        let d = self.live_mut(dir)?;
        d.children.insert(String::from(name), target);
        d.version = d.version.wrapping_add(1);
        d.mtime_ms = now_ms;
        let t = self.live_mut(target)?;
        t.nlink = t.nlink.saturating_add(1);
        t.links.push(dir);
        t.attrs.ctime = stamp(now_ms);
        self.mark_dirty(dir);
        self.mark_dirty(target);
        Ok(())
    }

    fn linked(&self, node: NodeId) -> bool {
        self.nodes.get(node).and_then(|s| s.node.as_ref()).is_some_and(|n| n.nlink > 0 && !n.detached)
    }

    fn statvfs(&self) -> Result<StatVfs, FsError> {
        Ok(StatVfs {
            block_size: fs::FS_PAGE_SIZE,
            // RAM has no quota this backing can see: zero blocks read
            // "unaccounted", never "full" — the pool's ceiling is the
            // heap's business, not the tree's. The node counts are the
            // real bookkeeping: every slot ever planted, and the free
            // list's immediately reusable ones.
            blocks_total: 0,
            blocks_free: 0,
            nodes_total: self.nodes.len() as u64,
            nodes_free: self.free.len() as u64,
        })
    }

    // -- v4: the attribute plane (HLFS-spec ЗВ-5) ----------------------

    fn attr_row(&self, node: NodeId) -> Option<AttrRow> {
        let n = self.nodes.get(node).and_then(|s| s.node.as_ref())?;
        let kind_bits = match n.kind {
            Kind::Dir => 0x4000,
            Kind::Symlink => 0xA000,
            Kind::File => 0x8000,
        };
        // The dir's own nlink: 2 (the root's self-word and its dentry)
        // + one per immediate subdir (each subdir's `..` is a link to
        // this dir — the POSIX arithmetic on a tree with no `.`/`..`
        // entries of its own).
        let nlink = match n.kind {
            Kind::Dir => 2 + n.children.values().filter(|&&c| {
                self.nodes.get(c).and_then(|s| s.node.as_ref()).is_some_and(|cn| cn.kind == Kind::Dir)
            }).count() as u64,
            _ => u64::from(n.nlink),
        };
        Some(AttrRow {
            mode: kind_bits | n.attrs.mode as u64,
            uid: n.attrs.uid as u64,
            gid: n.attrs.gid as u64,
            nlink,
            atime_sec: n.attrs.atime.0,
            atime_nsec: n.attrs.atime.1,
            mtime_sec: n.attrs.mtime.0,
            mtime_nsec: n.attrs.mtime.1,
            ctime_sec: n.attrs.ctime.0,
            ctime_nsec: n.attrs.ctime.1,
            size: match n.kind {
                Kind::File => n.data.len() as u64,
                Kind::Symlink => n.target.len() as u64,
                Kind::Dir => visible_children(n),
            },
            // The node's identity, not its content: the slot and its
            // generation (2026-12-09 — the ino was the content hash's
            // first word, so it moved on every write and hashed the
            // whole file to answer GETATTR). Never 0.
            ino: ((self.nodes[node].generation & 0xFFFF_FFFF) << 32 | node as u64).wrapping_add(1),
        })
    }

    fn setattr(&mut self, node: NodeId, set: &AttrSet, now_ms: u64) -> Result<(), FsError> {
        let n = self.live_mut(node)?;
        if let Some(mode) = set.mode {
            // The codec already refused the kind half; the backing
            // narrows to the permission word's own range.
            n.attrs.mode = mode as u32;
        }
        if let Some(uid) = set.uid {
            n.attrs.uid = uid as u32;
        }
        if let Some(gid) = set.gid {
            n.attrs.gid = gid as u32;
        }
        // A metadata change is not a content change: the ident and the
        // qid's version stay theirs — only the POSIX ctime moves.
        n.attrs.ctime = stamp(now_ms);
        Ok(())
    }

    fn set_times(&mut self, node: NodeId, times: &TimeSet, now_ms: u64) -> Result<(), FsError> {
        let n = self.live_mut(node)?;
        if times.atime_nsec != FS_UTIME_OMIT {
            n.attrs.atime = (times.atime_sec, times.atime_nsec);
        }
        if times.mtime_nsec != FS_UTIME_OMIT {
            n.attrs.mtime = (times.mtime_sec, times.mtime_nsec);
        }
        n.attrs.ctime = stamp(now_ms);
        Ok(())
    }

    fn native_forks(&self) -> bool {
        !self.emulated_forks
    }

    fn xattr_get(&self, node: NodeId, name: &str) -> Result<Vec<u8>, FsError> {
        let n = self.live(node)?;
        n.xattrs.get(name).cloned().ok_or(FsError::NoAttr)
    }

    fn xattr_set(
        &mut self,
        node: NodeId,
        name: &str,
        value: &[u8],
        flags: u64,
        _now_ms: u64,
    ) -> Result<(), FsError> {
        // The budgets the ABI pins: a component-shaped name, a
        // one-frame value, a bounded count per node — the node's own
        // budget answers NOSPC when spent, the same honesty word the
        // volume's does.
        Self::check_name(name).map_err(|_| FsError::BadPath)?;
        if value.len() > FS_XATTR_MAX_VALUE {
            return Err(FsError::BadPath);
        }
        let n = self.live_mut(node)?;
        let present = n.xattrs.contains_key(name);
        match flags {
            1 if present => return Err(FsError::Exists),
            2 if !present => return Err(FsError::NoAttr),
            _ => {}
        }
        if !present && n.xattrs.len() >= FS_XATTR_MAX_NAMES {
            return Err(FsError::NoSpace);
        }
        n.xattrs.insert(String::from(name), Vec::from(value));
        Ok(())
    }

    fn xattr_list(&self, node: NodeId) -> Result<Vec<String>, FsError> {
        let n = self.live(node)?;
        Ok(n.xattrs.keys().cloned().collect())
    }

    fn xattr_remove(&mut self, node: NodeId, name: &str, _now_ms: u64) -> Result<(), FsError> {
        let n = self.live_mut(node)?;
        n.xattrs.remove(name).map(|_| ()).ok_or(FsError::NoAttr)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use alloc::vec;

use super::*;

    /// How many slots currently hold a node (the reclamation tests'
    /// introspection — same-file tests read the crate-private fields).
    fn live_slots(fs: &RamFs) -> usize {
        fs.nodes.iter().filter(|s| s.node.is_some()).count()
    }

    #[test]
    fn the_attribute_row_and_its_sets_round_trip() {
        let mut fs = RamFs::new();
        let docs = fs.create(0, "docs", Kind::Dir, "root", 1_000).unwrap();
        let f = fs.create(docs, "a.txt", Kind::File, "root", 2_000).unwrap();
        fs.write(f, 0, b"hey", 3_000).unwrap();

        // The born row: dir 0777 + S_IFDIR, file 0777 + S_IFREG, the
        // times stamped at the mutations, the dir's nlink counts its
        // subdirs (none yet — 2).
        let row = fs.attr_row(docs).unwrap();
        assert_eq!(row.mode, 0x4000 | 0o777);
        assert_eq!(row.nlink, 2);
        assert_eq!(row.atime_sec, 1);
        let frow = fs.attr_row(f).unwrap();
        assert_eq!(frow.mode, 0x8000 | 0o777);
        assert_eq!(frow.nlink, 1);
        assert_eq!(frow.size, 3);
        assert_eq!(frow.mtime_sec, 3);

        // SETATTR: chmod + chown in one verb; only ctime moves.
        fs.setattr(
            f,
            &AttrSet { mode: Some(0o600), uid: Some(9), gid: None },
            4_000,
        )
        .unwrap();
        let frow = fs.attr_row(f).unwrap();
        assert_eq!(frow.mode, 0x8000 | 0o600);
        assert_eq!(frow.uid, 9);
        assert_eq!(frow.gid, 0);
        assert_eq!(frow.mtime_sec, 3, "chmod does not move mtime");
        assert_eq!(frow.ctime_sec, 4, "chmod moves ctime");

        // SETTIME: the explicit pair; the omit sentinel leaves its
        // field untouched.
        fs.set_times(
            f,
            &TimeSet { atime_sec: 7, atime_nsec: 1, mtime_sec: 8, mtime_nsec: 2 },
            9_000,
        )
        .unwrap();
        let frow = fs.attr_row(f).unwrap();
        assert_eq!((frow.atime_sec, frow.atime_nsec), (7, 1));
        assert_eq!((frow.mtime_sec, frow.mtime_nsec), (8, 2));
        fs.set_times(
            f,
            &TimeSet { atime_sec: 0, atime_nsec: FS_UTIME_OMIT, mtime_sec: 10, mtime_nsec: 0 },
            11_000,
        )
        .unwrap();
        let frow = fs.attr_row(f).unwrap();
        assert_eq!(frow.atime_sec, 7, "UTIME_OMIT leaves atime");
        assert_eq!(frow.mtime_sec, 10);

        // The subdir grows the parent's nlink (the `..`-shaped truth).
        let sub = fs.create(docs, "sub", Kind::Dir, "root", 12_000).unwrap();
        let _ = sub;
        assert_eq!(fs.attr_row(docs).unwrap().nlink, 3);
    }

    #[test]
    fn the_named_attributes_round_trip_and_refuse_honestly() {
        let mut fs = RamFs::new();
        let f = fs.create(0, "a.txt", Kind::File, "root", 1).unwrap();

        // Set/get/list/remove, sorted by the BTreeMap's own order.
        fs.xattr_set(f, "user.note", b"v1", 0, 2).unwrap();
        fs.xattr_set(f, "user.mime", b"text/plain", 0, 2).unwrap();
        assert_eq!(fs.xattr_list(f).unwrap(), vec!["user.mime", "user.note"]);
        assert_eq!(fs.xattr_get(f, "user.note").unwrap(), b"v1");

        // The flags row: create-only on a present name → Exists;
        // replace-only on a missing name → NoAttr; the plain word
        // replaces.
        assert_eq!(fs.xattr_set(f, "user.note", b"v2", 1, 3), Err(FsError::Exists));
        assert_eq!(fs.xattr_set(f, "user.late", b"x", 2, 3), Err(FsError::NoAttr));
        fs.xattr_set(f, "user.note", b"v2", 0, 3).unwrap();
        assert_eq!(fs.xattr_get(f, "user.note").unwrap(), b"v2");

        // Remove; the missing words.
        fs.xattr_remove(f, "user.mime", 4).unwrap();
        assert_eq!(fs.xattr_remove(f, "user.mime", 5), Err(FsError::NoAttr));
        assert_eq!(fs.xattr_get(f, "user.mime"), Err(FsError::NoAttr));
        assert_eq!(fs.xattr_list(f).unwrap(), vec!["user.note"]);

        // The budgets: a name that is not a component, a value past
        // one frame.
        assert_eq!(fs.xattr_set(f, "bad/name", b"x", 0, 6), Err(FsError::BadPath));
        let huge = [0u8; FS_XATTR_MAX_VALUE + 1];
        assert_eq!(fs.xattr_set(f, "user.huge", &huge, 0, 6), Err(FsError::BadPath));
    }

    #[test]
    fn hard_links_share_the_node_until_the_last_name_goes() {
        let mut fs = RamFs::new();
        let root = fs.root();
        let a = fs.create(root, "a", Kind::Dir, "u", 1).unwrap();
        let b = fs.create(root, "b", Kind::Dir, "u", 1).unwrap();
        let f = fs.create(a, "f", Kind::File, "u", 1).unwrap();
        fs.write(f, 0, b"one", 2).unwrap();
        fs.link(b, "g", f, 3).unwrap();
        assert_eq!(fs.lookup(b, "g").unwrap(), f);
        assert_eq!(fs.attr_row(f).unwrap().nlink, 2);
        assert_eq!(fs.link(b, "g", f, 3), Err(FsError::Exists));
        assert_eq!(fs.link(root, "d", a, 3), Err(FsError::NotFile), "no hard link to a directory");
        // A write through one name moves both directories' idents.
        let (ia, ib) = (fs.stat(a).unwrap().ident, fs.stat(b).unwrap().ident);
        fs.write(f, 0, b"two", 4).unwrap();
        assert_ne!(fs.stat(a).unwrap().ident, ia);
        assert_ne!(fs.stat(b).unwrap().ident, ib);
        // Renaming one name onto the other is a no-op.
        assert_eq!(fs.rename(a, "f", b, "g", 5).unwrap(), f);
        assert_eq!(fs.lookup(a, "f").unwrap(), f);
        // Removing one name leaves the payload and the other name.
        fs.remove(a, "f", 6).unwrap();
        assert!(fs.linked(f));
        assert_eq!(fs.attr_row(f).unwrap().nlink, 1);
        let mut buf = [0u8; 3];
        fs.read(f, 0, &mut buf).unwrap();
        assert_eq!(&buf, b"two");
        // The surviving name's directory is the parent now.
        fs.rename(b, "g", a, "h", 7).unwrap();
        assert_eq!(fs.lookup(a, "h").unwrap(), f);
        fs.remove(a, "h", 8).unwrap();
        assert!(!fs.linked(f), "the last name detached it");
        assert_eq!(fs.link(b, "x", f, 9), Err(FsError::NoFile));
    }

    #[test]
    fn create_write_read_remove() {
        let mut fs = RamFs::new();
        let docs = fs.create(0, "docs", Kind::Dir, "root", 1).unwrap();
        let f = fs.create(docs, "hello.txt", Kind::File, "root", 2).unwrap();
        assert_eq!(fs.write(f, 0, b"hi there", 3).unwrap(), 8);

        let mut buf = [0u8; 100];
        assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 8);
        assert_eq!(&buf[..8], b"hi there");
        assert_eq!(fs.read(f, 3, &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"there");

        let st = fs.stat(f).unwrap();
        assert_eq!(st.size, 8);
        assert_eq!(st.kind, Kind::File);
        assert_eq!(st.mtime_ms, 3);

        fs.remove(docs, "hello.txt", 4).unwrap();
        assert_eq!(fs.lookup(docs, "hello.txt"), Err(FsError::NoFile));
        // POSIX unlink: the name is gone but the detached node stays
        // for its open handles — until release reclaims it.
        assert_eq!(fs.stat(f).map(|s| s.size), Some(8));
        fs.release(f);
        assert_eq!(fs.stat(f), None, "the slot is reclaimed on release");
    }

    #[test]
    fn sparse_write_and_overwrite() {
        let mut fs = RamFs::new();
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        fs.write(f, 10, b"xyz", 1).unwrap();
        let mut buf = [0u8; 100];
        assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 13);
        assert_eq!(&buf[10..13], b"xyz");
        assert_eq!(&buf[..10], &[0u8; 10]);
        fs.write(f, 0, b"AB", 2).unwrap();
        assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 13);
        assert_eq!(&buf[..2], b"AB");
    }

    #[test]
    fn dir_semantics() {
        let mut fs = RamFs::new();
        let d = fs.create(0, "d", Kind::Dir, "root", 0).unwrap();
        assert_eq!(fs.read(d, 0, &mut [0u8; 1]), Err(FsError::NotFile));
        let a = fs.create(d, "a", Kind::File, "root", 0).unwrap();
        let _ = a;
        fs.create(d, "b", Kind::File, "root", 0).unwrap();
        assert_eq!(fs.remove(0, "d", 1), Err(FsError::DirNotEmpty));
        fs.remove(d, "a", 1).unwrap();
        fs.remove(d, "b", 1).unwrap();
        fs.remove(0, "d", 1).unwrap();

        let dd = fs.create(0, "dd", Kind::Dir, "root", 0).unwrap();
        fs.create(dd, "b", Kind::File, "root", 0).unwrap();
        fs.create(dd, "a", Kind::File, "root", 0).unwrap();
        let names: Vec<String> =
            fs.readdir(dd).unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, Vec::from([String::from("a"), String::from("b")]));
    }

    #[test]
    fn bad_paths_rejected() {
        let mut fs = RamFs::new();
        assert_eq!(fs.create(0, "..", Kind::Dir, "root", 0), Err(FsError::BadPath));
        assert_eq!(fs.create(0, "a/b", Kind::File, "root", 0), Err(FsError::BadPath));
        assert_eq!(fs.create(0, "", Kind::File, "root", 0), Err(FsError::BadPath));
        assert!(fs.create(0, "a", Kind::File, "root", 0).is_ok());
        assert_eq!(fs.create(0, "a", Kind::File, "root", 0), Err(FsError::Exists));
        // A symlink is not born through create — its target rides
        // create_symlink's frame.
        assert_eq!(fs.create(0, "l", Kind::Symlink, "root", 0), Err(FsError::BadPath));
    }

    #[test]
    fn walk_through_file_fails_not_dir() {
        let mut fs = RamFs::new();
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        assert_eq!(fs.lookup(f, "x"), Err(FsError::NotDir));
    }

    #[test]
    fn file_idents_follow_content() {
        let mut fs = RamFs::new();
        let d = fs.create(0, "d", Kind::Dir, "root", 0).unwrap();
        let a = fs.create(d, "a", Kind::File, "root", 0).unwrap();
        let b = fs.create(d, "b", Kind::File, "root", 0).unwrap();
        // Same content — same ident, different nodes and versions.
        // (Write never truncates — nvfs semantics — so the rewrite uses
        // equal-length contents to land on identical bytes.)
        fs.write(a, 0, b"one", 1).unwrap();
        fs.write(b, 0, b"one", 2).unwrap();
        assert_eq!(fs.stat(a).unwrap().ident, fs.stat(b).unwrap().ident);
        // Different content — different ident.
        fs.write(b, 0, b"two", 3).unwrap();
        assert_ne!(fs.stat(a).unwrap().ident, fs.stat(b).unwrap().ident);
        // Rewrite back — the ident returns (identity is content, not
        // history; the version word carries the history).
        fs.write(b, 0, b"one", 4).unwrap();
        assert_eq!(fs.stat(a).unwrap().ident, fs.stat(b).unwrap().ident);
    }

    #[test]
    fn dir_idents_track_children_at_any_depth() {
        let mut fs = RamFs::new();
        let d = fs.create(0, "d", Kind::Dir, "root", 0).unwrap();
        let ident0 = fs.stat(d).unwrap().ident;
        // A child appears — the root of the subtree moves.
        let sub = fs.create(d, "sub", Kind::Dir, "root", 1).unwrap();
        let f = fs.create(sub, "f", Kind::File, "root", 1).unwrap();
        let ident1 = fs.stat(d).unwrap().ident;
        assert_ne!(ident0, ident1);
        // A deep change moves the shallow root (the Merkle property).
        fs.write(f, 0, b"x", 2).unwrap();
        assert_ne!(fs.stat(d).unwrap().ident, ident1);
        // The empty subtree again — the ident returns (content-addressed,
        // not history-addressed).
        fs.remove(sub, "f", 3).unwrap();
        fs.remove(d, "sub", 3).unwrap();
        assert_eq!(fs.stat(d).unwrap().ident, ident0);
    }

    #[test]
    fn dir_size_is_entry_count() {
        let mut fs = RamFs::new();
        let d = fs.create(0, "d", Kind::Dir, "root", 0).unwrap();
        fs.create(d, "a", Kind::File, "root", 0).unwrap();
        fs.create(d, "b", Kind::File, "root", 0).unwrap();
        assert_eq!(fs.stat(d).unwrap().size, 2);
    }

    // -----------------------------------------------------------------
    // v3: reclamation, generations, cached idents, symlinks, truncate
    // -----------------------------------------------------------------

    #[test]
    fn slots_recycle_and_stale_generations_die() {
        let mut fs = RamFs::new();
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        let gen0 = fs.node_gen(f).unwrap();
        fs.remove(0, "f", 1).unwrap();
        fs.release(f); // no open references: the VFS releases right away
        assert_eq!(fs.node_gen(f), None, "the freed slot reads dead");
        assert_eq!(fs.free, Vec::from([f]), "the slot joined the free list");

        // The reuse: create pops the free list, the slot's generation
        // is the bumped one.
        let g = fs.create(0, "g", Kind::File, "root", 2).unwrap();
        assert_eq!(g, f, "the freed slot is reused");
        assert_eq!(fs.node_gen(g), Some(gen0 + 1), "the generation moved");
        // The old (node, generation) pair is dead against the new tenant —
        // the no-ABA guarantee the old leak bought, without the leak.
        assert!(!fs.validate(f, gen0));
        assert!(fs.validate(g, gen0 + 1));
        // The recycled slot holds g's payload, not f's ghost.
        assert_eq!(fs.stat(g).unwrap().size, 0);
        assert_eq!(live_slots(&fs), 2);
    }

    #[test]
    fn release_of_an_attached_node_is_a_plain_close() {
        let mut fs = RamFs::new();
        let d = fs.create(0, "d", Kind::Dir, "root", 0).unwrap();
        let f = fs.create(d, "f", Kind::File, "root", 1).unwrap();
        fs.release(f);
        assert!(fs.node_gen(f).is_some(), "the tree still names it");
        assert_eq!(fs.lookup(d, "f"), Ok(f));
        fs.release(f);
        assert!(fs.node_gen(f).is_some(), "release twice, still attached");
        // Remove detaches; THEN release reclaims.
        fs.remove(d, "f", 2).unwrap();
        fs.release(f);
        assert_eq!(fs.node_gen(f), None);
        fs.release(f);
        assert_eq!(fs.node_gen(f), None, "a second release is a no-op");
    }

    #[test]
    fn unlink_keeps_the_payload_until_the_last_release() {
        let mut fs = RamFs::new();
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        fs.write(f, 0, b"payload", 1).unwrap();
        fs.remove(0, "f", 2).unwrap();
        // Detached but alive: open handles read AND write an unlinked
        // file (the POSIX discipline) — writes stay visible through
        // the handle, the ident moves, nobody's ancestors do (the
        // node left the tree).
        let mut buf = [0u8; 16];
        assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 7);
        assert_eq!(&buf[..7], b"payload");
        assert_eq!(fs.write(f, 7, b"!", 3).unwrap(), 1);
        assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 8);
        assert_eq!(fs.stat(f).unwrap().version, 2, "the detached write bumped");
        let ident = fs.stat(f).unwrap().ident;
        assert_eq!(ident, file_ident(b"payload!"));
        // The root's ident did NOT move: the detached node's mutations
        // stop the ancestor walk.
        let root_ident = fs.stat(0).unwrap().ident;
        fs.write(f, 8, b"?", 4).unwrap();
        assert_eq!(fs.stat(0).unwrap().ident, root_ident);
        // The last reference closes: the slot and its payload go.
        fs.release(f);
        assert_eq!(fs.stat(f), None);
        assert_eq!(live_slots(&fs), 1, "only the root remains");
        assert_eq!(fs.free, Vec::from([f]));
    }

    #[test]
    fn cached_idents_are_stable_and_cheap() {
        let mut fs = RamFs::new();
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        fs.write(f, 0, b"cached", 1).unwrap();
        // The write dirtied the chain.
        assert!(fs.nodes[f].node.as_ref().unwrap().ident_dirty.get());
        let ident1 = fs.stat(f).unwrap().ident;
        assert_eq!(ident1, file_ident(b"cached"));
        // The recompute cached it clean — the second stat is O(1) and
        // answers the same word.
        assert!(!fs.nodes[f].node.as_ref().unwrap().ident_dirty.get());
        assert_eq!(fs.stat(f).unwrap().ident, ident1);
        // The same discipline for a directory (the Merkle root).
        let d = fs.create(0, "d", Kind::Dir, "root", 2).unwrap();
        let f2 = fs.create(d, "x", Kind::File, "root", 2).unwrap();
        fs.write(f2, 0, b"deep", 3).unwrap();
        assert!(fs.nodes[d].node.as_ref().unwrap().ident_dirty.get());
        let d_ident1 = fs.stat(d).unwrap().ident;
        assert!(!fs.nodes[d].node.as_ref().unwrap().ident_dirty.get());
        assert_eq!(fs.stat(d).unwrap().ident, d_ident1);
    }

    #[test]
    fn ancestor_invalidation_moves_the_root_ident() {
        let mut fs = RamFs::new();
        let mid = fs.create(0, "mid", Kind::Dir, "root", 0).unwrap();
        let leaf = fs.create(mid, "leaf", Kind::Dir, "root", 0).unwrap();
        let f = fs.create(leaf, "f", Kind::File, "root", 0).unwrap();
        let root1 = fs.stat(0).unwrap().ident;
        let mid1 = fs.stat(mid).unwrap().ident;
        let leaf1 = fs.stat(leaf).unwrap().ident;
        // A deep write dirties the whole chain — the next stat of the
        // root reflects it (the Merkle property through the cache).
        fs.write(f, 0, b"x", 1).unwrap();
        assert!(fs.nodes[0].node.as_ref().unwrap().ident_dirty.get());
        assert_ne!(fs.stat(0).unwrap().ident, root1);
        assert_ne!(fs.stat(mid).unwrap().ident, mid1);
        assert_ne!(fs.stat(leaf).unwrap().ident, leaf1);
        // And everything cached clean again — the second pass is O(1).
        assert!(!fs.nodes[0].node.as_ref().unwrap().ident_dirty.get());
        let root2 = fs.stat(0).unwrap().ident;
        assert_eq!(fs.stat(0).unwrap().ident, root2);
    }

    #[test]
    fn rename_updates_both_parent_idents_and_keeps_the_content_ident() {
        let mut fs = RamFs::new();
        let d1 = fs.create(0, "d1", Kind::Dir, "root", 0).unwrap();
        let d2 = fs.create(0, "d2", Kind::Dir, "root", 0).unwrap();
        let f = fs.create(d1, "f", Kind::File, "root", 1).unwrap();
        fs.write(f, 0, b"move-me", 2).unwrap();
        let f_ident = fs.stat(f).unwrap().ident;
        let d1_ident = fs.stat(d1).unwrap().ident;
        let d2_ident = fs.stat(d2).unwrap().ident;
        let root_ident = fs.stat(0).unwrap().ident;

        // Both parents' versions bumped exactly once by the move (on
        // top of whatever their children's births already counted).
        let d1_v = fs.stat(d1).unwrap().version;
        let d2_v = fs.stat(d2).unwrap().version;
        fs.rename(d1, "f", d2, "g", 3).unwrap();
        // Both sides moved (the source lost a child, the target gained
        // one — the Merkle roots answer).
        assert_ne!(fs.stat(d1).unwrap().ident, d1_ident);
        assert_ne!(fs.stat(d2).unwrap().ident, d2_ident);
        // The root's ident returns to its pre-move value? No — the
        // content moved between the two dirs, but the root hashes
        // (d1, d2) idents, and the PAIR (d1's loss, d2's gain) is
        // order-sorted; the value here is that it changed at all.
        assert_ne!(fs.stat(0).unwrap().ident, root_ident);
        // The moved file's own ident: content unchanged, cache intact.
        assert_eq!(fs.stat(f).unwrap().ident, f_ident);
        assert_eq!(fs.lookup(d2, "g"), Ok(f));
        assert_eq!(fs.lookup(d1, "f"), Err(FsError::NoFile));
        assert_eq!(fs.stat(d1).unwrap().version, d1_v + 1);
        assert_eq!(fs.stat(d2).unwrap().version, d2_v + 1);
    }

    #[test]
    fn rename_refuses_cycles_and_nonempty_overwrites() {
        let mut fs = RamFs::new();
        let a = fs.create(0, "a", Kind::Dir, "root", 0).unwrap();
        let b = fs.create(a, "b", Kind::Dir, "root", 0).unwrap();
        // A dir into its own subtree would build a cycle the parent
        // walks could never exit — refused by tree edges (the core
        // checks the same by path): the target `b` sits under the moved
        // `a`.
        assert_eq!(fs.rename(0, "a", b, "a", 1), Err(FsError::BadPath));
        // A non-empty target dir refuses (POSIX rename over a full dir).
        let f = fs.create(b, "f", Kind::File, "root", 1).unwrap();
        let d3 = fs.create(0, "d3", Kind::Dir, "root", 1).unwrap();
        fs.create(d3, "occupied", Kind::File, "root", 1).unwrap();
        let d4 = fs.create(0, "d4", Kind::Dir, "root", 1).unwrap();
        fs.create(d4, "x", Kind::File, "root", 1).unwrap();
        assert_eq!(fs.rename(0, "d3", 0, "d4", 2), Err(FsError::DirNotEmpty));
        // A file target is replaced: the old node detaches (and is
        // released when unreferenced).
        let moved = fs.rename(0, "a", 0, "c", 3).unwrap();
        assert_eq!(moved, a);
        assert_eq!(fs.lookup(0, "a"), Err(FsError::NoFile));
        assert_eq!(fs.lookup(0, "c"), Ok(a));
        assert_eq!(fs.lookup(b, "f"), Ok(f), "the subtree moved whole");
        // Replace an EMPTY dir over a file:
        let e = fs.create(0, "e", Kind::Dir, "root", 4).unwrap();
        let f2 = fs.create(0, "f2", Kind::File, "root", 4).unwrap();
        fs.write(f2, 0, b"old", 5).unwrap();
        let over = fs.rename(0, "e", 0, "f2", 6).unwrap();
        assert_eq!(over, e, "the empty dir replaced the file");
        assert_eq!(fs.lookup(0, "f2"), Ok(e));
        // The overwritten file is detached-until-released.
        assert!(fs.stat(f2).is_some(), "detached alive");
        fs.release(f2);
        assert_eq!(fs.stat(f2), None);
    }

    #[test]
    fn same_directory_same_name_rename_is_a_noop() {
        let mut fs = RamFs::new();
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        fs.write(f, 0, b"x", 1).unwrap();
        let version = fs.stat(f).unwrap().version;
        let root_version = fs.stat(0).unwrap().version;
        let root_ident = fs.stat(0).unwrap().ident;
        assert_eq!(fs.rename(0, "f", 0, "f", 2), Ok(f));
        assert_eq!(fs.stat(f).unwrap().version, version, "no mutation, no bump");
        assert_eq!(fs.stat(0).unwrap().version, root_version);
        assert_eq!(fs.stat(0).unwrap().ident, root_ident);
    }

    #[test]
    fn symlinks_create_resolve_read_and_refuse_loops() {
        let mut fs = RamFs::new();
        let d = fs.create(0, "d", Kind::Dir, "root", 0).unwrap();
        let f = fs.create(d, "f", Kind::File, "root", 1).unwrap();
        fs.write(f, 0, b"through", 2).unwrap();

        // Create: the target is a single component; the wire's shape.
        let link = fs.create_symlink(d, "link", "f", "root", 3).unwrap();
        // Stat: kind 2, size = target length, ident = SHA(target).
        let st = fs.stat(link).unwrap();
        assert_eq!(st.kind, Kind::Symlink);
        assert_eq!(st.size, 1, "the target's byte length");
        assert_eq!(st.ident, file_ident(b"f"));
        // READ is readlink.
        let mut buf = [0u8; 16];
        assert_eq!(fs.read(link, 0, &mut buf).unwrap(), 1);
        assert_eq!(&buf[..1], b"f");
        // WRITE refuses UNSUPPORTED (a link's content is its target).
        assert_eq!(fs.write(link, 0, b"x", 4), Err(FsError::Unsupported));
        assert_eq!(fs.truncate(link, 0, 4), Err(FsError::Unsupported));
        // The FINAL lookup hands out the link itself...
        assert_eq!(fs.lookup(d, "link"), Ok(link));
        // ...an INTERMEDIATE step resolves, but the resolution must
        // land on a DIRECTORY: `link` names f (a file), so a lookup
        // through it is a step through a file — the walk's own error
        // word. A link handle itself is still legal (READ is readlink).
        assert_eq!(fs.lookup(link, "anything"), Err(FsError::NotDir));
        // A link to a DIRECTORY resolves as a dir argument: the
        // resolution follows it, and a lookup through it finds the
        // target's child.
        let sub = fs.create(d, "sub", Kind::Dir, "root", 5).unwrap();
        let deep = fs.create(sub, "deep", Kind::File, "root", 5).unwrap();
        let ldir = fs.create_symlink(d, "ldir", "sub", "root", 6).unwrap();
        assert_eq!(fs.lookup(ldir, "deep"), Ok(deep), "the dir argument resolves");
        // Transitive chains: link3 -> ldir -> sub — two hops, then the
        // target's child.
        let link3 = fs.create_symlink(d, "link3", "ldir", "root", 7).unwrap();
        assert_eq!(fs.lookup(link3, "deep"), Ok(deep), "two hops");
        // ...and a chain that lands on a file still refuses the step
        // (link2 -> link -> f: resolved, then through-a-file).
        let link2 = fs.create_symlink(d, "link2", "link", "root", 7).unwrap();
        assert_eq!(fs.lookup(link2, "anything"), Err(FsError::NotDir));
        // A dangling link answers not-found.
        let dead = fs.create_symlink(d, "dead", "nope", "root", 8).unwrap();
        assert_eq!(fs.lookup(dead, "anything"), Err(FsError::NoFile));
        // A cycle: c1 -> c2 -> c1 — the hop budget refuses ELOOP-style.
        let c1 = fs.create_symlink(d, "c1", "c2", "root", 9).unwrap();
        let c2 = fs.create_symlink(d, "c2", "c1", "root", 9).unwrap();
        let _ = c2;
        assert_eq!(fs.lookup(c1, "anything"), Err(FsError::BadPath));
        // A self-link too.
        let self_link = fs.create_symlink(d, "self", "self", "root", 10).unwrap();
        assert_eq!(fs.lookup(self_link, "anything"), Err(FsError::BadPath));
        // A link to a dir as a create dir argument lands in the target:
        // creating "through" the link plants the node in sub's map.
        let through = fs.create(ldir, "via-link", Kind::File, "root", 11).unwrap();
        assert_eq!(fs.lookup(sub, "via-link"), Ok(through), "created in the target");
        assert_eq!(fs.lookup(d, "via-link"), Err(FsError::NoFile), "not in d itself");
        // ...and a create refuses through a link-to-FILE dir argument.
        assert_eq!(fs.create(link, "x", Kind::File, "root", 12), Err(FsError::NotDir));
        // B.1 (2026-12-12): dot-bearing bodies are legal — the
        // resolver walks them physically (".." to the parent, "." a
        // no-op); the slashes were legal since the v4 POSIX round.
        assert!(fs.create_symlink(d, "dots", "../up", "root", 13).is_ok());
        assert!(fs.create_symlink(d, "dot", ".", "root", 13).is_ok());
    }

    #[test]
    fn truncate_resizes_both_ways_and_moves_the_ident() {
        let mut fs = RamFs::new();
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        fs.write(f, 0, b"0123456789", 1).unwrap();
        let v0 = fs.stat(f).unwrap().version;
        // Shrink: content truncates, size and ident follow.
        fs.truncate(f, 4, 2).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"0123");
        assert_eq!(fs.stat(f).unwrap().size, 4);
        assert_eq!(fs.stat(f).unwrap().ident, file_ident(b"0123"));
        assert_eq!(fs.stat(f).unwrap().version, v0 + 1, "truncate counts");
        assert_eq!(fs.stat(f).unwrap().mtime_ms, 2);
        // Grow: zero-filled (the sparse-write rule — growth never
        // restores bytes, the resize is the whole content now).
        fs.truncate(f, 6, 3).unwrap();
        assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 6);
        assert_eq!(&buf[..6], b"0123\0\0");
        assert_eq!(fs.stat(f).unwrap().ident, file_ident(b"0123\0\0"));
        // Truncate to zero: the empty content's ident.
        fs.truncate(f, 0, 4).unwrap();
        assert_eq!(fs.stat(f).unwrap().size, 0);
        assert_eq!(fs.stat(f).unwrap().ident, file_ident(b""));
        // A directory refuses NOT_FILE; a link UNSUPPORTED (covered in
        // the symlink test); a dead id refuses NOT_FOUND.
        let d = fs.create(0, "d", Kind::Dir, "root", 5).unwrap();
        assert_eq!(fs.truncate(d, 0, 6), Err(FsError::NotFile));
        assert_eq!(fs.truncate(999, 0, 6), Err(FsError::NoFile));
    }

    #[test]
    fn statvfs_reports_the_node_bookkeeping() {
        let mut fs = RamFs::new();
        let sv = fs.statvfs().unwrap();
        assert_eq!(sv.block_size, fs::FS_PAGE_SIZE);
        assert_eq!(sv.blocks_total, 0, "RAM blocks are unaccounted, not zero-free");
        assert_eq!(sv.nodes_total, 1, "the root slot");
        assert_eq!(sv.nodes_free, 0);
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        let sv = fs.statvfs().unwrap();
        assert_eq!(sv.nodes_total, 2);
        fs.remove(0, "f", 1).unwrap();
        fs.release(f);
        let sv = fs.statvfs().unwrap();
        assert_eq!(sv.nodes_total, 2, "the slot stays planted, reusable");
        assert_eq!(sv.nodes_free, 1, "and the free list says so");
    }

    #[test]
    fn absurd_sizes_refuse_instead_of_resizing() {
        // Аудит 2026-11-14: `checked_add` ловил заворот, но честное
        // слово с абсурдным размером шло прямо в `Vec::resize` — Abort
        // аллокации, смерть сервера. Потолок отказывает BadPath'ем.
        let mut fs = RamFs::new();
        let f = fs.create(0, "f", Kind::File, "root", 0).unwrap();
        assert_eq!(
            fs.write(f, u64::MAX - 9, b"0123456789abcde", 7),
            Err(FsError::BadPath)
        );
        assert_eq!(fs.write(f, u64::MAX - 3, b"abc", 7), Err(FsError::BadPath));
        assert_eq!(fs.truncate(f, u64::MAX, 7), Err(FsError::BadPath));
        assert_eq!(fs.truncate(f, u64::MAX / 2, 7), Err(FsError::BadPath));
        // Честные размеры не задеты.
        fs.truncate(f, 4096, 7).unwrap();
        fs.write(f, 0, b"hello", 7).unwrap();
    }
}
