//! The FsBackend seam — what the VFS core talks to instead of a tree.
//!
//! This is the "VFS-ification" of nvfs: its `FileServer` held one
//! `RamFs` concretely; here the mechanism (walks, handles, rights,
//! namespaces) lives in `server.rs` above this trait, and every
//! backing is one implementation — `RamFs` (demo/ramdisk), `ConstFs`
//! (mode 1: the loader's module windows, zero-copy sub-window facts)
//! and the mode-2 disk backing to come. The Linux VFS learned this as
//! an ops-vtable; in Rust it is a trait and the monomorphization is
//! free.
//!
//! `NodeId` is backend-private (the arena index today, an inode
//! tomorrow) — the core treats it as opaque and only ever passes it
//! back. Names belong to *directories*, not nodes: the parent's
//! children map holds them, so `stat` returns the node's facts
//! nameless and the core stitches the display name back from the
//! walk. Backends keep their own `owner` bookkeeping (local policy,
//! not wire surface — FS_ABI's Stat carries no owner).
//!
//! ## Reclamation and generations (v3)
//!
//! The trait grew the unlink-contract verbs: `remove` returns the node
//! it detached, `release` retires the slot when the *VFS layer's* open
//! reference count (which lives above the seam, in the handle tables)
//! hits zero, and `node_gen`/`validate` let a stale (node, generation) pair —
//! a Fid captured before the slot was freed and reused — read as dead
//! instead of aliasing a stranger. A backing with immortal ids
//! answers `node_gen = 0` forever and the whole plane collapses to
//! today's behavior; a slot-recycling backing bumps the generation on
//! free and the discipline holds. The open-reference count itself is
//! deliberately NOT a backend concern: handles are the VFS layer's
//! business, and a disk backing will journal deletions, not count
//! callers.

use alloc::string::String;
use alloc::vec::Vec;

use fs::{
    AttrRow, AttrSet, TimeSet, FS_E_BAD_PATH, FS_E_BUSY, FS_E_DIR_NOT_EMPTY, FS_E_EXISTS,
    FS_E_IO, FS_E_NOSPC, FS_E_NOT_DIR, FS_E_NOT_FILE, FS_E_NOT_FOUND, FS_E_NOATTR,
    FS_E_READ_ONLY, FS_E_UNSUPPORTED, StatVfs,
};

/// One search hit (the SEARCH plane, v10): the path relative to the
/// search root (`a/b/c` — no leading slash), the backing's ranking
/// and the row facts. Paths are the BACKING's own, volume-rooted —
/// the core relativizes them to the caller's search root and
/// stitches the caller's namespace back on top.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub path: String,
    /// The ranking weight (comparable within one reply only).
    pub score: u32,
    pub kind: Kind,
    pub size: u64,
    pub mtime_ms: u64,
}

/// A file's zero-copy window facts: the backing serves this file's bytes
/// directly out of a frame the server holds a capability for — the
/// module backing (the loader's read-only window grants), where every
/// boot file lives at byte 0 of its own module frame. `frame` is the
/// frame capability id in the server's space, `off` the file's first
/// byte inside that frame's coverage, `len` the file's byte length.
///
/// The kernel's mint constraint — page-aligned, page-granular
/// sub-ranges — makes `off` the alignment pivot: a file at a
/// page-aligned `off` (a module file's is 0 by the loader's window
/// convention) answers windows at page-aligned read offsets; the
/// dispatcher checks `(off + offset) % page == 0` before it mints and
/// falls to the copy/materialized plane otherwise. A backing that
/// hands out facts also guarantees the frame's tail beyond `len` is
/// zero (the window contract's padding rule — the module backing
/// verifies it once, at construction).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowFacts {
    /// The module frame's capability id (the server's space).
    pub frame: u64,
    /// The file's first byte inside that frame's coverage.
    pub off: u64,
    /// The file's byte length.
    pub len: u64,
}

/// The three kinds FS_ABI speaks (the CREATE slot and the Stat kind
/// byte; v3 added the symlink).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

impl Kind {
    /// The wire byte.
    pub fn as_byte(self) -> u8 {
        match self {
            Kind::File => fs::FS_KIND_FILE,
            Kind::Dir => fs::FS_KIND_DIR,
            Kind::Symlink => fs::FS_KIND_SYMLINK,
        }
    }

    /// The wire byte back (`None` — anything else is a malformed word,
    /// refused fail-closed).
    pub fn from_byte(b: u64) -> Option<Self> {
        match b {
            0 => Some(Kind::File),
            1 => Some(Kind::Dir),
            2 => Some(Kind::Symlink),
            _ => None,
        }
    }
}

/// Backend-level failure. These map onto the stable FS status row via
/// [`FsError::status`] — the same mapping nvfs's `fs_code` did, now
/// against the ABI codes the row grew in v2 and v3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    /// No such node (the walk missed, or the parent lost the name).
    NoFile,
    /// A component step through a file.
    NotDir,
    /// A read/write of a directory.
    NotFile,
    /// The name is taken.
    Exists,
    /// A remove of a non-empty directory.
    DirNotEmpty,
    /// A malformed name or an offset that wraps the address space.
    BadPath,
    /// The backing itself failed: a device error or detected on-media
    /// corruption (the disk backing's word for a dead block device, a
    /// failed page CRC — the transfer did not happen). Distinct from
    /// [`FsError::ReadOnly`] (an era) and [`FsError::Unsupported`] (a
    /// missing feature): the feature exists, the storage betrayed it.
    Io,
    /// A write against a read-only backing (ConstFS, mode-1 FS).
    ReadOnly,
    /// The op or kind is one the protocol speaks but this backing does
    /// not (v3): a symlink CREATE on ConstFs, a WRITE through a
    /// symlink. Not `ReadOnly` — the backing never had the feature;
    /// not `NoFile` — the word is known.
    Unsupported,
    /// The backing's storage is exhausted (the disk era's honesty
    /// word, plan #2 2026-11-15): the volume is healthy and full —
    /// distinct from `Io` (it betrayed) and `ReadOnly` (the era
    /// refuses). Retryable by freeing space.
    NoSpace,
    /// The server's own lazy-resource budget is spent (the window
    /// page budget, plan #15): the backing is fine, the *server*
    /// refuses to spend another page right now.
    Busy,
    /// Something else holds the node; it goes first (HLFS: a former file
    /// of a document whose own older versions are still there).
    Held,
    /// No such attribute (v4, the attribute plane): a named attribute
    /// the node does not carry — the POSIX `ENODATA` word.
    NoAttr,
}

impl FsError {
    /// The stable status word for the reply.
    pub fn status(self) -> u64 {
        match self {
            FsError::NoFile => FS_E_NOT_FOUND,
            FsError::NotDir => FS_E_NOT_DIR,
            FsError::NotFile => FS_E_NOT_FILE,
            FsError::Exists => FS_E_EXISTS,
            FsError::DirNotEmpty => FS_E_DIR_NOT_EMPTY,
            FsError::BadPath => FS_E_BAD_PATH,
            FsError::Io => FS_E_IO,
            FsError::ReadOnly => FS_E_READ_ONLY,
            FsError::Unsupported => FS_E_UNSUPPORTED,
            FsError::NoSpace => FS_E_NOSPC,
            FsError::Busy | FsError::Held => FS_E_BUSY,
            FsError::NoAttr => FS_E_NOATTR,
        }
    }
}

/// A node's facts, nameless (see the module doc: names belong to the
/// parent's children map). `size` is bytes for files, the target
/// length for symlinks, the entry count for directories (the Stat
/// contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStat {
    pub kind: Kind,
    /// The mutation counter — the qid's version half.
    pub version: u64,
    /// The content identity (docs/fs-abi-v2.md §5): a stable cache key
    /// locally, a self-verifying address on the network face.
    pub ident: [u8; fs::FS_IDENT_SIZE],
    pub size: u64,
    pub mtime_ms: u64,
}

/// The bit of a [`NodeId`] that marks a view of an old state
/// ([`FsBackend::view`]). No backing numbers anything else so high.
pub const VIEW_NODE: NodeId = 1 << (NodeId::BITS - 1);

/// One state of a file ([`FsBackend::states`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub no: u32,
    pub kept: bool,
    pub present: bool,
    pub size: u64,
    pub mtime_ms: u64,
    /// When the next one took its place; 0 for the present one.
    pub until_ms: u64,
    /// Empty: none.
    pub label: Vec<u8>,
}

/// Something removed from a directory ([`FsBackend::trash`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gone {
    pub id: u64,
    pub name: String,
    pub kind: Kind,
    pub time_ms: u64,
    /// The room it takes; `None`: not counted yet.
    pub bytes: Option<u64>,
    pub kept: bool,
    /// The label it was hidden by when it was removed; an unreadable one is
    /// `Some` of nothing, which no session holds.
    pub label: Option<Vec<u8>>,
}

/// Where a fence is ([`FsBackend::fence`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fence {
    /// Everything written before it began is on the media.
    Done,
    /// The disk must be flushed, then [`FsBackend::fence_passed`] called
    /// with this step.
    Flush(u64),
    /// Not now: a group of changes is open.
    Later,
}

/// One backing. All positions are node ids; all names are single
/// components (the core validated them against `fs::valid_component`
/// before they got here — the backends re-check, defence in depth).
///
/// Mutations stamp `now_ms` (injected time: host tests use synthetic
/// clocks, the entry loop uses the srv-timer clock).
///
/// The mutation verbs (`write`, `truncate`, `rename`, `create`,
/// `create_symlink`, `remove`) are the ones a new backing may default
/// to refusing — the defaults answer read-only/unsupported, so a
/// minimal read-only backing implements the read plane and inherits
/// honest refusals for the write plane.
pub trait FsBackend {
    /// The backing's root node.
    fn root(&self) -> NodeId;

    /// The node's zero-copy window facts, when the backing serves this
    /// file's bytes directly out of a frame it named at construction
    /// (the module backing — see [`WindowFacts`]). `None` — every
    /// directory's, and the copy backings' whole answer: READ fills the
    /// caller's frame and READ_WINDOW materializes, the honest shapes
    /// they always served.
    fn window(&self, node: NodeId) -> Option<WindowFacts> {
        let _ = node;
        None
    }

    /// One component down. `Err(NotDir)` — the source is a file;
    /// `Err(NoFile)` — no such child. (The distinction is the walk's
    /// error contract: through-a-file and missing-step are different
    /// words in the reply.)
    ///
    /// A backing that knows symlinks resolves a symlink *dir argument*
    /// to its target (v3: a path may step through a link), while the
    /// final component hands out the link node itself — READ on it is
    /// readlink, and the core's stat of it reports kind 2. Resolution
    /// is the backing's private business (targets are relative to the
    /// link's parent, depth-capped); the core only ever sees node ids.
    fn lookup(&self, dir: NodeId, name: &str) -> Result<NodeId, FsError>;

    /// The node's nameless facts (`None` — the node is not of this
    /// backing, or no longer alive; the core treats that as
    /// not-found, defensively). Never resolves a symlink dir argument:
    /// a handle naming a link stats the link (kind 2, size = target).
    fn stat(&self, node: NodeId) -> Option<NodeStat>;

    /// [`Self::stat`] without the content ident (zeros allowed): kind,
    /// version, size and mtime only — the core's OPEN, WALK and
    /// directory checks need no more. A backing whose ident costs work
    /// (RamFs hashes content lazily, and a dirty directory re-hashes
    /// its Merkle row) answers here without it (2026-12-09).
    fn stat_brief(&self, node: NodeId) -> Option<NodeStat> {
        self.stat(node)
    }

    /// The whole directory, sorted by name (the arena's BTreeMap order
    /// is the contract — READDIR streams them in that order).
    /// `Err(NotDir)` on a file. A symlink dir argument lists its
    /// target, the same resolution `lookup` applies.
    fn readdir(&self, dir: NodeId) -> Result<Vec<(String, NodeStat)>, FsError>;

    /// Read into `out` at `off`; the count actually read (0 at/after
    /// EOF). `Err(NotFile)` on a directory. On a symlink this is
    /// readlink: the target's bytes (v3).
    fn read(&self, node: NodeId, off: u64, out: &mut [u8]) -> Result<u32, FsError>;

    /// Write `data` at `off`; bumps the node's version and mtime.
    /// Returns the count written. `Err(Unsupported)` on a symlink (a
    /// link's content is its target — rewrite the link with a fresh
    /// CREATE, not a write).
    fn write(&mut self, node: NodeId, off: u64, data: &[u8], now_ms: u64) -> Result<u32, FsError>;

    /// Create under `dir`; the new node (born empty, version 0). A
    /// symlink dir argument creates in its target (the resolution
    /// `lookup` applies). A symlink is born through
    /// [`FsBackend::create_symlink`], not here.
    fn create(
        &mut self,
        dir: NodeId,
        name: &str,
        kind: Kind,
        owner: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError>;

    /// Create a symlink whose content is `target` — a single component
    /// relative to the link's parent dir (the v3 wire decodes exactly
    /// that shape; a multi-component target is a later round's
    /// business). The default refusal is the ConstFs answer: the
    /// module backing cannot grow a third kind of node.
    fn create_symlink(
        &mut self,
        _dir: NodeId,
        _name: &str,
        _target: &str,
        _owner: &str,
        _now_ms: u64,
    ) -> Result<NodeId, FsError> {
        Err(FsError::Unsupported)
    }

    /// Remove the named child of `dir` (bumps the parent's version) —
    /// and returns the node id it detached (v3 grew the return type:
    /// the core tracks the node's open references above the seam and
    /// needs to know WHICH node lost its name). POSIX unlink
    /// semantics by contract with the core: the dentry detaches here,
    /// the node's payload stays readable/writable through any open
    /// handle, and [`FsBackend::release`] reclaims the slot when the
    /// last reference closes (immediately, if none ever did).
    fn remove(&mut self, dir: NodeId, name: &str, now_ms: u64) -> Result<NodeId, FsError>;

    /// The VFS layer's last open reference on `node` just closed —
    /// reclaim whatever the node holds that no dentry and no handle
    /// can reach anymore. Default: nothing (a backing that never
    /// recycles slots has nothing to reclaim). RamFs frees the slot
    /// if the node is detached; an attached node's release is a plain
    /// close and a no-op.
    fn release(&mut self, _node: NodeId) {}

    /// The same close when the disk is busy: only what needs memory alone.
    /// The rest waits for the next fence.
    fn closed(&mut self, _node: NodeId) {}

    /// The node's generation word, when the node is alive — the
    /// stale-Fid guard's other half. A backing that recycles slots
    /// bumps the generation on every free, so a Fid that captured
    /// `(node, generation)` before the free reads dead against the reused
    /// slot; a backing with immortal ids may answer 0 forever. The
    /// default derives liveness from `stat` with the immortal answer.
    fn node_gen(&self, node: NodeId) -> Option<u64> {
        if self.stat(node).is_some() {
            Some(0)
        } else {
            None
        }
    }

    /// The name of what the file holds now ([`crate::contents`]). `None`: the
    /// backing keeps none, and nothing may be kept for it.
    fn content(&mut self, _node: NodeId) -> Option<u64> {
        None
    }

    /// Whether a Fid's captured `(node, generation)` pair still names
    /// a live node — every Fid-bearing op validates through this (a
    /// stale pair answers `FS_E_BAD_HANDLE` at the core, never a
    /// stranger's bytes). Default: the generation word must match
    /// exactly.
    fn validate(&self, node: NodeId, generation: u64) -> bool {
        self.node_gen(node) == Some(generation)
    }

    /// Resize the file to `new_size` bytes — down and up; growth
    /// zero-fills (the sparse-write rule). Bumps the version, stamps
    /// mtime, marks the ident dirty (v3: TRUNCATE is a mutation). The
    /// default refusal is the read-only answer: ConstFs's tree cannot
    /// shrink, and a backing that cannot resize is honest about it.
    fn truncate(&mut self, _node: NodeId, _new_size: u64, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    /// Move `old_name` under `old_dir` to `new_name` under `new_dir`
    /// (same backing, same-directory moves included); returns the
    /// moved node. The target may be replaced — the overwritten node
    /// detaches exactly like a `remove` (the core releases it when
    /// unreferenced). The default refusal is the read-only answer:
    /// ConstFs's names are baked.
    fn rename(
        &mut self,
        _old_dir: NodeId,
        _old_name: &str,
        _new_dir: NodeId,
        _new_name: &str,
        _now_ms: u64,
    ) -> Result<NodeId, FsError> {
        Err(FsError::ReadOnly)
    }

    /// Add a hard link: the name `name` in `dir` for the existing
    /// non-directory `target` (same backing). The default is the honest
    /// "this backing has no hard links" answer.
    fn link(&mut self, _dir: NodeId, _name: &str, _target: NodeId, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Whether `node` still has a name after a `remove` (a hard link
    /// survived): the core then sends no GONE. Backings without hard
    /// links never answer yes.
    fn linked(&self, _node: NodeId) -> bool {
        false
    }

    /// The backing's capacity facts (v3 STATVFS). The core resolves
    /// the handle's binding first, so the answer is always the
    /// mounted backing's own — a mount point answers its target's
    /// budget. Required: every backing must be able to describe
    /// itself (the honest zero/zero "unaccounted" blocks beat a
    /// lying default).
    fn statvfs(&self) -> Result<StatVfs, FsError>;

    /// The durability fence (FSYNC, plan #1 2026-11-15): flush the
    /// backing's dirty state to its media — the disk backing's
    /// journal commit, `Ok(())` for the backings whose durability is
    /// structural (RamFs is RAM — always durable; ConstFs is
    /// immutable — always durable; exactly the old no-op contract,
    /// now an honest implementation of it). A poisoned disk backing
    /// answers `Io`.
    fn flush(&mut self) -> Result<(), FsError> {
        Ok(())
    }

    /// [`Self::flush`] in steps, for a backing whose disk may be flushed
    /// while other calls go on ([`Self::tend`], `shared::Engine::fence`).
    fn fence(&mut self) -> Result<Fence, FsError> {
        Err(FsError::Unsupported)
    }

    /// The disk flush [`Fence::Flush`] asked for is over.
    fn fence_passed(&mut self, _step: u64, _flushed: Result<(), FsError>) -> Result<Fence, FsError> {
        Err(FsError::Unsupported)
    }

    /// Whether a write to `node` that was accepted could not be stored later
    /// (its file's map is damaged). Told once, to whoever asks for this file's
    /// durability: after a fence, which by itself says nothing of it.
    fn lost(&mut self, _node: NodeId) -> Result<(), FsError> {
        Ok(())
    }

    /// How many times that has happened: for the log.
    fn losses(&self) -> u64 {
        0
    }

    /// The backing keeps earlier states of its files, and some of them grow
    /// old: in how many milliseconds [`Self::tidy`] should have its turn.
    /// `None`: there is nothing to thin out. `now_ms`: the wall clock, if
    /// there is one; while nobody asks for anything, this is how the backing
    /// learns that time goes on.
    fn tidy_due(&mut self, _now_ms: Option<u64>) -> Option<u64> {
        None
    }

    /// A bounded piece of that work, for a moment when the volume is quiet.
    fn tidy(&mut self) -> Result<(), FsError> {
        Ok(())
    }

    /// Changes whose earlier state should have been kept and was not (the
    /// history is damaged): for the log.
    fn unkept(&self) -> u64 {
        0
    }

    /// Enough changes wait for a fence that it should not wait for its time.
    fn pressed(&self) -> bool {
        false
    }

    /// Somebody will make the changes durable in time: the backing need
    /// not. `true`: it knows [`Self::fence`], a read that fails for want of
    /// the disk leaves no trace, and [`Self::release`] may be skipped: it
    /// only does early what the next fence does anyway. (Not quite, for a
    /// file that keeps its versions: a close nobody told of costs one.)
    fn tend(&mut self) -> bool {
        false
    }

    /// The fence of an unmount: [`Self::flush`], and the volume is left
    /// clean.
    fn unmount(&mut self) -> Result<(), FsError> {
        self.flush()
    }

    /// Changes that no fence covers yet: a number that moves with every
    /// one of them. The server owes such a backing a [`Self::flush`]
    /// within five seconds of the first (`crate::lanes::Watched`).
    fn unsynced(&self) -> Option<u64> {
        None
    }

    /// Групповая фиксация (план #4, 2026-11-15): `begin` — операции
    /// копят образы **без коммита**, `commit` — одна транзакция
    /// (барьеры амортизируются, батч атомарен), `abort` — откат.
    /// Возврат `begin`: группировка реальна (`true` — бекенд
    /// группирует, мутации после begin не зафиксированы до commit) или
    /// no-op (`false` — бекенд без журнала, каждая операция фиксирует
    /// себя; abort ничего не откатывает, вызывающий не считает
    /// рождённое откаченным).
    fn group_begin(&mut self) -> Result<bool, FsError> {
        Ok(false)
    }

    fn group_commit(&mut self) -> Result<(), FsError> {
        Ok(())
    }

    fn group_abort(&mut self) {}

    // -- v4: the attribute plane (HLFS-spec ЗВ-5) ----------------------
    // Defaults are the read-only world's honest answers: a backing
    // that ships no attribute rows of its own still answers the row
    // (synthesized from its own `stat` — mode 0555/0444, uid/gid 0,
    // nlink 1), still refuses every set (ReadOnly — the era's own
    // word, never a guess), and owns no named attributes (NoAttr, the
    // empty list). RamFs implements the whole plane; the disk era
    // journals it.

    /// Whether the backing takes writes to this node at all; whose they
    /// may be is the session's matter. Programs look at the mode before
    /// they write (rustc does).
    fn writable(&self, _node: NodeId) -> bool {
        false
    }

    /// The node's fixed attribute row — mode/uid/gid/nlink/three
    /// times/size/ino, the GETATTR answer. Default: the backing's own
    /// `stat`, and the mode by [`Self::writable`]: 0555, symlinks 0777 —
    /// and `w` for the owner where one can write. Files too: whether one
    /// starts is its manifest's word or its `#!`, not a mode's.
    fn attr_row(&self, node: NodeId) -> Option<AttrRow> {
        let st = self.stat(node)?;
        // The kind's `S_IF*` bits (the wire's kind byte does not map
        // linearly onto them — the explicit row, the same one the
        // POSIX side's `from_node` carries).
        let kind_bits = match st.kind {
            Kind::Dir => 0x4000,
            Kind::Symlink => 0xA000,
            Kind::File => 0x8000,
        };
        let perms = match st.kind {
            Kind::Dir | Kind::File => 0o555,
            Kind::Symlink => 0o777,
        } | if self.writable(node) { 0o200 } else { 0 };
        let (sec, ms) = (st.mtime_ms / 1000, st.mtime_ms % 1000);
        Some(AttrRow {
            mode: kind_bits | perms,
            uid: 0,
            gid: 0,
            nlink: if st.kind == Kind::Dir { 2 } else { 1 },
            atime_sec: sec,
            atime_nsec: ms * 1_000_000,
            mtime_sec: sec,
            mtime_nsec: ms * 1_000_000,
            ctime_sec: sec,
            ctime_nsec: ms * 1_000_000,
            size: st.size,
            // Inode identity is per backing, not the content hash:
            // separately named equal files must not be equivalent.
            ino: (node as u64).wrapping_add(1),
        })
    }

    /// SETATTR: the mode/uid/gid row (each field `None` = unchanged).
    /// A mutation: ctime stamps. Default: the read-only answer.
    fn setattr(&mut self, _node: NodeId, _set: &AttrSet, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    /// SETTIME: the atime/mtime pair (per-field omit). A mutation:
    /// ctime stamps. Default: the read-only answer.
    fn set_times(&mut self, _node: NodeId, _times: &TimeSet, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    /// Whether the backing stores named forks (xattrs) itself. A
    /// backing that does not (FAT, ISO, HLFS until its format grows
    /// them, the boot module tree) gets them from the core: a hidden
    /// `.forks/<file>/<fork>` tree beside the file (server.rs).
    fn native_forks(&self) -> bool {
        false
    }

    /// Whether the backing moves that hidden tree along itself: a rename or
    /// a removal of an entry takes its `.forks/<file>` with it in the same
    /// transaction, and a directory that holds nothing else is empty. The
    /// core then only reads and writes the forks. (HLFS: a trashed file must
    /// come back with its label.)
    fn carries_forks(&self) -> bool {
        false
    }

    /// XGET: the named attribute's value. Default: no such attribute.
    fn xattr_get(&self, _node: NodeId, _name: &str) -> Result<Vec<u8>, FsError> {
        Err(FsError::NoAttr)
    }

    /// XSET: set the named attribute (`flags`: 0 create-or-replace,
    /// 1 create-only → `Exists`, 2 replace-only → `NoAttr`). Default:
    /// the read-only answer.
    fn xattr_set(
        &mut self,
        _node: NodeId,
        _name: &str,
        _value: &[u8],
        _flags: u64,
        _now_ms: u64,
    ) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    /// XLIST: the node's attribute names (name order is the backing's;
    /// RamFs answers the BTreeMap's sorted row). Default: the empty
    /// list — a backing without named attributes owns none.
    fn xattr_list(&self, _node: NodeId) -> Result<Vec<String>, FsError> {
        Ok(Vec::new())
    }

    /// XREMOVE: remove the named attribute. Default: no such
    /// attribute (the empty list's own refusal).
    fn xattr_remove(&mut self, _node: NodeId, _name: &str, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::NoAttr)
    }

    // -- v14: the history plane (HLFS-spec §4.6) -------------------------
    // Old states of files and what was removed. Default: `Unsupported`,
    // the backing keeps no history. Whose right each word takes is the
    // core's business (server.rs).

    /// A read-only node for the state of `node` that `named` names (the word
    /// after `;`: a number, `-K`, a label). Its id carries [`VIEW_NODE`] and
    /// is never given twice; it lives until `release`.
    fn view(&mut self, _node: NodeId, _named: &str) -> Result<NodeId, FsError> {
        Err(FsError::Unsupported)
    }

    /// The states of a file, the oldest first, the present one last.
    fn states(&self, _node: NodeId) -> Result<Vec<State>, FsError> {
        Err(FsError::Unsupported)
    }

    /// Keep the present state for good, under `label` unless it is empty.
    /// Answers its number.
    fn keep(&mut self, _node: NodeId, _label: &str, _now_ms: u64) -> Result<u32, FsError> {
        Err(FsError::Unsupported)
    }

    /// Let a kept state grow old again.
    fn unkeep(&mut self, _node: NodeId, _no: u32, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Destroy one state, or with 0 all the old ones that are not kept, a
    /// bounded number per call. Answers how many are left to destroy.
    fn drop_state(&mut self, _node: NodeId, _no: u32, _now_ms: u64) -> Result<u64, FsError> {
        Err(FsError::Unsupported)
    }

    /// What was removed from the directory `dir`, ids ascending.
    fn trash(&self, _dir: NodeId) -> Result<Vec<Gone>, FsError> {
        Err(FsError::Unsupported)
    }

    /// Bring a removed entry of `dir` back as `name` in `to`. A taken name
    /// is `Exists`.
    fn restore(&mut self, _dir: NodeId, _id: u64, _to: NodeId, _name: &str, _now_ms: u64) -> Result<NodeId, FsError> {
        Err(FsError::Unsupported)
    }

    /// Destroy a removed entry of `dir`.
    fn purge(&mut self, _dir: NodeId, _id: u64, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// The node's own rule, if it has one, and whether history is kept.
    fn history(&self, _node: NodeId) -> Result<(Option<bool>, bool), FsError> {
        Err(FsError::Unsupported)
    }

    /// Set the node's own rule or lift it.
    fn set_history(&mut self, _node: NodeId, _rule: Option<bool>, _now_ms: u64) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Unlink the directory `name` of `dir` with everything in it, at once.
    fn remove_tree(&mut self, _dir: NodeId, _name: &str, _now_ms: u64) -> Result<NodeId, FsError> {
        Err(FsError::Unsupported)
    }

    /// The values of the fork `fork` of everything that would go with the
    /// directory `top`, itself not included: of what was removed from inside
    /// it as well. One that cannot be read is an error. Removed directories
    /// answer too ([`Gone::id`]).
    fn forks_under(&self, _top: u64, _fork: &str) -> Result<Vec<Vec<u8>>, FsError> {
        Err(FsError::Unsupported)
    }

    /// Whether `node` is `top` or lies below it.
    fn is_under(&self, node: NodeId, top: NodeId) -> bool {
        node == top
    }

    // -- v10: the search plane (HLFS 0.4 §13) ---------------------------
    // The backing's term index, if it has one: `query` is the raw
    // term string (the backing tokenizes it with its own rules),
    // `names_only` skips content tokenization. Hits carry the BACKING's
    // own paths, only those below `root` (`""` — the whole tree); the
    // core relativizes and drops what the session may not see, so it
    // asks page by page: `cursor` (from 0) advances past the ranked
    // hits examined, and a page shorter than `limit` is the last.
    // The default is the honest missing-feature word: a backing
    // without an index does not guess.

    /// SEARCH: the term index's answer. Default: `Unsupported`.
    fn search(
        &self,
        _query: &str,
        _names_only: bool,
        _root: &str,
        _cursor: &mut usize,
        _limit: usize,
    ) -> Result<(Vec<SearchHit>, u64), FsError> {
        Err(FsError::Unsupported)
    }
}

/// The backend-private node handle (opaque to the core).
pub type NodeId = usize;
