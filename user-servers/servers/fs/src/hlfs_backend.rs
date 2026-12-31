//! The HLFS disk backing — [`FsBackend`] over `hlfs::Volume` (the
//! first mode-2 seam, INTEGRATION.md §1.1): a mounted HLFS volume's
//! objects become the VFS's nodes, and the core's walk/stat/read
//! planes run against real on-media structures instead of a tree.
//!
//! ## The mapping
//!
//! - **`NodeId` is the object's OID** (hlfs OIDs are stable and never
//!   reused — §4.8), so the Fid discipline's `(node, generation)`
//!   pair takes the trait's immortal answer: liveness only, never the
//!   head's content gen (WRITE bumps the head gen — the qid's version
//!   half — but the incarnation never moves under a live OID, so a
//!   Fid survives the writes its own session and others make; the
//!   strict pair was the read-only era's shape, and the write plane
//!   broke its assumption — the handoff round's knot, decided
//!   2026-11-15).
//! - **`stat`** maps `StatOut`: kind 1→file / 2→dir (anything else —
//!   a superblock shadow or a future kind — is not representable on
//!   this wire and reads as not-alive, fail-closed), `version` = gen
//!   and the writes that still wait in memory above it (each moves it),
//!   `ident` rides verbatim (None — "not committed" — zeroes, the
//!   same fail-closed zeros the wire's decoder accepts), and a
//!   directory's `size` is its entry count per the Stat contract
//!   (counted while scanning the directory; hlfs's own size word is the
//!   resident byte count, a private shape). `mtime` converts hlfs's
//!   ns-from-the-1601-anchor into unix ms (`EPOCH_OFFSET_UNIX_NS`),
//!   clamping at 0 — hlfs's "0 = unknown" reads as the epoch, never
//!   as a date before history.
//! - **`readdir`** sorts by name. hlfs hands entries back in
//!   hash-dht order (§4.7); the trait's contract (and READDIR's
//!   pagination, whose cookie is the served entry's identity) needs
//!   name order, so the backing sorts — byte-wise, the same order the
//!   core's merged listing re-sorts into.
//! - **`read`** clamps to the file's tail before touching hlfs: the
//!   trait's contract says `0` at/after EOF and a short count at the
//!   last page, while hlfs's `read` answers `E_RANGE` past the end —
//!   the clamp is the seam, the caller never sees a bounds word a
//!   page-quantum read would trip constantly.
//! - **errors** map one-to-one where the meanings match (§5 ↔ the
//!   status row): Noent→NoFile, NotDir→NotDir, IsDir→NotFile,
//!   Inval/Range→BadPath, Unsupported/Unresolved→Unsupported (the
//!   latter: remote chunks are hlfs-fetch's M5), ReadonlyVersion→
//!   ReadOnly, Corrupt/Io→[`FsError::Io`] — the new word the disk
//!   backing needed (a dead device or a failed page CRC is neither an
//!   era nor a missing feature). Access has no honest target yet
//!   (hlfs's key plane is unwired); it answers Unsupported until the
//!   `Perm` variant lands with the write slice.
//! - **the write plane is live** (the 2026-11-15 round: create /
//!   write / remove / rename ride `create_in`/`write`/`remove_in`/
//!   `rename_in` — one hlfs transaction per op, the undo ledger and
//!   the NoSpace word underneath); `flush` commits the
//!   journal (FSYNC's real customer, plan #1), `unmount` checkpoints it. Still absent by hlfs's own
//!   vocabulary: symlinks (`Unsupported` — the feature never existed
//!   here, not an era) and `truncate` (no hlfs verb yet — the trait's
//!   read-only default answers).
//! - **`window` stays `None`** (the trait's copying-backing default):
//!   hlfs's bytes live in block-device pages the server does not
//!   hold frames for; READ_WINDOW materializes through the core, the
//!   honest mode-2 shape.
//! - **`statvfs`** rides `Volume::df`: the device's 4096-byte blocks
//!   are the block budget (free blocks from the AG allocator), and
//!   the object-table length the node budget — with `nodes_free = 0`
//!   as truth, not unaccounted: OIDs are never reused, nothing is
//!   ever free again.
//!
//! The volume sits in a `RefCell` because the trait's read plane
//! answers `&self` while every `Volume` call needs `&mut` (the
//! `BlockDevice` reads through it); the server is single-threaded, so
//! a contended borrow is a bug, not a wait. Host tests mount a
//! `Volume<MemDevice>` over a freshly `mkfs`'d image — the full
//! dispatcher runs against a real filesystem without QEMU
//! (INTEGRATION.md §1.3, НФТ-6).

use core::cell::RefCell;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use fs::StatVfs;

use hlfs::block::BlockDevice;
use hlfs::consts::{EPOCH_OFFSET_UNIX_NS, KIND_DIR, KIND_FILE};
use hlfs::err::HlfsError;
use hlfs::volume::{StatOut, Volume};

use crate::backend::{Fence, FsBackend, FsError, Gone, Kind, NodeId, NodeStat, State, VIEW_NODE};
use crate::contents::Contents;
use crate::server::{LABEL_FORK, LABEL_MAX};

/// One mounted HLFS volume as a file tree.
pub struct HlfsBackend<D: BlockDevice> {
    vol: RefCell<Volume<D>>,
    read_only: bool,
    /// Open views: the document and the number of the state. Only that: the
    /// blocks of an evicted state are somebody else's by the next read, so
    /// each read looks the state up again.
    views: BTreeMap<NodeId, (u64, u32)>,
    next_view: NodeId,
    contents: Contents,
    /// `Volume::dropped` when the names were last looked at: a write that
    /// could not be stored gives the file its old bytes back.
    dropped: u64,
}

/// Old states one DROP destroys before it answers: the rest is the client's
/// next call, and others get their turn between them.
const DROP_STEP: usize = 64;

impl<D: BlockDevice> HlfsBackend<D> {
    /// Mount an already-mounted volume (the composition root owns the
    /// `Volume::mount` — and, later, the GIO device under it).
    pub fn new(vol: Volume<D>) -> Self {
        Self::with_read_only(vol, false)
    }

    pub(crate) fn with_read_only(vol: Volume<D>, read_only: bool) -> Self {
        let dropped = vol.dropped;
        let views = BTreeMap::new();
        Self { vol: RefCell::new(vol), read_only, views, next_view: VIEW_NODE, contents: Contents::new(), dropped }
    }

    pub(crate) fn status(error: HlfsError) -> u64 {
        Self::hlfs_err(error).status()
    }

    fn step(left: Option<u64>) -> Fence {
        left.map_or(Fence::Done, Fence::Flush)
    }

    fn require_writable(&self) -> Result<(), FsError> {
        if self.read_only { Err(FsError::ReadOnly) } else { Ok(()) }
    }

    /// hlfs's error row onto the ABI status row (the module doc's
    /// table, one place).
    fn hlfs_err(e: HlfsError) -> FsError {
        match e {
            HlfsError::Noent => FsError::NoFile,
            HlfsError::Exists => FsError::Exists,
            HlfsError::NotEmpty => FsError::DirNotEmpty,
            HlfsError::Held => FsError::Held,
            HlfsError::NotDir => FsError::NotDir,
            HlfsError::IsDir => FsError::NotFile,
            // Inval: a malformed argument; Range: past the object's end
            // (only reachable past the read clamp — fail as a bad path).
            HlfsError::Inval(_) | HlfsError::Range => FsError::BadPath,
            // The key plane is unwired and remote chunks are M5's
            // hlfs-fetch: features this backing does not have. (Access's
            // honest home is a future `Perm` variant — the write slice.)
            HlfsError::Access | HlfsError::Unresolved | HlfsError::Unsupported(_) => {
                FsError::Unsupported
            }
            HlfsError::ReadonlyVersion => FsError::ReadOnly,
            // The volume is healthy and full — not broken, not an era
            // (plan #2): the client may free space and retry.
            HlfsError::NoSpace => FsError::NoSpace,
            // A dead device or a failed page CRC: the backing itself
            // failed, the transfer did not happen.
            HlfsError::Corrupt(_) | HlfsError::Io(_) => FsError::Io,
        }
    }

    /// The name check the trait contract calls defence in depth: the
    /// core already validated the component upstream, the backing
    /// re-checks (the same rule ConstFs applies — a malformed name is
    /// a BadPath, never a walk surprise).
    fn check_name(name: &str) -> Result<(), FsError> {
        if !fs::valid_component(name) {
            return Err(FsError::BadPath);
        }
        Ok(())
    }

    /// hlfs time (ns from the 1601 anchor) → unix ms, clamped at 0
    /// (hlfs's "0 = unknown" must not underflow into history).
    fn mtime_ms(ns: u64) -> u64 {
        ns.saturating_sub(EPOCH_OFFSET_UNIX_NS) / 1_000_000
    }

    /// The session's unix ms → hlfs ns (the same anchor, the other
    /// way; the u128 multiply cannot overflow the round trip).
    fn set_time(vol: &mut Volume<D>, now_ms: u64) {
        let ns = (EPOCH_OFFSET_UNIX_NS as u128 + now_ms as u128 * 1_000_000)
            .min(u64::MAX as u128) as u64;
        vol.set_time(ns);
    }

    /// The state a view names, as a number still to look up, or `None` when
    /// the file holds that very state now.
    fn viewed(&self, vol: &mut Volume<D>, view: NodeId) -> Result<(u64, Option<u32>), FsError> {
        let &(oid, no) = self.views.get(&view).ok_or(FsError::NoFile)?;
        let now = vol.number(oid).map_err(Self::hlfs_err)?;
        Ok((oid, Some(no).filter(|&no| no != now)))
    }

    /// Only files have states.
    fn file(vol: &mut Volume<D>, node: NodeId) -> Result<u64, FsError> {
        match vol.stat(node as u64).map_err(Self::hlfs_err)?.kind == KIND_FILE as u8 {
            true => Ok(node as u64),
            false => Err(FsError::NotFile),
        }
    }

    /// The first bytes of a small file: a label.
    fn small(vol: &mut Volume<D>, oid: u64, most: usize) -> Result<Vec<u8>, FsError> {
        let size = vol.stat(oid).map_err(Self::hlfs_err)?.size.min(most as u64);
        vol.read_to_vec(oid, 0, size).map_err(Self::hlfs_err)
    }

    /// The nameless facts of one OID — the trait's `stat` body, shared
    /// with `readdir`'s per-child accounting. `None`: not alive, or a
    /// kind this wire cannot speak (fail-closed — the core reads it as
    /// not-found, never as a stranger's bytes).
    fn stat_vol(vol: &mut Volume<D>, oid: u64) -> Option<NodeStat> {
        let st: StatOut = vol.stat(oid).ok()?;
        let kind = if st.kind == KIND_FILE as u8 {
            Kind::File
        } else if st.kind == KIND_DIR as u8 {
            Kind::Dir
        } else {
            return None;
        };
        // The Stat contract's size: bytes for a file, the entry count
        // for a directory (hlfs's own size word is the resident byte
        // count — a private shape the wire never sees).
        let size = if kind == Kind::Dir {
            // The hidden fork home is not an entry clients see.
            vol.dir_entry_count_excluding(oid, crate::server::FORK_DIR.as_bytes()).ok()?
        } else {
            st.size
        };
        Some(NodeStat {
            kind,
            // The mutation counter: the object head's generation (the
            // qid's version half). (`r#gen` — the field's name is a
            // reserved word in this crate's edition.)
            // Writes that still wait in the volume's memory (hlfs::pending)
            // change the content without a new generation yet: each counts.
            version: u64::from(st.r#gen) | (u64::from(st.pending) << 32),
            // None — the ident is not committed: the zeros the wire's
            // decoder accepts (fail-closed, never a half-identity).
            ident: st.ident.unwrap_or([0u8; fs::FS_IDENT_SIZE]),
            size,
            mtime_ms: Self::mtime_ms(st.mtime),
        })
    }
}

impl<D: BlockDevice> FsBackend for HlfsBackend<D> {
    fn root(&self) -> NodeId {
        // The volume's root OID (§4.8: OID 1). OIDs fit a usize on
        // every target this server builds for (an OID table past
        // usize::MAX is not a mountable volume, not a truncation).
        self.vol.borrow().root_oid() as NodeId
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<NodeId, FsError> {
        Self::check_name(name)?;
        let mut vol = self.vol.borrow_mut();
        let oe = vol.lookup(dir as u64, name.as_bytes()).map_err(Self::hlfs_err)?;
        usize::try_from(oe.oid).map_err(|_| FsError::Io)
    }

    /// The past is read only, wherever it lies.
    fn writable(&self, node: NodeId) -> bool {
        !self.read_only && node & VIEW_NODE == 0
    }

    fn stat(&self, node: NodeId) -> Option<NodeStat> {
        let mut vol = self.vol.borrow_mut();
        if node & VIEW_NODE == 0 {
            return Self::stat_vol(&mut vol, node as u64);
        }
        match self.viewed(&mut vol, node).ok()? {
            (oid, None) => Self::stat_vol(&mut vol, oid),
            (oid, Some(no)) => vol.stat_version(oid, no).ok().map(|state| NodeStat {
                kind: Kind::File,
                version: u64::from(no),
                ident: [0; fs::FS_IDENT_SIZE],
                size: state.size,
                mtime_ms: Self::mtime_ms(state.mtime),
            }),
        }
    }

    /// An evicted state leaves its views open: they answer `NoFile`, as a
    /// path to it would, and not "no such handle".
    fn node_gen(&self, node: NodeId) -> Option<u64> {
        match node & VIEW_NODE {
            0 => self.stat_brief(node).map(|_| 0),
            _ => self.views.get(&node).map(|_| 0),
        }
    }

    /// OIDs are never given twice, so a new file needs nothing here. A view
    /// has no name: the state it shows may still be the present one.
    fn content(&mut self, node: NodeId) -> Option<u64> {
        let dropped = self.vol.get_mut().dropped;
        if core::mem::replace(&mut self.dropped, dropped) != dropped {
            self.contents.all_changed();
        }
        (node & VIEW_NODE == 0).then(|| self.contents.of(node))
    }

    fn readdir(&self, dir: NodeId) -> Result<Vec<(String, NodeStat)>, FsError> {
        let mut vol = self.vol.borrow_mut();
        let entries = vol.readdir(dir as u64).map_err(Self::hlfs_err)?;
        let mut out: Vec<(String, NodeStat)> = Vec::with_capacity(entries.len());
        for e in entries {
            // Names are bytes on media; the wire speaks UTF-8 — lossy
            // is the honest round trip (a byte name survives, a broken
            // one never aliases another file).
            let name = String::from_utf8_lossy(&e.name).into_owned();
            let st = Self::stat_vol(&mut vol, e.oid).ok_or(FsError::Io)?;
            out.push((name, st));
        }
        // hlfs streams entries in hash order (§4.7); the trait's
        // contract — and READDIR's offset cookie — need name order.
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn read(&self, node: NodeId, off: u64, out: &mut [u8]) -> Result<u32, FsError> {
        let mut vol = self.vol.borrow_mut();
        let oid = match node & VIEW_NODE {
            0 => node as u64,
            _ => match self.viewed(&mut vol, node)? {
                (oid, None) => oid,
                (oid, Some(no)) => {
                    let size = vol.stat_version(oid, no).map_err(Self::hlfs_err)?.size;
                    let want = size.saturating_sub(off).min(out.len() as u64) as usize;
                    if want > 0 {
                        vol.read_version(oid, no, off, &mut out[..want]).map_err(Self::hlfs_err)?;
                    }
                    return Ok(want as u32);
                }
            },
        };
        let st = vol.stat(oid).map_err(Self::hlfs_err)?;
        if st.kind != KIND_FILE as u8 {
            // hlfs answers IsDir for a directory read — the trait's
            // NotFile (the readlink plane does not exist here: hlfs
            // has no symlinks yet).
            return Err(FsError::NotFile);
        }
        if off >= st.size || out.is_empty() {
            // At/after EOF: the count actually read is 0 — hlfs would
            // answer Range, the contract wants the honest zero.
            return Ok(0);
        }
        // The last page reads short, never errors: the ask clamps to
        // the file's tail before hlfs sees it.
        let want = (st.size - off).min(out.len() as u64) as usize;
        vol.read(oid, off, &mut out[..want])
            .map_err(Self::hlfs_err)?;
        Ok(want as u32)
    }

    /// The last handle closed: what waits for the file leaves memory for
    /// the volume's open transaction, unless an FSYNC has put it into the
    /// journal: then it waits for company. Not a fence: that is FSYNC, or the
    /// server's timer (`unsynced`). An error has no one to answer to: it is
    /// this file's next FSYNC that hears of it (`lost`).
    fn release(&mut self, node: NodeId) {
        if self.views.remove(&node).is_none() && !self.read_only {
            self.vol.borrow_mut().release(node as u64);
        }
    }

    fn closed(&mut self, node: NodeId) {
        if self.views.remove(&node).is_none() {
            self.vol.borrow_mut().closed(node as u64);
        }
    }

    fn write(&mut self, node: NodeId, off: u64, data: &[u8], now_ms: u64) -> Result<u32, FsError> {
        self.require_writable()?;
        self.contents.changed(node);
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        vol.write(node as u64, off, data).map_err(Self::hlfs_err)?;
        Ok(data.len() as u32)
    }

    fn create(
        &mut self,
        dir: NodeId,
        name: &str,
        kind: Kind,
        _owner: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError> {
        self.require_writable()?;
        Self::check_name(name)?;
        let kind_word = match kind {
            Kind::File => KIND_FILE,
            Kind::Dir => KIND_DIR,
            // hlfs has no third kind of node — the feature never
            // existed here, `create_symlink` answers the same word.
            Kind::Symlink => return Err(FsError::Unsupported),
        };
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        let oid = vol
            .create_in(dir as u64, name.as_bytes(), kind_word, &[])
            .map_err(|e| match e {
                // hlfs says Inval to a taken name too; clients rely on
                // the distinct word ("mkdir unless it is there").
                HlfsError::Inval(_) if vol.lookup(dir as u64, name.as_bytes()).is_ok() => FsError::Exists,
                e => Self::hlfs_err(e),
            })?;
        usize::try_from(oid).map_err(|_| FsError::Io)
    }

    /// hlfs has no symlinks (a future format round's word): the
    /// honest refusal is the missing feature, not an era.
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

    fn remove(&mut self, dir: NodeId, name: &str, now_ms: u64) -> Result<NodeId, FsError> {
        self.require_writable()?;
        Self::check_name(name)?;
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        let oid = vol
            .remove_in(dir as u64, name.as_bytes())
            .map_err(Self::hlfs_err)?;
        usize::try_from(oid).map_err(|_| FsError::Io)
    }

    fn rename(
        &mut self,
        old_dir: NodeId,
        old_name: &str,
        new_dir: NodeId,
        new_name: &str,
        now_ms: u64,
    ) -> Result<NodeId, FsError> {
        self.require_writable()?;
        Self::check_name(old_name)?;
        Self::check_name(new_name)?;
        let mut vol = self.vol.borrow_mut();
        // The trait's word for a non-empty target dir — checked here
        // (hlfs's own refusal is an Inval, the wire wants the distinct
        // status; the check is read-only, the transaction follows).
        if let Ok(t) = vol.lookup(new_dir as u64, new_name.as_bytes()) {
            if t.kind == KIND_DIR as u8 {
                let hidden = crate::server::FORK_DIR.as_bytes();
                if vol.dir_entry_count_excluding(t.oid, hidden).map_err(Self::hlfs_err)? != 0 {
                    return Err(FsError::DirNotEmpty);
                }
            }
        }
        Self::set_time(&mut vol, now_ms);
        let oid = vol
            .rename_in(
                old_dir as u64,
                old_name.as_bytes(),
                new_dir as u64,
                new_name.as_bytes(),
            )
            .map_err(Self::hlfs_err)?;
        usize::try_from(oid).map_err(|_| FsError::Io)
    }

    // `window` keeps the trait's copying-backing default (None): the
    // volume's bytes live in BlockDevice pages, not in a frame the
    // server holds — READ_WINDOW materializes through the core.

    /// TRUNCATE (v10): hlfs 0.4's own verb — усечение/рост одной
    /// транзакцией (граничный кластер — копией при записи, рост —
    /// дырой; `crate::hlfs` §5). Хвост дописывания сбрасывается до
    /// усечения; версии (`;N`) — отказ.
    fn truncate(&mut self, node: NodeId, new_size: u64, now_ms: u64) -> Result<(), FsError> {
        self.require_writable()?;
        self.contents.changed(node);
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        vol.truncate(node as u64, new_size).map_err(Self::hlfs_err)
    }

    /// The Fid generation takes the trait's immortal answer
    /// (backings that never recycle slots): liveness from `stat`, the
    /// word stable for the node's whole life. The head's `gen` rides
    /// only `stat`'s `version` — the qid's content half — and moves on
    /// every write; the incarnation never moves under a live OID, so
    /// a Fid survives the writes (the OPEN→WRITE→READ round trip is
    /// the client's primary shape — the read-only era's strict pair
    /// broke on it, the handoff round's knot, decided 2026-11-15).
    // (no `node_gen` override: the trait default derives liveness
    //  from `stat` with the immortal answer)

    fn statvfs(&self) -> Result<StatVfs, FsError> {
        let df = self.vol.borrow().df();
        Ok(StatVfs {
            // The device's block (hlfs BLK = 4096) is the frame page.
            block_size: fs::FS_PAGE_SIZE,
            blocks_total: df.vol_blocks,
            // What the files may still take: old history gives way to them,
            // up to the share that is its own.
            blocks_free: df.avail_blocks,
            nodes_total: df.objects,
            // Truth, not unaccounted: OIDs are never reused (§4.8),
            // nothing is ever free again.
            nodes_free: 0,
        })
    }

    /// The durability fence (plan #1): one journal transaction. A
    /// poisoned volume answers `Io` — it needs a remount, not a fence.
    fn flush(&mut self) -> Result<(), FsError> {
        if self.read_only {
            return Ok(());
        }
        self.vol.borrow_mut().barrier().map_err(Self::hlfs_err)
    }

    fn fence(&mut self) -> Result<Fence, FsError> {
        if self.read_only {
            return Ok(Fence::Done);
        }
        let mut vol = self.vol.borrow_mut();
        if vol.grouping() {
            return Ok(Fence::Later);
        }
        vol.fence().map(Self::step).map_err(Self::hlfs_err)
    }

    fn fence_passed(&mut self, step: u64, flushed: Result<(), FsError>) -> Result<Fence, FsError> {
        let flushed = flushed.map_err(|_| HlfsError::Io("the disk did not flush".into()));
        self.vol.borrow_mut().fence_passed(step, flushed).map(Self::step).map_err(Self::hlfs_err)
    }

    fn pressed(&self) -> bool {
        self.vol.borrow().pressed()
    }

    fn tend(&mut self) -> bool {
        self.vol.borrow_mut().set_tended(true);
        true
    }

    /// The checkpoint: every block at home, the index mirror current, the
    /// superblocks marked clean. A write lost on the way refuses the first
    /// unmount: nobody can ask for it after.
    fn unmount(&mut self) -> Result<(), FsError> {
        if self.read_only {
            return Ok(());
        }
        let mut vol = self.vol.borrow_mut();
        vol.commit().and_then(|()| vol.told(None)).map_err(Self::hlfs_err)
    }

    fn lost(&mut self, node: NodeId) -> Result<(), FsError> {
        self.contents.changed(node);
        self.vol.borrow_mut().told(Some(node as u64)).map_err(Self::hlfs_err)
    }

    fn losses(&self) -> u64 {
        self.vol.borrow().losses
    }

    fn tidy_due(&mut self, now_ms: Option<u64>) -> Option<u64> {
        let mut vol = self.vol.borrow_mut();
        vol.tidy_due().filter(|_| !self.read_only)?;
        if let Some(now) = now_ms {
            Self::set_time(&mut vol, now);
        }
        Some(vol.tidy_due()?.div_ceil(1_000_000))
    }

    fn tidy(&mut self) -> Result<(), FsError> {
        let mut vol = self.vol.borrow_mut();
        match vol.tidy() {
            Err(HlfsError::Corrupt(_)) => vol.unkept += 1,
            r => drop(r.map_err(Self::hlfs_err)?),
        }
        Ok(())
    }

    fn unkept(&self) -> u64 {
        self.vol.borrow().unkept
    }

    fn unsynced(&self) -> Option<u64> {
        self.vol.borrow().unsynced()
    }

    /// Группы реальны (план #4): одна транзакция журнала на батч.
    /// Отказ операции внутри группы откатывает её целиком на уровне
    /// тома (атомарность); `group_abort` после этого — no-op.
    fn group_begin(&mut self) -> Result<bool, FsError> {
        self.require_writable()?;
        self.vol.borrow_mut().group_begin().map_err(Self::hlfs_err)?;
        Ok(true)
    }

    fn group_commit(&mut self) -> Result<(), FsError> {
        let done = self.vol.borrow_mut().group_commit().map_err(Self::hlfs_err);
        if done.is_err() {
            self.contents.all_changed();
        }
        done
    }

    fn group_abort(&mut self) {
        self.contents.all_changed();
        self.vol.borrow_mut().group_abort();
    }

    fn carries_forks(&self) -> bool {
        true
    }

    fn view(&mut self, node: NodeId, named: &str) -> Result<NodeId, FsError> {
        let (oid, no) = {
            let mut vol = self.vol.borrow_mut();
            let oid = Self::file(&mut vol, node)?;
            let no = match vol.which(oid, named).map_err(Self::hlfs_err)? {
                Some(no) => no,
                None => vol.number(oid).map_err(Self::hlfs_err)?,
            };
            (oid, no)
        };
        let view = self.next_view;
        self.next_view = view.checked_add(1).ok_or(FsError::Busy)?;
        self.views.insert(view, (oid, no));
        Ok(view)
    }

    fn states(&self, node: NodeId) -> Result<Vec<State>, FsError> {
        let mut vol = self.vol.borrow_mut();
        let oid = Self::file(&mut vol, node)?;
        let old = vol.versions(oid).map_err(Self::hlfs_err)?;
        let now = vol.stat(oid).map_err(Self::hlfs_err)?;
        let present = State {
            no: vol.number(oid).map_err(Self::hlfs_err)?,
            kept: false,
            present: true,
            size: now.size,
            mtime_ms: Self::mtime_ms(now.mtime),
            until_ms: 0,
            label: Vec::new(),
        };
        let row = |v: hlfs::versions::Version| State {
            no: v.no,
            kept: v.pinned,
            present: false,
            size: v.size,
            mtime_ms: Self::mtime_ms(v.mtime),
            until_ms: Self::mtime_ms(v.time),
            label: v.label,
        };
        Ok(old.into_iter().map(row).chain([present]).collect())
    }

    fn keep(&mut self, node: NodeId, label: &str, now_ms: u64) -> Result<u32, FsError> {
        self.require_writable()?;
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        let oid = Self::file(&mut vol, node)?;
        vol.keep_as(oid, label.as_bytes()).map_err(Self::hlfs_err)
    }

    fn unkeep(&mut self, node: NodeId, no: u32, now_ms: u64) -> Result<(), FsError> {
        self.require_writable()?;
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        let oid = Self::file(&mut vol, node)?;
        vol.unkeep(oid, no).map_err(Self::hlfs_err)
    }

    fn drop_state(&mut self, node: NodeId, no: u32, now_ms: u64) -> Result<u64, FsError> {
        self.require_writable()?;
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        let oid = Self::file(&mut vol, node)?;
        match no {
            0 => vol.forget(oid, DROP_STEP).map(|left| left as u64).map_err(Self::hlfs_err),
            _ => vol.drop_version(oid, no).map(|()| 0).map_err(Self::hlfs_err),
        }
    }

    fn trash(&self, dir: NodeId) -> Result<Vec<Gone>, FsError> {
        let mut vol = self.vol.borrow_mut();
        let gone = vol.trash(Some(dir as u64)).map_err(Self::hlfs_err)?;
        let rows = gone.into_iter().map(|gone| {
            // No forks: it carried no label.
            let label = match gone.forks {
                0 => None,
                home => match vol.lookup(home, LABEL_FORK.as_bytes()) {
                    Ok(fork) => Some(Self::small(&mut vol, fork.oid, LABEL_MAX).unwrap_or_default()),
                    Err(HlfsError::Noent) => None,
                    Err(_) => Some(Vec::new()),
                },
            };
            Gone {
                id: gone.oid,
                name: String::from_utf8_lossy(&gone.name).into_owned(),
                kind: if gone.kind == KIND_DIR as u8 { Kind::Dir } else { Kind::File },
                time_ms: Self::mtime_ms(gone.time),
                bytes: gone.blocks.map(|blocks| blocks * fs::FS_PAGE_SIZE),
                kept: gone.held,
                label,
            }
        });
        Ok(rows.collect())
    }

    fn restore(&mut self, dir: NodeId, id: u64, to: NodeId, name: &str, now_ms: u64) -> Result<NodeId, FsError> {
        self.require_writable()?;
        Self::check_name(name)?;
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        vol.restore(dir as u64, id, Some((to as u64, name.as_bytes()))).map_err(Self::hlfs_err)?;
        usize::try_from(id).map_err(|_| FsError::Io)
    }

    fn purge(&mut self, dir: NodeId, id: u64, now_ms: u64) -> Result<(), FsError> {
        self.require_writable()?;
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        vol.purge(dir as u64, id).map_err(Self::hlfs_err)
    }

    fn history(&self, node: NodeId) -> Result<(Option<bool>, bool), FsError> {
        let vol = self.vol.borrow();
        Ok((vol.rule_of(node as u64), vol.has_history(node as u64)))
    }

    fn set_history(&mut self, node: NodeId, rule: Option<bool>, now_ms: u64) -> Result<(), FsError> {
        self.require_writable()?;
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        vol.set_history(node as u64, rule).map_err(Self::hlfs_err)
    }

    fn remove_tree(&mut self, dir: NodeId, name: &str, now_ms: u64) -> Result<NodeId, FsError> {
        self.require_writable()?;
        Self::check_name(name)?;
        let mut vol = self.vol.borrow_mut();
        Self::set_time(&mut vol, now_ms);
        let oid = vol.remove_tree_in(dir as u64, name.as_bytes()).map_err(Self::hlfs_err)?;
        usize::try_from(oid).map_err(|_| FsError::Io)
    }

    fn forks_under(&self, top: u64, fork: &str) -> Result<Vec<Vec<u8>>, FsError> {
        let mut vol = self.vol.borrow_mut();
        let forks = vol.forks_under(top, fork.as_bytes()).map_err(Self::hlfs_err)?;
        forks.into_iter().map(|oid| Self::small(&mut vol, oid, fs::FS_XATTR_MAX_VALUE)).collect()
    }

    fn is_under(&self, node: NodeId, top: NodeId) -> bool {
        self.vol.borrow().index.is_under(node as u64, top as u64)
    }

    /// SEARCH (v10): the volume's term index (0.4 §13) — always exact
    /// in memory (lazily tokenizing what a write dirtied), the
    /// on-media mirror a barrier behind. Paths are volume-rooted
    /// (`/a/b`); the core relativizes them to the search root.
    fn search(
        &self,
        query: &str,
        names_only: bool,
        root: &str,
        cursor: &mut usize,
        limit: usize,
    ) -> Result<(Vec<crate::backend::SearchHit>, u64), FsError> {
        let mut vol = self.vol.borrow_mut();
        let (hits, flags) = vol
            .search_from(query.as_bytes(), names_only, root.as_bytes(), cursor, limit)
            .map_err(Self::hlfs_err)?;
        let rows = hits
            .into_iter()
            .map(|h| crate::backend::SearchHit {
                path: String::from_utf8_lossy(&h.path).into_owned(),
                score: h.score,
                kind: if h.kind == KIND_DIR as u8 { Kind::Dir } else { Kind::File },
                size: h.size,
                mtime_ms: Self::mtime_ms(h.mtime_ns),
            })
            .collect();
        Ok((rows, u64::from(flags)))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::backend::FsError;
    use crate::server::{R_ALL, Vfs};
    use crate::serve::{FsServer, Invocation, Policy};
    use crate::transport::fake::FakeKernel;
    use hlfs::block::MemDevice;
    use hlfs::mkfs::{mkfs, MkfsOpts};

    use alloc::boxed::Box;

    use fs::{
        FS_KIND_DIR, FS_KIND_FILE, FS_OK, FS_OP_CREATE, FS_OP_READ, FS_OP_READ_WINDOW,
        FS_OP_READDIR, FS_OP_STAT, FS_OP_STATVFS, FS_OP_WALK, FS_OP_WRITE, FS_READDIR_END,
        Reply, VOID_CAP,
    };

    // -----------------------------------------------------------------
    // The fixture: a real volume, mkfs'd and grown, over memory.
    // -----------------------------------------------------------------

    const VOL_BLOCKS: u64 = 4096; // 16 MiB
    const UUID: [u8; 16] = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    // 1970-01-01 + 5 s in hlfs time: converts to unix ms 5000 exactly.
    const TIME_NS: u64 = EPOCH_OFFSET_UNIX_NS + 5_000_000_000;
    const READ_ME: &[u8] = b"HLFS: hello, world!\n"; // 20 bytes, resident
    const BIG_LEN: usize = 500_000; // HLG1 groups across the 256 KiB cluster bound

    /// The deterministic content byte (the module world's pattern).
    fn byte(i: usize) -> u8 {
        (i % 251) as u8
    }

    fn big() -> Vec<u8> {
        (0..BIG_LEN).map(byte).collect()
    }

    /// A freshly mounted volume: two resident files, one 500 000-byte
    /// file (HLG1 groups over the cluster boundary), and a directory
    /// with a child — grown through hlfs's own write path (the ops
    /// commit on the way; the mount replays a clean journal).
    fn volume() -> Volume<MemDevice> {
        let mut dev = MemDevice::new(VOL_BLOCKS);
        let opts = MkfsOpts {
            vol_blocks: VOL_BLOCKS,
            journal_len_blocks: 0,
            ag_size_blocks: 0,
            cluster_cap: 0, // the default 256 KiB
            uuid: UUID,
            time_ns: TIME_NS,
            embed: alloc::vec![
                (String::from("readme.txt"), READ_ME.to_vec()),
                (String::from("big.bin"), big()),
                (String::from("tiny"), b"x".to_vec()),
            ],
        };
        mkfs(&mut dev, &opts).expect("mkfs");
        let mut vol = Volume::mount(dev).expect("mount");
        vol.mkdir("/docs").expect("mkdir");
        vol.create("/docs/note", b"dir-side").expect("create");
        vol
    }

    fn backend() -> HlfsBackend<MemDevice> {
        HlfsBackend::new(volume())
    }

    /// The root's OID as a NodeId (mkfs's root is OID 1).
    fn root_of(b: &HlfsBackend<MemDevice>) -> NodeId {
        b.root()
    }

    fn oid_of(b: &HlfsBackend<MemDevice>, dir: NodeId, name: &str) -> NodeId {
        b.lookup(dir, name).expect("lookup")
    }

    // -----------------------------------------------------------------
    // The read plane, against the backend directly.
    // -----------------------------------------------------------------

    #[test]
    fn lookup_found_missing_through_file_and_bad_names() {
        let b = backend();
        let root = root_of(&b);
        let readme = b.lookup(root, "readme.txt").expect("found");
        assert!(readme > 0);
        // The missing step and the through-a-file step are different
        // words (the walk's error contract).
        assert_eq!(b.lookup(root, "no-such"), Err(FsError::NoFile));
        let docs = b.lookup(root, "docs").expect("dir");
        assert_eq!(b.lookup(readme, "x"), Err(FsError::NotDir));
        // Defence in depth: the core never sends these, the backing
        // refuses them anyway.
        assert_eq!(b.lookup(root, ""), Err(FsError::BadPath));
        assert_eq!(b.lookup(root, "."), Err(FsError::BadPath));
        assert_eq!(b.lookup(root, ".."), Err(FsError::BadPath));
        assert_eq!(b.lookup(root, "a/b"), Err(FsError::BadPath));
        // The dir really holds what the walk needs next.
        assert_eq!(b.lookup(docs, "note"), Ok(oid_of(&b, docs, "note")));
    }

    #[test]
    fn stat_reports_file_and_dir_facts() {
        let b = backend();
        let root = root_of(&b);
        let readme = oid_of(&b, root, "readme.txt");
        let docs = oid_of(&b, root, "docs");

        let st = b.stat(readme).expect("alive");
        assert_eq!(st.kind, Kind::File);
        assert_eq!(st.size, READ_ME.len() as u64, "the file's byte size");
        assert_eq!(st.version, 1, "gen 1 — the mkfs generation");
        assert_eq!(st.ident, [0u8; fs::FS_IDENT_SIZE], "uncommitted ident reads zeros");
        assert_eq!(st.mtime_ms, 5_000, "the 1601 anchor converted to unix ms");

        // A directory's size is its ENTRY COUNT (the Stat contract),
        // not hlfs's resident byte count.
        let dst = b.stat(docs).expect("alive");
        assert_eq!(dst.kind, Kind::Dir);
        assert_eq!(dst.size, 1, "docs holds one child: note");
        let rst = b.stat(root).expect("alive");
        assert_eq!(rst.kind, Kind::Dir);
        assert_eq!(rst.size, 4, "the root holds big.bin, docs, readme.txt, tiny");
        // The dir was born through hlfs's write path with no clock
        // set (wall_ns = 0): the clamp, not a date before history.
        assert_eq!(dst.mtime_ms, 0);

        // The unknown OID is not alive.
        assert_eq!(b.stat(9999), None);
    }

    #[test]
    fn readdir_is_name_sorted_with_child_facts() {
        let b = backend();
        let root = root_of(&b);
        let entries = b.readdir(root).expect("readdir");
        // hlfs hands these back in hash order; the contract is name
        // order.
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["big.bin", "docs", "readme.txt", "tiny"]);
        // Every entry carries the child's own facts (the sizes are
        // the children's, not the directory's).
        assert_eq!(entries[0].1.kind, Kind::File);
        assert_eq!(entries[0].1.size, BIG_LEN as u64);
        assert_eq!(entries[1].1.kind, Kind::Dir);
        assert_eq!(entries[1].1.size, 1);
        assert_eq!(entries[2].1.size, READ_ME.len() as u64);
        assert_eq!(entries[3].1.size, 1);
        // A file is not a directory: the readdir refusal.
        let readme = oid_of(&b, root, "readme.txt");
        assert_eq!(b.readdir(readme), Err(FsError::NotDir));
    }

    #[test]
    fn read_whole_in_chunks_and_past_eof() {
        let b = backend();
        let root = root_of(&b);
        let readme = oid_of(&b, root, "readme.txt");

        // Whole resident file.
        let mut buf = [0u8; 64];
        assert_eq!(b.read(readme, 0, &mut buf).unwrap(), READ_ME.len() as u32);
        assert_eq!(&buf[..READ_ME.len()], READ_ME);
        // A mid-file chunk.
        assert_eq!(b.read(readme, 6, &mut buf[..5]).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");

        // The big file across the cluster boundary (256 KiB): the
        // HLG1 group handoff is invisible to the caller.
        let big_oid = oid_of(&b, root, "big.bin");
        let mut page = [0u8; 200];
        assert_eq!(b.read(big_oid, 262_100, &mut page).unwrap(), 200);
        assert_eq!(&page, &big()[262_100..262_300]);
        // The last page reads short (the ask clamps to the tail).
        let mut over = [0u8; 900];
        assert_eq!(b.read(big_oid, 499_000, &mut over).unwrap(), 900);
        assert_eq!(&over, &big()[499_000..499_900]);
        // At and past EOF: the honest zero, not a Range.
        assert_eq!(b.read(big_oid, BIG_LEN as u64, &mut buf).unwrap(), 0);
        assert_eq!(b.read(big_oid, BIG_LEN as u64 + 5, &mut buf).unwrap(), 0);
        assert_eq!(b.read(readme, 0, &mut []).unwrap(), 0, "an empty ask reads nothing");
        // A directory read is NotFile.
        let docs = oid_of(&b, root, "docs");
        assert_eq!(b.read(docs, 0, &mut buf), Err(FsError::NotFile));
    }

    #[test]
    fn node_gen_validates_and_stays_stable() {
        let mut b = backend();
        let root = root_of(&b);
        let readme = oid_of(&b, root, "readme.txt");
        // The Fid generation is the trait's immortal answer: liveness
        // only, the word stable for the node's whole life (the head's
        // gen is the qid's content half, not the incarnation).
        let generation = b.node_gen(readme).expect("alive");
        let before = b.stat(readme).expect("alive").version;
        assert_eq!(b.node_gen(readme), Some(generation));
        assert!(b.validate(readme, generation));
        assert!(!b.validate(readme, generation + 1), "a wrong pair reads dead");
        // The unknown OID is dead on both planes.
        assert_eq!(b.node_gen(9999), None);
        assert!(!b.validate(9999, b.node_gen(9999).unwrap_or(0)));
        // The root's generation answers too.
        assert!(b.node_gen(root).is_some());
        // The captured pair survives the write plane's version bump:
        // OPEN→WRITE→READ through one handle is the client's primary
        // shape, and the incarnation never moves under a live OID.
        b.write(readme, 0, b"ZZ", 9_001).expect("write");
        assert!(b.validate(readme, generation), "a Fid survives the writes");
        let waits = b.stat(readme).expect("alive").version;
        assert_ne!(waits, before, "the qid's version half did move");
        b.write(readme, 0, b"YY", 9_002).expect("write");
        let again = b.stat(readme).expect("alive").version;
        assert!(again != waits && again != before, "every write moves it");
        assert!(fs::pack_qid(fs::FS_KIND_FILE, again).is_some(), "and it fits the wire");
        // An FSYNC changes nothing a reader sees. At home it is the head's
        // generation alone: two writes that waited together are one.
        b.flush().expect("fsync");
        assert_eq!(b.stat(readme).expect("alive").version, again);
        b.unmount().expect("unmount");
        assert_eq!(b.stat(readme).expect("alive").version, 2);
        assert!(b.validate(readme, generation));
    }

    /// The flusher's side of a volume that keeps history: how long it may
    /// wait, by a clock that goes on while nobody asks for anything; what
    /// `statvfs` calls free.
    #[test]
    fn history_grows_old_while_nobody_works() {
        const HOUR: u64 = 3_600_000;
        let mut b = backend();
        let root = root_of(&b);
        assert_eq!(b.tidy_due(Some(HOUR)), None, "no history: nothing to wait for");
        let free = b.statvfs().unwrap().blocks_free;
        b.vol.borrow_mut().set_history(root as u64, Some(true)).unwrap();
        let share = free - b.statvfs().unwrap().blocks_free;
        // A tenth of what is there for files: the journal is not.
        assert!((VOL_BLOCKS / 12..VOL_BLOCKS / 10 + 2).contains(&share), "{share}");
        let mut now = HOUR;
        for i in 0..4 {
            now += 1000;
            let node = b.create(root, "note", Kind::File, "op", now).unwrap();
            b.write(node, 0, &[i; 9000], now).unwrap();
            b.remove(root, "note", now).unwrap();
        }
        let left = |b: &HlfsBackend<MemDevice>| b.vol.borrow_mut().trash(None).unwrap().len();
        // What is in the trash gives way: for the files it is free.
        assert!(b.statvfs().unwrap().blocks_free + share + 8 > free);
        assert_eq!(b.tidy_due(Some(now)), Some(0), "nobody has looked since the mount");
        b.tidy().unwrap();
        assert_eq!((left(&b), b.tidy_due(Some(now))), (4, Some(24 * HOUR)));
        // A month in which nothing happens but the server's looks.
        for day in 1..=30 {
            assert_eq!(b.tidy_due(Some(now + HOUR)), Some(23 * HOUR));
            now += 24 * HOUR;
            assert_eq!(b.tidy_due(Some(now)), Some(0));
            b.tidy().unwrap();
            assert_eq!(left(&b), if day < 30 { 4 } else { 0 }, "day {day}");
        }
        assert_eq!((b.tidy_due(Some(now)), b.unkept()), (None, 0));
        assert!(b.unsynced().is_some(), "for the next fence");
        // A volume that must not be written keeps what it has.
        b.remove(root, "a.txt", now).ok();
        b.read_only = true;
        assert_eq!(b.tidy_due(Some(now)), None);
    }

    #[test]
    fn statvfs_reports_the_volume_facts() {
        let b = backend();
        let sv = b.statvfs().expect("df");
        assert_eq!(sv.block_size, 4096);
        assert_eq!(sv.blocks_total, VOL_BLOCKS);
        assert!(sv.blocks_free > 0 && sv.blocks_free < VOL_BLOCKS);
        // The object table: root + the three system objects + the
        // index mirror (0.4) + the three embedded + the grown dir +
        // its child.
        assert_eq!(sv.nodes_total, 10);
        assert_eq!(sv.nodes_free, 0, "OIDs are never reused");
    }

    #[test]
    fn the_write_plane_rides_hlfs_transactions() {
        let mut b = backend();
        let root = root_of(&b);
        let readme = oid_of(&b, root, "readme.txt");

        // WRITE: resident rewrite, the version moves, content visible.
        let before = b.stat(readme).expect("alive").version;
        assert_eq!(b.write(readme, 0, b"XX", 10_000).unwrap(), 2);
        let st = b.stat(readme).expect("alive");
        assert_ne!(st.version, before, "a write moves the version");
        assert_eq!(st.size, READ_ME.len() as u64, "the write stayed in place");
        let mut buf = [0u8; READ_ME.len()];
        b.read(readme, 0, &mut buf).unwrap();
        assert_eq!(&buf[..2], b"XX");

        // CREATE: a born-empty file and a dir.
        let g = b.create(root, "g", Kind::File, "op", 11_000).expect("create");
        assert!(g > 0);
        let d2 = b.create(root, "d2", Kind::Dir, "op", 11_001).expect("mkdir");
        assert_eq!(b.lookup(root, "d2"), Ok(d2));
        // A taken name has its own word, for either kind.
        assert_eq!(b.create(root, "d2", Kind::Dir, "op", 11_002), Err(FsError::Exists));
        assert_eq!(b.create(root, "g", Kind::File, "op", 11_002), Err(FsError::Exists));
        assert_eq!(b.create(root, "a;1", Kind::File, "op", 11_002), Err(FsError::BadPath));
        // A symlink is the missing feature, not an era.
        assert_eq!(
            b.create_symlink(root, "l", "target", "op", 1),
            Err(FsError::Unsupported)
        );
        assert_eq!(b.create(root, "bad", Kind::Symlink, "op", 1), Err(FsError::Unsupported));

        // RENAME: same dir, cross dir, and the POSIX replace.
        let moved = b.rename(root, "g", d2, "moved.bin", 12_000).expect("rename");
        assert_eq!(moved, g, "the OID survives the move");
        assert!(b.lookup(root, "g").is_err());
        assert_eq!(b.lookup(d2, "moved.bin"), Ok(g));
        let replaced = b.create(root, "victim", Kind::File, "op", 13_000).expect("victim");
        assert_eq!(b.rename(d2, "moved.bin", root, "victim", 13_001).expect("replace"), g);
        assert_eq!(b.lookup(root, "victim"), Ok(g), "g took victim's name");
        assert_eq!(b.stat(replaced), None, "the replaced node is gone");
        // A non-empty target dir refuses with the trait's own word.
        let sub = b.create(d2, "sub", Kind::Dir, "op", 13_002).expect("sub");
        b.create(sub, "inner", Kind::File, "op", 13_003).expect("inner");
        assert_eq!(
            b.rename(root, "victim", d2, "sub", 13_004),
            Err(FsError::DirNotEmpty)
        );

        // REMOVE: the dir entry goes, space returns (the deferred
        // frees ride the same transaction).
        let sv0 = b.statvfs().unwrap();
        assert_eq!(b.remove(root, "victim", 14_000).unwrap(), g);
        assert!(b.lookup(root, "victim").is_err());
        let sv1 = b.statvfs().unwrap();
        assert!(sv1.blocks_free > sv0.blocks_free, "space returned");
        assert_eq!(sv1.nodes_total, sv0.nodes_total - 1);

        // TRUNCATE (v10): hlfs 0.4's own verb — a resident shrink,
        // the head's own transaction.
        assert_eq!(b.truncate(readme, 4, 1), Ok(()));
        assert_eq!(b.stat(readme).unwrap().size, 4);

        // FSYNC flushes: the checkpoint runs clean.
        assert_eq!(b.flush(), Ok(()));
        // Nothing else moved.
        assert_eq!(b.lookup(d2, "sub"), Ok(sub));
    }

    #[test]
    fn nospace_maps_to_the_honest_word() {
        // A minimum mkfs-able volume (64 + journal + 1024 of service —
        // the 96-block ask mkfs honestly refuses), filled until the
        // volume is full: the word is NoSpace (the volume is healthy)
        // — never Corrupt's Io.
        let small = 1360u64;
        let mut dev = MemDevice::new(small);
        let opts = MkfsOpts {
            vol_blocks: small,
            journal_len_blocks: 0,
            ag_size_blocks: 0,
            cluster_cap: 0,
            uuid: UUID,
            time_ns: TIME_NS,
            embed: Vec::new(),
        };
        mkfs(&mut dev, &opts).expect("mkfs");
        let mut b = HlfsBackend::new(Volume::mount(dev).expect("mount"));
        let root = b.root();
        // The fill: hundred-KB files until the volume refuses — the
        // honest full.
        let fill: Vec<u8> = (0..600_000).map(|i| (i % 13) as u8).collect();
        let mut oid = b.create(root, "seed", Kind::File, "op", 1).unwrap();
        for i in 0.. {
            match b.create(root, &alloc::format!("f{i}"), Kind::File, "op", 1) {
                Ok(o) => match b.write(o, 0, &fill, 2) {
                    Ok(_) => {}
                    Err(FsError::NoSpace) => {
                        oid = o;
                        break;
                    }
                    Err(e) => panic!("unexpected fill outcome: {e:?}"),
                },
                Err(FsError::NoSpace) => break,
                Err(e) => panic!("unexpected fill outcome: {e:?}"),
            }
        }
        let big: Vec<u8> = (0..1_000_000).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            b.write(oid, 0, &big, 2),
            Err(FsError::NoSpace),
            "a full volume answers NoSpace, not Io"
        );
    }

    #[test]
    fn windows_are_none_the_copy_backing() {
        let b = backend();
        let root = root_of(&b);
        let readme = oid_of(&b, root, "readme.txt");
        assert_eq!(b.window(readme), None, "the volume's pages are not frames");
        let docs = oid_of(&b, root, "docs");
        assert_eq!(b.window(docs), None);
    }

    // -----------------------------------------------------------------
    // The full dispatcher, over the fake kernel: FS_ABI dialogues
    // against a real on-media filesystem (INTEGRATION.md §1.3).
    // -----------------------------------------------------------------

    /// The disk world: the HLFS backing as backend 0, the demo
    /// policy, one registered brand.
    /// Which bytes came back the volume does not say: every name goes.
    #[test]
    fn a_dropped_write_takes_the_names_away() {
        let mut b = backend();
        let node = b.lookup(b.root(), "tiny").unwrap();
        let name = b.content(node);
        assert_eq!(b.content(node), name);
        b.vol.get_mut().dropped += 1;
        let after = b.content(node);
        assert_ne!(after, name);
        assert_eq!(b.content(node), after);
    }

    fn disk_world() -> FsServer<FakeKernel> {
        let backends: Vec<Box<dyn FsBackend>> = alloc::vec![Box::new(backend())];
        let mut vfs = Vfs::new(backends);
        vfs.register_session(7, "alice", R_ALL);
        FsServer::new(vfs, FakeKernel::new(), Policy::DEMO)
    }

    /// One CALL-shaped request, served and answered.
    fn call(srv: &mut FsServer<FakeKernel>, brand: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        let inv = Invocation::call(brand, data, caps);
        let (d, c) = srv.handle(&inv);
        Reply::decode(&d, &c)
    }

    fn open_inline(srv: &mut FsServer<FakeKernel>, brand: u64, path: &str) -> Reply {
        let slots = fs::encode_path(path).unwrap();
        call(srv, brand, [fs::FS_OP_OPEN, 1, slots[0], slots[1]], [VOID_CAP; 4])
    }

    fn sync_batch(srv: &mut FsServer<FakeKernel>, ops: &[fs::BatchOp]) -> (Reply, u64) {
        let mut frame_bytes = alloc::vec![0u8; ops.len() * fs::FS_BATCH_ENTRY_SIZE];
        for (index, op) in ops.iter().enumerate() {
            let mut words = [0u64; fs::FS_BATCH_ENTRY_WORDS];
            op.encode(&mut words);
            fs::batch_write_entry(&mut frame_bytes, index, &words);
        }
        let frame = srv.kernel.frame(&frame_bytes);
        let reply = call(
            srv,
            7,
            [fs::FS_OP_BATCH, 20, 0, 0],
            [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        (reply, frame)
    }

    #[test]
    fn walk_stat_read_readwindow_against_the_disk() {
        let mut srv = disk_world();
        let brand = 7;

        // OPEN "/": the root directory, born open, size = entry count.
        let r = open_inline(&mut srv, brand, "/");
        assert_eq!(r.status, FS_OK);
        let root = r.result0;
        assert_eq!(r.result1, 4, "the root's size is its entry count");

        // WALK one component down (the name rides the frame).
        let nframe = srv.kernel.frame(b"readme.txt\0");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_WALK, 2, root, 0],
            [nframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        let file = r.result0;
        // The qid: kind file, version = the head's gen.
        let (kind, version) = fs::unpack_qid(r.result1);
        assert_eq!(kind, FS_KIND_FILE);
        assert_eq!(version, 1);

        // STAT: the full identity, decoded back from the reply frame.
        let sframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_STAT, 3, file, 0],
            [sframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        let (stat, total) = fs::Stat::decode(srv.kernel.frame_bytes(sframe).unwrap()).unwrap();
        assert_eq!(total as u64, r.result0);
        assert_eq!(stat.name, "readme.txt");
        assert_eq!(stat.kind, FS_KIND_FILE);
        assert_eq!(stat.size, READ_ME.len() as u64);
        assert_eq!(stat.version, 1);
        assert_eq!(stat.mtime_ms, 5_000, "the 1601 anchor became unix ms");
        assert_eq!(stat.ident, [0u8; fs::FS_IDENT_SIZE]);

        // READ: the frame's coverage is the ask; the file's tail
        // caps it (21 bytes into a 4096-byte frame).
        let rframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_READ, 4, file, 0],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, READ_ME.len() as u64);
        let bytes = srv.kernel.frame_bytes(rframe).unwrap();
        assert_eq!(&bytes[..READ_ME.len()], READ_ME);

        // READ at/after EOF: the count is 0 (the clamp, not a Range).
        let r = call(
            &mut srv,
            brand,
            [FS_OP_READ, 5, file, READ_ME.len() as u64],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, 0);

        // READ_WINDOW: no window facts (the copy backing) — the range
        // materializes into a drawn frame, the mint covers it whole.
        let r = call(&mut srv, brand, [FS_OP_READ_WINDOW, 6, file, 4], [VOID_CAP; 4]);
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, READ_ME.len() as u64 - 4, "the valid bytes from the offset");
        assert_ne!(r.window_cap, VOID_CAP);
        let (src, off, len) = *srv.kernel.mints.get(&r.window_cap).unwrap();
        assert_eq!(off, 0);
        assert_eq!(len, 4096, "one drawn page (next pow2 of the valid bytes)");
        let bytes = srv.kernel.frame_bytes(src).unwrap();
        assert_eq!(&bytes[..READ_ME.len() - 4], &READ_ME[4..]);
        assert!(bytes[READ_ME.len() - 4..].iter().all(|&b| b == 0), "the zero-padded tail");
        // Past EOF: the empty window.
        let r = call(&mut srv, brand, [FS_OP_READ_WINDOW, 7, file, READ_ME.len() as u64], [VOID_CAP; 4]);
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, 0);
        assert_eq!(r.window_cap, VOID_CAP);
    }

    #[test]
    fn readdir_streams_the_sorted_volume_listing() {
        let mut srv = disk_world();
        let root = open_inline(&mut srv, 7, "/").result0;
        let dframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            7,
            [FS_OP_READDIR, 2, root, 0],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result1, FS_READDIR_END, "the whole listing fit one page");
        // The records stream back in name order (the packed byte
        // count marks where the stream ends — the frame's tail is
        // its own padding).
        let packed = r.result0 as usize;
        let mut bytes = &srv.kernel.frame_bytes(dframe).unwrap()[..packed];
        let mut names = std::vec::Vec::new();
        let mut kinds = std::vec::Vec::new();
        while !bytes.is_empty() {
            let (stat, total) = fs::Stat::decode(bytes).expect("record");
            names.push(String::from(stat.name));
            kinds.push(stat.kind);
            bytes = &bytes[total..];
        }
        assert_eq!(names, ["big.bin", "docs", "readme.txt", "tiny"]);
        assert_eq!(kinds, [FS_KIND_FILE, FS_KIND_DIR, FS_KIND_FILE, FS_KIND_FILE]);
    }

    /// The mutation plane through the loop, the v1 frame contract
    /// kept sharp (the handoff's decided knot): WRITE's whole frame
    /// coverage is the payload — "a short rider pads its frame's
    /// tail", there is no count word (a length word is the ABI v4
    /// batch's question, not this plane's). The 2-byte rider rides a
    /// 4096-byte frame: the write is 4096 bytes, the padded tail
    /// zeros.
    #[test]
    fn the_disk_serves_the_mutation_plane_through_the_loop() {
        let mut srv = disk_world();
        let root = open_inline(&mut srv, 7, "/").result0;
        let file = open_inline(&mut srv, 7, "/readme.txt").result0;

        // WRITE through the frame: the whole coverage is the payload
        // — the 2 riding bytes plus the padded tail = 4096 written.
        let wframe = srv.kernel.frame(b"xx");
        let r = call(
            &mut srv,
            7,
            [FS_OP_WRITE, 2, file, 0],
            [wframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, 4096, "the frame's coverage is the write — the rider pads its tail");

        // CREATE through the name frame: born-open handle.
        let nframe = srv.kernel.frame(b"g.txt\0");
        let r = call(
            &mut srv,
            7,
            [FS_OP_CREATE, 3, root, fs::FS_KIND_FILE as u64],
            [nframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);

        // The read plane sees the write: the file is now the whole
        // frame — the rider at the head, the padded tail behind it.
        let rframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 4, file, 0],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, 4096, "the rewritten file is the frame's coverage");
        let bytes = srv.kernel.frame_bytes(rframe).unwrap();
        assert_eq!(&bytes[..2], b"xx");
        assert!(bytes[2..].iter().all(|&b| b == 0), "the padded tail rode the write too");

        // FSYNC: the backing's flush rides the loop.
        let r = call(&mut srv, 7, [fs::FS_OP_FSYNC, 5, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, FS_OK);
    }

    #[test]
    fn statvfs_rides_the_reply_frame() {
        let mut srv = disk_world();
        let root = open_inline(&mut srv, 7, "/").result0;
        let vframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            7,
            [FS_OP_STATVFS, 2, root, 0],
            [vframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, 40, "the fixed record rode whole");
        let (sv, total) = fs::StatVfs::decode(srv.kernel.frame_bytes(vframe).unwrap()).unwrap();
        assert_eq!(total, 40);
        assert_eq!(sv.block_size, 4096);
        assert_eq!(sv.blocks_total, VOL_BLOCKS);
        assert!(sv.blocks_free > 0);
        assert_eq!(sv.nodes_total, 10);
    }

    #[test]
    fn the_disk_answer_is_a_bounds_refusal_never_a_panic() {
        // A frame-shaped edge the disk must survive: an empty ask
        // (READ with a zero-length frame window is the loop's own
        // clamp — the backing answers the honest zero).
        let mut srv = disk_world();
        let file = open_inline(&mut srv, 7, "/tiny").result0;
        let rframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 2, file, 1],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, 0, "the 1-byte file read from its EOF");
    }

    /// The pure-mutation sync batch rides ONE journal transaction
    /// (plan #4): all entries succeed together; a failing entry rolls
    /// the whole batch back atomically — every slot answers the
    /// failure's word, nothing survived, the born handles die unseen.
    #[test]
    fn the_mutation_batch_groups_into_one_transaction() {
        let mut srv = disk_world();
        let root = open_inline(&mut srv, 7, "/").result0;
        let readme = open_inline(&mut srv, 7, "/readme.txt").result0;

        // One group: CREATE + CREATE + REMOVE — one commit.
        let ops: [fs::BatchOp; 3] = [
            fs::BatchOp::with_name(fs::FS_OP_CREATE, 11, root, fs::FS_KIND_FILE as u64, "g1")
                .unwrap(),
            fs::BatchOp::with_name(fs::FS_OP_CREATE, 12, root, fs::FS_KIND_FILE as u64, "g2")
                .unwrap(),
            fs::BatchOp {
                opcode: fs::FS_OP_REMOVE,
                tag: 13,
                handle: readme,
                arg: 0,
                name: [0; 2],
            },
        ];
        let (r, _) = sync_batch(&mut srv, &ops);
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 3, "all three committed together");

        // The effects: g1/g2 exist, readme gone.
        assert_eq!(open_inline(&mut srv, 7, "/g1").status, fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/g2").status, fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/readme.txt").status, fs::FS_E_NOT_FOUND);
        assert_eq!(srv.vfs.close(7, readme), Err(fs::FS_E_BAD_HANDLE));

        // The atomic rollback: a duplicate name (the second CREATE)
        // fails, the whole batch unwinds — the first entry's file is
        // NOT there, its slot answers the failure's word, done = 0.
        let ops: [fs::BatchOp; 2] = [
            fs::BatchOp::with_name(fs::FS_OP_CREATE, 21, root, fs::FS_KIND_FILE as u64, "g3")
                .unwrap(),
            fs::BatchOp::with_name(fs::FS_OP_CREATE, 22, root, fs::FS_KIND_FILE as u64, "g2")
                .unwrap(),
        ];
        let (r, frame) = sync_batch(&mut srv, &ops);
        assert_eq!(r.status, fs::FS_OK, "the batch served; the GROUP refused");
        assert_eq!(r.result0, 0, "nothing survived the rollback");
        let bytes = srv.kernel.frame_bytes(frame).unwrap();
        let words = fs::batch_read_entry(bytes, 0).unwrap();
        assert_eq!(
            [words[0], words[1]],
            [21, fs::FS_E_EXISTS],
            "the first entry answers the failure's word (atomic)"
        );
        let words = fs::batch_read_entry(bytes, 1).unwrap();
        assert_eq!([words[0], words[1]], [22, fs::FS_E_EXISTS]);
        // g3 never happened; g1/g2 untouched.
        assert_eq!(open_inline(&mut srv, 7, "/g3").status, fs::FS_E_NOT_FOUND);
        assert_eq!(open_inline(&mut srv, 7, "/g1").status, fs::FS_OK);
    }

    #[test]
    fn batch_truncate_error_rolls_back_changes_and_keeps_removed_handle_live() {
        let mut srv = disk_world();
        let root = open_inline(&mut srv, 7, "/").result0;
        let readme = open_inline(&mut srv, 7, "/readme.txt").result0;
        let tiny = open_inline(&mut srv, 7, "/tiny").result0;
        let ops = [
            fs::BatchOp {
                opcode: fs::FS_OP_REMOVE,
                tag: 11,
                handle: readme,
                arg: 0,
                name: [0; 2],
            },
            fs::BatchOp::with_name(fs::FS_OP_CREATE, 12, root, fs::FS_KIND_FILE as u64, "new.txt")
                .unwrap(),
            // v10: TRUNCATE works now — the failing op is a truncate
            // past the format's own file bound (MAX_FILE_BYTES), the
            // group's honest refusal word.
            fs::BatchOp {
                opcode: fs::FS_OP_TRUNCATE,
                tag: 13,
                handle: tiny,
                arg: u64::MAX,
                name: [0; 2],
            },
        ];
        let (reply, frame) = sync_batch(&mut srv, &ops);
        assert_eq!((reply.status, reply.result0), (FS_OK, 0));
        let replies = srv.kernel.frame_bytes(frame).unwrap();
        for (index, op) in ops.iter().enumerate() {
            let words = fs::batch_read_entry(replies, index).unwrap();
            assert_eq!([words[0], words[1]], [op.tag, fs::FS_E_BAD_PATH]);
        }
        assert_eq!(open_inline(&mut srv, 7, "/new.txt").status, fs::FS_E_NOT_FOUND);
        assert_eq!(srv.vfs.stat(7, readme).unwrap().stat.size, READ_ME.len() as u64);

        let (retry, _) = sync_batch(&mut srv, &ops[..2]);
        assert_eq!((retry.status, retry.result0), (FS_OK, 2));
    }

    // -----------------------------------------------------------------
    // v10: SEARCH and APPEND through the whole server.
    // -----------------------------------------------------------------

    /// One SEARCH: the query frame and a fresh reply frame, served.
    fn search_call(
        srv: &mut FsServer<FakeKernel>,
        brand: u64,
        root: u64,
        query: &str,
        arg: u64,
    ) -> (Reply, alloc::vec::Vec<(u32, u8, u64, u64, alloc::string::String)>) {
        let qframe = srv.kernel.frame(query.as_bytes());
        let rframe = srv.kernel.frame(&alloc::vec![0u8; 4096]);
        let r = call(
            srv,
            brand,
            [fs::FS_OP_SEARCH, 5, root, arg],
            [qframe, rframe, VOID_CAP, VOID_CAP],
        );
        // Строки копируются: строки кадра живут, пока жив кадр.
        let mut rows = Vec::new();
        if r.status == FS_OK {
            let bytes = srv.kernel.frame_bytes(rframe).unwrap();
            let mut at = 0usize;
            while at < r.result0 as usize {
                let (row, used) = fs::SearchRow::decode(&bytes[at..r.result0 as usize]).expect("row");
                rows.push((row.score, row.kind, row.size, row.mtime_ms, alloc::string::String::from(row.path)));
                at += used;
            }
        }
        (r, rows)
    }

    #[test]
    fn search_answers_names_content_and_subtrees() {
        let mut srv = disk_world();
        let brand = 7;
        let root = open_inline(&mut srv, brand, "/").result0;

        // По имени: встроенный файл находится сразу (mkfs сеет имена).
        let (r, rows) = search_call(&mut srv, brand, root, "readme", 0);
        assert_eq!(r.status, FS_OK);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].4, "readme.txt");
        assert_eq!(rows[0].1, FS_KIND_FILE);
        assert_eq!(rows[0].2, READ_ME.len() as u64);
        assert_eq!(rows[0].0, 8, "имя весит 8");

        // Содержимое: «hello» живёт в readme.txt — ленивая токенизация
        // при первом запросе (зеркало сеяло только имена).
        let (r, rows) = search_call(&mut srv, brand, root, "hello world", 0);
        assert_eq!(r.status, FS_OK);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].4, "readme.txt");
        assert!(rows[0].0 >= 2, "конъюнкция двух термов: {}", rows[0].0);

        // Имя весит больше содержимого: «readme» и «hello» вместе.
        let (_, plain) = search_call(&mut srv, brand, root, "hello", 0);
        let (_, named) = search_call(&mut srv, brand, root, "readme hello", 0);
        assert!(named[0].0 > plain[0].0, "имя + содержимое > содержимого");

        // Поддерево: из /docs ответ относителен корню поиска.
        let dframe = srv.kernel.frame(b"docs\0");
        let docs = call(
            &mut srv,
            brand,
            [FS_OP_WALK, 6, root, 0],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        )
        .result0;
        let (r, rows) = search_call(&mut srv, brand, docs, "note", fs::FS_SEARCH_NAMES);
        assert_eq!(r.status, FS_OK);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].4, "note", "путь относительно корня поиска");
        // Вне поддерева ответа нет: readme — дело корня, не /docs.
        let (r, rows) = search_call(&mut srv, brand, docs, "readme", 0);
        assert_eq!(r.status, FS_OK);
        assert!(rows.is_empty(), "индекс глобален, поддерево фильтрует");

        // Лимит: потолок протокола, ноль — дефолт.
        let (r, _) = search_call(&mut srv, brand, root, "bin", fs::FS_SEARCH_LIMIT_MAX);
        assert_eq!(r.status, FS_OK);
        let (r, _) = search_call(&mut srv, brand, root, "bin", fs::FS_SEARCH_LIMIT_MAX + 1);
        assert_eq!(r.status, fs::FS_E_BAD_PATH, "лимит за потолком — отказ слова");
        // Пустой запрос — отказ, не «всё найдено».
        let (r, _) = search_call(&mut srv, brand, root, "  ", 0);
        assert_eq!(r.status, fs::FS_E_BAD_PATH);
        // Поиск из файлового дескриптора: поддерево файла пусто (для
        // сессии с пространством имён слово будет E_NOT_DIR — тот же
        // страж, что у READDIR).
        let file = open_inline(&mut srv, brand, "/tiny").result0;
        let (r, rows) = search_call(&mut srv, brand, file, "tiny", 0);
        assert_eq!(r.status, FS_OK);
        assert!(rows.is_empty(), "у файла нет детей, и сам он себе не ответ" );
    }

    #[test]
    fn append_anchors_where_the_client_cannot_race() {
        let mut srv = disk_world();
        srv.vfs.register_session(8, "bob", R_ALL);
        // У каждой сессии свои дескрипторы — и свой кэш размеров;
        // stat+write на клиенте перезаписывал бы чужие байты.
        let a = open_inline(&mut srv, 7, "/tiny").result0;
        let b = open_inline(&mut srv, 8, "/tiny").result0;

        // Малые записи едут APPEND_BUF: заголовок длины держит их
        // малыми (дисциплина WRITE_BUF), якорь держит сервер.
        let mut expect_end = 1u64; // "tiny" родился с одним байтом
        let records: [&[u8]; 4] = [b"AAAA", b"BB", b"CCCC", b"DD"];
        for (i, payload) in records.iter().enumerate() {
            let (brand, handle) = if i % 2 == 0 { (7, a) } else { (8, b) };
            let mut page = alloc::vec![0u8; 4096];
            page[..8].copy_from_slice(&(payload.len() as u64).to_le_bytes());
            page[8..8 + payload.len()].copy_from_slice(payload);
            let frame = srv.kernel.frame(&page);
            let r = call(
                &mut srv,
                brand,
                [fs::FS_OP_APPEND_BUF, 10, handle, 0],
                [frame, VOID_CAP, VOID_CAP, VOID_CAP],
            );
            assert_eq!(r.status, FS_OK, "append {i}");
            assert_eq!(r.result0, payload.len() as u64, "сколько попросили");
            expect_end += payload.len() as u64;
            assert_eq!(r.result1, expect_end, "новый конец — ответ сервера, не догадка клиента");
        }

        // Чередование на месте: x + AAAA BB CCCC DD.
        let r = open_inline(&mut srv, 7, "/tiny");
        assert_eq!(r.result1, expect_end, "итоговый размер");
        let file = r.result0;
        let rframe = srv.kernel.frame(&alloc::vec![0u8; 4096]);
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 11, file, 0],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(
            &srv.kernel.frame_bytes(rframe).unwrap()[..r.result0 as usize],
            b"xAAAABBCCCCDD"
        );

        // APPEND без заголовка: кадр целиком — правило WRITE.
        let frame = srv.kernel.frame(&alloc::vec![0x41u8; 4096]);
        let r = call(
            &mut srv,
            7,
            [fs::FS_OP_APPEND, 12, file, 0],
            [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(r.result0, 4096, "кадр целиком — плоскость записи");
        assert_eq!(r.result1, expect_end + 4096);
    }

    #[test]
    fn truncate_rides_the_disk_backing_now() {
        let mut srv = disk_world();
        let brand = 7;
        let file = open_inline(&mut srv, brand, "/readme.txt").result0;
        // Прошлая эпоха отвечала E_READ_ONLY; теперь — глагол формата.
        let r = call(
            &mut srv,
            brand,
            [fs::FS_OP_TRUNCATE, 3, file, 4],
            [VOID_CAP; 4],
        );
        assert_eq!(r.status, FS_OK);
        let rframe = srv.kernel.frame(&alloc::vec![0u8; 4096]);
        let r = call(
            &mut srv,
            brand,
            [FS_OP_READ, 4, file, 0],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(&srv.kernel.frame_bytes(rframe).unwrap()[..r.result0 as usize], b"HLFS");
        // Рост дырой: OPEN отвечает размером.
        let r = call(
            &mut srv,
            brand,
            [fs::FS_OP_TRUNCATE, 5, file, 10],
            [VOID_CAP; 4],
        );
        assert_eq!(r.status, FS_OK);
        assert_eq!(open_inline(&mut srv, brand, "/readme.txt").result1, 10, "size растёт");
    }

    #[test]
    fn search_counts_the_limit_inside_the_subtree() {
        let mut srv = disk_world();
        let root = open_inline(&mut srv, 7, "/").result0;
        // More outside hits than one page of the index's answer.
        for i in 0..80 {
            srv.vfs.create(7, root, &alloc::format!("report{i} report"), fs::FS_KIND_FILE as u64, 1).unwrap();
        }
        let sub = srv.vfs.create(7, root, "sub", fs::FS_KIND_DIR as u64, 1).unwrap().0;
        srv.vfs.create(7, sub, "report", fs::FS_KIND_FILE as u64, 1).unwrap();
        let (r, rows) = search_call(&mut srv, 7, sub, "report", 0);
        assert_eq!((r.status, rows.len()), (FS_OK, 1));
        assert_eq!(rows[0].4, "report");
        let (_, rows) = search_call(&mut srv, 7, root, "report", 5);
        assert_eq!(rows.len(), 5, "the limit still bounds the answer");
    }

    /// SEARCH answers what a walk from the root would reach: no labeled
    /// entry of others (by name or content, at any depth), no fork home,
    /// nothing a mount covers.
    #[test]
    fn search_shows_only_what_the_session_could_walk_to() {
        let mut srv = disk_world();
        srv.vfs.register_session(8, "srv-auth", R_ALL);
        srv.vfs.grant_labels(8, &["auth"]).unwrap();
        let root = open_inline(&mut srv, 8, "/").result0;
        // More hidden hits than one page: they must not crowd out the
        // visible one, which ranks last (the highest OID).
        let private = srv.vfs.create(8, root, "private", fs::FS_KIND_DIR as u64, 1).unwrap().0;
        for i in 0..70 {
            let f = srv.vfs.create(8, private, &alloc::format!("u{i}"), fs::FS_KIND_FILE as u64, 1).unwrap().0;
            srv.vfs.write(8, f, 0, b"topsecret", 2).unwrap();
            srv.vfs.close(8, f).unwrap();
        }
        srv.vfs.xattr_set(8, private, fs::FS_LABEL_FORK, b"auth", 0, 3).unwrap();
        let open = srv.vfs.create(8, root, "open", fs::FS_KIND_FILE as u64, 1).unwrap().0;
        srv.vfs.write(8, open, 0, b"topsecret", 2).unwrap();
        srv.vfs.xattr_set(8, open, "nomad.app", b"manifestword", 0, 3).unwrap();

        let root7 = open_inline(&mut srv, 7, "/").result0;
        let (r, rows) = search_call(&mut srv, 7, root7, "topsecret", 0);
        assert_eq!(r.status, FS_OK);
        let paths: Vec<&str> = rows.iter().map(|r| r.4.as_str()).collect();
        assert_eq!(paths, ["open"]);
        assert!(search_call(&mut srv, 7, root7, "private", 0).1.is_empty());
        // The holder finds them.
        let (_, rows) = search_call(&mut srv, 8, root, "topsecret", 64);
        assert_eq!(rows.len(), 64);
        // Forks stay out of every session's answer.
        assert!(search_call(&mut srv, 8, root, "manifestword", 0).1.is_empty());

        // Under a mount the name leads to another tree.
        let target = srv.vfs.create(7, root7, "shelf", fs::FS_KIND_DIR as u64, 4).unwrap().0;
        assert_eq!(search_call(&mut srv, 7, root7, "note", 0).1.len(), 1);
        srv.vfs.mount(7, target, "/docs").unwrap();
        assert!(search_call(&mut srv, 7, root7, "note", 0).1.is_empty());
    }

    /// A view is the handle's: it ends with it, and its number is not given
    /// to another. On a read-only volume the past is read and nothing else.
    #[test]
    fn views_end_with_their_handles_and_a_read_only_volume_keeps_its_past() {
        let mut b = backend();
        let root = root_of(&b);
        b.set_history(root, Some(true), 1).unwrap();
        let doc = b.create(root, "doc", Kind::File, "op", 1).unwrap();
        for text in [b"one", b"two"] {
            b.write(doc, 0, text, 2).unwrap();
            b.release(doc);
        }
        b.remove(root, "tiny", 3).unwrap();
        let (view, twin) = (b.view(doc, "-1").unwrap(), b.view(doc, "-1").unwrap());
        assert!(view != twin && view & VIEW_NODE != 0);
        let mode = |b: &HlfsBackend<_>, node| b.attr_row(node).unwrap().mode & 0o777;
        assert_eq!([mode(&b, doc), mode(&b, root), mode(&b, view)], [0o755, 0o755, 0o555]);
        let mut out = [0; 4];
        assert_eq!(b.read(view, 0, &mut out), Ok(3));
        assert_eq!(&out[..3], b"one");
        b.release(view);
        assert_eq!(b.read(view, 0, &mut out), Err(FsError::NoFile));
        assert_eq!((b.node_gen(view), b.stat(view)), (None, None));
        assert_eq!(b.read(twin, 0, &mut out), Ok(3));
        b.closed(twin);
        assert_eq!(b.node_gen(twin), None);
        assert!(b.views.is_empty());
        assert!(b.view(doc, "-1").unwrap() > twin);

        b.read_only = true;
        assert_eq!([mode(&b, doc), mode(&b, root)], [0o555, 0o555]);
        let gone = b.trash(root).unwrap()[0].id;
        assert_eq!(b.states(doc).unwrap().len(), 2);
        let ro = FsError::ReadOnly;
        assert_eq!(b.keep(doc, "", 4), Err(ro));
        assert_eq!(b.unkeep(doc, 1, 4), Err(ro));
        assert_eq!(b.drop_state(doc, 0, 4), Err(ro));
        assert_eq!(b.restore(root, gone, root, "tiny", 4), Err(ro));
        assert_eq!(b.purge(root, gone, 4), Err(ro));
        assert_eq!(b.set_history(root, None, 4), Err(ro));
        assert_eq!(b.remove_tree(root, "docs", 4), Err(ro));
    }

    /// The volume moves an entry's forks along with it, in one transaction
    /// (hlfs::tree); the core's own emulation keeps its hands off. Among them
    /// is the label: an entry that lost it would be open to everybody.
    #[test]
    fn the_label_stays_with_its_file_on_the_disk() {
        let mut srv = disk_world();
        srv.vfs.register_session(8, "srv-auth", R_ALL);
        srv.vfs.grant_labels(8, &["auth"]).unwrap();
        let root = open_inline(&mut srv, 8, "/").result0;
        let label = |srv: &mut FsServer<FakeKernel>, path: &str| {
            let h = srv.vfs.open(8, path).unwrap().0;
            let label = srv.vfs.xattr_get(8, h, fs::FS_LABEL_FORK);
            srv.vfs.close(8, h).unwrap();
            label
        };
        let make = |srv: &mut FsServer<FakeKernel>, name: &str, kind: u8, labeled: bool| {
            let h = srv.vfs.create(8, root, name, kind as u64, 1).unwrap().0;
            if labeled {
                srv.vfs.xattr_set(8, h, fs::FS_LABEL_FORK, b"auth", 0, 1).unwrap();
            }
            srv.vfs.xattr_set(8, h, "user.of", name.as_bytes(), 0, 1).unwrap();
            srv.vfs.close(8, h).unwrap();
        };
        for (kind, name) in [(FS_KIND_FILE, "file"), (FS_KIND_DIR, "dir")] {
            make(&mut srv, name, kind, true);
            srv.vfs.rename(8, root, root, name, "moved", 2).unwrap();
            assert_eq!(label(&mut srv, "/moved").unwrap(), b"auth", "{name}: a new name");
            assert_eq!(srv.vfs.open(7, "/moved"), Err(fs::FS_E_NOT_FOUND));
            let docs = srv.vfs.open(8, "/docs").unwrap().0;
            srv.vfs.rename(8, root, docs, "moved", "deeper", 2).unwrap();
            assert_eq!(label(&mut srv, "/docs/deeper").unwrap(), b"auth", "{name}: another directory");
            assert_eq!(srv.vfs.open(7, "/docs/deeper"), Err(fs::FS_E_NOT_FOUND));
            // The target's own forks go with the target.
            make(&mut srv, "target", kind, false);
            srv.vfs.rename(8, docs, root, "deeper", "target", 3).unwrap();
            assert_eq!(label(&mut srv, "/target").unwrap(), b"auth", "{name}: over another entry");
            let h = srv.vfs.open(8, "/target").unwrap().0;
            assert_eq!(srv.vfs.xattr_get(8, h, "user.of").unwrap(), name.as_bytes());
            srv.vfs.remove(8, h, 4).unwrap();
            // The next one of that name inherits nothing.
            make(&mut srv, "target", kind, false);
            assert_eq!(label(&mut srv, "/target"), Err(fs::FS_E_NOATTR));
            let h = srv.vfs.open(8, "/target").unwrap().0;
            srv.vfs.remove(8, h, 5).unwrap();
        }
        // A directory whose only content is the hidden homes is empty.
        make(&mut srv, "full", FS_KIND_DIR, false);
        let full = srv.vfs.open(8, "/full").unwrap().0;
        let inner = srv.vfs.create(8, full, "inner", FS_KIND_FILE as u64, 6).unwrap().0;
        srv.vfs.xattr_set(8, inner, "user.of", b"inner", 0, 6).unwrap();
        assert_eq!(srv.vfs.remove(8, full, 7), Err(fs::FS_E_DIR_NOT_EMPTY));
        srv.vfs.remove(8, inner, 7).unwrap();
        // What an older build left behind: a home without its file.
        {
            let b = srv.vfs.backend_mut(0);
            let dir = b.lookup(b.root(), "full").unwrap();
            let forks = b.create(dir, crate::server::FORK_DIR, Kind::Dir, "fs", 8).unwrap();
            let home = b.create(forks, "lost", Kind::Dir, "fs", 8).unwrap();
            b.create(home, "user.of", Kind::File, "fs", 8).unwrap();
        }
        srv.vfs.remove(8, full, 9).unwrap();
        assert_eq!(srv.vfs.open(8, "/full"), Err(fs::FS_E_NOT_FOUND));
    }
}
