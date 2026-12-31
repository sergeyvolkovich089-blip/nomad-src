//! The VFS state machine — nvfs's `FileServer` re-based on the
//! [`FsBackend`] seam and per-brand sessions.
//!
//! Transport-free by construction (nvfs's discipline, kept): no
//! threads, no timers, no blocking — the future entry loop decodes
//! `fs::Request` words, calls these ops, encodes `fs::Reply` words,
//! and owns every frame/capability dance around them. Time arrives as
//! `now_ms` (host tests use synthetic clocks; the loop will use the
//! srv-timer clock).
//!
//! ## Sessions and rights
//!
//! A brand is its cap: Init mints per consumer, the core keeps one
//! session per brand with the rights the mint encoded. This is the
//! local stand-in for nvfs's ticket rights — the network face will
//! re-derive the same bits from sessiond's tickets; locally the brand
//! *is* the ticket (and the channel binding: the kernel's capability
//! machinery replaces the whole Noise/transcript layer).
//!
//! ## Mounts
//!
//! The namespace bind table is the mount table. A walk step whose
//! winning binding differs from the binding governing the handle's
//! current path re-roots the handle into the winning binding's
//! backing ("instead" semantics — a mount shadows any same-named real
//! child; the readdir surfaces mounts one component below, with the
//! target root's stat, replacing same-named children so the listing
//! never lies about what a walk into that name hands out).
//!
//! ## Handles
//!
//! Server-allocated, per-session, monotonic, and **born open** —
//! FS_ABI v1 collapsed 9P's TOpen into OPEN (a handle is ready the
//! moment it exists); WALK and CREATE follow the same shape. There is
//! no open-mode flag: readability/writability is the brand's rights
//! mask plus the backing's own policy (mode-1 writes refuse with
//! `FS_E_READ_ONLY` from the backend itself).
//!
//! ## Open references and generations (v3)
//!
//! A Fid is an **open reference** on the (backend, node) it names: the
//! [`Vfs`]-owned `open_refs` count grows at every Fid birth (OPEN,
//! WALK, CREATE, OPENAT, DUP — `alloc_handle` is the single choke
//! point) and shrinks at every Fid death (CLOSE, REMOVE's clunk,
//! session teardown/re-register). On the last decrement the core
//! calls the backend's `release` — RamFs reclaims the slot there, so
//! a removed-but-open file keeps its payload until its LAST handle
//! closes (the POSIX unlink discipline), and a freed slot's
//! generation word makes any Fid captured before the free read dead:
//! every Fid-bearing op validates `(node, generation)` first and
//! answers `FS_E_BAD_HANDLE` on a stale pair — never a stranger's
//! bytes (the no-ABA guarantee the old id-leak used to buy, without
//! the leak).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use fs::{
    FS_E_BAD_HANDLE, FS_E_BAD_PATH, FS_E_IO, FS_E_NOT_FOUND, FS_E_PERM, FS_E_READ_ONLY,
    FS_E_UNSUPPORTED, FS_EVT_ATTR, FS_EVT_CREATE, FS_EVT_GONE, FS_EVT_MASK_ATTR,
    FS_EVT_MASK_CREATE, FS_EVT_MASK_REMOVE, FS_EVT_MASK_RENAME, FS_EVT_MASK_TRUNCATE,
    FS_EVT_MASK_WRITE, FS_EVT_OVERFLOW, FS_EVT_QUEUE_CAP, FS_EVT_REMOVE, FS_EVT_RENAME,
    FS_EVT_TRUNCATE, FS_EVT_WRITE, FS_READDIR_END, StatVfs,
};

use fs::FS_E_NOATTR;
use crate::backend::{FsBackend, FsError, Gone, Kind, NodeId, NodeStat, State, WindowFacts, VIEW_NODE};
use crate::guards::{self, Guards};
use crate::mounts;
use crate::namespace::{normalize, Binding, Namespace};

// ---------------------------------------------------------------------------
// Rights (nvfs-auth's ticket bits, re-based: the mint encodes them)
// ---------------------------------------------------------------------------

pub const R_READ: u32 = 1 << 0;
pub const R_WRITE: u32 = 1 << 1;
pub const R_CREATE: u32 = 1 << 2;
pub const R_REMOVE: u32 = 1 << 3;
pub const R_ALL: u32 = R_READ | R_WRITE | R_CREATE | R_REMOVE;
/// To read old states and what was removed, to keep and to restore them
/// (v14). Not in [`R_ALL`]: a program that may read a document may not
/// therefore read what its owner took out of it.
pub const R_HISTORY: u32 = 1 << 4;
/// To destroy history, and to switch it off. Without it nothing a program
/// does to files is final where history is kept.
pub const R_PURGE: u32 = 1 << 5;
/// A person's own session.
pub const R_USER: u32 = R_ALL | R_HISTORY | R_PURGE;

/// The attach handle: the root Fid every session is born holding
/// (the 9P Tattach shape — the window/cookie handoff's first knot,
/// decided 2026-11-15). `0` is never a walked handle (`next_handle`
/// starts at 1), so the word is the root's alone: a session without
/// `R_READ` still names the namespace's root for CREATE without
/// OPEN's gate — the root's existence is the session's own fact, not
/// free metadata. The read plane's gates are untouched: STAT,
/// READDIR and READ on the root still refuse without `R_READ`.
/// CLOSE clunks it like any Fid (a client that shoots its own attach
/// re-registers to get it back).
pub const ROOT_HANDLE: u64 = 0;

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// One walked/opened node. `global` is the path the namespace resolves
/// (what the client sees); `local` is the path inside the backend from
/// its own root (what parent-needing ops — remove — re-walk); the pair
/// diverges exactly at mounts. `generation` is the slot generation the
/// Fid captured at birth — the stale-Fid guard's half (v3): the
/// every-op `validate` reads the pair dead once the slot was freed and
/// reused, instead of aliasing the new tenant.
///
/// The handle's own size is fixed (2026-12-10): both paths live in one
/// shared allocation (`path` = global ++ local, cut at `split`), so a
/// DUP or a clone of the record copies a pointer, not two strings, and
/// a handle's memory is exactly [`Fid::cost`] — what the handle budget
/// charges ([`Vfs::set_handle_budget`]).
#[derive(Clone, Debug)]
pub struct Fid {
    path: Arc<str>,
    split: u32,
    backend: usize,
    node: NodeId,
    generation: u64,
    /// What the session may do with the node: settled when the handle was
    /// made, as an open file of a POSIX system. The entries of a directory
    /// go by where it lies now ([`Session::rights_at`]).
    rights: u32,
}

/// Only the server loop updates these words. Atomics keep the handle records
/// usable by the same transport as ordinary fids.
#[derive(Debug)]
struct OpenDescription {
    owner: AtomicU64,
    position: AtomicU64,
    flags: AtomicU64,
}

impl OpenDescription {
    fn release(&self, brand: u64) {
        let _ = self.owner.compare_exchange(brand, fs::VOID_CAP, Ordering::Relaxed, Ordering::Relaxed);
    }
}

/// What one handle's table row costs beyond its path bytes: the `Fid`
/// itself, its `BTreeMap` slot (key, value, node share) and the path
/// allocation's header. Rounded up: the charge may overstate, never
/// understate, so the budget is a real bound on the heap.
pub const HANDLE_FIXED_BYTES: u64 = 128;
/// The shared description allocation and its side-table entry.
const DESCRIPTION_BYTES: u64 = 96;

/// A session's handle quota unless its maker says otherwise (a boot
/// session, a user session, a clone asked for `0`): well above
/// libposix's `FD_MAX` (1024) with its cwd and walk handles, so a POSIX
/// program meets its own EMFILE first.
pub const SESSION_HANDLES_DEFAULT: u32 = 4096;
/// The most handles any session may be given.
pub const SESSION_HANDLES_HARD_MAX: u32 = 65_536;
/// A session's byte share of the handle budget, per handle of its
/// quota: the fixed row plus room for two ~190-byte paths. A session of
/// long paths reaches its share before its count.
pub const SESSION_BYTES_PER_HANDLE: u64 = 512;
/// The handle budget when nobody sized it ([`Vfs::set_handle_budget`];
/// srv-fs sizes it from its pool at birth): 16 MiB, about 70 000
/// handles of ordinary paths.
pub const HANDLE_BUDGET_DEFAULT: u64 = 16 << 20;
/// The system reserve is this fraction of the budget.
pub const HANDLE_RESERVE_DIVISOR: u64 = 8;

impl Fid {
    fn new(global: &str, local: &str, backend: usize, node: NodeId, generation: u64, rights: u32) -> Fid {
        let mut path = String::with_capacity(global.len() + local.len());
        path.push_str(global);
        path.push_str(local);
        Fid { path: Arc::from(path), split: global.len() as u32, backend, node, generation, rights }
    }

    /// The path the namespace resolves (what the client sees).
    fn global(&self) -> &str {
        &self.path[..self.split as usize]
    }

    /// The path inside the backend from its own root.
    fn local(&self) -> &str {
        &self.path[self.split as usize..]
    }

    /// The handle of an old state (`name;12`). Its paths keep the `;`, so
    /// they name nothing a path-walking operation could mistake for a file.
    fn is_view(&self) -> bool {
        self.node & VIEW_NODE != 0
    }

    /// What the handle is charged: the fixed row plus both paths. A DUP
    /// shares the path allocation but is charged it again — the charge
    /// stays exact-or-over whichever handle closes first.
    fn cost(&self) -> u64 {
        HANDLE_FIXED_BYTES + self.path.len() as u64
    }

    /// The handle's own rights on top of the session's: a scoped session
    /// holds different ones in different places ([`Session::scope`]).
    fn may(&self, need: u32) -> Result<&Fid, u64> {
        if self.rights & need == need { Ok(self) } else { Err(FS_E_PERM) }
    }
}

/// The most places one session is scoped to.
const PLACES_MAX: usize = 32;

/// A directory a scoped session works in, by its place in the backing: a
/// mount or the POSIX view changes the name it is reached by, never this.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    backend: usize,
    root: String,
    rights: u32,
}

/// Whether `path` is `dir` or lies under it (both normalized).
pub(crate) fn within(path: &str, dir: &str) -> bool {
    dir == "/" || path.strip_prefix(dir).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The name of a file's content ([`crate::contents`]).
pub(crate) type FileCacheKey = u64;

/// One session-made mount: the bound prefix and the binding MOUNT
/// replaced (an overlay remembers what it covered, so UMOUNT can put
/// the original volume point back — S4).
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountRecord {
    point: String,
    previous: Option<Binding>,
}

pub struct Session {
    pub user: String,
    pub rights: u32,
    namespace: Option<Namespace>,
    posix_root: bool,
    /// The mounts this session made (MOUNT): the only ones its UMOUNT
    /// may remove — a stack per point, the newest first.
    mounted: Vec<MountRecord>,
    /// The visibility labels the session holds (2026-12-10): an entry
    /// labeled with one of them is visible, any other label hides it.
    labels: Vec<String>,
    next_handle: u64,
    fids: BTreeMap<u64, Fid>,
    descriptions: BTreeMap<u64, Arc<OpenDescription>>,
    /// How many handles the session may hold at once (its
    /// `RLIMIT_NOFILE` seen from the server). Its byte share of the
    /// handle budget is this times [`SESSION_BYTES_PER_HANDLE`].
    handles_max: u32,
    /// The bytes its handles are charged now (the sum of `Fid::cost`).
    charge: u64,
    /// A boot session (a system server's): it may draw on the reserve
    /// the link sessions (apps, users) cannot reach.
    system: bool,
    /// The logged-on user the session was made for (a clone's is its
    /// source's); `None` for every other session.
    uid: Option<u32>,
    /// The session this one was cloned from (2026-12-17): only that
    /// session may hand it open handles ([`Vfs::give`]).
    cloned_from: Option<u64>,
    /// The source of a prepared exec lock transfer, until commit.
    pending_lock_move: Option<u64>,
    auth_session: u64,
    /// The only places the session sees (2026-12-26, [`Vfs::scope`]).
    /// `None`: all its namespace shows. Every clone inherits it.
    scope: Option<Vec<Place>>,
    /// The maker named the places; until then they are the source's.
    scope_named: bool,
}

impl Session {
    /// The session's rights to what lies at `local` in a backing; `brand` is
    /// its own.
    fn rights_at(&self, guards: &Guards, brand: u64, backend: usize, local: &str) -> u32 {
        let most = self.rights & guards.limit(brand, backend, local);
        let Some(places) = &self.scope else { return most };
        let inside = places.iter().filter(|p| p.backend == backend && within(local, &p.root));
        most & inside.fold(0, |all, p| all | p.rights)
    }

    /// What the session may do at a path: `None` hides it, no rights at
    /// all mark a directory on the way to a place (it can be walked and
    /// listed, and shows only that way).
    fn reach(&self, guards: &Guards, brand: u64, global: &str, backend: usize, local: &str) -> Option<u32> {
        // Before the ways: a protected place is not even on one.
        if guards.limit(brand, backend, local) == 0 {
            return None;
        }
        let rights = self.rights_at(guards, brand, backend, local);
        let Some(places) = &self.scope else { return Some(rights) };
        let leads = |b: usize, root: &str| {
            places.iter().any(|p| p.backend == b && (within(&p.root, root) || within(root, &p.root)))
        };
        let way = || {
            places.iter().any(|p| p.backend == backend && within(&p.root, local))
                || self.namespace.as_ref().is_some_and(|n| {
                    n.bindings().iter().any(|b| b.prefix != global && within(&b.prefix, global) && leads(b.backend, &b.root))
                })
        };
        (rights != 0 || way()).then_some(rights)
    }

    /// A backing left: its slot will serve another medium, so no layer
    /// of the session's mount stacks may keep the index. A layer MOUNT
    /// put there leaves its stack (what it covered takes its place); a
    /// volume point under the first layer is simply gone.
    fn forget_backend(&mut self, backend: usize) {
        if let Some(places) = &mut self.scope {
            places.retain(|p| p.backend != backend);
        }
        let Some(namespace) = self.namespace.as_mut() else { return };
        let mut at = 0;
        while let Some(record) = self.mounted.get(at) {
            // The binding this record made: what the next layer on the
            // point covers, or the point's live binding.
            let above = (at + 1..self.mounted.len()).find(|&i| self.mounted[i].point == record.point);
            let made = match above {
                Some(i) => self.mounted[i].previous.as_ref(),
                None => namespace.bindings().iter().find(|b| b.prefix == record.point),
            };
            if made.is_none_or(|b| b.backend != backend) {
                at += 1;
                continue;
            }
            let record = self.mounted.remove(at);
            match (above, record.previous) {
                (Some(i), previous) => self.mounted[i - 1].previous = previous,
                (None, Some(previous)) => namespace.bind(&previous.prefix, &previous.root, previous.backend),
                (None, None) => {}
            }
        }
        for record in &mut self.mounted {
            record.previous.take_if(|b| b.backend == backend);
        }
        namespace.unbind_backend(backend);
    }
}

/// A named stat — STAT's row and READDIR's entry (the wire record is
/// `fs::Stat`; the entry loop borrows this into it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub stat: NodeStat,
}

/// One event subscription (ЗВ-3, the event plane): the queue is the
/// subscription's whole state. The subject is the Fid's own liveness
/// pair — the subscription names the NODE, not a path (a rename moves
/// the node, the watch follows it for free).
#[derive(Debug)]
struct Watch {
    backend: usize,
    node: NodeId,
    /// The slot generation the subscription captured — the stale-Fid
    /// guard's other half: a recycled slot is a stranger, its events
    /// never ride this queue (the watcher earns GONE instead, once).
    generation: u64,
    /// The subscriber's mask ([`FS_EVT_MASK_*`] bits; GONE rides every
    /// mask — a dead watch must not look alive).
    mask: u64,
    /// The bounded ring ([`FS_EVT_QUEUE_CAP`] records): the oldest
    /// record drops on overflow, and the drain's seq-gap test answers
    /// OVERFLOW — the loss is never silent.
    queue: VecDeque<WatchEvent>,
    /// The next record's sequence number (monotonic, from 1 — cursor 0
    /// is the subscription's birth, the ABI's word).
    next_seq: u64,
    /// GONE delivered (or a stale pair retired): the queue is inert —
    /// an empty page until CLOSE, never a resurrection.
    dead: bool,
}

/// One queued record (the server-side twin of `fs::EventRecord`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WatchEvent {
    pub(crate) kind: u16,
    seq: u64,
    /// The structural row's name bytes; RENAME carries `old NUL new`
    /// (the NUL is a separator, not a terminator — the ABI's word).
    name: String,
}

impl WatchEvent {
    /// The wire twin — the dispatcher packs this into the reply frame
    /// (the record's own shape, borrowed over the queue's name).
    pub(crate) fn as_record(&self) -> fs::EventRecord<'_> {
        fs::EventRecord { kind: self.kind, seq: self.seq, name: &self.name }
    }

    /// The cursor's word — the last packed record's seq (the
    /// dispatcher's `result1`).
    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }
}

impl Watch {
    /// Push one record, seq-first: the ring is bounded, a push onto a
    /// full queue drops the OLDEST record (the seq gap is the loss the
    /// drain's OVERFLOW answer names).
    fn push(&mut self, kind: u16, name: &str) {
        if self.queue.len() >= FS_EVT_QUEUE_CAP {
            self.queue.pop_front();
        }
        let seq = self.next_seq;
        self.next_seq = seq + 1;
        self.queue.push_back(WatchEvent { kind, seq, name: String::from(name) });
    }
}

/// The record kind's mask bit (`None` — GONE and OVERFLOW ride every
/// mask: they are lifecycle words, not subscriptions).
const fn mask_bit(kind: u16) -> Option<u64> {
    match kind {
        FS_EVT_WRITE => Some(FS_EVT_MASK_WRITE),
        FS_EVT_CREATE => Some(FS_EVT_MASK_CREATE),
        FS_EVT_REMOVE => Some(FS_EVT_MASK_REMOVE),
        FS_EVT_RENAME => Some(FS_EVT_MASK_RENAME),
        FS_EVT_TRUNCATE => Some(FS_EVT_MASK_TRUNCATE),
        FS_EVT_ATTR => Some(FS_EVT_MASK_ATTR),
        _ => None,
    }
}

/// A batch group's parked events: the group's mutations are invisible
/// until `group_commit` — an aborted group never happened, so its
/// events never happen either (the rollback forgets them wholesale).
#[derive(Debug)]
struct GroupEvents {
    backend: usize,
    /// `(backend, node, generation, kind, name)` — the subject's liveness
    /// pair captured at mutation time (the handles hold the node's open
    /// references through the group, the pair cannot go stale mid-group).
    events: Vec<(usize, NodeId, u64, u16, String)>,
}

// ---------------------------------------------------------------------------
// The VFS
// ---------------------------------------------------------------------------

pub struct Vfs {
    ns: Namespace,
    backends: Vec<Box<dyn FsBackend>>,
    vacant_media_backends: Vec<usize>,
    sessions: BTreeMap<u64, Session>,
    /// The handle budget (2026-12-10): the bytes every session's handles
    /// may take together. A real bound on the heap the handle tables
    /// hold, whatever the number of sessions or the length of paths.
    handle_budget: u64,
    /// What the handles are charged now (the sum of `Session::charge`).
    handle_spent: u64,
    /// The share of the budget only system sessions may draw on, so a
    /// crowd of apps cannot leave the system servers without handles.
    handle_reserve: u64,
    /// The open-reference ledger, keyed (backend, node): one count per
    /// Fid naming the node, across all sessions (the same node reached
    /// through two mounts is still one node). The last decrement calls
    /// the backend's `release` — the reclamation contract's core half
    /// (v3; see the module doc).
    open_refs: BTreeMap<(usize, NodeId), u64>,
    /// The mode-1 gate (servers.md's mode table): while set, the
    /// mutation plane answers `FS_E_READ_ONLY` whatever the backing
    /// would say — the *server's* era policy, not the backing's. This
    /// is the ConstFS replacement: read-only boot is a policy word,
    /// not a second backing (the seeded RamFs below carries the bytes;
    /// a zero-copy ModuleFs may take the same seat later without the
    /// wire ever noticing — "clients cannot tell a ramdisk from a
    /// disk").
    read_only: bool,
    /// The event plane's registry (ЗВ-3): one queue per subscription,
    /// keyed `(brand, handle)` — the handle minted from the
    /// subscriber's own session counter, so a CLOSE is never ambiguous
    /// (fids first, watches after; one counter, one space).
    watches: BTreeMap<(u64, u64), Watch>,
    /// The open batch group's parked events (`None` — no group): its
    /// mutations are invisible until commit, so their events wait
    /// with them (an aborted group never happened).
    group: Option<GroupEvents>,
    /// The root volume this composition boots (`fs.root.guid`: the
    /// GPT unique partition GUID, on-disk bytes): the one volume that
    /// may become `//`. Any other medium, whatever its partition type,
    /// mounts by name — a stranger's stick never replaces //system.
    root_volume: Option<[u8; 16]>,
    /// The backend serving `//` after the pivot (`None`: the boot
    /// ConstFs still does).
    pivot: Option<usize>,
    /// The release this composition boots (`fs.release`).
    release: Option<u64>,
    /// The protected places of the volume behind `//`.
    guards: Guards,
    /// The last merged directory listing READDIR built, for the pages
    /// after the first (see `readdir`). One entry: listings are walked
    /// page after page by one client at a time in practice.
    listing: core::cell::RefCell<Option<(ListingKey, Vec<Entry>)>>,
    /// The advisory locks (v12), keyed by node, owned by a session or, since
    /// v15, by one handle.
    locks: crate::locks::LockTable,
}

/// What a cached listing is valid for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ListingKey {
    brand: u64,
    handle: u64,
    backend: usize,
    node: NodeId,
    generation: u64,
    version: u64,
    epoch: u64,
}

/// The visibility label of an entry (2026-12-10): a system fork. A
/// labeled entry exists only for sessions holding the label — absent
/// from listings, `FS_E_NOT_FOUND` to every lookup — and a labeled
/// directory hides its whole subtree. New entries inherit their
/// directory's label. Unlabeled entries are visible to every session.
/// The label rides the entry's forks, so it follows renames and copies.
pub const LABEL_FORK: &str = fs::FS_LABEL_FORK;

/// The longest label (a path component's alphabet).
pub const LABEL_MAX: usize = 32;

/// Whether `label` can name a namespace.
pub fn valid_label(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= LABEL_MAX
        && label.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
}

/// Where the boot ConstFs stays reachable after the root pivot.
pub const BOOT_PREFIX: &str = "/boot";

/// Join a single component (both sides are server-internal and
/// normalized).
/// The hidden directory that holds the emulated forks of a directory's
/// entries: `<dir>/.forks/<entry>/<fork>` (only on backings without
/// native forks). Reserved on every backing: no client walks to it,
/// creates it, renames to or from it, or sees it listed.
pub const FORK_DIR: &str = ".forks";

fn join_path(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{}", name)
    } else {
        format!("{}/{}", base, name)
    }
}

/// Join a binding root with the resolve remainder (multi-component,
/// `/` means the root itself).
fn join_rest(base: &str, rest: &str) -> String {
    let mut out = normalize(base);
    if rest != "/" {
        for c in rest.split('/').filter(|c| !c.is_empty()) {
            out = join_path(&out, c);
        }
    }
    out
}

fn split_comps(path: &str) -> Vec<&str> {
    path.split('/').filter(|c| !c.is_empty()).collect()
}

/// The display name of a global path: the last component, `/` at root.
/// A clone's handle quota: the asked word cut to the source's (`0`
/// asks for the source's own).
fn clone_quota(source: u32, asked: u64) -> u32 {
    if asked == 0 {
        source
    } else {
        u32::try_from(asked).unwrap_or(u32::MAX).min(source)
    }
}

fn display_name(global: &str) -> String {
    match global.rsplit('/').next() {
        Some(n) if !n.is_empty() => String::from(n),
        _ => String::from("/"),
    }
}

/// Split a local path into (parent, name); `None` at the root (which
/// nothing may remove).
fn split_parent(path: &str) -> Option<(String, String)> {
    let comps = split_comps(path);
    let name = comps.last().copied()?;
    let parent = if comps.len() == 1 {
        String::from("/")
    } else {
        format!("/{}", comps[..comps.len() - 1].join("/"))
    };
    Some((parent, String::from(name)))
}

/// The first component of `prefix` strictly below `dir` (`None` — the
/// prefix is not inside `dir`, or *is* `dir`: readdir of a mountpoint
/// itself lists its target, not itself). Used to surface mounts.
fn component_below(prefix: &str, dir: &str) -> Option<String> {
    let rest = if dir == "/" {
        prefix.strip_prefix('/')?
    } else {
        prefix.strip_prefix(&format!("{}/", dir))?
    };
    if rest.is_empty() {
        return None;
    }
    rest.split('/').next().map(String::from)
}

/// The READDIR cookie of a name (plan #5, 2026-11-15): SipHash13
/// with a fixed key — the entry's *identity*, stable across listing
/// growth and shrinkage (an offset into a sorted listing was a race:
/// a shrunk dir read as "end"). `0` stays reserved (the first page)
/// and `u64::MAX` is [`FS_READDIR_END`]; the astronomically unlikely
/// collision is steered away from both.
pub(crate) fn readdir_cookie(name: &str) -> u64 {
    // "MIMOZA-readdir-ck" — произволен, но фиксирован: cookie
    // внутренние для сервера, между вызовами одного листинга.
    let key: [u8; 16] = [
        0x4d, 0x49, 0x4d, 0x4f, 0x5a, 0x2d, 0x72, 0x65, 0x61, 0x64, 0x64, 0x69, 0x72, 0x2d,
        0x63, 0x6b,
    ];
    match hlfs::sip::siphash13(&key, name.as_bytes()) {
        0 | u64::MAX => 1,
        c => c,
    }
}

impl Vfs {
    /// The backings, index 0 owning `/` (the boot backing; deeper binds
    /// are Init's wiring — `bind` below). An empty table leaves the
    /// root dangling and every op not-found: the constructor's
    /// contract is at least one backing.
    pub fn new(backends: Vec<Box<dyn FsBackend>>) -> Self {
        let mut ns = Namespace::new();
        ns.bind("/", "/", 0);
        Vfs {
            ns,
            backends,
            vacant_media_backends: Vec::new(),
            sessions: BTreeMap::new(),
            handle_budget: HANDLE_BUDGET_DEFAULT,
            handle_spent: 0,
            handle_reserve: HANDLE_BUDGET_DEFAULT / HANDLE_RESERVE_DIVISOR,
            open_refs: BTreeMap::new(),
            read_only: false,
            watches: BTreeMap::new(),
            group: None,
            root_volume: None,
            pivot: None,
            release: None,
            guards: Guards::default(),
            listing: core::cell::RefCell::new(None),
            locks: crate::locks::LockTable::new(),
        }
    }

    /// Names the root volume (the boot facts' `fs.root.guid`).
    pub fn set_root_volume(&mut self, guid: [u8; 16]) {
        self.root_volume = Some(guid);
    }

    /// Names the release `/system` stands for (the boot facts'
    /// `fs.release`): kernel, servers and commands change together.
    pub fn set_release(&mut self, release: u64) {
        self.release = Some(release);
    }

    /// Whether a volume with this unique GUID is the root volume and
    /// `//` still waits for it.
    pub(crate) fn wants_root(&self, guid: Option<[u8; 16]>) -> bool {
        self.pivot.is_none() && guid.is_some() && guid == self.root_volume
    }

    /// Whether this is the root volume's GUID, wherever that volume is.
    pub(crate) fn is_root_guid(&self, guid: &[u8; 16]) -> bool {
        self.root_volume.as_ref() == Some(guid)
    }

    /// The backend serving `//`, if the pivot happened.
    pub fn root_backend(&self) -> Option<usize> {
        self.pivot
    }

    /// The root pivot: the volume becomes `//`, the boot ConstFs moves
    /// to `//boot`. Bindings below the root (the mount table's `/tmp`)
    /// stay: the longest prefix still wins. The volume is also reachable
    /// by its media name, like any other.
    pub(crate) fn mount_root(&mut self, name: &str, backing: Box<dyn FsBackend>) -> usize {
        let backend = self.mount_media(name, backing);
        self.ns.bind(BOOT_PREFIX, "/", 0);
        self.ns.bind("/", "/", backend);
        if let Some(release) = self.release {
            let dir = guards::release_dir(release);
            if self.walk_backend(backend, &split_comps(&dir)).is_err() {
                nomad::log::log(format!("fs: the root volume has no {dir}, no /system").as_bytes());
            }
            // Bound all the same: no other folder may pass for it.
            self.ns.bind(guards::SYSTEM, &dir, backend);
            let lib = format!("{dir}{}", guards::LIB);
            if self.walk_backend(backend, &split_comps(&lib)).is_ok() {
                self.ns.bind(guards::LIB, &lib, backend);
            }
        }
        self.guards = Guards::of(backend, self.release);
        self.pivot = Some(backend);
        backend
    }

    /// The mode word: mode 1 (boot) sets it, the disk era clears it.
    /// Bind/unbind stay live in both eras — they are Init's wiring,
    /// not the mutation plane the word gates.
    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    /// The backend a handle names (the BATCH grouping's scout, plan
    /// #4: мутации одного бекенда идут одной транзакцией журнала).
    /// The fid's liveness is NOT checked here — a dead handle's own
    /// entry will refuse honestly at execution time.
    pub fn handle_backend(&self, brand: u64, handle: u64) -> Result<usize, u64> {
        Ok(self.any_fid(brand, handle)?.backend)
    }

    /// The backend and the node a live handle names.
    pub fn handle_node(&self, brand: u64, handle: u64) -> Result<(usize, NodeId), u64> {
        let fid = self.any_fid(brand, handle)?;
        Ok((fid.backend, fid.node))
    }

    /// Групповая фиксация бекенда (план #4): проброс до бекенда.
    /// `Ok(true)` — группировка реальна (мутации не зафиксированы до
    /// `group_commit`), `Ok(false)` — no-op (бекенд без журнала).
    /// Реальная группа открывает и парковку событий: её мутации
    /// невидимы до коммита — их события ждут вместе с ними.
    pub fn group_begin(&mut self, backend: usize) -> Result<bool, u64> {
        let real = self
            .backends
            .get_mut(backend)
            .ok_or(FS_E_NOT_FOUND)?
            .group_begin()
            .map_err(|e| e.status())?;
        if real {
            self.group = Some(GroupEvents { backend, events: Vec::new() });
        }
        Ok(real)
    }

    /// Фиксация группы: события прилетают только прижившимся мутациям
    /// (провалившийся коммит — откат, откат не случался).
    pub fn group_commit(&mut self, backend: usize) -> Result<(), u64> {
        let result = self
            .backends
            .get_mut(backend)
            .ok_or(FS_E_NOT_FOUND)?
            .group_commit()
            .map_err(|e| e.status());
        if result.is_ok() {
            if let Some(group) = self.group.take() {
                for (backend, node, generation, kind, name) in group.events {
                    self.deliver_event(backend, node, generation, kind, &name);
                }
            }
        }
        result
    }

    pub(crate) fn group_abort(&mut self, backend: usize) {
        // Откат группы: мутаций не было — событий тоже (парковка
        // забывается целиком, ни одно не прилетает).
        self.group = None;
        self.backends[backend].group_abort();
    }

    /// Закрыть хэндл после фиксации удаления или отката создания.
    pub fn discard_handle(&mut self, brand: u64, handle: u64) {
        let _ = self.clunk(brand, handle);
    }

    /// Whether the mutation plane is gated (the boot era).
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Seeds one boot file into the root backing, growing every
    /// missing parent directory on the way — the ConstFS replacement's
    /// other half. Boot bookkeeping, not a wire op: it talks to the
    /// root backend (`index 0`, the "/" owner) directly, below the
    /// rights plane and below the read-only gate (Init runs it while
    /// assembling mode 1, then sets the gate). A bad path component
    /// or a refused name answers the wire statuses.
    pub fn seed(&mut self, path: &str, data: &[u8], now_ms: u64) -> Result<(), u64> {
        let comps = split_comps(path);
        if comps.is_empty() || comps.iter().any(|&c| !fs::valid_component(c)) {
            return Err(FS_E_BAD_PATH);
        }
        if comps.contains(&FORK_DIR) {
            return Err(FS_E_NOT_FOUND);
        }
        let mut cur = self.walk_backend(0, &[])?;
        for c in &comps[..comps.len() - 1] {
            let step = self.backends.get(0).and_then(|b| b.lookup(cur, c).ok());
            cur = match step {
                Some(node) => node,
                None => self
                    .backends
                    .get_mut(0)
                    .ok_or(FS_E_NOT_FOUND)?
                    .create(cur, c, Kind::Dir, "seed", now_ms)
                    .map_err(|e| e.status())?,
            };
        }
        let name = comps[comps.len() - 1];
        let node = self
            .backends
            .get_mut(0)
            .ok_or(FS_E_NOT_FOUND)?
            .create(cur, name, Kind::File, "seed", now_ms)
            .map_err(|e| e.status())?;
        self.backends
            .get_mut(0)
            .ok_or(FS_E_NOT_FOUND)?
            .write(node, 0, data, now_ms)
            .map_err(|e| e.status())?;
        Ok(())
    }

    /// Mount a backing under a prefix (Init's wiring: rebind replaces —
    /// "instead"; a service restart re-points the same name).
    pub fn bind(&mut self, prefix: &str, root: &str, backend: usize) -> Result<(), u64> {
        if backend >= self.backends.len() {
            return Err(FS_E_BAD_PATH);
        }
        self.ns.bind(prefix, root, backend);
        Ok(())
    }

    /// Load the mount table from the root backing before serving clients.
    /// Provider names refer to backings assigned by the composition root.
    pub fn load_mount_table(&mut self, providers: &[(&str, usize)]) -> Result<(), String> {
        if !self.sessions.is_empty() {
            return Err(String::from("mount table must be loaded before opening sessions"));
        }
        let root = self.backends.first()
            .ok_or_else(|| String::from("missing root filesystem"))?;
        let path = split_comps(mounts::PATH);
        let node = self.walk_backend(0, &path)
            .map_err(|status| format!("cannot open {} (FS status {status})", mounts::PATH))?;
        let stat = root.stat(node).ok_or_else(|| String::from("cannot stat mount table"))?;
        if stat.kind != Kind::File || stat.size > mounts::MAX_BYTES as u64 {
            return Err(String::from("mount table must be a regular file of at most 64 KiB"));
        }
        let mut bytes = alloc::vec![0; stat.size as usize];
        let mut offset = 0;
        while offset < bytes.len() {
            let count = root
                .read(node, offset as u64, &mut bytes[offset..])
                .map_err(|err| format!("cannot read mount table (FS status {})", err.status()))?
                as usize;
            if count == 0 || count > bytes.len() - offset {
                return Err(String::from("short or invalid read of mount table"));
            }
            offset += count;
        }
        let rows = mounts::decode(&bytes).map_err(String::from)?;
        let mut proposed = self.ns.clone();
        for row in &rows {
            let (_, backend) = providers
                .iter()
                .find(|(name, _)| *name == row.provider)
                .ok_or_else(|| format!("{}: unknown mount provider {}", row.point, row.provider))?;
            let target = self.walk_backend(*backend, &split_comps(row.root))
                .map_err(|status| format!("{}: provider root {} (FS status {status})", row.point, row.root))?;
            if !self.backends[*backend].stat(target).is_some_and(|stat| stat.kind == Kind::Dir) {
                return Err(format!("{}: provider root {} must be a directory", row.point, row.root));
            }
            proposed.bind(row.point, row.root, *backend);
        }
        for row in &rows {
            let (parent, _) = split_parent(row.point).expect("mount table paths are below the root");
            let (binding, rest) = proposed.resolve(&parent)
                .ok_or_else(|| format!("{}: missing parent {parent}", row.point))?;
            let path = join_rest(&binding.root, &rest);
            let is_directory = self.walk_backend(binding.backend, &split_comps(&path))
                .ok()
                .and_then(|id| self.backends[binding.backend].stat(id))
                .is_some_and(|stat| stat.kind == Kind::Dir);
            if !is_directory {
                return Err(format!("{}: parent {parent} must be a directory", row.point));
            }
        }
        self.ns = proposed;
        Ok(())
    }

    pub fn unbind(&mut self, prefix: &str) -> bool {
        self.ns.unbind(prefix)
    }

    /// `MOUNT`: bind the directory `handle` over `target` in the
    /// session's own namespace (copied from the global one at the first
    /// call). Never `/`, never the mount table's path, only over an
    /// existing visible directory; the source keeps the session's own
    /// reach (it can bind only what it holds a handle to).
    pub fn mount(&mut self, brand: u64, handle: u64, target: &str) -> Result<(), u64> {
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        if !target.starts_with('/') || !fs::valid_target(target) {
            return Err(FS_E_BAD_PATH);
        }
        let target = normalize(target);
        let table = mounts::PATH;
        if target == "/" || target == table || table.starts_with(&format!("{target}/")) {
            return Err(FS_E_PERM);
        }
        let (backend, node, local) = {
            let fid = self.fid(brand, handle)?;
            (fid.backend, fid.node, String::from(fid.local()))
        };
        if !self.backends[backend].stat_brief(node).is_some_and(|s| s.kind == Kind::Dir) {
            return Err(fs::FS_E_NOT_DIR);
        }
        let scoped = self.session(brand)?.namespace.is_some();
        let (binding, rest) = self.namespace(brand)?.resolve(&target).ok_or(FS_E_NOT_FOUND)?;
        let (t_backend, t_root) = (binding.backend, binding.root.clone());
        self.session(brand)?.reach(&self.guards, brand, &target, t_backend, &join_rest(&t_root, &rest)).ok_or(FS_E_NOT_FOUND)?;
        let at = self.walk_visible(brand, t_backend, &t_root, &rest, scoped)?;
        if !self.backends[t_backend].stat_brief(at).is_some_and(|s| s.kind == Kind::Dir) {
            return Err(fs::FS_E_NOT_DIR);
        }
        let global = self.ns.clone();
        let session = self.sessions.get_mut(&brand).ok_or(FS_E_BAD_HANDLE)?;
        let namespace = session.namespace.get_or_insert(global);
        /* S4: remember what this overlay covers — a rebind of a media
         * volume point used to eat the volume's binding, and UMOUNT
         * then left the point unbound (the volume unreachable in this
         * session). */
        let previous = namespace.bindings().iter().find(|b| b.prefix == target).cloned();
        namespace.bind(&target, &local, backend);
        session.mounted.push(MountRecord { point: target, previous });
        Ok(())
    }

    /// `UMOUNT`: remove a binding this session made with MOUNT — the
    /// newest overlay on that point. What the overlay covered (a media
    /// volume point, an earlier overlay) comes back; the volume the
    /// session originally saw is reachable again (S4).
    pub fn umount(&mut self, brand: u64, target: &str) -> Result<(), u64> {
        if !target.starts_with('/') || !fs::valid_target(target) {
            return Err(FS_E_BAD_PATH);
        }
        let target = normalize(target);
        let session = self.session(brand)?;
        if !session.mounted.iter().any(|m| m.point == target) {
            return Err(FS_E_NOT_FOUND);
        }
        let backend = session
            .namespace
            .as_ref()
            .and_then(|ns| ns.bindings().iter().find(|b| b.prefix == target))
            .map(|b| b.backend)
            .ok_or(FS_E_NOT_FOUND)?;
        let below = format!("{target}/");
        if session.fids.values().any(|f| f.backend == backend && (f.global() == target || f.global().starts_with(&below))) {
            return Err(fs::FS_E_BUSY);
        }
        let session = self.sessions.get_mut(&brand).ok_or(FS_E_BAD_HANDLE)?;
        let record = session
            .mounted
            .iter()
            .rposition(|m| m.point == target)
            .map(|at| session.mounted.remove(at))
            .expect("checked above");
        if let Some(ns) = session.namespace.as_mut() {
            ns.unbind(&target);
            if let Some(previous) = record.previous {
                /* Put the covered binding back exactly as it was: the
                 * same prefix, root and backend. */
                ns.bind(&previous.prefix, &previous.root, previous.backend);
            }
        }
        Ok(())
    }

    /// The backing itself, past sessions and labels: for tests that need
    /// what no client may do.
    #[cfg(test)]
    pub(crate) fn backend_mut(&mut self, backend: usize) -> &mut dyn FsBackend {
        self.backends[backend].as_mut()
    }

    pub fn backends(&self) -> usize {
        self.backends.len()
    }

    pub(crate) fn check_media_name(&self, name: &str) -> Result<(), u64> {
        if !fs::valid_media_name(name) {
            return Err(FS_E_BAD_PATH);
        }
        if self.ns.bindings().iter().any(|b| component_below(&b.prefix, "/").as_deref() == Some(name)) {
            return Err(fs::FS_E_EXISTS);
        }
        let (root, _) = self.ns.resolve("/").ok_or(FS_E_NOT_FOUND)?;
        let root_node = self.walk_backend(root.backend, &split_comps(&root.root))?;
        match self.backends[root.backend].lookup(root_node, name) {
            Ok(_) => Err(fs::FS_E_EXISTS),
            Err(crate::backend::FsError::NoFile) => Ok(()),
            Err(err) => Err(err.status()),
        }
    }

    pub(crate) fn mount_media(&mut self, name: &str, backing: Box<dyn FsBackend>) -> usize {
        let backend = if let Some(index) = self.vacant_media_backends.pop() {
            self.backends[index] = backing;
            index
        } else {
            let index = self.backends.len();
            self.backends.push(backing);
            index
        };
        self.ns.bind(&join_path("/", name), "/", backend);
        backend
    }

    /// Whether a handle still holds a node of a media backend.
    pub(crate) fn media_busy(&self, backend: usize) -> bool {
        self.open_refs.keys().any(|&(index, _)| index == backend)
    }

    pub(crate) fn unmount_media(&mut self, backend: usize, eject: bool) -> Result<(), u64> {
        if eject {
            if self.media_busy(backend) {
                return Err(fs::FS_E_BUSY);
            }
            self.backends[backend].unmount().map_err(|e| e.status())?;
        }
        self.ns.unbind_backend(backend);
        if self.pivot == Some(backend) {
            // The root volume left: the boot ConstFs serves `//` again
            // (the boot set keeps the system reachable — the drivers,
            // the configuration — until the volume returns).
            self.ns.unbind(BOOT_PREFIX);
            self.ns.bind("/", "/", 0);
            self.guards = Guards::default();
            self.pivot = None;
        }
        for (&brand, session) in &mut self.sessions {
            session.forget_backend(backend);
            let before = session.charge;
            session.fids.retain(|_, fid| fid.backend != backend);
            session.descriptions.retain(|handle, desc| {
                let keep = session.fids.contains_key(handle);
                if !keep {
                    desc.release(brand);
                }
                keep
            });
            session.charge = session.fids.values().map(Fid::cost).sum::<u64>()
                + session.descriptions.len() as u64 * DESCRIPTION_BYTES;
            self.handle_spent = self.handle_spent.saturating_sub(before - session.charge);
        }
        self.open_refs.retain(|&(index, _), _| index != backend);
        self.locks.drop_backend(backend);
        self.watches.retain(|_, watch| watch.backend != backend);
        self.backends[backend] = Box::new(crate::constfs::ConstFs::new(&[]));
        self.vacant_media_backends.push(backend);
        Ok(())
    }

    /// Whether a brand's session is registered (the entry loop's
    /// policy gate: an unknown brand auto-registers under the demo
    /// policy, or refuses — Init's wiring replaces the guess).
    pub fn has_session(&self, brand: u64) -> bool {
        self.sessions.contains_key(&brand)
    }

    /// Register a brand's session (the mint's policy: the user label
    /// and the rights mask). Re-registering resets the handle space —
    /// and releases every Fid the old table held (each was an open
    /// reference; the nodes' last decrements release). The old table's
    /// watches die with it: a subscription without its session is a
    /// mailbox without a door.
    pub fn register_session(&mut self, brand: u64, user: &str, rights: u32) {
        self.register(brand, user, rights, None);
    }

    /// The child's session: the source's user, rights and namespace
    /// under `target` (never wider than the source).
    /// `handles`: the clone's quota — `0` the source's, never more.
    #[cfg(test)]
    pub(crate) fn clone_session(&mut self, source: u64, target: u64, handles: u64) -> Result<(), u64> {
        self.clone_view(source, target, handles, false, false, 0)
    }

    /// `asked`: which of [`R_HISTORY`] and [`R_PURGE`] the clone keeps. The
    /// rights over the past are never handed on by default.
    pub(crate) fn clone_view(
        &mut self, source: u64, target: u64, handles: u64, read_only: bool, posix: bool, asked: u32,
    ) -> Result<(), u64> {
        let session = self.session(source)?;
        if (read_only || posix) && session.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        let user = session.user.clone();
        let rights = if read_only { R_READ } else { session.rights & (R_ALL | asked) };
        let namespace = if posix && !session.posix_root {
            Some(self.posix_namespace(source)?)
        } else {
            session.namespace.clone()
        };
        let posix_root = posix || session.posix_root;
        let (labels, uid, id) = (session.labels.clone(), session.uid, session.auth_session);
        let quota = clone_quota(session.handles_max, handles);
        let scope = session.scope.clone();
        self.register_with(target, &user, rights, namespace, quota, false);
        let clone = self.sessions.get_mut(&target).ok_or(FS_E_BAD_HANDLE)?;
        clone.scope = scope;
        (clone.labels, clone.uid, clone.auth_session) = (labels, uid, id);
        clone.posix_root = posix_root;
        clone.cloned_from = Some(source);
        self.settle_directories(target);
        Ok(())
    }

    /// `SCOPE_READ`/`SCOPE_FULL` (v13): the session `target`, cloned from
    /// `source`, sees the directory `handle` of `source` — to read, or with
    /// all the rights `source` has there. The first word closes everything
    /// else to it, each further one adds a place; what a session made for
    /// it sees is never more. Its own directories (`..` of a place, a mount
    /// point's parents) stay walkable and list nothing but the way.
    ///
    /// Files it was given ([`Self::give`]) stay open with the rights the
    /// source had: they were handed over one by one.
    pub fn scope(&mut self, source: u64, handle: u64, target: u64, read_only: bool) -> Result<(), u64> {
        if self.session(target)?.cloned_from != Some(source) {
            return Err(FS_E_PERM);
        }
        let place = {
            let fid = self.fid(source, handle)?;
            if !self.backends[fid.backend].stat_brief(fid.node).is_some_and(|s| s.kind == Kind::Dir) {
                return Err(fs::FS_E_NOT_DIR);
            }
            let held = self.session(source)?.rights_at(&self.guards, source, fid.backend, fid.local());
            Place {
                backend: fid.backend,
                root: normalize(fid.local()),
                rights: if read_only { held & (R_READ | R_HISTORY) } else { held },
            }
        };
        if place.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        let global = self.ns.clone();
        let session = self.sessions.get_mut(&target).ok_or(FS_E_BAD_HANDLE)?;
        // A namespace of its own: no backing may follow a link for it
        // (`require_directory`), and volumes mounted later stay out.
        session.namespace.get_or_insert(global);
        if !core::mem::replace(&mut session.scope_named, true) {
            session.scope = Some(Vec::new());
        }
        let places = session.scope.get_or_insert_default();
        if places.len() >= PLACES_MAX {
            return Err(fs::FS_E_BUSY);
        }
        places.push(place);
        self.settle_directories(target);
        *self.listing.borrow_mut() = None;
        Ok(())
    }

    /// A scoped session's directory handles hold what their places give.
    fn settle_directories(&mut self, brand: u64) {
        let Some(session) = self.sessions.get_mut(&brand).filter(|s| s.scope.is_some()) else { return };
        let mut fids = core::mem::take(&mut session.fids);
        for fid in fids.values_mut() {
            let dir = self.backends.get(fid.backend).and_then(|b| b.stat_brief(fid.node)).is_none_or(|s| s.kind == Kind::Dir);
            if dir {
                fid.rights = session.rights_at(&self.guards, brand, fid.backend, fid.local());
            }
        }
        session.fids = fids;
    }

    pub(crate) fn clone_open_files(&mut self, source: u64, target: u64) -> Result<(), u64> {
        let session = self.session(source)?;
        let ceiling = self.handle_budget.saturating_sub(self.handle_reserve);
        if self.handle_spent.saturating_add(session.charge) > ceiling {
            return Err(fs::FS_E_NFILE);
        }
        let clone = Session {
            user: session.user.clone(),
            rights: session.rights,
            namespace: session.namespace.clone(),
            posix_root: session.posix_root,
            mounted: session.mounted.clone(),
            labels: session.labels.clone(),
            next_handle: session.next_handle,
            fids: session.fids.clone(),
            descriptions: session.descriptions.clone(),
            handles_max: session.handles_max,
            charge: session.charge,
            system: false,
            uid: session.uid,
            auth_session: session.auth_session,
            cloned_from: Some(source),
            pending_lock_move: None,
            scope: session.scope.clone(),
            scope_named: false,
        };
        self.handle_spent += clone.charge;
        for fid in clone.fids.values() {
            *self.open_refs.entry((fid.backend, fid.node)).or_insert(0) += 1;
        }
        self.sessions.insert(target, clone);
        Ok(())
    }

    pub(crate) fn description_call(
        &mut self, brand: u64, handle: u64, opcode: u64, value: u64,
    ) -> Result<(u64, u64), u64> {
        self.any_fid(brand, handle)?;
        let session = self.sessions.get_mut(&brand).ok_or(FS_E_BAD_HANDLE)?;
        if opcode == fs::FS_OP_OFD_INIT {
            if !session.descriptions.contains_key(&handle) {
                let ceiling = if session.system {
                    self.handle_budget
                } else {
                    self.handle_budget.saturating_sub(self.handle_reserve)
                };
                if session.charge + DESCRIPTION_BYTES > u64::from(session.handles_max) * SESSION_BYTES_PER_HANDLE {
                    return Err(fs::FS_E_HANDLES);
                }
                if self.handle_spent + DESCRIPTION_BYTES > ceiling {
                    return Err(fs::FS_E_NFILE);
                }
                session.descriptions.insert(handle, Arc::new(OpenDescription {
                    owner: AtomicU64::new(fs::VOID_CAP),
                    position: AtomicU64::new(value),
                    flags: AtomicU64::new(0),
                }));
                session.charge += DESCRIPTION_BYTES;
                self.handle_spent += DESCRIPTION_BYTES;
            }
            return Ok((0, 0));
        }
        let desc = session.descriptions.get(&handle).ok_or(FS_E_BAD_HANDLE)?;
        if opcode == fs::FS_OP_OFD_BEGIN {
            desc.owner.compare_exchange(fs::VOID_CAP, brand, Ordering::Relaxed, Ordering::Relaxed)
                .map_err(|_| fs::FS_E_BUSY)?;
            return Ok((desc.position.load(Ordering::Relaxed), desc.flags.load(Ordering::Relaxed)));
        }
        if desc.owner.load(Ordering::Relaxed) != brand {
            return Err(FS_E_PERM);
        }
        if opcode == fs::FS_OP_OFD_END {
            desc.position.store(value, Ordering::Relaxed);
            desc.release(brand);
        } else {
            desc.flags.store(value, Ordering::Relaxed);
        }
        Ok((0, 0))
    }

    fn posix_namespace(&self, source: u64) -> Result<Namespace, u64> {
        let inherited = self.namespace(source)?;
        let mut namespace = Namespace::new();
        // The runtime's own folder is the same for everybody, so `/tmp` is
        // the system's.
        for (path, target) in [(fs::FS_POSIX_ROOT, "/"), ("/home", "/home"), ("/tmp", "/tmp")] {
            let (binding, rest) = inherited.resolve(path).ok_or(FS_E_NOT_FOUND)?;
            let node = match self.walk_visible(source, binding.backend, &binding.root, &rest, true) {
                Err(FS_E_NOT_FOUND) if target == "/tmp" => continue,
                node => node?,
            };
            Self::require_directory(self.backends[binding.backend].as_ref(), node, true)?;
            namespace.bind(target, &join_rest(&binding.root, &rest), binding.backend);
            // Match the component boundary so e.g. /home-old stays outside.
            let prefix = format!("{path}/");
            for mount in inherited.bindings() {
                if let Some(relative) = mount.prefix.strip_prefix(&prefix) {
                    let first = relative.split('/').next();
                    if target == "/" && matches!(first, Some("home" | "tmp")) {
                        continue;
                    }
                    namespace.bind(&join_path(target, relative), &mount.root, mount.backend);
                }
            }
        }
        Ok(namespace)
    }

    /// Grants a session visibility labels (srv-fs's policy: the
    /// registration's word, never a client's).
    pub fn grant_labels(&mut self, brand: u64, labels: &[&str]) -> Result<(), u64> {
        if labels.iter().any(|l| !valid_label(l.as_bytes()) && *l != fs::FS_LABEL_ALL) {
            return Err(FS_E_BAD_PATH);
        }
        let session = self.sessions.get_mut(&brand).ok_or(FS_E_BAD_HANDLE)?;
        for l in labels {
            if !session.labels.iter().any(|h| h == l) {
                session.labels.push(String::from(*l));
            }
        }
        Ok(())
    }

    /// Whether the session may see an entry labeled `label`.
    pub(crate) fn holds(&self, brand: u64, label: &[u8]) -> bool {
        self.session(brand).is_ok_and(|s| {
            s.labels.iter().any(|h| h.as_bytes() == label || h == fs::FS_LABEL_ALL)
        })
    }

    /// A logged-on user's session under `target`: user `u<uid>`, full
    /// rights, the global namespace, the one label `u<uid>`.
    #[cfg(test)]
    pub(crate) fn session_user(&self, brand: u64) -> Option<String> {
        self.session(brand).ok().map(|s| s.user.clone())
    }

    pub(crate) fn user_session(&mut self, target: u64, uid: u32, id: u64) -> Result<(), u64> {
        let mut buf = [0u8; 11];
        let n = fs::user_label(uid, &mut buf);
        let label = core::str::from_utf8(&buf[..n]).map_err(|_| FS_E_BAD_PATH)?;
        self.register_with(target, label, R_USER, None, SESSION_HANDLES_DEFAULT, false);
        let session = self.sessions.get_mut(&target).ok_or(FS_E_BAD_HANDLE)?;
        session.auth_session = id;
        (session.labels, session.uid) = (alloc::vec![String::from(label)], Some(uid));
        Ok(())
    }

    /// The label of the entry `name` (node `node`) of directory
    /// `parent` — the native attribute, or the emulated fork beside it.
    fn entry_label(&self, backend: usize, parent: NodeId, name: &str, node: NodeId) -> Option<Vec<u8>> {
        let b = self.backends.get(backend)?;
        if b.native_forks() {
            return b.xattr_get(node, LABEL_FORK).ok();
        }
        let forks = b.lookup(parent, FORK_DIR).ok()?;
        let home = b.lookup(forks, name).ok()?;
        let fork = b.lookup(home, LABEL_FORK).ok()?;
        let size = (b.stat_brief(fork)?.size as usize).min(LABEL_MAX);
        let mut out = alloc::vec![0u8; size];
        let n = b.read(fork, 0, &mut out).ok()? as usize;
        out.truncate(n);
        Some(out)
    }

    /// Whether the entry is hidden from the session.
    fn hidden(&self, brand: u64, backend: usize, parent: NodeId, name: &str, node: NodeId) -> bool {
        match self.entry_label(backend, parent, name, node) {
            None => false,
            Some(label) => !self.holds(brand, &label),
        }
    }

    /// The label at an entry known by its local path (a handle's).
    fn label_at(&self, backend: usize, local: &str, node: NodeId) -> Option<Vec<u8>> {
        let b = self.backends.get(backend)?;
        if b.native_forks() {
            return b.xattr_get(node, LABEL_FORK).ok();
        }
        self.fork_get(backend, local, LABEL_FORK).ok()
    }

    /// A walk from a binding's root (the policy's word: trusted) down
    /// `rest`, every step checked against the session's labels.
    fn walk_visible(&self, brand: u64, backend: usize, root: &str, rest: &str, scoped: bool) -> Result<NodeId, u64> {
        let mut cur = self.walk_backend_checked(backend, &split_comps(root), scoped)?;
        let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        for c in split_comps(rest) {
            Self::require_directory(b.as_ref(), cur, scoped)?;
            let next = b.lookup(cur, c).map_err(|e| e.status())?;
            if self.hidden(brand, backend, cur, c, next) {
                return Err(FS_E_NOT_FOUND);
            }
            cur = next;
        }
        Ok(cur)
    }

    /// A name in a directory the session is about to act on: absent or
    /// visible is fine, a hidden entry answers `hidden_status`.
    fn check_name(&self, brand: u64, backend: usize, dir: NodeId, name: &str, hidden_status: u64) -> Result<(), u64> {
        let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        match b.lookup(dir, name) {
            Ok(node) if self.hidden(brand, backend, dir, name, node) => Err(hidden_status),
            _ => Ok(()),
        }
    }

    /// Use a private namespace rooted at a directory selected by Init.
    /// Additional bindings can be supplied by constructing a Namespace
    /// with explicit backend indices and calling register_in_namespace.
    pub fn register_scoped_session(
        &mut self, brand: u64, user: &str, rights: u32, root: &str,
    ) -> Result<(), u64> {
        if !root.starts_with('/') || !fs::valid_target(root) {
            return Err(FS_E_BAD_PATH);
        }
        let (binding, rest) = self.ns.resolve(root).ok_or(FS_E_NOT_FOUND)?;
        let local = join_rest(&binding.root, &rest);
        let mut namespace = Namespace::new();
        namespace.bind("/", &local, binding.backend);
        self.register_in_namespace(brand, user, rights, namespace)
    }

    pub fn register_in_namespace(
        &mut self, brand: u64, user: &str, rights: u32, namespace: Namespace,
    ) -> Result<(), u64> {
        if namespace.resolve("/").is_none() || rights & !R_ALL != 0 {
            return Err(FS_E_BAD_PATH);
        }
        for binding in namespace.bindings() {
            if self.vacant_media_backends.contains(&binding.backend) {
                return Err(FS_E_NOT_FOUND);
            }
            let node = self.walk_backend_checked(binding.backend, &split_comps(&binding.root), true)?;
            if !self.backends[binding.backend].stat(node).is_some_and(|s| s.kind == Kind::Dir) {
                return Err(fs::FS_E_NOT_DIR);
            }
        }
        self.register(brand, user, rights, Some(namespace));
        Ok(())
    }

    fn register(&mut self, brand: u64, user: &str, rights: u32, namespace: Option<Namespace>) {
        self.register_with(brand, user, rights, namespace, SESSION_HANDLES_DEFAULT, true);
    }

    fn register_with(
        &mut self,
        brand: u64,
        user: &str,
        rights: u32,
        namespace: Option<Namespace>,
        handles_max: u32,
        system: bool,
    ) {
        if let Some(old) = self.sessions.remove(&brand) {
            self.handle_spent = self.handle_spent.saturating_sub(old.charge);
            for desc in old.descriptions.values() {
                desc.release(brand);
            }
            for (_, fid) in old.fids {
                self.unref_node(fid.backend, fid.node);
            }
        }
        self.watches.retain(|&(b, _), _| b != brand);
        self.sessions.insert(
            brand,
            Session {
                user: String::from(user),
                rights,
                namespace,
                posix_root: false,
                mounted: Vec::new(),
                labels: Vec::new(),
                next_handle: 1,
                fids: BTreeMap::new(),
                descriptions: BTreeMap::new(),
                handles_max: handles_max.clamp(1, SESSION_HANDLES_HARD_MAX),
                charge: 0,
                system,
                uid: None,
                auth_session: 0,
                cloned_from: None,
                pending_lock_move: None,
                scope: None,
                scope_named: false,
            },
        );
        // The attach handle rides every registration (the Tattach
        // shape): the root Fid is minted into the fresh table before
        // the client speaks. A namespace whose root cannot walk
        // leaves the table empty — the old shape, honestly.
        let _ = self.mint_root(brand);
    }

    /// Mint the session's root Fid under [`ROOT_HANDLE`] — exactly
    /// what OPEN `/` would capture (the same backend, node and local
    /// path), minus the `R_READ` gate. Pure table work: no kernel
    /// effect, no rights granted — the gates answer per op as ever.
    fn mint_root(&mut self, brand: u64) -> Result<u64, u64> {
        let (backend, local, node, generation) = {
            let (b, rest) = self.namespace(brand)?.resolve("/").ok_or(FS_E_NOT_FOUND)?;
            let backend = b.backend;
            let local = join_rest(&b.root, &rest);
            let comps = split_comps(&local);
            let node = self.walk_backend_checked(backend, &comps, self.session(brand)?.namespace.is_some())?;
            let generation = self.generation_of(backend, node)?;
            (backend, local, node, generation)
        };
        let rights = self.session(brand)?.reach(&self.guards, brand, "/", backend, &local).unwrap_or(0);
        let fid = Fid::new("/", &local, backend, node, generation, rights);
        let cost = fid.cost();
        let session = self.sessions.get_mut(&brand).ok_or(FS_E_BAD_HANDLE)?;
        // The attach handle is never refused for budget: a session
        // without its root could not even close what it has.
        if let Some(old) = session.fids.insert(ROOT_HANDLE, fid) {
            let mut cost = old.cost();
            if let Some(desc) = session.descriptions.remove(&ROOT_HANDLE) {
                desc.release(brand);
                cost += DESCRIPTION_BYTES;
            }
            session.charge -= cost;
            self.handle_spent = self.handle_spent.saturating_sub(cost);
        }
        session.charge += cost;
        self.handle_spent += cost;
        // The Fid is an open reference like every other (v3's
        // discipline) — re-registration and drop unref it through the
        // paths above.
        *self.open_refs.entry((backend, node)).or_insert(0) += 1;
        Ok(ROOT_HANDLE)
    }

    pub fn drop_session(&mut self, brand: u64) -> bool {
        let Some(session) = self.sessions.remove(&brand) else { return false };
        self.handle_spent = self.handle_spent.saturating_sub(session.charge);
        // An ended source can no longer receive a rollback. Clear its
        // markers before a later session can reuse the source brand.
        for child in self.sessions.values_mut() {
            if child.pending_lock_move == Some(brand) {
                child.pending_lock_move = None;
            }
        }
        for desc in session.descriptions.values() {
            desc.release(brand);
        }
        for (_, fid) in session.fids {
            self.unref_node(fid.backend, fid.node);
        }
        self.watches.retain(|&(b, _), _| b != brand);
        if let Some(source) = session.pending_lock_move.filter(|source| self.sessions.contains_key(source)) {
            self.locks.move_owner(brand, source, |_| true);
        }
        self.locks.drop_session(brand);
        true
    }

    pub(crate) fn clear_session_handles(&mut self, brand: u64) {
        let Some(session) = self.sessions.get_mut(&brand) else { return };
        let source = session.pending_lock_move.take();
        self.handle_spent = self.handle_spent.saturating_sub(core::mem::take(&mut session.charge));
        for desc in core::mem::take(&mut session.descriptions).values() {
            desc.release(brand);
        }
        for (_, fid) in core::mem::take(&mut session.fids) {
            self.unref_node(fid.backend, fid.node);
        }
        self.watches.retain(|&(owner, _), _| owner != brand);
        if let Some(source) = source.filter(|source| self.sessions.contains_key(source)) {
            self.locks.move_owner(brand, source, |_| true);
        }
        self.locks.drop_session(brand);
        let _ = self.mint_root(brand);
    }

    /// Sizes the handle budget (srv-fs's birth, from its pool). The
    /// system reserve is a fixed fraction of it. Handles already held
    /// stay; only new ones see the new ceiling.
    pub fn set_handle_budget(&mut self, bytes: u64) {
        self.handle_budget = bytes;
        self.handle_reserve = bytes / HANDLE_RESERVE_DIVISOR;
    }

    /// The handle budget and what is charged against it now.
    pub fn handle_budget(&self) -> (u64, u64) {
        (self.handle_budget, self.handle_spent)
    }

    /// A session's handle quota and how many handles it holds
    /// (`FS_OP_SESSION_LIMITS`).
    pub fn session_limits(&self, brand: u64) -> Result<(u32, usize), u64> {
        let session = self.session(brand)?;
        Ok((session.handles_max, session.fids.len()))
    }

    /// The logged-on user behind a session (`FS_OP_SESSION_USER`).
    pub fn session_uid(&self, brand: u64) -> Result<Option<u32>, u64> {
        Ok(self.session(brand)?.uid)
    }

    pub fn auth_session(&self, brand: u64) -> Result<u64, u64> {
        let s = self.session(brand)?;
        if s.uid.is_some() && s.auth_session == 0 { return Err(FS_E_BAD_HANDLE); }
        Ok(s.auth_session)
    }

    fn session(&self, brand: u64) -> Result<&Session, u64> {
        self.sessions.get(&brand).ok_or(FS_E_BAD_HANDLE)
    }

    fn namespace(&self, brand: u64) -> Result<&Namespace, u64> {
        Ok(self.session(brand)?.namespace.as_ref().unwrap_or(&self.ns))
    }

    /// Mint the session's next handle number — the one counter the fid
    /// table and the watch registry both draw from (one space, so a
    /// CLOSE is never ambiguous: a number is a fid or a watch, never
    /// both).
    fn mint_session_handle(&mut self, brand: u64) -> Result<u64, u64> {
        let session = self.sessions.get_mut(&brand).ok_or(FS_E_BAD_HANDLE)?;
        let h = session.next_handle;
        session.next_handle = h.checked_add(1).ok_or(FS_E_IO)?;
        Ok(h)
    }

    /// Charges one more handle to the session, or says whose wall it
    /// hits: the session's own (its count, or its byte share —
    /// `FS_E_HANDLES`, EMFILE) or the server's (`FS_E_NFILE`, ENFILE;
    /// a link session stops short of the system reserve).
    fn charge_handle(&mut self, brand: u64, cost: u64) -> Result<(), u64> {
        let session = self.sessions.get(&brand).ok_or(FS_E_BAD_HANDLE)?;
        let share = u64::from(session.handles_max) * SESSION_BYTES_PER_HANDLE;
        if session.fids.len() >= session.handles_max as usize || session.charge + cost > share {
            return Err(fs::FS_E_HANDLES);
        }
        let ceiling = if session.system {
            self.handle_budget
        } else {
            self.handle_budget.saturating_sub(self.handle_reserve)
        };
        if self.handle_spent + cost > ceiling {
            return Err(fs::FS_E_NFILE);
        }
        Ok(())
    }

    fn alloc_handle(&mut self, brand: u64, fid: Fid) -> Result<u64, u64> {
        let cost = fid.cost();
        self.charge_handle(brand, cost)?;
        let key = (fid.backend, fid.node);
        let h = self.mint_session_handle(brand)?;
        let session = self.sessions.get_mut(&brand).ok_or(FS_E_BAD_HANDLE)?;
        session.fids.insert(h, fid);
        session.charge += cost;
        self.handle_spent += cost;
        // The Fid is an open reference (v3): the count lives above the
        // seam, keyed by the node the handle names — one increment per
        // Fid birth, release at the last decrement (`unref_node`).
        *self.open_refs.entry(key).or_insert(0) += 1;
        Ok(h)
    }

    /// The slot generation of a node this core is about to capture into
    /// a Fid — the stale-Fid guard's other half. The node was just
    /// stat'ed alive, so `None` is unreachable in practice; the
    /// refusal keeps the contract fail-closed anyway.
    fn generation_of(&self, backend: usize, node: NodeId) -> Result<u64, u64> {
        self.backends
            .get(backend)
            .and_then(|b| b.node_gen(node))
            .ok_or(FS_E_NOT_FOUND)
    }

    /// The Fid a handle names, after the (node, generation) liveness
    /// check — every Fid-bearing op comes through here. A stale pair
    /// (a Fid captured before its slot was freed and reused) reads
    /// dead: `FS_E_BAD_HANDLE`, never the new tenant's bytes.
    ///
    /// The handle of an old state answers `FS_E_READ_ONLY` here: what works
    /// on files has no business with it. The few operations that do ask for
    /// [`Self::any_fid`].
    fn fid(&self, brand: u64, handle: u64) -> Result<&Fid, u64> {
        let fid = self.any_fid(brand, handle)?;
        if fid.is_view() {
            return Err(FS_E_READ_ONLY);
        }
        Ok(fid)
    }

    /// [`Self::fid`], old states included: reading, and the handle's own
    /// affairs (DUP, GIVE, the open file description).
    fn any_fid(&self, brand: u64, handle: u64) -> Result<&Fid, u64> {
        let session = self.session(brand)?;
        let fid = session.fids.get(&handle).ok_or(FS_E_BAD_HANDLE)?;
        let live = self
            .backends
            .get(fid.backend)
            .map(|b| b.validate(fid.node, fid.generation))
            .unwrap_or(false);
        if !live {
            return Err(FS_E_BAD_HANDLE);
        }
        Ok(fid)
    }

    /// Clunks a handle: the Fid dies, its open reference drops with it
    /// — the last one releases the node (CLOSE's whole body, REMOVE's
    /// tail).
    fn clunk(&mut self, brand: u64, handle: u64) -> Result<(), u64> {
        let (fid, cost) = {
            let session = self.sessions.get_mut(&brand).ok_or(FS_E_BAD_HANDLE)?;
            let fid = session.fids.remove(&handle).ok_or(FS_E_BAD_HANDLE)?;
            let mut cost = fid.cost();
            if let Some(desc) = session.descriptions.remove(&handle) {
                desc.release(brand);
                cost += DESCRIPTION_BYTES;
            }
            session.charge -= cost;
            (fid, cost)
        };
        self.locks.drop_handle(brand, handle);
        self.handle_spent = self.handle_spent.saturating_sub(cost);
        self.unref_node(fid.backend, fid.node);
        Ok(())
    }

    /// Drops one open reference; the last one calls the backend's
    /// `release` — RamFs reclaims the detached node's slot there (an
    /// attached node's release is a plain close, a no-op). Missing
    /// bookkeeping degrades to the release: honest, never a leak.
    fn unref_node(&mut self, backend: usize, node: NodeId) {
        let last = match self.open_refs.get_mut(&(backend, node)) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            _ => true,
        };
        if last {
            self.open_refs.remove(&(backend, node));
            self.locks.drop_node((backend, node));
            if let Some(b) = self.backends.get_mut(backend) {
                b.release(node);
            }
        }
    }

    /// Walk `comps` inside one backing from its root (the OPEN path and
    /// the mount-cross re-root both come here).
    fn walk_backend(&self, backend: usize, comps: &[&str]) -> Result<NodeId, u64> {
        self.walk_backend_checked(backend, comps, false)
    }

    fn walk_backend_checked(&self, backend: usize, comps: &[&str], scoped: bool) -> Result<NodeId, u64> {
        let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        let mut cur = b.root();
        for c in comps {
            Self::require_directory(b.as_ref(), cur, scoped)?;
            cur = b.lookup(cur, c).map_err(|e| e.status())?;
        }
        Ok(cur)
    }

    // The legacy RamFs lookup can follow a symlink from a directory
    // argument using the backing's root. Scoped views must never invoke
    // that traversal. A final symlink is still available for READLINK.
    fn require_directory(backend: &dyn FsBackend, node: NodeId, scoped: bool) -> Result<(), u64> {
        if scoped && !backend.stat_brief(node).is_some_and(|s| s.kind == Kind::Dir) {
            return Err(fs::FS_E_NOT_DIR);
        }
        Ok(())
    }

    fn directory_fid(&self, brand: u64, handle: u64) -> Result<&Fid, u64> {
        let fid = self.fid(brand, handle)?;
        let backend = self.backends.get(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        Self::require_directory(backend.as_ref(), fid.node, self.session(brand)?.namespace.is_some())?;
        Ok(fid)
    }

    // -- OPEN: the atomic fast path -------------------------------------

    /// `OPEN`: resolve the whole path inside one call (no TOCTOU window
    /// between steps — the client that needs step semantics walks).
    /// Returns `(handle, qid, size)`; the handle is born open.
    /// Requires `R_READ` (plan #7, 2026-11-15): existence and size are
    /// not free metadata — a zero-rights session learns neither the
    /// layout nor the file's facts. The gate answers before any walk.
    pub fn open(&mut self, brand: u64, path: &str) -> Result<(u64, u64, u64), u64> {
        match self.open_file(brand, path) {
            Err(plain) => self.open_state(brand, path, plain, |vfs, file| vfs.open_file(brand, file)),
            opened => opened,
        }
    }

    /// `name;state` (v14): a name that is not there as it stands (`plain` is
    /// that answer; FAT allows a `;`) may name an old state of the file
    /// `name`: its number, `-K` states back, `0` the present one, or a
    /// label. `open` opens the file itself, by the same rules and past the
    /// same checks as any other; the state is then read through a handle
    /// that can do nothing else ([`Self::fid`]). A session without the right
    /// gets the plain answer: to it the name means nothing.
    fn open_state(
        &mut self,
        brand: u64,
        path: &str,
        plain: u64,
        open: impl FnOnce(&mut Self, &str) -> Result<(u64, u64, u64), u64>,
    ) -> Result<(u64, u64, u64), u64> {
        let Some((file, state)) = path.rsplit_once(';').filter(|(_, state)| !state.contains('/')) else {
            return Err(plain);
        };
        if self.session(brand)?.rights & R_HISTORY == 0 {
            return Err(plain);
        }
        let (live, ..) = open(self, file)?;
        let opened = match self.fid(brand, live)?.may(R_HISTORY) {
            Ok(_) => self.view(brand, live, state, plain),
            Err(_) => Err(plain),
        };
        self.clunk(brand, live)?;
        opened
    }

    /// A handle of its own for one state of the file behind `live`.
    fn view(&mut self, brand: u64, live: u64, state: &str, plain: u64) -> Result<(u64, u64, u64), u64> {
        let fid = self.fid(brand, live)?.clone();
        let b = self.backends.get_mut(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        let node = b.view(fid.node, state).map_err(|e| match e {
            FsError::Unsupported => plain,
            e => e.status(),
        })?;
        let global = format!("{};{state}", fid.global());
        let local = format!("{};{state}", fid.local());
        let opened = b.stat_brief(node).ok_or(FS_E_NOT_FOUND).and_then(|st| {
            let qid = fs::pack_qid(st.kind.as_byte(), st.version).ok_or(FS_E_IO)?;
            let generation = self.generation_of(fid.backend, node)?;
            let handle = self.alloc_handle(brand, Fid::new(&global, &local, fid.backend, node, generation, R_READ))?;
            Ok((handle, qid, st.size))
        });
        if opened.is_err() {
            self.backends[fid.backend].release(node);
        }
        opened
    }

    fn open_file(&mut self, brand: u64, path: &str) -> Result<(u64, u64, u64), u64> {
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        // Dot components refuse at the boundary (normalize's lexical
        // filter is for trusted bind roots, not wire paths).
        if !path.starts_with('/') || !fs::valid_target(path) {
            return Err(FS_E_BAD_PATH);
        }
        let (backend, local, root, rest) = {
            let (b, rest) = self.namespace(brand)?.resolve(path).ok_or(FS_E_NOT_FOUND)?;
            (b.backend, join_rest(&b.root, &rest), b.root.clone(), rest)
        };
        if split_comps(path).contains(&FORK_DIR) {
            return Err(FS_E_NOT_FOUND);
        }
        let global = normalize(path);
        let rights = self.session(brand)?.reach(&self.guards, brand, &global, backend, &local).ok_or(FS_E_NOT_FOUND)?;
        let node = self.walk_visible(brand, backend, &root, &rest, self.session(brand)?.namespace.is_some())?;
        let st = self.backends.get(backend).and_then(|b| b.stat_brief(node)).ok_or(FS_E_NOT_FOUND)?;
        let qid = fs::pack_qid(st.kind.as_byte(), st.version).ok_or(FS_E_IO)?;
        let size = st.size;
        let generation = self.generation_of(backend, node)?;
        let h = self.alloc_handle(
            brand,
            Fid::new(&global, &local, backend, node, generation, rights),
        )?;
        Ok((h, qid, size))
    }

    // -- WALK: one component, mounts and all ----------------------------

    /// `WALK`: one component down from a handle. Returns
    /// `(new_handle, qid)` — the source handle stays valid (9P's
    /// newfid discipline, server-allocated). The step crosses a mount
    /// when the winning binding for the candidate differs from the
    /// binding governing the source.
    pub fn walk(&mut self, brand: u64, handle: u64, name: &str) -> Result<(u64, u64), u64> {
        match self.walk_file(brand, handle, name) {
            Err(plain) => {
                let base = |vfs: &mut Self, file: &str| vfs.walk_file(brand, handle, file).map(|(h, qid)| (h, qid, 0));
                self.open_state(brand, name, plain, base).map(|(h, qid, _)| (h, qid))
            }
            walked => walked,
        }
    }

    fn walk_file(&mut self, brand: u64, handle: u64, name: &str) -> Result<(u64, u64), u64> {
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        if !fs::valid_component(name) {
            return Err(FS_E_BAD_PATH);
        }
        if name == FORK_DIR {
            return Err(FS_E_NOT_FOUND);
        }
        let (global, local, backend, node) = {
            let fid = self.directory_fid(brand, handle)?;
            (String::from(fid.global()), String::from(fid.local()), fid.backend, fid.node)
        };
        let candidate = join_path(&global, name);
        // The namespace decides the step.
        let ns = self.namespace(brand)?;
        let (b_new, rest) = ns.resolve(&candidate).ok_or(FS_E_NOT_FOUND)?;
        let same = ns
            .resolve(&global)
            .map(|(b_old, _)| b_old.prefix == b_new.prefix)
            .unwrap_or(false);
        let step = if same { (backend, join_path(&local, name)) } else { (b_new.backend, join_rest(&b_new.root, &rest)) };
        let rights = self.session(brand)?.reach(&self.guards, brand, &candidate, step.0, &step.1).ok_or(FS_E_NOT_FOUND)?;
        let (backend, node, local) = if same {
            // A plain step inside the current backing.
            let child = match self.backends.get(backend) {
                Some(b) => b.lookup(node, name).map_err(|e| e.status())?,
                None => return Err(FS_E_NOT_FOUND),
            };
            if self.hidden(brand, backend, node, name, child) {
                return Err(FS_E_NOT_FOUND);
            }
            (backend, child, step.1)
        } else {
            // Crossing a mount: the winning binding re-roots the handle
            // into its backing ("instead" — the mount shadows any
            // same-named real child of the parent).
            let node = self.walk_visible(brand, b_new.backend, &b_new.root, &rest, self.session(brand)?.namespace.is_some())?;
            (step.0, node, step.1)
        };
        let st = self
            .backends
            .get(backend)
            .and_then(|b| b.stat_brief(node))
            .ok_or(FS_E_NOT_FOUND)?;
        let qid = fs::pack_qid(st.kind.as_byte(), st.version).ok_or(FS_E_IO)?;
        let generation = self.generation_of(backend, node)?;
        let h = self.alloc_handle(brand, Fid::new(&candidate, &local, backend, node, generation, rights))?;
        Ok((h, qid))
    }

    // -- STAT -----------------------------------------------------------

    /// `STAT`: the full identity — the 32-byte content ident included,
    /// which the registers cannot carry (WALK navigates, STAT
    /// identifies). The name is the walked display name. Requires
    /// `R_READ` (plan #7): the ident and size are the file's facts,
    /// the same read-plane authority OPEN gates.
    pub fn stat(&self, brand: u64, handle: u64) -> Result<Entry, u64> {
        let fid = self.any_fid(brand, handle)?;
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        let st = self.client_stat(fid.backend, fid.node).ok_or(FS_E_NOT_FOUND)?;
        Ok(Entry { name: display_name(fid.global()), stat: st })
    }

    // -- READDIR ----------------------------------------------------------

    /// `READDIR`: one page of entries from `cookie` on (the whole
    /// merged listing is the backend's sorted children plus the mounts
    /// one component below — a mount replaces a same-named child, so
    /// the listing matches what a walk into the name hands out).
    /// Returns `(page, next_cookie)` — [`FS_READDIR_END`] when the page
    /// emptied the listing.
    ///
    /// The cookie discipline (plan #5, 2026-11-15): the cookie names
    /// the last entry served — its name's key, an identity — not an
    /// offset. A listing that shrank between calls no longer reads as
    /// "end": a surviving anchor is found by key and the page resumes
    /// right after it; a vanished anchor restarts from the head of the
    /// listing (duplicates possible, progress guaranteed — the offset
    /// cookie lost the tail outright, the honest client re-walks on
    /// a dir version change either way).
    pub fn readdir(
        &self,
        brand: u64,
        handle: u64,
        cookie: u64,
        max: usize,
    ) -> Result<(Vec<Entry>, u64), u64> {
        let fid = self.directory_fid(brand, handle)?;
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        let backend = self.backends.get(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        // The listing cache (2026-12-09): a paged READDIR rebuilt the
        // whole merged listing for every page — O(n²) over a big
        // directory. A resumed page (cookie ≠ 0) reuses the listing the
        // first page built while the directory's version and the
        // namespace's binding set are unchanged; the first page always
        // rebuilds.
        let version = backend.stat_brief(fid.node).map_or(u64::MAX, |s| s.version);
        let key = ListingKey {
            brand,
            handle,
            backend: fid.backend,
            node: fid.node,
            generation: fid.generation,
            version,
            epoch: self.namespace(brand)?.epoch(),
        };
        let mut cache = self.listing.borrow_mut();
        let hit = cookie != 0 && cookie != FS_READDIR_END && cache.as_ref().is_some_and(|(k, _)| *k == key);
        if !hit {
            let entries = self.build_listing(brand, fid)?;
            *cache = Some((key, entries));
        }
        let entries = &cache.as_ref().expect("filled above").1;
        // Cookie = идентичность последней выданной записи (план №5):
        // поиск якоря по ключу, страница — сразу после него.
        let start = if cookie == 0 || cookie == FS_READDIR_END {
            0
        } else {
            match entries.iter().position(|e| readdir_cookie(&e.name) == cookie) {
                Some(i) => i + 1,
                // Якорь исчез (листинг поредел) — с начала: возможны
                // дубликаты, но не потерянный хвост.
                None => 0,
            }
        };
        let end = start.saturating_add(max).min(entries.len());
        let next = if end >= entries.len() {
            FS_READDIR_END
        } else if end == 0 {
            0 // пустой ask (max == 0): клиент начинает заново
        } else {
            readdir_cookie(&entries[end - 1].name)
        };
        let page = entries[start.min(end)..end].to_vec();
        Ok((page, next))
    }

    /// The whole merged listing of a directory: the backing's sorted
    /// children (the fork home hidden) plus the mounts one component
    /// below (a mount replaces a same-named child).
    fn build_listing(&self, brand: u64, fid: &Fid) -> Result<Vec<Entry>, u64> {
        let backend = self.backends.get(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        // Labels: an emulated-fork directory without a fork home holds
        // no labeled entry — one lookup for the common case.
        let may_hide = backend.native_forks() || backend.lookup(fid.node, FORK_DIR).is_ok();
        let session = self.session(brand)?;
        let sifted = session.scope.is_some() || self.guards.fixed(fid.backend, fid.local());
        let seen = |name: &str, backend: usize, local: &str| {
            session.reach(&self.guards, brand, &join_path(fid.global(), name), backend, local).is_some()
        };
        let mut entries: Vec<Entry> = backend
            .readdir(fid.node)
            .map_err(|e| e.status())?
            .into_iter()
            .filter(|(name, _)| fid.global() != "/" || !name.contains(':'))
            .filter(|(name, _)| name != FORK_DIR)
            .filter(|(name, _)| !sifted || seen(name, fid.backend, &join_path(fid.local(), name)))
            .filter(|(name, _)| {
                !may_hide
                    || backend
                        .lookup(fid.node, name)
                        .map_or(true, |node| !self.hidden(brand, fid.backend, fid.node, name, node))
            })
            // The backings count a subdirectory's entries themselves,
            // the fork home left out (2026-12-09): the per-subdir
            // lookup + stat + `.forks` lookup here re-scanned the parent
            // and each child.
            .map(|(name, stat)| Entry { name, stat })
            .collect();
        // The mounts one component below (deepest bindings first — a
        // shallower binding replaces a deeper one's entry for the same
        // first component, which is exactly what resolve would pick).
        for b in self.namespace(brand)?.bindings() {
            if let Some(name) = component_below(&b.prefix, fid.global()) {
                let root = normalize(&b.root);
                if sifted && !seen(&name, b.backend, &root) {
                    continue;
                }
                let comps = split_comps(&root);
                let target = self
                    .walk_backend_checked(b.backend, &comps, self.session(brand)?.namespace.is_some())
                    .ok()
                    .and_then(|node| self.backends.get(b.backend).and_then(|be| be.stat(node)));
                if let Some(stat) = target {
                    let index = entries.partition_point(|entry| entry.name < name);
                    if let Some(slot) = entries.get_mut(index).filter(|entry| entry.name == name) {
                        if b.prefix == join_path(fid.global(), &name) {
                            slot.stat = stat;
                        }
                    } else {
                        entries.insert(index, Entry { name, stat });
                    }
                }
            }
        }
        Ok(entries)
    }

    /// The name of what an open file holds, for those who keep its bytes.
    pub(crate) fn cache_key(&mut self, brand: u64, handle: u64) -> Result<FileCacheKey, u64> {
        self.content(brand, handle).map(|(name, _)| name)
    }

    /// `CONTENT`: that name and the file's size, for whoever may read it.
    pub(crate) fn content(&mut self, brand: u64, handle: u64) -> Result<(u64, u64), u64> {
        let fid = self.fid(brand, handle)?.may(R_READ)?;
        let (backend, node) = (fid.backend, fid.node);
        let stat = self.stat(brand, handle)?.stat;
        if stat.kind != Kind::File {
            return Err(fs::FS_E_NOT_FILE);
        }
        let name = self.backends[backend].content(node).ok_or(fs::FS_E_UNSUPPORTED)?;
        Ok((name, stat.size))
    }

    // -- READ / WRITE ---------------------------------------------------

    /// A data request's target, for the worker that moves its bytes
    /// (`crate::lanes`): the same gates as [`Self::read`] and
    /// [`Self::write`] (the era's read-only word, the handle, the
    /// rights), answered as (backend, node, generation).
    pub(crate) fn data_target(&self, brand: u64, handle: u64, write: bool) -> Result<(usize, NodeId, u64), u64> {
        if write && self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        let fid = if write { self.fid(brand, handle)? } else { self.any_fid(brand, handle)? };
        let need = if write { R_WRITE } else { R_READ };
        if self.session(brand)?.rights & need == 0 {
            return Err(FS_E_PERM);
        }
        fid.may(need)?;
        Ok((fid.backend, fid.node, fid.generation))
    }

    /// Holds a node open while a worker moves its bytes: a CLOSE (or a
    /// remove) in the meantime does not release it under the job, and
    /// an eject answers BUSY.
    pub(crate) fn pin(&mut self, backend: usize, node: NodeId) {
        *self.open_refs.entry((backend, node)).or_insert(0) += 1;
    }

    /// The pin's end (the job's reply is out).
    pub(crate) fn unpin(&mut self, backend: usize, node: NodeId) {
        self.unref_node(backend, node);
    }

    /// A worker's write landed: the event [`Self::write`] records.
    pub(crate) fn note_write(&mut self, backend: usize, node: NodeId, generation: u64) {
        self.record_event(backend, node, generation, FS_EVT_WRITE, "");
    }


    /// The zero-copy window facts of the file a handle names, when its
    /// backing serves the file's bytes directly out of a frame it
    /// holds (the module backing) — READ's mode-1 shape and
    /// `READ_WINDOW`'s mint plane ask here. `Ok(None)`: the copy plane
    /// (a copy backing's answer, every directory's). The rights check
    /// is READ's: a window is a read.
    pub fn window(&self, brand: u64, handle: u64) -> Result<Option<WindowFacts>, u64> {
        let fid = self.any_fid(brand, handle)?;
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        fid.may(R_READ)?;
        Ok(self
            .backends
            .get(fid.backend)
            .ok_or(FS_E_NOT_FOUND)?
            .window(fid.node))
    }

    /// `READ` (and the frame-filling half of `READ_WINDOW`): `out` is
    /// the caller's buffer — the entry loop's frame window.
    pub fn read(&self, brand: u64, handle: u64, offset: u64, out: &mut [u8]) -> Result<u32, u64> {
        let fid = self.any_fid(brand, handle)?;
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        fid.may(R_READ)?;
        self.backends
            .get(fid.backend)
            .ok_or(FS_E_NOT_FOUND)?
            .read(fid.node, offset, out)
            .map_err(|e| e.status())
    }

    /// `WRITE`: bumps the node's version and mtime. The write half of
    /// the future `READ_WINDOW` coherence story: the window shares the
    /// backing's pages, so a mediated write is what a mapped client
    /// sees.
    pub fn write(
        &mut self,
        brand: u64,
        handle: u64,
        offset: u64,
        data: &[u8],
        now_ms: u64,
    ) -> Result<u32, u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        let (backend, node, generation) = {
            let fid = self.fid(brand, handle)?;
            if self.session(brand)?.rights & R_WRITE == 0 {
                return Err(FS_E_PERM);
            }
            fid.may(R_WRITE)?;
            (fid.backend, fid.node, fid.generation)
        };
        let written = self
            .backends
            .get_mut(backend)
            .ok_or(FS_E_NOT_FOUND)?
            .write(node, offset, data, now_ms)
            .map_err(|e| e.status())?;
        // The event plane rides AFTER the write: a failed write is no
        // event, watchers see only what happened.
        self.record_event(backend, node, generation, FS_EVT_WRITE, "");
        Ok(written)
    }

    /// `APPEND` (v10): the server-side anchor — WRITE at the file's
    /// CURRENT end, resolved under the front's own serialization (no
    /// lane: RAM, boot files). The media data plane resolves its own
    /// anchor on the worker ([`crate::lanes::Work::Append`]) — one
    /// lane runs its jobs in order, two sessions appending one log
    /// interleave instead of racing cached sizes. Returns (written,
    /// new_end).
    pub fn append(
        &mut self,
        brand: u64,
        handle: u64,
        data: &[u8],
        now_ms: u64,
    ) -> Result<(u32, u64), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        let (backend, node, generation) = {
            let fid = self.fid(brand, handle)?;
            if self.session(brand)?.rights & R_WRITE == 0 {
                return Err(FS_E_PERM);
            }
            fid.may(R_WRITE)?;
            (fid.backend, fid.node, fid.generation)
        };
        let backend_ref = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        let end = backend_ref
            .stat_brief(node)
            .map(|st| st.size)
            .ok_or(FS_E_NOT_FOUND)?;
        let written = self
            .backends
            .get_mut(backend)
            .ok_or(FS_E_NOT_FOUND)?
            .write(node, end, data, now_ms)
            .map_err(|e| e.status())?;
        self.record_event(backend, node, generation, FS_EVT_WRITE, "");
        Ok((written, end + u64::from(written)))
    }

    /// `SEARCH` (v10): the backing's term index, rooted at the search
    /// root handle's subtree; rows are relative to it (`a/b/c`) — the
    /// caller stitches its own namespace back. The index is volume-wide
    /// and knows no sessions, so every hit passes the rules of a walk
    /// from the root ([`Self::search_visible`]) BEFORE it counts against
    /// `limit`. Returns (rows, flags); the flags are the protocol's own
    /// degradation words (bit 0: the index's term budget is spent).
    pub fn search(
        &self,
        brand: u64,
        dir_handle: u64,
        query: &str,
        names_only: bool,
        limit: usize,
    ) -> Result<(Vec<crate::backend::SearchHit>, u64), u64> {
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        let fid = self.directory_fid(brand, dir_handle)?;
        if self.session(brand)?.rights_at(&self.guards, brand, fid.backend, fid.local()) & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        let backend = self.backends.get(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        let root = fid.local().trim_end_matches('/');
        let page = fs::FS_SEARCH_LIMIT_MAX as usize;
        let mut rows = Vec::new();
        let mut cursor = 0;
        loop {
            let (hits, flags) = backend
                .search(query, names_only, root, &mut cursor, page)
                .map_err(|e| e.status())?;
            let last = hits.len() < page;
            for hit in hits {
                if rows.len() == limit {
                    return Ok((rows, flags));
                }
                let Some(rel) = hit.path.strip_prefix(root).and_then(|rest| rest.strip_prefix('/')) else {
                    continue;
                };
                if self.search_visible(brand, fid, rel)? {
                    rows.push(crate::backend::SearchHit { path: String::from(rel), ..hit });
                }
            }
            if last {
                return Ok((rows, flags));
            }
        }
    }

    /// Whether the session could walk from the search root to `rel`: no
    /// step is the fork home or an entry labeled for others, and none
    /// is covered by a mount (the name leads to another tree there).
    fn search_visible(&self, brand: u64, fid: &Fid, rel: &str) -> Result<bool, u64> {
        let backend = self.backends.get(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        let bindings = self.namespace(brand)?.bindings();
        let mut dir = fid.node;
        let mut global = String::from(fid.global());
        let mut local = String::from(fid.local());
        for name in split_comps(rel) {
            local = join_path(&local, name);
            if self.guards.limit(brand, fid.backend, &local) == 0 {
                return Ok(false);
            }
            if name == FORK_DIR || (global == "/" && name.contains(':')) {
                return Ok(false);
            }
            global = join_path(&global, name);
            if bindings.iter().any(|b| b.prefix == global) {
                return Ok(false);
            }
            let Ok(node) = backend.lookup(dir, name) else { return Ok(false) };
            if self.hidden(brand, fid.backend, dir, name, node) {
                return Ok(false);
            }
            dir = node;
        }
        Ok(true)
    }

    // -- CREATE / REMOVE / CLOSE ----------------------------------------

    /// The CREATE plane's shared birth path: the read-only gate, the
    /// name checks, the rights, the mount-point guard, the birth, the
    /// born-open handle. `target` rides only for the v3 symlink (the
    /// dispatcher's kind-2 route — its frame carried
    /// `name NUL target NUL`).
    fn create_node(
        &mut self,
        brand: u64,
        dir_handle: u64,
        name: &str,
        kind: Kind,
        target: Option<&str>,
        now_ms: u64,
    ) -> Result<(u64, u64), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        if !fs::valid_component(name) || name == FORK_DIR {
            return Err(FS_E_BAD_PATH);
        }
        if target.is_some_and(|t| !fs::valid_symlink_body(t)) {
            return Err(FS_E_BAD_PATH);
        }
        let (backend, dir_node, dir_generation, global, local, user, dir_local, rights) = {
            let session = self.session(brand)?;
            if session.rights & R_CREATE == 0 {
                return Err(FS_E_PERM);
            }
            let fid = self.directory_fid(brand, dir_handle)?;
            let rights = session.rights_at(&self.guards, brand, fid.backend, fid.local());
            if rights & R_CREATE == 0 {
                return Err(FS_E_PERM);
            }
            (
                fid.backend,
                fid.node,
                fid.generation,
                join_path(fid.global(), name),
                join_path(fid.local(), name),
                session.user.clone(),
                String::from(fid.local()),
                rights,
            )
        };
        if self.guards.fixed(backend, &local) {
            return Err(FS_E_PERM);
        }
        // A hidden entry of the same name is no business of this
        // session's: it cannot be replaced or probed past "exists".
        self.check_name(brand, backend, dir_node, name, fs::FS_E_EXISTS)?;
        let inherited = self.label_at(backend, &dir_local, dir_node);
        if (self.namespace(brand)?.bindings().iter().any(|b| b.prefix == global))
            || (global[1..].contains(':') && !global[1..].contains('/'))
        {
            return Err(FS_E_BAD_PATH);
        }
        let backend_ref = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
        let node = match target {
            Some(target) => backend_ref
                .create_symlink(dir_node, name, target, &user, now_ms)
                .map_err(|e| e.status())?,
            None => backend_ref
                .create(dir_node, name, kind, &user, now_ms)
                .map_err(|e| e.status())?,
        };
        // The label rides into the new entry before anyone else can
        // see it (the directory's namespace owns its children).
        if let Some(label) = inherited {
            let b = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
            let set = if b.native_forks() {
                b.xattr_set(node, LABEL_FORK, &label, 0, now_ms).map_err(|e| e.status())
            } else {
                self.fork_set(backend, &local, LABEL_FORK, &label, 0, now_ms)
            };
            if let Err(status) = set {
                // Never leave an unlabeled child in a labeled directory.
                let _ = self.backends[backend].remove(dir_node, name, now_ms);
                return Err(status);
            }
        }
        // The event plane rides AFTER the birth (the dir subscription's
        // CREATE, the name rides the record; a failed create is no
        // event).
        self.record_event(backend, dir_node, dir_generation, FS_EVT_CREATE, name);
        let st = self
            .backends
            .get(backend)
            .and_then(|b| b.stat_brief(node))
            .ok_or(FS_E_NOT_FOUND)?;
        let qid = fs::pack_qid(st.kind.as_byte(), st.version).ok_or(FS_E_IO)?;
        let generation = self.generation_of(backend, node)?;
        let h = self.alloc_handle(brand, Fid::new(&global, &local, backend, node, generation, rights))?;
        Ok((h, qid))
    }

    /// `CREATE`: make a node under the dir-handle; the new handle is
    /// born open for write (9P TCreate semantics). The namespace
    /// outranks the backing: a name a binding sits on is not creatable
    /// (the node would be invisible behind the mount).
    pub fn create(
        &mut self,
        brand: u64,
        dir_handle: u64,
        name: &str,
        kind: u64,
        now_ms: u64,
    ) -> Result<(u64, u64), u64> {
        let kind = Kind::from_byte(kind).ok_or(FS_E_BAD_PATH)?;
        self.create_node(brand, dir_handle, name, kind, None, now_ms)
    }

    /// The v3 symlink birth (CREATE's kind 2, the dispatcher decoding
    /// the frame's `name NUL target NUL`): the target is one component
    /// relative to the link's parent, the link node is born open (READ
    /// on it is readlink), and the handle counts its open reference
    /// like every Fid.
    pub fn create_symlink(
        &mut self,
        brand: u64,
        dir_handle: u64,
        name: &str,
        target: &str,
        now_ms: u64,
    ) -> Result<(u64, u64), u64> {
        self.create_node(brand, dir_handle, name, Kind::Symlink, Some(target), now_ms)
    }

    /// `REMOVE`: unlink the handle's node (the handle clunks with it —
    /// nvfs semantics). The namespace outranks the backing: what a
    /// binding sits on or nests under refuses (the mounts would dangle;
    /// unbind is Init's call, not a file op). The unlink itself is the
    /// v3 POSIX discipline: the dentry detaches now, the handle's own
    /// open reference drops with the clunk, and the node's payload
    /// survives until the LAST reference closes — the slot is reclaimed
    /// there (the backend's `release`), never at the unlink.
    pub fn remove(&mut self, brand: u64, handle: u64, now_ms: u64) -> Result<(), u64> {
        self.remove_entry(brand, handle, now_ms)?;
        self.clunk(brand, handle)
    }

    /// Detach the entry. A grouped REMOVE closes its handle after commit.
    pub(crate) fn remove_entry(&mut self, brand: u64, handle: u64, now_ms: u64) -> Result<(), u64> {
        self.detach(brand, handle, false, now_ms)
    }

    /// `REMOVE_TREE` (v14): a directory with everything in it, all at once;
    /// REMOVE's rights and rules. What the session could not have removed
    /// one by one keeps the whole tree: an entry under a label it does not
    /// hold.
    pub fn remove_tree(&mut self, brand: u64, handle: u64, now_ms: u64) -> Result<(), u64> {
        self.detach(brand, handle, true, now_ms)?;
        self.clunk(brand, handle)
    }

    /// Whether everything below `top` is the session's to see.
    fn owns_all(&self, brand: u64, backend: usize, top: u64) -> Result<bool, u64> {
        if self.session(brand)?.labels.iter().any(|h| h == fs::FS_LABEL_ALL) {
            return Ok(true);
        }
        let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        let labels = b.forks_under(top, LABEL_FORK).map_err(|e| e.status())?;
        Ok(labels.iter().all(|label| self.holds(brand, label)))
    }

    /// The entry a handle was opened by, as (parent, name): the name must
    /// still lead to that very node. Somebody may have put another file
    /// there since (a save by rename), and that one is not the handle's.
    fn entry_of(&self, backend: usize, local: &str, node: NodeId, scoped: bool) -> Result<(NodeId, String), u64> {
        let (parent_local, name) = split_parent(local).ok_or(FS_E_BAD_PATH)?;
        let parent = self.walk_backend_checked(backend, &split_comps(&parent_local), scoped)?;
        let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        Self::require_directory(b.as_ref(), parent, scoped)?;
        match b.lookup(parent, &name) {
            Ok(found) if found == node => Ok((parent, name)),
            Ok(_) => Err(FS_E_NOT_FOUND),
            Err(e) => Err(e.status()),
        }
    }

    fn detach(&mut self, brand: u64, handle: u64, tree: bool, now_ms: u64) -> Result<(), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        let (backend, node, global, local) = {
            let session = self.session(brand)?;
            if session.rights & R_REMOVE == 0 {
                return Err(FS_E_PERM);
            }
            let fid = self.fid(brand, handle)?;
            (fid.backend, fid.node, String::from(fid.global()), String::from(fid.local()))
        };
        let under = format!("{}/", global);
        for b in self.namespace(brand)?.bindings() {
            if b.prefix == global || b.prefix.starts_with(&under) {
                return Err(FS_E_BAD_PATH);
            }
        }
        if self.guards.fixed(backend, &local) {
            return Err(FS_E_PERM);
        }
        // The parent by local path (nvfs re-walked from the root too). It
        // loses the entry: a scoped session's own place stays.
        let (parent_local, _) = split_parent(&local).ok_or(FS_E_BAD_PATH)?;
        if self.session(brand)?.rights_at(&self.guards, brand, backend, &parent_local) & R_REMOVE == 0 {
            return Err(FS_E_PERM);
        }
        let scoped = self.session(brand)?.namespace.is_some();
        let (parent, name) = self.entry_of(backend, &local, node, scoped)?;
        let parent_generation = self.generation_of(backend, parent)?;
        let mut inside = Vec::new();
        if tree {
            Self::require_directory(self.backends[backend].as_ref(), node, true)?;
            if !self.owns_all(brand, backend, node as u64)? {
                return Err(fs::FS_E_DIR_NOT_EMPTY);
            }
            let b = &self.backends[backend];
            let watched = self.watches.values().filter(|w| w.backend == backend && w.node != node);
            inside.extend(watched.map(|w| w.node).filter(|&n| b.is_under(n, node)));
        }
        let emulated = self.moves_forks(backend) && !tree;
        if emulated {
            // A directory that holds nothing but its entries' fork
            // home is empty to every client: the home goes first.
            let only_forks = self.backends[backend]
                .readdir(node)
                .is_ok_and(|e| !e.is_empty() && e.iter().all(|(n, _)| n == FORK_DIR));
            if only_forks {
                self.drop_fork_tree(backend, node, now_ms);
            }
        }
        let b = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
        match tree {
            true => b.remove_tree(parent, &name, now_ms),
            false => b.remove(parent, &name, now_ms),
        }
        .map_err(|e| e.status())?;
        for node in inside {
            self.record_event(backend, node, 0, FS_EVT_GONE, "");
        }
        if emulated {
            self.drop_entry_forks(backend, parent, &name, now_ms);
        }
        // The event plane rides AFTER the detach: the parent's
        // subscription earns REMOVE (the name rides), and every
        // subscription on the removed node itself earns GONE — once,
        // whatever generation it captured (the slot is being
        // unlinked: a corpse is a corpse at any generation; the
        // payload's survival under open references is the unlink
        // discipline, not the watcher's concern).
        self.record_event(backend, parent, parent_generation, FS_EVT_REMOVE, &name);
        // A hard link that outlives the name keeps the node alive: its
        // watchers hear nothing more.
        if !self.backends[backend].linked(node) {
            self.record_event(backend, node, 0, FS_EVT_GONE, "");
        }
        Ok(())
    }

    /// `LINK`: the file `src` gets a second name `name` in directory
    /// `dir` (both handles of the session, one backing).
    pub fn link(&mut self, brand: u64, src: u64, dir: u64, name: &str, now_ms: u64) -> Result<(), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        if !fs::valid_component(name) || name == FORK_DIR {
            return Err(FS_E_BAD_PATH);
        }
        if self.session(brand)?.rights & R_CREATE == 0 {
            return Err(FS_E_PERM);
        }
        let (d_backend, d_node, d_generation, rights) = {
            let f = self.directory_fid(brand, dir)?;
            if self.guards.fixed(f.backend, &join_path(f.local(), name)) {
                return Err(FS_E_PERM);
            }
            (f.backend, f.node, f.generation, self.session(brand)?.rights_at(&self.guards, brand, f.backend, f.local()))
        };
        if rights & R_CREATE == 0 {
            return Err(FS_E_PERM);
        }
        // The new name must not give the file more than the old one did.
        let (backend, node) = {
            let f = self.fid(brand, src)?.may(rights)?;
            (f.backend, f.node)
        };
        if backend != d_backend {
            // v9 (2026-12-12): the cross-volume refusal has its own
            // word — POSIX EXDEV, distinct from a backing that never
            // spoke links at all (E_UNSUPPORTED).
            return Err(fs::FS_E_XDEV);
        }
        if self.backends[backend].stat_brief(node).is_some_and(|s| s.kind == Kind::Dir) {
            return Err(fs::FS_E_NOT_FILE);
        }
        self.check_name(brand, backend, d_node, name, fs::FS_E_EXISTS)?;
        self.backends[backend].link(d_node, name, node, now_ms).map_err(|e| e.status())?;
        self.record_event(backend, d_node, d_generation, FS_EVT_CREATE, name);
        Ok(())
    }

    /// `CLOSE`: retire the handle — its open reference drops with it,
    /// the last one releases the node (the backing keeps an attached
    /// node either way: closing is a session fact, not a tree fact).
    /// A watch handle retires its subscription instead (the shared
    /// counter's guarantee: the number is one or the other, never
    /// both — watches answer first, fids never miss).
    pub fn close(&mut self, brand: u64, handle: u64) -> Result<(), u64> {
        if self.watches.remove(&(brand, handle)).is_some() {
            return Ok(());
        }
        self.clunk(brand, handle)
    }

    // -- v3: the POSIX primitives row (docs/fs-abi-v2.md §11) -----------

    /// `OPENAT`: open a relative path from a dir-handle — OPEN's reply
    /// shape, WALK's step semantics. Requires `R_READ` like OPEN
    /// (plan #7, 2026-11-15 — the OPEN-shaped leak closed on both
    /// faces). Each component re-resolves the namespace, so the walk
    /// crosses mount bindings exactly like a
    /// WALK sequence would; intermediate symlinks resolve (the
    /// backing's dir-argument rule), the final component hands out the
    /// node it names (a link handle is legal — readlink lives on READ).
    /// The path refuses leading `/` and any `.`/`..` component: the
    /// walk boundary's rule, the server refuses, it does not lexically
    /// normalize.
    pub fn openat(&mut self, brand: u64, dir_handle: u64, path: &str) -> Result<(u64, u64, u64), u64> {
        match self.openat_file(brand, dir_handle, path) {
            Err(plain) => self.open_state(brand, path, plain, |vfs, file| vfs.openat_file(brand, dir_handle, file)),
            opened => opened,
        }
    }

    fn openat_file(&mut self, brand: u64, dir_handle: u64, path: &str) -> Result<(u64, u64, u64), u64> {
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        if path.starts_with('/') {
            return Err(FS_E_BAD_PATH);
        }
        let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        if comps.is_empty() || comps.iter().any(|&c| !fs::valid_component(c)) {
            return Err(FS_E_BAD_PATH);
        }
        if comps.contains(&FORK_DIR) {
            return Err(FS_E_NOT_FOUND);
        }
        let (mut global, mut local, mut backend, mut node) = {
            let fid = self.directory_fid(brand, dir_handle)?;
            (String::from(fid.global()), String::from(fid.local()), fid.backend, fid.node)
        };
        let scoped = self.session(brand)?.namespace.is_some();
        let mut rights = 0;
        for c in comps {
            let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
            Self::require_directory(b.as_ref(), node, scoped)?;
            let candidate = join_path(&global, c);
            // The namespace decides the step (WALK's rule, per step).
            let ns = self.namespace(brand)?;
            let (b_new, rest) = ns.resolve(&candidate).ok_or(FS_E_NOT_FOUND)?;
            let same = ns
                .resolve(&global)
                .map(|(b_old, _)| b_old.prefix == b_new.prefix)
                .unwrap_or(false);
            let step = if same { (backend, join_path(&local, c)) } else { (b_new.backend, join_rest(&b_new.root, &rest)) };
            rights = self.session(brand)?.reach(&self.guards, brand, &candidate, step.0, &step.1).ok_or(FS_E_NOT_FOUND)?;
            if same {
                let child = b.lookup(node, c).map_err(|e| e.status())?;
                if self.hidden(brand, backend, node, c, child) {
                    return Err(FS_E_NOT_FOUND);
                }
                node = child;
            } else {
                // Crossing a mount: the winning binding re-roots the
                // step into its backing ("instead" — WALK's shape).
                node = self.walk_visible(brand, b_new.backend, &b_new.root, &rest, scoped)?;
            }
            (backend, local) = step;
            global = candidate;
        }
        let st = self
            .backends
            .get(backend)
            .and_then(|b| b.stat_brief(node))
            .ok_or(FS_E_NOT_FOUND)?;
        let qid = fs::pack_qid(st.kind.as_byte(), st.version).ok_or(FS_E_IO)?;
        let size = st.size;
        let generation = self.generation_of(backend, node)?;
        let h = self.alloc_handle(brand, Fid::new(&global, &local, backend, node, generation, rights))?;
        Ok((h, qid, size))
    }

    /// `RENAME`: move `old_name` from the old parent handle to
    /// `new_name` under the new parent handle (same-directory moves
    /// included). POSIX semantics: the target may be replaced (a
    /// non-empty target dir refuses `FS_E_DIR_NOT_EMPTY`), open
    /// handles keep their payload through the move, and a move into
    /// the moved subtree (a cycle) refuses `FS_E_BAD_PATH` — the core
    /// checks it by path, the backend re-checks by tree edges.
    /// Cross-backend renames refuse `FS_E_UNSUPPORTED` (the namespace
    /// outranks the backing, the CREATE/REMOVE mount-guard rule), and
    /// so does any name a binding sits on or nests under — source or
    /// target. Rights: `R_REMOVE` on the source parent, `R_CREATE` on
    /// the target parent.
    pub fn rename(
        &mut self,
        brand: u64,
        old_dir_handle: u64,
        new_dir_handle: u64,
        old_name: &str,
        new_name: &str,
        now_ms: u64,
    ) -> Result<(), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        if !fs::valid_component(old_name) || !fs::valid_component(new_name) || old_name == FORK_DIR || new_name == FORK_DIR
        {
            return Err(FS_E_BAD_PATH);
        }
        let (
            old_backend,
            old_node,
            old_generation,
            old_global,
            old_fid_local,
            old_fid_global,
            new_backend,
            new_node,
            new_generation,
            new_global,
            new_fid_local,
            new_fid_global,
        ) = {
            let session = self.session(brand)?;
            if session.rights & R_REMOVE == 0 || session.rights & R_CREATE == 0 {
                return Err(FS_E_PERM);
            }
            let of = self.directory_fid(brand, old_dir_handle)?;
            let nf = self.directory_fid(brand, new_dir_handle)?;
            if session.rights_at(&self.guards, brand, of.backend, of.local()) & R_REMOVE == 0
                || session.rights_at(&self.guards, brand, nf.backend, nf.local()) & R_CREATE == 0
            {
                return Err(FS_E_PERM);
            }
            (
                of.backend,
                of.node,
                of.generation,
                String::from(of.global()),
                String::from(of.local()),
                String::from(of.global()),
                nf.backend,
                nf.node,
                nf.generation,
                String::from(nf.global()),
                String::from(nf.local()),
                String::from(nf.global()),
            )
        };
        if old_backend != new_backend {
            return Err(FS_E_UNSUPPORTED);
        }
        if self.guards.fixed(old_backend, &join_path(&old_fid_local, old_name))
            || self.guards.fixed(new_backend, &join_path(&new_fid_local, new_name))
        {
            return Err(FS_E_PERM);
        }
        // Labels: a hidden source does not exist; a hidden target
        // cannot be replaced (it would vanish under a foreign name).
        self.check_name(brand, old_backend, old_node, old_name, FS_E_NOT_FOUND)?;
        self.check_name(brand, new_backend, new_node, new_name, fs::FS_E_EXISTS)?;
        let source = join_path(&old_global, old_name);
        let target = join_path(&new_global, new_name);
        // The namespace outranks the backing: a binding on either name
        // (or nested under it) would dangle or be shadowed by the move.
        let source_under = format!("{}/", source);
        let target_under = format!("{}/", target);
        if new_global == "/" && new_name.contains(':') {
            return Err(FS_E_BAD_PATH);
        }
        for b in self.namespace(brand)?.bindings() {
            if b.prefix == source
                || b.prefix.starts_with(&source_under)
                || b.prefix == target
                || b.prefix.starts_with(&target_under)
            {
                return Err(FS_E_BAD_PATH);
            }
        }
        // The cycle guard: the target strictly under the source would
        // move the subtree into itself. (The exact same path is the
        // POSIX no-op the backend answers cheaply — not a cycle.)
        if target.starts_with(&source_under) {
            return Err(FS_E_BAD_PATH);
        }
        // The node the rename will detach, learned before the move:
        // the core releases it when unreferenced (referenced Fids keep
        // the payload alive — the same unlink discipline as REMOVE).
        let overwritten = self
            .backends
            .get(new_backend)
            .ok_or(FS_E_NOT_FOUND)?
            .lookup(new_node, new_name)
            .ok();
        self.backends
            .get_mut(old_backend)
            .ok_or(FS_E_NOT_FOUND)?
            .rename(old_node, old_name, new_node, new_name, now_ms)
            .map_err(|e| e.status())?;
        if self.moves_forks(old_backend) && (old_node, old_name) != (new_node, new_name) {
            self.move_entry_forks(old_backend, old_node, old_name, new_node, new_name, now_ms);
        }
        // The event plane rides AFTER the move: one RENAME per affected
        // directory (a same-dir move is one event — the directory's own
        // before-and-after, not two), the record carrying
        // `old NUL new`; and the overwritten node's subscriptions earn
        // GONE (the entry it was found by is gone, whatever happens to
        // the payload under its references).
        let renamed = format!("{old_name}\0{new_name}");
        self.record_event(old_backend, old_node, old_generation, FS_EVT_RENAME, &renamed);
        if (new_backend, new_node) != (old_backend, old_node) {
            self.record_event(new_backend, new_node, new_generation, FS_EVT_RENAME, &renamed);
        }
        if let Some(over) = overwritten {
            self.record_event(new_backend, over, 0, FS_EVT_GONE, "");
        }
        // The display paths follow the move (stat-by-handle reports the
        // node's *current* name, the POSIX discipline): every Fid whose
        // cached path names the moved node — or lives under it, when a
        // directory was moved — is rewritten to the new location. The
        // rewrite is path-based on purpose: a Fid opened through a
        // different route to the same node keeps its own display path.
        self.follow_renames(
            old_backend,
            &old_fid_local,
            &old_fid_global,
            &new_fid_local,
            &new_fid_global,
            old_name,
            new_name,
        );
        // The overwritten node (when the move replaced one): detached
        // by the backend. A Fid naming it holds its reference — POSIX;
        // an unreferenced one the core releases right now (the slot
        // joins the free list, its generation bumps).
        if let Some(over) = overwritten {
            if !self.open_refs.contains_key(&(old_backend, over)) {
                if let Some(b) = self.backends.get_mut(old_backend) {
                    b.release(over);
                }
            }
        }
        Ok(())
    }

    /// Rewrites the display paths of every Fid that named the moved node
    /// (or lives under it) so stat-style answers show the node's current
    /// location. Purely path-based: the moved subtree is identified by
    /// its cached local/global paths, the Fid's node identity is
    /// untouched — only the display strings move.
    fn follow_renames(
        &mut self,
        backend: usize,
        old_parent_local: &str,
        old_parent_global: &str,
        new_parent_local: &str,
        new_parent_global: &str,
        old_name: &str,
        new_name: &str,
    ) {
        let moved_local = join_path(old_parent_local, old_name);
        let moved_global = join_path(old_parent_global, old_name);
        let under_local = format!("{}/", moved_local);
        let under_global = format!("{}/", moved_global);
        let renamed_local = join_path(new_parent_local, new_name);
        let renamed_global = join_path(new_parent_global, new_name);
        for session in self.sessions.values_mut() {
            // A place is the directory, not the name it had at the launch.
            for place in session.scope.iter_mut().flatten().filter(|p| p.backend == backend) {
                if within(&place.root, &moved_local) {
                    place.root = format!("{}{}", renamed_local, &place.root[moved_local.len()..]);
                }
            }
            for fid in session.fids.values_mut().filter(|f| f.backend == backend) {
                // The moved subtree's own path, or anything under it.
                let local = if fid.local() == moved_local {
                    renamed_local.clone()
                } else if fid.local().starts_with(&under_local) {
                    format!("{}{}", renamed_local, &fid.local()[moved_local.len()..])
                } else {
                    continue;
                };
                let global = if fid.global() == moved_global {
                    renamed_global.clone()
                } else if fid.global().starts_with(&under_global) {
                    format!("{}{}", renamed_global, &fid.global()[moved_global.len()..])
                } else {
                    String::from(fid.global())
                };
                // The charge follows the new length (a rename is not the
                // session's allocation: it is never refused for budget).
                let before = fid.cost();
                *fid = Fid::new(&global, &local, fid.backend, fid.node, fid.generation, fid.rights);
                session.charge = session.charge - before + fid.cost();
                self.handle_spent = self.handle_spent - before + fid.cost();
            }
        }
    }

    /// `TRUNCATE`: resize the handle's file to `new_size` — down and
    /// up, growth zero-fills. Requires `R_WRITE` (it is a write), the
    /// read-only gate refuses it like WRITE does, and the backing's
    /// own refusal rides through (ConstFs: `FS_E_READ_ONLY`; a
    /// symlink: `FS_E_UNSUPPORTED`; a directory: `FS_E_NOT_FILE`).
    pub fn truncate(&mut self, brand: u64, handle: u64, new_size: u64, now_ms: u64) -> Result<(), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        // Authority before dereference — the namespace-mutating ops'
        // shared order (REMOVE/RENAME/DUP): the session's rights gate
        // answers before any handle is resolved.
        let (backend, node, generation) = {
            let session = self.session(brand)?;
            if session.rights & R_WRITE == 0 {
                return Err(FS_E_PERM);
            }
            let fid = self.fid(brand, handle)?.may(R_WRITE)?;
            (fid.backend, fid.node, fid.generation)
        };
        self.backends
            .get_mut(backend)
            .ok_or(FS_E_NOT_FOUND)?
            .truncate(node, new_size, now_ms)
            .map_err(|e| e.status())?;
        self.record_event(backend, node, generation, FS_EVT_TRUNCATE, "");
        Ok(())
    }

    /// `DUP`: a second handle aliasing the same Fid — the node's open
    /// reference grows by one, so an unlink keeps the payload alive
    /// until the LAST aliasing handle closes. Requires `R_READ`: dup
    /// is a use of an already-open node, not an authority grant — the
    /// alias rides the same session mask and the same (node,
    /// generation) pair.
    pub fn dup(&mut self, brand: u64, handle: u64) -> Result<u64, u64> {
        let fid = {
            if self.session(brand)?.rights & R_READ == 0 {
                return Err(FS_E_PERM);
            }
            let fid = self.any_fid(brand, handle)?;
            fid.clone()
        };
        self.alloc_handle(brand, fid)
    }

    /// `GIVE` (2026-12-17): the open handle `handle` of `source` gets
    /// a copy under the SAME number in `target`, a session cloned from
    /// `source` (a launched child's, before it runs: srv-exec hands it
    /// the files the parent's descriptors name). The copy is an open
    /// reference of its own — closing either leaves the other — and is
    /// charged to `target`. No authority is widened: the node, the
    /// generation and the clone's rights mask are what the source
    /// already holds. The number taken in `target` refuses `BUSY`.
    /// `LOCK` (v12): the advisory lock word on the handle's node. A
    /// shared lock needs the session's read right, an exclusive one its
    /// write right. The owner is the session or, since v15, the handle.
    /// GET answers the first other owner's lock in the way
    /// (`kind` = [`fs::FS_LOCK_UNLOCK`]: none).
    pub fn lock(&mut self, brand: u64, handle: u64, rec: &fs::LockRec) -> Result<fs::LockRec, u64> {
        use crate::locks::{LockRefusal, Owner};
        let fid = self.fid(brand, handle)?;
        let key = (fid.backend, fid.node);
        let rights = self.session(brand)?.rights & fid.rights;
        let owner = match rec.owner_kind {
            fs::FS_LOCK_OWNER_SESSION => Owner::from(brand),
            fs::FS_LOCK_OWNER_HANDLE => Owner { brand, handle: Some(handle) },
            _ => return Err(FS_E_BAD_PATH),
        };
        if rec.start > rec.end {
            return Err(FS_E_BAD_PATH);
        }
        let kind = match rec.kind {
            fs::FS_LOCK_SHARED => Some(false),
            fs::FS_LOCK_EXCLUSIVE => Some(true),
            fs::FS_LOCK_UNLOCK => None,
            _ => return Err(FS_E_BAD_PATH),
        };
        // GET grants nothing: only taking a lock needs the right.
        let needed = match kind {
            Some(true) if rec.cmd == fs::FS_LOCK_SET => R_WRITE,
            Some(false) if rec.cmd == fs::FS_LOCK_SET => R_READ,
            _ => 0,
        };
        if rights & needed != needed {
            return Err(FS_E_PERM);
        }
        let refusal = |r| match r {
            LockRefusal::Conflict => fs::FS_E_LOCKED,
            LockRefusal::Full => fs::FS_E_NOLCK,
        };
        let mut out = *rec;
        match rec.cmd {
            fs::FS_LOCK_SET => {
                if let Some(session) = self.sessions.get_mut(&brand) {
                    session.pending_lock_move = None;
                }
                self.locks.set(key, owner, rec.pid, rec.start, rec.end, kind).map_err(refusal)?;
            }
            fs::FS_LOCK_GET => {
                let Some(exclusive) = kind else { return Err(FS_E_BAD_PATH) };
                match self.locks.conflict(key, owner, rec.start, rec.end, exclusive) {
                    Some(l) => {
                        out.kind = if l.exclusive { fs::FS_LOCK_EXCLUSIVE } else { fs::FS_LOCK_SHARED };
                        out.start = l.start;
                        out.end = l.end;
                        out.pid = l.pid;
                    }
                    None => out.kind = fs::FS_LOCK_UNLOCK,
                }
            }
            fs::FS_LOCK_UNLOCK_ALL => {
                if let Some(session) = self.sessions.get_mut(&brand) {
                    session.pending_lock_move = None;
                }
                self.locks.unlock_all(key, owner);
                out.pid = self.locks.held_by(brand) as u64;
            }
            _ => return Err(FS_E_BAD_PATH),
        }
        Ok(out)
    }

    /// `LOCK_MOVE` (v12): the caller's locks become `target`'s, a
    /// session cloned from the caller (an `execve`'s new session) — on
    /// the nodes `target` holds a handle of only (the files GIVE handed
    /// on). The rest were the old image's close-on-exec files: POSIX
    /// drops them with the exec, and they end with the old session.
    pub fn lock_move(&mut self, source: u64, target: u64) -> Result<(), u64> {
        let session = self.session(target)?;
        if session.cloned_from != Some(source) {
            return Err(FS_E_PERM);
        }
        if session.pending_lock_move.is_some() || self.session(source)?.pending_lock_move.is_some() {
            return Err(fs::FS_E_BUSY);
        }
        let held: alloc::collections::BTreeSet<(usize, NodeId)> =
            session.fids.values().map(|f| (f.backend, f.node)).collect();
        self.locks.move_owner(source, target, |key| held.contains(&key));
        Ok(())
    }

    pub fn prepare_lock_move(&mut self, source: u64, target: u64) -> Result<(), u64> {
        let session = self.session(target)?;
        if session.pending_lock_move == Some(source) {
            return Ok(());
        }
        if session.pending_lock_move.is_some() || self.locks.held_by(target) != 0 {
            return Err(fs::FS_E_BUSY);
        }
        self.lock_move(source, target)?;
        self.sessions.get_mut(&target).unwrap().pending_lock_move = Some(source);
        Ok(())
    }

    pub fn commit_lock_move(&mut self, source: u64, target: u64) -> Result<(), u64> {
        let session = self.sessions.get_mut(&target).ok_or(FS_E_BAD_HANDLE)?;
        if session.cloned_from != Some(source) {
            return Err(FS_E_PERM);
        }
        session.pending_lock_move = None;
        Ok(())
    }

    /// The lock table (tests).
    pub fn locks(&self) -> &crate::locks::LockTable {
        &self.locks
    }

    pub fn give(&mut self, source: u64, handle: u64, target: u64) -> Result<(), u64> {
        if self.session(target)?.cloned_from != Some(source) {
            return Err(FS_E_PERM);
        }
        let fid = self.any_fid(source, handle)?.clone();
        if self.session(target)?.fids.contains_key(&handle) {
            return Err(fs::FS_E_BUSY);
        }
        // A published description is one for all that hold it.
        let description = self.session(source)?.descriptions.get(&handle).cloned();
        let cost = fid.cost() + description.as_ref().map_or(0, |_| DESCRIPTION_BYTES);
        self.charge_handle(target, cost)?;
        let key = (fid.backend, fid.node);
        let session = self.sessions.get_mut(&target).ok_or(FS_E_BAD_HANDLE)?;
        session.fids.insert(handle, fid);
        session.descriptions.extend(description.map(|d| (handle, d)));
        session.next_handle = session.next_handle.max(handle.saturating_add(1));
        session.charge += cost;
        self.handle_spent += cost;
        *self.open_refs.entry(key).or_insert(0) += 1;
        self.settle_directories(target);
        Ok(())
    }

    /// `FSYNC`: the durability fence (plan #1, 2026-11-15) — the
    /// backing's `flush`, no longer a documented no-op: RamFs and
    /// ConstFs answer `Ok` structurally (RAM is durable, the module
    /// tree immutable), the disk backing checkpoints its journal.
    /// Any rights: the only check is that the handle resolves (and
    /// validates — every Fid-bearing op does); a handle is already
    /// an open reference, fsync grants no new authority.
    pub fn fsync(&mut self, brand: u64, handle: u64) -> Result<(), u64> {
        let (backend, node) = self.handle_node(brand, handle)?;
        let backend = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
        backend.flush().and_then(|()| backend.lost(node)).map_err(|e| e.status())
    }

    /// `STATVFS`: the backing's capacity facts — one fixed
    /// [`StatVfs`] record (40 bytes) for the reply frame. Any open
    /// handle, the root included: the handle's own backing answers
    /// (walk re-roots at mounts, so a mount point's handle already
    /// names the mounted backing — "how full is /net" without knowing
    /// /net is a mount).
    pub fn statvfs(&mut self, brand: u64, handle: u64) -> Result<StatVfs, u64> {
        let backend = self.any_fid(brand, handle)?.backend;
        self.backends
            .get(backend)
            .ok_or(FS_E_NOT_FOUND)?
            .statvfs()
            .map_err(|e| e.status())
    }

    // -- v4: the attribute plane (HLFS-spec ЗВ-5) ----------------------

    /// `GETATTR`: the handle's whole fixed-attribute row — the POSIX
    /// metadata (mode/uid/gid/nlink/three times/size/ino) in one
    /// record. `R_READ`'s gate (STAT's own rule: the row is the node's
    /// facts, the same read-plane authority OPEN guards). A dead slot
    /// answers `FS_E_NOT_FOUND` (stat's own discipline).
    pub fn attr_row(&self, brand: u64, handle: u64) -> Result<fs::AttrRow, u64> {
        let fid = self.any_fid(brand, handle)?;
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        self.backends
            .get(fid.backend)
            .and_then(|b| b.attr_row(fid.node))
            .ok_or(FS_E_NOT_FOUND)
    }

    /// `SETATTR`: the mode/uid/gid row (chmod and chown's one verb).
    /// The write plane's own gates, in its own order: the era first,
    /// the session's `R_WRITE` before any handle is dereferenced.
    pub fn setattr(
        &mut self,
        brand: u64,
        handle: u64,
        set: &fs::AttrSet,
        now_ms: u64,
    ) -> Result<(), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        let (backend, node, generation) = {
            let session = self.session(brand)?;
            if session.rights & R_WRITE == 0 {
                return Err(FS_E_PERM);
            }
            let fid = self.fid(brand, handle)?.may(R_WRITE)?;
            (fid.backend, fid.node, fid.generation)
        };
        self.backends
            .get_mut(backend)
            .ok_or(FS_E_NOT_FOUND)?
            .setattr(node, set, now_ms)
            .map_err(|e| e.status())?;
        self.record_event(backend, node, generation, FS_EVT_ATTR, "");
        Ok(())
    }

    /// `SETTIME`: the atime/mtime pair (utimensat and futimens's one
    /// verb). The write plane's gates, the same order.
    pub fn set_times(
        &mut self,
        brand: u64,
        handle: u64,
        times: &fs::TimeSet,
        now_ms: u64,
    ) -> Result<(), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        let (backend, node, generation) = {
            let session = self.session(brand)?;
            if session.rights & R_WRITE == 0 {
                return Err(FS_E_PERM);
            }
            let fid = self.fid(brand, handle)?.may(R_WRITE)?;
            (fid.backend, fid.node, fid.generation)
        };
        self.backends
            .get_mut(backend)
            .ok_or(FS_E_NOT_FOUND)?
            .set_times(node, times, now_ms)
            .map_err(|e| e.status())?;
        self.record_event(backend, node, generation, FS_EVT_ATTR, "");
        Ok(())
    }

    /// `XGET`: the named attribute's value. `R_READ`'s gate (a read of
    /// the node's metadata, the row's own rule).
    pub fn xattr_get(&self, brand: u64, handle: u64, name: &str) -> Result<Vec<u8>, u64> {
        let fid = self.fid(brand, handle)?;
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        fid.may(R_READ)?;
        let b = self.backends.get(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        if b.native_forks() {
            return b.xattr_get(fid.node, name).map_err(|e| e.status());
        }
        self.own_forks(fid.backend, fid.local(), fid.node)?;
        self.fork_get(fid.backend, fid.local(), name)
    }

    /// `XSET`: set the named attribute. The write plane's gates.
    pub fn xattr_set(
        &mut self,
        brand: u64,
        handle: u64,
        name: &str,
        value: &[u8],
        flags: u64,
        now_ms: u64,
    ) -> Result<(), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        let (backend, node, generation, local) = {
            let session = self.session(brand)?;
            if session.rights & R_WRITE == 0 {
                return Err(FS_E_PERM);
            }
            let fid = self.fid(brand, handle)?.may(R_WRITE)?;
            (fid.backend, fid.node, fid.generation, String::from(fid.local()))
        };
        // The label fork: only a label the session holds (it moves the
        // entry into a namespace the session can still see).
        if name == LABEL_FORK && (!valid_label(value) || !self.holds(brand, value)) {
            return Err(FS_E_PERM);
        }
        let b = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
        if b.native_forks() {
            b.xattr_set(node, name, value, flags, now_ms).map_err(|e| e.status())?;
        } else {
            self.own_forks(backend, &local, node)?;
            self.fork_set(backend, &local, name, value, flags, now_ms)?;
        }
        self.record_event(backend, node, generation, FS_EVT_ATTR, "");
        Ok(())
    }

    /// `XLIST`: the node's attribute names. `R_READ`'s gate.
    pub fn xattr_list(&self, brand: u64, handle: u64) -> Result<Vec<String>, u64> {
        let fid = self.fid(brand, handle)?;
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        fid.may(R_READ)?;
        let b = self.backends.get(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        if b.native_forks() {
            return b.xattr_list(fid.node).map_err(|e| e.status());
        }
        self.own_forks(fid.backend, fid.local(), fid.node)?;
        self.fork_list(fid.backend, fid.local())
    }

    /// `XREMOVE`: remove the named attribute. The write plane's gates.
    pub fn xattr_remove(&mut self, brand: u64, handle: u64, name: &str, now_ms: u64) -> Result<(), u64> {
        if self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        let (backend, node, generation, local) = {
            let session = self.session(brand)?;
            if session.rights & R_WRITE == 0 {
                return Err(FS_E_PERM);
            }
            let fid = self.fid(brand, handle)?.may(R_WRITE)?;
            (fid.backend, fid.node, fid.generation, String::from(fid.local()))
        };
        let b = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
        if b.native_forks() {
            b.xattr_remove(node, name, now_ms).map_err(|e| e.status())?;
        } else {
            self.own_forks(backend, &local, node)?;
            self.fork_remove(backend, &local, name, now_ms)?;
        }
        self.record_event(backend, node, generation, FS_EVT_ATTR, "");
        Ok(())
    }

    /// The source's forks onto the destination (COPY's first step: a
    /// copied file carries its manifest and tags). The destination's
    /// write gates apply; the source's read gate.
    pub fn copy_forks(&mut self, brand: u64, from: u64, to: u64, now_ms: u64) -> Result<(), u64> {
        for name in self.xattr_list(brand, from)? {
            let value = self.xattr_get(brand, from, &name)?;
            self.xattr_set(brand, to, &name, &value, 0, now_ms)?;
        }
        Ok(())
    }

    /// The node's stat as clients see it (a directory's entry count
    /// leaves out its hidden fork home — the backings' own count does).
    fn client_stat(&self, backend: usize, node: NodeId) -> Option<NodeStat> {
        self.backends.get(backend)?.stat(node)
    }

    // -- Emulated forks (backings without native ones) ---------------

    /// The fork home of the entry at `local`: `<parent>/.forks/<name>`,
    /// missing levels created. The root has no parent and no forks.
    fn fork_home_create(&mut self, backend: usize, local: &str, now_ms: u64) -> Result<NodeId, u64> {
        let (parent_local, name) = split_parent(local).ok_or(FS_E_NOATTR)?;
        let parent = self.walk_backend(backend, &split_comps(&parent_local))?;
        let b = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
        let mut cur = parent;
        for step in [FORK_DIR, name.as_str()] {
            cur = match b.lookup(cur, step) {
                Ok(n) => n,
                Err(FsError::NoFile) => b.create(cur, step, Kind::Dir, "fs", now_ms).map_err(|e| e.status())?,
                Err(e) => return Err(e.status()),
            };
        }
        Ok(cur)
    }

    /// The fork home if it exists: `FS_E_NOATTR` when the entry carries
    /// no forks.
    fn fork_home(&self, backend: usize, local: &str) -> Result<NodeId, u64> {
        let (parent_local, name) = split_parent(local).ok_or(FS_E_NOATTR)?;
        let parent = self.walk_backend(backend, &split_comps(&parent_local))?;
        let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        let forks = b.lookup(parent, FORK_DIR).map_err(|_| FS_E_NOATTR)?;
        b.lookup(forks, &name).map_err(|_| FS_E_NOATTR)
    }

    /// Emulated forks are found by the entry's path: it must still be the
    /// handle's own ([`Self::entry_of`]). The root has no entry and no forks.
    fn own_forks(&self, backend: usize, local: &str, node: NodeId) -> Result<(), u64> {
        match split_parent(local) {
            Some(_) => self.entry_of(backend, local, node, false).map(|_| ()),
            None => Ok(()),
        }
    }

    /// Whether an entry's emulated forks follow it by the core's hand.
    fn moves_forks(&self, backend: usize) -> bool {
        self.backends.get(backend).is_some_and(|b| !b.native_forks() && !b.carries_forks())
    }

    fn check_fork_name(name: &str) -> Result<(), u64> {
        if !fs::valid_component(name) || name == FORK_DIR {
            return Err(FS_E_BAD_PATH);
        }
        Ok(())
    }

    fn fork_get(&self, backend: usize, local: &str, name: &str) -> Result<Vec<u8>, u64> {
        Self::check_fork_name(name)?;
        let home = self.fork_home(backend, local)?;
        let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        let node = b.lookup(home, name).map_err(|_| FS_E_NOATTR)?;
        let size = b.stat(node).ok_or(FS_E_NOATTR)?.size as usize;
        if size > fs::FS_XATTR_MAX_VALUE {
            return Err(FS_E_IO);
        }
        let mut out = alloc::vec![0u8; size];
        let mut got = 0;
        while got < size {
            match b.read(node, got as u64, &mut out[got..]).map_err(|e| e.status())? {
                0 => break,
                n => got += n as usize,
            }
        }
        out.truncate(got);
        Ok(out)
    }

    fn fork_list(&self, backend: usize, local: &str) -> Result<Vec<String>, u64> {
        let home = match self.fork_home(backend, local) {
            Ok(home) => home,
            Err(FS_E_NOATTR) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let b = self.backends.get(backend).ok_or(FS_E_NOT_FOUND)?;
        Ok(b.readdir(home).map_err(|e| e.status())?.into_iter().map(|(n, _)| n).collect())
    }

    fn fork_set(
        &mut self,
        backend: usize,
        local: &str,
        name: &str,
        value: &[u8],
        flags: u64,
        now_ms: u64,
    ) -> Result<(), u64> {
        Self::check_fork_name(name)?;
        if value.len() > fs::FS_XATTR_MAX_VALUE {
            return Err(FS_E_BAD_PATH);
        }
        let present = self
            .fork_home(backend, local)
            .ok()
            .is_some_and(|home| self.backends[backend].lookup(home, name).is_ok());
        match flags {
            1 if present => return Err(fs::FS_E_EXISTS),
            2 if !present => return Err(FS_E_NOATTR),
            _ => {}
        }
        let home = self.fork_home_create(backend, local, now_ms)?;
        let b = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
        if !present && b.readdir(home).map_err(|e| e.status())?.len() >= fs::FS_XATTR_MAX_NAMES {
            return Err(fs::FS_E_NOSPC);
        }
        // Replace by recreate: every backing can remove and create; not
        // every one truncates.
        if present {
            b.remove(home, name, now_ms).map_err(|e| e.status())?;
        }
        let node = b.create(home, name, Kind::File, "fs", now_ms).map_err(|e| e.status())?;
        let mut put = 0;
        while put < value.len() {
            match b.write(node, put as u64, &value[put..], now_ms).map_err(|e| e.status())? {
                0 => return Err(FS_E_IO),
                n => put += n as usize,
            }
        }
        Ok(())
    }

    fn fork_remove(&mut self, backend: usize, local: &str, name: &str, now_ms: u64) -> Result<(), u64> {
        Self::check_fork_name(name)?;
        let home = self.fork_home(backend, local)?;
        let b = self.backends.get_mut(backend).ok_or(FS_E_NOT_FOUND)?;
        b.remove(home, name, now_ms).map_err(|e| match e {
            FsError::NoFile => FS_E_NOATTR,
            e => e.status(),
        })?;
        // An empty home goes with its last fork.
        if b.readdir(home).is_ok_and(|e| e.is_empty()) {
            if let Some((parent_local, entry)) = split_parent(local) {
                if let Ok(parent) = self.walk_backend(backend, &split_comps(&parent_local)) {
                    self.drop_entry_forks(backend, parent, &entry, now_ms);
                }
            }
        }
        Ok(())
    }

    /// The removed entry `name` of `dir` takes its forks along (best
    /// effort: the home is invisible to clients either way).
    fn drop_entry_forks(&mut self, backend: usize, dir: NodeId, name: &str, now_ms: u64) {
        let b = &mut self.backends[backend];
        let Ok(forks) = b.lookup(dir, FORK_DIR) else { return };
        if let Ok(home) = b.lookup(forks, name) {
            for (fork, _) in b.readdir(home).unwrap_or_default() {
                let _ = b.remove(home, &fork, now_ms);
            }
            let _ = b.remove(forks, name, now_ms);
        }
        if b.readdir(forks).is_ok_and(|e| e.is_empty()) {
            let _ = b.remove(dir, FORK_DIR, now_ms);
        }
    }

    /// The whole `.forks` tree of `dir` (before the directory goes).
    fn drop_fork_tree(&mut self, backend: usize, dir: NodeId, now_ms: u64) {
        let entries = {
            let b = &self.backends[backend];
            let Ok(forks) = b.lookup(dir, FORK_DIR) else { return };
            b.readdir(forks).unwrap_or_default()
        };
        for (entry, _) in entries {
            self.drop_entry_forks(backend, dir, &entry, now_ms);
        }
        let _ = self.backends[backend].remove(dir, FORK_DIR, now_ms);
    }

    /// A renamed entry's forks follow it; the overwritten target's go.
    fn move_entry_forks(
        &mut self,
        backend: usize,
        old_dir: NodeId,
        old_name: &str,
        new_dir: NodeId,
        new_name: &str,
        now_ms: u64,
    ) {
        self.drop_entry_forks(backend, new_dir, new_name, now_ms);
        let b = &mut self.backends[backend];
        let Ok(old_forks) = b.lookup(old_dir, FORK_DIR) else { return };
        if b.lookup(old_forks, old_name).is_err() {
            return;
        }
        let new_forks = match b.lookup(new_dir, FORK_DIR) {
            Ok(n) => n,
            Err(_) => match b.create(new_dir, FORK_DIR, Kind::Dir, "fs", now_ms) {
                Ok(n) => n,
                Err(_) => return,
            },
        };
        let _ = b.rename(old_forks, old_name, new_forks, new_name, now_ms);
        if b.readdir(old_forks).is_ok_and(|e| e.is_empty()) {
            let _ = b.remove(old_dir, FORK_DIR, now_ms);
        }
    }

    // -- v14: the history plane (HLFS-spec §4.6, §9) -------------------

    /// What the words of the history plane begin with: the rights, before
    /// any handle is looked at, then the file. What a directory lost is an
    /// entry of it: a scoped session's rights to it go by its place.
    fn past(&self, brand: u64, handle: u64, need: u32, change: bool) -> Result<(usize, NodeId), u64> {
        if change && self.read_only {
            return Err(FS_E_READ_ONLY);
        }
        if self.session(brand)?.rights & need != need {
            return Err(FS_E_PERM);
        }
        let fid = self.fid(brand, handle)?.may(need)?;
        let b = self.backends.get(fid.backend).ok_or(FS_E_NOT_FOUND)?;
        if b.stat_brief(fid.node).is_some_and(|s| s.kind == Kind::Dir) {
            self.may_at(brand, fid, need)?;
        }
        Ok((fid.backend, fid.node))
    }

    /// A scoped session's rights to the entries of a directory.
    fn may_at(&self, brand: u64, dir: &Fid, need: u32) -> Result<(), u64> {
        let rights = self.session(brand)?.rights_at(&self.guards, brand, dir.backend, dir.local());
        if rights & need == need { Ok(()) } else { Err(FS_E_PERM) }
    }

    /// `VERSIONS`: every state of a file, the present one last.
    pub fn states(&self, brand: u64, handle: u64) -> Result<Vec<State>, u64> {
        let (backend, node) = self.past(brand, handle, R_READ | R_HISTORY, false)?;
        self.backends[backend].states(node).map_err(|e| e.status())
    }

    /// `KEEP`: the present state stays, under a label or without.
    pub fn keep(&mut self, brand: u64, handle: u64, label: &str, now_ms: u64) -> Result<u32, u64> {
        let (backend, node) = self.past(brand, handle, R_WRITE | R_HISTORY, true)?;
        self.backends[backend].keep(node, label, now_ms).map_err(|e| e.status())
    }

    /// `DROP`: one state, or with 0 the whole history, some of it per call:
    /// the answer is how much is left. [`fs::FS_DROP_UNKEEP`] only lets a
    /// state go, which is the first step of losing it: the same right.
    pub fn drop_state(&mut self, brand: u64, handle: u64, what: u64, now_ms: u64) -> Result<u64, u64> {
        let (backend, node) = self.past(brand, handle, R_WRITE | R_PURGE, true)?;
        let b = &mut self.backends[backend];
        let no = u32::try_from(what & !fs::FS_DROP_UNKEEP).map_err(|_| FS_E_BAD_PATH)?;
        match what & fs::FS_DROP_UNKEEP {
            0 => b.drop_state(node, no, now_ms),
            _ => b.unkeep(node, no, now_ms).map(|()| 0),
        }
        .map_err(|e| e.status())
    }

    /// The removed entries of a directory that the session could have seen
    /// there.
    fn gone_from(&self, brand: u64, backend: usize, dir: NodeId) -> Result<Vec<Gone>, u64> {
        let mut gone = self.backends[backend].trash(dir).map_err(|e| e.status())?;
        gone.retain(|gone| gone.label.as_ref().is_none_or(|label| self.holds(brand, label)));
        Ok(gone)
    }

    /// `TRASH`: what was removed from the directory.
    pub fn trash(&self, brand: u64, dir: u64) -> Result<Vec<Gone>, u64> {
        let (backend, node) = self.past(brand, dir, R_READ | R_HISTORY, false)?;
        self.gone_from(brand, backend, node)
    }

    /// `RESTORE`: back under its own name, or as `to` (a directory handle
    /// and a name). The same guards as a CREATE of that name.
    pub fn restore(&mut self, brand: u64, dir: u64, id: u64, to: Option<(u64, &str)>, now_ms: u64) -> Result<(), u64> {
        let (backend, from) = self.past(brand, dir, R_CREATE | R_HISTORY, true)?;
        let gone = self.gone_from(brand, backend, from)?.into_iter().find(|gone| gone.id == id).ok_or(FS_E_NOT_FOUND)?;
        let (place, name) = to.unwrap_or((dir, &gone.name));
        if !fs::valid_component(name) || name == FORK_DIR {
            return Err(FS_E_BAD_PATH);
        }
        let place = self.directory_fid(brand, place)?;
        self.may_at(brand, place, R_CREATE)?;
        if self.guards.fixed(place.backend, &join_path(place.local(), name)) {
            return Err(FS_E_PERM);
        }
        let (at, node, generation, global) = (place.backend, place.node, place.generation, join_path(place.global(), name));
        if at != backend {
            return Err(fs::FS_E_XDEV);
        }
        self.check_name(brand, backend, node, name, fs::FS_E_EXISTS)?;
        let under = format!("{global}/");
        let bound = |b: &Binding| b.prefix == global || b.prefix.starts_with(&under);
        if (global == format!("/{name}") && name.contains(':')) || self.namespace(brand)?.bindings().iter().any(bound) {
            return Err(FS_E_BAD_PATH);
        }
        self.backends[backend].restore(from, id, node, name, now_ms).map_err(|e| e.status())?;
        self.record_event(backend, node, generation, FS_EVT_CREATE, name);
        Ok(())
    }

    /// `PURGE`: a removed entry is destroyed. What it holds must be the
    /// session's to see, as for REMOVE_TREE.
    pub fn purge(&mut self, brand: u64, dir: u64, id: u64, now_ms: u64) -> Result<(), u64> {
        let (backend, from) = self.past(brand, dir, R_REMOVE | R_PURGE, true)?;
        if !self.gone_from(brand, backend, from)?.iter().any(|gone| gone.id == id) {
            return Err(FS_E_NOT_FOUND);
        }
        if !self.owns_all(brand, backend, id)? {
            return Err(fs::FS_E_DIR_NOT_EMPTY);
        }
        self.backends[backend].purge(from, id, now_ms).map_err(|e| e.status())
    }

    /// `HISTORY`: the node's own rule and whether history is kept there.
    pub fn history(&mut self, brand: u64, handle: u64, rule: u64, now_ms: u64) -> Result<(u64, bool), u64> {
        // Lifting a rule may switch history off as well: what the directory
        // above says today, it may take back tomorrow.
        let need = match rule {
            fs::FS_HISTORY_ASK => R_READ,
            fs::FS_HISTORY_ON => R_WRITE | R_HISTORY,
            _ => R_WRITE | R_PURGE,
        };
        let (backend, node) = self.past(brand, handle, need, rule != fs::FS_HISTORY_ASK)?;
        let b = &mut self.backends[backend];
        let set = match rule {
            fs::FS_HISTORY_ASK => Ok(()),
            fs::FS_HISTORY_ON => b.set_history(node, Some(true), now_ms),
            fs::FS_HISTORY_OFF => b.set_history(node, Some(false), now_ms),
            _ => b.set_history(node, None, now_ms),
        };
        let (own, kept) = set.and_then(|()| b.history(node)).map_err(|e| e.status())?;
        let own = own.map_or(fs::FS_HISTORY_INHERIT, |on| if on { fs::FS_HISTORY_ON } else { fs::FS_HISTORY_OFF });
        Ok((own, kept))
    }

    // -- v5: the event plane (ЗВ-3, FS-UPGRADES.md §2/§14) -----------

    /// `WATCH`: mint a subscription on the handle's node. The source
    /// Fid's own liveness pair is the subscription's subject — the
    /// same `(node, generation)` every op validates — so a recycled
    /// slot never hands a stranger's events out (the watcher earns
    /// GONE instead). Watching is an observation: `R_READ`'s gate, the
    /// XLIST rule. The reply's cursor is 0: nothing has happened yet.
    pub fn watch(&mut self, brand: u64, handle: u64, mask: u64) -> Result<(u64, u64), u64> {
        if self.session(brand)?.rights & R_READ == 0 {
            return Err(FS_E_PERM);
        }
        let (backend, node, generation) = {
            let fid = self.fid(brand, handle)?.may(R_READ)?;
            (fid.backend, fid.node, fid.generation)
        };
        let h = self.mint_session_handle(brand)?;
        self.watches.insert(
            (brand, h),
            Watch {
                backend,
                node,
                generation,
                mask,
                queue: VecDeque::new(),
                next_seq: 1,
                dead: false,
            },
        );
        Ok((h, 0))
    }

    /// `EVENTS`: the records from `cursor` on, in seq order — a pure
    /// drain (the queue keeps its records until overflow scrolls them;
    /// the same cursor answers the same page, a retry is never a
    /// loss). The caller trims to its frame and derives the next
    /// cursor from the last record it packed. The loss test is the
    /// seq gap: records the client had not read (seq > cursor) that
    /// the ring no longer holds were dropped by overflow — one
    /// OVERFLOW record names the loss (its seq is the oldest kept
    /// record's minus one: the cursor jumps past the gap, the client
    /// rescans, never guesses).
    pub(crate) fn events(
        &mut self,
        brand: u64,
        handle: u64,
        cursor: u64,
    ) -> Result<Vec<WatchEvent>, u64> {
        let w = self.watches.get_mut(&(brand, handle)).ok_or(FS_E_BAD_HANDLE)?;
        let mut records: Vec<WatchEvent> = Vec::new();
        // The oldest record the ring still holds (an empty ring's is
        // the next seq to be assigned: everything pushed is gone).
        let oldest_kept = w.queue.front().map(|e| e.seq).unwrap_or(w.next_seq);
        if oldest_kept > cursor.saturating_add(1) {
            records.push(WatchEvent {
                kind: FS_EVT_OVERFLOW,
                seq: oldest_kept - 1,
                name: String::new(),
            });
        }
        records.extend(w.queue.iter().skip_while(|e| e.seq <= cursor).cloned());
        Ok(records)
    }

    /// The event plane's recording half: every mutation path calls
    /// this AFTER its backing op succeeded — a failed mutation is no
    /// event, watchers see only what happened. A batch group's
    /// mutations park until commit (an aborted group never happened);
    /// everything else delivers now.
    fn record_event(
        &mut self,
        backend: usize,
        node: NodeId,
        generation: u64,
        kind: u16,
        name: &str,
    ) {
        if let Some(group) = &mut self.group {
            if group.backend == backend {
                group
                    .events
                    .push((backend, node, generation, kind, String::from(name)));
                return;
            }
        }
        self.deliver_event(backend, node, generation, kind, name);
    }

    /// Deliver one record to every subscription on the node. The
    /// generation gate is the stale-Fid guard's other half: a recycled
    /// slot is a stranger — its events never ride the dead watcher's
    /// queue (GONE, once, instead). GONE itself is generation-blind
    /// (the slot is being unlinked: every subscription on it watches a
    /// corpse now, whatever generation it captured) and rides every
    /// mask (a dead watch must not look alive).
    fn deliver_event(
        &mut self,
        backend: usize,
        node: NodeId,
        generation: u64,
        kind: u16,
        name: &str,
    ) {
        for w in self.watches.values_mut() {
            if w.dead || w.backend != backend || w.node != node {
                continue;
            }
            if kind != FS_EVT_GONE && w.generation != generation {
                w.push(FS_EVT_GONE, "");
                w.dead = true;
                continue;
            }
            match mask_bit(kind) {
                Some(bit) if w.mask & bit == 0 => continue,
                _ => {}
            }
            w.push(kind, name);
            if kind == FS_EVT_GONE {
                w.dead = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::ramfs::RamFs;
    use fs::FS_E_EXISTS;

    fn ramfs() -> Box<dyn FsBackend> {
        Box::new(RamFs::new())
    }

    fn vfs() -> Vfs {
        let mut backends: Vec<Box<dyn FsBackend>> = Vec::new();
        backends.push(ramfs());
        Vfs::new(backends)
    }

    fn dir(v: &mut Vfs, brand: u64, at: u64, name: &str, now: u64) -> u64 {
        v.create(brand, at, name, fs::FS_KIND_DIR as u64, now).unwrap().0
    }

    fn file(v: &mut Vfs, brand: u64, at: u64, name: &str, now: u64) -> u64 {
        v.create(brand, at, name, fs::FS_KIND_FILE as u64, now).unwrap().0
    }

    #[test]
    fn a_handle_is_fixed_size_and_a_dup_shares_its_paths() {
        assert!(core::mem::size_of::<Fid>() <= 48, "{}", core::mem::size_of::<Fid>());
        let mut v = vfs();
        v.seed("/a/deep/file", b"x", 0).unwrap();
        v.register_session(7, "system", R_ALL);
        let h = v.open(7, "/a/deep/file").unwrap().0;
        let d = v.dup(7, h).unwrap();
        let (a, b) = (v.fid(7, h).unwrap(), v.fid(7, d).unwrap());
        assert!(Arc::ptr_eq(&a.path, &b.path));
        assert_eq!((a.global(), a.local()), ("/a/deep/file", "/a/deep/file"));
    }

    #[test]
    fn the_session_quota_answers_e_handles_and_a_close_makes_room() {
        let mut v = vfs();
        v.seed("/f", b"x", 0).unwrap();
        v.register_session(7, "system", R_ALL);
        v.clone_session(7, 8, 4).unwrap();
        assert_eq!(v.session_limits(8), Ok((4, 1)), "the root handle counts");
        let held: Vec<u64> = (0..3).map(|_| v.open(8, "/f").unwrap().0).collect();
        assert_eq!(v.open(8, "/f"), Err(fs::FS_E_HANDLES));
        assert_eq!(v.dup(8, held[0]), Err(fs::FS_E_HANDLES));
        v.close(8, held[1]).unwrap();
        assert!(v.open(8, "/f").is_ok());
        // A clone never widens: asking more than the source holds gets
        // the source's; 0 inherits it.
        v.clone_session(8, 9, 1 << 40).unwrap();
        assert_eq!(v.session_limits(9).unwrap().0, 4);
        v.clone_session(7, 10, 0).unwrap();
        assert_eq!(v.session_limits(10).unwrap().0, SESSION_HANDLES_DEFAULT);
    }

    #[test]
    fn long_paths_spend_the_byte_share_before_the_count() {
        let mut v = vfs();
        let long = format!("/{}", "n".repeat(250));
        v.seed(&long, b"x", 0).unwrap();
        v.register_session(7, "system", R_ALL);
        v.clone_session(7, 8, 16).unwrap();
        // 16 handles x 512 B; each long handle costs 128 + 2 x 251.
        let mut n = 0;
        while v.open(8, &long).is_ok() {
            n += 1;
        }
        assert_eq!(v.open(8, &long), Err(fs::FS_E_HANDLES));
        assert!(n < 15 && n > 5, "{n}");
    }

    #[test]
    fn the_server_budget_answers_e_nfile_and_keeps_a_reserve_for_the_system() {
        let mut v = vfs();
        v.seed("/f", b"x", 0).unwrap();
        v.register_session(7, "system", R_ALL);
        v.clone_session(7, 8, 0).unwrap();
        let (_, base) = v.handle_budget();
        let cost = HANDLE_FIXED_BYTES + 4; // "/f" twice
        // Room for 10 app handles above the reserve, the reserve 1/8.
        let budget = (base + 10 * cost) * HANDLE_RESERVE_DIVISOR / (HANDLE_RESERVE_DIVISOR - 1) + 1;
        v.set_handle_budget(budget);
        let mut apps = Vec::new();
        while let Ok((h, _, _)) = v.open(8, "/f") {
            apps.push(h);
        }
        assert_eq!(v.open(8, "/f"), Err(fs::FS_E_NFILE));
        assert_eq!(apps.len(), 10);
        // The system session still opens: the reserve is its own.
        assert!(v.open(7, "/f").is_ok());
        // Ending the app's session gives everything back.
        assert!(v.drop_session(8));
        let (_, spent) = v.handle_budget();
        assert_eq!(spent, base - (HANDLE_FIXED_BYTES + 2) + cost, "the clone's root gone, one system handle more");
    }

    #[test]
    fn the_charge_follows_closes_renames_and_clears_exactly() {
        let mut v = vfs();
        v.seed("/d/f", b"x", 0).unwrap();
        v.register_session(7, "system", R_ALL);
        let base = v.handle_budget().1;
        let root = v.open(7, "/").unwrap().0;
        let d = v.open(7, "/d").unwrap().0;
        let f = v.walk(7, d, "f").unwrap().0;
        v.rename(7, root, root, "d", "a-much-longer-directory-name", 0).unwrap();
        let sum: u64 = v.sessions[&7].fids.values().map(Fid::cost).sum();
        assert_eq!(v.sessions[&7].charge, sum);
        assert_eq!(v.handle_budget().1, sum);
        assert_eq!(v.fid(7, f).unwrap().global(), "/a-much-longer-directory-name/f");
        for h in [root, d, f] {
            v.close(7, h).unwrap();
        }
        assert_eq!(v.handle_budget().1, base);
        v.clear_session_handles(7);
        assert_eq!(v.handle_budget().1, base, "the root handle is minted again");
    }

    #[test]
    fn scoped_roots_filter_paths_bindings_and_backing_symlinks() {
        let mut v = vfs();
        v.seed("/home/alice/notes", b"alice", 0).unwrap();
        v.seed("/home/bob/notes", b"bob", 0).unwrap();
        v.register_session(7, "system", R_ALL);
        let home = v.open(7, "/home/alice").unwrap().0;
        v.create_symlink(7, home, "shortcut", "/home/bob", 0).unwrap();
        v.register_scoped_session(8, "alice", R_ALL, "/home/alice").unwrap();
        v.register_scoped_session(9, "bob", R_READ, "/home/bob").unwrap();

        let root = v.open(8, "//").unwrap().0;
        assert_eq!(v.readdir(8, root, 0, 16).unwrap().0.iter().map(|e| e.name.as_str())
            .collect::<Vec<_>>(), ["notes", "shortcut"]);
        assert_eq!(v.open(8, "//notes").unwrap().2, 5);
        assert_eq!(v.open(9, "//notes").unwrap().2, 3);
        assert_eq!(v.open(8, "/home/bob/notes"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.open(8, "/shortcut/notes"), Err(fs::FS_E_NOT_DIR));
        assert_eq!(v.openat(8, root, "shortcut/notes"), Err(fs::FS_E_NOT_DIR));
        let link = v.open(8, "/shortcut").unwrap().0;
        assert_eq!(v.walk(8, link, "notes"), Err(fs::FS_E_NOT_DIR));
        assert_eq!(v.readdir(8, link, 0, 16), Err(fs::FS_E_NOT_DIR));
        assert_eq!(v.create(8, link, "leak", fs::FS_KIND_FILE as u64, 0), Err(fs::FS_E_NOT_DIR));
        assert_eq!(v.stat(9, link), Err(FS_E_BAD_HANDLE));

        let mut scope = Namespace::new();
        scope.bind("/", "/home/alice", 0);
        scope.bind("/9p:[::1]:564", "/home/bob", 0);
        v.register_in_namespace(8, "alice", R_READ, scope).unwrap();
        assert_eq!(v.open(8, "/9p:[::1]:564/notes").unwrap().2, 3);
        assert_eq!(v.open(9, "/9p:[::1]:564/notes"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.open(8, "/9p:[::1]:0/notes"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.open(8, "/9p:[::1]:564/../notes"), Err(FS_E_BAD_PATH));
    }

    /// `/home/anna/work` in full and `/system/lib` to read, on two
    /// backings; session 8 is the scoped clone of 7.
    fn scoped() -> Vfs {
        let mut v = Vfs::new(alloc::vec![ramfs(), ramfs()]);
        for path in [
            "/home/anna/work/sub/note", "/home/anna/letters/private", "/home/anna/workshop/plan", "/home/bob/file",
            "/system/lib/libc", "/system/posix/bin/sh", "/system/posix/tmp/other", "/system/secret",
        ] {
            v.seed(path, b"data", 0).unwrap();
        }
        v.bind("/disk", "/", 1).unwrap();
        v.register_session(7, "anna", R_ALL);
        v.clone_session(7, 8, 0).unwrap();
        for (dir, read_only) in [("/home/anna/work", false), ("/system/lib", true)] {
            let dir = v.open(7, dir).unwrap().0;
            v.scope(7, dir, 8, read_only).unwrap();
        }
        v
    }

    fn names(v: &Vfs, brand: u64, dir: u64) -> Vec<String> {
        v.readdir(brand, dir, 0, 64).unwrap().0.into_iter().map(|e| e.name).collect()
    }

    /// What every session that descends from the scoped one must hold to.
    fn holds_to_its_places(v: &mut Vfs, brand: u64) {
        for hidden in [
            "/home/anna/letters", "/home/anna/letters/private", "/home/anna/workshop/plan", "/home/bob", "/disk",
            "/system/secret", "/system/posix/tmp/other", "/no/such",
        ] {
            assert_eq!(v.open(brand, hidden), Err(FS_E_NOT_FOUND), "{hidden}");
            let root = v.open(brand, "/").unwrap().0;
            assert_eq!(v.openat(brand, root, &hidden[1..]), Err(FS_E_NOT_FOUND), "{hidden}");
        }
        for (dir, all) in [("/", &["home", "system"][..]), ("/home", &["anna"]), ("/home/anna", &["work"]), ("/system", &["lib"])] {
            let h = v.open(brand, dir).unwrap().0;
            assert_eq!(names(v, brand, h), all, "{dir}");
            assert!(v.stat(brand, h).is_ok() && v.attr_row(brand, h).is_ok());
            assert_eq!(v.create(brand, h, "new", fs::FS_KIND_FILE as u64, 0), Err(FS_E_PERM));
            assert_eq!(v.create_symlink(brand, h, "new", "/home/bob", 0), Err(FS_E_PERM));
            assert_eq!(v.watch(brand, h, u64::MAX), Err(FS_E_PERM));
            assert_eq!(v.xattr_list(brand, h), Err(FS_E_PERM));
            assert_eq!(v.search(brand, h, "data", true, 8).err(), Some(FS_E_PERM));
            assert_eq!(v.setattr(brand, h, &fs::AttrSet { mode: Some(0), uid: None, gid: None }, 0), Err(FS_E_PERM));
        }
        let anna = v.open(brand, "/home/anna").unwrap().0;
        assert_eq!(v.walk(brand, anna, "letters"), Err(FS_E_NOT_FOUND));
        let work = v.walk(brand, anna, "work").unwrap().0;
        assert_eq!(v.remove(brand, work, 0), Err(FS_E_PERM), "the place itself stays");
        assert_eq!(v.rename(brand, anna, anna, "work", "mine", 0), Err(FS_E_PERM));
        let lib = v.open(brand, "/system/lib").unwrap().0;
        let libc = v.open(brand, "/system/lib/libc").unwrap().0;
        assert_eq!(v.create_symlink(brand, lib, "new", "libc", 0), Err(FS_E_PERM));
        assert_eq!(v.read(brand, libc, 0, &mut [0; 8]), Ok(4));
        assert_eq!(v.write(brand, libc, 0, b"evil", 0), Err(FS_E_PERM));
        assert_eq!(v.append(brand, libc, b"evil", 0), Err(FS_E_PERM));
        assert_eq!(v.data_target(brand, libc, true), Err(FS_E_PERM));
        assert_eq!(v.truncate(brand, libc, 0, 0), Err(FS_E_PERM));
        assert_eq!(v.remove(brand, libc, 0), Err(FS_E_PERM));
        assert_eq!(v.xattr_set(brand, libc, "a", b"b", 0, 0), Err(FS_E_PERM));
        let lock = fs::LockRec {
            cmd: fs::FS_LOCK_SET, kind: fs::FS_LOCK_EXCLUSIVE, owner_kind: fs::FS_LOCK_OWNER_SESSION, start: 0, end: 9, pid: 1,
        };
        assert_eq!(v.lock(brand, libc, &lock).err(), Some(FS_E_PERM));
        // A second name, a move or a mount of a file it only reads
        // must not make it a file it writes.
        assert_eq!(v.link(brand, libc, work, "mine", 0), Err(FS_E_PERM));
        assert_eq!(v.rename(brand, lib, work, "libc", "mine", 0), Err(FS_E_PERM));
        let sub = v.open(brand, "/home/anna/work/sub").unwrap().0;
        v.mount(brand, lib, "/home/anna/work/sub").unwrap();
        let mounted = v.open(brand, "/home/anna/work/sub/libc").unwrap().0;
        assert_eq!(v.write(brand, mounted, 0, b"evil", 0), Err(FS_E_PERM));
        let over = v.open(brand, "/home/anna/work/sub").unwrap().0;
        assert_eq!(v.create(brand, over, "new", fs::FS_KIND_FILE as u64, 0), Err(FS_E_PERM));
        assert_eq!(v.mount(brand, sub, "/home/bob"), Err(FS_E_NOT_FOUND));
        for h in [mounted, over, sub] {
            v.close(brand, h).unwrap();
        }
        v.umount(brand, "/home/anna/work/sub").unwrap();
    }

    #[test]
    fn a_scoped_session_and_all_made_from_it_see_only_their_places() {
        let mut v = scoped();
        holds_to_its_places(&mut v, 8);
        // Inside its place it works as before.
        let sub = v.open(8, "/home/anna/work/sub").unwrap().0;
        let note = v.open(8, "/home/anna/work/sub/note").unwrap().0;
        v.write(8, note, 4, b"!", 0).unwrap();
        v.link(8, note, sub, "again", 0).unwrap();
        let new = file(&mut v, 8, sub, "new", 0);
        v.write(8, new, 0, b"x", 0).unwrap();
        let work = v.open(8, "/home/anna/work").unwrap().0;
        v.rename(8, sub, work, "new", "moved", 0).unwrap();
        v.remove(8, new, 0).unwrap();
        assert_eq!(names(&v, 8, work), ["sub"]);
        // A link out of it leads nowhere.
        v.create_symlink(8, work, "out", "/home/bob", 0).unwrap();
        assert!(v.open(8, "/home/anna/work/out/file").is_err());
        // A clone, a clone of the clone, a forked process.
        v.clone_session(8, 9, 0).unwrap();
        v.clone_session(9, 10, 0).unwrap();
        v.clone_open_files(10, 11).unwrap();
        for brand in [9, 10, 11] {
            holds_to_its_places(&mut v, brand);
        }
        v.clone_view(8, 12, 0, true, false, 0).unwrap();
        assert_eq!(v.open(12, "/home/bob/file"), Err(FS_E_NOT_FOUND));
        // A session whose handles were cleared (its connection came back).
        v.clear_session_handles(8);
        assert_eq!(names(&v, 8, ROOT_HANDLE), ["home", "system"]);
        // The maker itself is as it was.
        assert!(v.open(7, "/home/bob/file").is_ok());
    }

    #[test]
    fn a_scope_only_narrows() {
        let mut v = scoped();
        let work = v.open(8, "/home/anna/work").unwrap().0;
        let anna = v.open(8, "/home/anna").unwrap().0;
        let sub = v.open(8, "/home/anna/work/sub").unwrap().0;
        let note = v.open(8, "/home/anna/work/sub/note").unwrap().0;
        let lib = v.open(8, "/system/lib").unwrap().0;
        v.clone_session(8, 9, 0).unwrap();
        assert_eq!(v.scope(8, anna, 9, false), Err(FS_E_PERM), "not its own to give");
        assert_eq!(v.scope(8, note, 9, false), Err(fs::FS_E_NOT_DIR));
        assert_eq!(v.scope(8, work, 8, false), Err(FS_E_PERM), "only a session cloned from the caller");
        assert_eq!(v.scope(7, work, 9, false), Err(FS_E_PERM));
        v.scope(8, sub, 9, true).unwrap();
        v.scope(8, lib, 9, false).unwrap();
        assert_eq!(v.open(9, "/home/anna/work/sub/note").map(|o| o.2), Ok(4));
        let work = v.open(9, "/home/anna/work").unwrap().0;
        assert_eq!(names(&v, 9, work), ["sub"]);
        assert_eq!(v.create(9, work, "new", fs::FS_KIND_FILE as u64, 0), Err(FS_E_PERM));
        let libc = v.open(9, "/system/lib/libc").unwrap().0;
        assert_eq!(v.write(9, libc, 0, b"evil", 0), Err(FS_E_PERM), "full rights of a reader are to read");
    }

    #[test]
    fn a_scope_knows_the_posix_view_mounts_and_handed_files() {
        let mut v = scoped();
        // The POSIX view renames everything: the places stay.
        let bin = v.open(7, "/system/posix/bin").unwrap().0;
        v.clone_session(7, 9, 0).unwrap();
        let work = v.open(7, "/home/anna/work").unwrap().0;
        v.scope(7, work, 9, false).unwrap();
        v.scope(7, bin, 9, true).unwrap();
        v.clone_view(9, 10, 0, false, true, 0).unwrap();
        assert_eq!(names(&v, 10, ROOT_HANDLE), ["bin", "home"]);
        assert!(v.open(10, "/bin/sh").is_ok() && v.open(10, "/home/anna/work/sub/note").is_ok());
        for hidden in ["/tmp", "/tmp/other", "/home/bob", "/home/anna/letters"] {
            assert_eq!(v.open(10, hidden), Err(FS_E_NOT_FOUND), "{hidden}");
        }
        // The same when the program itself is a POSIX one.
        v.clone_view(7, 11, 0, false, true, 0).unwrap();
        v.scope(7, work, 11, false).unwrap();
        assert_eq!(names(&v, 11, ROOT_HANDLE), ["home"]);
        assert_eq!(v.open(11, "/bin/sh"), Err(FS_E_NOT_FOUND));
        // A place behind a mount: the way there crosses backings.
        let disk = v.open(7, "/disk").unwrap().0;
        v.create(7, disk, "work", fs::FS_KIND_DIR as u64, 0).unwrap();
        file(&mut v, 7, disk, "private", 0);
        let far = v.open(7, "/disk/work").unwrap().0;
        v.clone_session(7, 12, 0).unwrap();
        v.scope(7, far, 12, false).unwrap();
        assert_eq!(names(&v, 12, ROOT_HANDLE), ["disk"]);
        let disk = v.open(12, "/disk").unwrap().0;
        assert_eq!(names(&v, 12, disk), ["work"]);
        assert_eq!(v.walk(12, disk, "private"), Err(FS_E_NOT_FOUND));
        let far = v.open(12, "/disk/work").unwrap().0;
        file(&mut v, 12, far, "new", 0);
        // A file handed over works; a directory opens nothing new.
        v.clone_session(7, 13, 0).unwrap();
        let (letter, home) = (v.open(7, "/home/anna/letters/private").unwrap().0, v.open(7, "/home").unwrap().0);
        v.give(7, letter, 13).unwrap();
        v.scope(7, work, 13, false).unwrap();
        v.give(7, home, 13).unwrap();
        assert_eq!(v.read(13, letter, 0, &mut [0; 8]), Ok(4));
        v.write(13, letter, 0, b"D", 0).unwrap();
        assert_eq!(v.remove(13, letter, 0), Err(FS_E_PERM));
        assert_eq!(names(&v, 13, home), ["anna"]);
        assert_eq!(v.openat(13, home, "bob/file"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.create(13, home, "new", fs::FS_KIND_FILE as u64, 0), Err(FS_E_PERM));
    }

    #[test]
    fn a_given_description_is_paid_for_and_paid_back() {
        let mut v = scoped();
        let note = v.open(7, "/home/anna/work/sub/note").unwrap().0;
        v.description_call(7, note, fs::FS_OP_OFD_INIT, 5).unwrap();
        v.clone_session(7, 13, 0).unwrap();
        let before = v.handle_spent;
        v.give(7, note, 13).unwrap();
        assert!(v.handle_spent >= before + DESCRIPTION_BYTES);
        assert_eq!(v.description_call(13, note, fs::FS_OP_OFD_BEGIN, 0), Ok((5, 0)));
        v.close(13, note).unwrap();
        assert_eq!(v.handle_spent, before);
        assert_eq!(v.description_call(7, note, fs::FS_OP_OFD_BEGIN, 0), Ok((5, 0)), "a closed one holds no claim");
    }

    #[test]
    fn a_place_is_the_directory_not_its_name() {
        let mut v = scoped();
        let anna = v.open(7, "/home/anna").unwrap().0;
        v.rename(7, anna, anna, "work", "done", 0).unwrap();
        assert!(v.open(8, "/home/anna/done/sub/note").is_ok());
        let new = v.create(7, anna, "work", fs::FS_KIND_DIR as u64, 0).unwrap().0;
        file(&mut v, 7, new, "later", 0);
        assert_eq!(v.open(8, "/home/anna/work"), Err(FS_E_NOT_FOUND));
        // The same path in another backing is another directory.
        let disk = v.open(7, "/disk").unwrap().0;
        for dir in ["home", "system"] {
            v.create(7, disk, dir, fs::FS_KIND_DIR as u64, 0).unwrap();
        }
        let before = v.sessions[&8].scope.clone();
        v.rename(7, disk, disk, "system", "gone", 0).unwrap();
        assert_eq!(v.sessions[&8].scope, before);
        assert!(v.open(8, "/system/lib/libc").is_ok());
    }

    #[test]
    fn posix_clone_scopes_the_root_and_preserves_home_and_login() {
        let mut v = vfs();
        v.seed("/system/posix/bin/hello", b"hello", 0).unwrap();
        v.seed("/system/secret", b"secret", 0).unwrap();
        v.seed("/system/posix/home/covered", b"covered", 0).unwrap();
        v.seed("/home/alice/notes", b"alice", 0).unwrap();
        v.seed("/home/bob/notes", b"bob", 0).unwrap();
        v.register_session(7, "system", R_ALL);
        v.grant_labels(7, &["u1001"]).unwrap();
        let bob = v.open(7, "/home/bob").unwrap().0;
        v.xattr_set(7, bob, LABEL_FORK, b"u1001", 0, 0).unwrap();
        v.user_session(8, 1000, 42).unwrap();

        v.clone_view(8, 9, 32, false, true, 0).unwrap();
        assert_eq!(v.session_uid(9), Ok(Some(1000)));
        assert_eq!(v.auth_session(9), Ok(42));
        assert_eq!(v.session_limits(9).unwrap().0, 32);
        assert_eq!(v.open(9, "/bin/hello").unwrap().2, 5);
        assert_eq!(v.open(9, "/system/secret"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.open(9, "/home/covered"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.open(9, "/home/bob/notes"), Err(FS_E_NOT_FOUND));
        let notes = v.open(9, "/home/alice/notes").unwrap().0;
        v.write(9, notes, 5, b"!", 0).unwrap();
        assert_eq!(v.open(8, "/home/alice/notes").unwrap().2, 6);

        v.clone_view(9, 10, 0, true, true, 0).unwrap();
        let notes = v.open(10, "/home/alice/notes").unwrap().0;
        assert_eq!(v.write(10, notes, 0, b"?", 0), Err(FS_E_PERM));
        assert_eq!(v.open(10, "/bin/hello").unwrap().2, 5);
        v.clone_session(9, 11, 0).unwrap();
        assert_eq!(v.open(11, "/bin/hello").unwrap().2, 5);
        assert_eq!(v.open(11, "/system/secret"), Err(FS_E_NOT_FOUND));

        v.register_scoped_session(12, "alice", R_ALL, "/home/alice").unwrap();
        assert_eq!(v.clone_view(12, 13, 0, false, true, 0), Err(FS_E_NOT_FOUND));
        assert!(!v.has_session(13));
    }

    fn labels_hide_entries_from_sessions_without_the_label(native: bool) {
        let ram = if native { RamFs::new() } else { RamFs::new().without_native_forks() };
        let mut v = Vfs::new(alloc::vec![Box::new(ram) as Box<dyn FsBackend>]);
        v.register_session(7, "system", R_ALL);
        v.register_session(8, "srv-auth", R_ALL);
        v.grant_labels(8, &["auth"]).unwrap();
        let (root, _, _) = v.open(8, "/").unwrap();
        let configs = dir(&mut v, 8, root, "configs", 1);
        let public = file(&mut v, 8, configs, "fs.db", 1);
        let private = dir(&mut v, 8, configs, "auth", 2);
        // A label the session lacks cannot be set; its own can.
        v.close(8, public).unwrap();
        let (public7, _, _) = v.open(7, "/configs/fs.db").unwrap();
        assert_eq!(v.xattr_set(7, public7, LABEL_FORK, b"auth", 0, 3), Err(FS_E_PERM));
        assert_eq!(v.xattr_set(8, private, LABEL_FORK, b"bad label", 0, 3), Err(FS_E_PERM));
        v.xattr_set(8, private, LABEL_FORK, b"auth", 0, 3).unwrap();
        // Born inside the labeled directory: inherits the label.
        let db = file(&mut v, 8, private, "users.db", 4);
        v.write(8, db, 0, b"secret", 5).unwrap();
        assert_eq!(v.xattr_get(8, db, LABEL_FORK).unwrap(), b"auth");

        // The holder sees everything.
        let names = |v: &Vfs, brand, h| -> Vec<String> {
            v.readdir(brand, h, 0, 16).unwrap().0.into_iter().map(|e| e.name).collect()
        };
        assert_eq!(names(&v, 8, configs), ["auth", "fs.db"]);
        assert_eq!(v.open(8, "/configs/auth/users.db").unwrap().2, 6);

        // Everyone else: the entry does not exist.
        let (c7, _, _) = v.open(7, "/configs").unwrap();
        assert_eq!(names(&v, 7, c7), ["fs.db"]);
        assert_eq!(v.open(7, "/configs/auth"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.open(7, "/configs/auth/users.db"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.walk(7, c7, "auth"), Err(FS_E_NOT_FOUND));
        let (r7, _, _) = v.open(7, "/").unwrap();
        assert_eq!(v.openat(7, r7, "configs/auth/users.db"), Err(FS_E_NOT_FOUND));
        // No replacing, moving or shadowing it either.
        assert_eq!(v.create(7, c7, "auth", fs::FS_KIND_DIR as u64, 6), Err(fs::FS_E_EXISTS));
        assert_eq!(v.rename(7, c7, c7, "auth", "mine", 7), Err(FS_E_NOT_FOUND));
        let mine = file(&mut v, 7, c7, "mine", 8);
        assert_eq!(v.rename(7, c7, c7, "mine", "auth", 9), Err(fs::FS_E_EXISTS));
        v.close(7, mine).unwrap();
        // A moved labeled file keeps its label.
        let (auth_dir, _, _) = v.open(8, "/configs/auth").unwrap();
        v.rename(8, auth_dir, configs, "users.db", "moved.db", 10).unwrap();
        assert_eq!(v.open(7, "/configs/moved.db"), Err(FS_E_NOT_FOUND));
        assert_eq!(names(&v, 7, c7), ["fs.db", "mine"]);
        assert!(v.open(8, "/configs/moved.db").is_ok());
    }

    #[test]
    fn labels_hide_entries_with_native_forks() {
        labels_hide_entries_from_sessions_without_the_label(true);
    }

    #[test]
    fn labels_hide_entries_with_emulated_forks() {
        labels_hide_entries_from_sessions_without_the_label(false);
    }

    #[test]
    fn emulated_forks_live_hidden_beside_the_file_and_follow_it() {
        let mut v = Vfs::new(alloc::vec![Box::new(RamFs::new().without_native_forks()) as Box<dyn FsBackend>]);
        v.register_session(7, "alice", R_ALL);
        let (root, _, _) = v.open(7, "/").unwrap();
        let bin = dir(&mut v, 7, root, "bin", 1);
        let tool = file(&mut v, 7, bin, "tool", 2);
        assert_eq!(v.write(7, tool, 0, b"\x7fELF", 3).unwrap(), 4);
        assert_eq!(v.xattr_get(7, tool, "nomad.manifest"), Err(FS_E_NOATTR));
        assert_eq!(v.xattr_list(7, tool), Ok(Vec::new()));
        v.xattr_set(7, tool, "nomad.manifest", b"<app name=\"tool\"/>sig", 0, 4).unwrap();
        v.xattr_set(7, tool, "user.tag", b"red", 0, 4).unwrap();
        assert_eq!(v.xattr_set(7, tool, "user.tag", b"x", 1, 4), Err(fs::FS_E_EXISTS));
        assert_eq!(v.xattr_get(7, tool, "nomad.manifest").unwrap(), b"<app name=\"tool\"/>sig");
        v.xattr_set(7, tool, "user.tag", b"blue", 2, 5).unwrap();
        assert_eq!(v.xattr_get(7, tool, "user.tag").unwrap(), b"blue");
        assert_eq!(v.xattr_list(7, tool).unwrap(), ["nomad.manifest", "user.tag"]);

        // Hidden: never listed, never walked to, never created.
        let names: Vec<String> = v.readdir(7, bin, 0, 16).unwrap().0.into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["tool"]);
        assert_eq!(v.stat(7, bin).unwrap().stat.size, 1, "the fork home is not an entry");
        let listed = v.readdir(7, root, 0, 16).unwrap().0;
        assert_eq!(listed.iter().find(|e| e.name == "bin").unwrap().stat.size, 1);
        assert_eq!(v.open(7, "/bin/.forks/tool/user.tag"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.walk(7, bin, FORK_DIR), Err(FS_E_NOT_FOUND));
        assert_eq!(v.create(7, bin, FORK_DIR, fs::FS_KIND_DIR as u64, 6), Err(FS_E_BAD_PATH));

        // A rename carries the forks; a rename over a file drops the
        // victim's.
        let other = file(&mut v, 7, root, "other", 7);
        v.xattr_set(7, other, "user.tag", b"victim", 0, 7).unwrap();
        v.rename(7, bin, root, "tool", "other", 8).unwrap();
        let (moved, _, _) = v.open(7, "/other").unwrap();
        assert_eq!(v.xattr_get(7, moved, "user.tag").unwrap(), b"blue");
        assert_eq!(v.xattr_get(7, moved, "nomad.manifest").unwrap(), b"<app name=\"tool\"/>sig");

        // A new file of the old name starts bare.
        let again = file(&mut v, 7, bin, "tool", 9);
        assert_eq!(v.xattr_list(7, again), Ok(Vec::new()));

        // Removing the last fork leaves nothing behind; a directory
        // whose only content is fork homes is empty to its owner.
        let (bin_again, _, _) = v.open(7, "/bin").unwrap();
        v.xattr_set(7, again, "user.tag", b"x", 0, 10).unwrap();
        v.remove(7, again, 11).unwrap();
        v.remove(7, bin_again, 12).unwrap();
        assert_eq!(v.open(7, "/bin"), Err(FS_E_NOT_FOUND));

        // Remove the moved file: its forks go too (a new one is bare).
        v.remove(7, moved, 13).unwrap();
        let fresh = file(&mut v, 7, root, "other", 14);
        assert_eq!(v.xattr_get(7, fresh, "user.tag"), Err(FS_E_NOATTR));
        let names: Vec<String> = v.readdir(7, root, 0, 16).unwrap().0.into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["other"]);
    }

    #[test]
    fn open_create_write_read_remove_round_trip() {
        let mut v = vfs();
        v.register_session(7, "alice", R_ALL);
        let (root, _, _) = v.open(7, "/").unwrap();

        let docs = dir(&mut v, 7, root, "docs", 10);
        let f = file(&mut v, 7, docs, "hello.txt", 11);
        // Born open: WRITE needs no open dance.
        assert_eq!(v.write(7, f, 0, b"hi there", 12).unwrap(), 8);

        let st = v.stat(7, f).unwrap();
        assert_eq!(st.name, "hello.txt");
        assert_eq!(st.stat.size, 8);
        assert_eq!(st.stat.kind, Kind::File);

        let mut buf = [0u8; 100];
        assert_eq!(v.read(7, f, 0, &mut buf).unwrap(), 8);
        assert_eq!(&buf[..8], b"hi there");

        // OPEN by full path — the atomic fast path.
        let (f2, _, size) = v.open(7, "/docs/hello.txt").unwrap();
        assert_eq!(size, 8);
        // CLOSE retires only its own handle.
        v.close(7, f2).unwrap();
        assert_eq!(v.read(7, f2, 0, &mut buf), Err(FS_E_BAD_HANDLE));
        assert_eq!(v.read(7, f, 0, &mut buf).unwrap(), 8);

        v.remove(7, f, 13).unwrap();
        assert_eq!(v.open(7, "/docs/hello.txt"), Err(FS_E_NOT_FOUND));
    }

    #[test]
    fn walk_steps_and_refuses() {
        let mut v = vfs();
        v.register_session(7, "a", R_ALL);
        let (root, _, _) = v.open(7, "/").unwrap();
        let docs = dir(&mut v, 7, root, "docs", 1);
        let f = file(&mut v, 7, docs, "f", 1);

        let (h, qid) = v.walk(7, root, "docs").unwrap();
        assert_eq!(fs::unpack_qid(qid).0, fs::FS_KIND_DIR);
        let (f2, _) = v.walk(7, h, "f").unwrap();
        // Dot names and path shapes refuse.
        assert_eq!(v.walk(7, root, "."), Err(FS_E_BAD_PATH));
        assert_eq!(v.walk(7, root, ".."), Err(FS_E_BAD_PATH));
        assert_eq!(v.walk(7, root, "a/b"), Err(FS_E_BAD_PATH));
        // A missing step, and a step through a file.
        assert_eq!(v.walk(7, root, "nope"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.walk(7, f2, "x"), Err(fs::FS_E_NOT_DIR));
        // OPEN with dot components refuses too.
        assert_eq!(v.open(7, "/docs/../f"), Err(FS_E_BAD_PATH));
        // The source handle stays valid after a walk (newfid discipline).
        let (_, _) = v.walk(7, h, "f").unwrap();
        assert!(v.stat(7, h).is_ok());
        // Walked handles are born open as well.
        assert_eq!(v.write(7, f, 0, b"x", 2).unwrap(), 1);
    }

    #[test]
    fn v4_symlink_targets_walk_whole_paths() {
        // The tree: /dirs/d1/d2/leaf holds the payload. The links:
        // /jump → "/dirs/d1" (absolute multi-component target),
        // /back → "dirs/d1/d2" (relative multi-component, against the
        // link's parent the root), /reld → "dirs" (the v3
        // single-component shape, still first-class).
        let mut v = vfs();
        v.register_session(1, "alice", R_ALL);
        let dirs = dir(&mut v, 1, 0, "dirs", 0);
        let d1 = dir(&mut v, 1, dirs, "d1", 0);
        let d2 = dir(&mut v, 1, d1, "d2", 0);
        let leaf = file(&mut v, 1, d2, "leaf", 0);
        v.write(1, leaf, 0, b"v4-payload", 1).unwrap();
        v.create_symlink(1, 0, "jump", "/dirs/d1", 0).unwrap();
        v.create_symlink(1, 0, "back", "dirs/d1/d2", 0).unwrap();
        v.create_symlink(1, 0, "reld", "dirs", 0).unwrap();
        // The INTERMEDIATE walks follow the whole-path targets: the
        // absolute one, the relative multi-component one, the v3 one.
        for path in ["/jump/d2/leaf", "/back/leaf", "/reld/d1/d2/leaf"] {
            let (h, _, size) = v.open(1, path).unwrap();
            assert_eq!(size, 10, "the payload's size through {path}");
            let mut out = [0u8; 16];
            assert_eq!(v.read(1, h, 0, &mut out).unwrap(), 10);
            assert_eq!(&out[..10], b"v4-payload");
        }
        // The FINAL component stays unfollowed (the server's boundary
        // rule — the client's POSIX half owns the trailing follow):
        // open("/jump") answers the LINK's own shape.
        let (_, _, size) = v.open(1, "/jump").unwrap();
        assert_eq!(size, "/dirs/d1".len() as u64);
        // B.1 (2026-12-12): a dot-bearing BODY is legal — ".." steps
        // to the physical parent (the root is its own floor), "." skips.
        let up = dir(&mut v, 1, 0, "up", 0);
        let upleaf = file(&mut v, 1, up, "leaf", 0);
        v.write(1, upleaf, 0, b"up-payload", 1).unwrap();
        v.create_symlink(1, 0, "dots", "../up", 0).unwrap();
        v.create_symlink(1, dirs, "upd", "../up", 0).unwrap();
        let (h, _, _) = v.open(1, "/dots/leaf").unwrap();
        let mut out = [0u8; 16];
        assert_eq!(v.read(1, h, 0, &mut out).unwrap(), 10);
        assert_eq!(&out[..10], b"up-payload");
        // The link inside /dirs: ".." climbs to the root, then up.
        let (h2, _, _) = v.open(1, "/dirs/upd/leaf").unwrap();
        assert_eq!(v.read(1, h2, 0, &mut out).unwrap(), 10);
        assert_eq!(&out[..10], b"up-payload");
        // A loop bites only when FOLLOWED (the intermediate use);
        // the final use answers the link's own shape.
        v.create_symlink(1, 0, "p", "/q", 0).unwrap();
        v.create_symlink(1, 0, "q", "/p", 0).unwrap();
        assert_eq!(v.open(1, "/p/leaf").map(|_| ()), Err(fs::FS_E_BAD_PATH));
        assert!(v.open(1, "/p").is_ok());
    }

    #[test]
    fn root_pivot_moves_boot_to_boot_prefix_and_back() {
        let mut boot = RamFs::new();
        let f = boot.create(boot.root(), "boot-file", Kind::File, "op", 0).unwrap();
        boot.write(f, 0, b"boot", 1).unwrap();
        let mut disk = RamFs::new();
        let sys = disk.create(disk.root(), "system", Kind::Dir, "op", 0).unwrap();
        let ld = disk.create(sys, "ld", Kind::File, "op", 0).unwrap();
        disk.write(ld, 0, b"elf", 1).unwrap();

        let mut backends: Vec<Box<dyn FsBackend>> = Vec::new();
        backends.push(Box::new(boot));
        backends.push(ramfs());
        let mut v = Vfs::new(backends);
        v.bind("/tmp", "/", 1).unwrap();
        let guid = [7u8; 16];
        v.set_root_volume(guid);
        assert!(!v.wants_root(None));
        assert!(!v.wants_root(Some([8u8; 16])));
        assert!(v.wants_root(Some(guid)));

        let backend = v.mount_root("usb.2", Box::new(disk));
        assert_eq!(v.root_backend(), Some(backend));
        assert!(!v.wants_root(Some(guid)));
        v.register_session(1, "alice", R_ALL);
        let mut buf = [0u8; 8];
        let (h, _, _) = v.open(1, "/system/ld").unwrap();
        assert_eq!(v.read(1, h, 0, &mut buf).unwrap(), 3);
        v.close(1, h).unwrap();
        let (h, _, _) = v.open(1, "/boot/boot-file").unwrap();
        assert_eq!(v.read(1, h, 0, &mut buf).unwrap(), 4);
        v.close(1, h).unwrap();
        assert!(v.open(1, "/usb.2/system/ld").is_ok());
        assert_eq!(v.ns.resolve("/tmp/x").unwrap().0.backend, 1);

        // The volume leaves: the boot set is `//` again.
        v.register_session(1, "alice", R_ALL);
        v.unmount_media(backend, false).unwrap();
        assert_eq!(v.root_backend(), None);
        assert!(v.open(1, "/boot-file").is_ok());
        assert!(v.open(1, "/system/ld").is_err());
        assert!(v.wants_root(Some(guid)));
    }

    /// A medium leaves and another takes its backend slot: no UMOUNT may
    /// bring the old index back, and the layers that stay keep working.
    #[test]
    fn a_departed_medium_leaves_the_mount_stacks() {
        let volume = |name: &str| -> Box<dyn FsBackend> {
            let mut fs = RamFs::new();
            fs.create(fs.root(), name, Kind::Dir, "op", 0).unwrap();
            Box::new(fs)
        };
        let mut v = Vfs::new(alloc::vec![volume("point")]);
        v.seed("/data/sub/f", b"x", 0).unwrap();
        let usb = v.mount_media("usb", volume("old"));
        v.register_session(1, "alice", R_ALL);
        let dir = |v: &mut Vfs, path: &str| v.open(1, path).unwrap().0;

        // /usb: the volume under an overlay. /point: data, the medium,
        // data/sub — the medium in the middle of the stack. /data/sub:
        // the medium on top.
        let (data, sub, media) = (dir(&mut v, "/data"), dir(&mut v, "/data/sub"), dir(&mut v, "/usb"));
        v.mount(1, data, "/usb").unwrap();
        v.mount(1, data, "/point").unwrap();
        v.mount(1, media, "/point").unwrap();
        v.mount(1, sub, "/point").unwrap();
        v.mount(1, data, "/data/sub").unwrap();
        v.mount(1, media, "/data/sub").unwrap();
        // UMOUNT refuses while a handle is open under the point.
        v.close(1, data).unwrap();
        v.close(1, sub).unwrap();

        v.unmount_media(usb, false).unwrap();
        assert_eq!(v.mount_media("other", volume("secret")), usb, "the slot is reused");

        // The top layer went with the medium; the one below is back.
        let h = dir(&mut v, "/data/sub/sub");
        v.close(1, h).unwrap();
        v.umount(1, "/data/sub").unwrap();
        assert_eq!(v.umount(1, "/data/sub"), Err(FS_E_NOT_FOUND));
        let h = dir(&mut v, "/point/f");
        v.close(1, h).unwrap();
        v.umount(1, "/point").unwrap();
        let h = dir(&mut v, "/point/sub");
        v.close(1, h).unwrap();
        v.umount(1, "/point").unwrap();
        assert_eq!(v.umount(1, "/point"), Err(FS_E_NOT_FOUND));
        v.umount(1, "/usb").unwrap();
        for path in ["/usb/secret", "/point/secret", "/data/sub/secret", "/usb"] {
            assert_eq!(v.open(1, path).err(), Some(FS_E_NOT_FOUND), "{path}");
        }
        assert!(v.open(1, "/data/sub/f").is_ok());
    }

    #[test]
    fn mounts_switch_backings_on_walk() {
        // backend 1 holds /remote/net/tcp/stats; bound at /net.
        let mut b1 = RamFs::new();
        let remote = b1.create(b1.root(), "remote", Kind::Dir, "op", 0).unwrap();
        let net = b1.create(remote, "net", Kind::Dir, "op", 0).unwrap();
        let tcp = b1.create(net, "tcp", Kind::Dir, "op", 0).unwrap();
        let f = b1.create(tcp, "stats", Kind::File, "op", 0).unwrap();
        b1.write(f, 0, b"net-side", 1).unwrap();

        let mut backends: Vec<Box<dyn FsBackend>> = Vec::new();
        backends.push(ramfs());
        backends.push(Box::new(b1));
        let mut v = Vfs::new(backends);
        v.bind("/net", "/remote/net", 1).unwrap();
        v.register_session(1, "alice", R_ALL);

        // OPEN through the mount: the atomic path crosses bindings.
        let (h, _, _) = v.open(1, "/net/tcp/stats").unwrap();
        let mut buf = [0u8; 32];
        assert_eq!(v.read(1, h, 0, &mut buf).unwrap(), 8);
        assert_eq!(&buf[..8], b"net-side");

        // Step-by-step: WALK crosses at the mount component.
        let (root, _, _) = v.open(1, "/").unwrap();
        let net_h = v.walk(1, root, "net").unwrap().0;
        let tcp_h = v.walk(1, net_h, "tcp").unwrap().0;
        let stats = v.walk(1, tcp_h, "stats").unwrap().0;
        assert_eq!(v.read(1, stats, 0, &mut buf).unwrap(), 8);

        // The readdir of "/" surfaces the mount: backend 0 is empty, so
        // the only entry is the mount's name with the target root's
        // stat (a dir with one child).
        let (entries, next) = v.readdir(1, root, 0, 64).unwrap();
        assert_eq!(next, FS_READDIR_END);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "net");
        assert_eq!(entries[0].stat.kind, Kind::Dir);
        assert_eq!(entries[0].stat.size, 1); // /remote/net's child count

        // Creating under the mounted tree lands in backend 1 and is
        // visible through the mount.
        let newf = file(&mut v, 1, tcp_h, "log", 5);
        v.write(1, newf, 0, b"entry", 6).unwrap();
        let (h, _, _) = v.open(1, "/net/tcp/log").unwrap();
        assert_eq!(v.read(1, h, 0, &mut buf).unwrap(), 5);
    }

    #[test]
    fn mounts_replace_children_and_nest() {
        // backend 0 has a real child "net" (a FILE — the mount shadows
        // it); backend 2 nests under /net/tcp.
        let mut b0 = RamFs::new();
        let real = b0.create(b0.root(), "net", Kind::File, "op", 0).unwrap();
        b0.write(real, 0, b"stale", 1).unwrap();

        let mut b1 = RamFs::new();
        let remote = b1.create(b1.root(), "remote", Kind::Dir, "op", 0).unwrap();
        let net = b1.create(remote, "net", Kind::Dir, "op", 0).unwrap();
        b1.create(net, "udp", Kind::Dir, "op", 0).unwrap();

        let mut b2 = RamFs::new();
        let z = b2.create(b2.root(), "0", Kind::File, "op", 0).unwrap();
        b2.write(z, 0, b"tcp-side", 1).unwrap();

        let mut backends: Vec<Box<dyn FsBackend>> = Vec::new();
        backends.push(Box::new(b0));
        backends.push(Box::new(b1));
        backends.push(Box::new(b2));
        let mut v = Vfs::new(backends);
        v.bind("/net", "/remote/net", 1).unwrap();
        v.bind("/net/tcp", "/", 2).unwrap();
        v.register_session(1, "a", R_ALL);

        // readdir "/": the mount's "net" replaces the real file entry.
        let (root, _, _) = v.open(1, "/").unwrap();
        let (entries, _) = v.readdir(1, root, 0, 64).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "net");
        assert_eq!(entries[0].stat.kind, Kind::Dir); // the mount, not the stale file

        // OPEN "/net" hands out the mount's root (a dir), not the file.
        let (net_h, _, size) = v.open(1, "/net").unwrap();
        assert_eq!(size, 1); // /remote/net's child: udp

        // The nested mount wins on its subtree.
        let (h, _, _) = v.open(1, "/net/tcp/0").unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(v.read(1, h, 0, &mut buf).unwrap(), 8);
        assert_eq!(&buf[..8], b"tcp-side");

        // /net/udp stays in backend 1.
        let (udp, _, _) = v.open(1, "/net/udp").unwrap();
        let st = v.stat(1, udp).unwrap();
        assert_eq!(st.stat.kind, Kind::Dir);

        // readdir of /net shows udp (backend 1) + tcp (the nested
        // mount, with backend 2's root stat — one child "0").
        let (entries, _) = v.readdir(1, net_h, 0, 64).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["tcp", "udp"]);
        assert_eq!(entries[0].stat.size, 1); // backend 2's root: child "0"
        assert_eq!(entries[1].stat.size, 0); // udp: empty
    }

    #[test]
    fn namespace_outranks_the_backing() {
        let mut v = vfs();
        v.bind("/net", "/", 0).unwrap(); // same backing, second mount point
        v.register_session(1, "a", R_ALL);
        let (root, _, _) = v.open(1, "/").unwrap();
        // Creating the mountpoint's name refuses (it would be shadowed).
        assert_eq!(v.create(1, root, "net", fs::FS_KIND_DIR as u64, 1), Err(FS_E_BAD_PATH));
        // Removing through a mount refuses (a binding sits on it).
        let (net_h, _, _) = v.open(1, "/net").unwrap();
        assert_eq!(v.remove(1, net_h, 1), Err(FS_E_BAD_PATH));
        // The root itself refuses.
        assert_eq!(v.remove(1, root, 1), Err(FS_E_BAD_PATH));
        // Creating *around* the mount is fine — and visible under both
        // paths (the same backing, two prefixes).
        let docs = dir(&mut v, 1, root, "docs", 1);
        let f = file(&mut v, 1, docs, "f", 1);
        let (h, _, _) = v.open(1, "/net/docs/f").unwrap();
        assert!(h > 0);
        // Removing a node *under* a mount is fine too (the binding is
        // deeper than the node, not on it).
        assert!(v.remove(1, f, 2).is_ok());
    }

    #[test]
    fn brands_isolate_and_rights_refuse() {
        let mut v = vfs();
        v.register_session(1, "alice", R_ALL);
        v.register_session(2, "bob", R_READ);
        let (root_a, _, _) = v.open(1, "/").unwrap();
        let f = file(&mut v, 1, root_a, "f", 1);
        v.write(1, f, 0, b"data", 2).unwrap();

        // Bob reads the same tree, but alice's handle does not resolve
        // in his session (the handle table is per-brand).
        assert_eq!(v.read(2, f, 0, &mut [0u8; 4]), Err(FS_E_BAD_HANDLE));
        let (root_b, _, _) = v.open(2, "/").unwrap();
        let (fb, _, size) = v.open(2, "/f").unwrap();
        assert_eq!(size, 4);

        // Bob's rights: read-only.
        assert_eq!(v.write(2, fb, 0, b"x", 3), Err(FS_E_PERM));
        assert_eq!(v.create(2, root_b, "g", fs::FS_KIND_FILE as u64, 3), Err(FS_E_PERM));
        assert_eq!(v.remove(2, fb, 3), Err(FS_E_PERM));

        // Alice's handles still work in hers.
        assert_eq!(v.read(1, f, 0, &mut [0u8; 4]).unwrap(), 4);
        // An unknown brand is a bad handle.
        assert_eq!(v.open(99, "/"), Err(FS_E_BAD_HANDLE));
    }

    #[test]
    fn readdir_paginates_by_cookie() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        let (root, _, _) = v.open(1, "/").unwrap();
        for n in ["b", "a", "c"] {
            file(&mut v, 1, root, n, 1);
        }
        let (page, next) = v.readdir(1, root, 0, 2).unwrap();
        // The cookie names the last served entry — an identity (plan
        // #5), opaque to the client, stable across growth/shrinkage.
        assert_ne!(next, FS_READDIR_END);
        let names: Vec<&str> = page.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        let (page, next) = v.readdir(1, root, next, 2).unwrap();
        assert_eq!(next, FS_READDIR_END);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].name, "c");
        // The anchor vanished (the listing thinned, or the cookie is
        // garbage): restart from the head — duplicates possible, a lost
        // tail never (plan #5's own trade).
        let (page, next) = v.readdir(1, root, 99, 2).unwrap();
        assert_eq!(page.len(), 2);
        assert_ne!(next, FS_READDIR_END);
    }

    #[test]
    fn stat_idents_are_content_addressed() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        let (root, _, _) = v.open(1, "/").unwrap();
        let a = file(&mut v, 1, root, "a", 1);
        let b = file(&mut v, 1, root, "b", 1);
        v.write(1, a, 0, b"one", 2).unwrap();
        v.write(1, b, 0, b"one", 2).unwrap();
        assert_eq!(v.stat(1, a).unwrap().stat.ident, v.stat(1, b).unwrap().stat.ident);

        // The directory's Merkle root moves when a child changes...
        let root_ident = v.stat(1, root).unwrap().stat.ident;
        v.write(1, b, 0, b"two", 3).unwrap();
        assert_ne!(v.stat(1, root).unwrap().stat.ident, root_ident);
        // ...and returns when the content returns (write never
        // truncates — equal-length rewrites land on identical bytes).
        v.write(1, b, 0, b"one", 4).unwrap();
        assert_eq!(v.stat(1, root).unwrap().stat.ident, root_ident);
    }

    #[test]
    fn dropped_sessions_take_their_handles() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        let (h, _, _) = v.open(1, "/").unwrap();
        assert!(h > 0);
        assert!(v.drop_session(1));
        assert_eq!(v.open(1, "/"), Err(FS_E_BAD_HANDLE));
        assert!(!v.drop_session(1));
    }

    #[test]
    fn versions_bump_and_qids_track_them() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        let (root, _, _) = v.open(1, "/").unwrap();
        let f = file(&mut v, 1, root, "f", 1);
        let st0 = v.stat(1, f).unwrap();
        v.write(1, f, 0, b"x", 2).unwrap();
        let st1 = v.stat(1, f).unwrap();
        assert_eq!(st1.stat.version, st0.stat.version + 1);
        // The dir's version bumped when the child appeared.
        let root_st = v.stat(1, root).unwrap();
        assert_eq!(root_st.stat.version, 1);
    }

    #[test]
    fn the_read_only_gate_is_eras_not_backings() {
        // The ConstFS replacement: mode 1 is a policy word over the
        // seeded RamFs. The mutation plane refuses wholesale; the read
        // plane and the navigation plane stay live; bind/unbind (Init's
        // wiring) stay live — they are not the mutation plane.
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        v.seed("/boot/hello.txt", b"boot bytes", 0).unwrap();
        let (root, _, _) = v.open(1, "/").unwrap();
        let (f, _, size) = v.open(1, "/boot/hello.txt").unwrap();
        assert_eq!(size, 10);

        v.set_read_only(true);
        assert_eq!(v.write(1, f, 0, b"x", 1), Err(FS_E_READ_ONLY));
        assert_eq!(
            v.create(1, root, "g", fs::FS_KIND_FILE as u64, 1),
            Err(FS_E_READ_ONLY)
        );
        assert_eq!(v.remove(1, f, 1), Err(FS_E_READ_ONLY));
        // Reads, walks and stats sail through the gate.
        let mut buf = [0u8; 16];
        assert_eq!(v.read(1, f, 0, &mut buf).unwrap(), 10);
        assert_eq!(&buf[..10], b"boot bytes");
        assert!(v.stat(1, root).is_ok());
        assert_eq!(v.walk(1, root, "boot").is_ok(), true);
        // Bind/unbind are the wiring, not the mutation plane.
        assert!(v.bind("/mnt", "/", 0).is_ok());

        // The disk era clears the word; the mutation plane returns.
        v.set_read_only(false);
        assert_eq!(v.write(1, f, 0, b"disk era", 2).unwrap(), 8);
    }

    #[test]
    fn seed_grows_parents_and_refuses_bad_paths() {
        let mut v = vfs();
        v.seed("/drv/ahci/ahci.drv", b"{}", 7).unwrap();
        v.register_session(1, "a", R_ALL);
        let (_, _, size) = v.open(1, "/drv/ahci/ahci.drv").unwrap();
        assert_eq!(size, 2);

        // Re-seeding the same path refuses EXISTS (the boot bookkeeping
        // is append-only; a loader that names one file twice is a bug).
        assert_eq!(v.seed("/drv/ahci/ahci.drv", b"{}", 8), Err(FS_E_EXISTS));
        // Dot components and the empty path refuse.
        assert_eq!(v.seed("/a/../b", b"x", 9), Err(FS_E_BAD_PATH));
        assert_eq!(v.seed("/", b"x", 9), Err(FS_E_BAD_PATH));
        // A second file in the grown tree shares the parents.
        v.seed("/drv/ahci/ahci.elf", b"elf", 9).unwrap();
        let (_, _, size) = v.open(1, "/drv/ahci/ahci.elf").unwrap();
        assert_eq!(size, 3);
    }

    // -----------------------------------------------------------------
    // v3: open references, the POSIX primitives, symlinks
    // -----------------------------------------------------------------

    /// The unlink discipline end to end: REMOVE detaches now, the
    /// payload survives for every handle that still names it, and the
    /// LAST close reclaims the slot (observed through statvfs — the
    /// reclamation contract's honest introspection point).
    #[test]
    fn open_references_pin_the_payload_until_the_last_close() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        let (root, _, _) = v.open(1, "/").unwrap();
        let sv0 = v.statvfs(1, root).unwrap();
        assert_eq!(sv0.nodes_total, 1, "the root slot alone");
        assert_eq!(sv0.nodes_free, 0);

        let f = file(&mut v, 1, root, "f", 1); // born-open reference 1
        v.write(1, f, 0, b"payload", 2).unwrap();
        let (f2, _, _) = v.open(1, "/f").unwrap(); // reference 2
        let (f3, _, _) = v.open(1, "/f").unwrap(); // reference 3
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.nodes_total, 2);

        // The unlink: the dentry detaches, the creating handle clunks,
        // the two other references keep the node (and its payload) —
        // nothing is freed yet.
        v.remove(1, f, 3).unwrap();
        assert_eq!(v.stat(1, f), Err(FS_E_BAD_HANDLE), "the clunk took");
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.nodes_total, 2, "the detached node is not reclaimed");
        assert_eq!(sv.nodes_free, 0, "two references hold it");
        assert_eq!(v.open(1, "/f"), Err(FS_E_NOT_FOUND), "the name is gone");

        // Detached but alive: every POSIX plane works through the
        // surviving handles — read, write, stat (size follows).
        let mut buf = [0u8; 16];
        assert_eq!(v.read(1, f2, 0, &mut buf).unwrap(), 7);
        assert_eq!(&buf[..7], b"payload");
        assert_eq!(v.write(1, f3, 7, b"!", 4).unwrap(), 1);
        assert_eq!(v.stat(1, f2).unwrap().stat.size, 8);

        // The last close reclaims: the release verb fires, the slot
        // joins the free list, and the next creation reuses it.
        v.close(1, f2).unwrap();
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.nodes_free, 0, "one reference left");
        v.close(1, f3).unwrap();
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.nodes_free, 1, "the slot was reclaimed on the last close");
        let g = file(&mut v, 1, root, "g", 5);
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.nodes_total, 2, "the freed slot was reused, not grown");
        assert_eq!(sv.nodes_free, 0);
        let _ = g;
    }

    /// Session teardown (drop and re-register) is a fid death for every
    /// handle the session held — each an open reference, released.
    #[test]
    fn session_teardown_releases_the_open_references() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        v.register_session(2, "b", R_READ); // the observer session
        let (root2, _, _) = v.open(2, "/").unwrap();

        let (root1, _, _) = v.open(1, "/").unwrap();
        let fc = file(&mut v, 1, root1, "f", 1); // born open: the create's own reference
        let (f1, _, _) = v.open(1, "/f").unwrap(); // a second reference
        let sv = v.statvfs(2, root2).unwrap();
        assert_eq!(sv.nodes_total, 2);
        assert_eq!(sv.nodes_free, 0);

        // Detach (the POSIX unlink): the open handle pins the payload —
        // REMOVE clunks its own handle, the create's reference still
        // holds the node alive.
        v.remove(1, f1, 3).unwrap();
        let sv = v.statvfs(2, root2).unwrap();
        assert_eq!(sv.nodes_total, 2, "detached, still referenced");
        assert_eq!(sv.nodes_free, 0);
        v.close(1, fc).unwrap(); // the last reference: reclaim
        let sv = v.statvfs(2, root2).unwrap();
        assert_eq!(sv.nodes_total, 2, "the slot stays planted, reusable");
        assert_eq!(sv.nodes_free, 1);

        // An attached node stays planted through a teardown: names hold
        // nodes, references only pin payloads.
        file(&mut v, 1, root1, "f", 4);
        let (f1, _, _) = v.open(1, "/f").unwrap();

        // Drop: both fids of session 1 die. The attached file's node
        // stays planted (its name holds it); only the references go.
        assert!(v.drop_session(1));
        let sv = v.statvfs(2, root2).unwrap();
        assert_eq!(sv.nodes_total, 2, "the attached node stays planted");
        assert_eq!(sv.nodes_free, 0);

        // Re-register resets the handle space the same way (the old
        // fids' references release — no observable slot change here,
        // the names still hold everything).
        v.register_session(1, "a2", R_ALL);
        let (root1, _, _) = v.open(1, "/").unwrap();
        v.remove(1, root1, 5).unwrap_err(); // the root never detaches
        let g = file(&mut v, 1, root1, "g", 6);
        v.remove(1, g, 7).unwrap(); // REMOVE clunks: detach + reclaim
        let sv = v.statvfs(2, root2).unwrap();
        assert_eq!(sv.nodes_total, 3, "root + the attached f + g's freed slot counted");
        assert_eq!(sv.nodes_free, 1, "g's slot was reclaimed at its remove");
        let _ = f1;
    }

    /// DUP aliases the same Fid — the reference count grows, so the
    /// unlinked file lives until the LAST alias closes; the alias
    /// requires R_READ (a use, not an authority grant).
    #[test]
    fn dup_aliases_the_fid_and_shares_the_unlink_lifetime() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        v.register_session(2, "w", R_WRITE); // no R_READ: dup refuses
        let (root, _, _) = v.open(1, "/").unwrap();
        let f = file(&mut v, 1, root, "f", 1);
        v.write(1, f, 0, b"aliased", 2).unwrap();
        assert_eq!(v.dup(2, f), Err(FS_E_PERM), "dup is a read");

        let alias = v.dup(1, f).unwrap();
        // The alias reads the same node (and its generation captured).
        let mut buf = [0u8; 8];
        assert_eq!(v.read(1, alias, 0, &mut buf).unwrap(), 7);
        assert_eq!(&buf[..7], b"aliased");

        // The unlink through one handle: the alias keeps the payload.
        v.remove(1, f, 3).unwrap();
        assert_eq!(v.read(1, alias, 0, &mut buf).unwrap(), 7, "detached alive");
        // The last close reclaims.
        v.close(1, alias).unwrap();
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.nodes_free, 1, "released on the last alias's close");
    }

    /// OPENAT: OPEN's reply shape, WALK's step semantics — relative
    /// paths, mount crossings, symlink dir arguments, and the boundary
    /// refusals (leading `/`, dot components, empty).
    #[test]
    fn openat_steps_and_refuses_the_boundary_shapes() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        let (root, _, _) = v.open(1, "/").unwrap();
        let docs = dir(&mut v, 1, root, "docs", 1);
        let f = file(&mut v, 1, docs, "hello.txt", 2);
        v.write(1, f, 0, b"rel", 3).unwrap();

        // The relative path, multi-component: OPEN's reply shape.
        let (h, qid, size) = v.openat(1, root, "docs/hello.txt").unwrap();
        assert_eq!(size, 3);
        assert_eq!(fs::unpack_qid(qid).0, fs::FS_KIND_FILE);
        let mut buf = [0u8; 4];
        assert_eq!(v.read(1, h, 0, &mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"rel");

        // The boundary shapes refuse — the walk plane's rule, the
        // server refuses, it does not lexically normalize.
        assert_eq!(v.openat(1, root, "/docs/hello.txt"), Err(FS_E_BAD_PATH));
        assert_eq!(v.openat(1, root, "docs/../docs/hello.txt"), Err(FS_E_BAD_PATH));
        assert_eq!(v.openat(1, root, "."), Err(FS_E_BAD_PATH));
        assert_eq!(v.openat(1, root, ""), Err(FS_E_BAD_PATH));
        // A missing step is not-found, a step through a file not-dir.
        assert_eq!(v.openat(1, root, "docs/nope"), Err(FS_E_NOT_FOUND));
        assert_eq!(v.openat(1, docs, "hello.txt/x"), Err(fs::FS_E_NOT_DIR));
        // The source handle must resolve (and validate).
        assert_eq!(v.openat(1, 999, "x"), Err(FS_E_BAD_HANDLE));

        // Symlink dir arguments resolve (the backing's rule): a link
        // to a directory walks through.
        v.create_symlink(1, root, "dlink", "docs", 4).unwrap();
        let (h2, _, size2) = v.openat(1, root, "dlink/hello.txt").unwrap();
        assert_eq!(size2, 3);
        let _ = h2;
        // ...a link to a FILE as an intermediate step is a step through
        // a file (the walk's error word, not a resolution).
        let f2 = file(&mut v, 1, root, "plain", 5);
        v.create_symlink(1, root, "flink", "plain", 6).unwrap();
        assert_eq!(v.openat(1, root, "flink/anything"), Err(fs::FS_E_NOT_DIR));
        let _ = f2;
    }

    /// OPENAT crosses mount bindings like WALK does — both when the
    /// walk descends into a mount and when it starts from a handle
    /// already inside one.
    #[test]
    fn openat_crosses_mounts_like_walk() {
        // backend 1 holds /remote/net/tcp/stats; bound at /net.
        let mut b1 = RamFs::new();
        let remote = b1.create(b1.root(), "remote", Kind::Dir, "op", 0).unwrap();
        let net = b1.create(remote, "net", Kind::Dir, "op", 0).unwrap();
        let tcp = b1.create(net, "tcp", Kind::Dir, "op", 0).unwrap();
        let f = b1.create(tcp, "stats", Kind::File, "op", 0).unwrap();
        b1.write(f, 0, b"net-side", 1).unwrap();

        let mut backends: Vec<Box<dyn FsBackend>> = Vec::new();
        backends.push(ramfs());
        backends.push(Box::new(b1));
        let mut v = Vfs::new(backends);
        v.bind("/net", "/remote/net", 1).unwrap();
        v.register_session(1, "alice", R_ALL);

        // Descend into the mount from the root, multi-component.
        let (root, _, _) = v.open(1, "/").unwrap();
        let (h, _, size) = v.openat(1, root, "net/tcp/stats").unwrap();
        assert_eq!(size, 8);
        let mut buf = [0u8; 8];
        assert_eq!(v.read(1, h, 0, &mut buf).unwrap(), 8);
        assert_eq!(&buf, b"net-side");

        // Start from a handle already inside the mount.
        let (net_h, _, _) = v.open(1, "/net").unwrap();
        let (h2, _, size2) = v.openat(1, net_h, "tcp/stats").unwrap();
        assert_eq!(size2, 8);
        assert_eq!(v.read(1, h2, 0, &mut buf).unwrap(), 8);
    }

    /// RENAME with the POSIX semantics: same-backing moves (same- and
    /// cross-directory), open handles keep their payload, the replaced
    /// target detaches-until-released; cycles, non-empty dirs,
    /// cross-backend moves, mount names and rights refuse.
    #[test]
    fn rename_moves_within_a_backing_with_posix_semantics() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        v.register_session(2, "r", R_READ); // no R_REMOVE/R_CREATE
        let (root, _, _) = v.open(1, "/").unwrap();
        let sv0 = v.statvfs(1, root).unwrap();
        let d1 = dir(&mut v, 1, root, "d1", 1);
        let d2 = dir(&mut v, 1, root, "d2", 1);
        let f = file(&mut v, 1, d1, "f", 2);
        v.write(1, f, 0, b"moved-alive", 3).unwrap();

        // Rights first: the move is REMOVE on the source parent plus
        // CREATE on the target parent.
        assert_eq!(v.rename(2, d1, d2, "f", "g", 4), Err(FS_E_PERM));

        // The move: the file's open handle survives it, the name
        // follows.
        let (fh, _, size) = v.open(1, "/d1/f").unwrap();
        assert_eq!(size, 11);
        v.rename(1, d1, d2, "f", "g", 4).unwrap();
        assert_eq!(v.open(1, "/d1/f"), Err(FS_E_NOT_FOUND));
        let mut buf = [0u8; 11];
        assert_eq!(v.read(1, fh, 0, &mut buf).unwrap(), 11, "the handle rode along");
        assert_eq!(&buf, b"moved-alive");
        let (_, _, size) = v.open(1, "/d2/g").unwrap();
        assert_eq!(size, 11);

        // The same-directory move.
        v.rename(1, d2, d2, "g", "h", 5).unwrap();
        assert_eq!(v.stat(1, fh).unwrap().name, "h", "the display name followed");
        // The exact same path: the POSIX no-op.
        v.rename(1, d2, d2, "h", "h", 6).unwrap();

        // The cycle: the target strictly under the source.
        assert_eq!(v.rename(1, root, d1, "d1", "sub", 7), Err(FS_E_BAD_PATH));
        // The non-empty target dir refuses: d1 is empty by now (its
        // file moved away), occupied is not — replacing it refuses.
        let occupied = dir(&mut v, 1, root, "occupied", 8);
        file(&mut v, 1, occupied, "child", 8);
        assert_eq!(
            v.rename(1, root, root, "d1", "occupied", 9),
            Err(fs::FS_E_DIR_NOT_EMPTY)
        );

        // The replaced target: detached; a Fid keeps the payload, the
        // release comes with the last close.
        let victim = file(&mut v, 1, root, "victim", 10);
        v.write(1, victim, 0, b"victim-bytes", 11).unwrap();
        let (vh, _, _) = v.open(1, "/victim").unwrap();
        v.rename(1, d2, root, "h", "victim", 12).unwrap();
        let mut buf2 = [0u8; 12];
        assert_eq!(v.read(1, vh, 0, &mut buf2).unwrap(), 12, "the unlinked victim lives");
        assert_eq!(&buf2, b"victim-bytes");
        v.close(1, vh).unwrap();
        v.close(1, victim).unwrap(); // the create's own reference: the last one
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.nodes_free, sv0.nodes_free + 1, "the victim's slot was reclaimed");
        // An unreferenced victim releases right away (no leak).
        let v2 = file(&mut v, 1, root, "victim2", 13);
        v.close(1, v2).unwrap(); // drop the create's reference first
        // The moved-in "h" now sits at root as "victim" (rename 12's
        // replacement); moving it onto the unreferenced victim2
        // releases victim2's slot right at the move.
        v.rename(1, root, root, "victim", "victim2", 14).unwrap();
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.nodes_free, sv0.nodes_free + 1, "released at the rename, unreferenced");

        // Cross-backend refuses UNSUPPORTED (the namespace outranks).
        let b1 = RamFs::new();
        let mut backends: Vec<Box<dyn FsBackend>> = Vec::new();
        backends.push(Box::new(RamFs::new()));
        backends.push(Box::new(b1));
        let mut v2 = Vfs::new(backends);
        v2.bind("/net", "/", 1).unwrap();
        v2.register_session(1, "a", R_ALL);
        let (r0, _, _) = v2.open(1, "/").unwrap();
        let (r1, _, _) = v2.open(1, "/net").unwrap();
        file(&mut v2, 1, r0, "side", 1);
        file(&mut v2, 1, r1, "other", 1);
        assert_eq!(v2.rename(1, r0, r1, "side", "into", 2), Err(FS_E_UNSUPPORTED));

        // The read-only gate refuses like the rest of the plane.
        v.set_read_only(true);
        assert_eq!(v.rename(1, root, root, "victim2", "victim3", 15), Err(FS_E_READ_ONLY));
        v.set_read_only(false);
    }

    /// TRUNCATE: R_WRITE required, the read-only gate refuses like
    /// WRITE, the resize lands (down and up), and the shape errors
    /// ride through (dir NOT_FILE, symlink UNSUPPORTED).
    #[test]
    fn truncate_requires_write_and_resizes() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        v.register_session(2, "r", R_READ);
        let (root, _, _) = v.open(1, "/").unwrap();
        let f = file(&mut v, 1, root, "f", 1);
        v.write(1, f, 0, b"0123456789", 2).unwrap();

        assert_eq!(v.truncate(2, f, 4, 3), Err(FS_E_PERM), "truncate is a write");
        v.truncate(1, f, 4, 3).unwrap();
        let mut buf = [0u8; 10];
        assert_eq!(v.read(1, f, 0, &mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"0123");
        v.truncate(1, f, 8, 4).unwrap();
        assert_eq!(v.read(1, f, 0, &mut buf).unwrap(), 8, "growth zero-fills");
        assert_eq!(&buf[4..8], &[0u8; 4]);

        // A directory refuses NOT_FILE; a symlink UNSUPPORTED.
        let d = dir(&mut v, 1, root, "d", 5);
        assert_eq!(v.truncate(1, d, 0, 6), Err(fs::FS_E_NOT_FILE));
        let (link, _) = v.create_symlink(1, root, "l", "f", 7).unwrap();
        assert_eq!(v.truncate(1, link, 0, 8), Err(fs::FS_E_UNSUPPORTED));
        // The read-only gate answers before the backing.
        v.set_read_only(true);
        assert_eq!(v.truncate(1, f, 0, 9), Err(FS_E_READ_ONLY));
        v.set_read_only(false);
        // A stale handle is a bad handle (the every-op validation).
        assert_eq!(v.truncate(1, 999, 0, 10), Err(FS_E_BAD_HANDLE));
    }

    /// FSYNC is the durability fence (any handle, any rights — the
    /// only check is the handle's), STATVFS answers the backing's own
    /// facts through any handle including a mount point's.
    #[test]
    fn fsync_and_statvfs_answer_through_any_handle() {
        // backend 1: bound at /net, its own node bookkeeping.
        let mut b1 = RamFs::new();
        let inner = b1.create(b1.root(), "in", Kind::Dir, "op", 0).unwrap();
        b1.create(inner, "leaf", Kind::File, "op", 0).unwrap();
        let mut backends: Vec<Box<dyn FsBackend>> = Vec::new();
        backends.push(ramfs());
        backends.push(Box::new(b1));
        let mut v = Vfs::new(backends);
        v.bind("/net", "/", 1).unwrap();
        v.register_session(1, "a", R_ALL);
        v.register_session(2, "none", 0); // no rights at all

        let (root, _, _) = v.open(1, "/").unwrap();
        let f = file(&mut v, 1, root, "f", 1);
        // FSYNC: any rights — but the zero-rights session can no longer
        // *get* a handle (plan #7: OPEN gates on R_READ), so the fence
        // rides a live handle of a rights-bearing session.
        assert_eq!(v.open(2, "/f"), Err(FS_E_PERM), "zero rights: no open (план #7)");
        assert_eq!(v.fsync(1, f), Ok(()));
        assert_eq!(v.fsync(1, 999), Err(FS_E_BAD_HANDLE));

        // STATVFS: the root answers backend 0's facts; the mount point
        // answers backend 1's — "how full is /net" without knowing
        // /net is a mount.
        let sv = v.statvfs(1, root).unwrap();
        assert_eq!(sv.block_size, fs::FS_PAGE_SIZE);
        assert_eq!(sv.nodes_total, 2, "root + f");
        let (net_h, _, _) = v.open(1, "/net").unwrap();
        let sv1 = v.statvfs(1, net_h).unwrap();
        assert_eq!(sv1.nodes_total, 3, "backend 1's root + in + leaf");
        assert_eq!(sv1.nodes_free, 0);
        let _ = f;
    }

    /// The symlink CREATE plane over the core: kind 2 with the target,
    /// stat kind 2 with the target's length, READ is readlink, WRITE
    /// refuses UNSUPPORTED.
    #[test]
    fn symlink_create_stat_read_and_write_refuse() {
        let mut v = vfs();
        v.register_session(1, "a", R_ALL);
        let (root, _, _) = v.open(1, "/").unwrap();
        let f = file(&mut v, 1, root, "f", 1);
        v.write(1, f, 0, b"x", 2).unwrap();

        let (link, _) = v.create_symlink(1, root, "lnk", "f", 3).unwrap();
        let st = v.stat(1, link).unwrap();
        assert_eq!(st.stat.kind, Kind::Symlink);
        assert_eq!(st.stat.size, 1, "the target's byte length");
        let mut buf = [0u8; 4];
        assert_eq!(v.read(1, link, 0, &mut buf).unwrap(), 1, "READ is readlink");
        assert_eq!(&buf[..1], b"f");
        assert_eq!(v.write(1, link, 0, b"y", 4), Err(fs::FS_E_UNSUPPORTED));
        // B.1 (2026-12-12): a dot-bearing body is legal at the core
        // too (the resolvers walk it physically).
        assert!(v.create_symlink(1, root, "dots", "../up", 5).is_ok());
    }

    // -- v5: the event plane (ЗВ-3) --------------------------------------

    #[test]
    fn watches_deliver_across_sessions_with_masks_and_cursors() {
        let mut v = vfs();
        v.register_session(7, "alice", R_ALL);
        v.register_session(8, "bob", R_ALL);
        let (root7, _, _) = v.open(7, "/").unwrap();
        let (root8, _, _) = v.open(8, "/").unwrap();

        // Alice watches the root (every kind) and again (REMOVE only) —
        // the mask is the subscription's own filter.
        let (all, start) = v.watch(7, root7, fs::FS_EVT_MASK_ALL).unwrap();
        assert_eq!(start, 0);
        let only_remove = v.watch(7, root7, fs::FS_EVT_MASK_REMOVE).unwrap().0;

        // Bob — another session, the same namespace — mutates; the
        // queues answer cross-session (the registry is the VFS's own).
        // Alice reaches the moved-into directory in her own session
        // (handles are per-brand — bob's never resolve in alice's
        // table) and watches it before the cross-dir move.
        let docs = dir(&mut v, 8, root8, "docs", 10);
        let (docs7, _) = v.walk(7, root7, "docs").unwrap();
        let (dw, _) = v.watch(7, docs7, fs::FS_EVT_MASK_ALL).unwrap();
        let f = file(&mut v, 8, root8, "hello.txt", 11);
        v.write(8, f, 0, b"hi", 12).unwrap();
        v.truncate(8, f, 4, 13).unwrap();
        // A same-dir move is ONE event (the directory's own
        // before-and-after, not two).
        v.rename(8, root8, root8, "hello.txt", "note.txt", 14).unwrap();
        v.remove(8, f, 15).unwrap();
        // A cross-dir move: one RENAME per affected directory.
        let cross = file(&mut v, 8, root8, "cross.txt", 16);
        v.rename(8, root8, docs, "cross.txt", "moved.txt", 17).unwrap();
        v.remove(8, cross, 18).unwrap();

        // A directory subscription sees the structural row only — the
        // write/truncate above are the FILE node's own events (the file
        // watch below covers them), never the directory's.
        let got = v.events(7, all, 0).unwrap();
        let flat: Vec<(u16, &str)> =
            got.iter().map(|e| (e.kind, e.name.as_str())).collect();
        assert_eq!(
            flat,
            alloc::vec![
                (FS_EVT_CREATE, "docs"),
                (FS_EVT_CREATE, "hello.txt"),
                (FS_EVT_RENAME, "hello.txt\0note.txt"),
                (FS_EVT_REMOVE, "note.txt"),
                (FS_EVT_CREATE, "cross.txt"),
                (FS_EVT_RENAME, "cross.txt\0moved.txt"),
            ]
        );
        // The seqs are monotonic from 1 — the cursor's word.
        assert_eq!(got.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6]);

        // The move's other half reached the new parent's watcher, and
        // the remove under it reported there (the root's watcher never
        // saw it — not the root's business).
        let in_docs = v.events(7, dw, 0).unwrap();
        assert_eq!(
            in_docs
                .iter()
                .map(|e| (e.kind, e.name.as_str()))
                .collect::<Vec<_>>(),
            alloc::vec![(FS_EVT_RENAME, "cross.txt\0moved.txt"), (FS_EVT_REMOVE, "moved.txt")]
        );

        // The REMOVE-only mask filtered everything but its own word.
        let masked = v.events(7, only_remove, 0).unwrap();
        assert_eq!(
            masked.iter().map(|e| (e.kind, e.name.as_str())).collect::<Vec<_>>(),
            alloc::vec![(FS_EVT_REMOVE, "note.txt")]
        );

        // The cursor paginates: the last consumed seq answers the rest,
        // and a drain is pure (the same cursor, the same page).
        let page = v.events(7, all, 4).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].seq, 5);
        let again = v.events(7, all, 4).unwrap();
        assert_eq!(again, page, "a retry is never a loss");
        assert!(v.events(7, all, 6).unwrap().is_empty(), "caught up");

        // A file subscription answers the node's own row: WRITE/
        // TRUNCATE/ATTR, nameless records — bob's hand on the file
        // (his own open) shows up in alice's queue.
        let f7 = file(&mut v, 7, root7, "mine.txt", 30);
        let (f8, _, _) = v.open(8, "/mine.txt").unwrap();
        let (fw, _) = v.watch(7, f7, fs::FS_EVT_MASK_ALL).unwrap();
        v.write(8, f8, 0, b"abc", 31).unwrap();
        v.truncate(8, f8, 2, 32).unwrap();
        v.xattr_set(8, f8, "k", b"v", 0, 33).unwrap();
        // A failed mutation is no event: a create over an existing
        // name refuses (FS_E_EXISTS) and the queue stays untouched.
        assert_eq!(
            v.create(7, root7, "mine.txt", fs::FS_KIND_FILE as u64, 34),
            Err(FS_E_EXISTS)
        );
        let got = v.events(7, fw, 0).unwrap();
        assert_eq!(
            got.iter().map(|e| (e.kind, e.name.as_str())).collect::<Vec<_>>(),
            alloc::vec![(FS_EVT_WRITE, ""), (FS_EVT_TRUNCATE, ""), (FS_EVT_ATTR, "")]
        );

        // The watch handle shares the session's counter space: a fid
        // never misses its own CLOSE.
        assert!(v.close(7, f7).is_ok());
        assert!(v.read(7, f7, 0, &mut [0u8; 4]).is_err(), "the fid is closed");
    }

    #[test]
    fn the_ring_overflows_with_the_honest_word() {
        let mut v = vfs();
        v.register_session(7, "alice", R_ALL);
        v.register_session(8, "bob", R_ALL);
        let (root7, _, _) = v.open(7, "/").unwrap();
        let (root8, _, _) = v.open(8, "/").unwrap();
        let f = file(&mut v, 8, root8, "log", 1);
        // Alice reaches bob's file in her own session (handles are
        // per-brand) and watches it there.
        let (f7, _) = v.walk(7, root7, "log").unwrap();
        let (w, _) = v.watch(7, f7, fs::FS_EVT_MASK_ALL).unwrap();

        // FS_EVT_QUEUE_CAP + 6 writes: the ring kept the last
        // FS_EVT_QUEUE_CAP — the first 6 are gone, and the drain says
        // so in its own word, never a silent skip.
        let total = FS_EVT_QUEUE_CAP + 6;
        for i in 0..total {
            v.write(8, f, 0, &[i as u8], 2 + i as u64).unwrap();
        }
        let got = v.events(7, w, 0).unwrap();
        assert_eq!(got.len(), 1 + FS_EVT_QUEUE_CAP, "OVERFLOW plus the kept ring");
        assert_eq!(got[0].kind, FS_EVT_OVERFLOW);
        assert_eq!(got[0].seq, 6, "the last dropped record's seq");
        // The cursor past the gap: no second OVERFLOW, the ring flows.
        let past = v.events(7, w, 6).unwrap();
        assert_eq!(past.len(), FS_EVT_QUEUE_CAP);
        assert!(past.iter().all(|e| e.kind == FS_EVT_WRITE));
        // Caught up: the last kept seq answers nothing.
        assert!(v.events(7, w, total as u64).unwrap().is_empty());
    }

    #[test]
    fn a_dead_watch_earns_gone_once() {
        let mut v = vfs();
        v.register_session(7, "alice", R_ALL);
        v.register_session(8, "bob", R_ALL);
        let (root7, _, _) = v.open(7, "/").unwrap();
        let (root8, _, _) = v.open(8, "/").unwrap();
        let f = file(&mut v, 8, root8, "gone.txt", 1);
        // Alice's own handle on bob's file (the per-brand table), the
        // subscription rides it.
        let (f7, _) = v.walk(7, root7, "gone.txt").unwrap();
        let (fw, _) = v.watch(7, f7, fs::FS_EVT_MASK_WRITE).unwrap();

        // GONE rides every mask: a WRITE-only subscription still earns
        // the death word.
        v.remove(8, f, 2).unwrap();
        let got = v.events(7, fw, 0).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, FS_EVT_GONE);
        // Dead is inert: empty pages until CLOSE, never a resurrection
        // (and the pre-GONE cursor still answers the GONE — purity).
        assert!(!v.events(7, fw, 0).unwrap().is_empty(), "purity: the same page");
        assert!(v.events(7, fw, got[0].seq).unwrap().is_empty());

        // The belt-and-braces branch: a recycled slot is a stranger —
        // its events never ride the dead watcher's queue (GONE, once,
        // instead). No public path reaches this today (every free
        // passes through REMOVE's GONE); the defense is checked where
        // it lives.
        let (dw, _) = v.watch(7, root7, fs::FS_EVT_MASK_ALL).unwrap();
        let fid = v.fid(7, root7).unwrap();
        v.deliver_event(fid.backend, fid.node, fid.generation + 1, FS_EVT_WRITE, "");
        let got = v.events(7, dw, 0).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, FS_EVT_GONE);
        assert!(v.events(7, dw, got[0].seq).unwrap().is_empty(), "inert after GONE");
    }

    #[test]
    fn batch_groups_park_events_until_commit() {
        let mut v = vfs();
        v.register_session(7, "alice", R_ALL);
        let (root, _, _) = v.open(7, "/").unwrap();
        let (w, _) = v.watch(7, root, fs::FS_EVT_MASK_ALL).unwrap();

        // RamFs answers no real group (its `group_begin` is the
        // trait's Ok(false)); the parking is the VFS's own half —
        // driven here directly (this module's own field).
        v.group = Some(GroupEvents { backend: 0, events: Vec::new() });
        file(&mut v, 7, root, "a.txt", 1);
        assert!(
            v.events(7, w, 0).unwrap().is_empty(),
            "a group's mutations are invisible until commit"
        );
        v.group_commit(0).unwrap();
        let got = v.events(7, w, 0).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, FS_EVT_CREATE);
        assert_eq!(got[0].name, "a.txt");

        // An aborted group never happened: the parking is forgotten
        // wholesale, not one record at a time.
        v.group = Some(GroupEvents { backend: 0, events: Vec::new() });
        file(&mut v, 7, root, "b.txt", 2);
        v.group_abort(0);
        assert!(
            v.events(7, w, 1).unwrap().is_empty(),
            "the rollback forgets the events wholesale"
        );
    }

    #[test]
    fn watch_close_and_session_death_unsubscribe() {
        let mut v = vfs();
        v.register_session(7, "alice", R_ALL);
        let (root, _, _) = v.open(7, "/").unwrap();
        let f = file(&mut v, 7, root, "f", 1);
        let (w, _) = v.watch(7, root, fs::FS_EVT_MASK_ALL).unwrap();
        let _ = f;

        // CLOSE retires the subscription (the fid's own CLOSE keeps
        // its meaning — one counter, one space).
        assert!(v.close(7, w).is_ok());
        assert_eq!(v.events(7, w, 0), Err(FS_E_BAD_HANDLE));
        assert!(v.close(7, w).is_err(), "the watch is gone");

        // The session's death sweeps its watches with it (a
        // subscription without its session is a mailbox without a
        // door).
        let (w2, _) = v.watch(7, root, fs::FS_EVT_MASK_ALL).unwrap();
        v.drop_session(7);
        assert_eq!(v.events(7, w2, 0), Err(FS_E_BAD_HANDLE));
        // And re-registration — the handle space reset — too.
        v.register_session(7, "alice", R_ALL);
        assert_eq!(v.events(7, w2, 0), Err(FS_E_BAD_HANDLE));
    }
}
