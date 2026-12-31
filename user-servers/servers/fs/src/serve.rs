//! The entry loop and the FS_ABI dispatcher (docs/fs-abi-v2.md): one
//! decoded request → one encoded reply, over the seams. The loop and
//! the register plumbing live here; everything decidable — the word
//! validation, the session policy, the frame plumbing, the batch
//! stepping, the window materialization — happens in
//! [`FsServer::serve`], host-tested above the fake kernel.
//!
//! ## The message round trip (the ring transport)
//!
//! A client's request rides its conversation ring: the four FS data
//! words in the ring slot's `r2..r5`, the transferred capabilities on
//! the doorbell's cap train (`caps[0]` the frame, `caps[1]` the async
//! completion endpoint — the train moved them into the server's own
//! table). The reply overwrites the request's in-out slot: `r0` rides
//! `regs.r[0]` (the transport's own word — always 0 here, the FS
//! status rides `data[1]`), the four data words `regs.r[1..5]`, the
//! reply caps `regs.r[5..9]` — a READ_WINDOW success carries its
//! window cap in reply caps[0] (the train moves it back), every other
//! slot void.
//!
//! Async BATCH uses NOTIFY and a completion channel. Completions retain
//! their position in the word train across a full channel, while the
//! server keeps dispatching requests and serving other completion lanes.
//! A REQ carrying ASYNC is refused with `FS_E_BAD_OPCODE`.
//!
//! ## The clock
//!
//! `now_ms` is injected (nvfs's discipline): the host tests pass
//! synthetic times. A stamp is the wall clock, which srv-timer publishes
//! before srv-fs is up; a machine without one stamps its uptime. Limits
//! and the flusher's pace count uptime only: the wall clock may step
//! back. Uptime is the kernel's, else the **timer connect**'s (план #6,
//! 2026-11-15: the loader's `tsrv` grant, discovered by brand in
//! main.rs), else a synthetic tick per invocation.

use alloc::format;
use alloc::vec::Vec;
use alloc::string::String;

use fs::{
    Reply, FS_BATCH_FLAG_ASYNC, FS_E_BAD_HANDLE, FS_E_BAD_OPCODE, FS_E_BAD_PATH, FS_E_BOUNDS,
    FS_E_BUSY, FS_E_IO, FS_E_NAME_TOO_LONG, FS_KIND_SYMLINK, FS_OP_BATCH, FS_OP_CLOSE,
    FS_OP_CREATE, FS_OP_DUP, FS_OP_EVENTS, FS_OP_FSYNC, FS_OP_GETATTR, FS_OP_OPEN,
    FS_OP_OPENAT, FS_OP_OPEN_BUF, FS_OP_READ, FS_OP_READ_WINDOW, FS_OP_READDIR, FS_OP_REMOVE,
    FS_OP_RENAME, FS_OP_SETATTR, FS_OP_SETTIME, FS_OP_STAT, FS_OP_STATVFS, FS_OP_TRUNCATE,
    FS_OP_WALK, FS_OP_WATCH, FS_OP_WRITE, FS_OP_XGET, FS_OP_XLIST, FS_OP_XREMOVE, FS_OP_XSET,
    VOID_CAP,
};


use crate::backend::NodeId;
use crate::lanes::{Done, Job, Lanes, Work};
use crate::server::{Vfs, R_ALL, R_HISTORY, R_PURGE};
use crate::shared::BackendCell;
use crate::transport::{KernelSeam, MapView};
use crate::media::{self, Media};

/// The invocation the ring's REQ word hands the handler: a live reply
/// lane exists (the session's in-out slot), so the async BATCH's
/// deadlock shape refuses. The value is the tests' own marker (a
/// non-void, non-zero word — see [`Invocation::call`]).
const REPLY_LANE_LIVE: u64 = 0x999;

// ---------------------------------------------------------------------------
// The invocation
// ---------------------------------------------------------------------------

/// The invocation message the server sees, unpacked into the
/// protocol's payload shapes (the dev shim's twin).
pub struct Invocation {
    /// The caller's brand (`r0` — the raw return word of the blocking
    /// call; not part of `MsgRegs`, which spans `r1..r10`).
    pub brand: u64,
    /// The resume capability id (`r10`) — the reply's route back.
    /// `VOID_CAP` marks a SEND-delivered invocation: no reply exists,
    /// only completions (the async delivery contract above).
    pub resume_cap: u64,
    /// The request's four data slots (`r2..r5`).
    pub data: [u64; 4],
    /// The request's four capability ids in the server's space
    /// (`r6..r9`): caps[0] the frame, caps[1] the completion endpoint.
    pub caps: [u64; 4],
}

impl Invocation {
    /// Unpacks a delivered register file (`m.r` — logical `r1..r10`).
    pub fn unpack(regs: &[u64; 10], brand: u64) -> Self {
        Self {
            brand,
            resume_cap: regs[9],
            data: [regs[1], regs[2], regs[3], regs[4]],
            caps: [regs[5], regs[6], regs[7], regs[8]],
        }
    }

    /// Decodes the FS request from the payload.
    pub fn request(&self) -> fs::Request {
        fs::Request::decode(&self.data, &self.caps)
    }

    /// Builds a CALL-shaped invocation (the tests' and the loop's
    /// form).
    pub fn call(brand: u64, data: [u64; 4], caps: [u64; 4]) -> Self {
        Self { brand, resume_cap: REPLY_LANE_LIVE, data, caps }
    }
    /// Builds a SEND-shaped invocation (no resume capability — the
    /// async delivery contract).
    pub fn send_delivered(brand: u64, data: [u64; 4], caps: [u64; 4]) -> Self {
        Self { brand, resume_cap: VOID_CAP, data, caps }
    }
}

// ---------------------------------------------------------------------------
// The policy
// ---------------------------------------------------------------------------

/// The brand policy — who may be heard at all. Init's mint-time wiring
/// is the real answer (the mint encodes the rights); until that seam
/// lands, the composition root picks: the demo policy registers every
/// first-seen brand with full rights, the locked policy refuses every
/// brand the Vfs does not already know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Register a session for a first-seen brand.
    pub auto_register: bool,
    /// The rights mask an auto-registered session gets.
    pub default_rights: u32,
}

impl Policy {
    /// Every first-seen brand serves with full rights (the demo boot).
    pub const DEMO: Policy = Policy { auto_register: true, default_rights: R_ALL };
    /// Only pre-registered brands serve (Init's wiring owns the table).
    pub const LOCKED: Policy = Policy { auto_register: false, default_rights: 0 };
}

// ---------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------

/// The fallback budget on outstanding materialized window pages (plan
/// #15, 2026-11-15): one MiB — used only when the kernel cannot answer
/// `POOL_QUERY`. It turns "the pool runs dry and uninvolved clients see
/// `FS_E_IO`" into "the caller hears `FS_E_BUSY` at the limit".
pub const DEFAULT_WINDOW_BUDGET_PAGES: u64 = 256;

/// What the windows always leave in the pool (2026-12-09): the heap,
/// session rings and media rings draw from the same pool, and they must
/// not fail because cached file snapshots took everything. One MiB.
pub const WINDOW_POOL_RESERVE_PAGES: u64 = 256;

/// The handle budget's share of the pool srv-fs is born with: an
/// eighth, between 4 MiB and 256 MiB (the handle tables are heap, and
/// the heap shares the pool with the windows and the rings). Without
/// `POOL_QUERY`: the VFS default.
pub fn handle_budget_for(pool_left_pages: Option<u64>) -> u64 {
    match pool_left_pages {
        Some(pages) => (pages.saturating_mul(4096) / 8).clamp(4 << 20, 256 << 20),
        None => crate::server::HANDLE_BUDGET_DEFAULT,
    }
}

/// One read/write step of COPY inside the server.
const COPY_STEP: usize = 64 * 1024;
/// What COPY takes at a time of a file that is in memory.
const COPY_HELD: usize = 1 << 20;

/// The FS server: the VFS core, the kernel seam, and the brand policy
/// — everything the loop needs, nothing the wire says.
pub struct FsServer<K: KernelSeam> {
    /// The transport-free core (docs/fs-abi-v2.md §5).
    pub vfs: Vfs,
    /// The kernel effects (frames, windows, completions).
    pub kernel: K,
    pub media: Media,
    media_connect: Option<alloc::boxed::Box<media::Connect>>,
    /// Latest registration connection for each stable VirtIO media ID.
    /// Keep the generation after removal so a delayed arrival cannot revive it.
    media_generations: alloc::collections::BTreeMap<u64, u64>,
    policy: Policy,
    /// The synthetic clock: one tick per served invocation (replaced
    /// by the srv-timer wiring — see the module docs).
    tick: u64,
    /// The named budget on outstanding materialized READ_WINDOW pages
    /// (plan #15) and its running spend. Minted (module) windows cost
    /// nothing — the module's pages were already the file.
    /// Init's explicit cap on window pages (`set_window_budget`); `None`
    /// — the pool decides (`POOL_QUERY` minus the reserve), or the
    /// fallback budget when the kernel cannot answer.
    window_budget_pages: Option<u64>,
    window_outstanding_pages: u64,
    /// The next link brand's counter (`link_brand`).
    next_link_brand: u64,
    link_sessions: alloc::collections::BTreeSet<u64>,
    /// The read clones among them (die with their client).
    read_clones: alloc::collections::BTreeSet<u64>,
    /// Per-brand FS operation quota: `brand -> (window start, ops in it)`,
    /// the start in ms (0 — not read yet: the clock is asked at the limit).
    /// Non-system brands exceeding `FS_BRAND_OPS_PER_WINDOW` in one window
    /// receive `FS_E_BUSY` (CLOSE and END_SESSION are always permitted).
    brand_ops: alloc::collections::BTreeMap<u64, (u64, u32)>,
    /// Cached snapshots: key → (frame, valid bytes, frame pages).
    file_windows: alloc::collections::BTreeMap<(crate::server::FileCacheKey, u64), (u64, u64, u64)>,
    /// Uncached windows handed out (READ_WINDOW): (frame, pages) — kept
    /// only to be released once their clients are done with them.
    loose_windows: Vec<(u64, u64)>,
    image_pages: alloc::collections::BTreeMap<(crate::server::FileCacheKey, u64, u64, u64), u64>,
    /// The timer connect's endpoint cap (план #6): `None` — the
    /// synthetic tick (no connect on this machine, or the loader
    /// granted none — a documented degradation, not a failure).
    timer_ep: Option<u64>,
    /// The timer dialogue's correlation tag.
    timer_tag: u64,
    /// Bound data areas (`FS_OP_BIND_DATA`), by connection
    /// ([`Self::area_key`]): mapped once, pinned, until it ends. Not by
    /// brand: srv-exec reads an image over the launching program's own
    /// session, beside that program's connection and its area.
    data_areas: alloc::collections::BTreeMap<u64, crate::transport::MapView>,
    /// The media workers (`crate::lanes`); `None`: every byte moves on
    /// this thread.
    lanes: Option<alloc::boxed::Box<dyn Lanes>>,
    /// The root's lane (`ROLE_PARENT`), for the answer to `FS_LINE_SYNC`.
    supervisor: Option<nomad::cap::CapHandle>,
    /// Mounted media volumes by VFS backend index: (lane, engine).
    routes: alloc::collections::BTreeMap<usize, (usize, BackendCell)>,
    /// Replies waiting for their worker, by job id.
    pending: alloc::collections::BTreeMap<u64, Pending>,
    next_job: u64,
    /// The current request's reply token while its reply may still be
    /// deferred (a ring REQ outside a batch).
    defer: Option<nomad::server::ReplyToken>,
    /// The job the current request deferred its reply to.
    deferred: Option<u64>,
    /// Replies finished while draining a lane, for the loop to send.
    finished: alloc::collections::VecDeque<(nomad::server::ReplyToken, nomad::server::Reply)>,
    /// Data areas whose connection went (or rebound) while a job still
    /// wrote into them: unmapped when the brand's last job is done.
    retired_areas: Vec<(u64, MapView)>,
    batch_completions: alloc::collections::VecDeque<BatchCompletions>,
}

const MAX_COMPLETION_BATCHES: usize = 32;
const MAX_COMPLETION_ENTRIES: usize = 4096;

struct BatchCompletions {
    endpoint: u64,
    replies: Vec<Reply>,
    entry: usize,
    next_word: usize,
}

impl BatchCompletions {
    fn release(self) {
        for reply in &self.replies[self.entry..] {
            destroy_invocation_caps([reply.window_cap, VOID_CAP, VOID_CAP, VOID_CAP]);
        }
        destroy_invocation_caps([self.endpoint, VOID_CAP, VOID_CAP, VOID_CAP]);
    }
}

/// A data request's resolved target and its lane.
struct Target {
    backend: usize,
    node: NodeId,
    generation: u64,
    lane: usize,
    cell: BackendCell,
}

/// A reply deferred to a worker.
struct Pending {
    token: nomad::server::ReplyToken,
    /// The request's conveyed caps: dropped with the reply, not before
    /// (a client frame stays ours while a worker fills it).
    caps: [u64; 4],
    job: JobState,
}

/// What finishing a job's reply needs (the front's half of the job).
struct JobState {
    tag: u64,
    lane: usize,
    backend: usize,
    node: NodeId,
    /// The engine the job ran on: a pin or an event lands only while
    /// the backend index still names this mount.
    cell: BackendCell,
    /// A client frame mapped for the job (unmapped when it is done).
    view: Option<MapView>,
    /// The data area the job reads or writes, by its key.
    area: Option<u64>,
    /// COPY: the file the bytes come from, pinned too.
    source: Option<Target>,
    /// COPY from a file that is in memory: its bytes, for the job to write.
    held: Vec<u8>,
    then: Then,
}

enum Then {
    /// The count is the answer (READ, READ_DATA).
    Count,
    /// FSYNC: only whether it worked. No node is pinned for it.
    Fence,
    /// A write: the count, and the event on success.
    Write { generation: u64 },
    /// APPEND (v10): the count and the worker's new end, the event on
    /// success (Write's own discipline).
    Append { generation: u64 },
    /// A window snapshot filled: `frame` (mapped by `view`) is minted.
    Window { frame: u64, pages: u64, exec: bool, key: Option<WindowKey> },
    /// An image page filled.
    Page { frame: u64, key: PageKey, len: u64, execute: bool },
}

type WindowKey = (crate::server::FileCacheKey, u64);
type PageKey = (crate::server::FileCacheKey, u64, u64, u64);

impl<K: KernelSeam> FsServer<K> {
    /// Composes the core, the seam, and the policy.
    pub fn new(mut vfs: Vfs, mut kernel: K, policy: Policy) -> Self {
        vfs.set_handle_budget(handle_budget_for(kernel.pool_left()));
        Self {
            vfs,
            kernel,
            media: Media::default(),
            media_connect: None,
            media_generations: alloc::collections::BTreeMap::new(),
            policy,
            tick: 0,
            window_budget_pages: None,
            window_outstanding_pages: 0,
            next_link_brand: 1,
            link_sessions: alloc::collections::BTreeSet::new(),
            read_clones: alloc::collections::BTreeSet::new(),
            brand_ops: alloc::collections::BTreeMap::new(),
            file_windows: alloc::collections::BTreeMap::new(),
            loose_windows: Vec::new(),
            image_pages: alloc::collections::BTreeMap::new(),
            timer_ep: None,
            timer_tag: 0,
            data_areas: alloc::collections::BTreeMap::new(),
            lanes: None,
            supervisor: None,
            routes: alloc::collections::BTreeMap::new(),
            pending: alloc::collections::BTreeMap::new(),
            next_job: 1,
            defer: None,
            deferred: None,
            finished: alloc::collections::VecDeque::new(),
            retired_areas: Vec::new(),
            batch_completions: alloc::collections::VecDeque::new(),
        }
    }

    pub fn set_supervisor(&mut self, lane: Option<nomad::cap::CapHandle>) {
        self.supervisor = lane;
    }

    /// The machine is about to stop: all changes on their media, then the
    /// checkpoints, so the next mount has nothing to replay. The order
    /// matters when time runs out: what was written comes first.
    fn sync_volumes(&mut self) {
        let synced: Vec<bool> = self.routes.values().map(|(_, cell)| cell.lock().flush().is_ok()).collect();
        // The unmount also refuses for a lost write nobody has asked about.
        let clean = self.routes.values().zip(synced).filter(|((_, cell), synced)| cell.lock().unmount().is_ok() && *synced).count();
        let refused = self.routes.len() - clean;
        nomad::log::log(alloc::format!("fs: synced volumes={} refused={refused}", self.routes.len()).as_bytes());
    }

    /// The media workers: from now on a mounted medium's data requests
    /// run on its lane and their replies are deferred.
    pub fn set_lanes(&mut self, lanes: alloc::boxed::Box<dyn Lanes>) {
        self.lanes = Some(lanes);
        self.refresh_routes();
    }

    /// Re-reads the mounted volumes' lanes (after any media change).
    pub fn refresh_routes(&mut self) {
        self.routes = self.media.routes().into_iter().map(|(backend, slot, cell)| (backend, (slot, cell))).collect();
        if let Some(lanes) = self.lanes.as_mut() {
            let volumes: Vec<_> = self.routes.values().cloned().collect();
            lanes.watch(&volumes);
        }
    }

    /// After a request that may have changed a volume: its flusher makes the
    /// change durable in time. Without workers nobody would, so the reply
    /// waits for the media.
    fn note_unsynced(&mut self) {
        for (lane, cell) in self.routes.values() {
            match (self.lanes.as_mut(), cell.try_lock()) {
                (Some(lanes), Some(engine)) => {
                    if engine.unsynced().is_some() {
                        lanes.unsynced(*lane, engine.pressed());
                    }
                }
                // A worker is at it: the flusher looks for itself.
                (Some(lanes), None) => lanes.unsynced(*lane, false),
                (None, Some(mut engine)) if engine.unsynced().is_some() => {
                    let _ = engine.flush();
                }
                (None, _) => {}
            }
        }
    }

    /// Replies waiting for a worker (tests, diagnostics).
    pub fn pending_jobs(&self) -> usize {
        self.pending.len()
    }

    /// The timer connect (план #6): the loader's `tsrv` grant's
    /// endpoint cap. `None` — the synthetic tick.
    pub fn set_timer(&mut self, ep: Option<u64>) {
        self.timer_ep = ep;
    }

    pub fn set_media_connector(&mut self, connect: impl FnMut(u64, usize) -> Result<media::Device, u64> + 'static) {
        self.media_connect = Some(alloc::boxed::Box::new(connect));
    }

    /// The time a mutation is stamped with, in Unix ms.
    fn stamp_ms(&mut self) -> u64 {
        match self.kernel.kernel_unix_now() {
            Some(ns) => ns / 1_000_000,
            None => self.uptime_ms(),
        }
    }

    /// Time that never steps back. The ladder (the audit's own order):
    /// the kernel's `SYS_TIME_NOW` first (one syscall — the hot path's
    /// fast lane; the kernel's clock is the same word srv-auth's
    /// window check reads), the timer connect second (the old world's
    /// roundtrip — the fallback when the kernel's clock refuses), the
    /// synthetic tick last (the host tests' own clock). A refused step
    /// falls to the next for THIS invocation — a degraded clock beats
    /// no clock, and the refusal is not the mutation's failure.
    fn uptime_ms(&mut self) -> u64 {
        if let Some(ns) = self.kernel.kernel_time_now() {
            return ns / 1_000_000;
        }
        let Some(ep) = self.timer_ep else {
            return self.next_tick();
        };
        let tag = self.timer_tag;
        self.timer_tag = self.timer_tag.wrapping_add(1);
        let (raw, data, _caps) = self.kernel.call(
            ep,
            &[timerabi::TIMER_OP_TIME_NOW, tag, 0, 0],
            &[VOID_CAP; 4],
        );
        if raw == 0 {
            let reply = timerabi::Reply::decode(&data);
            if reply.tag == tag && reply.status == timerabi::TIMER_OK {
                return reply.now / 1_000_000;
            }
        }
        // A stolen invocation's re-check is not ours to invent: the
        // synthetic tick answers honestly (time between invocations
        // is unknown — 1 ms is the floor, not a lie about ordering).
        self.next_tick()
    }

    /// The window page budget (plan #15): Init's wiring word, not a
    /// wire op — a small machine may want it small, a big one large.
    pub fn set_window_budget(&mut self, pages: u64) {
        self.window_budget_pages = Some(pages);
    }

    /// Whether `pages` more window pages may be drawn, releasing idle
    /// cached or handed-out windows until they may (2026-12-09). The
    /// bound: Init's explicit budget if set; then the pool itself less
    /// [`WINDOW_POOL_RESERVE_PAGES`]; without `POOL_QUERY`, the fixed
    /// fallback budget. Only an idle frame is released (no other
    /// holder, no mapping — `KernelSeam::frame_idle`): eviction never
    /// tears pages out of a running process.
    fn window_room(&mut self, pages: u64) -> bool {
        loop {
            let pool = self.kernel.pool_left();
            let cap = self
                .window_budget_pages
                .or(if pool.is_none() { Some(DEFAULT_WINDOW_BUDGET_PAGES) } else { None });
            let under_cap = cap.is_none_or(|cap| self.window_outstanding_pages + pages <= cap);
            let pool_ok = pool.is_none_or(|left| left >= pages + WINDOW_POOL_RESERVE_PAGES);
            if under_cap && pool_ok {
                return true;
            }
            if !self.evict_idle_window() {
                return false;
            }
        }
    }

    /// Releases one idle window: handed-out uncached ones first, then
    /// single image pages, then cached snapshots. `false` — none idle.
    fn evict_idle_window(&mut self) -> bool {
        // Handed-out windows: every idle one goes in this one pass (one
        // CAP_INFO each) — the caller's loop used to rescan the list
        // from the start for each release.
        let mut released = false;
        let mut i = 0;
        while i < self.loose_windows.len() {
            if self.kernel.frame_idle(self.loose_windows[i].0) {
                let (frame, pages) = self.loose_windows.swap_remove(i);
                released |= self.release_window(frame, pages);
            } else {
                i += 1;
            }
        }
        if released {
            return true;
        }
        let idle_page = self.image_pages.iter().map(|(k, &f)| (*k, f)).find(|&(_, f)| self.kernel.frame_idle(f));
        if let Some((key, frame)) = idle_page {
            self.image_pages.remove(&key);
            return self.release_window(frame, 1);
        }
        let idle = self
            .file_windows
            .iter()
            .map(|(k, &(f, _, p))| (*k, f, p))
            .find(|&(_, f, _)| self.kernel.frame_idle(f));
        if let Some((key, frame, pages)) = idle {
            self.file_windows.remove(&key);
            return self.release_window(frame, pages);
        }
        false
    }

    fn release_window(&mut self, frame: u64, pages: u64) -> bool {
        self.kernel.destroy_frame(frame);
        self.window_outstanding_pages = self.window_outstanding_pages.saturating_sub(pages);
        true
    }

    /// The synthetic clock's next word.
    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// Serves one delivered invocation: unpack, dispatch, encode —
    /// the whole server behavior minus the register-file plumbing,
    /// host-tested. The reply is dropped by the run loop for a
    /// SEND-delivered invocation (no resume capability exists; the
    /// completions were the answer).
    pub fn handle(&mut self, invocation: &Invocation) -> ([u64; 4], [u64; 4]) {
        // The clock is a system call (or a timer round trip): only the
        // ops that stamp anything pay it (2026-12-09).
        let now = if reads_no_clock(invocation.request().opcode) { 0 } else { self.stamp_ms() };
        let reply = self.serve(invocation, now);
        if now != 0 {
            self.note_unsynced();
        }
        let (mut data, mut caps) = ([0u64; 4], [VOID_CAP; 4]);
        reply.encode(&mut data, &mut caps);
        (data, caps)
    }

    /// The dispatcher: one request → one reply, the frame plumbing
    /// included. `now_ms` is the injected time.
    pub fn serve(&mut self, inv: &Invocation, now_ms: u64) -> Reply {
        let req = inv.request();
        let brand = inv.brand;
        if fs::is_media_opcode(req.opcode) {
            return self.serve_media(inv, req, now_ms);
        }
        if fs::is_install_opcode(req.opcode) {
            let reply = self.serve_install(inv, &req, now_ms).unwrap_or_else(|status| Reply::err(req.tag, status));
            self.refresh_routes();
            return reply;
        }

        // A utility's media badge is never a file session — not even
        // through the policy's auto-registration below.
        if fs::is_media_user_brand(brand) || fs::is_installer_brand(brand) {
            return Reply::err(req.tag, fs::FS_E_PERM);
        }

        // The brand gate: a known session, the policy's registration,
        // or the honest refusal.
        if !self.vfs.has_session(brand) {
            if !self.policy.auto_register {
                return Reply::err(req.tag, FS_E_BAD_HANDLE);
            }
            self.vfs.register_session(
                brand,
                &format!("brand:{brand:x}"),
                self.policy.default_rights,
            );
        }

        // The word-level shape check (known opcode, frame present
        // where the op needs one, terminated inline paths, kinds and
        // flags in range) — before any kernel effect.
        if let Err(status) = req.validate() {
            return Reply::err(req.tag, status);
        }

        let async_mode =
            req.opcode == FS_OP_BATCH && req.handle & FS_BATCH_FLAG_ASYNC != 0;
        if req.opcode == FS_OP_BATCH {
            // A batch answers once, for all its entries: none defers.
            self.defer = None;
        }

        // The delivery contract: async BATCH rides SEND delivery; a
        // CALL-delivered async BATCH is the deadlock shape (§7).
        if async_mode && inv.resume_cap != VOID_CAP {
            return Reply::err(req.tag, FS_E_BAD_OPCODE);
        }
        // And SEND delivery carries exactly the async BATCH: anything
        // else arriving fire-and-forget has no reply route and no
        // completion endpoint — not executed, not guessed.
        if inv.resume_cap == VOID_CAP && !async_mode {
            return Reply::err(req.tag, FS_E_BAD_OPCODE);
        }

        // Per-brand FS-op quota: prevent a runaway app from starving the
        // server with an unbounded metadata storm. System brands (boot/auth/dev),
        // teardown ops (CLOSE / END_SESSION), and bulk data-plane ops
        // (READ / WRITE, READ_DATA / WRITE_DATA / CACHE_PAGE) are exempt so
        // legitimate high-throughput file copies never hit false EBUSY.
        // The clock is read only at the limit: most ops carry no time
        // (`reads_no_clock`), and a window keyed by a time they lack never
        // moved — a launcher, whose session the images are read with, was
        // refused for good after 65536 pages (2026-12-19).
        let quota_exempt = brand == fs::FS_AUTH_BRAND
            || brand == fs::FS_SERVICE_BRAND
            || brand == (u32::from_le_bytes(*b"devf") as u64)
            || req.opcode == FS_OP_CLOSE
            || req.opcode == fs::FS_OP_END_SESSION
            || req.opcode == FS_OP_READ
            || req.opcode == FS_OP_WRITE
            || req.opcode == fs::FS_OP_WRITE_BUF
            || req.opcode == fs::FS_OP_READ_DATA
            || req.opcode == fs::FS_OP_WRITE_DATA
            || req.opcode == fs::FS_OP_CACHE_PAGE
            || req.opcode == fs::FS_OP_OFD_END
            || req.opcode == fs::FS_OP_LOCK_MOVE_COMMIT;
        if !quota_exempt {
            let (start, ops) = self.brand_ops.get(&brand).copied().unwrap_or_default();
            let window = if ops < FS_BRAND_OPS_PER_WINDOW {
                (start, ops + 1)
            } else {
                let now = self.uptime_ms();
                if now.saturating_sub(start) < FS_BRAND_WINDOW_MS {
                    return Reply::err(req.tag, FS_E_BUSY);
                }
                (now, 1)
            };
            self.brand_ops.insert(brand, window);
        }

        match req.opcode {
            FS_OP_OPEN => self.op_open(req.tag, brand, &req.path),
            FS_OP_OPEN_BUF => self.op_open_buf(req.tag, brand, req.frame_cap),
            FS_OP_READ => self.op_read(req.tag, brand, req.handle, req.offset, req.frame_cap),
            FS_OP_WRITE | fs::FS_OP_WRITE_BUF => self.op_write(brand, &req, now_ms),
            fs::FS_OP_APPEND | fs::FS_OP_APPEND_BUF => {
                self.op_append(req.tag, brand, req.handle, req.frame_cap, req.opcode, now_ms)
            }
            fs::FS_OP_SEARCH => self.op_search(req.tag, brand, &req, inv),
            op if fs::is_history_opcode(op) => match self.serve_history(brand, &req, now_ms) {
                Ok((r0, r1)) => Reply::ok(req.tag, r0, r1),
                Err(e) => Reply::err(req.tag, e),
            },
            fs::FS_OP_BIND_DATA => self.op_bind_data(req.tag, brand, req.frame_cap),
            fs::FS_OP_READ_DATA => self.op_read_data(req.tag, brand, req.handle, req.offset),
            fs::FS_OP_WRITE_DATA => self.op_write_data(req.tag, brand, req.handle, req.offset, now_ms),
            fs::FS_OP_COPY => self.op_copy(req.tag, brand, req.handle, req.offset, now_ms),
            FS_OP_CLOSE => match self.vfs.close(brand, req.handle) {
                Ok(()) => Reply::ok(req.tag, 0, 0),
                Err(e) => Reply::err(req.tag, e),
            },
            FS_OP_WALK => self.op_walk(req.tag, brand, req.handle, req.frame_cap),
            FS_OP_STAT => self.op_stat(req.tag, brand, req.handle, req.frame_cap),
            FS_OP_READDIR => self.op_readdir(req.tag, brand, req.handle, req.offset, req.frame_cap),
            FS_OP_CREATE => {
                self.op_create(req.tag, brand, req.handle, req.offset, req.frame_cap, now_ms)
            }
            FS_OP_REMOVE => match self.vfs.remove(brand, req.handle, now_ms) {
                Ok(()) => Reply::ok(req.tag, 0, 0),
                Err(e) => Reply::err(req.tag, e),
            },
            FS_OP_READ_WINDOW => self.op_read_window(req.tag, brand, req.handle, req.offset, false),
            fs::FS_OP_IMAGE_WINDOW => self.op_read_window_as(req.tag, brand, req.handle, 0, true, true),
            fs::FS_OP_CLONE_READ_SESSION => self.op_clone_session(req.tag, brand, true, 0, req.offset),
            fs::FS_OP_CLONE_SESSION => self.op_clone_session(req.tag, brand, false, req.handle, req.offset),
            fs::FS_OP_OFD_INIT | fs::FS_OP_OFD_BEGIN | fs::FS_OP_OFD_END | fs::FS_OP_OFD_FLAGS => {
                match self.vfs.description_call(brand, req.handle, req.opcode, req.offset) {
                    Ok((position, flags)) => Reply::ok(req.tag, position, flags),
                    Err(status) => Reply::err(req.tag, status),
                }
            }
            fs::FS_OP_GIVE => match self.vfs.give(brand, req.handle, req.offset) {
                Ok(()) => Reply::ok(req.tag, 0, 0),
                Err(e) => Reply::err(req.tag, e),
            },
            fs::FS_OP_SCOPE_READ | fs::FS_OP_SCOPE_FULL => {
                let read_only = req.opcode == fs::FS_OP_SCOPE_READ;
                match self.vfs.scope(brand, req.handle, req.offset, read_only) {
                    Ok(()) => Reply::ok(req.tag, 0, 0),
                    Err(e) => Reply::err(req.tag, e),
                }
            }
            fs::FS_OP_LOCK => self.op_lock(req.tag, brand, req.handle, req.frame_cap),
            fs::FS_OP_LOCK_MOVE | fs::FS_OP_LOCK_MOVE_PREPARE | fs::FS_OP_LOCK_MOVE_COMMIT => {
                let result = match req.opcode {
                    fs::FS_OP_LOCK_MOVE_PREPARE => self.vfs.prepare_lock_move(brand, req.offset),
                    fs::FS_OP_LOCK_MOVE_COMMIT => self.vfs.commit_lock_move(brand, req.offset),
                    _ => self.vfs.lock_move(brand, req.offset),
                };
                match result {
                    Ok(()) => Reply::ok(req.tag, 0, 0),
                    Err(e) => Reply::err(req.tag, e),
                }
            }
            fs::FS_OP_SESSION_LIMITS => match self.vfs.session_limits(brand) {
                Ok((quota, held)) => Reply::ok(req.tag, u64::from(quota), held as u64),
                Err(e) => Reply::err(req.tag, e),
            },
            fs::FS_OP_SESSION_USER if req.handle == 1 => match self.vfs.auth_session(brand) {
                Ok(id) => Reply::ok(req.tag, id, 0),
                Err(e) => Reply::err(req.tag, e),
            },
            fs::FS_OP_SESSION_USER => match self.vfs.session_uid(brand) {
                Ok(uid) => Reply::ok(req.tag, u64::from(uid.is_some()), u64::from(uid.unwrap_or(0))),
                Err(e) => Reply::err(req.tag, e),
            },
            fs::FS_OP_USER_SESSION => self.op_user_session(req.tag, brand, req.handle, req.offset),
            fs::FS_OP_END_SESSION => {
                if self.link_sessions.remove(&brand) {
                    self.read_clones.remove(&brand);
                    self.brand_ops.remove(&brand);
                    self.vfs.drop_session(brand);
                    Reply::ok(req.tag, 0, 0)
                } else {
                    Reply::err(req.tag, fs::FS_E_PERM)
                }
            }
            fs::FS_OP_CACHE_PAGE => self.op_cache_page(req.tag, brand, req.handle, req.offset),
            fs::FS_OP_CONTENT if !crate::contents::seeded() => Reply::err(req.tag, fs::FS_E_UNSUPPORTED),
            fs::FS_OP_CONTENT => match self.vfs.content(brand, req.handle) {
                Ok((name, size)) => Reply::ok(req.tag, name, size),
                Err(e) => Reply::err(req.tag, e),
            },
            FS_OP_BATCH => self.op_batch(inv, async_mode, now_ms),
            // v3 — the POSIX primitives row (docs/fs-abi-v2.md §11):
            // the same frame plumbing, six more shapes.
            FS_OP_OPENAT => self.op_openat(req.tag, brand, req.handle, req.frame_cap),
            fs::FS_OP_LINK => {
                let name = match self.frame_name(req.frame_cap) {
                    Ok(name) => name,
                    Err(status) => return Reply::err(req.tag, status),
                };
                match self.vfs.link(brand, req.handle, req.offset, &name, now_ms) {
                    Ok(()) => Reply::ok(req.tag, 0, 0),
                    Err(e) => Reply::err(req.tag, e),
                }
            }
            fs::FS_OP_MOUNT | fs::FS_OP_UMOUNT => {
                let target = match self.frame_path(req.frame_cap) {
                    Ok(target) => target,
                    Err(status) => return Reply::err(req.tag, status),
                };
                let done = if req.opcode == fs::FS_OP_MOUNT {
                    self.vfs.mount(brand, req.handle, &target)
                } else {
                    self.vfs.umount(brand, &target)
                };
                match done {
                    Ok(()) => Reply::ok(req.tag, 0, 0),
                    Err(e) => Reply::err(req.tag, e),
                }
            }
            FS_OP_RENAME => self.op_rename(req.tag, brand, req.handle, req.offset, req.frame_cap, now_ms),
            FS_OP_TRUNCATE => match self.vfs.truncate(brand, req.handle, req.offset, now_ms) {
                Ok(()) => Reply::ok(req.tag, 0, 0),
                Err(e) => Reply::err(req.tag, e),
            },
            FS_OP_DUP => match self.vfs.dup(brand, req.handle) {
                Ok(handle) => Reply::ok(req.tag, handle, 0),
                Err(e) => Reply::err(req.tag, e),
            },
            FS_OP_FSYNC => self.op_fsync(req.tag, brand, req.handle),
            FS_OP_STATVFS => self.op_statvfs(req.tag, brand, req.handle, req.frame_cap),
            // v4 — the attribute plane (HLFS-spec ЗВ-5): the same
            // frame plumbing, seven more shapes. GETATTR answers a
            // frame (STAT's own shape); SETATTR/SETTIME read their
            // request records out of the conveyed frame; the xattr row
            // rides the frame both ways (XSET's offset word carries
            // the flags and the value's length).
            FS_OP_GETATTR => self.op_getattr(req.tag, brand, req.handle, req.frame_cap),
            FS_OP_SETATTR => self.op_setattr(req.tag, brand, req.handle, req.frame_cap, now_ms),
            FS_OP_SETTIME => self.op_settime(req.tag, brand, req.handle, req.frame_cap, now_ms),
            FS_OP_XGET => self.op_xget(req.tag, brand, req.handle, req.frame_cap),
            FS_OP_XSET => {
                self.op_xset(req.tag, brand, req.handle, req.offset, req.frame_cap, now_ms)
            }
            FS_OP_XLIST => self.op_xlist(req.tag, brand, req.handle, req.frame_cap),
            FS_OP_XREMOVE => self.op_xremove(req.tag, brand, req.handle, req.frame_cap, now_ms),
            // v5 — the event plane (HLFS-spec ЗВ-3): WATCH mints the
            // subscription (the mask rides the offset word), EVENTS
            // drains its queue a page at a time (the cursor rides the
            // offset word, the records ride the reply frame).
            FS_OP_WATCH => match self.vfs.watch(brand, req.handle, req.offset) {
                Ok((watch, cursor)) => Reply::ok(req.tag, watch, cursor),
                Err(e) => Reply::err(req.tag, e),
            },
            FS_OP_EVENTS => {
                self.op_events(req.tag, brand, req.handle, req.offset, req.frame_cap)
            }
            // Unreachable past validate()'s known-opcode gate.
            _ => Reply::err(req.tag, FS_E_BAD_OPCODE),
        }
    }

    /// Writes a record into the client's frame (mapped writable, the
    /// record at byte 0; `write` answers whether it fit).
    fn fill_frame(&mut self, frame: u64, write: impl FnOnce(&mut [u8]) -> bool) -> Result<(), u64> {
        let mut view = self.kernel.map_frame(frame, true).map_err(|_| FS_E_IO)?;
        let fitted = write(view.bytes_mut());
        self.kernel.unmap(&view).map_err(|_| FS_E_IO)?;
        if fitted { Ok(()) } else { Err(FS_E_BOUNDS) }
    }

    fn serve_media(&mut self, inv: &Invocation, req: fs::Request, now_ms: u64) -> Reply {
        let reply = self.serve_media_op(inv, req, now_ms);
        self.refresh_routes();
        reply
    }

    /// The installer's plane (v16, `crate::install`).
    fn serve_install(&mut self, inv: &Invocation, req: &fs::Request, now_ms: u64) -> Result<Reply, u64> {
        if !fs::is_installer_brand(inv.brand) {
            return Err(fs::FS_E_PERM);
        }
        if inv.resume_cap == VOID_CAP {
            return Err(FS_E_BAD_OPCODE);
        }
        let (id, frame) = (req.handle, req.frame_cap);
        let framed = req.opcode != fs::FS_OP_INSTALLED;
        let absent = |cap: u64| cap == VOID_CAP || cap == 0;
        if framed == absent(frame) || inv.caps[1..].iter().any(|&cap| !absent(cap)) {
            return Err(FS_E_BOUNDS);
        }
        let (r0, r1) = match req.opcode {
            fs::FS_OP_DISKS => {
                let room = self.kernel.map_frame(frame, true).map_err(|_| FS_E_IO)?;
                let count = room.bytes().len() / fs::DiskRow::LEN;
                self.kernel.unmap(&room).map_err(|_| FS_E_IO)?;
                let (rows, next) = self.media.disks(&self.vfs, id, count);
                let rows = rows.into_iter();
                (self.fill_rows(frame, fs::DiskRow::LEN, rows, |row, out| row.encode_into(out).is_some())? as u64, next)
            }
            fs::FS_OP_INSTALL => {
                let place = self.frame_record(frame, fs::InstallFrame::decode)?;
                // An installer whose window was closed may have left a piece
                // of a copy on the disk's worker.
                for backend in self.media.in_the_way(id) {
                    self.quiesce(backend);
                }
                let (boot, root) = self.media.install(&mut self.vfs, inv.brand, id, req.offset, &place, now_ms)?;
                (boot.into(), root.into())
            }
            _ => {
                for backend in self.media.backends(id) {
                    self.quiesce(backend);
                }
                self.media.installed(&mut self.vfs, inv.brand, id)?;
                (0, 0)
            }
        };
        Ok(Reply::ok(req.tag, r0, r1))
    }

    /// The history plane (v14): the core decides, this moves the frames.
    fn serve_history(&mut self, brand: u64, req: &fs::Request, now_ms: u64) -> Result<(u64, u64), u64> {
        let (handle, word) = (req.handle, req.offset);
        match req.opcode {
            fs::FS_OP_VERSIONS => {
                let states = self.vfs.states(brand, handle)?;
                let from = states.partition_point(|state| u64::from(state.no) < word);
                let rows = states[from..].iter().map(|state| {
                    let mut label = [0; 64];
                    let n = state.label.len().min(label.len());
                    label[..n].copy_from_slice(&state.label[..n]);
                    let kept = if state.kept { fs::FS_VERSION_KEPT } else { 0 };
                    let present = if state.present { fs::FS_VERSION_PRESENT } else { 0 };
                    fs::VersionRow {
                        no: state.no,
                        flags: (kept | present) as u32,
                        size: state.size,
                        mtime_ms: state.mtime_ms,
                        until_ms: state.until_ms,
                        label,
                    }
                });
                let filled = self.fill_rows(req.frame_cap, fs::VersionRow::LEN, rows, |row, out| row.encode_into(out).is_some())?;
                Ok((filled as u64, states.get(from + filled).map_or(0, |next| u64::from(next.no))))
            }
            fs::FS_OP_KEEP => {
                let label = match req.frame_cap == VOID_CAP {
                    true => String::new(),
                    false => {
                        let frame = self.frame_record(req.frame_cap, fs::LabelFrame::decode)?;
                        String::from(padded(&frame.label).filter(|label| !label.is_empty()).ok_or(FS_E_BAD_PATH)?)
                    }
                };
                self.vfs.keep(brand, handle, &label, now_ms).map(|no| (u64::from(no), 0))
            }
            fs::FS_OP_DROP => self.vfs.drop_state(brand, handle, word, now_ms).map(|left| (left, 0)),
            fs::FS_OP_TRASH => {
                let gone = self.vfs.trash(brand, handle)?;
                let from = gone.partition_point(|gone| gone.id <= word);
                let rows = gone[from..].iter().map(|gone| {
                    let mut name = [0; 256];
                    // Of 255 bytes at most, so a NUL ends it.
                    let n = gone.name.len().min(name.len() - 1);
                    name[..n].copy_from_slice(&gone.name.as_bytes()[..n]);
                    fs::TrashRow {
                        id: gone.id,
                        time_ms: gone.time_ms,
                        bytes: gone.bytes.unwrap_or(fs::FS_TRASH_UNCOUNTED),
                        kind: gone.kind.as_byte().into(),
                        flags: if gone.kept { fs::FS_TRASH_KEPT as u32 } else { 0 },
                        name,
                    }
                });
                let filled = self.fill_rows(req.frame_cap, fs::TrashRow::LEN, rows, |row, out| row.encode_into(out).is_some())?;
                let more = from + filled < gone.len();
                Ok((filled as u64, if more { gone[from + filled - 1].id } else { 0 }))
            }
            fs::FS_OP_RESTORE => {
                let place = match req.frame_cap == VOID_CAP {
                    true => None,
                    false => Some(self.frame_record(req.frame_cap, fs::PlaceFrame::decode)?),
                };
                let to = match &place {
                    None => None,
                    Some(place) => Some((place.dir, padded(&place.name).ok_or(FS_E_BAD_PATH)?)),
                };
                self.vfs.restore(brand, handle, word, to, now_ms).map(|()| (0, 0))
            }
            fs::FS_OP_PURGE => self.vfs.purge(brand, handle, word, now_ms).map(|()| (0, 0)),
            fs::FS_OP_HISTORY => self.vfs.history(brand, handle, word, now_ms).map(|(own, kept)| (own, kept.into())),
            fs::FS_OP_REMOVE_TREE => self.vfs.remove_tree(brand, handle, now_ms).map(|()| (0, 0)),
            _ => Err(FS_E_BAD_OPCODE),
        }
    }

    /// As many `rows` of `size` bytes as the frame holds; how many that was.
    /// A frame too small for one is the client's mistake, not an end.
    fn fill_rows<T>(
        &mut self,
        frame: u64,
        size: usize,
        mut rows: impl ExactSizeIterator<Item = T>,
        encode: impl Fn(&T, &mut [u8]) -> bool,
    ) -> Result<usize, u64> {
        let mut filled = 0;
        let all = rows.len();
        self.fill_frame(frame, |out| {
            for slot in out.chunks_exact_mut(size) {
                let Some(row) = rows.next() else { break };
                if !encode(&row, slot) {
                    return false;
                }
                filled += 1;
            }
            filled > 0 || all == 0
        })?;
        Ok(filled)
    }

    /// The record a request's frame carries.
    fn frame_record<T>(&mut self, frame: u64, decode: impl FnOnce(&[u8]) -> Option<T>) -> Result<T, u64> {
        let view = self.kernel.map_frame(frame, false).map_err(|_| FS_E_IO)?;
        let record = decode(view.bytes());
        self.kernel.unmap(&view).map_err(|_| FS_E_IO)?;
        record.ok_or(FS_E_BOUNDS)
    }

    fn retire_provider(&mut self, id: u64) -> Result<(), u64> {
        for backend in self.media.backends(id) {
            self.quiesce(backend);
        }
        let result = self.media.remove(&mut self.vfs, id);
        self.refresh_routes();
        result
    }

    fn serve_media_op(&mut self, inv: &Invocation, req: fs::Request, now_ms: u64) -> Reply {
        let tag = req.tag;
        // The supervisor's badge holds the whole plane; a utility's own
        // media badge (the manager mints it for apps granted `media`)
        // only the words `media_user_may` names.
        let supervisor = inv.brand == fs::FS_MEDIA_BRAND;
        if !supervisor && !(fs::is_media_user_brand(inv.brand) && fs::media_user_may(req.opcode)) {
            return Reply::err(tag, fs::FS_E_PERM);
        }
        if inv.resume_cap == VOID_CAP
            && !matches!(req.opcode, fs::FS_OP_MEDIA_ARRIVE | fs::FS_OP_MEDIA_REMOVE)
        {
            return Reply::err(tag, FS_E_BAD_OPCODE);
        }
        let absent = |cap| cap == VOID_CAP || cap == 0;
        let cap_count = match req.opcode {
            fs::FS_OP_MEDIA_ARRIVE => 2,
            fs::FS_OP_FORMAT | fs::FS_OP_PARTITION | fs::FS_OP_MEDIA_LIST | fs::FS_OP_FSCK => 1,
            _ => 0,
        };
        if inv.caps[cap_count..].iter().any(|&cap| !absent(cap)) {
            return Reply::err(tag, FS_E_BAD_PATH);
        }
        let id = req.handle;
        let result = match req.opcode {
            fs::FS_OP_MEDIA_ARRIVE if req.offset & !fs::FS_MEDIA_WHOLE == 0 => {
                if absent(inv.caps[0]) || absent(inv.caps[1]) {
                    return Reply::err(tag, FS_E_BOUNDS);
                }
                let (name, model) = match self.frame_medium(inv.caps[1]) {
                    Ok(label) => label,
                    Err(status) => return Reply::err(tag, status),
                };
                if fs::is_fixed_media(id) {
                    // The server-minted connection is the provider's lease
                    // and orders successive runs of the same disk's driver.
                    let Some(conn) = self.defer.map(|token| token.conn())
                        .filter(|&conn| nomad::wire::is_conn_badge(conn))
                    else {
                        return Reply::err(tag, fs::FS_E_BAD_PATH);
                    };
                    if let Some(&previous) = self.media_generations.get(&id) {
                        if conn <= previous {
                            return Reply::err(tag, fs::FS_E_EXISTS);
                        }
                        let _ = self.retire_provider(id);
                    }
                    self.media_generations.insert(id, conn);
                }
                let Some(connect) = self.media_connect.as_mut() else {
                    return Reply::err(tag, fs::FS_E_UNSUPPORTED);
                };
                match self.media.arrive(&mut self.vfs, id, &name, req.offset, |slot| connect(inv.caps[0], slot)) {
                    Ok(mount) => {
                        self.media.describe(id, model);
                        return Reply::ok(tag, id, mount.err().unwrap_or(fs::FS_OK));
                    }
                    Err(status) => Err(status),
                }
            }
            fs::FS_OP_MEDIA_REMOVE if req.offset == 0 && fs::is_fixed_media(id) => {
                match self.defer.map(|token| token.conn()) {
                    Some(conn) if self.media_generations.get(&id) == Some(&conn) =>
                        self.retire_provider(id),
                    _ => Err(fs::FS_E_NOT_FOUND),
                }
            }
            fs::FS_OP_MEDIA_REMOVE if req.offset == 0 => self.media.remove(&mut self.vfs, id),
            fs::FS_OP_MEDIA_EJECT if req.offset == 0 => self.media.eject(&mut self.vfs, id),
            fs::FS_OP_MEDIA_MOUNT if req.offset == 0 => self.media.mount(&mut self.vfs, id),
            fs::FS_OP_MEDIA_LIST => {
                if absent(req.frame_cap) {
                    return Reply::err(tag, FS_E_BOUNDS);
                }
                let Some((row, next)) = self.media.list(id) else {
                    return Reply::err(tag, fs::FS_E_NOT_FOUND);
                };
                return match self.fill_frame(req.frame_cap, |out| row.encode_into(out).is_some()) {
                    Ok(()) => Reply::ok(tag, next, 0),
                    Err(status) => Reply::err(tag, status),
                };
            }
            fs::FS_OP_FSCK => {
                if absent(req.frame_cap) {
                    return Reply::err(tag, FS_E_BOUNDS);
                }
                let (partition, level) = (req.offset as u32, req.offset >> 32);
                let frame = match self.media.fsck(id, partition, level) {
                    Ok(frame) => frame,
                    Err(status) => return Reply::err(tag, status),
                };
                return match self.fill_frame(req.frame_cap, |out| frame.encode_into(out).is_some()) {
                    Ok(()) => Reply::ok(tag, id, 0),
                    Err(status) => Reply::err(tag, status),
                };
            }
            fs::FS_OP_FORMAT | fs::FS_OP_PARTITION => {
                if absent(req.frame_cap) {
                    return Reply::err(tag, FS_E_BOUNDS);
                }
                let view = match self.kernel.map_frame(req.frame_cap, false) {
                    Ok(view) => view,
                    Err(_) => return Reply::err(tag, FS_E_IO),
                };
                let bytes = view.bytes();
                let (format, table) = if req.opcode == fs::FS_OP_FORMAT {
                    (fs::FormatFrame::decode(bytes), None)
                } else {
                    (None, fs::PartitionFrame::decode(bytes))
                };
                if self.kernel.unmap(&view).is_err() {
                    return Reply::err(tag, FS_E_IO);
                }
                match (format, table) {
                    (Some(frame), _) => self.media.format(&mut self.vfs, id, req.offset, &frame, now_ms),
                    (_, Some(frame)) => self.media.partition(&mut self.vfs, id, req.offset, &frame),
                    _ => return Reply::err(tag, FS_E_BOUNDS),
                }
            }
            _ => Err(FS_E_BAD_PATH),
        };
        match result {
            Ok(()) => Reply::ok(tag, id, 0),
            Err(status) => Reply::err(tag, status),
        }
    }

    // -- OPEN: the register fast path -----------------------------------

    fn op_open(&mut self, tag: u64, brand: u64, path: &[u64; 2]) -> Reply {
        let mut buf = [0u8; 16];
        match fs::decode_path(path[0], path[1], &mut buf) {
            Some(path) => match self.vfs.open(brand, path) {
                Ok((handle, _, size)) => Reply::opened(tag, handle, size),
                Err(e) => Reply::err(tag, e),
            },
            // An unterminated inline path is the OPEN_BUF shape's cue
            // (the client-side codec says NAME_TOO_LONG; the server
            // side says the same word).
            None => Reply::err(tag, FS_E_NAME_TOO_LONG),
        }
    }

    // -- OPEN_BUF: the path rides a frame --------------------------------

    fn op_open_buf(&mut self, tag: u64, brand: u64, frame: u64) -> Reply {
        let view = match self.kernel.map_frame(frame, false) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let reply = match nul_str(view.bytes()) {
            // The path must be NUL-terminated inside the frame's
            // coverage — an unterminated path is a malformed word, and
            // the coverage that cannot hold it is a bounds failure.
            Some(path) => match self.vfs.open(brand, path) {
                Ok((handle, _, size)) => Reply::opened(tag, handle, size),
                Err(e) => Reply::err(tag, e),
            },
            None => Reply::err(tag, FS_E_BOUNDS),
        };
        let _ = self.kernel.unmap(&view);
        reply
    }

    // -- READ / WRITE: the frame is the quantum --------------------------

    fn op_read(&mut self, tag: u64, brand: u64, handle: u64, offset: u64, frame: u64) -> Reply {
        // Always the frame-fill (2026-12-09). A module-backed file once
        // answered a one-page sub-window here, but every READ client
        // copies the bytes out (READ is a copy verb): the window cost
        // the server a slice + mint + close and the client a map +
        // unmap (a TLB shootdown) + close per 4 KiB, against one map
        // + unmap here. Zero-copy belongs to READ_WINDOW/IMAGE_WINDOW,
        // whose clients keep the mapping. The module backing's read is
        // a copy out of its permanent mapping.
        if let Some(target) = self.lane_target(brand, handle, false) {
            let target = match target {
                Ok(target) => target,
                Err(e) => return Reply::err(tag, e),
            };
            // Pinned: the client cannot pull the frame from under the
            // worker that fills it.
            let mut view = match self.kernel.map_frame_pinned(frame, true) {
                Ok(view) => view,
                Err(_) => return Reply::err(tag, FS_E_IO),
            };
            let out = view.bytes_mut();
            let work = Work::Read { dst: out.as_mut_ptr(), len: out.len(), fill: false };
            let job = self.job_state(tag, target, Some(view), None, Then::Count);
            return self.launch(job, offset, work);
        }
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        // The frame's coverage is the read's ask; the count read comes
        // back (0 — at/after EOF). Mapped writable: the fill is the
        // point (a read-only mapping would do as well, but the fill
        // needs the write bit and the kernel is the one to say no).
        let n = self.vfs.read(brand, handle, offset, view.bytes_mut());
        let _ = self.kernel.unmap(&view);
        match n {
            Ok(n) => Reply::ok(tag, n as u64, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    fn op_write(
        &mut self,
        brand: u64,
        request: &fs::Request,
        now_ms: u64,
    ) -> Reply {
        let tag = request.tag;
        let target = match self.lane_target(brand, request.handle, true) {
            Some(Err(e)) => return Reply::err(tag, e),
            Some(Ok(target)) => Some(target),
            None => None,
        };
        let mapped = if target.is_some() {
            self.kernel.map_frame_pinned(request.frame_cap, false)
        } else {
            self.kernel.map_frame(request.frame_cap, false)
        };
        let view = match mapped {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let bytes = view.bytes();
        let payload = if request.opcode == fs::FS_OP_WRITE_BUF {
            bytes.split_at_checked(fs::FS_WRITE_BUF_HEADER).and_then(|(header, payload)| {
                let len = usize::try_from(u64::from_le_bytes(header.try_into().ok()?)).ok()?;
                payload.get(..len)
            })
        } else {
            Some(bytes)
        };
        if let Some(target) = target {
            let Some(payload) = payload else {
                let _ = self.kernel.unmap(&view);
                return Reply::err(tag, FS_E_BOUNDS);
            };
            let work = Work::Write { src: payload.as_ptr(), len: payload.len(), now_ms };
            let generation = target.generation;
            let job = self.job_state(tag, target, Some(view), None, Then::Write { generation });
            return self.launch(job, request.offset, work);
        }
        let n = payload.ok_or(FS_E_BOUNDS).and_then(|payload| {
            self.vfs.write(brand, request.handle, request.offset, payload, now_ms)
        });
        let _ = self.kernel.unmap(&view);
        match n {
            Ok(n) => Reply::ok(tag, n as u64, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// `APPEND`/`APPEND_BUF` (v10): WRITE's frame shapes with the
    /// server-side anchor. On a lane the worker resolves the file's
    /// end under the lane's own serialization (two sessions appending
    /// one log interleave); off the lanes the front is single-threaded
    /// — `Vfs::append`'s own anchor is exact. Reply: (written, new_end).
    fn op_append(
        &mut self,
        tag: u64,
        brand: u64,
        handle: u64,
        frame: u64,
        opcode: u64,
        now_ms: u64,
    ) -> Reply {
        // APPEND_BUF's length header — WRITE_BUF's own decode.
        fn buf_shape<'v>(view: &'v MapView, opcode: u64) -> Option<&'v [u8]> {
            let bytes = view.bytes();
            if opcode != fs::FS_OP_APPEND_BUF {
                return Some(bytes);
            }
            bytes
                .split_at_checked(fs::FS_WRITE_BUF_HEADER)
                .and_then(|(header, payload)| {
                    let len = usize::try_from(u64::from_le_bytes(header.try_into().ok()?)).ok()?;
                    payload.get(..len)
                })
        }
        let Some(target) = self.lane_target(brand, handle, true) else {
            let view = match self.kernel.map_frame(frame, false) {
                Ok(view) => view,
                Err(_) => return Reply::err(tag, FS_E_IO),
            };
            let payload = buf_shape(&view, opcode);
            let r = payload
                .ok_or(FS_E_BOUNDS)
                .and_then(|payload| self.vfs.append(brand, handle, payload, now_ms));
            let _ = self.kernel.unmap(&view);
            return match r {
                Ok((n, end)) => Reply::ok(tag, u64::from(n), end),
                Err(e) => Reply::err(tag, e),
            };
        };
        let target = match target {
            Ok(target) => target,
            Err(e) => return Reply::err(tag, e),
        };
        let view = match self.kernel.map_frame_pinned(frame, false) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let Some(payload) = buf_shape(&view, opcode) else {
            let _ = self.kernel.unmap(&view);
            return Reply::err(tag, FS_E_BOUNDS);
        };
        let work = Work::Append { src: payload.as_ptr(), len: payload.len(), now_ms };
        let generation = target.generation;
        let job = self.job_state(tag, target, Some(view), None, Then::Append { generation });
        self.launch(job, 0, work)
    }

    /// `SEARCH` (v10): the backing's term index under the search root.
    /// caps[0] carries the query (the whole frame is the ask, cut at
    /// the first NUL, [`FS_SEARCH_QUERY_MAX`] bound), caps[1] the
    /// reply frame the rows pack into (the BATCH raw-slot rule). The
    /// reply: (packed bytes, flags).
    fn op_search(&mut self, tag: u64, brand: u64, request: &fs::Request, inv: &Invocation) -> Reply {
        let (limit, names_only) = fs::decode_search_arg(request.offset);
        let limit = if limit == 0 { fs::FS_SEARCH_LIMIT_DEFAULT } else { limit };
        let reply_frame = inv.caps[1];
        if reply_frame == VOID_CAP {
            return Reply::err(tag, FS_E_BOUNDS);
        }
        // The query: map, cut at the NUL or the ask's bound, require
        // UTF-8 (the wire speaks UTF-8 — a byte soup is a bad path,
        // the frame-carrying row's own rule).
        let view = match self.kernel.map_frame(request.frame_cap, false) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let raw = view.bytes();
        let end = raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw.len())
            .min(fs::FS_SEARCH_QUERY_MAX);
        let query = core::str::from_utf8(&raw[..end]).ok();
        let _ = self.kernel.unmap(&view);
        let Some(query) = query.filter(|q| !q.is_empty()) else {
            return Reply::err(tag, FS_E_BAD_PATH);
        };
        match self.vfs.search(brand, request.handle, query, names_only, limit as usize) {
            Ok((hits, flags)) => {
                let mut view = match self.kernel.map_frame(reply_frame, true) {
                    Ok(view) => view,
                    Err(_) => return Reply::err(tag, FS_E_IO),
                };
                let out = view.bytes_mut();
                let mut at = 0usize;
                for hit in &hits {
                    let row = fs::SearchRow {
                        score: hit.score,
                        kind: hit.kind.as_byte(),
                        size: hit.size,
                        mtime_ms: hit.mtime_ms,
                        path: &hit.path,
                    };
                    match row.encode_into(&mut out[at..]) {
                        Some(n) => {
                            at += n;
                        }
                        // The frame filled: the rest of the answer is a
                        // narrower query away — no cursor, the honest
                        // truncation (documented in the ABI).
                        None => break,
                    }
                }
                let _ = self.kernel.unmap(&view);
                Reply::ok(tag, at as u64, flags)
            }
            Err(e) => Reply::err(tag, e),
        }
    }

    // -- The session data area (2026-12-09) -------------------------------

    /// Whose the data area of the request being served is: the
    /// connection's; the brand's when no reply token names one.
    fn area_key(&self, brand: u64) -> u64 {
        self.defer.as_ref().map_or(brand, |token| token.conn())
    }

    /// BIND_DATA: map the client's frame once, pinned, as this
    /// connection's data area (a second bind replaces the first).
    fn op_bind_data(&mut self, tag: u64, brand: u64, frame: u64) -> Reply {
        if frame == VOID_CAP {
            return Reply::err(tag, fs::FS_E_BOUNDS);
        }
        let view = match self.kernel.map_data_area(frame) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let len = view.pages * 4096;
        let key = self.area_key(brand);
        if let Some(old) = self.data_areas.insert(key, view) {
            self.retire_area(key, old);
        }
        Reply::ok(tag, len, 0)
    }

    /// READ_DATA: up to `len` bytes at `offset` into the data area.
    fn op_read_data(&mut self, tag: u64, brand: u64, word: u64, offset: u64) -> Reply {
        let (handle, len) = fs::decode_data_arg(word);
        let key = self.area_key(brand);
        let Some(area) = self.data_areas.get_mut(&key) else {
            return Reply::err(tag, fs::FS_E_BAD_OPCODE);
        };
        let Some(out) = area.bytes_mut().get_mut(..len) else {
            return Reply::err(tag, fs::FS_E_BOUNDS);
        };
        let work = Work::Read { dst: out.as_mut_ptr(), len, fill: false };
        if let Some(target) = self.lane_target(brand, handle, false) {
            return match target {
                Ok(target) => {
                    let job = self.job_state(tag, target, None, Some(key), Then::Count);
                    self.launch(job, offset, work)
                }
                Err(e) => Reply::err(tag, e),
            };
        }
        let Some(out) = self.data_areas.get_mut(&key).and_then(|area| area.bytes_mut().get_mut(..len)) else {
            return Reply::err(tag, fs::FS_E_BOUNDS);
        };
        match self.vfs.read(brand, handle, offset, out) {
            Ok(n) => Reply::ok(tag, n as u64, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// WRITE_DATA: the data area's first `len` bytes at `offset`.
    fn op_write_data(&mut self, tag: u64, brand: u64, word: u64, offset: u64, now_ms: u64) -> Reply {
        let (handle, len) = fs::decode_data_arg(word);
        let key = self.area_key(brand);
        let Some(area) = self.data_areas.get(&key) else {
            return Reply::err(tag, fs::FS_E_BAD_OPCODE);
        };
        let Some(payload) = area.bytes().get(..len) else {
            return Reply::err(tag, fs::FS_E_BOUNDS);
        };
        let work = Work::Write { src: payload.as_ptr(), len, now_ms };
        if let Some(target) = self.lane_target(brand, handle, true) {
            return match target {
                Ok(target) => {
                    let generation = target.generation;
                    let job = self.job_state(tag, target, None, Some(key), Then::Write { generation });
                    self.launch(job, offset, work)
                }
                Err(e) => Reply::err(tag, e),
            };
        }
        let Some(payload) = self.data_areas.get(&key).and_then(|area| area.bytes().get(..len)) else {
            return Reply::err(tag, fs::FS_E_BOUNDS);
        };
        match self.vfs.write(brand, handle, offset, payload, now_ms) {
            Ok(n) => Reply::ok(tag, n as u64, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// COPY: up to `FS_COPY_MAX` bytes from one handle to another at
    /// `offset`, inside the server (the VFS path: any two backings).
    fn op_copy(&mut self, tag: u64, brand: u64, word: u64, offset: u64, now_ms: u64) -> Reply {
        let (from, to) = fs::decode_copy_arg(word);
        if offset == 0 {
            // The file's forks travel with its bytes (best effort: a
            // destination that cannot hold them still gets the data).
            let _ = self.vfs.copy_forks(brand, from, to, now_ms);
        }
        // To a disk the bytes go on its lane: an installer copies a whole
        // system, and everybody else is served meanwhile.
        if let Some(target) = self.lane_target(brand, to, true) {
            let target = match target {
                Ok(target) => target,
                Err(e) => return Reply::err(tag, e),
            };
            let then = Then::Write { generation: target.generation };
            let mut job = self.job_state(tag, target, None, None, then);
            let work = match self.lane_target(brand, from, false) {
                Some(Ok(source)) => {
                    let work = Work::Copy { from: source.cell.clone(), node: source.node, now_ms };
                    self.vfs.pin(source.backend, source.node);
                    job.source = Some(source);
                    work
                }
                Some(Err(e)) => return Reply::err(tag, e),
                None => {
                    job.held = alloc::vec![0; COPY_HELD];
                    match self.vfs.read(brand, from, offset, &mut job.held) {
                        Ok(0) => return Reply::ok(tag, 0, 0),
                        Ok(n) => Work::Write { src: job.held.as_ptr(), len: n as usize, now_ms },
                        Err(e) => return Reply::err(tag, e),
                    }
                }
            };
            return self.launch(job, offset, work);
        }
        let mut buf = alloc::vec![0u8; COPY_STEP];
        let mut done = 0u64;
        while done < fs::FS_COPY_MAX {
            let at = offset + done;
            let n = match self.vfs.read(brand, from, at, &mut buf) {
                Ok(0) => break,
                Ok(n) => n as usize,
                Err(e) if done == 0 => return Reply::err(tag, e),
                Err(_) => break,
            };
            let mut put = 0;
            while put < n {
                match self.vfs.write(brand, to, at + put as u64, &buf[put..n], now_ms) {
                    Ok(0) => return Reply::err(tag, FS_E_IO),
                    Ok(w) => put += w as usize,
                    // Bytes already copied stand: the count says how far.
                    Err(e) if done == 0 && put == 0 => return Reply::err(tag, e),
                    Err(_) => return Reply::ok(tag, done + put as u64, 0),
                }
            }
            done += n as u64;
            if n < buf.len() {
                break;
            }
        }
        Reply::ok(tag, done, 0)
    }

    // -- WALK / CREATE: the name rides a frame ---------------------------

    fn op_walk(&mut self, tag: u64, brand: u64, handle: u64, frame: u64) -> Reply {
        let name = match self.frame_name(frame) {
            Ok(name) => name,
            Err(status) => return Reply::err(tag, status),
        };
        match self.vfs.walk(brand, handle, &name) {
            Ok((new_handle, qid)) => Reply::ok(tag, new_handle, qid),
            Err(e) => Reply::err(tag, e),
        }
    }

    fn op_create(
        &mut self,
        tag: u64,
        brand: u64,
        dir_handle: u64,
        kind: u64,
        frame: u64,
        now_ms: u64,
    ) -> Reply {
        // The v3.1 kind-2 shape: the frame carries `name NUL target NUL`
        // (the two-name decode is only tried for a symlink; file/dir
        // keep the single-name frame). A symlink CREATE without the
        // second name is a malformed word. The target obeys
        // `valid_target` (v4 — the POSIX round: absolute and
        // multi-component targets, `.`/`..` still refused).
        if kind == FS_KIND_SYMLINK as u64 {
            let (name, target) = match self.frame_name_and_target(frame) {
                Ok(pair) => pair,
                Err(status) => return Reply::err(tag, status),
            };
            return match self.vfs.create_symlink(brand, dir_handle, &name, &target, now_ms) {
                Ok((handle, qid)) => Reply::ok(tag, handle, qid),
                Err(e) => Reply::err(tag, e),
            };
        }
        let name = match self.frame_name(frame) {
            Ok(name) => name,
            Err(status) => return Reply::err(tag, status),
        };
        match self.vfs.create(brand, dir_handle, &name, kind, now_ms) {
            Ok((handle, qid)) => Reply::ok(tag, handle, qid),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// Maps a name frame and decodes its single component (≤255
    /// bytes, NUL-terminated, the wire's `encode_name` form). Answers
    /// the wire status on refusal (an illegal or unterminated name is
    /// a malformed word; a mapping refusal is the transfer's).
    /// A NUL-terminated absolute path in the frame (MOUNT, UMOUNT).
    fn frame_path(&mut self, frame: u64) -> Result<String, u64> {
        let view = self.kernel.map_frame(frame, false).map_err(|_| FS_E_IO)?;
        let path = nul_str(view.bytes()).map(String::from);
        let _ = self.kernel.unmap(&view);
        path.ok_or(FS_E_BOUNDS)
    }

    fn frame_name(&mut self, frame: u64) -> Result<String, u64> {
        let view = self.kernel.map_frame(frame, false).map_err(|_| FS_E_IO)?;
        let name = fs::decode_name(view.bytes()).map(String::from);
        let _ = self.kernel.unmap(&view);
        name.ok_or(FS_E_BAD_PATH)
    }

    /// A medium's label: `name NUL`, then the maker's name of the disk,
    /// `model NUL`, which older providers leave out.
    fn frame_medium(&mut self, frame: u64) -> Result<(String, String), u64> {
        let view = self.kernel.map_frame(frame, false).map_err(|_| FS_E_IO)?;
        let bytes = view.bytes();
        let name = fs::decode_name(bytes).map(String::from);
        let model = name.as_ref().and_then(|name| nul_str(&bytes[name.len() + 1..]));
        let model = model.filter(|text| !text.chars().any(char::is_control)).map(|text| String::from(text.trim()));
        let _ = self.kernel.unmap(&view);
        Ok((name.ok_or(FS_E_BAD_PATH)?, model.unwrap_or_default()))
    }

    /// Maps a frame and decodes its two NUL-terminated components —
    /// the RENAME frame (`old NUL new NUL`), both names components.
    fn frame_two_names(&mut self, frame: u64) -> Result<(String, String), u64> {
        let view = self.kernel.map_frame(frame, false).map_err(|_| FS_E_IO)?;
        let names = fs::decode_two_names(view.bytes())
            .map(|(a, b)| (String::from(a), String::from(b)));
        let _ = self.kernel.unmap(&view);
        names.ok_or(FS_E_BAD_PATH)
    }

    /// Maps a frame and decodes `name NUL target NUL` — the v3.1
    /// symlink CREATE frame (the name a component, the target a whole
    /// POSIX path: absolute or relative, multi-component allowed).
    fn frame_name_and_target(&mut self, frame: u64) -> Result<(String, String), u64> {
        let view = self.kernel.map_frame(frame, false).map_err(|_| FS_E_IO)?;
        let pair = fs::decode_name_and_target(view.bytes())
            .map(|(a, b)| (String::from(a), String::from(b)));
        let _ = self.kernel.unmap(&view);
        pair.ok_or(FS_E_BAD_PATH)
    }

    // -- v3: the POSIX primitives row (docs/fs-abi-v2.md §11) ------------

    /// `OPENAT`: the relative path rides the frame (NUL-terminated,
    /// coverage-bounded — the OPEN_BUF reading rule); the reply is
    /// OPEN's shape. An unterminated path is a bounds failure, a
    /// leading `/` or a `.`/`..` component the walk boundary's
    /// `FS_E_BAD_PATH` (the server refuses, it does not normalize).
    fn op_openat(&mut self, tag: u64, brand: u64, dir_handle: u64, frame: u64) -> Reply {
        let view = match self.kernel.map_frame(frame, false) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let path = nul_str(view.bytes()).map(String::from);
        let _ = self.kernel.unmap(&view);
        let path = match path {
            Some(p) => p,
            None => return Reply::err(tag, FS_E_BOUNDS),
        };
        match self.vfs.openat(brand, dir_handle, &path) {
            Ok((handle, _, size)) => Reply::opened(tag, handle, size),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// `RENAME`: the two names ride one frame (`old NUL new NUL`, the
    /// `decode_two_names` shape); the new parent rides the offset word.
    /// The reply is the zero-results shape (the move either happened
    /// or carries its status word).
    fn op_rename(
        &mut self,
        tag: u64,
        brand: u64,
        old_dir: u64,
        new_dir: u64,
        frame: u64,
        now_ms: u64,
    ) -> Reply {
        let (old_name, new_name) = match self.frame_two_names(frame) {
            Ok(pair) => pair,
            Err(status) => return Reply::err(tag, status),
        };
        match self.vfs.rename(brand, old_dir, new_dir, &old_name, &new_name, now_ms) {
            Ok(()) => Reply::ok(tag, 0, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// `STATVFS`: the handle's backing answers one fixed StatVfs
    /// record (40 bytes) into the reply frame — the whole frame is the
    /// record, `result0` the word.
    fn op_statvfs(&mut self, tag: u64, brand: u64, handle: u64, frame: u64) -> Reply {
        let sv = match self.vfs.statvfs(brand, handle) {
            Ok(sv) => sv,
            Err(e) => return Reply::err(tag, e),
        };
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        // The record is 40 bytes: a frame that cannot hold it is a
        // bounds failure (the frame is the quantum here too).
        let reply = match sv.encode_into(view.bytes_mut()) {
            Some(total) => Reply::ok(tag, total as u64, 0),
            None => Reply::err(tag, FS_E_BOUNDS),
        };
        let _ = self.kernel.unmap(&view);
        reply
    }

    // -- v4: the attribute plane ----------------------------------------

    /// `GETATTR`: the handle's fixed-attribute row — the 96-byte
    /// AttrRow into the reply frame, `result0` the word (STATVFS's
    /// own shape).
    fn op_getattr(&mut self, tag: u64, brand: u64, handle: u64, frame: u64) -> Reply {
        let row = match self.vfs.attr_row(brand, handle) {
            Ok(row) => row,
            Err(e) => return Reply::err(tag, e),
        };
        // The second word distinguishes inode numbers from different
        // mounted backings. Older clients ignore it (no frame ABI change).
        let dev = match self.vfs.handle_backend(brand, handle) {
            Ok(backend) => backend as u64 + 1,
            Err(e) => return Reply::err(tag, e),
        };
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let reply = match row.encode_into(view.bytes_mut()) {
            Some(total) => Reply::ok(tag, total as u64, dev),
            None => Reply::err(tag, FS_E_BOUNDS),
        };
        let _ = self.kernel.unmap(&view);
        reply
    }

    /// `SETATTR`: the 24-byte AttrSet record in the request frame —
    /// chmod and chown's one verb.
    fn op_setattr(&mut self, tag: u64, brand: u64, handle: u64, frame: u64, now_ms: u64) -> Reply {
        let view = match self.kernel.map_frame(frame, false) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let set = fs::AttrSet::decode(view.bytes());
        let _ = self.kernel.unmap(&view);
        let Some(set) = set else {
            // A record the codec refuses is a malformed word — the
            // shape checks answer before any backing effect.
            return Reply::err(tag, FS_E_BAD_PATH);
        };
        match self.vfs.setattr(brand, handle, &set, now_ms) {
            Ok(()) => Reply::ok(tag, 0, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// `SETTIME`: the 32-byte TimeSet record in the request frame —
    /// utimensat and futimens's one verb.
    fn op_settime(&mut self, tag: u64, brand: u64, handle: u64, frame: u64, now_ms: u64) -> Reply {
        let view = match self.kernel.map_frame(frame, false) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let times = fs::TimeSet::decode(view.bytes());
        let _ = self.kernel.unmap(&view);
        let Some(times) = times else {
            return Reply::err(tag, FS_E_BAD_PATH);
        };
        match self.vfs.set_times(brand, handle, &times, now_ms) {
            Ok(()) => Reply::ok(tag, 0, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// `LOCK` (v12): one [`fs::LockRec`] in the frame, the answer back
    /// into it.
    fn op_lock(&mut self, tag: u64, brand: u64, handle: u64, frame: u64) -> Reply {
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let reply = match fs::LockRec::decode(view.bytes()) {
            None => Reply::err(tag, FS_E_BAD_PATH),
            Some(rec) => match self.vfs.lock(brand, handle, &rec) {
                Ok(out) => {
                    out.encode_into(view.bytes_mut());
                    Reply::ok(tag, 0, 0)
                }
                Err(e) => Reply::err(tag, e),
            },
        };
        let _ = self.kernel.unmap(&view);
        reply
    }

    /// `XGET`: the name in the request frame, the value out the reply
    /// frame (`result0` the value's byte length).
    fn op_xget(&mut self, tag: u64, brand: u64, handle: u64, frame: u64) -> Reply {
        let name = match self.frame_name(frame) {
            Ok(name) => name,
            Err(status) => return Reply::err(tag, status),
        };
        let value = match self.vfs.xattr_get(brand, handle, &name) {
            Ok(v) => v,
            Err(e) => return Reply::err(tag, e),
        };
        if value.len() > fs::FS_XATTR_MAX_VALUE {
            // The budget the ABI pins: a value that cannot ride one
            // frame is a bounds failure, never a silent truncation.
            return Reply::err(tag, FS_E_BOUNDS);
        }
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        view.bytes_mut()[..value.len()].copy_from_slice(&value);
        let _ = self.kernel.unmap(&view);
        Reply::ok(tag, value.len() as u64, 0)
    }

    /// `XSET`: the `name NUL value` frame, the offset word carrying
    /// the flags and the value's byte length — both halves the
    /// validator's own row upstream. The name and the value bytes are
    /// taken out of the mapped view as owned data before the unmap
    /// (the view's borrow ends at the frame's edge — the frame_name
    /// discipline's own rule).
    fn op_xset(
        &mut self,
        tag: u64,
        brand: u64,
        handle: u64,
        offset: u64,
        frame: u64,
        now_ms: u64,
    ) -> Reply {
        let flags = fs::xattr_flags(offset);
        let value_len = fs::xattr_value_len(offset);
        let pair = {
            let view = match self.kernel.map_frame(frame, false) {
                Ok(view) => view,
                Err(_) => return Reply::err(tag, FS_E_IO),
            };
            let pair = (|| {
                let bytes = view.bytes();
                let nul = bytes.iter().position(|&b| b == 0)?;
                if nul == 0 || nul > fs::FS_NAME_MAX {
                    return None;
                }
                let name = core::str::from_utf8(&bytes[..nul]).ok()?;
                // The value's extent is the wire's word: the bytes are
                // arbitrary (a NUL cannot delimit them) and the frame's
                // coverage is page-rounded, so everything past the
                // declared length is the client's scratch — never the
                // record.
                let end = nul + 1 + value_len;
                if end > bytes.len() {
                    return None;
                }
                Some((
                    alloc::string::String::from(name),
                    alloc::vec::Vec::from(&bytes[nul + 1..end]),
                ))
            })();
            let _ = self.kernel.unmap(&view);
            pair
        };
        let Some((name, value)) = pair else {
            return Reply::err(tag, FS_E_BAD_PATH);
        };
        match self.vfs.xattr_set(brand, handle, &name, &value, flags, now_ms) {
            Ok(()) => Reply::ok(tag, 0, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// `XLIST`: the names packed `name NUL name NUL …` into the reply
    /// frame (`result0` the total bytes). A list that cannot fit its
    /// frame is a bounds failure — an honest refusal, never a silent
    /// truncation (a truncated list would lie about completeness).
    fn op_xlist(&mut self, tag: u64, brand: u64, handle: u64, frame: u64) -> Reply {
        let names = match self.vfs.xattr_list(brand, handle) {
            Ok(names) => names,
            Err(e) => return Reply::err(tag, e),
        };
        let total: usize = names.iter().map(|n| n.len() + 1).sum();
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        if total > view.bytes().len() {
            let _ = self.kernel.unmap(&view);
            return Reply::err(tag, FS_E_BOUNDS);
        }
        let mut at = 0usize;
        for name in &names {
            let b = name.as_bytes();
            view.bytes_mut()[at..at + b.len()].copy_from_slice(b);
            view.bytes_mut()[at + b.len()] = 0;
            at += b.len() + 1;
        }
        let _ = self.kernel.unmap(&view);
        Reply::ok(tag, total as u64, 0)
    }

    /// `XREMOVE`: the name in the request frame.
    fn op_xremove(&mut self, tag: u64, brand: u64, handle: u64, frame: u64, now_ms: u64) -> Reply {
        let name = match self.frame_name(frame) {
            Ok(name) => name,
            Err(status) => return Reply::err(tag, status),
        };
        match self.vfs.xattr_remove(brand, handle, &name, now_ms) {
            Ok(()) => Reply::ok(tag, 0, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    // -- v5: the event plane (ЗВ-3, FS-UPGRADES.md §14) -----------------

    /// `EVENTS`: one page of records from `cursor` on — the records
    /// pack greedily into the reply frame (READDIR's own discipline),
    /// `result0` the packed bytes, `result1` the next cursor (the last
    /// packed record's seq, the request's own cursor when the page
    /// emptied — "caught up"; pass it back verbatim). A frame that
    /// cannot hold a single record cannot serve the plane at all — a
    /// bounds failure, never a silent cut.
    fn op_events(
        &mut self,
        tag: u64,
        brand: u64,
        handle: u64,
        cursor: u64,
        frame: u64,
    ) -> Reply {
        let records = match self.vfs.events(brand, handle, cursor) {
            Ok(records) => records,
            Err(e) => return Reply::err(tag, e),
        };
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let mut packed = 0usize;
        let mut next = cursor;
        for record in &records {
            match record.as_record().encode_into(&mut view.bytes_mut()[packed..]) {
                Some(total) => {
                    packed += total;
                    next = record.seq();
                }
                None => break,
            }
        }
        let _ = self.kernel.unmap(&view);
        if packed == 0 && !records.is_empty() {
            // A frame too small for a single record cannot serve the
            // plane (READDIR's own rule).
            return Reply::err(tag, FS_E_BOUNDS);
        }
        Reply::ok(tag, packed as u64, next)
    }

    // -- STAT / READDIR: the reply rides a frame -------------------------

    fn op_stat(&mut self, tag: u64, brand: u64, handle: u64, frame: u64) -> Reply {
        let entry = match self.vfs.stat(brand, handle) {
            Ok(entry) => entry,
            Err(e) => return Reply::err(tag, e),
        };
        let stat = fs::Stat {
            kind: entry.stat.kind.as_byte(),
            version: entry.stat.version,
            ident: entry.stat.ident,
            size: entry.stat.size,
            mtime_ms: entry.stat.mtime_ms,
            name: &entry.name,
        };
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        // A stat the frame cannot hold is a bounds failure — the
        // frame is the quantum here too.
        let reply = match stat.encode_into(view.bytes_mut()) {
            Some(total) => Reply::ok(tag, total as u64, 0),
            None => Reply::err(tag, FS_E_BOUNDS),
        };
        let _ = self.kernel.unmap(&view);
        reply
    }

    fn op_readdir(
        &mut self,
        tag: u64,
        brand: u64,
        handle: u64,
        cookie: u64,
        frame: u64,
    ) -> Reply {
        // The merged listing from the cookie on (the whole page — the
        // packing below is what the frame's coverage can bear).
        let (page, end) = match self.vfs.readdir(brand, handle, cookie, usize::MAX) {
            Ok(pair) => pair,
            Err(e) => return Reply::err(tag, e),
        };
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        // Greedy packing: entries stream into the frame until one does
        // not fit; the next cookie is where the packing stopped (the
        // cookie is an offset into the listing, not a promise — §3).
        let mut packed = 0u64;
        let mut off = 0usize;
        for entry in &page {
            let stat = fs::Stat {
                kind: entry.stat.kind.as_byte(),
                version: entry.stat.version,
                ident: entry.stat.ident,
                size: entry.stat.size,
                mtime_ms: entry.stat.mtime_ms,
                name: &entry.name,
            };
            match stat.encode_into(&mut view.bytes_mut()[off..]) {
                Some(total) => {
                    off += total;
                    packed += 1;
                }
                None => break,
            }
        }
        let _ = self.kernel.unmap(&view);
        if packed == 0 && !page.is_empty() {
            // A frame too small for a single entry cannot serve the
            // plane at all.
            return Reply::err(tag, FS_E_BOUNDS);
        }
        let next = if packed == page.len() as u64 {
            end
        } else {
            // The packing stopped mid-page: the cookie is the last
            // PACKED entry's identity (plan #5) — an offset races a
            // listing that grows or shrinks between the calls.
            crate::server::readdir_cookie(&page[packed as usize - 1].name)
        };
        Reply::ok(tag, off as u64, next)
    }

    // -- READ_WINDOW: the mmap plane, materialized ------------------------

    /// `READ_WINDOW` in two shapes, one wire (§6):
    ///
    /// * **the module backing, a page-aligned offset** — the window is
    ///   *minted* over the file's own pages, `[align(offset),
    ///   page_round(EOF))`: zero copies by construction, the client's
    ///   `MEM_MAP(window)` lands the module's very bytes, and the
    ///   result word is the valid byte count (the tail to the page
    ///   round is the module's verified zero padding);
    /// * **everything else** (a copy backing, an unaligned offset) — the
    ///   range is *materialized*: a fresh pool frame (page-rounded up,
    ///   zero-padded tail), the file's bytes copied at its head, a
    ///   read-only window capability minted over the whole frame. This
    ///   is the mode-2 shape (the page-cache's honest stand-in): the
    ///   window is a snapshot, not shared physics.
    ///
    /// Either way `0` + void is EOF. `MEM_ALLOC` has no free: a
    /// materialized page is spent for the server's life (the real
    /// cache's eviction/revoke is §6's seam); a minted window costs
    /// nothing — the module's pages were already the file.
    fn op_read_window(&mut self, tag: u64, brand: u64, handle: u64, offset: u64, cache: bool) -> Reply {
        self.op_read_window_as(tag, brand, handle, offset, cache, false)
    }

    /// READ_WINDOW, or IMAGE_WINDOW (`exec`): an image snapshot's cap
    /// also carries EXEC (never WRITE or MINT — the page grant's rule),
    /// so a loader maps whole text pages straight from the one cached
    /// snapshot every process shares (2026-12-08).
    fn op_read_window_as(&mut self, tag: u64, brand: u64, handle: u64, offset: u64, cache: bool, exec: bool) -> Reply {
        // The zero-copy plane: the module backing's own pages.
        match self.vfs.window(brand, handle) {
            Err(e) => return Reply::err(tag, e),
            Ok(Some(facts)) => {
                if offset >= facts.len {
                    // At/after EOF: the empty window (the spec's EOF shape).
                    return Reply {
                        tag,
                        status: fs::FS_OK,
                        result0: 0,
                        result1: 0,
                        window_cap: VOID_CAP,
                    };
                }
                let start = facts.off + offset;
                if start % fs::FS_PAGE_SIZE == 0 {
                    // page_round(EOF): the file's last byte's page end —
                    // the tail beyond the valid bytes is the module's
                    // verified zero padding.
                    let end = (facts.off + facts.len).div_ceil(fs::FS_PAGE_SIZE)
                        * fs::FS_PAGE_SIZE;
                    let window_len = facts.len - offset;
                    // An image snapshot carries EXEC when the module's
                    // frame allows it; else the read-only window (the
                    // loader then takes page grants for text).
                    let len = end - start;
                    let minted = if exec {
                        self.kernel
                            .mint_image_subwindow(facts.frame, start, len)
                            .or_else(|_| self.kernel.mint_ro_subwindow(facts.frame, start, len))
                    } else {
                        self.kernel.mint_ro_subwindow(facts.frame, start, len)
                    };
                    if let Ok(cap) = minted {
                        return Reply { tag, status: fs::FS_OK, result0: window_len, result1: 0, window_cap: cap };
                    }
                }
                // An unaligned offset cannot start a page-granular
                // window — the byte-exact shape materializes below.
            }
            Ok(None) => {}
        }
        let entry = match self.vfs.stat(brand, handle) {
            Ok(entry) => entry,
            Err(e) => return Reply::err(tag, e),
        };
        if offset >= entry.stat.size {
            // At/after EOF: the empty window (the spec's EOF shape).
            return Reply { tag, status: fs::FS_OK, result0: 0, result1: 0, window_cap: VOID_CAP };
        }
        let valid = entry.stat.size - offset;
        let Some(pages) = valid.div_ceil(4096).checked_next_power_of_two() else {
            return Reply::err(tag, FS_E_BOUNDS);
        };
        let key = if cache {
            match self.vfs.cache_key(brand, handle) {
                Ok(file) => Some((file, offset)),
                Err(e) => return Reply::err(tag, e),
            }
        } else {
            None
        };
        if let Some(&(frame, n, _)) = key.as_ref().and_then(|key| self.file_windows.get(key)) {
            return self.window_reply(tag, frame, n, pages, exec);
        }
        // The budget (plan #15, pool-derived since 2026-12-09): the
        // honest word at the limit is the server's own BUSY, not a later
        // IO for uninvolved clients when the pool runs dry.
        if !self.window_room(pages) {
            return Reply::err(tag, FS_E_BUSY);
        }
        let (frame, _phys) = match self.kernel.frame_alloc(pages) {
            Ok(pair) => pair,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => {
                self.kernel.destroy_frame(frame);
                return Reply::err(tag, FS_E_IO);
            }
        };
        // Pool pages are not zeroed — the tail beyond the valid bytes
        // is this op's own guarantee.
        let fill = view.bytes_mut();
        fill.fill(0);
        if let Some(target) = self.lane_target(brand, handle, false) {
            let target = match target {
                Ok(target) => target,
                Err(e) => {
                    let _ = self.kernel.unmap(&view);
                    self.kernel.destroy_frame(frame);
                    return Reply::err(tag, e);
                }
            };
            let work = Work::Read { dst: view.bytes_mut().as_mut_ptr(), len: valid as usize, fill: true };
            // Counted while it fills: concurrent fills share the budget.
            self.window_outstanding_pages += pages;
            let job = self.job_state(tag, target, Some(view), None, Then::Window { frame, pages, exec, key });
            return self.launch(job, offset, work);
        }
        let read = self.vfs.read(brand, handle, offset, &mut fill[..valid as usize]);
        if self.kernel.unmap(&view).is_err() {
            self.kernel.destroy_frame(frame);
            return Reply::err(tag, FS_E_IO);
        }
        self.window_filled(tag, frame, pages, exec, key, read)
    }

    /// A materialized window's frame holds its bytes (`read`): mint it,
    /// keep it (cached under `key`, or loose), or drop it.
    fn window_filled(&mut self, tag: u64, frame: u64, pages: u64, exec: bool, key: Option<WindowKey>, read: Result<u32, u64>) -> Reply {
        let n = match read {
            Ok(n) => u64::from(n),
            Err(e) => {
                self.kernel.destroy_frame(frame);
                return Reply::err(tag, e);
            }
        };
        // Two fills of one snapshot raced (workers): the first stays.
        if let Some(&(cached, len, cached_pages)) = key.as_ref().and_then(|key| self.file_windows.get(key)) {
            self.kernel.destroy_frame(frame);
            return self.window_reply(tag, cached, len, cached_pages, exec);
        }
        let reply = self.window_reply(tag, frame, n, pages, exec);
        if reply.status == fs::FS_OK {
            self.window_outstanding_pages += pages;
            match key {
                Some(key) => {
                    self.file_windows.insert(key, (frame, n, pages));
                }
                None => self.loose_windows.push((frame, pages)),
            }
        } else {
            self.kernel.destroy_frame(frame);
        }
        reply
    }

    /// An image page's frame holds its bytes (a worker's fill).
    fn page_filled(&mut self, tag: u64, frame: u64, key: PageKey, len: u64, execute: bool, read: Result<u32, u64>) -> Reply {
        let status = match read {
            Ok(n) if u64::from(n) == len => None,
            Ok(_) => Some(FS_E_BOUNDS),
            Err(e) => Some(e),
        };
        if let Some(status) = status {
            self.kernel.destroy_frame(frame);
            return Reply::err(tag, status);
        }
        let frame = match self.image_pages.get(&key) {
            Some(&cached) => {
                self.kernel.destroy_frame(frame);
                cached
            }
            None => {
                self.window_outstanding_pages += 1;
                self.image_pages.insert(key, frame);
                frame
            }
        };
        match self.kernel.mint_image_page(frame, execute) {
            Ok(window_cap) => Reply { tag, status: fs::FS_OK, result0: len, result1: 1, window_cap },
            Err(_) => Reply::err(tag, FS_E_IO),
        }
    }

    // -- The media lanes (crate::lanes) ----------------------------------

    /// Where a data request's bytes move: `None` on this thread (no
    /// workers, a reply that cannot wait, a backing that is not a
    /// medium's — RAM and boot files are memory copies), else the
    /// medium's lane, or the gate's refusal.
    fn lane_target(&self, brand: u64, handle: u64, write: bool) -> Option<Result<Target, u64>> {
        if self.lanes.is_none() || self.defer.is_none() {
            return None;
        }
        let backend = self.vfs.handle_backend(brand, handle).ok()?;
        let (lane, cell) = self.routes.get(&backend)?.clone();
        Some(
            self.vfs
                .data_target(brand, handle, write)
                .map(|(backend, node, generation)| Target { backend, node, generation, lane, cell }),
        )
    }

    fn job_state(&self, tag: u64, target: Target, view: Option<MapView>, area: Option<u64>, then: Then) -> JobState {
        JobState {
            tag,
            lane: target.lane,
            backend: target.backend,
            node: target.node,
            cell: target.cell,
            view,
            area,
            source: None,
            held: Vec::new(),
            then,
        }
    }

    /// Hands the transfer to its lane and defers the reply; a lane that
    /// refuses (a full queue) or a reply that cannot wait runs it here.
    fn launch(&mut self, state: JobState, offset: u64, work: Work) -> Reply {
        let id = self.next_job;
        self.next_job += 1;
        let job = Job::new(id, state.lane, state.cell.clone(), state.node, offset, work);
        self.vfs.pin(state.backend, state.node);
        let submitted = match (self.defer.take(), self.lanes.as_mut()) {
            (Some(token), Some(lanes)) => lanes.submit(job).map(|()| token),
            _ => Err(job),
        };
        match submitted {
            Ok(token) => {
                let tag = state.tag;
                self.pending.insert(id, Pending { token, caps: [VOID_CAP; 4], job: state });
                self.deferred = Some(id);
                Reply::ok(tag, 0, 0)
            }
            Err(mut job) => {
                let result = job.run();
                self.finish(state, result)
            }
        }
    }

    /// FSYNC. The flush of a slow disk takes seconds, and the loop serves
    /// everybody: the lane's flusher does it, and the reply waits there.
    fn op_fsync(&mut self, tag: u64, brand: u64, handle: u64) -> Reply {
        let route = self.vfs.handle_node(brand, handle).ok().and_then(|(b, node)| Some((b, node, self.routes.get(&b)?.clone())));
        if let (Some((backend, node, (lane, cell))), Some(token), Some(lanes)) = (route, self.defer, self.lanes.as_mut()) {
            let id = self.next_job;
            let job = Job::new(id, lane, cell.clone(), node, 0, Work::Fence);
            if lanes.submit(job).is_ok() {
                self.next_job += 1;
                self.defer = None;
                let state = JobState { tag, lane, backend, node, cell, view: None, area: None, source: None, held: Vec::new(), then: Then::Fence };
                self.pending.insert(id, Pending { token, caps: [VOID_CAP; 4], job: state });
                self.deferred = Some(id);
                return Reply::ok(tag, 0, 0);
            }
        }
        match self.vfs.fsync(brand, handle) {
            Ok(()) => Reply::ok(tag, 0, 0),
            Err(e) => Reply::err(tag, e),
        }
    }

    /// The reply of a job that ran.
    fn finish(&mut self, state: JobState, result: Result<(u32, u64), u64>) -> Reply {
        let JobState { tag, backend, node, cell, view, area, source, then, .. } = state;
        // A medium removed meanwhile took its handles and pins with it;
        // the index may name another mount now.
        let mounted = |backend: usize, cell: &BackendCell| self.routes.get(&backend).is_some_and(|(_, c)| alloc::sync::Arc::ptr_eq(c, cell));
        let live = mounted(backend, &cell);
        let source = source.map(|source| (mounted(source.backend, &source.cell), source));
        // A copy at the source's end wrote nothing.
        let wrote = source.is_none() || !matches!(result, Ok((0, _)));
        if let Some((true, source)) = source {
            self.vfs.unpin(source.backend, source.node);
        }
        if live && !matches!(then, Then::Fence) {
            self.vfs.unpin(backend, node);
        }
        let unmapped = view.as_ref().is_none_or(|view| self.kernel.unmap(view).is_ok());
        let count = |result: Result<(u32, u64), u64>| match result {
            Ok((n, r1)) => Reply::ok(tag, u64::from(n), r1),
            Err(e) => Reply::err(tag, e),
        };
        let reply = match then {
            Then::Count | Then::Fence => count(result),
            Then::Write { generation } | Then::Append { generation } => {
                if result.is_ok() && live && wrote {
                    self.vfs.note_write(backend, node, generation);
                }
                count(result)
            }
            Then::Window { frame, pages, exec, key } => {
                self.window_outstanding_pages = self.window_outstanding_pages.saturating_sub(pages);
                let result = if unmapped { result } else { Err(FS_E_IO) };
                self.window_filled(tag, frame, pages, exec, key, result.map(|(n, _)| n))
            }
            Then::Page { frame, key, len, execute } => {
                self.window_outstanding_pages = self.window_outstanding_pages.saturating_sub(1);
                let result = if unmapped { result } else { Err(FS_E_IO) };
                self.page_filled(tag, frame, key, len, execute, result.map(|(n, _)| n))
            }
        };
        if let Some(key) = area {
            self.release_retired(key);
        }
        reply
    }

    /// A worker's `Done`, as the loop's deferred reply.
    fn complete(&mut self, done: Done) -> Option<(nomad::server::ReplyToken, nomad::server::Reply)> {
        let pending = self.pending.remove(&done.id)?;
        let result = done.result.map(|n| (n, done.result1));
        let reply = self.finish(pending.job, result);
        destroy_invocation_caps(pending.caps);
        let (mut data, mut caps) = ([0u64; 4], [VOID_CAP; 4]);
        reply.encode(&mut data, &mut caps);
        Some((pending.token, nomad::server::Reply::Transfer { r0: 0, data, caps }))
    }

    /// Waits until no worker moves bytes of `backend` (the replies queue
    /// for the loop). A fence is no hindrance: it waits for the end of a
    /// group itself.
    fn quiesce(&mut self, backend: usize) {
        let moves = |job: &JobState| {
            job.backend == backend && !matches!(job.then, Then::Fence) || job.source.as_ref().is_some_and(|s| s.backend == backend)
        };
        while self.pending.values().any(|p| moves(&p.job)) {
            let next = match self.lanes.as_mut() {
                Some(lanes) => lanes.take(),
                None => return,
            };
            match next {
                Some(done) => {
                    if let Some(reply) = self.complete(done) {
                        self.finished.push_back(reply);
                    }
                }
                None => {
                    if let Some(lanes) = self.lanes.as_mut() {
                        lanes.wait();
                    }
                }
            }
        }
    }

    /// A data area leaves its connection: unmapped now, or when the
    /// last job moving bytes through it is done.
    fn area_in_use(&self, key: u64) -> bool {
        self.pending.values().any(|p| p.job.area == Some(key))
    }

    fn drop_area(&mut self, key: u64) {
        if let Some(area) = self.data_areas.remove(&key) {
            self.retire_area(key, area);
        }
    }

    fn retire_area(&mut self, key: u64, area: MapView) {
        if self.area_in_use(key) {
            self.retired_areas.push((key, area));
        } else {
            let _ = self.kernel.unmap(&area);
        }
    }

    fn release_retired(&mut self, key: u64) {
        if self.area_in_use(key) {
            return;
        }
        let mut i = 0;
        while i < self.retired_areas.len() {
            if self.retired_areas[i].0 == key {
                let (_, area) = self.retired_areas.swap_remove(i);
                let _ = self.kernel.unmap(&area);
            } else {
                i += 1;
            }
        }
    }

    fn window_reply(&mut self, tag: u64, frame: u64, len: u64, pages: u64, exec: bool) -> Reply {
        let minted = if exec {
            self.kernel.mint_image_page(frame, true)
        } else {
            self.kernel.mint_ro_window(frame, pages * 4096)
        };
        match minted {
            Ok(window_cap) => Reply {
                tag,
                status: fs::FS_OK,
                result0: len,
                result1: if pages == len.div_ceil(4096) { 0 } else { pages },
                window_cap,
            },
            Err(_) => Reply::err(tag, FS_E_IO),
        }
    }

    /// A fresh connection under a brand of its own: read-only (the
    /// linker's library road — a read clone never clones again), or
    /// the caller's whole session (a spawned child's; nesting allowed:
    /// the clone never holds more than its source).
    /// The next free link brand: `fses | n << 32` (the clients find
    /// their FS door by the low word, `fs::is_fs_service`), n in
    /// 1..2^16 (badges are 48-bit), round-robin. `None` — all taken.
    fn link_brand(&mut self) -> Option<u64> {
        for _ in 0..(1u64 << 16) {
            let n = self.next_link_brand;
            self.next_link_brand = if n + 1 >= (1 << 16) { 1 } else { n + 1 };
            let brand = fs::FS_SERVICE_BRAND | n << 32;
            if !self.vfs.has_session(brand) {
                return Some(brand);
            }
        }
        None
    }

    /// Mints the sender of a just-registered link session (`brand`);
    /// the reply carries it in caps[0] and the brand in result0.
    fn link_reply(&mut self, tag: u64, brand: u64) -> Reply {
        match self.kernel.mint_read_session(brand) {
            Ok(window_cap) => {
                self.link_sessions.insert(brand);
                Reply { tag, status: fs::FS_OK, result0: brand, result1: 0, window_cap }
            }
            Err(_) => {
                self.read_clones.remove(&brand);
                self.vfs.drop_session(brand);
                Reply::err(tag, FS_E_IO)
            }
        }
    }

    fn op_clone_session(&mut self, tag: u64, parent: u64, read_only: bool, handles: u64, flags: u64) -> Reply {
        let open_files = flags == fs::FS_CLONE_HANDLES && !read_only && handles == 0;
        let rights = if read_only { 0 } else { fs::FS_CLONE_HISTORY | fs::FS_CLONE_PURGE };
        if !open_files && flags & !(fs::FS_CLONE_POSIX | rights) != 0 {
            return Reply::err(tag, FS_E_BOUNDS);
        }
        let posix = flags & fs::FS_CLONE_POSIX != 0;
        let asked = match flags {
            f if f & fs::FS_CLONE_PURGE != 0 => R_HISTORY | R_PURGE,
            f if f & fs::FS_CLONE_HISTORY != 0 => R_HISTORY,
            _ => 0,
        };
        if self.link_sessions.len() >= link_sessions_for(self.vfs.handle_budget().0) {
            return Reply::err(tag, FS_E_BUSY);
        }
        // A full session, including a managed native app's cloned view,
        // can attenuate itself to the startup linker's read-only view.
        // The clone inherits its namespace, principal, labels and quota.
        // A linker-only read clone still cannot create another clone.
        if read_only && self.read_clones.contains(&parent) {
            return Reply::err(tag, fs::FS_E_PERM);
        }
        let Some(brand) = self.link_brand() else {
            return Reply::err(tag, FS_E_BUSY);
        };
        let cloned = if open_files {
            if self.read_clones.contains(&parent) {
                return Reply::err(tag, fs::FS_E_PERM);
            }
            self.vfs.clone_open_files(parent, brand)
        } else {
            self.vfs.clone_view(parent, brand, handles, read_only, posix, asked)
        };
        if let Err(status) = cloned {
            return Reply::err(tag, status);
        }
        if read_only {
            self.read_clones.insert(brand);
        }
        self.link_reply(tag, brand)
    }

    /// FS_OP_USER_SESSION: SRV.Auth's word only.
    fn op_user_session(&mut self, tag: u64, caller: u64, uid: u64, id: u64) -> Reply {
        if caller != fs::FS_AUTH_BRAND {
            return Reply::err(tag, fs::FS_E_PERM);
        }
        let Ok(uid) = u32::try_from(uid) else {
            return Reply::err(tag, fs::FS_E_BOUNDS);
        };
        if self.link_sessions.len() >= link_sessions_for(self.vfs.handle_budget().0) {
            return Reply::err(tag, FS_E_BUSY);
        }
        let Some(brand) = self.link_brand() else {
            return Reply::err(tag, FS_E_BUSY);
        };
        if let Err(status) = self.vfs.user_session(brand, uid, id) {
            return Reply::err(tag, status);
        }
        self.link_reply(tag, brand)
    }

    fn op_cache_page(&mut self, tag: u64, brand: u64, handle: u64, arg: u64) -> Reply {
        let Some((offset, prefix, len, execute)) = fs::decode_cache_page(arg) else {
            return Reply::err(tag, FS_E_BOUNDS);
        };
        let key = match self.vfs.cache_key(brand, handle) {
            Ok(file) => (file, offset, prefix, len),
            Err(status) => return Reply::err(tag, status),
        };
        let frame = if let Some(&frame) = self.image_pages.get(&key) {
            frame
        } else {
            if !self.window_room(1) {
                return Reply::err(tag, FS_E_BUSY);
            }
            let Ok((frame, _)) = self.kernel.frame_alloc(1) else {
                return Reply::err(tag, FS_E_IO);
            };
            if let Some(target) = self.lane_target(brand, handle, false) {
                let target = match target {
                    Ok(target) => target,
                    Err(status) => {
                        self.kernel.destroy_frame(frame);
                        return Reply::err(tag, status);
                    }
                };
                let mut view = match self.kernel.map_frame(frame, true) {
                    Ok(view) => view,
                    Err(_) => {
                        self.kernel.destroy_frame(frame);
                        return Reply::err(tag, FS_E_IO);
                    }
                };
                let bytes = view.bytes_mut();
                bytes.fill(0);
                let Some(out) = bytes.get_mut(prefix as usize..(prefix + len) as usize) else {
                    let _ = self.kernel.unmap(&view);
                    self.kernel.destroy_frame(frame);
                    return Reply::err(tag, FS_E_BOUNDS);
                };
                let work = Work::Read { dst: out.as_mut_ptr(), len: out.len(), fill: true };
                self.window_outstanding_pages += 1;
                let then = Then::Page { frame, key, len, execute };
                let job = self.job_state(tag, target, Some(view), None, then);
                return self.launch(job, offset, work);
            }
            let result = (|| {
                let mut view = self.kernel.map_frame(frame, true).map_err(|_| FS_E_IO)?;
                let bytes = view.bytes_mut();
                bytes.fill(0);
                let read = self.vfs.read(brand, handle, offset, &mut bytes[prefix as usize..(prefix + len) as usize]);
                self.kernel.unmap(&view).map_err(|_| FS_E_IO)?;
                if u64::from(read?) != len {
                    return Err(FS_E_BOUNDS);
                }
                Ok(())
            })();
            if let Err(status) = result {
                self.kernel.destroy_frame(frame);
                return Reply::err(tag, status);
            }
            self.window_outstanding_pages += 1;
            self.image_pages.insert(key, frame);
            frame
        };
        match self.kernel.mint_image_page(frame, execute) {
            Ok(window_cap) => Reply { tag, status: fs::FS_OK, result0: len, result1: 1, window_cap },
            Err(_) => Reply::err(tag, FS_E_IO),
        }
    }

    // -- BATCH: the register plane ---------------------------------------

    /// `BATCH`: validate the whole entry array fail-closed, then
    /// execute per-entry with per-entry statuses. Sync (CALL
    /// delivery): replies overwrite the entries in place, the reply
    /// carries `entries_done`. Async (SEND delivery): one completion
    /// per entry on caps[1]'s endpoint — the standard reply shape,
    /// caps included (READ_WINDOW's window rides there, the only road
    /// home — caps never ride frames). The array ends at the first
    /// all-zero entry — the client's padding (frames are
    /// page-granular; the padding rule above).
    fn op_batch(&mut self, inv: &Invocation, async_mode: bool, now_ms: u64) -> Reply {
        let req = inv.request();
        let tag = req.tag;
        let frame = req.frame_cap;
        let brand = inv.brand;
        let completion_ep = inv.caps[1];

        // The async contract's endpoint: the flag without the
        // endpoint is a malformed word (validate() checks the frame,
        // this checks the raw slot the Request type does not model).
        if async_mode && (completion_ep == 0 || completion_ep == VOID_CAP) {
            return Reply::err(tag, FS_E_BOUNDS);
        }

        let mut view = match self.kernel.map_frame(frame, true) {
            Ok(view) => view,
            Err(_) => return Reply::err(tag, FS_E_IO),
        };
        // The entry count: the coverage in 64-byte units, minus the
        // client's zero padding — frames are page-granular and a short
        // batch's tail is all-zero words; the first all-zero entry is
        // the array's end (the padding rule, fs-abi-v2.md §7: an
        // all-zero word is not an opcode, opcodes start at 1).
        let full = view.len() / fs::FS_BATCH_ENTRY_SIZE;
        let mut entries = full;
        for index in 0..full {
            let words = fs::batch_read_entry(view.bytes(), index)
                .expect("the coverage computed the count");
            if words.iter().all(|&w| w == 0) {
                entries = index;
                break;
            }
        }

        if async_mode && entries != 0 {
            let queued: usize = self.batch_completions.iter()
                .map(|batch| batch.replies.len())
                .sum();
            if self.batch_completions.len() >= MAX_COMPLETION_BATCHES
                || entries > MAX_COMPLETION_ENTRIES - queued
            {
                let _ = self.kernel.unmap(&view);
                return Reply::err(tag, FS_E_BUSY);
            }
        }

        // Pass 1 — fail-closed validation of the whole array: an
        // entry the plane does not serve, an unterminated inline
        // name, a CREATE kind outside the two — the batch refuses
        // wholesale, nothing runs (§7).
        for index in 0..entries {
            let words = fs::batch_read_entry(view.bytes(), index as usize)
                .expect("the coverage computed the count");
            let op = fs::BatchOp::decode(&words);
            if !op.batchable(async_mode) {
                let _ = self.kernel.unmap(&view);
                return Reply::err(tag, FS_E_BAD_OPCODE);
            }
            let mut buf = [0u8; 16];
            let shape_ok = match op.opcode {
                FS_OP_OPEN => fs::decode_path(op.name[0], op.name[1], &mut buf).is_some(),
                // v3: OPENAT joins the inline-name plane (its relative
                // path rides the entry's cap words, the WALK/CREATE
                // trick — a longer path is a frame op and stays out of
                // batches by construction).
                FS_OP_WALK | FS_OP_CREATE | FS_OP_OPENAT => {
                    fs::decode_path(op.name[0], op.name[1], &mut buf).is_some()
                        && (op.opcode != FS_OP_CREATE || op.arg <= fs::FS_KIND_DIR as u64)
                }
                _ => true,
            };
            if !shape_ok {
                let _ = self.kernel.unmap(&view);
                return Reply::err(tag, FS_E_BAD_PATH);
            }
        }

        // Pass 1.5 — the group decision (plan #4, 2026-11-15): a
        // synchronous batch whose every entry is a mutation
        // (CREATE/REMOVE/TRUNCATE) of ONE backing that really groups
        // (the disk one) runs as ONE journal transaction — the FLUSH
        // barriers amortize and the batch is atomic. Async batches
        // keep the per-entry discipline (a completion already sent
        // cannot be unsent); mixed and no-op backings likewise.
        let group_backend: Option<usize> = if !async_mode && entries > 0 {
            let all_mutations = (0..entries).all(|index| {
                let words = fs::batch_read_entry(view.bytes(), index as usize)
                    .expect("the coverage computed the count");
                matches!(
                    fs::BatchOp::decode(&words).opcode,
                    FS_OP_CREATE | FS_OP_REMOVE | FS_OP_TRUNCATE
                )
            });
            let one_backend = (0..entries)
                .map(|index| {
                    let words = fs::batch_read_entry(view.bytes(), index as usize)
                        .expect("the coverage computed the count");
                    fs::BatchOp::decode(&words).handle
                })
                .try_fold(None::<usize>, |acc, handle| match (acc, self.vfs.handle_backend(brand, handle)) {
                    (None, Ok(b)) => Ok(Some(b)),
                    (Some(b), Ok(x)) if b == x => Ok(Some(b)),
                    // A dead handle or a mixed batch: no group — the
                    // entry refuses honestly on its own turn.
                    _ => Err(()),
                })
                .ok()
                .flatten();
            match (all_mutations, one_backend) {
                (true, Some(backend)) => match {
                    // No worker write may land inside the group.
                    self.quiesce(backend);
                    self.vfs.group_begin(backend)
                } {
                    Ok(true) => Some(backend),
                    // A refused begin (poisoned volume) is not the
                    // batch's failure yet — the first entry will say
                    // it in its own words.
                    _ => None,
                },
                _ => None,
            }
        } else {
            None
        };

        // Pass 2 — execution: a runtime failure is the entry's own
        // status, never the neighbors' — EXCEPT in a group, where the
        // whole batch rolls back atomically (the semantics upgrade):
        // the failing entry's status becomes every served entry's
        // status, handles born in the group are discarded (their
        // clients never saw them), and the batch stops there.
        let mut replies: Vec<Reply> = Vec::with_capacity(entries);
        let mut born_in_group: Vec<u64> = Vec::new();
        let mut removed_in_group: Vec<u64> = Vec::new();
        let mut aborted: Option<u64> = None;
        for index in 0..entries {
            let words = fs::batch_read_entry(view.bytes(), index as usize)
                .expect("the coverage computed the count");
            let op = fs::BatchOp::decode(&words);
            let reply = self.batch_entry(brand, &op, now_ms, group_backend.is_some());
            if group_backend.is_some() {
                if reply.status != fs::FS_OK {
                    aborted = Some(reply.status);
                    replies.push(reply);
                    break;
                }
                if op.opcode == FS_OP_CREATE {
                    born_in_group.push(reply.result0);
                } else if op.opcode == FS_OP_REMOVE {
                    removed_in_group.push(op.handle);
                }
            }
            replies.push(reply);
        }
        let mut done = replies.len() as u64;
        if let Some(backend) = group_backend {
            let failure = if aborted.is_some() {
                // VFS can reject an entry before the volume sees it.
                self.vfs.group_abort(backend);
                aborted
            } else {
                self.vfs.group_commit(backend).err()
            };
            if let Some(status) = failure {
                for r in replies.iter_mut() {
                    *r = Reply::err(r.tag, status);
                }
                for h in born_in_group {
                    self.vfs.discard_handle(brand, h);
                }
                done = 0;
            } else {
                for h in removed_in_group {
                    self.vfs.discard_handle(brand, h);
                }
            }
        }
        if async_mode {
            if !replies.is_empty() {
                self.batch_completions.push_back(BatchCompletions {
                    endpoint: completion_ep, replies, entry: 0, next_word: 0,
                });
            }
        } else {
            // The in-place replies: [tag, status, r0, r1] + void cap
            // words (caps never ride frames — §1.4).
            for (index, reply) in replies.iter().enumerate() {
                fs::batch_write_reply(view.bytes_mut(), index, reply);
            }
        }
        let _ = self.kernel.unmap(&view);
        // entries_done: the count executed (the async reply is dropped
        // by the loop — the completions were the answer).
        Reply::ok(tag, done, 0)
    }

    /// One BATCH entry's execution — the register-plane ops only (the
    /// frame-carrying ones never reached here: `batchable` refused
    /// them in pass 1).
    fn batch_entry(&mut self, brand: u64, op: &fs::BatchOp, now_ms: u64, grouped: bool) -> Reply {
        let mut buf = [0u8; 16];
        match op.opcode {
            FS_OP_OPEN => {
                let path = fs::decode_path(op.name[0], op.name[1], &mut buf)
                    .expect("pass 1 checked the shape");
                match self.vfs.open(brand, path) {
                    Ok((handle, _, size)) => Reply::opened(op.tag, handle, size),
                    Err(e) => Reply::err(op.tag, e),
                }
            }
            FS_OP_WALK => {
                let name = fs::decode_path(op.name[0], op.name[1], &mut buf)
                    .expect("pass 1 checked the shape");
                match self.vfs.walk(brand, op.handle, name) {
                    Ok((handle, qid)) => Reply::ok(op.tag, handle, qid),
                    Err(e) => Reply::err(op.tag, e),
                }
            }
            FS_OP_CLOSE => match self.vfs.close(brand, op.handle) {
                Ok(()) => Reply::ok(op.tag, 0, 0),
                Err(e) => Reply::err(op.tag, e),
            },
            FS_OP_CREATE => {
                let name = fs::decode_path(op.name[0], op.name[1], &mut buf)
                    .expect("pass 1 checked the shape");
                match self.vfs.create(brand, op.handle, name, op.arg, now_ms) {
                    Ok((handle, qid)) => Reply::ok(op.tag, handle, qid),
                    Err(e) => Reply::err(op.tag, e),
                }
            }
            FS_OP_REMOVE => {
                let result = if grouped {
                    self.vfs.remove_entry(brand, op.handle, now_ms)
                } else {
                    self.vfs.remove(brand, op.handle, now_ms)
                };
                match result {
                    Ok(()) => Reply::ok(op.tag, 0, 0),
                    Err(e) => Reply::err(op.tag, e),
                }
            }
            // v3 — the register-plane row rides batches too (the
            // `batchable` gate let them through pass 1): OPENAT's path
            // in the entry's cap words, TRUNCATE's size in `arg`, DUP
            // and FSYNC handle-only.
            FS_OP_OPENAT => {
                let path = fs::decode_path(op.name[0], op.name[1], &mut buf)
                    .expect("pass 1 checked the shape");
                match self.vfs.openat(brand, op.handle, path) {
                    Ok((handle, _, size)) => Reply::opened(op.tag, handle, size),
                    Err(e) => Reply::err(op.tag, e),
                }
            }
            FS_OP_TRUNCATE => match self.vfs.truncate(brand, op.handle, op.arg, now_ms) {
                Ok(()) => Reply::ok(op.tag, 0, 0),
                Err(e) => Reply::err(op.tag, e),
            },
            FS_OP_DUP => match self.vfs.dup(brand, op.handle) {
                Ok(handle) => Reply::ok(op.tag, handle, 0),
                Err(e) => Reply::err(op.tag, e),
            },
            FS_OP_FSYNC => match self.vfs.fsync(brand, op.handle) {
                Ok(()) => Reply::ok(op.tag, 0, 0),
                Err(e) => Reply::err(op.tag, e),
            },
            // Async-only: the materialized window rides the
            // completion endpoint (the one road home for caps).
            FS_OP_READ_WINDOW => self.op_read_window(op.tag, brand, op.handle, op.arg, false),
            _ => Reply::err(op.tag, FS_E_BAD_OPCODE),
        }
    }

    /// Send at most one reply per ready lane in each pass. If multiple
    /// batches share a channel, finish the oldest train on that channel
    /// first, even when each batch conveyed a different reference.
    fn flush_batch_completions(&mut self) -> bool {
        let mut earlier = [0; MAX_COMPLETION_BATCHES];
        let mut earlier_count = 0;
        let mut progressed = false;
        for _ in 0..self.batch_completions.len() {
            let mut batch = self.batch_completions.pop_front().unwrap();
            if !earlier[..earlier_count].iter().any(|&ep| self.kernel.same_completion_endpoint(ep, batch.endpoint)) {
                match self.kernel.try_send_completion(
                    batch.endpoint, &batch.replies[batch.entry], &mut batch.next_word,
                ) {
                    Ok(true) => {
                        progressed = true;
                        batch.entry += 1;
                        batch.next_word = 0;
                        if batch.entry == batch.replies.len() {
                            batch.release();
                            continue;
                        }
                    }
                    Ok(false) => {}
                    Err(_) => {
                        batch.release();
                        progressed = true;
                        continue;
                    }
                }
            }
            earlier[earlier_count] = batch.endpoint;
            earlier_count += 1;
            self.batch_completions.push_back(batch);
        }
        progressed
    }

    // -- The run loop ----------------------------------------------------

    /// The run loop (the port's entry plane): the one park point is
    /// [`nomad::server::ServerLoop::bind_conveyed`] over the
    /// birthright doorbell — the ring transport's REQ/NOTIFY words
    /// drive the [`nomad::server::Handler`] impl below, the reply
    /// overwrites the request's in-out slot, and the DONE word's cap
    /// train carries the reply caps home (a READ_WINDOW's window cap
    /// rides caps[0]). Returns the exit code the composition root
    /// hands `TASK_EXIT`.
    pub fn run(&mut self, doorbell: u64, as_cap: u64) -> u32 {
        let Ok(mut server) = nomad::server::ServerLoop::bind_conveyed(
            nomad::cap::CapHandle(doorbell as usize),
            nomad::cap::CapHandle(as_cap as usize),
        ) else {
            return 1;
        };
        let retry = nomad::sleep::sleep_handle_create().ok().map(nomad::cap::CapHandle);
        let error = loop {
            let progressed = self.flush_batch_completions();
            if self.batch_completions.is_empty() {
                if let Err(error) = server.wait_once(self) {
                    break error;
                }
                continue;
            }
            match server.poll_once(self) {
                Ok(true) => {}
                Ok(false) if progressed => {}
                Ok(false) => {
                    if let (Some(wait), Some(now), Some(freq)) =
                        (retry, nomad::time::time_now().ok(), nomad::time::time_freq().ok())
                    {
                        let until = now.saturating_add((freq / 1000).max(1));
                        if nomad::sleep::sleep_wait_until(wait, nomad::cap::CapKind::Owned, until).ok().is_some() {
                            continue;
                        }
                    }
                    let _ = nomad::task::task_yield();
                }
                Err(error) => break error,
            }
        };
        while let Some(batch) = self.batch_completions.pop_front() {
            batch.release();
        }
        if let Some(wait) = retry {
            let _ = nomad::cap::cap_destroy_owned(wait);
        }
        match error {
            nomad::server::LoopError::Kernel(c) => 0x100 + c,
            nomad::server::LoopError::Window(_) => 0x200,
            nomad::server::LoopError::Protocol => 0x201,
            nomad::server::LoopError::Closed => 0x202,
        }
    }
}

// ---------------------------------------------------------------------------
// The ring's handler (the entry loop's other half)
// ---------------------------------------------------------------------------

impl<K: KernelSeam> FsServer<K> {
    /// A ring REQ: served now, or deferred to a medium's worker (the
    /// conveyed caps then wait with the reply).
    fn ring_request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        // The ring's REQ: a live reply lane exists (the session's
        // in-out slot) — the old wire's resume-cap shape, reborn — so
        // the async BATCH's deadlock shape refuses exactly as before.
        let mut inv = Invocation::call(badge, data, caps);
        let (data, caps) = self.handle(&inv);
        if let Some(id) = self.deferred.take() {
            if let Some(pending) = self.pending.get_mut(&id) {
                pending.caps = inv.caps;
            }
            return nomad::server::Reply::Deferred;
        }
        if inv.data[0] == fs::FS_OP_MEDIA_ARRIVE && data[1] == fs::FS_OK {
            inv.caps[0] = VOID_CAP; // The live medium owns the conveyed connection.
        }
        destroy_invocation_caps(inv.caps);
        // `r0` is the transport's own word: 0 — the FS status rides
        // data[1] (the frozen ABI's rule).
        // The only caps FS answers with are windows minted for this
        // reply: moved, never copied (no leftover reference in FS, no
        // MINT right needed on the window).
        nomad::server::Reply::Transfer { r0: 0, data, caps }
    }
}

impl<K: KernelSeam> nomad::server::Handler for FsServer<K> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        self.ring_request(badge, data, caps)
    }

    fn request_token(
        &mut self,
        token: nomad::server::ReplyToken,
        badge: u64,
        data: [u64; 4],
        caps: [u64; 4],
    ) -> nomad::server::Reply {
        self.defer = Some(token);
        let reply = self.ring_request(badge, data, caps);
        self.defer = None;
        reply
    }

    fn take_completed(&mut self) -> Option<(nomad::server::ReplyToken, nomad::server::Reply)> {
        if let Some(reply) = self.finished.pop_front() {
            return Some(reply);
        }
        loop {
            let done = self.lanes.as_mut()?.take()?;
            if let Some(reply) = self.complete(done) {
                return Some(reply);
            }
        }
    }

    /// The client left before its deferred reply: the window caps
    /// minted for it are ours to drop.
    fn undelivered(&mut self, reply: nomad::server::Reply) {
        if let nomad::server::Reply::Transfer { caps, .. } = reply {
            destroy_invocation_caps(caps);
        }
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // Media providers can announce themselves and then serve the
        // GIO probe on the same worker. No reply lane is open here.
        let mut inv = Invocation::send_delivered(badge, data, caps);
        let (reply, _) = self.handle(&inv);
        if inv.data[0] == FS_OP_BATCH && reply[1] == fs::FS_OK && reply[2] != 0 {
            inv.caps[1] = VOID_CAP; // the pending batch owns its completion sender
        }
        if inv.data[0] == fs::FS_OP_MEDIA_ARRIVE && reply[1] == fs::FS_OK {
            inv.caps[0] = VOID_CAP;
            // One line per volume: "+" mounted, "-" left unmounted.
            for (name, mounted) in self.media.volumes(inv.data[2]) {
                let mark = if mounted { '+' } else { '-' };
                nomad::log::log(alloc::format!("fs: {mark} {name}").as_bytes());
            }
        } else if inv.data[0] == fs::FS_OP_MEDIA_ARRIVE {
            // Nobody waits for this answer: the log is its only reader.
            nomad::log::log(alloc::format!("fs: medium refused ({})", reply[1]).as_bytes());
        } else if inv.data[0] == fs::FS_OP_MEDIA_REMOVE && reply[1] == fs::FS_OK {
            nomad::log::log(b"fs: removable medium removed");
        }
        destroy_invocation_caps(inv.caps);
    }

    fn irq(&mut self, line: u64) {
        if line != fs::FS_LINE_SYNC {
            return; // A worker's "done": the loop takes it from the lanes.
        }
        self.sync_volumes();
        if let Some(lane) = self.supervisor {
            let word = platabi::window::Request::Synced.encode() as usize;
            let _ = nomad::ipc::ipc_try_send(lane, nomad::cap::CapKind::Ref, word);
        }
    }

    fn disconnected(&mut self, badge: u64) {
        self.drop_area(badge);
        // A read clone (the linker's child) dies with its client; a
        // full clone or a user session outlives its connections (a
        // program reconnects; FS_OP_END_SESSION ends it).
        if self.read_clones.remove(&badge) {
            self.link_sessions.remove(&badge);
            self.vfs.drop_session(badge);
        } else {
            self.vfs.clear_session_handles(badge);
        }
    }

    fn connection_closed(&mut self, conn: u64, principal: u64) {
        self.drop_area(conn);
        if principal != fs::FS_MEDIA_BRAND {
            return;
        }
        let owned: Vec<_> = self.media_generations.iter()
            .filter_map(|(&id, &owner)| (owner == conn).then_some(id))
            .collect();
        for id in owned {
            let _ = self.retire_provider(id);
        }
    }

    fn sweep_on_connect(&self, principal: u64) -> bool {
        principal == fs::FS_MEDIA_BRAND
    }
}

/// The ops that never stamp a time (the read plane): `handle` skips the
/// clock for them. Anything not listed gets the clock.
/// How many quota-counted operations one brand gets in one window: more
/// than a program with a thread on each processor asks for in earnest, since
/// past them it is refused, not slowed.
const FS_BRAND_OPS_PER_WINDOW: u32 = 1 << 18;
/// The quota window.
const FS_BRAND_WINDOW_MS: u64 = 1_000;

/// The most link sessions (per-program clones, users) at once, each of
/// which dies with its last connection: one for 16 KiB of the handles'
/// budget, five for each program the memory has room for.
fn link_sessions_for(handle_budget: u64) -> usize {
    (handle_budget >> 14).clamp(1024, 1 << 15) as usize
}

fn reads_no_clock(opcode: u64) -> bool {
    matches!(
        opcode,
        FS_OP_OPEN
            | FS_OP_OPEN_BUF
            | FS_OP_READ
            | fs::FS_OP_READ_DATA
            | fs::FS_OP_BIND_DATA
            | FS_OP_CLOSE
            | FS_OP_WALK
            | FS_OP_STAT
            | FS_OP_READDIR
            | FS_OP_READ_WINDOW
            | fs::FS_OP_IMAGE_WINDOW
            | fs::FS_OP_CACHE_PAGE
            | fs::FS_OP_CONTENT
            | fs::FS_OP_CLONE_READ_SESSION
            | fs::FS_OP_CLONE_SESSION
            | fs::FS_OP_USER_SESSION
            | fs::FS_OP_SESSION_LIMITS
            | fs::FS_OP_SESSION_USER
            | fs::FS_OP_VERSIONS
            | fs::FS_OP_TRASH
            | FS_OP_OPENAT
            | FS_OP_DUP
            | FS_OP_STATVFS
            | FS_OP_GETATTR
            | FS_OP_XGET
            | FS_OP_XLIST
            | FS_OP_WATCH
            | FS_OP_EVENTS
    )
}

/// The text of a NUL-padded field, `None` when it is not UTF-8.
fn padded(field: &[u8]) -> Option<&str> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).ok()
}

/// Session trains move REF entries into this process. Once dispatch has
/// finished mapping/copying their frames (and sending any completion),
/// close every received reference so repeated calls cannot exhaust the
/// receiver's cap table.
fn destroy_invocation_caps(caps: [u64; 4]) {
    #[cfg(target_os = "none")]
    for cap in caps {
        if cap != VOID_CAP && cap != 0 {
            let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(cap as usize));
        }
    }
    #[cfg(not(target_os = "none"))]
    let _ = caps;
}

/// The NUL-terminated string at the head of a frame's bytes (the path
/// form — multi-component, coverage-bounded). `None` — unterminated
/// or non-UTF8: a malformed word.
fn nul_str(bytes: &[u8]) -> Option<&str> {
    let nul = bytes.iter().position(|&b| b == 0)?;
    core::str::from_utf8(&bytes[..nul]).ok()
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use nomad::MsgRegs;
    use alloc::boxed::Box;
    use crate::backend::FsBackend;
    use crate::constfs::{ConstFs, ModuleFile};
    use crate::ramfs::RamFs;
    use crate::transport::fake::FakeKernel;

    use fs::{
    FS_E_BAD_OPCODE, FS_E_NOT_FOUND, FS_E_READ_ONLY, FS_READDIR_END, FS_KIND_DIR, FS_KIND_FILE,
};
    use fs::{FS_OP_CLOSE, FS_OP_OPEN, FS_OP_READ_WINDOW, FS_OP_WALK};

    /// The house world: a seeded RamFs, a fake kernel, the demo
    /// policy, one registered brand.
    fn world() -> FsServer<FakeKernel> {
        let mut backends: alloc::vec::Vec<Box<dyn FsBackend>> = alloc::vec::Vec::new();
        backends.push(Box::new(RamFs::new()));
        let mut vfs = Vfs::new(backends);
        vfs.seed("/boot/note.txt", b"boot bytes", 0).unwrap();
        vfs.register_session(7, "alice", crate::server::R_ALL);
        FsServer::new(vfs, FakeKernel::new(), Policy::DEMO)
    }

    /// The module world: a ConstFs backing over a fake module frame
    /// — the zero-copy plane's fixture. The module is 2.5 pages of
    /// deterministic content in a 3-page, zero-tailed window (the
    /// pairing convention's shape); the backing's coverage is the
    /// leaked host twin of the frame the fake holds (the same bytes,
    /// the permanent-mapping discipline). Returns the server and the
    /// module frame's cap id (the mints' expected source).
    fn module_world() -> (FsServer<FakeKernel>, u64) {
        let content: std::vec::Vec<u8> = (0..0x2800u32).map(|i| (i % 251) as u8).collect();
        let coverage: &'static [u8] = {
            let mut v = content.clone();
            v.resize(3 * 4096, 0);
            Box::leak(v.into_boxed_slice())
        };
        let mut kernel = FakeKernel::new();
        let frame = kernel.frame(coverage);
        let files = [ModuleFile {
            path: "/boot/image.bin",
            frame,
            coverage,
            len: 0x2800,
        }];
        let backend = ConstFs::new(&files);
        let mut backends: alloc::vec::Vec<Box<dyn FsBackend>> = alloc::vec::Vec::new();
        backends.push(Box::new(backend));
        let mut vfs = Vfs::new(backends);
        vfs.register_session(7, "alice", crate::server::R_ALL);
        (FsServer::new(vfs, kernel, Policy::DEMO), frame)
    }

    /// The module world's content byte at `i`.
    fn mod_byte(i: usize) -> u8 {
        (i % 251) as u8
    }

    /// One CALL-shaped request, served and answered.
    fn call<K: KernelSeam>(srv: &mut FsServer<K>, brand: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        let inv = Invocation::call(brand, data, caps);
        let (d, c) = srv.handle(&inv);
        Reply::decode(&d, &c)
    }

    fn open_inline<K: KernelSeam>(srv: &mut FsServer<K>, brand: u64, path: &str) -> Reply {
        let slots = fs::encode_path(path).unwrap();
        call(srv, brand, [FS_OP_OPEN, 1, slots[0], slots[1]], [VOID_CAP; 4])
    }

    /// A disk image built on the host, handed to FS through the connector.
    fn image_connector(srv: &mut FsServer<FakeKernel>, image: alloc::vec::Vec<u8>) {
        let image = core::cell::RefCell::new(Some(image));
        srv.set_media_connector(move |_, _| {
            let mut disk = crate::disk::MemDisk::new(0, 512);
            disk.data = image.borrow_mut().take().ok_or(fs::FS_E_BUSY)?;
            Ok(media::Device { disk: Box::new(disk), read_only: false })
        });
    }

    fn read_all(srv: &mut FsServer<FakeKernel>, path: &str) -> alloc::vec::Vec<u8> {
        let open = open_inline(srv, 7, path);
        assert_eq!(open.status, fs::FS_OK, "{path}");
        let mut buf = [0; 64];
        let n = srv.vfs.read(7, open.result0, 0, &mut buf).unwrap() as usize;
        srv.vfs.close(7, open.result0).unwrap();
        buf[..n].to_vec()
    }

    fn media_op(srv: &mut FsServer<FakeKernel>, op: u64, id: u64, arg: u64, frame: &[u8]) -> u64 {
        let caps = if frame.is_empty() { [VOID_CAP; 4] } else { [srv.kernel.frame(frame), VOID_CAP, VOID_CAP, VOID_CAP] };
        call(srv, fs::FS_MEDIA_BRAND, [op, 90, id, arg], caps).status
    }

    fn format_frame(partition: u32, label: &str) -> alloc::vec::Vec<u8> {
        let mut frame = fs::FormatFrame { uuid: [9; 16], partition, label: [0; 16] };
        frame.label[..label.len()].copy_from_slice(label.as_bytes());
        let mut out = alloc::vec![0; fs::FormatFrame::LEN];
        frame.encode_into(&mut out).unwrap();
        out
    }

    /// Most operations carry no time: the quota's window must move all
    /// the same, or a session is refused for good (2026-12-19).
    #[test]
    fn the_op_quota_ends_with_its_window() {
        let mut srv = world();
        let caps = [VOID_CAP; 4];
        let mut ask = |srv: &mut FsServer<FakeKernel>| call(srv, 7, [fs::FS_OP_SESSION_USER, 1, 0, 0], caps).status;
        srv.kernel.clock_ns = Some(5_000_000_000);
        // The first limit finds a window without a start and opens one.
        for _ in 0..2 * FS_BRAND_OPS_PER_WINDOW {
            assert_ne!(ask(&mut srv), fs::FS_E_BUSY);
        }
        srv.kernel.clock_ns = Some(5_900_000_000);
        assert_eq!(ask(&mut srv), fs::FS_E_BUSY, "the limit holds inside the window");
        srv.kernel.clock_ns = Some(6_000_000_000);
        assert_ne!(ask(&mut srv), fs::FS_E_BUSY, "the next window is open");
    }

    /// A file is stamped with the date; what is limited in time counts
    /// uptime, and the wall clock may step back meanwhile.
    #[test]
    fn stamps_are_dates_and_limits_count_uptime() {
        let mut srv = world();
        let root = open_inline(&mut srv, 7, "/").result0;
        srv.kernel.clock_ns = Some(5_000_000_000);
        let stamp = |srv: &mut FsServer<FakeKernel>, name: &[u8]| {
            let frame = srv.kernel.frame(name);
            let made = call(srv, 7, [FS_OP_CREATE, 5, root, FS_KIND_FILE as u64], [frame, VOID_CAP, VOID_CAP, VOID_CAP]);
            assert_eq!(made.status, fs::FS_OK);
            srv.vfs.stat(7, made.result0).unwrap().stat.mtime_ms
        };
        assert_eq!(stamp(&mut srv, b"early\0"), 5000, "no date yet: uptime");
        const DATE_MS: u64 = 1_798_200_000_000;
        srv.kernel.unix_ns = Some(DATE_MS * 1_000_000 + 999);
        assert_eq!(stamp(&mut srv, b"dated\0"), DATE_MS);
        let ask = |srv: &mut FsServer<FakeKernel>| call(srv, 7, [FS_OP_TRUNCATE, 1, root, 0], [VOID_CAP; 4]).status;
        // The first limit only opens the window (above).
        let limit = (0..=2 * FS_BRAND_OPS_PER_WINDOW).find(|_| ask(&mut srv) == fs::FS_E_BUSY);
        assert!(limit.is_some());
        srv.kernel.unix_ns = Some(1);
        srv.kernel.clock_ns = Some(6_000_000_000);
        assert_ne!(ask(&mut srv), fs::FS_E_BUSY, "the window ends whatever the date says");
    }

    #[test]
    fn fork_file_handles_share_the_claim_and_release_it_on_session_end() {
        let mut srv = world();
        let handle = open_inline(&mut srv, 7, "/boot/note.txt").result0;
        let caps = [VOID_CAP; 4];
        let request = |srv: &mut FsServer<FakeKernel>, brand, op, value| {
            call(srv, brand, [op, 1, handle, value], caps)
        };
        assert_eq!(request(&mut srv, 7, fs::FS_OP_OFD_INIT, 13).status, fs::FS_OK);
        let new = call(&mut srv, 7, [fs::FS_OP_CLONE_SESSION, 1, 0, fs::FS_CLONE_HANDLES], caps);
        assert_eq!(new.status, fs::FS_OK);
        let child = new.result0;
        assert_eq!(request(&mut srv, child, fs::FS_OP_OFD_BEGIN, 0).result0, 13);
        assert_eq!(request(&mut srv, 7, fs::FS_OP_OFD_BEGIN, 0).status, fs::FS_E_BUSY);
        assert_eq!(request(&mut srv, child, fs::FS_OP_OFD_FLAGS, 0x400).status, fs::FS_OK);
        assert_eq!(request(&mut srv, child, fs::FS_OP_OFD_END, 19).status, fs::FS_OK);
        let parent = request(&mut srv, 7, fs::FS_OP_OFD_BEGIN, 0);
        assert_eq!((parent.status, parent.result0, parent.result1), (fs::FS_OK, 19, 0x400));
        assert_eq!(request(&mut srv, 7, fs::FS_OP_OFD_END, 20).status, fs::FS_OK);
        assert_eq!(request(&mut srv, child, fs::FS_OP_OFD_BEGIN, 0).status, fs::FS_OK);
        assert_eq!(call(&mut srv, child, [fs::FS_OP_END_SESSION, 1, 0, 0], caps).status, fs::FS_OK);
        assert_eq!(request(&mut srv, 7, fs::FS_OP_OFD_BEGIN, 0).result0, 20);
    }

    #[test]
    fn a_clone_is_given_its_parents_file_under_the_same_number() {
        let mut srv = world();
        let caps = [VOID_CAP; 4];
        let handle = open_inline(&mut srv, 7, "/boot/note.txt").result0;
        let child = call(&mut srv, 7, [fs::FS_OP_CLONE_SESSION, 1, 0, 0], caps).result0;
        let stranger = call(&mut srv, 7, [fs::FS_OP_CLONE_SESSION, 1, 0, 0], caps).result0;
        // Not yet given: the child's table has no such handle.
        let mut buf = [0u8; 8];
        assert_eq!(srv.vfs.read(child, handle, 0, &mut buf), Err(fs::FS_E_BAD_HANDLE));
        let give = |srv: &mut FsServer<FakeKernel>, from: u64, h: u64, to: u64| {
            call(srv, from, [fs::FS_OP_GIVE, 1, h, to], caps).status
        };
        assert_eq!(give(&mut srv, 7, handle, child), fs::FS_OK);
        assert_eq!(give(&mut srv, 7, handle, child), fs::FS_E_BUSY, "the number is taken");
        // Only the session it was cloned from gives; no handle, no gift.
        assert_eq!(give(&mut srv, stranger, handle, child), fs::FS_E_PERM);
        assert_eq!(give(&mut srv, child, handle, stranger), fs::FS_E_PERM);
        assert_eq!(give(&mut srv, 7, 999, stranger), fs::FS_E_BAD_HANDLE);
        let n = srv.vfs.read(child, handle, 0, &mut buf).unwrap();
        assert!(n > 0);
        // A copy of its own: the parent's close leaves it; a new open in
        // the child never lands on the given number.
        srv.vfs.close(7, handle).unwrap();
        assert_eq!(srv.vfs.read(child, handle, 0, &mut buf).unwrap(), n);
        let fresh = open_inline(&mut srv, child, "/boot/note.txt").result0;
        assert!(fresh > handle);
    }

    #[test]
    fn a_given_file_keeps_the_place_its_holders_share() {
        let mut srv = world();
        let caps = [VOID_CAP; 4];
        let handle = open_inline(&mut srv, 7, "/boot/note.txt").result0;
        let ask = |srv: &mut FsServer<FakeKernel>, who, op, value| call(srv, who, [op, 1, handle, value], caps);
        assert_eq!(ask(&mut srv, 7, fs::FS_OP_OFD_INIT, 13).status, fs::FS_OK);
        let child = call(&mut srv, 7, [fs::FS_OP_CLONE_SESSION, 1, 0, 0], caps).result0;
        assert_eq!(ask(&mut srv, 7, fs::FS_OP_GIVE, child).status, fs::FS_OK);
        assert_eq!(ask(&mut srv, child, fs::FS_OP_OFD_BEGIN, 0).result0, 13);
        assert_eq!(ask(&mut srv, 7, fs::FS_OP_OFD_BEGIN, 0).status, fs::FS_E_BUSY);
        assert_eq!(ask(&mut srv, child, fs::FS_OP_OFD_END, 20).status, fs::FS_OK);
        assert_eq!(ask(&mut srv, 7, fs::FS_OP_OFD_BEGIN, 0).result0, 20);
        assert_eq!(ask(&mut srv, 7, fs::FS_OP_OFD_END, 20).status, fs::FS_OK);
    }

    #[test]
    fn ending_an_uncommitted_exec_clone_restores_its_sources_locks() {
        let mut srv = world();
        let caps = [VOID_CAP; 4];
        let parent = 7;
        let handle = open_inline(&mut srv, parent, "/boot/note.txt").result0;
        let lock = fs::LockRec {
            cmd: fs::FS_LOCK_SET, kind: fs::FS_LOCK_EXCLUSIVE,
            owner_kind: fs::FS_LOCK_OWNER_SESSION, start: 1, end: 8, pid: 40,
        };
        srv.vfs.lock(parent, handle, &lock).unwrap();
        for commit in [false, true] {
            let child = call(&mut srv, parent, [fs::FS_OP_CLONE_SESSION, 1, 0, 0], caps).result0;
            assert_eq!(call(&mut srv, parent, [fs::FS_OP_GIVE, 1, handle, child], caps).status, fs::FS_OK);
            assert_eq!(
                call(&mut srv, parent, [fs::FS_OP_LOCK_MOVE_PREPARE, 1, 0, child], caps).status,
                fs::FS_OK
            );
            assert_eq!(srv.vfs.locks().held_by(child), 1);
            assert_eq!(srv.vfs.locks().held_by(parent), 0);
            if commit {
                assert_eq!(
                    call(&mut srv, parent, [fs::FS_OP_LOCK_MOVE_COMMIT, 1, 0, child], caps).status,
                    fs::FS_OK
                );
            }
            assert_eq!(call(&mut srv, child, [fs::FS_OP_END_SESSION, 1, 0, 0], caps).status, fs::FS_OK);
            assert_eq!(srv.vfs.locks().held_by(parent), usize::from(!commit));
        }
    }

    #[test]
    fn advisory_locks_are_the_sessions_and_keyed_by_node() {
        let mut srv = world();
        let caps = [VOID_CAP; 4];
        let rec = |cmd, kind, start, end, pid| fs::LockRec { cmd, kind, owner_kind: 0, start, end, pid };
        let (set, get, all) = (fs::FS_LOCK_SET, fs::FS_LOCK_GET, fs::FS_LOCK_UNLOCK_ALL);
        let (rd, wr, un) = (fs::FS_LOCK_SHARED, fs::FS_LOCK_EXCLUSIVE, fs::FS_LOCK_UNLOCK);
        let mine = open_inline(&mut srv, 7, "/boot/note.txt").result0;
        let other = call(&mut srv, 7, [fs::FS_OP_CLONE_SESSION, 1, 0, 0], caps).result0;
        let theirs = open_inline(&mut srv, other, "/boot/note.txt").result0;
        srv.vfs.lock(7, mine, &rec(set, wr, 0, 99, 10)).unwrap();
        // Another session, another handle number, the same node.
        assert_eq!(srv.vfs.lock(other, theirs, &rec(set, rd, 50, 50, 20)), Err(fs::FS_E_LOCKED));
        let seen = srv.vfs.lock(other, theirs, &rec(get, rd, 50, 50, 20)).unwrap();
        assert_eq!((seen.kind, seen.start, seen.end, seen.pid), (wr, 0, 99, 10));
        srv.vfs.lock(other, theirs, &rec(set, rd, 100, u64::MAX, 20)).unwrap();
        assert_eq!(srv.vfs.lock(7, mine, &rec(get, rd, 0, 99, 10)).unwrap().kind, un, "its own never conflicts");
        // A close keeps the session's locks; UNLOCK_ALL drops them.
        let second = open_inline(&mut srv, 7, "/boot/note.txt").result0;
        srv.vfs.close(7, second).unwrap();
        assert_eq!(srv.vfs.locks().len(), 2);
        assert_eq!(srv.vfs.lock(7, mine, &rec(all, un, 0, 0, 10)).unwrap().pid, 0, "none left anywhere");
        srv.vfs.lock(other, theirs, &rec(set, wr, 0, 99, 20)).unwrap();
        // A clone starts with none; LOCK_MOVE hands it those on the files
        // it was given (execve), from its source only. A lock on a file
        // not given (a close-on-exec one) stays and ends with the source.
        srv.vfs.seed("/boot/side.txt", b"side", 0).unwrap();
        let side = open_inline(&mut srv, other, "/boot/side.txt");
        assert_eq!(side.status, fs::FS_OK);
        let side = side.result0;
        srv.vfs.lock(other, side, &rec(set, wr, 0, 0, 20)).unwrap();
        let next = call(&mut srv, other, [fs::FS_OP_CLONE_SESSION, 2, 0, 0], caps).result0;
        assert_eq!(srv.vfs.lock_move(7, next), Err(fs::FS_E_PERM));
        assert_eq!(call(&mut srv, other, [fs::FS_OP_GIVE, 6, theirs, next], caps).status, fs::FS_OK);
        assert_eq!(call(&mut srv, other, [fs::FS_OP_LOCK_MOVE, 3, 0, next], caps).status, fs::FS_OK);
        assert_eq!(call(&mut srv, other, [fs::FS_OP_END_SESSION, 4, 0, 0], caps).status, fs::FS_OK);
        assert_eq!(srv.vfs.lock(7, mine, &rec(set, rd, 0, 0, 10)), Err(fs::FS_E_LOCKED), "moved, not dropped");
        assert_eq!(srv.vfs.locks().len(), 2, "the lock on the file not given ended with its session");
        // The session's end drops them; so does the node's last close.
        assert_eq!(call(&mut srv, next, [fs::FS_OP_END_SESSION, 5, 0, 0], caps).status, fs::FS_OK);
        srv.vfs.lock(7, mine, &rec(set, wr, 0, u64::MAX, 10)).unwrap();
        srv.vfs.close(7, mine).unwrap();
        assert!(srv.vfs.locks().is_empty());
        // Words outside the record's grammar refuse.
        let h = open_inline(&mut srv, 7, "/boot/note.txt").result0;
        assert_eq!(srv.vfs.lock(7, h, &rec(set, 9, 0, 0, 10)), Err(fs::FS_E_BAD_PATH));
        assert_eq!(srv.vfs.lock(7, h, &rec(set, wr, 5, 4, 10)), Err(fs::FS_E_BAD_PATH));
        assert_eq!(srv.vfs.lock(7, h, &fs::LockRec { owner_kind: 2, ..rec(set, wr, 0, 0, 10) }), Err(fs::FS_E_BAD_PATH));
        // A read-only session takes shared locks and asks GET of any
        // kind; an exclusive lock needs the write right.
        let ro = call(&mut srv, 7, [fs::FS_OP_CLONE_READ_SESSION, 7, 0, 0], caps);
        assert_eq!(ro.status, fs::FS_OK);
        let ro = ro.result0;
        let rh = open_inline(&mut srv, ro, "/boot/note.txt").result0;
        assert_eq!(srv.vfs.lock(ro, rh, &rec(set, wr, 0, 0, 30)), Err(fs::FS_E_PERM));
        assert_eq!(srv.vfs.lock(ro, rh, &rec(get, wr, 0, 0, 30)).map(|r| r.kind), Ok(un));
        srv.vfs.lock(ro, rh, &rec(set, rd, 0, 0, 30)).unwrap();
    }

    /// v15: a lock of one handle keeps out the others of the same session,
    /// and ends when that handle closes.
    #[test]
    fn a_handles_lock_ends_with_the_handle() {
        let mut srv = world();
        let rec = |kind| fs::LockRec {
            cmd: fs::FS_LOCK_SET,
            kind,
            owner_kind: fs::FS_LOCK_OWNER_HANDLE,
            start: 0,
            end: u64::MAX,
            pid: 0,
        };
        let (rd, wr) = (rec(fs::FS_LOCK_SHARED), rec(fs::FS_LOCK_EXCLUSIVE));
        let [a, b, c] = [(); 3].map(|_| open_inline(&mut srv, 7, "/boot/note.txt").result0);
        srv.vfs.lock(7, a, &wr).unwrap();
        assert_eq!(srv.vfs.lock(7, b, &rd), Err(fs::FS_E_LOCKED));
        // Another handle's close, and the session's own unlock, leave it.
        srv.vfs.close(7, c).unwrap();
        srv.vfs.lock(7, a, &fs::LockRec { cmd: fs::FS_LOCK_UNLOCK_ALL, owner_kind: 0, ..wr }).unwrap();
        assert_eq!(srv.vfs.lock(7, b, &rd), Err(fs::FS_E_LOCKED));
        srv.vfs.close(7, a).unwrap();
        srv.vfs.lock(7, b, &rd).unwrap();
        srv.vfs.lock(7, b, &wr).unwrap();
        srv.vfs.lock(7, b, &rec(fs::FS_LOCK_UNLOCK)).unwrap();
        assert!(srv.vfs.locks().is_empty());
    }

    #[test]
    fn a_full_clone_is_the_parents_session_under_its_own_brand() {
        let mut srv = world();
        let new = call(&mut srv, 7, [fs::FS_OP_CLONE_SESSION, 1, 0, 0], [VOID_CAP; 4]);
        assert_eq!(new.status, fs::FS_OK);
        let brand = new.window_cap;
        assert_ne!(brand, 7);
        // The clone writes (the parent's rights, not the read clone's).
        let child = open_inline(&mut srv, brand, "/boot/note.txt").result0;
        assert_eq!(srv.vfs.write(brand, child, 0, b"abc", 0), Ok(3));
        // Both a full child and its attenuated startup linker view
        // can be created from a managed application's full session.
        let grand = call(&mut srv, brand, [fs::FS_OP_CLONE_SESSION, 2, 0, 0], [VOID_CAP; 4]);
        assert_eq!(grand.status, fs::FS_OK);
        let read = call(&mut srv, brand, [fs::FS_OP_CLONE_READ_SESSION, 3, 0, 0], [VOID_CAP; 4]);
        assert_eq!(read.status, fs::FS_OK);
        let read_brand = read.window_cap;
        let read_file = open_inline(&mut srv, read_brand, "/boot/note.txt").result0;
        assert_eq!(srv.vfs.write(read_brand, read_file, 0, b"x", 0), Err(fs::FS_E_PERM));
        let nested_read = call(&mut srv, read_brand, [fs::FS_OP_CLONE_READ_SESSION, 6, 0, 0], [VOID_CAP; 4]);
        assert_eq!(nested_read.status, fs::FS_E_PERM);
        assert_eq!(call(&mut srv, read_brand, [fs::FS_OP_END_SESSION, 7, 0, 0], [VOID_CAP; 4]).status, fs::FS_OK);
        // The parent's own session is untouched; the clone outlives
        // its connections and ends on its own word (a boot session
        // refuses it).
        assert!(srv.vfs.has_session(7));
        nomad::server::Handler::disconnected(&mut srv, brand);
        assert!(srv.vfs.has_session(brand));
        assert_eq!(call(&mut srv, brand, [fs::FS_OP_END_SESSION, 4, 0, 0], [VOID_CAP; 4]).status, fs::FS_OK);
        assert!(!srv.vfs.has_session(brand));
        assert_eq!(call(&mut srv, 7, [fs::FS_OP_END_SESSION, 5, 0, 0], [VOID_CAP; 4]).status, fs::FS_E_PERM);
        assert!(srv.vfs.has_session(7));
        // Clone brands keep the FS family's low word.
        assert!(fs::is_fs_service(brand));
    }

    #[test]
    fn a_clone_carries_its_handle_quota_and_session_limits_reports_it() {
        let mut srv = world();
        let new = call(&mut srv, 7, [fs::FS_OP_CLONE_SESSION, 1, 3, 0], [VOID_CAP; 4]);
        assert_eq!(new.status, fs::FS_OK);
        let brand = new.window_cap;
        let limits = call(&mut srv, brand, [fs::FS_OP_SESSION_LIMITS, 2, 0, 0], [VOID_CAP; 4]);
        assert_eq!((limits.status, limits.result0, limits.result1), (fs::FS_OK, 3, 1));
        assert_eq!(open_inline(&mut srv, brand, "/boot/note.txt").status, fs::FS_OK);
        assert_eq!(open_inline(&mut srv, brand, "/boot/note.txt").status, fs::FS_OK);
        assert_eq!(open_inline(&mut srv, brand, "/boot/note.txt").status, fs::FS_E_HANDLES);
        // The boot session keeps the default.
        let boot = call(&mut srv, 7, [fs::FS_OP_SESSION_LIMITS, 3, 0, 0], [VOID_CAP; 4]);
        assert_eq!(boot.result0, u64::from(crate::server::SESSION_HANDLES_DEFAULT));
    }

    #[test]
    fn only_auth_makes_user_sessions_and_they_see_their_own_label_only() {
        let mut srv = world();
        assert_eq!(call(&mut srv, 7, [fs::FS_OP_USER_SESSION, 1, 1000, 0], [VOID_CAP; 4]).status, fs::FS_E_PERM);
        srv.vfs.register_session(fs::FS_AUTH_BRAND, "srv-auth", crate::server::R_ALL);
        srv.vfs.grant_labels(fs::FS_AUTH_BRAND, &[fs::FS_LABEL_ALL]).unwrap();
        let anna = call(&mut srv, fs::FS_AUTH_BRAND, [fs::FS_OP_USER_SESSION, 2, 1001, 42], [VOID_CAP; 4]);
        assert_eq!(anna.status, fs::FS_OK);
        let bob = call(&mut srv, fs::FS_AUTH_BRAND, [fs::FS_OP_USER_SESSION, 3, 1002, 0], [VOID_CAP; 4]);
        assert_eq!(bob.status, fs::FS_OK);
        assert_ne!(anna.result0, bob.result0);
        assert_eq!(srv.vfs.session_user(anna.result0).as_deref(), Some("u1001"));
        assert!(srv.vfs.holds(anna.result0, b"u1001"));
        assert!(!srv.vfs.holds(anna.result0, b"u1002"));
        assert!(!srv.vfs.holds(anna.result0, b"auth"));
        // The uid follows every clone; the boot sessions have none.
        let whose = |srv: &mut FsServer<FakeKernel>, brand| {
            let r = call(srv, brand, [fs::FS_OP_SESSION_USER, 9, 0, 0], [VOID_CAP; 4]);
            (r.status, r.result0, r.result1)
        };
        let full = call(&mut srv, anna.result0, [fs::FS_OP_CLONE_SESSION, 4, 0, 0], [VOID_CAP; 4]).window_cap;
        for brand in [anna.result0, full] {
            let identity = call(&mut srv, brand, [fs::FS_OP_SESSION_USER, 9, 1, 0], [VOID_CAP; 4]);
            assert_eq!((identity.status, identity.result0), (fs::FS_OK, 42));
            assert_eq!(whose(&mut srv, brand), (fs::FS_OK, 1, 1001));
        }
        assert_eq!(whose(&mut srv, 7), (fs::FS_OK, 0, 0));
        // `*` holds every label.
        assert!(srv.vfs.holds(fs::FS_AUTH_BRAND, b"u1002"));
    }

    #[test]
    fn executable_pages_share_frames_across_scoped_sessions_and_versions_do_not_alias() {
        let mut srv = world();
        let parent = open_inline(&mut srv, 7, "/boot/note.txt").result0;
        let new = call(&mut srv, 7, [fs::FS_OP_CLONE_READ_SESSION, 1, 0, 0], [VOID_CAP; 4]);
        assert_eq!(new.status, fs::FS_OK);
        let brand = new.window_cap;
        let child = open_inline(&mut srv, brand, "/boot/note.txt").result0;
        assert_eq!(srv.vfs.write(brand, child, 0, b"abc", 0), Err(fs::FS_E_PERM));
        let grant = |srv: &mut FsServer<FakeKernel>, brand, handle, execute| {
            let arg = fs::cache_page_arg(0, 2, 3, execute).unwrap();
            call(srv, brand, [fs::FS_OP_CACHE_PAGE, 2, handle, arg], [VOID_CAP; 4])
        };
        let ro = grant(&mut srv, 7, parent, false);
        let rx = grant(&mut srv, brand, child, true);
        assert_eq!((ro.status, rx.status), (fs::FS_OK, fs::FS_OK));
        let frame = srv.kernel.mints[&ro.window_cap].0;
        assert_eq!(srv.kernel.mints[&rx.window_cap].0, frame);
        assert!(srv.kernel.calls.contains(&crate::transport::fake::Call::MintImagePage { frame, execute: true }));
        assert_eq!(&srv.kernel.frame_bytes(frame).unwrap()[..6], b"\0\0boo\0");
        srv.vfs.write(7, parent, 0, b"new", 2).unwrap();
        let changed = grant(&mut srv, brand, child, false);
        let changed_frame = srv.kernel.mints[&changed.window_cap].0;
        assert_ne!(changed_frame, frame);
        assert_eq!(&srv.kernel.frame_bytes(changed_frame).unwrap()[..6], b"\0\0new\0");
        nomad::server::Handler::disconnected(&mut srv, brand);
        assert!(!srv.vfs.has_session(brand));
    }

    #[test]
    fn a_gpt_stick_mounts_each_partition_and_formats_the_blank_one() {
        use crate::disk::{MemDisk, Slice, shared};
        use hadris_part::{DiskLayout, Guid, PartitionSpec as Spec, Size, gpt::types};

        // 64 MiB: FAT32 data, an HLFS partition, and a blank tail.
        let disk = shared(MemDisk::new(64 * 2048, 512));
        let whole = Slice::whole(disk.clone(), false);
        let layout = DiskLayout::gpt(Guid::from_bytes([5; 16]))
            .partition(Spec::new(types::BASIC_DATA, Size::MiB(36)))
            .partition(Spec::new(types::LINUX_FILESYSTEM, Size::MiB(16)))
            .partition(Spec::new(types::LINUX_FILESYSTEM, Size::Remaining));
        let table = hadris_part::sync::create(&mut whole.clone(), &layout).unwrap();
        let slice = |slot| {
            let p = table.partition(slot).unwrap();
            whole.sub(p.start(), p.len()).unwrap()
        };
        let mut fat = slice(0);
        hadris_fat::sync::format(&mut fat, &hadris_fat::FatOptions::new().with_kind(hadris_fat::FatKind::Fat32)).unwrap();
        {
            let mount = hadris_fat::sync::FatFs::mount(fat, hadris_fs::MountOptions::new()).ok().unwrap();
            let mut backend = crate::hadris_backend::HadrisBackend::new(mount);
            let root = backend.root();
            let file = backend.create(root, "hi.txt", crate::backend::Kind::File, "", 0).unwrap();
            backend.write(file, 0, b"from fat32", 0).unwrap();
            backend.flush().unwrap();
        }
        hlfs::mkfs::mkfs(&mut slice(1), &hlfs::mkfs::MkfsOpts {
            vol_blocks: 16 * 256,
            journal_len_blocks: 0,
            ag_size_blocks: 0,
            cluster_cap: 0,
            uuid: [1; 16],
            time_ns: 0,
            embed: alloc::vec![(String::from("note"), b"from hlfs".to_vec())],
        }).unwrap();
        let mut image = alloc::vec![0; 64 << 20];
        whole.read_sectors(0, &mut image).unwrap();
        drop(disk);

        let mut srv = world();
        image_connector(&mut srv, image);
        let usb = srv.kernel.frame(b"usb\0");
        let arrive = call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 1, 4, fs::FS_MEDIA_WHOLE], [42, usb, VOID_CAP, VOID_CAP]);
        assert_eq!((arrive.status, arrive.result1), (fs::FS_OK, fs::FS_OK));
        let volumes = |srv: &FsServer<FakeKernel>| srv.media.volumes(4);
        assert_eq!(volumes(&srv), [("usb.1".into(), true), ("usb.2".into(), true), ("usb.3".into(), false)]);
        assert_eq!(read_all(&mut srv, "/usb.1/hi.txt"), b"from fat32");
        assert_eq!(read_all(&mut srv, "/usb.2/note"), b"from hlfs");

        // The blank partition takes exFAT; the label must fit.
        assert_eq!(media_op(&mut srv, fs::FS_OP_FORMAT, 4, fs::FS_FORMAT_EXFAT, &format_frame(3, "SPARE")), fs::FS_E_BUSY);
        assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_EJECT, 4, 0, &[]), fs::FS_OK);
        assert_eq!(media_op(&mut srv, fs::FS_OP_FORMAT, 4, fs::FS_FORMAT_EXFAT, &format_frame(7, "SPARE")), fs::FS_E_NOT_FOUND);
        assert_eq!(media_op(&mut srv, fs::FS_OP_FORMAT, 4, fs::FS_FORMAT_EXFAT, &format_frame(3, "SPARE")), fs::FS_OK);
        assert_eq!(volumes(&srv), [("usb.1".into(), false), ("usb.2".into(), false), ("usb.3".into(), true)]);
        assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_MOUNT, 4, 0, &[]), fs::FS_OK);
        let spare = open_inline(&mut srv, 7, "/usb.3").result0;
        let (file, _) = srv.vfs.create(7, spare, "new.bin", u64::from(fs::FS_KIND_FILE), 1_700_000_000_000).unwrap();
        srv.vfs.write(7, file, 0, b"exfat bytes", 1_700_000_000_000).unwrap();
        srv.vfs.close(7, file).unwrap();
        srv.vfs.close(7, spare).unwrap();
        assert_eq!(read_all(&mut srv, "/usb.3/new.bin"), b"exfat bytes");
        assert_eq!(read_all(&mut srv, "/usb.1/hi.txt"), b"from fat32");

        // Repartition as MBR: one FAT32 (LBA) partition over the whole stick.
        let mut kind = [0; 16];
        kind[0] = 0x0c;
        let table = fs::PartitionFrame::new([3; 16], &[fs::PartitionSpec { kind, size: 0 }]).unwrap();
        let mut frame = alloc::vec![0; 4096];
        table.encode_into(&mut frame).unwrap();
        assert_eq!(media_op(&mut srv, fs::FS_OP_PARTITION, 4, fs::FS_TABLE_MBR, &frame), fs::FS_E_BUSY);
        assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_EJECT, 4, 0, &[]), fs::FS_OK);
        assert_eq!(media_op(&mut srv, fs::FS_OP_PARTITION, 4, fs::FS_TABLE_MBR, &frame), fs::FS_OK);
        // Both tables align to 1 MiB: the old FAT32 sits at the new start
        // and comes back, which is how re-creating a lost table rescues data.
        assert_eq!(volumes(&srv), [("usb.1".into(), true)]);
        assert_eq!(read_all(&mut srv, "/usb.1/hi.txt"), b"from fat32");
        assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_EJECT, 4, 0, &[]), fs::FS_OK);
        assert_eq!(media_op(&mut srv, fs::FS_OP_FORMAT, 4, fs::FS_FORMAT_FAT, &format_frame(1, "STICK")), fs::FS_OK);
        assert_eq!(volumes(&srv), [("usb.1".into(), true)]);
        assert_eq!(open_inline(&mut srv, 7, "/usb.1/hi.txt").status, fs::FS_E_NOT_FOUND);

        // HLFS over the whole disk drops the table; the stale MBR loses.
        assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_EJECT, 4, 0, &[]), fs::FS_OK);
        assert_eq!(media_op(&mut srv, fs::FS_OP_FORMAT, 4, fs::FS_FORMAT_HLFS, &format_frame(0, "")), fs::FS_OK);
        assert_eq!(volumes(&srv), [("usb".into(), true)]);

        // The utilities' badge: listing and checking, not arrival or layout.
        let user = fs::FS_MEDIA_USER_TAG << 48 | 77;
        let frame = srv.kernel.frame(&[]);
        let list = call(&mut srv, user, [fs::FS_OP_MEDIA_LIST, 91, 0, 0], [frame, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!((list.status, list.result0), (fs::FS_OK, 0));
        let row = fs::MediaRow::decode(srv.kernel.frame_bytes(frame).unwrap()).unwrap();
        assert_eq!((row.media_id, row.partition, row.flags & fs::FS_ROW_MOUNTED as u32), (4, 0, 1));
        assert_eq!(&row.name[..4], b"usb\0");
        let past = call(&mut srv, user, [fs::FS_OP_MEDIA_LIST, 92, 5, 0], [frame, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(past.status, fs::FS_E_NOT_FOUND);
        for op in [fs::FS_OP_MEDIA_REMOVE, fs::FS_OP_PARTITION, fs::FS_OP_MEDIA_ARRIVE] {
            let denied = call(&mut srv, user, [op, 93, 4, 0], [frame, frame, VOID_CAP, VOID_CAP]);
            assert_eq!(denied.status, fs::FS_E_PERM, "op {op}");
        }
        // And it is no file session: the file plane refuses it.
        assert_eq!(open_inline(&mut srv, user, "/usb").status, fs::FS_E_PERM);
        assert!(!srv.vfs.has_session(user));
        let check = |srv: &mut FsServer<FakeKernel>, level: u64| {
            let out = srv.kernel.frame(&[]);
            let reply = call(srv, user, [fs::FS_OP_FSCK, 94, 4, level << 32], [out, VOID_CAP, VOID_CAP, VOID_CAP]);
            (reply.status, fs::FsckFrame::decode(srv.kernel.frame_bytes(out).unwrap()).unwrap())
        };
        assert_eq!(check(&mut srv, 0).0, fs::FS_E_BUSY);
        assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_EJECT, 4, 0, &[]), fs::FS_OK);
        for level in 0..=2 {
            let (status, report) = check(&mut srv, level);
            assert_eq!((status, report.issues), (fs::FS_OK, 0), "level {level}");
        }
        assert_eq!(check(&mut srv, 3).0, fs::FS_E_BAD_PATH);
        assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_MOUNT, 4, 0, &[]), fs::FS_OK);
        assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_REMOVE, 4, 0, &[]), fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/usb").status, fs::FS_E_NOT_FOUND);
    }

    /// A disk that must not change outside `open`, the sectors of the
    /// system's own partition.
    struct Fenced {
        disk: crate::disk::MemDisk,
        open: core::ops::Range<u64>,
    }

    impl crate::disk::Sectors for Fenced {
        fn sector_size(&self) -> u32 {
            self.disk.sector_size()
        }
        fn sectors(&self) -> u64 {
            self.disk.sectors()
        }
        fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), crate::disk::DiskError> {
            self.disk.read(lba, buf)
        }
        fn write(&mut self, lba: u64, data: &[u8], fua: bool) -> Result<(), crate::disk::DiskError> {
            let end = lba + data.len() as u64 / 512;
            assert!(self.open.start <= lba && end <= self.open.end, "sectors {lba}..{end} are not the system's");
            self.disk.write(lba, data, fua)
        }
        fn flush(&mut self) -> Result<(), crate::disk::DiskError> {
            Ok(())
        }
    }

    /// A built-in disk with other systems on it: an EFI partition, somebody's
    /// HLFS with a journal to replay, the root volume, blank space.
    #[test]
    fn a_built_in_disk_changes_in_the_root_partition_only() {
        use crate::disk::{MemDisk, Slice, shared};
        use hadris_part::{DiskLayout, Guid, PartitionSpec as Spec, Size, gpt::types};
        use hlfs::{mkfs::{MkfsOpts, mkfs}, volume::Volume};

        let disk = shared(MemDisk::new(64 * 2048, 512));
        let whole = Slice::whole(disk, false);
        let layout = DiskLayout::gpt(Guid::from_bytes([5; 16]))
            .partition(Spec::new(types::EFI_SYSTEM, Size::MiB(8)))
            .partition(Spec::new(types::LINUX_FILESYSTEM, Size::MiB(16)))
            .partition(Spec::new(types::LINUX_FILESYSTEM, Size::MiB(16)))
            .partition(Spec::new(types::LINUX_FILESYSTEM, Size::Remaining));
        let table = hadris_part::sync::create(&mut whole.clone(), &layout).unwrap();
        let slice = |slot| {
            let p = table.partition(slot).unwrap();
            whole.sub(p.start(), p.len()).unwrap()
        };
        hadris_fat::sync::format(&mut slice(0), &hadris_fat::FatOptions::new()).unwrap();
        for (slot, note) in [(1, "theirs"), (2, "ours")] {
            mkfs(&mut slice(slot), &MkfsOpts {
                vol_blocks: 16 * 256,
                journal_len_blocks: 0,
                ag_size_blocks: 0,
                cluster_cap: 0,
                uuid: [slot as u8; 16],
                time_ns: 0,
                embed: alloc::vec![(String::from("note"), note.as_bytes().to_vec())],
            }).unwrap();
            // Left as after a power cut.
            let mut vol = Volume::mount(slice(slot)).unwrap();
            vol.create("/late", b"in the journal").unwrap();
            vol.sync().unwrap();
        }
        let mut image = alloc::vec![0; 64 << 20];
        whole.read_sectors(0, &mut image).unwrap();
        let guid = table.partition(2).unwrap().unique_guid().unwrap().to_bytes();
        let (start, len) = (table.partition(2).unwrap().start(), table.partition(2).unwrap().len());
        let mut swapped = guid;
        swapped[..4].reverse();

        let mut kind = [0; 16];
        kind[0] = 0x0c;
        let mut mbr = alloc::vec![0; 4096];
        fs::PartitionFrame::new([3; 16], &[fs::PartitionSpec { kind, size: 0 }]).unwrap().encode_into(&mut mbr).unwrap();
        // The right GUID, one with its bytes in another order, none; and the
        // right one on a disk that refuses writes by itself.
        for (root, read_only) in [(Some(guid), false), (Some(swapped), false), (None, false), (Some(guid), true)] {
            let ours = root == Some(guid);
            let open = if ours && !read_only { start..start + len } else { 0..0 };
            let mut srv = world();
            if let Some(root) = root {
                srv.vfs.set_root_volume(root);
            }
            let bytes = image.clone();
            srv.set_media_connector(move |_, _| {
                let mut disk = MemDisk::new(0, 512);
                disk.data = bytes.clone();
                Ok(media::Device { disk: Box::new(Fenced { disk, open: open.clone() }), read_only })
            });
            let name = srv.kernel.frame(b"sata\0");
            let caps = [42, name, VOID_CAP, VOID_CAP];
            // A word nobody defined is refused, not taken for a permission.
            assert_eq!(call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 1, 4, 2], caps).status, fs::FS_E_BAD_PATH);
            let arrive = call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 1, 4, 0], caps);
            assert_eq!(arrive.status, fs::FS_OK);
            assert_eq!(arrive.result1 == fs::FS_OK, ours, "{root:?}");
            let state = |srv: &FsServer<FakeKernel>| srv.media.volumes(4).iter().map(|v| v.1).collect::<alloc::vec::Vec<_>>();
            assert_eq!(state(&srv), [false, false, ours, false]);
            if ours {
                // What the journal holds is read without a write.
                assert_eq!(read_all(&mut srv, "//note"), b"ours");
                assert_eq!(read_all(&mut srv, "//late"), b"in the journal");
                let root = open_inline(&mut srv, 7, "//").result0;
                let new = srv.vfs.create(7, root, "new", u64::from(fs::FS_KIND_FILE), 1);
                assert_eq!(new.is_err(), read_only);
                if let Ok((file, _)) = new {
                    srv.vfs.write(7, file, 0, &[7; 9000], 1).unwrap();
                    srv.vfs.fsync(7, file).unwrap();
                    srv.vfs.close(7, file).unwrap();
                }
                srv.vfs.close(7, root).unwrap();
            }
            for op in 0..2 {
                // Asked for, the others mount as they are.
                assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_MOUNT, 4, 0, &[]), fs::FS_OK);
                assert_eq!(state(&srv), [true, true, true, false]);
                assert_eq!(read_all(&mut srv, "/sata.2/late"), b"in the journal");
                for volume in ["/sata.1", "/sata.2"] {
                    let dir = open_inline(&mut srv, 7, volume).result0;
                    let new = srv.vfs.create(7, dir, "x", u64::from(fs::FS_KIND_FILE), 1);
                    assert_eq!(new.err(), Some(fs::FS_E_READ_ONLY), "{volume} {op}");
                    srv.vfs.close(7, dir).unwrap();
                }
                assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_EJECT, 4, 0, &[]), fs::FS_OK);
                assert_eq!(state(&srv), [false; 4]);
                for level in 0..=2 {
                    for part in 1..=4 {
                        let out = srv.kernel.frame(&[]);
                        call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_FSCK, 94, 4, level << 32 | part], [out, VOID_CAP, VOID_CAP, VOID_CAP]);
                    }
                }
                for part in 0..=4 {
                    for engine in [fs::FS_FORMAT_HLFS, fs::FS_FORMAT_FAT, fs::FS_FORMAT_EXFAT] {
                        assert_eq!(media_op(&mut srv, fs::FS_OP_FORMAT, 4, engine, &format_frame(part, "X")), fs::FS_E_READ_ONLY);
                    }
                }
                for (table, frame) in [(fs::FS_TABLE_MBR, &mbr), (fs::FS_TABLE_GPT, &mbr)] {
                    assert_eq!(media_op(&mut srv, fs::FS_OP_PARTITION, 4, table, frame), fs::FS_E_READ_ONLY);
                }
            }
            assert_eq!(media_op(&mut srv, fs::FS_OP_MEDIA_REMOVE, 4, 0, &[]), fs::FS_OK);
        }
    }

    #[test]
    fn a_superfloppy_fat_stick_mounts_whole() {
        use crate::disk::{MemDisk, Slice, shared};

        let whole = Slice::whole(shared(MemDisk::new(8 * 2048, 512)), false);
        hadris_fat::sync::format(&mut whole.clone(), &hadris_fat::FatOptions::new()).unwrap();
        let mut image = alloc::vec![0; 8 << 20];
        whole.read_sectors(0, &mut image).unwrap();
        let mut srv = world();
        image_connector(&mut srv, image);
        let name = srv.kernel.frame(b"flash\0");
        let arrive = call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 1, 4, fs::FS_MEDIA_WHOLE], [42, name, VOID_CAP, VOID_CAP]);
        assert_eq!((arrive.status, arrive.result1), (fs::FS_OK, fs::FS_OK));
        assert_eq!(srv.media.volumes(4), [("flash".into(), true)]);
        assert_eq!(open_inline(&mut srv, 7, "/flash").status, fs::FS_OK);
    }

    #[test]
    fn a_restarted_disk_driver_replaces_its_disk_and_old_events_are_ignored() {
        for id in [fs::FS_VIRTIO_MEDIA_PREFIX | 0x28, fs::FS_SATA_MEDIA_PREFIX | 5 << 16 | 0xa02] {
            a_restarted_disk_driver(id);
        }
    }

    fn a_restarted_disk_driver(id: u64) {
        use nomad::server::{Handler as _, ReplyToken};
        use hlfs::mkfs::{MkfsOpts, mkfs};

        let mut srv = world();
        let brand = fs::FS_MEDIA_BRAND;
        let name = srv.kernel.frame(b"vd0028\0");
        let old = nomad::wire::CONN_BADGE | 1;
        let new = nomad::wire::CONN_BADGE | 2;
        let failed = nomad::wire::CONN_BADGE | 3;
        srv.set_media_connector(|ep, slot| {
            assert_eq!(slot, 0, "the old connection window was returned");
            if ep == 44 {
                return Err(fs::FS_E_IO);
            }
            let shared = crate::disk::shared(crate::disk::MemDisk::new(2048 * 8, 512));
            let mut whole = crate::disk::Slice::whole(shared.clone(), false);
            mkfs(&mut whole, &MkfsOpts {
                vol_blocks: 2048,
                journal_len_blocks: 0,
                ag_size_blocks: 0,
                cluster_cap: 0,
                uuid: [1; 16],
                time_ns: 0,
                embed: alloc::vec![(String::from("note"), alloc::vec![ep as u8])],
            }).unwrap();
            drop(whole);
            let disk = alloc::sync::Arc::try_unwrap(shared).ok().unwrap().into_inner();
            Ok(media::Device { disk, read_only: false })
        });

        let arrive = |srv: &mut FsServer<FakeKernel>, conn, ep| {
            let reply = srv.request_token(ReplyToken::for_test(conn, 0), brand,
                [fs::FS_OP_MEDIA_ARRIVE, id, id, fs::FS_MEDIA_WHOLE], [ep, name, VOID_CAP, VOID_CAP]);
            let nomad::server::Reply::Transfer { data, .. } = reply else { panic!("missing reply") };
            data
        };
        assert_eq!(arrive(&mut srv, old, 42), [id, fs::FS_OK, id, fs::FS_OK]);
        let handle = open_inline(&mut srv, 7, "/vd0028/note").result0;
        assert_eq!(arrive(&mut srv, new, 43), [id, fs::FS_OK, id, fs::FS_OK]);
        assert_eq!(srv.vfs.stat(7, handle), Err(FS_E_BAD_HANDLE));

        let remove = srv.request_token(ReplyToken::for_test(old, 1), brand,
            [fs::FS_OP_MEDIA_REMOVE, id, id, 0], [VOID_CAP; 4]);
        assert!(matches!(remove, nomad::server::Reply::Transfer { data, .. } if data[1] == fs::FS_E_NOT_FOUND));
        srv.connection_closed(old, brand);
        assert_eq!(arrive(&mut srv, old, 42)[1], fs::FS_E_EXISTS);
        assert_eq!(srv.media.volumes(id), [("vd0028".into(), true)]);
        assert_eq!(read_all(&mut srv, "/vd0028/note"), [43]);

        srv.connection_closed(new, brand);
        assert_eq!(arrive(&mut srv, failed, 44)[1], fs::FS_E_IO);
        srv.connection_closed(failed, brand);
        assert!(srv.media.volumes(id).is_empty());
        assert_eq!(arrive(&mut srv, new, 43)[1], fs::FS_E_EXISTS);
    }

    #[test]
    fn removable_volumes_mount_format_eject_and_retire_handles() {
        use crate::disk::MemDisk;
        use hlfs::mkfs::{MkfsOpts, mkfs};

        let mut srv = world();
        let supervisor = fs::FS_MEDIA_BRAND;
        srv.set_media_connector(|ep, _| {
            let shared = crate::disk::shared(MemDisk::new(2048 * 8, 512));
            let mut disk = crate::disk::Slice::whole(shared.clone(), false);
            if ep == 42 {
                mkfs(&mut disk, &MkfsOpts {
                    vol_blocks: 2048,
                    journal_len_blocks: 0,
                    ag_size_blocks: 0,
                    cluster_cap: 0,
                    uuid: [1; 16],
                    time_ns: 0,
                    embed: alloc::vec![(String::from("note"), b"before".to_vec())],
                }).unwrap();
            }
            drop(disk);
            let disk = alloc::sync::Arc::try_unwrap(shared).ok().unwrap().into_inner();
            Ok(media::Device { disk, read_only: ep == 43 })
        });

        let flash = srv.kernel.frame(b"flash\0");
        let args = [fs::FS_OP_MEDIA_ARRIVE, 31, 4, fs::FS_MEDIA_WHOLE];
        let caps = [42, flash, VOID_CAP, VOID_CAP];
        assert_eq!(call(&mut srv, 7, args, caps).status, fs::FS_E_PERM);
        let result = call(&mut srv, supervisor, args, caps);
        assert_eq!((result.tag, result.status, result.result0, result.result1), (31, fs::FS_OK, 4, fs::FS_OK));
        assert_eq!(call(&mut srv, supervisor, args, caps).status, fs::FS_E_EXISTS);

        let root = open_inline(&mut srv, 7, "//").result0;
        assert!(srv.vfs.readdir(7, root, 0, 32).unwrap().0.iter().any(|row| row.name == "flash"));
        let old = open_inline(&mut srv, 7, "/flash/note");
        assert_eq!(old.status, fs::FS_OK);
        let no_caps = [VOID_CAP; 4];
        let eject = [fs::FS_OP_MEDIA_EJECT, 32, 4, 0];
        assert_eq!(call(&mut srv, supervisor, eject, no_caps).status, fs::FS_E_BUSY);
        let format = [fs::FS_OP_FORMAT, 33, 4, fs::FS_FORMAT_HLFS];
        let uuid = srv.kernel.frame(&[2; 16]);
        let format_caps = [uuid, VOID_CAP, VOID_CAP, VOID_CAP];
        assert_eq!(call(&mut srv, supervisor, format, format_caps).status, fs::FS_E_BUSY);
        // Leave real journal records behind before reformatting the same medium.
        srv.vfs.write(7, old.result0, 0, b"dirty", 2).unwrap();
        srv.vfs.close(7, old.result0).unwrap();
        assert_eq!(call(&mut srv, supervisor, eject, no_caps).status, fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/flash").status, fs::FS_E_NOT_FOUND);

        let usb = srv.kernel.frame(b"usb\0");
        let arrive = [fs::FS_OP_MEDIA_ARRIVE, 37, 6, fs::FS_MEDIA_WHOLE];
        let caps = [42, usb, VOID_CAP, VOID_CAP];
        nomad::server::Handler::notify(&mut srv, 7, arrive, caps);
        assert_eq!(open_inline(&mut srv, 7, "/usb/note").status, FS_E_NOT_FOUND);
        nomad::server::Handler::notify(&mut srv, supervisor, arrive, caps);
        let handle = open_inline(&mut srv, 7, "/usb/note").result0;
        assert!(srv.vfs.stat(7, handle).is_ok());
        let remove = [fs::FS_OP_MEDIA_REMOVE, 38, 6, 0];
        nomad::server::Handler::notify(&mut srv, supervisor, remove, no_caps);
        assert_eq!(srv.vfs.stat(7, handle), Err(FS_E_BAD_HANDLE));
        assert_eq!(call(&mut srv, supervisor, format, format_caps).status, fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/flash/note").status, fs::FS_E_NOT_FOUND);
        let disk = open_inline(&mut srv, 7, "/flash").result0;
        let watch = srv.vfs.watch(7, disk, fs::FS_EVT_MASK_CREATE).unwrap().0;
        assert_eq!(call(&mut srv, supervisor, [fs::FS_OP_MEDIA_REMOVE, 34, 4, 0], no_caps).status, fs::FS_OK);
        assert_eq!(srv.vfs.stat(7, disk), Err(FS_E_BAD_HANDLE));
        assert_eq!(srv.vfs.close(7, watch), Err(FS_E_BAD_HANDLE));

        let blank = call(&mut srv, supervisor, [fs::FS_OP_MEDIA_ARRIVE, 35, 5, fs::FS_MEDIA_WHOLE], [43, flash, VOID_CAP, VOID_CAP]);
        assert_eq!((blank.status, blank.result1), (fs::FS_OK, FS_E_IO));
        assert_eq!(call(&mut srv, supervisor, [fs::FS_OP_FORMAT, 36, 5, fs::FS_FORMAT_HLFS], format_caps).status, fs::FS_E_READ_ONLY);
        assert_eq!(open_inline(&mut srv, 7, "/flash").status, fs::FS_E_NOT_FOUND);
    }

    /// A mounted HLFS stick behind queue lanes: the media world of the
    /// worker tests ("/flash/note" holds "before").
    fn laned_world() -> (FsServer<FakeKernel>, crate::lanes::QueueLanes) {
        let mut srv = stick_world();
        let lanes = crate::lanes::QueueLanes::default();
        srv.set_lanes(lanes.boxed());
        (srv, lanes)
    }

    /// The same stick without workers.
    fn stick_world() -> FsServer<FakeKernel> {
        use crate::disk::MemDisk;
        use hlfs::mkfs::{MkfsOpts, mkfs};

        let mut srv = world();
        srv.set_media_connector(|_, _| {
            let shared = crate::disk::shared(MemDisk::new(2048 * 8, 512));
            let mut disk = crate::disk::Slice::whole(shared.clone(), false);
            mkfs(&mut disk, &MkfsOpts {
                vol_blocks: 2048,
                journal_len_blocks: 0,
                ag_size_blocks: 0,
                cluster_cap: 0,
                uuid: [1; 16],
                time_ns: 0,
                embed: alloc::vec![(String::from("note"), b"before".to_vec())],
            })
            .unwrap();
            drop(disk);
            let disk = alloc::sync::Arc::try_unwrap(shared).ok().unwrap().into_inner();
            Ok(media::Device { disk, read_only: false })
        });
        let flash = srv.kernel.frame(b"flash\0");
        let arrive = call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 31, 4, fs::FS_MEDIA_WHOLE], [42, flash, VOID_CAP, VOID_CAP]);
        assert_eq!((arrive.status, arrive.result1), (fs::FS_OK, fs::FS_OK));
        srv
    }

    /// CREATE of a file at the stick's root.
    fn create(srv: &mut FsServer<FakeKernel>, name: &str) -> Reply {
        let root = open_inline(srv, 7, "/flash").result0;
        let frame = srv.kernel.frame(alloc::format!("{name}\0").as_bytes());
        call(srv, 7, [FS_OP_CREATE, 5, root, FS_KIND_FILE as u64], [frame, VOID_CAP, VOID_CAP, VOID_CAP])
    }

    fn owes(srv: &FsServer<FakeKernel>) -> bool {
        srv.routes.values().any(|(_, cell)| cell.lock().unsynced().is_some())
    }

    /// A change is in memory until FSYNC or the worker's deadline; the
    /// worker hears of it. Without workers the reply itself is the fence.
    #[test]
    fn a_change_is_made_durable_by_the_worker_or_by_the_reply() {
        let (mut srv, lanes) = laned_world();
        assert_eq!(open_inline(&mut srv, 7, "/flash/note").status, fs::FS_OK);
        assert_eq!((lanes.woken(), lanes.look(0)), (0, None), "reading owes nothing");
        let made = create(&mut srv, "new");
        assert_eq!(made.status, fs::FS_OK);
        assert!(owes(&srv) && lanes.woken() > 0);
        assert_eq!(call(&mut srv, 7, [fs::FS_OP_FSYNC, 5, made.result0, 0], [VOID_CAP; 4]).status, fs::FS_OK);
        assert!(!owes(&srv), "FSYNC is the fence");
        assert_eq!(create(&mut srv, "next").status, fs::FS_OK);
        let next = lanes.look(0).expect("owed");
        assert!(owes(&srv));
        assert_eq!(lanes.look(next), None);
        assert!(!owes(&srv), "the deadline is the fence");
        assert_eq!(create(&mut srv, "last").status, fs::FS_OK);
        nomad::server::Handler::irq(&mut srv, 0xF5);
        assert!(owes(&srv), "a worker's line");
        nomad::server::Handler::irq(&mut srv, fs::FS_LINE_SYNC);
        assert!(!owes(&srv), "the machine may stop");

        let mut srv = stick_world();
        assert_eq!(create(&mut srv, "new").status, fs::FS_OK);
        assert!(!owes(&srv), "without workers the reply is the fence");
    }

    /// An installer copies for minutes: COPY to a disk runs on its lane,
    /// from a disk as from memory, and others are served meanwhile.
    #[test]
    fn copy_to_a_disk_runs_on_its_lane() {
        let (mut srv, lanes) = laned_world();
        let body: Vec<u8> = (0..700_000u32).map(|i| (i * 7) as u8).collect();
        let (root, _, _) = srv.vfs.open(7, "/").unwrap();
        let (held, _) = srv.vfs.create(7, root, "held", FS_KIND_FILE as u64, 0).unwrap();
        assert_eq!(srv.vfs.write(7, held, 0, &body, 0), Ok(body.len() as u32));
        let (first, second) = (create(&mut srv, "first").result0, create(&mut srv, "second").result0);
        for (from, to) in [(held, first), (first, second)] {
            let word = fs::copy_arg(from, to).unwrap();
            let mut at = 0;
            while at < body.len() as u64 {
                let r = ring(&mut srv, 80 + at, [fs::FS_OP_COPY, 41, word, at], [VOID_CAP; 4]);
                assert!(matches!(r, nomad::server::Reply::Deferred));
                // A client gets its answers while the copy waits.
                assert_eq!(open_inline(&mut srv, 7, "/flash/note").status, fs::FS_OK);
                assert_eq!(lanes.run_all(), 1);
                let reply = completed(&mut srv).unwrap();
                assert_eq!((reply.tag, reply.status), (41, fs::FS_OK));
                assert_ne!(reply.result0, 0);
                at += reply.result0;
            }
            assert_eq!(at, body.len() as u64);
            // The source's end.
            assert_eq!(call(&mut srv, 7, [fs::FS_OP_COPY, 42, word, at], [VOID_CAP; 4]).result0, 0);
            let mut out = alloc::vec![0u8; body.len() + 10];
            let mut got = 0;
            while let Ok(n @ 1..) = srv.vfs.read(7, to, got as u64, &mut out[got..]) {
                got += n as usize;
            }
            assert!(out[..got] == body[..]);
        }
        // Handles that may not be read or written are refused at once.
        for (from, to) in [(999, first), (first, 999)] {
            let r = ring(&mut srv, 90, [fs::FS_OP_COPY, 42, fs::copy_arg(from, to).unwrap(), 0], [VOID_CAP; 4]);
            assert!(matches!(r, nomad::server::Reply::Transfer { .. }));
        }
        let r = ring(&mut srv, 91, [fs::FS_OP_COPY, 43, fs::copy_arg(first, held).unwrap(), 0], [VOID_CAP; 4]);
        assert!(matches!(r, nomad::server::Reply::Transfer { .. }), "to memory: here");
        assert_eq!(srv.pending_jobs(), 0);
    }

    /// The disk may flush for seconds: FSYNC answers later, from the lane's
    /// flusher, and what drains a lane does not wait for it.
    #[test]
    fn fsync_answers_when_the_flusher_is_done() {
        let (mut srv, lanes) = laned_world();
        let made = create(&mut srv, "new").result0;
        let fsync = |srv: &mut _, n| ring(srv, n, [fs::FS_OP_FSYNC, 40 + n, made, 0], [VOID_CAP; 4]);
        assert!(matches!(fsync(&mut srv, 1), nomad::server::Reply::Deferred));
        assert!(owes(&srv) && completed(&mut srv).is_none(), "not before it is so");
        assert_eq!(lanes.run_all(), 1);
        let reply = completed(&mut srv).unwrap();
        assert_eq!((reply.tag, reply.status, reply.result0), (41, fs::FS_OK, 0));
        assert!(!owes(&srv));

        // A handle that is not there is refused at once.
        let r = ring(&mut srv, 2, [fs::FS_OP_FSYNC, 42, 999, 0], [VOID_CAP; 4]);
        assert!(matches!(r, nomad::server::Reply::Transfer { .. }));

        // A full queue: the reply itself is the fence.
        assert_eq!(create(&mut srv, "next").status, fs::FS_OK);
        lanes.refuse(true);
        assert!(matches!(fsync(&mut srv, 3), nomad::server::Reply::Transfer { .. }));
        assert!(!owes(&srv));
        lanes.refuse(false);

        // The medium leaves under it; the client still gets its answer.
        assert!(matches!(fsync(&mut srv, 4), nomad::server::Reply::Deferred));
        assert_eq!(call(&mut srv, 7, [FS_OP_CLOSE, 5, made, 0], [VOID_CAP; 4]).status, fs::FS_OK);
        srv.retire_provider(4).unwrap();
        assert_eq!(lanes.queued(), 1, "nobody waited for the flusher");

        // Its connection is still in use: the next medium gets another one.
        let slots = alloc::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
        let seen = slots.clone();
        srv.set_media_connector(move |_, slot| {
            seen.borrow_mut().push(slot);
            Ok(media::Device { disk: Box::new(crate::disk::MemDisk::new(2048 * 8, 512)), read_only: false })
        });
        let arrive = |srv: &mut FsServer<FakeKernel>, id: u64| {
            let name = srv.kernel.frame(alloc::format!("disk{id}\0").as_bytes());
            call(srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 31, id, fs::FS_MEDIA_WHOLE], [50 + id, name, VOID_CAP, VOID_CAP]).status
        };
        assert_eq!(arrive(&mut srv, 5), fs::FS_OK);
        lanes.run_all();
        assert_eq!(completed(&mut srv).unwrap().tag, 44);
        assert_eq!(srv.pending_jobs(), 0);
        assert_eq!(arrive(&mut srv, 6), fs::FS_OK);
        assert_eq!(*slots.borrow(), [1, 0]);
    }

    /// A ring REQ with a reply token (the loop's road to deferral).
    fn ring(srv: &mut FsServer<FakeKernel>, counter: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        nomad::server::Handler::request_token(srv, nomad::server::ReplyToken::for_test(7, counter), 7, data, caps)
    }

    /// The next deferred reply the loop would send.
    fn completed(srv: &mut FsServer<FakeKernel>) -> Option<Reply> {
        let (_, reply) = nomad::server::Handler::take_completed(srv)?;
        let nomad::server::Reply::Transfer { r0: 0, data, caps } = reply else {
            panic!("a deferred FS reply is a transfer");
        };
        Some(Reply::decode(&data, &caps))
    }

    fn unmaps(srv: &FsServer<FakeKernel>) -> usize {
        srv.kernel.calls.iter().filter(|c| matches!(c, crate::transport::fake::Call::Unmap { .. })).count()
    }

    #[test]
    fn media_reads_and_writes_run_on_the_lane_and_answer_later() {
        let (mut srv, lanes) = laned_world();
        let note = open_inline(&mut srv, 7, "/flash/note").result0;

        // READ: deferred; the node stays pinned through a CLOSE.
        let out = srv.kernel.frame(b"");
        let deferred = ring(&mut srv, 1, [FS_OP_READ, 3, note, 0], [out, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert!(matches!(deferred, nomad::server::Reply::Deferred));
        assert_eq!((lanes.queued(), srv.pending_jobs()), (1, 1));
        assert!(completed(&mut srv).is_none(), "nothing ran yet");
        assert_eq!(call(&mut srv, 7, [FS_OP_CLOSE, 4, note, 0], [VOID_CAP; 4]).status, fs::FS_OK);
        let eject = [fs::FS_OP_MEDIA_EJECT, 5, 4, 0];
        assert_eq!(call(&mut srv, fs::FS_MEDIA_BRAND, eject, [VOID_CAP; 4]).status, fs::FS_E_BUSY);
        assert_eq!(lanes.run_all(), 1);
        let reply = completed(&mut srv).unwrap();
        assert_eq!((reply.tag, reply.status, reply.result0), (3, fs::FS_OK, 6));
        assert_eq!(&srv.kernel.frame_bytes(out).unwrap()[..6], b"before");
        assert_eq!(srv.pending_jobs(), 0);

        // WRITE: deferred; the bytes and the event land on completion.
        let note = open_inline(&mut srv, 7, "/flash/note").result0;
        let watch = srv.vfs.watch(7, note, fs::FS_EVT_MASK_WRITE).unwrap().0;
        let payload = srv.kernel.frame(b"after!");
        let deferred = ring(&mut srv, 2, [FS_OP_WRITE, 6, note, 0], [payload, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert!(matches!(deferred, nomad::server::Reply::Deferred));
        lanes.run_all();
        let reply = completed(&mut srv).unwrap();
        assert_eq!((reply.tag, reply.status, reply.result0), (6, fs::FS_OK, 4096));
        let mut back = [0u8; 6];
        srv.vfs.read(7, note, 0, &mut back).unwrap();
        assert_eq!(&back, b"after!");
        let events = srv.kernel.frame(b"");
        let r = call(&mut srv, 7, [FS_OP_EVENTS, 7, watch, 0], [events, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!((r.status, r.result0), (fs::FS_OK, 12), "the worker's write is one event record");

        // A gate refusal answers at once, nothing queued.
        let r = ring(&mut srv, 3, [FS_OP_READ, 8, 999, 0], [out, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert!(matches!(r, nomad::server::Reply::Transfer { .. }));
        assert_eq!(lanes.queued(), 0);

        // A full lane: the front moves the bytes itself.
        lanes.refuse(true);
        let r = ring(&mut srv, 4, [FS_OP_READ, 9, note, 0], [out, VOID_CAP, VOID_CAP, VOID_CAP]);
        let nomad::server::Reply::Transfer { data, caps, .. } = r else { panic!("answered inline") };
        assert_eq!(Reply::decode(&data, &caps).result0, 4096, "the whole written frame");
        lanes.refuse(false);

        // RAM files never queue.
        let boot = open_inline(&mut srv, 7, "/boot/note.txt").result0;
        let r = ring(&mut srv, 5, [FS_OP_READ, 10, boot, 0], [out, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert!(matches!(r, nomad::server::Reply::Transfer { .. }));
        assert_eq!(lanes.queued(), 0);
    }

    #[test]
    fn a_data_area_outlives_its_connection_while_a_worker_uses_it() {
        let (mut srv, lanes) = laned_world();
        let note = open_inline(&mut srv, 7, "/flash/note").result0;
        let area = srv.kernel.frame(&[0u8; 8192]);
        assert_eq!(call(&mut srv, 7, [fs::FS_OP_BIND_DATA, 1, 0, 0], [area, VOID_CAP, VOID_CAP, VOID_CAP]).status, fs::FS_OK);
        let arg = fs::data_arg(note, 100).unwrap();
        let r = ring(&mut srv, 1, [fs::FS_OP_READ_DATA, 2, arg, 0], [VOID_CAP; 4]);
        assert!(matches!(r, nomad::server::Reply::Deferred));
        let before = unmaps(&srv);
        nomad::server::Handler::disconnected(&mut srv, 7);
        assert_eq!(unmaps(&srv), before, "the area stays mapped under the job");
        lanes.run_all();
        let reply = completed(&mut srv).unwrap();
        assert_eq!((reply.status, reply.result0), (fs::FS_OK, 6));
        assert_eq!(unmaps(&srv), before + 1, "and goes with the job");
        assert_eq!(&srv.kernel.frame_bytes(area).unwrap()[..6], b"before");
    }

    #[test]
    fn two_connections_of_one_session_keep_their_own_data_areas() {
        use nomad::server::{Handler, Reply as Sent, ReplyToken};
        let (mut srv, lanes) = laned_world();
        let note = open_inline(&mut srv, 7, "/flash/note").result0;
        let areas = [srv.kernel.frame(&[0u8; 4096]), srv.kernel.frame(&[0u8; 8192])];
        let arg = fs::data_arg(note, 100).unwrap();
        for (conn, area) in [(70, areas[0]), (71, areas[1])] {
            let caps = [area, VOID_CAP, VOID_CAP, VOID_CAP];
            let r = srv.request_token(ReplyToken::for_test(conn, 1), 7, [fs::FS_OP_BIND_DATA, 1, 0, 0], caps);
            assert!(matches!(r, Sent::Transfer { data, .. } if data[1] == fs::FS_OK));
        }
        // The first still reads into its own area, a worker's read included.
        let read = |srv: &mut FsServer<FakeKernel>, conn| {
            srv.request_token(ReplyToken::for_test(conn, 2), 7, [fs::FS_OP_READ_DATA, 2, arg, 0], [VOID_CAP; 4])
        };
        assert!(matches!(read(&mut srv, 70), Sent::Deferred));
        // The other one's end takes its area alone.
        let before = unmaps(&srv);
        srv.connection_closed(71, 7);
        assert_eq!(unmaps(&srv), before + 1);
        lanes.run_all();
        assert_eq!(completed(&mut srv).unwrap().result0, 6);
        assert_eq!(&srv.kernel.frame_bytes(areas[0]).unwrap()[..6], b"before");
        assert_eq!(&srv.kernel.frame_bytes(areas[1]).unwrap()[..6], &[0; 6]);
        assert!(matches!(read(&mut srv, 71), Sent::Transfer { data, .. } if data[1] == fs::FS_E_BAD_OPCODE));
        srv.connection_closed(70, 7);
        assert!(srv.data_areas.is_empty());
    }

    #[test]
    fn a_window_fills_on_the_lane_and_a_removed_medium_drops_its_jobs() {
        let (mut srv, lanes) = laned_world();
        let note = open_inline(&mut srv, 7, "/flash/note").result0;
        let r = ring(&mut srv, 1, [fs::FS_OP_IMAGE_WINDOW, 2, note, 0], [VOID_CAP; 4]);
        assert!(matches!(r, nomad::server::Reply::Deferred));
        lanes.run_all();
        let reply = completed(&mut srv).unwrap();
        assert_eq!((reply.status, reply.result0), (fs::FS_OK, 6));
        assert_ne!(reply.window_cap, VOID_CAP);
        // The second ask hits the cached snapshot: no job.
        let r = ring(&mut srv, 2, [fs::FS_OP_IMAGE_WINDOW, 3, note, 0], [VOID_CAP; 4]);
        assert!(matches!(r, nomad::server::Reply::Transfer { .. }));
        assert_eq!(lanes.queued(), 0);

        // The medium goes while a read waits: the reply still comes,
        // and a new medium in the same backend slot keeps its counts.
        let out = srv.kernel.frame(b"");
        let r = ring(&mut srv, 3, [FS_OP_READ, 4, note, 0], [out, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert!(matches!(r, nomad::server::Reply::Deferred));
        assert_eq!(call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_REMOVE, 5, 4, 0], [VOID_CAP; 4]).status, fs::FS_OK);
        let flash = srv.kernel.frame(b"flash\0");
        let back = call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 6, 4, fs::FS_MEDIA_WHOLE], [42, flash, VOID_CAP, VOID_CAP]);
        assert_eq!(back.status, fs::FS_OK);
        let fresh = open_inline(&mut srv, 7, "/flash/note").result0;
        lanes.run_all();
        assert_eq!(completed(&mut srv).unwrap().tag, 4);
        assert_eq!(call(&mut srv, 7, [FS_OP_CLOSE, 7, fresh, 0], [VOID_CAP; 4]).status, fs::FS_OK);
        // The old job's end did not take the new mount's last reference.
        assert_eq!(call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_EJECT, 8, 4, 0], [VOID_CAP; 4]).status, fs::FS_OK);
    }

    #[test]
    fn root_mount_table_routes_inline_and_buffer_opens() {
        use crate::backend::Kind;
        use crate::mounts::{self, Mount};

        let data = mounts::encode(&[Mount { point: "/apps", provider: "scratch", root: "/user" }]).unwrap();
        let len = data.len() as u64;
        let boot = ConstFs::new(&[ModuleFile {
            path: mounts::PATH,
            frame: VOID_CAP,
            coverage: Box::leak(data.into_boxed_slice()),
            len,
        }]);
        let mut scratch = RamFs::new();
        let user = scratch.create(scratch.root(), "user", Kind::Dir, "alice", 0).unwrap();
        let node = scratch.create(user, "demo", Kind::File, "alice", 0).unwrap();
        scratch.write(node, 0, b"mount target", 0).unwrap();
        let mut vfs = Vfs::new(alloc::vec![Box::new(boot), Box::new(scratch)]);
        assert!(vfs.load_mount_table(&[]).is_err());
        vfs.load_mount_table(&[("scratch", 1)]).unwrap();
        let mut srv = FsServer::new(vfs, FakeKernel::new(), Policy::DEMO);
        let brand = 7;

        let root = open_inline(&mut srv, brand, "//");
        assert_eq!(root.status, fs::FS_OK);
        assert!(srv.vfs.readdir(brand, root.result0, 0, 16).unwrap().0.iter()
            .any(|entry| entry.name == "apps"));
        let (apps, _) = srv.vfs.walk(brand, root.result0, "apps").unwrap();
        let (from_apps, _, size) = srv.vfs.openat(brand, apps, "demo").unwrap();
        assert_eq!(size, 12);
        let file = open_inline(&mut srv, brand, "//apps/demo");
        assert_eq!(file.status, fs::FS_OK);
        let mut data = [0; 12];
        for handle in [file.result0, from_apps] {
            assert_eq!(srv.vfs.read(brand, handle, 0, &mut data), Ok(12));
            assert_eq!(&data, b"mount target");
        }

        let frame = srv.kernel.frame(b"//system/configs/fs.db\0");
        let table = call(&mut srv, brand, [FS_OP_OPEN_BUF, 2, 0, 0], [frame, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(table.status, fs::FS_OK);
        let out = srv.kernel.frame(b"");
        let read = call(&mut srv, brand, [FS_OP_READ, 3, table.result0, 0], [out, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(read.status, fs::FS_OK);
        assert_eq!(read.result0, len);
        let bytes = srv.kernel.frame_bytes(out).unwrap();
        assert_eq!(mounts::decode(&bytes[..len as usize]).unwrap()[0].point, "/apps");
    }

    #[test]
    fn the_invocation_unpacks_the_register_file() {
        let mut regs = MsgRegs::ZEROED;
        regs.r[1] = FS_OP_OPEN; // r2 (data[0])
        regs.r[2] = 0x7A6; // r3 (data[1], the tag)
        regs.r[9] = 0x999; // r10 (the resume cap)
        let inv = Invocation::unpack(&regs.r, 0xBEEF);
        assert_eq!(inv.brand, 0xBEEF);
        assert_eq!(inv.resume_cap, 0x999);
        assert_eq!(inv.data, [FS_OP_OPEN, 0x7A6, 0, 0]);
        assert_eq!(inv.caps, [0, 0, 0, 0]);
        assert_eq!(inv.request().frame_cap, VOID_CAP, "a zero slot decodes as the void cap");
    }

    #[test]
    fn open_read_write_close_round_trip_through_frames() {
        let mut srv = world();
        let brand = 7;

        // CREATE a file through a name frame (the frame plumbing's
        // first proof: the name rides the mapped bytes).
        let (root, _, _) = srv.vfs.open(brand, "/").unwrap();
        let name_frame = srv.kernel.frame(b"log.txt\0");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_CREATE, 5, root, FS_KIND_FILE as u64],
            [name_frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK, "the create answers through the payload");
        let file = r.result0;

        // WRITE: the frame's coverage is the payload.
        let wframe = srv.kernel.frame(b"hello frame quantum");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_WRITE, 6, file, 0],
            [wframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 4096, "the frame's coverage is the write's count");

        // READ into a fresh frame: the server's fill lands in the
        // client's bytes (asserted through the fake's arena).
        let rframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_READ, 7, file, 0],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 4096);
        assert_eq!(&srv.kernel.frame_bytes(rframe).unwrap()[..19], b"hello frame quantum");

        // OPEN by path, CLOSE retires.
        let r = open_inline(&mut srv, brand, "/log.txt");
        assert_eq!(r.status, fs::FS_OK);
        let h2 = r.result0;
        let r = call(&mut srv, brand, [FS_OP_CLOSE, 8, h2, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        let r = call(&mut srv, brand, [FS_OP_READ, 9, h2, 0], [rframe, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(r.status, fs::FS_E_BAD_HANDLE);
    }

    #[test]
    fn write_buf_uses_the_count_and_rejects_a_truncated_payload() {
        let mut srv = world();
        let brand = 7;
        let (root, _, _) = srv.vfs.open(brand, "/").unwrap();
        let (file, _) = srv.vfs.create(brand, root, "write-buf", FS_KIND_FILE as u64, 0).unwrap();
        let mut bytes = [0xAA; 16];
        bytes[..8].copy_from_slice(&3u64.to_le_bytes());
        bytes[8..11].copy_from_slice(b"abc");
        let frame = srv.kernel.frame(&bytes);
        let r = call(&mut srv, brand, [fs::FS_OP_WRITE_BUF, 1, file, 0], [frame, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!((r.status, r.result0), (fs::FS_OK, 3));

        let malformed = srv.kernel.frame(&4096u64.to_le_bytes());
        let r = call(&mut srv, brand, [fs::FS_OP_WRITE_BUF, 2, file, 0], [malformed, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(r.status, FS_E_BOUNDS);
        let mut out = [0; 16];
        assert_eq!(srv.vfs.read(brand, file, 0, &mut out), Ok(3));
        assert_eq!(&out[..3], b"abc");
    }

    #[test]
    fn data_area_moves_file_bytes_without_a_frame_per_call() {
        let mut srv = world();
        let brand = 7;
        let (root, _, _) = srv.vfs.open(brand, "/").unwrap();
        let (file, _) = srv.vfs.create(brand, root, "data-area", FS_KIND_FILE as u64, 0).unwrap();
        let none = [VOID_CAP; 4];
        // No area bound yet: the data verbs refuse.
        let r = call(&mut srv, brand, [fs::FS_OP_READ_DATA, 1, fs::data_arg(file, 4).unwrap(), 0], none);
        assert_eq!(r.status, fs::FS_E_BAD_OPCODE);

        let area = srv.kernel.frame(&[0u8; 8192]);
        let r = call(&mut srv, brand, [fs::FS_OP_BIND_DATA, 2, 0, 0], [area, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!((r.status, r.result0), (fs::FS_OK, 8192));

        // The client writes into its area, then WRITE_DATA.
        srv.data_areas.get_mut(&brand).unwrap().bytes_mut()[..5].copy_from_slice(b"hello");
        let r = call(&mut srv, brand, [fs::FS_OP_WRITE_DATA, 3, fs::data_arg(file, 5).unwrap(), 0], none);
        assert_eq!((r.status, r.result0), (fs::FS_OK, 5));
        let mut out = [0; 8];
        assert_eq!(srv.vfs.read(brand, file, 0, &mut out), Ok(5));
        assert_eq!(&out[..5], b"hello");

        // READ_DATA fills the area from byte 0.
        srv.data_areas.get_mut(&brand).unwrap().bytes_mut()[..5].fill(0);
        let r = call(&mut srv, brand, [fs::FS_OP_READ_DATA, 4, fs::data_arg(file, 100).unwrap(), 1], none);
        assert_eq!((r.status, r.result0), (fs::FS_OK, 4));
        assert_eq!(&srv.data_areas[&brand].bytes()[..4], b"ello");

        // Past the area: refused.
        let r = call(&mut srv, brand, [fs::FS_OP_READ_DATA, 5, fs::data_arg(file, 8193).unwrap(), 0], none);
        assert_eq!(r.status, FS_E_BOUNDS);

        // The connection ends: the area is unmapped.
        nomad::server::Handler::disconnected(&mut srv, brand);
        assert!(srv.data_areas.is_empty());
    }

    #[test]
    fn copy_moves_bytes_inside_the_server_and_loops_by_count() {
        let mut srv = world();
        let brand = 7;
        let (root, _, _) = srv.vfs.open(brand, "/").unwrap();
        let (src, _) = srv.vfs.create(brand, root, "src", FS_KIND_FILE as u64, 0).unwrap();
        let (dst, _) = srv.vfs.create(brand, root, "dst", FS_KIND_FILE as u64, 0).unwrap();
        let body: Vec<u8> = (0..200_000u32).map(|i| (i * 7) as u8).collect();
        assert_eq!(srv.vfs.write(brand, src, 0, &body, 0), Ok(body.len() as u32));
        let none = [VOID_CAP; 4];
        srv.vfs.xattr_set(brand, src, "nomad.manifest", b"<app/>", 0, 0).unwrap();
        let r = call(&mut srv, brand, [fs::FS_OP_COPY, 1, fs::copy_arg(src, dst).unwrap(), 0], none);
        assert_eq!(srv.vfs.xattr_get(brand, dst, "nomad.manifest").unwrap(), b"<app/>", "forks travel");
        assert_eq!((r.status, r.result0), (fs::FS_OK, body.len() as u64));
        let r = call(&mut srv, brand, [fs::FS_OP_COPY, 2, fs::copy_arg(src, dst).unwrap(), body.len() as u64], none);
        assert_eq!((r.status, r.result0), (fs::FS_OK, 0), "the source's end");
        let mut out = alloc::vec![0u8; body.len() + 10];
        assert_eq!(srv.vfs.read(brand, dst, 0, &mut out), Ok(body.len() as u32));
        assert_eq!(&out[..body.len()], &body[..]);
        // A bad source handle: refused.
        let r = call(&mut srv, brand, [fs::FS_OP_COPY, 3, fs::copy_arg(999, dst).unwrap(), 0], none);
        assert_ne!(r.status, fs::FS_OK);
    }

    #[test]
    fn open_buf_carries_long_paths() {
        let mut srv = world();
        // A path past the 15-byte inline bound rides a frame.
        let path = "/boot/a-very-long-file-name.txt";
        assert!(fs::encode_path(path).is_none());
        let mut bytes = String::from(path).into_bytes();
        bytes.push(0);
        let frame = srv.kernel.frame(&bytes);
        let r = call(
            &mut srv,
            7,
            [FS_OP_OPEN_BUF, 3, 0, 0],
            [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_E_NOT_FOUND, "the path resolves, the file does not");
        // The seeded file opens by its long-path form.
        srv.vfs.seed(path, b"long", 1).unwrap();
        let r = call(
            &mut srv,
            7,
            [FS_OP_OPEN_BUF, 4, 0, 0],
            [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result1, 4);
        // An unterminated path is a malformed word — the coverage
        // bounds failure. The whole page rides without a NUL (the
        // frame's own padding is zero; a real unterminated path has
        // none anywhere in the coverage).
        let mut full = [b'X'; 4096];
        full[..17].copy_from_slice(b"/boot/no-nul-here");
        let bare = srv.kernel.frame(&full);
        let r = call(&mut srv, 7, [FS_OP_OPEN_BUF, 5, 0, 0], [bare, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(r.status, fs::FS_E_BOUNDS);
    }

    #[test]
    fn walk_stat_and_readdir_through_frames() {
        let mut srv = world();
        let brand = 7;

        let root = open_inline(&mut srv, brand, "/").result0;
        // WALK by name frame.
        let nframe = srv.kernel.frame(b"boot\0");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_WALK, 2, root, 0],
            [nframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        let boot = r.result0;
        assert_eq!(fs::unpack_qid(r.result1).0, FS_KIND_DIR);

        // STAT into a reply frame: the record decodes back.
        let sframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_STAT, 3, boot, 0],
            [sframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        let bytes = srv.kernel.frame_bytes(sframe).unwrap();
        let (stat, total) = fs::Stat::decode(bytes).unwrap();
        assert_eq!(total as u64, r.result0);
        assert_eq!(stat.name, "boot");
        assert_eq!(stat.kind, FS_KIND_DIR);
        assert_eq!(stat.size, 1, "one child: note.txt");

        // READDIR from the root: the merged listing, END cookie.
        let dframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_READDIR, 4, root, 0],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        let bytes = srv.kernel.frame_bytes(dframe).unwrap();
        let (stat, _) = fs::Stat::decode(bytes).unwrap();
        assert_eq!(stat.name, "boot");
        assert_eq!(r.result1, FS_READDIR_END, "the page emptied the listing");
        // A lost anchor (99 names no entry) restarts the walk: the
        // head repacks — duplicates possible, a lost tail never
        // (plan #5's own trade).
        let r = call(
            &mut srv,
            brand,
            [FS_OP_READDIR, 5, root, 99],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.result1, FS_READDIR_END);
        assert_eq!(r.result0, 72, "the restart repacks the listing's head");
    }

    #[test]
    fn readdir_packs_greedily_and_resumes_by_cookie() {
        let mut srv = world();
        // Sixty three-byte names (a 72-byte Stat record each) plus
        // "boot": sixty-one entries against a frame that holds
        // fifty-six — the greedy stop is real, and the cookie resumes
        // the tail.
        for n in 0..60 {
            srv.vfs.seed(&format!("/f{n:02}"), b"x", 1).unwrap();
        }
        let root = open_inline(&mut srv, 7, "/").result0;
        let dframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            7,
            [FS_OP_READDIR, 6, root, 0],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        // 4096 / 72 = 56 records (the last one cannot straddle).
        assert_eq!(r.result0, 56 * 72, "the greedy stop at fifty-six records");
        // The cookie is the LAST SERVED entry's name key (plan #5) —
        // an identity, not an offset; opaque to the client.
        let cookie = r.result1;
        assert_ne!(cookie, 0);
        assert_ne!(cookie, FS_READDIR_END);
        // The tail: five more entries (four f's and "boot" — the
        // listing is name-sorted), then end.
        let r = call(
            &mut srv,
            7,
            [FS_OP_READDIR, 7, root, cookie],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 5 * 72);
        assert_eq!(r.result1, FS_READDIR_END);
        let bytes = srv.kernel.frame_bytes(dframe).unwrap();
        let (stat, _) = fs::Stat::decode(bytes).unwrap();
        // The sorted listing is [boot, f00..f59]; entry 56 is f55.
        assert_eq!(stat.name, "f55", "the sorted tail's first record");
    }

    #[test]
    fn read_window_materializes_zero_pads_and_mints() {
        let mut srv = world();
        let brand = 7;

        let r = open_inline(&mut srv, brand, "/boot/note.txt");
        let file = r.result0;
        // A 5000-byte file: the window is 2 pages (next pow2), the
        // valid word is 5000, the tail is zero.
        srv.vfs.write(brand, file, 0, &[7u8; 5000], 2).unwrap();

        let r = call(&mut srv, brand, [FS_OP_READ_WINDOW, 7, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 5000, "the valid bytes at the window's head");
        assert_ne!(r.window_cap, VOID_CAP, "the window cap rides the reply");
        // The mint: over a drawn 2-page frame, read-only.
        let (src, off, len) = *srv.kernel.mints.get(&r.window_cap).unwrap();
        assert_eq!(off, 0, "the materialized window covers the whole frame");
        assert_eq!(len, 2 * 4096);
        let bytes = srv.kernel.frame_bytes(src).unwrap();
        assert_eq!(&bytes[..5000], &[7u8; 5000]);
        assert!(bytes[5000..].iter().all(|&b| b == 0), "the zero-padded tail");
        // The offset window: the head skips.
        let r = call(&mut srv, brand, [FS_OP_READ_WINDOW, 8, file, 4998], [VOID_CAP; 4]);
        assert_eq!(r.result0, 2);
        let (src, _, _) = *srv.kernel.mints.get(&r.window_cap).unwrap();
        assert_eq!(&srv.kernel.frame_bytes(src).unwrap()[..2], &[7u8; 2]);
        // At/after EOF: the empty window.
        let r = call(&mut srv, brand, [FS_OP_READ_WINDOW, 9, file, 5000], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 0);
        assert_eq!(r.window_cap, VOID_CAP);
    }

    #[test]
    fn batch_sync_executes_and_replies_in_place() {
        let mut srv = world();
        let brand = 7;

        // Seed two files; the batch opens both and closes the root.
        srv.vfs.seed("/a.txt", b"a", 1).unwrap();
        srv.vfs.seed("/b.txt", b"b", 1).unwrap();
        let root = open_inline(&mut srv, brand, "/").result0;

        let mut ops: [fs::BatchOp; 3] = [fs::BatchOp {
            opcode: FS_OP_CLOSE,
            tag: 0,
            handle: 0,
            arg: 0,
            name: [0; 2],
        }; 3];
        ops[0] = fs::BatchOp::with_name(FS_OP_OPEN, 11, 0, 0, "/a.txt").unwrap();
        ops[1] = fs::BatchOp::with_name(FS_OP_OPEN, 12, 0, 0, "/b.txt").unwrap();
        ops[2] = fs::BatchOp { opcode: FS_OP_CLOSE, tag: 13, handle: root, arg: 0, name: [0; 2] };
        let mut frame_bytes = [0u8; fs::FS_BATCH_ENTRY_SIZE * 3];
        for (i, op) in ops.iter().enumerate() {
            let mut words = [0u64; fs::FS_BATCH_ENTRY_WORDS];
            op.encode(&mut words);
            fs::batch_write_entry(&mut frame_bytes, i, &words);
        }
        let frame = srv.kernel.frame(&frame_bytes);

        let r = call(
            &mut srv,
            brand,
            [FS_OP_BATCH, 20, 0, 0],
            [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 3, "entries_done");

        // The entries are replies in place: tags survive, statuses OK.
        let bytes = srv.kernel.frame_bytes(frame).unwrap();
        let words = fs::batch_read_entry(bytes, 0).unwrap();
        // The session already held the root (handle 1): the batch's
        // OPENs draw 2 and 3.
        assert_eq!([words[0], words[1], words[2]], [11, fs::FS_OK, 2], "handle 2, size 1");
        let words = fs::batch_read_entry(bytes, 2).unwrap();
        assert_eq!([words[0], words[1]], [13, fs::FS_OK]);
        // The CLOSE took: the root handle is retired.
        let dframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_READDIR, 21, root, 0],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_E_BAD_HANDLE);
    }

    #[test]
    fn batch_fails_closed_before_any_entry_runs() {
        let mut srv = world();
        let brand = 7;
        srv.vfs.seed("/a.txt", b"a", 1).unwrap();

        // A READ entry cannot batch (its result needs a personal
        // frame): the whole batch refuses, nothing executes.
        let ops = [
            fs::BatchOp::with_name(FS_OP_OPEN, 11, 0, 0, "/a.txt").unwrap(),
            fs::BatchOp { opcode: FS_OP_READ, tag: 12, handle: 1, arg: 0, name: [0; 2] },
        ];
        let mut frame_bytes = [0u8; fs::FS_BATCH_ENTRY_SIZE * 2];
        for (i, op) in ops.iter().enumerate() {
            let mut words = [0u64; fs::FS_BATCH_ENTRY_WORDS];
            op.encode(&mut words);
            fs::batch_write_entry(&mut frame_bytes, i, &words);
        }
        let frame = srv.kernel.frame(&frame_bytes);
        let r = call(
            &mut srv,
            brand,
            [FS_OP_BATCH, 20, 0, 0],
            [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_E_BAD_OPCODE);
        // Nothing ran: the entry words are untouched (the OPEN would
        // have overwritten its slot with a reply).
        let bytes = srv.kernel.frame_bytes(frame).unwrap();
        let words = fs::batch_read_entry(bytes, 0).unwrap();
        assert_eq!(words[1], 11, "the entry's tag still sits in place");
    }

    #[test]
    fn batch_async_rides_send_delivery_with_completions() {
        let mut srv = world();
        let brand = 7;
        srv.vfs.seed("/w.bin", b"windowed", 1).unwrap();
        let file = open_inline(&mut srv, brand, "/w.bin").result0;

        // The async batch: an OPEN plus a READ_WINDOW, sent
        // fire-and-forget at the service endpoint, completions to
        // caps[1].
        let ops = [
            fs::BatchOp::with_name(FS_OP_OPEN, 31, 0, 0, "/w.bin").unwrap(),
            fs::BatchOp { opcode: FS_OP_READ_WINDOW, tag: 32, handle: file, arg: 0, name: [0; 2] },
        ];
        let mut frame_bytes = [0u8; fs::FS_BATCH_ENTRY_SIZE * 2];
        for (i, op) in ops.iter().enumerate() {
            let mut words = [0u64; fs::FS_BATCH_ENTRY_WORDS];
            op.encode(&mut words);
            fs::batch_write_entry(&mut frame_bytes, i, &words);
        }
        let frame = srv.kernel.frame(&frame_bytes);

        let inv = Invocation::send_delivered(
            brand,
            [FS_OP_BATCH, 30, FS_BATCH_FLAG_ASYNC, 0],
            [frame, 0xE001, VOID_CAP, VOID_CAP],
        );
        let (d, c) = srv.handle(&inv);
        let reply = Reply::decode(&d, &c);
        assert_eq!(reply.status, fs::FS_OK);
        assert_eq!(reply.result0, 2, "entries executed");

        assert!(srv.flush_batch_completions());
        assert!(srv.flush_batch_completions());
        // The CQ: two completions on the endpoint, one per entry —
        // the second carries the READ_WINDOW's cap.
        assert_eq!(srv.kernel.completions.len(), 2);
        let (ep, data, caps) = srv.kernel.completions[0];
        assert_eq!(ep, 0xE001);
        assert_eq!([data[0], data[1]], [31, fs::FS_OK]);
        assert_eq!(caps[0], VOID_CAP);
        let (ep, data, caps) = srv.kernel.completions[1];
        assert_eq!(ep, 0xE001);
        assert_eq!([data[0], data[1], data[2]], [32, fs::FS_OK, 8]);
        assert_ne!(caps[0], VOID_CAP, "the window cap rides the completion");
    }

    #[test]
    fn a_full_completion_lane_does_not_delay_other_lanes_or_restart_a_word_train() {
        let mut srv = world();
        for (ep, tag) in [(0xE001, 1), (0xE001, 2), (0xE002, 3)] {
            srv.batch_completions.push_back(BatchCompletions {
                endpoint: ep, replies: alloc::vec![Reply::ok(tag, 0, 0)], entry: 0, next_word: 0,
            });
        }
        srv.kernel.blocked_completion = Some(0xE001);
        assert!(srv.flush_batch_completions());
        assert_eq!(srv.kernel.completions[0].1[0], 3);
        assert_eq!(srv.batch_completions[0].next_word, 2);
        assert_eq!(srv.batch_completions[1].next_word, 0);
        assert!(!srv.flush_batch_completions());
        srv.kernel.blocked_completion = None;
        assert!(srv.flush_batch_completions());
        assert!(!srv.flush_batch_completions());
        assert_eq!(
            srv.kernel.completions.iter().map(|(_, data, _)| data[0]).collect::<Vec<_>>(),
            [3, 1, 2]
        );
        assert!(srv.batch_completions.is_empty());
    }

    #[test]
    fn batch_async_via_call_is_the_refused_deadlock_shape() {
        let mut srv = world();
        // CALL delivery + the ASYNC flag: the sender is blocked
        // awaiting the reply, nobody WAITs the completion endpoint,
        // and a mid-CALL completion SEND would park this server
        // forever — refused (fs-abi-v2.md §7's correction).
        let frame = srv.kernel.frame(&[0u8; fs::FS_BATCH_ENTRY_SIZE]);
        let r = call(
            &mut srv,
            7,
            [FS_OP_BATCH, 40, FS_BATCH_FLAG_ASYNC, 0],
            [frame, 0xE001, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_E_BAD_OPCODE);
        assert_eq!(srv.kernel.completions.len(), 0, "nothing was sent");
    }

    #[test]
    fn send_delivery_serves_exactly_the_async_batch() {
        let mut srv = world();
        // A SEND-delivered OPEN: no reply route, no completion
        // endpoint — not executed, not guessed.
        let slots = fs::encode_path("/boot/note.txt").unwrap();
        let inv = Invocation::send_delivered(7, [FS_OP_OPEN, 2, slots[0], slots[1]], [VOID_CAP; 4]);
        let (d, _) = srv.handle(&inv);
        assert_eq!(Reply::decode(&d, &[VOID_CAP; 4]).status, FS_E_BAD_OPCODE);
        // ...and the async flag without the endpoint is malformed.
        let frame = srv.kernel.frame(&[0u8; fs::FS_BATCH_ENTRY_SIZE]);
        let inv = Invocation::send_delivered(
            7,
            [FS_OP_BATCH, 3, FS_BATCH_FLAG_ASYNC, 0],
            [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        let (d, _) = srv.handle(&inv);
        assert_eq!(Reply::decode(&d, &[VOID_CAP; 4]).status, fs::FS_E_BOUNDS);
    }

    #[test]
    fn the_read_only_era_refuses_the_mutation_plane() {
        let mut srv = world();
        let brand = 7;
        let file = open_inline(&mut srv, brand, "/boot/note.txt").result0;
        srv.vfs.set_read_only(true);

        let wframe = srv.kernel.frame(b"xx");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_WRITE, 5, file, 0],
            [wframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_E_READ_ONLY, "the mode-1 gate answers E_RO");
        let nframe = srv.kernel.frame(b"new.txt\0");
        let root = open_inline(&mut srv, brand, "/").result0;
        let r = call(
            &mut srv,
            brand,
            [FS_OP_CREATE, 6, root, FS_KIND_FILE as u64],
            [nframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, FS_E_READ_ONLY);
        // The read plane stays live through the gate.
        let rframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            brand,
            [FS_OP_READ, 7, file, 0],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 10);
    }

    #[test]
    fn the_brand_policy_registers_or_refuses() {
        // The demo policy: a first-seen brand serves.
        let mut srv = world();
        let r = open_inline(&mut srv, 0x42, "/boot/note.txt");
        assert_eq!(r.status, fs::FS_OK);
        assert!(srv.vfs.has_session(0x42));

        // The locked policy: an unknown brand is a bad handle.
        let mut srv = FsServer::new(srv.vfs, FakeKernel::new(), Policy::LOCKED);
        let r = open_inline(&mut srv, 0x99, "/boot/note.txt");
        assert_eq!(r.status, FS_E_BAD_HANDLE);
        // The pre-registered brand still serves.
        let r = open_inline(&mut srv, 7, "/boot/note.txt");
        assert_eq!(r.status, fs::FS_OK);
    }

    #[test]
    fn kernel_refusals_answer_io() {
        let mut srv = world();
        let r = open_inline(&mut srv, 7, "/boot/note.txt");
        assert_eq!(r.status, fs::FS_OK, "the register path needs no kernel");
        let file = r.result0;
        // The injection counts effects (dev's fake discipline):
        // fail_after(0) fails from the second effect on — the first
        // read's map passes (its unmap fails silently), the second
        // read's map refuses, and the refusal surfaces as FS_E_IO.
        srv.kernel.fail_after(0);
        let rframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 2, file, 0],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 3, file, 0],
            [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_E_IO, "the mapping's refusal is the transfer's");
    }

    #[test]
    fn remove_and_the_namespace_guards_through_the_loop() {
        let mut srv = world();
        let brand = 7;
        srv.vfs.seed("/gone.txt", b"bye", 1).unwrap();
        let file = open_inline(&mut srv, brand, "/gone.txt").result0;

        let r = call(&mut srv, brand, [FS_OP_REMOVE, 9, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        let r = open_inline(&mut srv, brand, "/gone.txt");
        assert_eq!(r.status, FS_E_NOT_FOUND);

        // The mount guard: what a binding sits on refuses removal.
        srv.vfs.bind("/boot", "/", 0).unwrap();
        let r = open_inline(&mut srv, brand, "/boot");
        assert_eq!(r.status, fs::FS_OK);
        let r = call(&mut srv, brand, [FS_OP_REMOVE, 10, r.result0, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_E_BAD_PATH, "the namespace outranks the backing");
    }

    #[test]
    fn link_adds_a_name_and_refuses_directories_and_other_volumes() {
        let mut srv = world();
        srv.vfs.seed("/data/f.txt", b"data", 1).unwrap();
        srv.vfs.seed("/other/g.txt", b"other", 1).unwrap();
        let file = open_inline(&mut srv, 7, "/data/f.txt").result0;
        let data = open_inline(&mut srv, 7, "/data").result0;
        let other = open_inline(&mut srv, 7, "/other").result0;
        let link = |srv: &mut FsServer<FakeKernel>, src: u64, dir: u64, name: &str| {
            let mut text = name.as_bytes().to_vec();
            text.push(0);
            let frame = srv.kernel.frame(&text);
            call(srv, 7, [fs::FS_OP_LINK, 6, src, dir], [frame, VOID_CAP, VOID_CAP, VOID_CAP]).status
        };
        assert_eq!(link(&mut srv, file, other, "f2.txt"), fs::FS_OK);
        assert_eq!(read_all(&mut srv, "/other/f2.txt"), b"data");
        assert_eq!(link(&mut srv, file, other, "f2.txt"), fs::FS_E_EXISTS);
        assert_eq!(link(&mut srv, data, other, "d"), fs::FS_E_NOT_FILE);
        assert_eq!(link(&mut srv, file, other, "bad/name"), fs::FS_E_BAD_PATH);
        // The first name goes; the file lives on under the second.
        let removed = open_inline(&mut srv, 7, "/data/f.txt").result0;
        assert_eq!(call(&mut srv, 7, [FS_OP_REMOVE, 7, removed, 0], [VOID_CAP; 4]).status, fs::FS_OK);
        assert_eq!(read_all(&mut srv, "/other/f2.txt"), b"data");
    }

    /// v9 (2026-12-12): the cross-volume link refusal has its own word
    /// (POSIX EXDEV), distinct from a backing that never spoke links.
    #[test]
    fn link_across_volumes_refuses_xdev() {
        let mut backends: alloc::vec::Vec<Box<dyn FsBackend>> = alloc::vec::Vec::new();
        backends.push(Box::new(RamFs::new()));
        let mut vfs = Vfs::new(backends);
        vfs.mount_media("other", Box::new(RamFs::new()));
        vfs.seed("/data/f.txt", b"data", 1).unwrap();
        vfs.register_session(7, "alice", crate::server::R_ALL);
        let mut srv = FsServer::new(vfs, FakeKernel::new(), Policy::DEMO);
        let file = open_inline(&mut srv, 7, "/data/f.txt").result0;
        let other = open_inline(&mut srv, 7, "/other").result0;
        let mut text = b"f2.txt".to_vec();
        text.push(0);
        let frame = srv.kernel.frame(&text);
        assert_eq!(
            call(&mut srv, 7, [fs::FS_OP_LINK, 6, file, other], [frame, VOID_CAP, VOID_CAP, VOID_CAP]).status,
            fs::FS_E_XDEV
        );
    }

    #[test]
    fn mount_binds_in_the_sessions_own_namespace_only() {
        let mut srv = world();
        srv.vfs.register_session(8, "bob", crate::server::R_ALL);
        srv.vfs.seed("/data/f.txt", b"data", 1).unwrap();
        srv.vfs.seed("/other/g.txt", b"other", 1).unwrap();
        let mount = |srv: &mut FsServer<FakeKernel>, op: u64, handle: u64, path: &str| {
            let mut text = path.as_bytes().to_vec();
            text.push(0);
            let frame = srv.kernel.frame(&text);
            call(srv, 7, [op, 5, handle, 0], [frame, VOID_CAP, VOID_CAP, VOID_CAP]).status
        };
        let data = open_inline(&mut srv, 7, "/data").result0;
        assert_eq!(mount(&mut srv, fs::FS_OP_MOUNT, data, "/"), fs::FS_E_PERM);
        assert_eq!(mount(&mut srv, fs::FS_OP_MOUNT, data, crate::mounts::PATH), fs::FS_E_PERM);
        assert_eq!(mount(&mut srv, fs::FS_OP_MOUNT, data, "/missing"), FS_E_NOT_FOUND);
        assert_eq!(mount(&mut srv, fs::FS_OP_UMOUNT, 0, "/other"), FS_E_NOT_FOUND, "not its own binding");
        assert_eq!(mount(&mut srv, fs::FS_OP_MOUNT, data, "/other"), fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/other/f.txt").status, fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/other/g.txt").status, FS_E_NOT_FOUND);
        // Another session still sees the global tree.
        assert_eq!(open_inline(&mut srv, 8, "/other/g.txt").status, fs::FS_OK);
        assert_eq!(mount(&mut srv, fs::FS_OP_UMOUNT, 0, "/other"), fs::FS_E_BUSY, "a handle is open through it");
        let held = open_inline(&mut srv, 7, "/other/f.txt").result0;
        let _ = held;
        // Close every handle through the binding, then it goes.
        for handle in 1..64 {
            let _ = srv.vfs.close(7, handle);
        }
        assert_eq!(mount(&mut srv, fs::FS_OP_UMOUNT, 0, "/other"), fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/other/g.txt").status, fs::FS_OK);
    }

    /// S4: mounting over an existing volume point keeps what it
    /// covered — after UMOUNT the volume is reachable again, and a
    /// second session never saw the overlay at all.
    #[test]
    fn umount_restores_the_volume_point_it_covered() {
        use crate::disk::MemDisk;
        use hlfs::mkfs::{MkfsOpts, mkfs};

        let mut srv = world();
        srv.vfs.register_session(8, "bob", crate::server::R_ALL);
        srv.set_media_connector(|_, _| {
            let shared = crate::disk::shared(MemDisk::new(2048 * 8, 512));
            let mut disk = crate::disk::Slice::whole(shared.clone(), false);
            mkfs(&mut disk, &MkfsOpts {
                vol_blocks: 2048,
                journal_len_blocks: 0,
                ag_size_blocks: 0,
                cluster_cap: 0,
                uuid: [1; 16],
                time_ns: 0,
                embed: alloc::vec![(String::from("note"), b"before".to_vec())],
            })
            .unwrap();
            drop(disk);
            let disk = alloc::sync::Arc::try_unwrap(shared).ok().unwrap().into_inner();
            Ok(media::Device { disk, read_only: false })
        });
        let flash = srv.kernel.frame(b"flash\0");
        let arrive = call(&mut srv, fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 31, 4, fs::FS_MEDIA_WHOLE], [42, flash, VOID_CAP, VOID_CAP]);
        assert_eq!((arrive.status, arrive.result1), (fs::FS_OK, fs::FS_OK));

        let mount = |srv: &mut FsServer<FakeKernel>, op: u64, handle: u64, path: &str| {
            let mut text = path.as_bytes().to_vec();
            text.push(0);
            let frame = srv.kernel.frame(&text);
            call(srv, 7, [op, 5, handle, 0], [frame, VOID_CAP, VOID_CAP, VOID_CAP]).status
        };

        // The volume is reachable; /data is the overlay's tree.
        assert_eq!(open_inline(&mut srv, 7, "/flash/note").status, fs::FS_OK);
        srv.vfs.seed("/data/f.txt", b"data", 1).unwrap();
        let data = open_inline(&mut srv, 7, "/data").result0;
        assert_eq!(mount(&mut srv, fs::FS_OP_MOUNT, data, "/flash"), fs::FS_OK);

        // The session sees the overlay; the volume's own file is gone
        // from its view — while the second session keeps the volume.
        assert_eq!(open_inline(&mut srv, 7, "/flash/f.txt").status, fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/flash/note").status, FS_E_NOT_FOUND);
        assert_eq!(open_inline(&mut srv, 8, "/flash/note").status, fs::FS_OK);

        // Close every handle through the overlay, then it goes — and
        // the covered volume point comes back with it.
        for handle in 1..64 {
            let _ = srv.vfs.close(7, handle);
        }
        assert_eq!(mount(&mut srv, fs::FS_OP_UMOUNT, 0, "/flash"), fs::FS_OK);
        assert_eq!(open_inline(&mut srv, 7, "/flash/note").status, fs::FS_OK, "S4: the volume is back");
        assert_eq!(open_inline(&mut srv, 7, "/flash/f.txt").status, FS_E_NOT_FOUND, "the overlay is gone");
        // A second UMOUNT of the same point refuses: it is not the
        // session's binding anymore.
        assert_eq!(mount(&mut srv, fs::FS_OP_UMOUNT, 0, "/flash"), FS_E_NOT_FOUND);
    }

    // -------------------------------------------------------------------
    // The zero-copy planes (the module backing)
    // -------------------------------------------------------------------

    /// READ of a module-backed file is a frame-fill like any other
    /// (2026-12-09): the bytes land in the caller's ride frame, no
    /// sub-window is minted (READ clients copy anyway — see `op_read`).
    #[test]
    fn read_of_a_module_file_fills_the_ride_and_mints_nothing() {
        let (mut srv, frame) = module_world();
        let r = open_inline(&mut srv, 7, "/boot/image.bin");
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result1, 0x2800, "the open reports the module file's size");
        let file = r.result0;
        let module = srv.kernel.frame_bytes(frame).unwrap().to_vec();

        for (tag, offset, n) in [(2u64, 0u64, 4096u64), (3, 4096, 4096), (4, 0x2000, 0x800)] {
            let ride = srv.kernel.frame(b"");
            let r = call(
                &mut srv,
                7,
                [FS_OP_READ, tag, file, offset],
                [ride, VOID_CAP, VOID_CAP, VOID_CAP],
            );
            assert_eq!(r.status, fs::FS_OK);
            assert_eq!(r.result0, n, "n = min(PAGE, remaining)");
            assert_eq!(r.window_cap, VOID_CAP, "no window on READ");
            let (o, n) = (offset as usize, n as usize);
            assert_eq!(&srv.kernel.frame_bytes(ride).unwrap()[..n], &module[o..o + n]);
        }
        assert!(srv.kernel.mints.is_empty(), "nothing minted for a READ");
    }

    /// READ at an unaligned offset (and at/after EOF) takes the copy
    /// plane: the caller's frame is filled, the window cap is void —
    /// the byte-exact contract every client already knew.
    #[test]
    fn read_fills_the_frame_when_the_offset_is_unaligned() {
        let (mut srv, _frame) = module_world();
        let file = open_inline(&mut srv, 7, "/boot/image.bin").result0;

        // Unaligned: the ride is filled with the file's bytes (the
        // frame's coverage capped by the remaining tail).
        let ride = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 2, file, 0x2010],
            [ride, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 0x7F0, "the frame's coverage is the quantum");
        assert_eq!(r.window_cap, VOID_CAP, "no window — the fill was the answer");
        let bytes = srv.kernel.frame_bytes(ride).unwrap();
        assert_eq!(bytes[0], mod_byte(0x2010));
        assert_eq!(bytes[16], mod_byte(0x2020));
        assert_eq!(bytes[0x7EF], mod_byte(0x27FF));
        assert!(bytes[0x7F0..].iter().all(|&b| b == 0), "the ride's tail untouched");

        // At/after EOF: n = 0, the ride untouched.
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 3, file, 0x2800],
            [ride, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 0);
        assert_eq!(r.window_cap, VOID_CAP);
    }

    /// `READ_WINDOW` over a module-backed file at a page-aligned
    /// offset mints the file's own pages — `[align(offset),
    /// page_round(EOF))`, the result word the valid byte count, zero
    /// copies by construction. Unaligned offsets materialize; EOF
    /// answers the empty window.
    #[test]
    fn read_window_mints_the_modules_own_pages() {
        let (mut srv, frame) = module_world();
        let file = open_inline(&mut srv, 7, "/boot/image.bin").result0;

        // The whole file from 0: the window is the module's pages
        // [0, 0x3000), the valid word the file's whole length.
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 2, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 0x2800, "window_len = the valid bytes");
        assert_eq!(*srv.kernel.mints.get(&r.window_cap).unwrap(), (frame, 0, 0x3000));
        // Nothing was drawn: the module's pages were already the file.
        assert!(
            !srv
                .kernel
                .calls
                .iter()
                .any(|c| matches!(c, crate::transport::fake::Call::FrameAlloc { .. })),
            "a minted window draws nothing"
        );

        // From 0x2000: [0x2000, 0x3000), valid 0x800.
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 3, file, 0x2000], [VOID_CAP; 4]);
        assert_eq!(r.result0, 0x800);
        assert_eq!(*srv.kernel.mints.get(&r.window_cap).unwrap(), (frame, 0x2000, 0x1000));

        // An unaligned offset materializes the byte-exact shape: a
        // drawn frame, the file's tail at its head, a mint over it.
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 4, file, 0x2010], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 0x7F0);
        let (src, off, len) = *srv.kernel.mints.get(&r.window_cap).unwrap();
        assert_ne!(src, frame, "a drawn frame, not the module");
        assert_eq!(off, 0);
        assert_eq!(len, 4096);
        let bytes = srv.kernel.frame_bytes(src).unwrap();
        assert_eq!(bytes[0], mod_byte(0x2010));
        assert_eq!(bytes[0x7EF], mod_byte(0x27FF));
        assert!(bytes[0x7F0..].iter().all(|&b| b == 0), "the zero-padded tail");

        // At/after EOF: the empty window.
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 5, file, 0x2800], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 0);
        assert_eq!(r.window_cap, VOID_CAP);
    }

    /// The read plane is a read (plan #7 + the window plane): a
    /// session without `R_READ` cannot even OPEN — but its
    /// registration-minted attach handle (the 9P Tattach shape, the
    /// handoff's decided knot) still names the root for CREATE, and a
    /// handle it legitimately holds (CREATE's born-open one,
    /// `R_CREATE` only) still refuses READ and READ_WINDOW before any
    /// kernel effect.
    #[test]
    fn the_window_plane_is_a_read() {
        let mut srv = world();
        srv.vfs.register_session(8, "bob", crate::server::R_CREATE);

        // OPEN without R_READ: the gate answers before any walk
        // (plan #7 — existence and size are not free metadata).
        let r = open_inline(&mut srv, 8, "/boot/note.txt");
        assert_eq!(r.status, fs::FS_E_PERM);

        // The attach handle: registration minted the root into bob's
        // own table — no OPEN, no read right spent. CREATE's parent
        // comes from the session's birthright, not the gated walk.
        let root = crate::server::ROOT_HANDLE;
        let name_frame = srv.kernel.frame(b"w.txt\0");
        let r = call(
            &mut srv,
            8,
            [fs::FS_OP_CREATE, 5, root, fs::FS_KIND_FILE as u64],
            [name_frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        let file = r.result0;

        let ride = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            8,
            [FS_OP_READ, 2, file, 0],
            [ride, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_E_PERM);
        let r = call(&mut srv, 8, [FS_OP_READ_WINDOW, 3, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_E_PERM);
        assert!(
            !srv.kernel.calls.iter().any(|c| matches!(c, crate::transport::fake::Call::MintRoSubwindow { .. })),
            "no mint happened for a refused read"
        );
    }

    /// The window page budget (plan #15): materialized pages are spent
    /// for the server's life — the named budget answers BUSY at the
    /// limit, and the read plane is unaffected (the budget is the
    /// window's, not the file's). The read plane pages by offset (the
    /// handoff's decided knot: the v1 frame contract stays — one page
    /// per CALL; multi-page streaming in one CALL is the ABI v4
    /// batch's #11, not this plane's).
    #[test]
    fn the_window_budget_answers_busy_at_the_limit() {
        let mut srv = world();
        srv.vfs.seed("/big", &[7u8; 5000], 1).unwrap();
        srv.set_window_budget(4);
        let file = open_inline(&mut srv, 7, "/big").result0;

        // The clients keep their windows (held or mapped): not idle.
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 3, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        let held = srv.kernel.mints[&r.window_cap].0;
        srv.kernel.busy.insert(held);
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 4, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK, "a 4-page budget fits two 2-page windows");
        let held = srv.kernel.mints[&r.window_cap].0;
        srv.kernel.busy.insert(held);
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 5, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_E_BUSY, "the third hears the server's own word");

        // The read plane sails through the limit (a copy, not a
        // window) — paged by offset, the frame's coverage the ask:
        // 5000 bytes are two CALLs through a one-page frame.
        let dframe = srv.kernel.frame(b"");
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 6, file, 0],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 4096, "the head page — the frame's whole coverage");
        let r = call(
            &mut srv,
            7,
            [FS_OP_READ, 7, file, 4096],
            [dframe, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        assert_eq!(r.result0, 904, "the tail page — the file's last valid bytes");
    }


    /// The pool decides the window budget (2026-12-09): far past the
    /// old fixed 256 pages while the pool has room, BUSY only where the
    /// pool would fall under the reserve — after idle windows were
    /// released, never a held one.
    #[test]
    fn the_pool_sets_the_window_budget_and_idle_windows_make_room() {
        let mut srv = world();
        srv.vfs.seed("/a", &[1u8; 8192], 1).unwrap();
        let file = open_inline(&mut srv, 7, "/a").result0;
        // Room for 300 two-page windows above the reserve.
        srv.kernel.pool_left = Some(WINDOW_POOL_RESERVE_PAGES + 600);
        let mut held = Vec::new();
        for tag in 0..300u64 {
            let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 10 + tag, file, 0], [VOID_CAP; 4]);
            assert_eq!(r.status, fs::FS_OK, "window {tag}: the pool has room");
            let frame = srv.kernel.mints[&r.window_cap].0;
            srv.kernel.busy.insert(frame);
            held.push(frame);
        }
        assert_eq!(srv.kernel.pool_left, Some(WINDOW_POOL_RESERVE_PAGES));
        // At the reserve, every window held: BUSY, nothing released.
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 999, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_E_BUSY);
        assert!(held.iter().all(|f| srv.kernel.frame_bytes(*f).is_some()), "no held window released");
        // One client lets go: its window is released and the next fits.
        srv.kernel.busy.remove(&held[7]);
        let r = call(&mut srv, 7, [FS_OP_READ_WINDOW, 1000, file, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        assert!(srv.kernel.frame_bytes(held[7]).is_none(), "the idle window went");
        assert!(held.iter().enumerate().all(|(i, f)| i == 7 || srv.kernel.frame_bytes(*f).is_some()));
    }

    /// A cached image snapshot nobody holds any more is released when
    /// the pool needs the room, and the next IMAGE_WINDOW re-reads it.
    #[test]
    fn an_idle_cached_snapshot_is_released_and_rebuilt_on_demand() {
        let mut srv = world();
        srv.vfs.seed("/lib.so", &[3u8; 4096], 1).unwrap();
        srv.vfs.seed("/other.so", &[4u8; 4096], 1).unwrap();
        let lib = open_inline(&mut srv, 7, "/lib.so").result0;
        let other = open_inline(&mut srv, 7, "/other.so").result0;
        srv.kernel.pool_left = Some(WINDOW_POOL_RESERVE_PAGES + 1);
        let r = call(&mut srv, 7, [fs::FS_OP_IMAGE_WINDOW, 1, lib, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        let first = srv.kernel.mints[&r.window_cap].0;
        // The cache hit while held: the same frame.
        srv.kernel.busy.insert(first);
        let r = call(&mut srv, 7, [fs::FS_OP_IMAGE_WINDOW, 2, lib, 0], [VOID_CAP; 4]);
        assert_eq!(srv.kernel.mints[&r.window_cap].0, first);
        // Another file at the reserve: BUSY while the snapshot is held…
        let r = call(&mut srv, 7, [fs::FS_OP_IMAGE_WINDOW, 3, other, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_E_BUSY);
        // …served once every process let the snapshot go.
        srv.kernel.busy.remove(&first);
        let r = call(&mut srv, 7, [fs::FS_OP_IMAGE_WINDOW, 4, other, 0], [VOID_CAP; 4]);
        assert_eq!(r.status, fs::FS_OK);
        assert!(srv.kernel.frame_bytes(first).is_none());
    }

    /// The timer connect clocks the mutations (план #6): a WRITE/CREATE
    /// through the loop stamps the timer's TIME_NOW (monotone ms since
    /// boot), not the invocation counter; absent connect — the old
    /// synthetic tick.
    #[test]
    fn the_timer_connect_clocks_the_mutations() {
        let mut srv = world();
        srv.kernel.now_ns = 5_000_000_000; // 5 s since boot → 5000 ms
        srv.set_timer(Some(0x777));

        let root = open_inline(&mut srv, 7, "/").result0;
        let name_frame = srv.kernel.frame(b"w.txt\0");
        let r = call(
            &mut srv,
            7,
            [FS_OP_CREATE, 5, root, FS_KIND_FILE as u64],
            [name_frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        let file = r.result0;
        let st = srv.vfs.stat(7, file).unwrap();
        assert_eq!(st.stat.mtime_ms, 5000, "the mutation's clock is the timer's");

        // The dialogue was TIME_NOW on the connect's cap.
        assert!(srv.kernel.calls.iter().any(|c| matches!(
            c,
            crate::transport::fake::Call::TimerCall { ep: 0x777, .. }
        )));

        // Absent connect: the synthetic tick (one per invocation —
        // the tick was never consumed while the timer answered, so
        // this CREATE is the tick's first).
        srv.set_timer(None);
        let name_frame = srv.kernel.frame(b"v.txt\0");
        let r = call(
            &mut srv,
            7,
            [FS_OP_CREATE, 6, root, FS_KIND_FILE as u64],
            [name_frame, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        assert_eq!(r.status, fs::FS_OK);
        let st = srv.vfs.stat(7, r.result0).unwrap();
        assert_eq!(st.stat.mtime_ms, 1, "the synthetic tick counts invocations");
    }

    /// The v4 attribute plane through the wire: GETATTR's row into the
    /// reply frame, SETATTR's record out of the request frame, the
    /// xattr row riding the frame both ways — the whole plane's first
    /// end-to-end proof (the ABI's own codec tests pin the records;
    /// this one pins the plumbing).
    #[test]
   fn the_attribute_plane_serves_through_frames() {
    let mut srv = world();
    let brand = 7;
    let (root, _, _) = srv.vfs.open(brand, "/").unwrap();
    let name_frame = srv.kernel.frame(b"a.txt\0");
    let r = call(
        &mut srv,
        brand,
        [FS_OP_CREATE, 5, root, FS_KIND_FILE as u64],
        [name_frame, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    let file = r.result0;

    // GETATTR: the born row (file 0666 + S_IFREG) rides the frame.
    let rframe = srv.kernel.frame(&[0u8; 4096]);
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_GETATTR, 6, file, 0],
        [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    assert_eq!(r.result0, fs::FS_ATTR_ROW_FIXED as u64);
    assert_eq!(r.result1, srv.vfs.handle_backend(brand, file).unwrap() as u64 + 1);
    let (row, _) = fs::AttrRow::decode(srv.kernel.frame_bytes(rframe).unwrap()).unwrap();
    assert_eq!(row.mode, 0x8000 | 0o777);
    assert_eq!(row.nlink, 1);

    // SETATTR: chmod 0600 through the request record (the frame
    // carries the 24 bytes; the fake pads to the page).
    let record = {
        let mut b = [0u8; 24];
        b[..8].copy_from_slice(&(0o600u64).to_le_bytes());
        b[8..16].copy_from_slice(&fs::FS_ATTR_UNSET.to_le_bytes());
        b[16..].copy_from_slice(&fs::FS_ATTR_UNSET.to_le_bytes());
        b
    };
    let sframe = srv.kernel.frame(&record);
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_SETATTR, 7, file, 0],
        [sframe, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    // SETATTR answers no row (the ABI's own word: the 24-byte AttrSet
    // rides the request frame) — the change reads back through a
    // fresh GETATTR.
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_GETATTR, 14, file, 0],
        [rframe, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    let (row, _) = fs::AttrRow::decode(srv.kernel.frame_bytes(rframe).unwrap()).unwrap();
    assert_eq!(row.mode, 0x8000 | 0o600);

    // XSET through the name-NUL-value frame; XLIST through the
    // reply; XGET round-trips; XREMOVE answers the missing word.
    let xframe = srv.kernel.frame(b"user.note\0v1");
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_XSET, 8, file, fs::xattr_offset(0, 2)],
        [xframe, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    let lframe = srv.kernel.frame(&[0u8; 4096]);
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_XLIST, 9, file, 0],
        [lframe, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    assert_eq!(r.result0, 10, "user.note NUL — ten bytes");
    assert_eq!(&srv.kernel.frame_bytes(lframe).unwrap()[..10], b"user.note\0");

    let gframe = srv.kernel.frame(&[0u8; 4096]);
    let nframe = srv.kernel.frame(b"user.note\0");
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_XGET, 10, file, 0],
        [nframe, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    assert_eq!(r.result0, 2);
    assert_eq!(&srv.kernel.frame_bytes(nframe).unwrap()[..2], b"v1");
    let _ = gframe;

    // The flags row and the missing word, one wire word each.
    let cframe = srv.kernel.frame(b"user.note\0v2");
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_XSET, 11, file, fs::xattr_offset(fs::FS_XATTR_CREATE, 2)],
        [cframe, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_E_EXISTS, "create-only on a present name");
    let absent_frame = srv.kernel.frame(b"absent\0");
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_XGET, 12, file, 0],
        [absent_frame, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_E_NOATTR, "the POSIX ENODATA word");

    // A malformed SETATTR record (kind bits in the mode word) is a
    // word-level refusal — no backing effect.
    let mut bad = [0u8; 24];
    bad[..8].copy_from_slice(&(0x8000u64 | 0o644).to_le_bytes());
    let bframe = srv.kernel.frame(&bad);
    let r = call(
        &mut srv,
        brand,
        [fs::FS_OP_SETATTR, 13, file, 0],
        [bframe, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_E_BAD_PATH);
}

// -- v5: the event plane (ЗВ-3) ---------------------------------------

/// Decodes every record off an EVENTS reply frame's packed bytes —
/// owned `(kind, name)` pairs (the record's name borrows the fake's
/// arena; the assertions want plain data).
fn decode_events(
    srv: &FsServer<FakeKernel>,
    frame: u64,
    bytes: u64,
) -> Vec<(u16, String)> {
    let raw = srv.kernel.frame_bytes(frame).unwrap();
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < bytes as usize {
        let (rec, len) = fs::EventRecord::decode(&raw[at..]).unwrap();
        out.push((rec.kind, String::from(rec.name)));
        at += len;
    }
    out
}

#[test]
fn watch_events_drain_pages_through_frames() {
    let mut srv = world();
    let watcher = 7;
    let hand = 8; // auto-registered by the DEMO policy, R_ALL

    // The watcher subscribes the root (every kind), the cursor born 0.
    let root = open_inline(&mut srv, watcher, "//").result0;
    let w = call(
        &mut srv,
        watcher,
        [FS_OP_WATCH, 41, root, fs::FS_EVT_MASK_ALL],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(w.status, fs::FS_OK);
    assert_eq!(w.result1, 0, "the subscription's birth cursor");
    let watch = w.result0;

    // Another brand mutates through the wire: a born file, a write,
    // a truncate, a move, an unlink (the frames ride the caps[0] seam).
    let hroot = open_inline(&mut srv, hand, "//").result0;
    let name = srv.kernel.frame(b"log.txt\0");
    let born = call(
        &mut srv,
        hand,
        [FS_OP_CREATE, 51, hroot, fs::FS_KIND_FILE as u64],
        [name, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(born.status, fs::FS_OK);
    let file = born.result0;
    let payload = srv.kernel.frame(b"payload...");
    let written = call(
        &mut srv,
        hand,
        [FS_OP_WRITE, 52, file, 0],
        [payload, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(written.status, fs::FS_OK);
    let r = call(
        &mut srv,
        hand,
        [FS_OP_TRUNCATE, 53, file, 4],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    let moved = srv.kernel.frame(b"log.txt\0new.txt\0");
    let r = call(
        &mut srv,
        hand,
        [FS_OP_RENAME, 54, hroot, hroot],
        [moved, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    let r = call(
        &mut srv,
        hand,
        [FS_OP_CLOSE, 55, file, 0],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    // REMOVE rides a handle: walk to the renamed name first.
    let (hnew, _) = srv.vfs.walk(hand, hroot, "new.txt").unwrap();
    let r = call(
        &mut srv,
        hand,
        [FS_OP_REMOVE, 56, hnew, 0],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);

    // The drain: CREATE/RENAME/REMOVE (the root's structural row — the
    // write/truncate are the FILE node's own events, a file watch's
    // row, never the directory's).
    let out = srv.kernel.frame(b"");
    let page = call(
        &mut srv,
        watcher,
        [FS_OP_EVENTS, 61, watch, 0],
        [out, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(page.status, fs::FS_OK);
    // 12-byte heads: CREATE "log.txt" (7), RENAME "log.txt\0new.txt"
    // (15), REMOVE "new.txt" (7).
    assert_eq!(page.result0 as usize, 19 + 27 + 19);
    assert_eq!(
        decode_events(&srv, out, page.result0),
        alloc::vec![
            (fs::FS_EVT_CREATE, String::from("log.txt")),
            (fs::FS_EVT_RENAME, String::from("log.txt\0new.txt")),
            (fs::FS_EVT_REMOVE, String::from("new.txt")),
        ]
    );
    // The next cursor is the last packed record's seq; caught up.
    assert_eq!(page.result1, 3);
    let again = call(
        &mut srv,
        watcher,
        [FS_OP_EVENTS, 62, watch, page.result1],
        [out, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(again.status, fs::FS_OK);
    assert_eq!(again.result0, 0, "caught up: an empty page");
    assert_eq!(again.result1, page.result1, "the cursor echoes");

    // A file watch: the node's own row (WRITE/ATTR, nameless records)
    // rides the same frames.
    let f7 = srv.kernel.frame(b"mine.txt\0");
    let born = call(
        &mut srv,
        watcher,
        [FS_OP_CREATE, 71, root, fs::FS_KIND_FILE as u64],
        [f7, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(born.status, fs::FS_OK);
    let mine = born.result0;
    let (fw, _) = srv.vfs.watch(watcher, mine, fs::FS_EVT_MASK_ALL).unwrap();
    let payload = srv.kernel.frame(b"bytes");
    let r = call(
        &mut srv,
        watcher,
        [FS_OP_WRITE, 72, mine, 0],
        [payload, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    let value = srv.kernel.frame(b"k\0v");
    let r = call(
        &mut srv,
        watcher,
        [fs::FS_OP_XSET, 73, mine, fs::xattr_offset(0, 1)],
        [value, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    let out2 = srv.kernel.frame(b"");
    let page = call(
        &mut srv,
        watcher,
        [FS_OP_EVENTS, 74, fw, 0],
        [out2, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(page.status, fs::FS_OK);
    assert_eq!(
        decode_events(&srv, out2, page.result0),
        alloc::vec![(fs::FS_EVT_WRITE, String::from("")), (fs::FS_EVT_ATTR, String::from(""))]
    );

    // CLOSE retires the subscription (the fid's own CLOSE untouched —
    // one counter, one space).
    let r = call(
        &mut srv,
        watcher,
        [FS_OP_CLOSE, 75, fw, 0],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    let gone = call(
        &mut srv,
        watcher,
        [FS_OP_EVENTS, 76, fw, 0],
        [out2, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(gone.status, FS_E_BAD_HANDLE);
}

#[test]
fn watch_refuses_its_word_shapes() {
    let mut srv = world();
    let brand = 7;
    let root = open_inline(&mut srv, brand, "//").result0;

    // An unknown mask bit refuses at the word level (the walk plane's
    // fail-closed rule) — nothing was subscribed.
    let r = call(
        &mut srv,
        brand,
        [FS_OP_WATCH, 81, root, fs::FS_EVT_MASK_ALL | (1 << 6)],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, FS_E_BAD_PATH);

    // EVENTS without its reply frame refuses too (the frame IS the
    // plane's destination).
    let (w, _) = srv.vfs.watch(brand, root, fs::FS_EVT_MASK_ALL).unwrap();
    let r = call(
        &mut srv,
        brand,
        [FS_OP_EVENTS, 82, w, 0],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, FS_E_BOUNDS);

    // A stranger's watch handle never resolves in another brand's
    // table (the session's own isolation).
    let r = call(
        &mut srv,
        8,
        [FS_OP_EVENTS, 83, w, 0],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, FS_E_BOUNDS, "validate runs first: no frame");
    let out = srv.kernel.frame(b"");
    let r = call(
        &mut srv,
        8,
        [FS_OP_EVENTS, 84, w, 0],
        [out, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, FS_E_BAD_HANDLE);
}

#[test]
fn a_watched_nodes_death_reaches_the_queue() {
    let mut srv = world();
    let brand = 7;
    let root = open_inline(&mut srv, brand, "//").result0;
    let name = srv.kernel.frame(b"shortlived\0");
    let born = call(
        &mut srv,
        brand,
        [FS_OP_CREATE, 91, root, fs::FS_KIND_FILE as u64],
        [name, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(born.status, fs::FS_OK);
    let f = born.result0;

    // A WRITE-only mask still earns the death word: GONE rides every
    // mask (a dead watch must not look alive).
    let (fw, _) = srv.vfs.watch(brand, f, fs::FS_EVT_MASK_WRITE).unwrap();
    let r = call(
        &mut srv,
        brand,
        [FS_OP_REMOVE, 92, f, 0],
        [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(r.status, fs::FS_OK);
    let out = srv.kernel.frame(b"");
    let page = call(
        &mut srv,
        brand,
        [FS_OP_EVENTS, 93, fw, 0],
        [out, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!(page.status, fs::FS_OK);
    assert_eq!(page.result0 as usize, 12);
    let recs = decode_events(&srv, out, page.result0);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0], (fs::FS_EVT_GONE, String::from("")));
    // Inert after GONE: empty pages, never a resurrection.
    let page = call(
        &mut srv,
        brand,
        [FS_OP_EVENTS, 94, fw, page.result1],
        [out, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert_eq!((page.status, page.result0), (fs::FS_OK, 0));
}
}
