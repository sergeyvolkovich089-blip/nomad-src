//! The generic server loop: one park point, every server's entry.
//!
//! # Why generic
//!
//! The old tree hand-rolled the same loop eight times (fs, disk,
//! serial, timer, auth, perm, link, net): park on the endpoint, unpack
//! the invocation, dispatch, reply through the resume cap, with each
//! copy drifting slightly (the phantom-exit bug the disk shim's docs
//! remember came from exactly this drift). The port folds the loop
//! into one place — the transport state machine every server shares —
//! and leaves each server only its [`Handler`]: the vocabulary of
//! "a request arrived / a notification arrived / a line fired".
//!
//! # The loop
//!
//! ```text
//! IPC_RECV(doorbell)                    the one park point
//!   ├─ CONNECT      (service sender) mint the connection's own sender
//!   │               (CONN_BADGE | id), ACCEPT it on the reply lane
//!   ├─ CONNECT_REPLY (connection sender) map the ring: the connection
//!   │               is live, keyed by its own badge
//!   ├─ REQ          collect the cap train, consume the ring slot,
//!   │               Handler::request(identity), reply in-out + DONE
//!   ├─ NOTIFY       the same, fire-and-forget → Handler::notify
//!   ├─ IRQ          Handler::irq (the demux worker's forwarding)
//!   └─ BYE          tear the connection down
//! ```
//!
//! **Connections, not identities, own rings.** The handler's `badge`
//! is the identity (the service sender's badge the CONNECT arrived
//! under); every connection of it — a process's second ring, a child
//! the sender was lent to, a loader reading on the client's behalf —
//! gets a sender of its own, so none replaces another's ring.
//! `disconnected(identity)` fires when the identity's last connection
//! goes. A dead client never says BYE: every [`SWEEP_EVERY`] accepts
//! (and whenever the table is full) the loop PROBEs the live reply
//! lanes and tears down the closed ones. The mint authority is the
//! tranche's `ROLE_DOOR_MINT` (or the server's own channel); without
//! it the identity's badge keys the table (one connection each).
//!
//! The handler sees the **old ABI's shapes** (`data[4]`, `caps[4]`,
//! `r0`), so every dispatcher below the seam survives the port
//! untouched. The caps arrive as the server's own cap-table handles
//! (the train moved them); the reply's caps are conveyed back the same
//! way.
//!
//! # The IRQ plane, honestly
//!
//! Nomad binds IRQ lines to **sleep handles**, not channels — a
//! server that both serves requests and waits IRQs needs a second
//! thread (the demux worker: `SLEEP_WAIT` → `IRQ` doorbell word to
//! self). The loop understands the worker's words; v1 composition
//! roots do not spawn the worker yet (PORT.md's gap table carries the
//! pipeline sketch: a second TCB via the server's own AS cap). Until
//! then drivers poll on request boundaries — the GIO stream
//! discipline already allows it.

use crate::abi::CapKind;
use crate::cap::{CapHandle, Rights};
use crate::ipc;
use crate::session::{ServerSession, SessionTable};
use crate::SysResult;
use crate::wire::{self, RingConsume, RingHeader, SlotFrame};

/// The kernel's "the channel is full" code (`IPC_TRY_SEND`): the
/// receiver lives.
const IPC_WOULD_BLOCK: u32 = 812;
use crate::window::{RealWindowSys, WindowError, WindowManager};

/// The reply a handler owes its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The synchronous answer: `r0` (the status word), the four data
    /// words (`r2..r5` in the old wire), and up to four caps to convey
    /// back (`VOID_CAP` marks empty slots — the old wire's rule that
    /// cap id 0 is a real id, never "no cap").
    Sync {
        r0: u64,
        data: [u64; 4],
        caps: [u64; 4],
    },
    /// Success with one reference transferred to the caller.
    MoveCap { data: [u64; 4], cap: u64 },
    /// The synchronous answer whose caps were minted **for this reply**:
    /// every reference is moved to the caller (the server keeps
    /// nothing — no leaked handle, and no MINT right needed on the
    /// minted cap, which a copy would demand). Owned caps cannot move
    /// (the kernel keeps ownership in its creator's table): they are
    /// copied as full-rights references, the same as in [`Reply::Sync`].
    Transfer {
        r0: u64,
        data: [u64; 4],
        caps: [u64; 4],
    },
    /// No reply (the request was a NOTIFY, or the handler already
    /// answered asynchronously by its own means).
    None,
    /// The answer comes later (2026-12-08): the handler kept the
    /// request's [`ReplyToken`] (from [`Handler::request_token`]) and
    /// hands the reply back through [`Handler::take_completed`]. The
    /// client stays parked; the loop serves everyone else meanwhile.
    Deferred,
}

/// Where a deferred reply goes: the connection, the request's ring slot
/// and its frame (the reply overwrites the slot in place).
#[derive(Clone, Copy)]
pub struct ReplyToken {
    conn: u64,
    counter: u64,
    seq: u64,
    regs: crate::wire::MsgRegs,
}

impl ReplyToken {
    /// The connection the reply goes to (tests, diagnostics).
    pub fn conn(&self) -> u64 {
        self.conn
    }

    /// A token for host tests of handlers (no ring behind it).
    pub fn for_test(conn: u64, counter: u64) -> Self {
        Self { conn, counter, seq: 0, regs: crate::wire::MsgRegs::ZEROED }
    }
}

impl Reply {
    /// The plain success reply: `r0 = 0`, data, no caps.
    pub const fn ok(data: [u64; 4]) -> Self {
        Reply::Sync {
            r0: 0,
            data,
            caps: [wire::VOID_CAP; 4],
        }
    }

    /// The plain error reply: `r0 = status`, no payload.
    pub const fn err(status: u64) -> Self {
        Reply::Sync {
            r0: status,
            data: [0; 4],
            caps: [wire::VOID_CAP; 4],
        }
    }
}

/// What the server does with the world: the old dispatchers,
/// unchanged in shape.
pub trait Handler {
    /// A request arrived (`badge` = the caller's identity, the old
    /// brand). The caps are the server's own handles (moved by the
    /// train); `VOID_CAP` marks empty slots.
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply;
    /// The request with its reply token: a handler that answers later
    /// keeps `token` and returns [`Reply::Deferred`]. The default
    /// answers synchronously through [`Self::request`].
    fn request_token(&mut self, token: ReplyToken, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        let _ = token;
        self.request(badge, data, caps)
    }
    /// A finished deferred reply, if any — the loop asks after every
    /// doorbell word (a worker's completion rides an `IRQ` word to
    /// self, so the loop wakes for it).
    fn take_completed(&mut self) -> Option<(ReplyToken, Reply)> {
        None
    }
    /// A deferred reply whose client went away before it was ready:
    /// its caps are the handler's to drop.
    fn undelivered(&mut self, reply: Reply) {
        let _ = reply;
    }
    /// A fire-and-forget notification arrived.
    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        let _ = (badge, data, caps);
    }
    /// An IRQ line fired (the demux worker's word; `line` is the
    /// binding's badge).
    fn irq(&mut self, line: u64) {
        let _ = line;
    }
    /// A session completed (the client's ring is mapped and the reply
    /// lane is live). Composition roots wire per-session state here.
    fn connected(&mut self, badge: u64) {
        let _ = badge;
    }
    /// A session went away (BYE or channel death).
    fn disconnected(&mut self, badge: u64) {
        let _ = badge;
    }
    /// One connection went away, even if its principal has other sessions.
    fn connection_closed(&mut self, conn: u64, principal: u64) {
        let _ = (conn, principal);
    }
    /// Opt in to checking this principal's reply lanes before a new CONNECT.
    fn sweep_on_connect(&self, principal: u64) -> bool {
        let _ = principal;
        false
    }
}

/// Why the loop refused (the run's answer — the supervisor's cue).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopError {
    /// A kernel call refused (the code rides along).
    Kernel(u32),
    /// The window budget ran out (too many live rings/frames).
    Window(WindowError),
    /// Protocol damage (a stray TRAIN, a bad ring).
    Protocol,
    /// The doorbell died (every sender went away).
    Closed,
}

impl From<u32> for LoopError {
    fn from(c: u32) -> Self {
        LoopError::Kernel(c)
    }
}

impl From<WindowError> for LoopError {
    fn from(e: WindowError) -> Self {
        LoopError::Window(e)
    }
}

/// An accepted connection waiting for its ring (CONNECT done, ACCEPT
/// sent, CONNECT_REPLY not yet arrived).
#[derive(Clone, Copy)]
struct PendingConnect {
    /// The connection's badge (the minted sender's, or the identity's
    /// own without door-mint authority).
    conn: u64,
    /// The identity the connection speaks for.
    principal: u64,
    reply_sender: CapHandle,
}

/// Pending connections held at once.
const PENDING: usize = 32;

/// Doorbell words held while one client's cap train is collected.
const STASH: usize = 64;

/// One received doorbell message: (word, badge, cap buffer).
type Word = (u64, u64, [usize; 5]);

/// Words of other clients that arrived in the middle of a cap train
/// (2026-12-09). The kernel keeps one sender's messages in order, but a
/// doorbell is shared: once a client's `REQ` wakes the server, the
/// client may be preempted before its `TRAIN` words follow, and another
/// client's word lands in between. Held in arrival order and served
/// before the next receive.
struct Stash {
    words: [Option<Word>; STASH],
    len: usize,
}

impl Stash {
    const fn new() -> Self {
        Self { words: [None; STASH], len: 0 }
    }

    /// `false`: full — the word is dropped (protocol damage).
    fn push(&mut self, w: Word) -> bool {
        if self.len == STASH {
            return false;
        }
        self.words[self.len] = Some(w);
        self.len += 1;
        true
    }

    /// The oldest held word of `badge` (or of anyone: `None`).
    fn take(&mut self, badge: Option<u64>) -> Option<Word> {
        let i = (0..self.len).find(|&i| badge.is_none_or(|b| self.words[i].is_some_and(|w| w.1 == b)))?;
        let w = self.words[i].take();
        self.words.copy_within(i + 1..self.len, i);
        self.len -= 1;
        self.words[self.len] = None;
        w
    }
}

/// Every this many accepted connections the loop probes the live ones
/// (a dead client never says BYE: its process just ends).
const SWEEP_EVERY: u32 = 16;

/// The door-mint grant the loader baked into this process's tranche
/// (init's `ROLE_DOOR_MINT` — unbadged authority over the process's
/// own service door), if any. Every loader maps the tranche at
/// `layout::TRANCHE_VA` for the task's lifetime.
#[cfg(target_os = "none")]
fn conveyed_door_mint() -> Option<(CapHandle, CapKind)> {
    // SAFETY: the loaders (init's, srv-exec's, srv-dev's) map the
    // tranche page read-only at TRANCHE_VA before the first
    // instruction, for the task's lifetime.
    let page = unsafe {
        core::slice::from_raw_parts(crate::loader::layout::TRANCHE_VA as *const u8, 4096)
    };
    let tranche = crate::tranche::Tranche::parse(page)?;
    let entry = tranche.first(crate::tranche::ROLE_DOOR_MINT)?;
    Some((CapHandle(entry.handle as usize), CapKind::Ref))
}

#[cfg(not(target_os = "none"))]
fn conveyed_door_mint() -> Option<(CapHandle, CapKind)> {
    None
}

/// The generic server loop over one doorbell channel.
pub struct ServerLoop {
    doorbell: CapHandle,
    /// The doorbell's cap-table kind: `Owned` for a channel the server
    /// itself created, `Ref` for a conveyed birthright (the kernel's
    /// no-fallback rule — the loop must present the kind it was given,
    /// or every recv refuses).
    doorbell_kind: CapKind,
    #[allow(dead_code)]
    self_sender: CapHandle,
    table: SessionTable,
    pending: [Option<PendingConnect>; PENDING],
    windows: WindowManager<RealWindowSys>,
    /// The authority to mint connection senders of our own door
    /// (`None`: one connection per identity, the service sender's
    /// badge keys the table).
    door_mint: Option<(CapHandle, CapKind)>,
    /// The next connection id (the low 62 bits of CONN_BADGE badges).
    next_conn: u64,
    /// Connections accepted since the last liveness sweep.
    accepted: u32,
    /// Other clients' words that arrived inside a cap train.
    stash: Stash,
}

impl ServerLoop {
    /// Binds the loop to its doorbell (the birthright receiver), the
    /// server's own AS cap (window mappings), and mints the self
    /// sender (notifications to self — the IRQ demux worker's lane).
    pub fn new(doorbell: CapHandle, as_cap: CapHandle) -> Result<Self, LoopError> {
        let self_sender = match crate::cap::cap_mint(
            doorbell,
            CapKind::Owned,
            Rights::WRITE.union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(c) => return Err(LoopError::Kernel(c)),
        };
        let (ring_lo, ring_hi) = match crate::random::u64() {
            Ok(w) => crate::loader::layout::aslr_ring_window(w),
            Err(_) => (crate::loader::layout::WINDOW_BASE, crate::loader::layout::WINDOW_CEILING),
        };
        Ok(Self {
            doorbell,
            doorbell_kind: CapKind::Owned,
            self_sender,
            table: SessionTable::new(as_cap),
            pending: [None; PENDING],
            windows: WindowManager::new(
                RealWindowSys { as_cap },
                ring_lo,
                ring_hi,
            ),
            // Our own channel: we mint its senders ourselves.
            door_mint: Some((doorbell, CapKind::Owned)),
            next_conn: 1,
            accepted: 0,
            stash: Stash::new(),
        })
    }

    /// The doorbell's self-sender (the demux worker's lane, when a
    /// composition root spawns one).
    pub fn self_sender(&self) -> CapHandle {
        self.self_sender
    }

    /// [`new`](Self::new) for the **conveyed** doorbell: the
    /// boot-tranche shape every spawned server holds.
    ///
    /// The loader mints the child's birthright with `CAP_MINT_INTO`,
    /// and the kernel's rule is that a mint lands a **reference** —
    /// ownership never crosses processes. The tranche's doorbell and
    /// self-AS handles are therefore `Ref`-kind handles, and
    /// [`ServerLoop::new`]'s self-sender mint (`cap_mint(doorbell,
    /// Owned, WRITE|TRANSFER, …)`) cannot run against them twice
    /// over: the owned table holds no such entry, and the
    /// READ-narrowed doorbell (`loader::rights_for_role`) carries
    /// neither WRITE nor TRANSFER to re-mint from.
    ///
    /// The honest v1: **no self-sender lane** (a void handle). The
    /// lane exists for the IRQ demux worker — a second context the
    /// v1 composition roots do not spawn (PORT.md's gap table owns
    /// both halves: the role's rights and the worker pipeline).
    pub fn bind_conveyed(doorbell: CapHandle, as_cap: CapHandle) -> Result<Self, LoopError> {
        let (ring_lo, ring_hi) = match crate::random::u64() {
            Ok(w) => crate::loader::layout::aslr_ring_window(w),
            Err(_) => (crate::loader::layout::WINDOW_BASE, crate::loader::layout::WINDOW_CEILING),
        };
        Ok(Self {
            doorbell,
            doorbell_kind: CapKind::Ref,
            // A void handle: never sent on (the worker is v2); reads
            // as "no lane", not as a real cap id.
            self_sender: CapHandle(0),
            table: SessionTable::new(as_cap),
            pending: [None; PENDING],
            windows: WindowManager::new(
                RealWindowSys { as_cap },
                ring_lo,
                ring_hi,
            ),
            door_mint: conveyed_door_mint(),
            next_conn: 1,
            accepted: 0,
            stash: Stash::new(),
        })
    }

    /// Names the door-mint authority explicitly (a composition that
    /// holds it under another role, or none: `None` keeps one
    /// connection per identity).
    pub fn set_door_mint(&mut self, mint: Option<(CapHandle, CapKind)>) {
        self.door_mint = mint;
    }

    /// The server's window manager (frame plumbing below the seams).
    pub fn windows(&mut self) -> &mut WindowManager<RealWindowSys> {
        &mut self.windows
    }

    /// The session table (per-badge lookups for the handlers that
    /// track their clients).
    pub fn table(&self) -> &SessionTable {
        &self.table
    }

    /// Runs until the doorbell dies. Every effect the handler causes
    /// rides the seams it already holds.
    pub fn run<H: Handler>(&mut self, handler: &mut H) -> LoopError {
        loop {
            let (word, badge, capbuf) = match self.stash.take(None) {
                Some(w) => w,
                None => {
                    let mut capbuf = [0usize; 5];
                    let (res, badge) = ipc::ipc_recv_buf(
                        self.doorbell,
                        self.doorbell_kind,
                        capbuf.as_mut_ptr() as usize,
                        capbuf.len(),
                    );
                    match res {
                        SysResult::Ok(v) => (v as u64, badge as u64, capbuf),
                        SysResult::Err(c) => return LoopError::Kernel(c),
                    }
                }
            };
            let dispatched = self.dispatch(handler, word, badge, capbuf);
            if let Err(e) = self.flush_deferred(handler) {
                return e;
            }
            match dispatched {
                Ok(()) => {}
                // One client's broken word (a train out of step, a
                // ring slot that is not there, an unknown kind) is that
                // client's damage, not the server's: drop the word and
                // keep serving everyone else. Only the kernel's own
                // refusals end the loop.
                Err(LoopError::Protocol) => {
                    crate::log::log(b"server: protocol word dropped");
                }
                Err(e) => return e,
            }
        }
    }

    /// One dispatched doorbell word (run()'s body, factored for the
    /// blocking run and the non-blocking [`Self::poll_once`]). A
    /// protocol-grade word the server cannot serve drops quietly
    /// (the `Ok(())` paths — run()'s old `continue`s); kernel-grade
    /// refusals surface as `Err`.
    fn dispatch<H: Handler>(
        &mut self,
        handler: &mut H,
        word: u64,
        badge: u64,
        capbuf: [usize; 5],
    ) -> Result<(), LoopError> {
        // The supervision plane first: a raw `TASK_DEATH_*` word
        // (bits 60..62) is not a doorbell kind (every legal kind
        // lives in bits 56..58) — it is the kernel's exit-watch
        // delivery (a `TASK_EXIT_BIND` armed with this doorbell).
        // Route it to the handler's notify branch under the arming's
        // own badge (perm's `PM_BRAND_DEATH`, dev's `DEV_BRAND_DEATH`)
        // — the death watches land, the loop never dies of them (the
        // old tree's phantom-word kill, closed).
        let death = word
            & (crate::abi::TASK_DEATH_EXIT
                | crate::abi::TASK_DEATH_KILL
                | crate::abi::TASK_DEATH_FAULT) as u64;
        if death != 0 {
            let payload = word & !death;
            handler.notify(badge, [payload, word, 0, 0], [wire::VOID_CAP; 4]);
            return Ok(());
        }
        let (kind, caps, _seq, aux) = wire::doorbell_split(word);
        match kind {
                wire::door::CONNECT => {
                    // The reply lane's sender rode the message.
                    if capbuf[0] < 1 {
                        return Err(LoopError::Protocol);
                    }
                    let reply_sender = CapHandle(capbuf[1]);
                    if wire::is_conn_badge(badge) {
                        // A connection's own sender never connects again.
                        let _ = crate::cap::cap_destroy(reply_sender);
                        return Err(LoopError::Protocol);
                    }
                    self.accept(handler, badge, reply_sender);
                }
                wire::door::CONNECT_REPLY => {
                    // The ring frame rode the message on the
                    // connection's own sender; aux = its page count.
                    if capbuf[0] < 1 {
                        return Err(LoopError::Protocol);
                    }
                    let frame = CapHandle(capbuf[1]);
                    let pages = (aux as u64).max(wire::RING_PAGES as u64);
                    let pending = self
                        .pending
                        .iter_mut()
                        .find(|p| p.is_some_and(|p| p.conn == badge))
                        .and_then(|p| p.take());
                    let Some(pending) = pending else {
                        let _ = crate::cap::cap_destroy(frame);
                        return Err(LoopError::Protocol);
                    };
                    // Map the ring (pinned: it lives with the session).
                    let m = match self.windows.map_pinned(frame, pages, Rights::READ.union(Rights::WRITE)) {
                        Ok(m) => m,
                        Err(e) => {
                            let _ = crate::cap::cap_destroy(frame);
                            let _ = crate::cap::cap_destroy(pending.reply_sender);
                            return Err(LoopError::from(e));
                        }
                    };
                    // Validate the frame contract (a lying client
                    // refuses, never serves).
                    // SAFETY: the window was just mapped over the
                    // conveyed frame.
                    if unsafe { RingHeader::validate(m.va as usize) }.is_err() {
                        let _ = self.windows.unmap(m.va);
                        let _ = crate::cap::cap_destroy(frame);
                        let _ = crate::cap::cap_destroy(pending.reply_sender);
                        return Ok(());
                    }
                    // Without door-mint authority the identity's
                    // badge keys the table: a reconnect replaces.
                    if let Some(old) = self.table.remove(badge) {
                        self.release_session(old);
                        handler.connection_closed(badge, old.principal);
                    }
                    let session = ServerSession {
                        ring_va: m.va as usize,
                        reply_sender: pending.reply_sender,
                        principal: pending.principal,
                    };
                    if !self.table.put(badge, session) {
                        self.release_session(session);
                        return Ok(());
                    }
                    handler.connected(pending.principal);
                }
                wire::door::REQ | wire::door::NOTIFY => {
                    let drop_caps = |buf: &[usize; 5]| {
                        let k = buf[0].min(4);
                        for idx in 0..k {
                            let c = buf[1 + idx];
                            if c != wire::VOID_CAP as usize && c != 0 {
                                let _ = crate::cap::cap_destroy(CapHandle(c));
                            }
                        }
                    };
                    let Some(session) = self.table.get(badge) else {
                        // A request from an unknown badge: protocol
                        // damage (the connect train was refused or
                        // torn). Drop it — never serve a ghost.
                        drop_caps(&capbuf);
                        return Ok(());
                    };
                    // Collect the cap train (the first cap rode the
                    // REQ word itself).
                    let mut got = [wire::VOID_CAP; 4];
                    let n = (capbuf[0] as usize).min(4);
                    for i in 0..n {
                        got[i] = capbuf[1 + i] as u64;
                    }
                    let drop_got = |got: &[u64; 4]| {
                        for &c in got.iter() {
                            if c != wire::VOID_CAP && c != 0 {
                                let _ = crate::cap::cap_destroy(CapHandle(c as usize));
                            }
                        }
                    };
                    for i in n..caps as usize {
                        // This client's next word; other clients'
                        // words wait in the stash (see `Stash`).
                        let train = match self.stash.take(Some(badge)) {
                            Some((_, _, buf)) => buf,
                            None => loop {
                                let mut buf = [0usize; 5];
                                let (res, b) = ipc::ipc_recv_buf(
                                    self.doorbell,
                                    self.doorbell_kind,
                                    buf.as_mut_ptr() as usize,
                                    buf.len(),
                                );
                                let w = match res {
                                    SysResult::Ok(v) => v as u64,
                                    SysResult::Err(c) => {
                                        drop_got(&got);
                                        return Err(LoopError::Kernel(c));
                                    }
                                };
                                if b as u64 == badge {
                                    break buf;
                                }
                                if !self.stash.push((w, b as u64, buf)) {
                                    drop_caps(&buf);
                                    drop_got(&got);
                                    return Err(LoopError::Protocol);
                                }
                            },
                        };
                        if train[0] < 1 || i >= 4 {
                            drop_caps(&train);
                            drop_got(&got);
                            return Err(LoopError::Protocol);
                        }
                        got[i] = train[1] as u64;
                    }
                    // The frame: consume the slot at aux.
                    // SAFETY: the ring belongs to a validated session.
                    let consume = unsafe { RingConsume::bind(RingHeader::at(session.ring_va)) };
                    let Some((_counter, frame)) = consume.take(Some(got)) else {
                        drop_got(&got);
                        return Err(LoopError::Protocol);
                    };
                    let data = [
                        frame.regs.r[1],
                        frame.regs.r[2],
                        frame.regs.r[3],
                        frame.regs.r[4],
                    ];
                    let is_request = kind == wire::door::REQ;
                    let principal = session.principal;
                    let reply = if is_request {
                        let token = ReplyToken { conn: badge, counter: _counter, seq: frame.seq, regs: frame.regs };
                        handler.request_token(token, principal, data, frame.caps)
                    } else {
                        handler.notify(principal, data, frame.caps);
                        Reply::None
                    };
                    let token = ReplyToken { conn: badge, counter: _counter, seq: frame.seq, regs: frame.regs };
                    let _ = self.deliver(handler, token, reply);
                }
                wire::door::IRQ => handler.irq(aux as u64),
                wire::door::BYE => {
                    self.teardown_dead(handler, badge, 0);
                    for slot in self.pending.iter_mut() {
                        if slot.is_some_and(|p| p.conn == badge) {
                            if let Some(pending) = slot.take() {
                                let _ = crate::cap::cap_destroy(pending.reply_sender);
                            }
                        }
                    }
                }
                _ => return Err(LoopError::Protocol),
            }
        Ok(())
    }

    /// Writes a reply into its request's slot and sends DONE (+ the cap
    /// train). `Ok(false)` — the connection is gone (a deferred reply
    /// that outlived its client): nothing was sent, the reply's caps
    /// are still the caller's to drop.
    fn deliver<H: Handler>(&mut self, handler: &mut H, token: ReplyToken, reply: Reply) -> Result<bool, LoopError> {
        if matches!(reply, Reply::None | Reply::Deferred) {
            return Ok(true);
        }
        let Some(session) = self.table.get(token.conn) else {
            return Ok(false);
        };
        let reply = match reply {
            Reply::Sync { r0, data, caps } => Some((r0, data, caps, true)),
            Reply::Transfer { r0, data, caps } => Some((r0, data, caps, false)),
            Reply::MoveCap { data, cap } => {
                let mut caps = [wire::VOID_CAP; 4];
                caps[0] = cap;
                Some((0, data, caps, false))
            }
            Reply::None | Reply::Deferred => None,
        };
        if let Some((r0, data, caps, copy_caps)) = reply {
            // The reply frame overwrites the request's
            // slot (in-out) — r0 rides regs.r[0].
            let out = SlotFrame {
                kind: wire::door::DONE,
                seq: token.seq,
                no_reply: true,
                regs: {
                    let mut r = token.regs;
                    r.r[0] = r0;
                    r.r[1] = data[0];
                    r.r[2] = data[1];
                    r.r[3] = data[2];
                    r.r[4] = data[3];
                    r.r[5] = caps[0];
                    r.r[6] = caps[1];
                    r.r[7] = caps[2];
                    r.r[8] = caps[3];
                    r
                },
                caps: [wire::VOID_CAP; 4],
            };
            // SAFETY: the slot belongs to the validated
            // session ring; the server is its only writer
            // between head and tail.
            unsafe {
                let words = core::slice::from_raw_parts_mut(
                    RingHeader::at(session.ring_va).slot_addr(token.counter) as *mut u64,
                    wire::SLOT_WORDS,
                );
                out.encode(words).expect("slot geometry is fixed");
            }
            // The DONE word (+ the reply cap train).
            let k = caps
                .iter()
                .filter(|c| **c != wire::VOID_CAP)
                .count();
            let word =
                wire::doorbell(wire::door::DONE, k as u64, token.seq, token.counter);
            if k > 0 {
                // Each cap word carries its kind
                // (`crate::caps`): an owned cap is always
                // copied (ownership never moves), a
                // reference moves or copies by the reply.
                let first = crate::caps::Cap::from_word(
                    caps.iter().copied().find(|c| *c != wire::VOID_CAP)
                        .unwrap_or(wire::VOID_CAP),
                );
                if let SysResult::Err(_) = ipc::ipc_send_cap(
                    session.reply_sender,
                    CapKind::Ref,
                    word as usize,
                    first.handle(),
                    first.kind(),
                    copy_caps || first.is_owned(),
                ) {
                    // The reply lane is dead (the client
                    // died between REQ and DONE): tear the
                    // session down, tell the handler, park
                    // again — a dead client never kills the
                    // server (the port's dead-client
                    // discipline, restored).
                    self.teardown_dead(handler, token.conn, session.ring_va);
                    return Ok(true);
                }
                for c in caps.iter().skip(1).filter(|c| **c != wire::VOID_CAP) {
                    let word =
                        wire::doorbell(wire::door::TRAIN, 1, token.seq, token.counter);
                    let cap = crate::caps::Cap::from_word(*c);
                    if let SysResult::Err(_) = ipc::ipc_send_cap(
                        session.reply_sender,
                        CapKind::Ref,
                        word as usize,
                        cap.handle(),
                        cap.kind(),
                        copy_caps || cap.is_owned(),
                    ) {
                    // (the train's word dies with the same
                    // dead lane — one teardown, both halves)
                    self.teardown_dead(handler, token.conn, session.ring_va);
                    return Ok(true);
                }
                }
            } else if let SysResult::Err(_) = ipc::ipc_send(
                session.reply_sender,
                CapKind::Ref,
                word as usize,
            ) {
                // The wordless DONE died on the same dead
                // lane — the same teardown.
                self.teardown_dead(handler, token.conn, session.ring_va);
            }
        }
        Ok(true)
    }

    /// Delivers the handler's finished deferred replies
    /// ([`Handler::take_completed`]). A reply whose client went away
    /// meanwhile goes back through [`Handler::undelivered`].
    fn flush_deferred<H: Handler>(&mut self, handler: &mut H) -> Result<(), LoopError> {
        while let Some((token, reply)) = handler.take_completed() {
            if !self.deliver(handler, token, reply)? {
                handler.undelivered(reply);
            }
        }
        Ok(())
    }

    /// Tears a session down for a dead client (BYE's own recipe,
    /// driven by the reply lane's death instead of the client's
    /// farewell): the table row retires, the ring window unmaps, the
    /// handler hears the `disconnected` word.
    fn teardown_dead<H: Handler>(&mut self, handler: &mut H, badge: u64, _ring_va: usize) {
        if let Some(session) = self.table.remove(badge) {
            self.release_session(session);
            handler.connection_closed(badge, session.principal);
            // The identity is gone when its last connection is.
            if self.table.principal_count(session.principal) == 0 {
                handler.disconnected(session.principal);
            }
        }
    }

    /// CONNECT's answer: a connection of its own for `principal` (the
    /// minted sender rides ACCEPT), or — without door-mint authority —
    /// the identity's own badge as the connection's. A full table
    /// first sweeps the dead; still full, ACCEPT refuses (aux = 1).
    fn accept<H: Handler>(&mut self, handler: &mut H, principal: u64, reply_sender: CapHandle) {
        self.accepted += 1;
        if self.table.is_full() || self.accepted >= SWEEP_EVERY {
            self.accepted = 0;
            self.sweep(handler, None);
        } else if handler.sweep_on_connect(principal) {
            self.sweep(handler, Some(principal));
        }
        let refuse = |lane: CapHandle| {
            let word = wire::doorbell(wire::door::ACCEPT, 0, 0, 1);
            let _ = ipc::ipc_try_send(lane, CapKind::Ref, word as usize);
            let _ = crate::cap::cap_destroy(lane);
        };
        // A free row, or a new page of rows from the pool; neither — the
        // budget is spent and the connection is refused.
        if !self.table.reserve() {
            refuse(reply_sender);
            return;
        }
        let (conn, sender) = match self.door_mint {
            Some((mint, kind)) => {
                let conn = self.fresh_conn();
                match crate::cap::cap_mint(mint, kind, Rights::WRITE.union(Rights::TRANSFER), conn as usize) {
                    SysResult::Ok(h) => (conn, Some(CapHandle(h))),
                    SysResult::Err(_) => {
                        refuse(reply_sender);
                        return;
                    }
                }
            }
            None => (principal, None),
        };
        // A stale pending of the same connection badge (the no-mint
        // shape's reconnect), else a free slot; never evict another live handshake.
        let slot = match self.pending.iter().position(|p| p.is_some_and(|p| p.conn == conn)) {
            Some(i) => i,
            None => match self.pending.iter().position(|p| p.is_none()) {
                Some(i) => i,
                None => {
                    if let Some(s) = sender {
                        let _ = crate::cap::cap_destroy(s);
                    }
                    refuse(reply_sender);
                    return;
                }
            },
        };
        if let Some(old) = self.pending[slot].take() {
            let _ = crate::cap::cap_destroy(old.reply_sender);
        }
        let sent = match sender {
            Some(sender) => {
                let word = wire::doorbell(wire::door::ACCEPT, 1, 0, 0);
                let res = ipc::ipc_send_cap(reply_sender, CapKind::Ref, word as usize, sender, CapKind::Ref, false);
                if matches!(res, SysResult::Err(_)) {
                    let _ = crate::cap::cap_destroy(sender);
                }
                res
            }
            None => {
                let word = wire::doorbell(wire::door::ACCEPT, 0, 0, 0);
                ipc::ipc_send(reply_sender, CapKind::Ref, word as usize)
            }
        };
        if let SysResult::Err(_) = sent {
            let _ = crate::cap::cap_destroy(reply_sender);
            return;
        }
        self.pending[slot] = Some(PendingConnect { conn, principal, reply_sender });
    }

    /// A connection badge no live or pending connection holds.
    fn fresh_conn(&mut self) -> u64 {
        loop {
            let conn = wire::CONN_BADGE | (self.next_conn & !wire::CONN_BADGE);
            self.next_conn = self.next_conn.wrapping_add(1);
            let taken = self.table.get(conn).is_some()
                || self.pending.iter().any(|p| p.is_some_and(|p| p.conn == conn));
            if !taken {
                return conn;
            }
        }
    }

    /// The liveness sweep: one PROBE per live connection; a closed
    /// lane is a dead client (its process ended without BYE) — the
    /// connection tears down like BYE. A full lane is a live client
    /// that has not drained its probes yet.
    fn sweep<H: Handler>(&mut self, handler: &mut H, principal: Option<u64>) {
        let word = wire::doorbell(wire::door::PROBE, 0, 0, 0);
        // Row by row: a dead row is torn down in place (the walk needs
        // no side list, however many rows the table grew to).
        for i in 0..self.table.rows() {
            let Some((conn, lane, owner)) = self.table.lane_at(i) else { continue };
            if principal.is_some_and(|p| owner != p) {
                continue;
            }
            if let SysResult::Err(code) = ipc::ipc_try_send(lane, CapKind::Ref, word as usize) {
                if code != IPC_WOULD_BLOCK {
                    self.teardown_dead(handler, conn, 0);
                }
            }
        }
    }

    fn release_session(&mut self, session: ServerSession) {
        if let Ok(mapping) = self.windows.unmap(session.ring_va as u64) {
            let _ = crate::cap::cap_destroy(mapping.frame);
        }
        let _ = crate::cap::cap_destroy(session.reply_sender);
    }

    /// One non-blocking dispatch: `false` when the doorbell was
    /// empty (the poll loop parks elsewhere). A `REQ` word's cap
    /// train still parks the caller the blocking way — the train is
    /// contract-guaranteed in flight (the client sent it before its
    /// park). The sockets server (srv-net) drives its whole session
    /// plane through this wing between NIC polls.
    pub fn poll_once<H: Handler>(&mut self, handler: &mut H) -> Result<bool, LoopError> {
        let next = match self.stash.take(None) {
            Some(w) => Some(w),
            None => {
                let mut capbuf = [0usize; 5];
                let (res, badge) = ipc::ipc_try_recv_buf(
                    self.doorbell,
                    self.doorbell_kind,
                    capbuf.as_mut_ptr() as usize,
                    capbuf.len(),
                );
                match res {
                    SysResult::Ok(v) => Some((v as u64, badge as u64, capbuf)),
                    SysResult::Err(_) => None,
                }
            }
        };
        match next {
            Some((word, badge, capbuf)) => {
                let dispatched = self.dispatch(handler, word, badge, capbuf);
                self.flush_deferred(handler)?;
                match dispatched {
                    // The same rule as run(): a client's protocol
                    // damage drops its word, never the server.
                    Ok(()) | Err(LoopError::Protocol) => Ok(true),
                    Err(e) => Err(e),
                }
            }
            None => Ok(false),
        }
    }
}

/// Sends one `IRQ` doorbell word to a server's own loop (the demux
/// worker's half of the IRQ plane).
pub fn irq_notify(self_sender: CapHandle, line: u64) -> Result<(), u32> {
    let word = wire::doorbell(wire::door::IRQ, 0, 0, line & 0xFFFF_FFFF);
    match ipc::ipc_try_send(self_sender, CapKind::Ref, word as usize) {
        SysResult::Ok(_) => Ok(()),
        SysResult::Err(c) => Err(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stash_serves_by_badge_then_in_arrival_order() {
        let mut st = Stash::new();
        assert!(st.push((1, 0xA, [0; 5])));
        assert!(st.push((2, 0xB, [0; 5])));
        assert!(st.push((3, 0xA, [0; 5])));
        assert_eq!(st.take(Some(0xB)).map(|w| w.0), Some(2));
        assert_eq!(st.take(Some(0xC)), None);
        assert_eq!(st.take(None).map(|w| w.0), Some(1));
        assert_eq!(st.take(None).map(|w| w.0), Some(3));
        assert_eq!(st.take(None), None);
        for i in 0..STASH {
            assert!(st.push((i as u64, 0, [0; 5])));
        }
        assert!(!st.push((99, 0, [0; 5])), "full: the word is refused");
    }

    #[test]
    fn a_task_death_word_lands_in_notify_not_protocol() {
        /// The reaper: records the death delivery (the perm/dev
        /// watches' own shape).
        struct Reaper {
            badge: u64,
            data: [u64; 4],
            calls: usize,
        }
        impl Handler for Reaper {
            fn request(&mut self, _badge: u64, _data: [u64; 4], _caps: [u64; 4]) -> Reply {
                Reply::None
            }
            fn notify(&mut self, badge: u64, data: [u64; 4], _caps: [u64; 4]) {
                self.badge = badge;
                self.data = data;
                self.calls += 1;
            }
        }
        let mut loop_ = ServerLoop {
            doorbell: CapHandle(9),
            doorbell_kind: CapKind::Ref,
            self_sender: CapHandle(8),
            table: SessionTable::new(CapHandle(7)),
            pending: [None; PENDING],
            windows: WindowManager::new(
                RealWindowSys { as_cap: CapHandle(7) },
                0x1000,
                0x2000,
            ),
            door_mint: None,
            next_conn: 1,
            accepted: 0,
            stash: Stash::new(),
        };
        let mut reaper = Reaper { badge: 0, data: [0; 4], calls: 0 };
        // EXIT | 0x42 under the arming's badge 0x777: the payload
        // rides data[0], the raw word data[1] (the discriminator —
        // EXIT vs KILL vs FAULT is the handler's own verdict).
        let word = (crate::abi::TASK_DEATH_EXIT | 0x42) as u64;
        loop_
            .dispatch(&mut reaper, word, 0x777, [0usize; 5])
            .expect("a death word never kills the loop");
        assert_eq!(reaper.calls, 1);
        assert_eq!(reaper.badge, 0x777);
        assert_eq!(reaper.data[0], 0x42);
        assert_eq!(reaper.data[1], word);
        // KILL and FAULT land the same way (the plane is one shape).
        let word = (crate::abi::TASK_DEATH_FAULT | 7) as u64;
        loop_
            .dispatch(&mut reaper, word, 0x778, [0usize; 5])
            .expect("the fault word parks, not dies");
        assert_eq!(reaper.calls, 2);
        assert_eq!(reaper.badge, 0x778);
    }

    #[test]
    fn reply_shapes_match_the_old_wire() {
        let r = Reply::ok([1, 2, 3, 4]);
        assert_eq!(
            r,
            Reply::Sync {
                r0: 0,
                data: [1, 2, 3, 4],
                caps: [wire::VOID_CAP; 4]
            }
        );
        let e = Reply::err(0x102);
        assert_eq!(
            e,
            Reply::Sync {
                r0: 0x102,
                data: [0; 4],
                caps: [wire::VOID_CAP; 4]
            }
        );
    }

    #[test]
    fn irq_word_packs_the_line() {
        let word = wire::doorbell(wire::door::IRQ, 0, 0, 9);
        let (kind, _, _, aux) = wire::doorbell_split(word);
        assert_eq!((kind, aux), (wire::door::IRQ, 9));
    }
}
