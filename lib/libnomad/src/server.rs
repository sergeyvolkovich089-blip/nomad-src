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
//!   ├─ REQ          all caps here: consume the ring slot,
//!   │               Handler::request(identity), reply in-out + DONE
//!   ├─ NOTIFY       the same, fire-and-forget → Handler::notify
//!   ├─ TRAIN        one more cap of that connection's REQ/NOTIFY;
//!   │               the last one serves it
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
//! (and whenever the table is full) the loop checks every reply lane's
//! cap and tears down the dead ones. The mint authority is the
//! tranche's `ROLE_DOOR_MINT` (or the server's own channel); without
//! it the identity's badge keys the table (one connection each).
//!
//! The handler sees the **old ABI's shapes** (`data[4]`, `caps[4]`,
//! `r0`), so every dispatcher below the seam survives the port
//! untouched. The caps arrive as the server's own cap-table handles
//! (the train moved them); the reply's caps are conveyed back the same
//! way.
//!
//! # No client stops the loop
//!
//! The doorbell receive is the only place the loop waits. A cap train
//! gathers in its connection's table row while other clients are served;
//! every send to a client is a try-send (a synchronous client's lane
//! never holds more than one reply, so a full one belongs to a client
//! that does not read); a ring that does not map or validate refuses
//! that connection alone.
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

use crate::grow::GrowTable;
use crate::abi::CapKind;
use crate::cap::{CapHandle, Rights};
use crate::ipc;
use crate::session::{ServerSession, SessionTable, Train};
use crate::SysResult;
use crate::wire::{self, RingConsume, RingHeader, SlotFrame};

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
    /// train); `VOID_CAP` marks empty slots, `DEAD_CAP` one whose object
    /// died on the way (every use of it is refused).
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

/// Frees the pending rows (of `principal`, or all) whose client is gone:
/// one that died between CONNECT and CONNECT_REPLY sends neither the ring
/// nor a BYE.
fn drop_dead_pending(
    pending: &mut [Option<PendingConnect>],
    principal: Option<u64>,
    alive: impl Fn(CapHandle) -> bool,
) {
    for slot in pending {
        let dead = slot.is_some_and(|p| principal.is_none_or(|who| who == p.principal) && !alive(p.reply_sender));
        if let Some(p) = slot.take_if(|_| dead) {
            let _ = crate::cap::cap_destroy(p.reply_sender);
        }
    }
}

/// Destroys the caps that rode a word nobody will serve (the empty
/// slots, 0 and `VOID_CAP`, are skipped).
fn drop_caps(caps: impl IntoIterator<Item = u64>) {
    for c in caps {
        if c != wire::VOID_CAP && c != wire::DEAD_CAP && c != 0 {
            let _ = crate::cap::cap_destroy(CapHandle(c as usize));
        }
    }
}

/// The caps a received message's buffer names (`[0]` is their count).
fn ridden(buf: &[usize; 5]) -> impl Iterator<Item = u64> + '_ {
    buf[1..].iter().take(buf[0]).map(|&c| c as u64)
}

/// Tells a client that may be waiting on its reply lane that the
/// connection is over. (Closing the lane is the receiver's right.)
fn say_bye(lane: CapHandle) {
    let word = wire::doorbell(wire::door::BYE, 0, 0, 0);
    let _ = ipc::ipc_try_send(lane, CapKind::Ref, word as usize);
}

/// Whether a send was refused for the lane's sake, not for the cap it carried.
fn lane_refused(code: u32) -> bool {
    use crate::abi::code;
    matches!(code, code::IPC_WOULD_BLOCK | code::IPC_CLOSED)
}

/// Where a loop's connection ids start: random, not 1. A restarted
/// server receives on its predecessor's door (srv-init keeps the door,
/// SERVER-IPC P1), and the old instance's connection senders are still
/// in clients' hands; counting from 1 again would give a new client the
/// badge an old sender carries. In 2^62 ids a random start does not meet
/// the old ones.
fn first_conn() -> u64 {
    match crate::random::u64() {
        Ok(w) => (w & !wire::CONN_BADGE).max(1),
        Err(_) => 1,
    }
}

/// Refuses a connection: BYE, and our sender goes.
fn refuse_lane(lane: CapHandle) {
    say_bye(lane);
    let _ = crate::cap::cap_destroy(lane);
}

/// Whether a client's reply lane still exists: the channel dies with
/// its owner, and every reference to it goes with it. Nothing is sent,
/// so an idle client's lane never fills up.
fn lane_alive(lane: CapHandle) -> bool {
    let mut info = [0u64; 4];
    matches!(
        crate::cap::cap_info(lane, CapKind::Ref, info.as_mut_ptr() as usize, 32),
        SysResult::Ok(_)
    )
}

/// Every this many accepted connections the loop probes the live ones
/// (a dead client never says BYE: its process just ends).
const SWEEP_EVERY: u32 = 16;

/// The door-mint grant the loader baked into this process's tranche
/// (init's `ROLE_DOOR_MINT` — unbadged authority over the process's
/// own service door), if any. Every loader maps the tranche at
/// `layout::TRANCHE_VA` for the task's lifetime.
#[cfg(any(target_os = "none", target_os = "nomad"))]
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

#[cfg(not(any(target_os = "none", target_os = "nomad")))]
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
    /// As many as the pool carries: a build's programs all connect at once
    /// (2026-12-30; past 32 a client was refused).
    pending: GrowTable<Option<PendingConnect>>,
    windows: WindowManager<RealWindowSys>,
    /// The authority to mint connection senders of our own door
    /// (`None`: one connection per identity, the service sender's
    /// badge keys the table).
    door_mint: Option<(CapHandle, CapKind)>,
    /// Counts the connections, from a random start ([`Self::fresh_conn`]).
    next_conn: u64,
    /// Connections accepted since the last liveness sweep.
    accepted: u32,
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
            pending: GrowTable::new(as_cap, None),
            windows: WindowManager::new(
                RealWindowSys { as_cap },
                ring_lo,
                ring_hi,
            ),
            // Our own channel: we mint its senders ourselves.
            door_mint: Some((doorbell, CapKind::Owned)),
            next_conn: first_conn(),
            accepted: 0,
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
            pending: GrowTable::new(as_cap, None),
            windows: WindowManager::new(
                RealWindowSys { as_cap },
                ring_lo,
                ring_hi,
            ),
            door_mint: conveyed_door_mint(),
            next_conn: first_conn(),
            accepted: 0,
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
            if let Err(error) = self.wait_once(handler) {
                return error;
            }
        }
    }

    /// Wait for and dispatch one doorbell, then send finished replies.
    pub fn wait_once<H: Handler>(&mut self, handler: &mut H) -> Result<(), LoopError> {
        let mut capbuf = [0usize; 5];
        let (res, badge) = ipc::ipc_recv_buf(
            self.doorbell,
            self.doorbell_kind,
            capbuf.as_mut_ptr() as usize,
            capbuf.len(),
        );
        let word = match res {
            SysResult::Ok(v) => v as u64,
            SysResult::Err(c) => return Err(LoopError::Kernel(c)),
        };
        let dispatched = self.dispatch(handler, word, badge, capbuf);
        self.flush_deferred(handler)?;
        match dispatched {
            Err(LoopError::Protocol) => {
                crate::log::log(b"server: protocol word dropped");
                Ok(())
            }
            result => result,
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
            drop_caps(ridden(&capbuf));
            let payload = word & !death;
            handler.notify(badge, [payload, word, 0, 0], [wire::VOID_CAP; 4]);
            return Ok(());
        }
        let (kind, caps, seq, aux) = wire::doorbell_split(word);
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
                    // connection's own sender. Its size is the
                    // contract's, whatever the client's aux says.
                    if capbuf[0] < 1 {
                        return Err(LoopError::Protocol);
                    }
                    let frame = CapHandle(capbuf[1]);
                    let pending = self
                        .pending
                        .slots_mut()
                        .iter_mut()
                        .find(|p| p.is_some_and(|p| p.conn == badge))
                        .and_then(|p| p.take());
                    let Some(pending) = pending else {
                        let _ = crate::cap::cap_destroy(frame);
                        return Err(LoopError::Protocol);
                    };
                    // Map the ring (pinned: it lives with the session,
                    // even if the client takes its frame back). A ring
                    // that does not map is this connection's end, not
                    // the server's.
                    let rights = Rights::READ.union(Rights::WRITE);
                    let Ok(m) = self.windows.map_pinned(frame, wire::RING_PAGES as u64, rights) else {
                        let _ = crate::cap::cap_destroy(frame);
                        refuse_lane(pending.reply_sender);
                        return Err(LoopError::Protocol);
                    };
                    // Validate the frame contract (a lying client
                    // refuses, never serves).
                    // SAFETY: the window was just mapped over the
                    // conveyed frame.
                    if unsafe { RingHeader::validate(m.va as usize) }.is_err() {
                        let _ = self.windows.unmap(m.va);
                        let _ = crate::cap::cap_destroy(frame);
                        refuse_lane(pending.reply_sender);
                        return Err(LoopError::Protocol);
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
                        train: None,
                    };
                    if !self.table.put(badge, session) {
                        say_bye(session.reply_sender);
                        self.release_session(session);
                        return Ok(());
                    }
                    handler.connected(pending.principal);
                }
                wire::door::REQ | wire::door::NOTIFY => {
                    let Some(session) = self.table.get(badge) else {
                        // A request from an unknown badge: protocol
                        // damage (the connect train was refused or
                        // torn). Drop it — never serve a ghost.
                        drop_caps(ridden(&capbuf));
                        return Ok(());
                    };
                    // A new message while a train is out: the client
                    // gave the old one up.
                    if session.train.is_some() {
                        self.abandon_train(badge, &session);
                    }
                    let mut train = Train {
                        kind,
                        seq,
                        aux,
                        want: caps as usize,
                        have: 0,
                        caps: [wire::VOID_CAP; 4],
                    };
                    // The first cap rode the word itself, or died on the
                    // way: its place is taken either way.
                    if caps > 0 || capbuf[0] > 0 {
                        train.caps[0] = wire::ridden_cap(&capbuf).unwrap_or(wire::DEAD_CAP);
                        train.have = 1;
                    }
                    if train.want > train.caps.len() {
                        drop_caps(train.caps);
                        Self::skip_slot(&session, &train);
                        return Err(LoopError::Protocol);
                    }
                    if train.have < train.want {
                        self.table.set_train(badge, Some(train));
                        return Ok(());
                    }
                    self.serve(handler, badge, &session, train)?;
                }
                wire::door::TRAIN => {
                    let session = self.table.get(badge);
                    let Some((session, mut train)) = session.and_then(|s| Some((s, s.train?))) else {
                        drop_caps(ridden(&capbuf));
                        return Err(LoopError::Protocol);
                    };
                    if (seq, aux) != (train.seq, train.aux) {
                        drop_caps(ridden(&capbuf));
                        self.abandon_train(badge, &session);
                        return Err(LoopError::Protocol);
                    }
                    // `have < want <= 4` for every stored train.
                    train.caps[train.have] = wire::ridden_cap(&capbuf).unwrap_or(wire::DEAD_CAP);
                    train.have += 1;
                    if train.have < train.want {
                        self.table.set_train(badge, Some(train));
                        return Ok(());
                    }
                    self.table.set_train(badge, None);
                    self.serve(handler, badge, &session, train)?;
                }
                wire::door::IRQ => {
                    drop_caps(ridden(&capbuf));
                    handler.irq(aux as u64);
                }
                wire::door::BYE => {
                    drop_caps(ridden(&capbuf));
                    self.teardown_dead(handler, badge, 0);
                    for slot in self.pending.slots_mut() {
                        if slot.is_some_and(|p| p.conn == badge) {
                            if let Some(pending) = slot.take() {
                                let _ = crate::cap::cap_destroy(pending.reply_sender);
                            }
                        }
                    }
                }
                _ => {
                    drop_caps(ridden(&capbuf));
                    return Err(LoopError::Protocol);
                }
            }
        Ok(())
    }

    /// Serves one message whose caps have all arrived: consumes its ring
    /// slot, calls the handler, replies.
    fn serve<H: Handler>(
        &mut self,
        handler: &mut H,
        badge: u64,
        session: &ServerSession,
        train: Train,
    ) -> Result<(), LoopError> {
        // SAFETY: the ring belongs to a validated session.
        let consume = unsafe { RingConsume::bind(RingHeader::at(session.ring_va)) };
        let Some((counter, frame)) =
            consume.take_announced(train.kind, train.seq, train.aux, Some(train.caps))
        else {
            drop_caps(train.caps);
            return Err(LoopError::Protocol);
        };
        let data = [frame.regs.r[1], frame.regs.r[2], frame.regs.r[3], frame.regs.r[4]];
        let token = ReplyToken { conn: badge, counter, seq: frame.seq, regs: frame.regs };
        if train.kind == wire::door::REQ {
            let reply = handler.request_token(token, session.principal, data, frame.caps);
            let _ = self.deliver(handler, token, reply);
        } else {
            handler.notify(session.principal, data, frame.caps);
        }
        Ok(())
    }

    /// Drops a connection's unfinished train: its caps, and the ring slot
    /// its message published (the next message must find its own).
    fn abandon_train(&mut self, badge: u64, session: &ServerSession) {
        if let Some(train) = session.train {
            self.table.set_train(badge, None);
            drop_caps(train.caps);
            Self::skip_slot(session, &train);
        }
    }

    /// Consumes a ring slot nobody will serve.
    fn skip_slot(session: &ServerSession, train: &Train) {
        // SAFETY: the ring belongs to a validated session.
        let ring = unsafe { RingConsume::bind(RingHeader::at(session.ring_va)) };
        let _ = ring.take_announced(train.kind, train.seq, train.aux, None);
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
            let publish = |out: &SlotFrame| {
                // SAFETY: the slot belongs to the validated
                // session ring; the server is its only writer
                // between head and tail.
                let words = unsafe {
                    core::slice::from_raw_parts_mut(
                        RingHeader::at(session.ring_va).slot_addr(token.counter) as *mut u64,
                        wire::SLOT_WORDS,
                    )
                };
                out.encode(words).expect("slot geometry is fixed");
            };
            publish(&out);
            // The DONE word (+ the reply cap train: the first cap rides
            // DONE itself). Try-sends: a lane with no room belongs to a
            // client that does not read, and it goes like a dead one.
            let k = caps.iter().filter(|c| **c != wire::VOID_CAP).count();
            let done = wire::doorbell(wire::door::DONE, k as u64, token.seq, token.counter);
            let lane = session.reply_sender;
            let sent = if k == 0 {
                matches!(ipc::ipc_try_send(lane, CapKind::Ref, done as usize), SysResult::Ok(_))
            } else {
                let train = wire::doorbell(wire::door::TRAIN, 1, token.seq, token.counter);
                let mut ok = true;
                let mut lost = false;
                for (i, c) in caps.into_iter().filter(|c| *c != wire::VOID_CAP).enumerate() {
                    // Each cap word carries its kind (`crate::caps`): an
                    // owned cap is always copied (ownership never
                    // moves), a reference moves or copies by the reply.
                    let cap = crate::caps::Cap::from_word(c);
                    let copy = copy_caps || cap.is_owned();
                    if ok {
                        let word = if i == 0 { done } else { train } as usize;
                        let sent = ipc::ipc_try_send_cap(lane, CapKind::Ref, word, cap.handle(), cap.kind(), copy);
                        ok = matches!(sent, SysResult::Ok(_));
                        lost = i == 0 && matches!(sent, SysResult::Err(c) if !lane_refused(c));
                    }
                    // A reference that did not move was minted for this
                    // reply: nobody else will drop it.
                    if !ok && !copy {
                        let _ = crate::cap::cap_destroy(cap.handle());
                    }
                }
                // What the cap names is gone (a program that ended before its
                // launch was answered): the answer goes without it.
                ok || lost && {
                    let mut out = out;
                    out.regs.r[5..9].fill(wire::VOID_CAP);
                    publish(&out);
                    let done = wire::doorbell(wire::door::DONE, 0, token.seq, token.counter);
                    matches!(ipc::ipc_try_send(lane, CapKind::Ref, done as usize), SysResult::Ok(_))
                }
            };
            if !sent {
                // The client died between REQ and DONE, or does not read
                // its replies: the connection ends, the server does not.
                say_bye(lane);
                self.teardown_dead(handler, token.conn, session.ring_va);
            }
        }
        Ok(true)
    }

    /// Delivers the handler's finished deferred replies
    /// ([`Handler::take_completed`]). A reply whose client went away
    /// meanwhile goes back through [`Handler::undelivered`]. The loop does
    /// it after every word. A root that finishes replies without one (its
    /// own timer) calls it itself.
    pub fn flush_deferred<H: Handler>(&mut self, handler: &mut H) -> Result<(), LoopError> {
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
        let room = self.pending.slots().iter().any(|p| p.is_none()) || {
            drop_dead_pending(self.pending.slots_mut(), None, lane_alive);
            self.pending.slots().iter().any(|p| p.is_none()) || self.pending.grow()
        };
        if !room || !self.table.reserve() {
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
        let rows = self.pending.slots();
        let slot = rows.iter().position(|p| p.is_some_and(|p| p.conn == conn));
        let Some(slot) = slot.or_else(|| rows.iter().position(|p| p.is_none())) else { return };
        if let Some(old) = self.pending.slots_mut()[slot].take() {
            let _ = crate::cap::cap_destroy(old.reply_sender);
        }
        let sent = match sender {
            Some(sender) => {
                let word = wire::doorbell(wire::door::ACCEPT, 1, 0, 0);
                let res = ipc::ipc_try_send_cap(reply_sender, CapKind::Ref, word as usize, sender, CapKind::Ref, false);
                if matches!(res, SysResult::Err(_)) {
                    let _ = crate::cap::cap_destroy(sender);
                }
                res
            }
            None => {
                let word = wire::doorbell(wire::door::ACCEPT, 0, 0, 0);
                ipc::ipc_try_send(reply_sender, CapKind::Ref, word as usize)
            }
        };
        if let SysResult::Err(_) = sent {
            let _ = crate::cap::cap_destroy(reply_sender);
            return;
        }
        self.pending.slots_mut()[slot] = Some(PendingConnect { conn, principal, reply_sender });
    }

    /// The next connection's badge: the count of them all, and in its low
    /// bits the row of the table it will take, where every request finds
    /// it at once ([`SessionTable::get`]).
    fn fresh_conn(&mut self) -> u64 {
        let waits = self.pending.slots();
        let row = self.table.free_row(|row| waits.iter().flatten().any(|p| crate::session::row_of(p.conn) == row));
        let conn = wire::CONN_BADGE | (self.next_conn << crate::session::ROW_BITS & !wire::CONN_BADGE) | row as u64;
        self.next_conn = self.next_conn.wrapping_add(1);
        conn
    }

    /// The liveness sweep: a connection whose reply lane is gone belongs
    /// to a dead client (its process ended without BYE) and tears down
    /// like BYE. The handshakes a dead client left half way go too.
    fn sweep<H: Handler>(&mut self, handler: &mut H, principal: Option<u64>) {
        drop_dead_pending(self.pending.slots_mut(), principal, lane_alive);
        // Row by row: a dead row is torn down in place (the walk needs
        // no side list, however many rows the table grew to).
        for i in 0..self.table.rows() {
            let Some((conn, lane, owner)) = self.table.lane_at(i) else { continue };
            if principal.is_some_and(|p| owner != p) {
                continue;
            }
            if !lane_alive(lane) {
                self.teardown_dead(handler, conn, 0);
            }
        }
    }

    fn release_session(&mut self, session: ServerSession) {
        if let Some(train) = session.train {
            drop_caps(train.caps);
        }
        if let Ok(mapping) = self.windows.unmap(session.ring_va as u64) {
            let _ = crate::cap::cap_destroy(mapping.frame);
        }
        let _ = crate::cap::cap_destroy(session.reply_sender);
    }

    /// One non-blocking dispatch: `false` when the doorbell was
    /// empty (the poll loop parks elsewhere). The sockets server (srv-net) drives its whole session
    /// plane through this wing between NIC polls.
    pub fn poll_once<H: Handler>(&mut self, handler: &mut H) -> Result<bool, LoopError> {
        let mut capbuf = [0usize; 5];
        let (res, badge) = ipc::ipc_try_recv_buf(
            self.doorbell,
            self.doorbell_kind,
            capbuf.as_mut_ptr() as usize,
            capbuf.len(),
        );
        let word = match res {
            SysResult::Ok(word) => word,
            SysResult::Err(crate::abi::code::IPC_WOULD_BLOCK) => return Ok(false),
            SysResult::Err(code) => return Err(LoopError::Kernel(code)),
        };
        let dispatched = self.dispatch(handler, word as u64, badge, capbuf);
        self.flush_deferred(handler)?;
        match dispatched {
            // The same rule as run(): a client's protocol damage drops
            // its word, never the server.
            Ok(()) | Err(LoopError::Protocol) => Ok(true),
            Err(e) => Err(e),
        }
    }
}

/// Sends one `IRQ` doorbell word to a server's own loop (the demux
/// worker's half of the IRQ plane).
pub fn irq_notify(self_sender: CapHandle, line: u64) -> Result<(), u32> {
    match ipc::ipc_try_send(self_sender, CapKind::Ref, irq_word(line)) {
        SysResult::Ok(_) => Ok(()),
        SysResult::Err(c) => Err(c),
    }
}

/// The word itself, for a sender that owns the door (the supervisor).
pub fn irq_word(line: u64) -> usize {
    wire::doorbell(wire::door::IRQ, 0, 0, line & 0xFFFF_FFFF) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dead_handshake_gives_its_row_back() {
        let row = |conn, principal| {
            Some(PendingConnect { conn, principal, reply_sender: CapHandle(conn as usize) })
        };
        let alive = |lane: CapHandle| lane.0 % 2 == 0;
        let left = |p: &[Option<PendingConnect>]| p.iter().flatten().map(|p| p.conn).collect::<std::vec::Vec<_>>();
        let mut pending = [row(1, 7), row(2, 7), None, row(3, 8), row(5, 7)];
        drop_dead_pending(&mut pending, Some(7), alive);
        assert_eq!(left(&pending), [2, 3], "another principal's row stays");
        drop_dead_pending(&mut pending, None, alive);
        assert_eq!(left(&pending), [2]);
    }

    #[test]
    fn a_new_connection_gets_a_row_nobody_else_waits_for() {
        let mut l = bare_loop();
        l.next_conn = u64::MAX;
        let mut conns = std::vec::Vec::new();
        for i in 0..200 {
            let conn = l.fresh_conn();
            assert!(wire::is_conn_badge(conn) && !conns.contains(&conn));
            assert_eq!(crate::session::row_of(conn), i);
            conns.push(conn);
            if l.pending.slots().iter().all(|p| p.is_some()) {
                l.pending.grow();
            }
            let row = l.pending.slots().iter().position(|p| p.is_none()).unwrap();
            l.pending.slots_mut()[row] = Some(PendingConnect { conn, principal: 7, reply_sender: CapHandle(2) });
        }
    }

    #[test]
    fn a_missing_doorbell_does_not_shift_the_next_frame() {
        let (mut server, rings) = served(1);
        rings[0].publish(10, 0);
        rings[0].publish(20, 1);
        let mut log = Log::default();
        server.dispatch(&mut log, msg(door::NOTIFY, 0, 1, 1), A, [0; 5]).unwrap();
        assert_eq!(log.0, [(20, [V; 4])]);
    }

    #[test]
    fn a_train_completes_around_other_clients() {
        let (mut l, rings) = served(2);
        let mut h = Log::default();
        rings[0].publish(1, 1);
        // A: two caps announced, one here. Nothing blocks, B is served.
        l.dispatch(&mut h, msg(door::NOTIFY, 2, 1, 0), A, cap(11)).unwrap();
        assert!(h.0.is_empty());
        rings[1].publish(2, 1);
        l.dispatch(&mut h, msg(door::NOTIFY, 1, 1, 0), A + 1, cap(21)).unwrap();
        assert_eq!(h.0, [(2, [21, V, V, V])]);
        l.dispatch(&mut h, msg(door::TRAIN, 1, 1, 0), A, cap(12)).unwrap();
        assert_eq!(h.0[1], (1, [11, 12, V, V]));
        assert!(l.table.get(A).unwrap().train.is_none());
    }

    #[test]
    fn an_abandoned_train_does_not_shift_the_next_message() {
        let (mut l, rings) = served(1);
        let mut h = Log::default();
        rings[0].publish(1, 1);
        // (Cap 0 is an empty slot: dropping it makes no kernel call.)
        l.dispatch(&mut h, msg(door::NOTIFY, 3, 1, 0), A, cap(0)).unwrap();
        rings[0].publish(2, 2);
        l.dispatch(&mut h, msg(door::NOTIFY, 1, 2, 1), A, cap(22)).unwrap();
        assert_eq!(h.0, [(2, [22, V, V, V])], "its own slot and its own caps");
    }

    #[test]
    fn broken_trains_are_protocol_damage() {
        let (mut l, rings) = served(1);
        let mut h = Log::default();
        let bad = Err(LoopError::Protocol);
        // Nothing announced; an unknown connection.
        assert_eq!(l.dispatch(&mut h, msg(door::TRAIN, 1, 1, 0), A, cap(0)), bad);
        assert_eq!(l.dispatch(&mut h, msg(door::TRAIN, 1, 1, 0), 0x99, cap(0)), bad);
        // More than a message holds.
        rings[0].publish(1, 1);
        assert_eq!(l.dispatch(&mut h, msg(door::NOTIFY, 5, 1, 0), A, cap(0)), bad);
        // Another message's car, by its number and by its slot.
        for (aux, car) in [(1, (9, 1)), (2, (2, 1))] {
            rings[0].publish(2, 2);
            l.dispatch(&mut h, msg(door::NOTIFY, 2, 2, aux), A, cap(0)).unwrap();
            assert_eq!(l.dispatch(&mut h, msg(door::TRAIN, 1, car.0, car.1), A, cap(0)), bad);
            assert!(l.table.get(A).unwrap().train.is_none());
        }
        assert!(h.0.is_empty());
        // The connection still works, in step with its ring.
        rings[0].publish(3, 4);
        l.dispatch(&mut h, msg(door::NOTIFY, 0, 4, 3), A, [0; 5]).unwrap();
        assert_eq!(h.0, [(3, [V; 4])]);
    }

    #[test]
    fn a_cap_that_died_on_the_way_is_not_an_absent_one() {
        const D: u64 = wire::DEAD_CAP;
        let dead = crate::caps::Cap::from_word(D);
        assert!(!dead.is_void() && !dead.is_owned());
        assert!(dead.raw() >> 48 > 0xFFF, "no type the kernel knows");
        let (mut l, rings) = served(1);
        let mut h = Log::default();
        // The only cap: served at once, there is no other word to wait for.
        rings[0].publish(1, 1);
        l.dispatch(&mut h, msg(door::NOTIFY, 1, 1, 0), A, [0; 5]).unwrap();
        assert_eq!(h.0, [(1, [D, V, V, V])]);
        // The first of three, then the last of three.
        for (seq, words, places) in [
            (2, [[0; 5], cap(12), cap(13)], [D, 12, 13, V]),
            (3, [cap(11), cap(12), [0; 5]], [11, 12, D, V]),
        ] {
            rings[0].publish(seq, seq);
            l.dispatch(&mut h, msg(door::NOTIFY, 3, seq, seq - 1), A, words[0]).unwrap();
            l.dispatch(&mut h, msg(door::TRAIN, 1, seq, seq - 1), A, words[1]).unwrap();
            assert_eq!(h.0.len(), seq as usize - 1, "one word is still out");
            l.dispatch(&mut h, msg(door::TRAIN, 1, seq, seq - 1), A, words[2]).unwrap();
            assert_eq!(h.0.last(), Some(&(seq, places)));
        }
    }

    const A: u64 = wire::CONN_BADGE | 1;
    const V: u64 = wire::VOID_CAP;
    use wire::door;

    /// The notifications served: (first data word, caps).
    #[derive(Default)]
    struct Log(Vec<(u64, [u64; 4])>);
    impl Handler for Log {
        fn request(&mut self, _badge: u64, _data: [u64; 4], _caps: [u64; 4]) -> Reply {
            Reply::None
        }
        fn notify(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) {
            self.0.push((data[0], caps));
        }
    }

    #[repr(align(4096))]
    struct Ring(core::cell::UnsafeCell<[u8; wire::RING_PAGES * 4096]>);
    impl Ring {
        fn publish(&self, value: u64, seq: u64) {
            let mut regs = wire::MsgRegs::ZEROED;
            regs.r[1] = value;
            let frame = SlotFrame { kind: door::NOTIFY, seq, no_reply: true, regs, caps: [V; 4] };
            // SAFETY: the ring was stamped by `served` and outlives this call.
            let header = unsafe { RingHeader::at(self.0.get() as usize) };
            wire::RingPublish::bind(header).publish(&frame).unwrap();
        }
    }

    fn msg(kind: u64, caps: u64, seq: u64, aux: u64) -> u64 {
        wire::doorbell(kind, caps, seq, aux)
    }

    fn cap(handle: usize) -> [usize; 5] {
        [1, handle, 0, 0, 0]
    }

    fn bare_loop() -> ServerLoop {
        ServerLoop {
            doorbell: CapHandle(9),
            doorbell_kind: CapKind::Ref,
            self_sender: CapHandle(8),
            table: SessionTable::new(CapHandle(7)),
            pending: GrowTable::new(CapHandle(7), None),
            windows: WindowManager::new(RealWindowSys { as_cap: CapHandle(7) }, 0x1000, 0x2000),
            door_mint: None,
            next_conn: 1,
            accepted: 0,
        }
    }

    /// A loop with `n` live connections (badges `A`, `A + 1`, ...).
    fn served(n: u64) -> (ServerLoop, Vec<Box<Ring>>) {
        let mut l = bare_loop();
        let rings = (0..n)
            .map(|i| {
                let ring = Box::new(Ring(core::cell::UnsafeCell::new([0; wire::RING_PAGES * 4096])));
                let va = ring.0.get() as usize;
                // SAFETY: fresh, aligned, exclusive.
                let h = unsafe { RingHeader::at_mut(va) };
                h.magic = wire::RING_MAGIC;
                h.slots = wire::SLOTS as u64;
                h.slot_bytes = wire::SLOT_BYTES as u64;
                let session = ServerSession { ring_va: va, reply_sender: CapHandle(0), principal: i, train: None };
                assert!(l.table.put(A + i, session));
                ring
            })
            .collect();
        (l, rings)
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
        let mut loop_ = bare_loop();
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
