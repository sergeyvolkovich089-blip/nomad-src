//! Sessions: the client and server halves of the hybrid transport.
//!
//! # The life of a session
//!
//! ```text
//! client                                   server (doorbell owner)
//! ------                                   -----------------------
//! MEM_ALLOC ring frame (8 KiB, order 1)
//! MEM_MAP it RW into own AS
//! IPC_CHANNEL_CREATE reply channel
//! CAP_MINT reply-sender
//! ── CONNECT (service door; cap: reply sender, MOVE) ──▶
//!                                              CAP_MINT the connection's
//!                                              own sender (badge = a fresh
//!                                              connection id, CONN_BADGE)
//! ◀─ ACCEPT (reply lane; cap: that sender, MOVE) ──────
//! ── CONNECT_REPLY (connection sender; cap: ring frame, COPY) ──▶
//!                                              MEM_MAP ring into own window
//!                                              table[conn] = (ring, lane,
//!                                                             identity)
//!
//! Every connection is its own badge, so two connections of one
//! identity (a process and the child it lent its service sender to,
//! a second ring of the same process) never share — or replace — a
//! ring. The identity (the service sender's badge) is what the handler
//! sees. A server without door-mint authority answers ACCEPT without a
//! cap: the client stays on the service sender (one connection per
//! identity — the old shape).
//!
//! call():
//!   frame → ring slot (userspace, no syscall)
//!   caps  → train sends (IPC_SEND cap-in-message, MOVE)
//!   ── REQ (aux=slot, caps=k) ──────────────▶  take() frame + train caps
//!                                              dispatch
//!                                              reply → same in-out slot
//!   ◀─ DONE (aux=slot, r0, caps=k') ─────────  train sends for reply caps
//!   IPC_RECV(reply) — the blocking half
//!   peek(slot) → r1..r10
//! ```
//!
//! The **badge** on every doorbell message is the badge of the cap the
//! client used to send — init bakes it at mint time — so the server
//! keys its session table exactly like the old brand-keyed sessions,
//! and a client cannot forge another's identity (it would need a cap
//! minted with that badge).
//!
//! # The cap train
//!
//! The kernel's channel carries one capability per message, the Mimoza
//! wire carries four slots — so a request with `k` caps is announced by
//! one `REQ` word (cap 0 riding it) followed by `k-1` `TRAIN` words
//! (caps 1..k riding each). Replies are symmetric. A cap whose object
//! died on the way leaves its word without one: the word still counts (the
//! reply's place stays `VOID_CAP`, the request's gets `DEAD_CAP`).
//! `IPC_SEND` blocks
//! on a full channel, so one sender's train stays in order; other
//! clients' words may land inside it on the shared doorbell — the
//! server loop holds those aside until the train is in; `MOVE` (transfer) is used
//! for request caps (the old ABI's frame-convey semantics: the receiver
//! owns the reference), `COPY` for reply caps a server wants to keep
//! (a minted read-only window is still the client's to hold).
//!
//! # What is intentionally v1
//!
//! * One frame in flight per publisher (`publish_lock`) — the kernel
//!   URPC runtime's own v1 rule; a multi-frame client queues at its
//!   own door, never blocks the server.
//! * The reply channel is per *client process* (one per session), not
//!   per call — calls are strictly sequential on one session (the old
//!   ABI's own discipline: one blocking CALL per thread).

use crate::abi::CapKind;
use crate::cap::{CapHandle, Rights};
use crate::ipc;
use crate::mem;
use crate::SysResult;
use crate::wire::{self, RingConsume, RingError, RingHeader, RingPublish, SlotFrame, MsgRegs};

/// Why a session operation refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// A kernel call refused; the code rides along.
    Kernel(u32),
    /// The ring frame did not validate.
    Ring(RingError),
    /// The server closed the doorbell / the reply channel went away.
    Closed,
    /// Protocol damage (an unexpected doorbell kind mid-train).
    Protocol,
}

impl From<u32> for SessionError {
    fn from(c: u32) -> Self {
        SessionError::Kernel(c)
    }
}

impl From<RingError> for SessionError {
    fn from(e: RingError) -> Self {
        SessionError::Ring(e)
    }
}

// ---------------------------------------------------------------------------
// The client half
// ---------------------------------------------------------------------------

/// A connected client session: the conversation ring (mapped here),
/// the doorbell sender, and the reply channel (recv side).
pub struct ClientSession {
    ring_va: usize,
    ring_frame: CapHandle,
    doorbell: CapHandle,
    doorbell_kind: CapKind,
    /// Whether `doorbell` is the connection's own sender (ACCEPT's —
    /// ours to destroy), not the caller's service sender.
    own_door: bool,
    reply: CapHandle,
    /// The sleep handle the kernel wakes with each word on `reply`.
    bell: Option<CapHandle>,
    seq: u64,
    /// The server said BYE: no call on this session gets an answer.
    closed: bool,
    /// The reply lane was closed by the kernel, not by a BYE: the server
    /// instance is gone (`IPC_CHANNEL_ORPHAN_CLOSE` — it held the only
    /// sender) or its door was revoked. The next call connects again
    /// through the service door ([`Self::reconnect`]).
    peer_gone: bool,
    /// The local resources (ring, reply lane, own sender) are already
    /// released: a reconnect that failed half-way.
    released: bool,
    /// How many times this session connected again: a protocol client
    /// that keeps server-side state (handles, subscriptions) compares it
    /// to know that state is gone.
    generation: u32,
    /// What a reconnect needs: the service sender the caller supplied
    /// (srv-init keeps its door across restarts), the pool and the own
    /// AS the ring comes from and is mapped with.
    service: CapHandle,
    service_kind: CapKind,
    pool: CapHandle,
    pool_kind: CapKind,
    as_cap: CapHandle,
    as_kind: CapKind,
}

impl ClientSession {
    /// Connects to a server: allocates and maps the ring, creates the
    /// reply channel, and drives the two-message CONNECT train.
    ///
    /// * `doorbell` — the minted sender cap of the service (its badge
    ///   is the client's identity);
    /// * `pool` — the client's memory pool cap (the ring comes from
    ///   it);
    /// * `as_cap` — the client's own address-space cap (mapping the
    ///   ring);
    /// * `va` — where to map the ring in the client's space.
    pub fn connect(
        doorbell: CapHandle,
        doorbell_kind: CapKind,
        pool: CapHandle,
        as_cap: CapHandle,
        va: usize,
    ) -> Result<Self, SessionError> {
        // The module-0 shape: both the pool and the own AS cap are
        // owned handles (init's own endowment).
        Self::connect_with_kinds(
            doorbell,
            doorbell_kind,
            pool,
            CapKind::Owned,
            as_cap,
            CapKind::Owned,
            va,
            None,
        )
    }

    /// [`connect`](Self::connect) for the **conveyed** shape — every
    /// spawned server's: the boot tranche's `ROLE_POOL` and
    /// `ROLE_SELF_AS` are *references* (a mint never moves ownership
    /// across processes), so the ring's draw and its mapping resolve
    /// against the ref table. The doorbell kind stays the caller's
    /// (a tranche `ROLE_SERVICE` sender is a ref).
    pub fn connect_conveyed(
        doorbell: CapHandle,
        doorbell_kind: CapKind,
        pool: CapHandle,
        as_cap: CapHandle,
        va: usize,
    ) -> Result<Self, SessionError> {
        Self::connect_with_kinds(
            doorbell,
            doorbell_kind,
            pool,
            CapKind::Ref,
            as_cap,
            CapKind::Ref,
            va,
            None,
        )
    }

    /// Connect while checking that the peer is still alive.
    pub fn connect_conveyed_with_progress(
        doorbell: CapHandle,
        doorbell_kind: CapKind,
        pool: CapHandle,
        as_cap: CapHandle,
        va: usize,
        mut progress: impl FnMut() -> Result<(), SessionError>,
    ) -> Result<Self, SessionError> {
        Self::connect_with_kinds(
            doorbell, doorbell_kind, pool, CapKind::Ref, as_cap, CapKind::Ref, va,
            Some(&mut progress),
        )
    }

    /// The connect pipeline with the pool/AS cap kinds explicit (the
    /// two public constructors' shared body).
    fn connect_with_kinds(
        doorbell: CapHandle,
        doorbell_kind: CapKind,
        pool: CapHandle,
        pool_kind: CapKind,
        as_cap: CapHandle,
        as_kind: CapKind,
        va: usize,
        mut progress: Option<&mut dyn FnMut() -> Result<(), SessionError>>,
    ) -> Result<Self, SessionError> {
        // The conversation ring: order-1 (8 KiB) holds the header and
        // every slot with room to spare.
        let frame = match mem::mem_alloc_kind(pool, pool_kind, wire::RING_ORDER) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(c) => return Err(SessionError::Kernel(c)),
        };
        if let SysResult::Err(c) = mem::mem_map(
            frame,
            CapKind::Owned,
            as_cap,
            as_kind,
            va,
            Rights::READ.union(Rights::WRITE),
        ) {
            let _ = crate::cap::cap_destroy_owned(frame);
            return Err(SessionError::Kernel(c));
        }
        // Stamp the contract (the frame arrives zeroed).
        // SAFETY: freshly mapped, exclusive to this process.
        unsafe {
            let h = RingHeader::at_mut(va);
            h.magic = wire::RING_MAGIC;
            h.slots = wire::SLOTS as u64;
            h.slot_bytes = wire::SLOT_BYTES as u64;
            h.head.store(0, core::sync::atomic::Ordering::Relaxed);
            h.tail.store(0, core::sync::atomic::Ordering::Relaxed);
            h.publish_lock.store(0, core::sync::atomic::Ordering::Relaxed);
        }
        let reply = match ipc::ipc_channel_create(16) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(c) => {
                let _ = mem::mem_unmap_kind(as_cap, as_kind, va, wire::RING_PAGES * 4096);
                let _ = crate::cap::cap_destroy_owned(frame);
                return Err(SessionError::Kernel(c));
            }
        };
        // The server will hold the only sender into the reply lane: when
        // it dies (or drops the connection) the kernel closes the lane,
        // and a call waiting for its answer wakes with `IPC_CLOSED`
        // instead of waiting for good. An older kernel refuses the word;
        // the session then works as before.
        let _ = ipc::ipc_channel_orphan_close(reply);
        // The reply sender: a WRITE-narrowed reference (the server only
        // sends on it; the client keeps the receive side).
        let release = |reply: CapHandle| {
            take_back(reply);
            let _ = mem::mem_unmap_kind(as_cap, as_kind, va, wire::RING_PAGES * 4096);
            let _ = crate::cap::cap_destroy_owned(frame);
        };
        let reply_sender = match crate::cap::cap_mint(
            reply,
            CapKind::Owned,
            Rights::WRITE.union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(c) => {
                release(reply);
                return Err(SessionError::Kernel(c));
            }
        };

        // CONNECT on the service door: the reply sender (MOVE — the
        // server owns the lane from here).
        let word = wire::doorbell(wire::door::CONNECT, 1, 0, 0);
        if let Err(error) = check(ipc::ipc_send_cap(
            doorbell,
            doorbell_kind,
            word as usize,
            reply_sender,
            CapKind::Ref,
            false,
        )) {
            let _ = crate::cap::cap_destroy(reply_sender);
            release(reply);
            return Err(error);
        }
        // ACCEPT on the reply lane: the connection's own sender, or
        // none (stay on the service sender).
        let mut capbuf = [0usize; 5];
        let accept = loop {
            match receive_reply(reply, &mut capbuf, &mut progress) {
                Ok(word) => {
                    let (kind, caps, _, aux) = wire::doorbell_split(word as u64);
                    match kind {
                        wire::door::PROBE => continue,
                        // aux = 1: the server refused (its table is full).
                        wire::door::ACCEPT if aux != 0 => {
                            release(reply);
                            return Err(SessionError::Closed);
                        }
                        wire::door::ACCEPT => break caps,
                        _ => {
                            release(reply);
                            return Err(SessionError::Protocol);
                        }
                    }
                }
                Err(error) => {
                    release(reply);
                    return Err(error);
                }
            }
        };
        let (door, door_kind, own_door) = if accept >= 1 && capbuf[0] >= 1 {
            (CapHandle(capbuf[1]), CapKind::Ref, true)
        } else {
            (doorbell, doorbell_kind, false)
        };
        let session = Self {
            ring_va: va,
            ring_frame: frame,
            doorbell: door,
            doorbell_kind: door_kind,
            own_door,
            reply,
            bell: None,
            seq: 0,
            closed: false,
            peer_gone: false,
            released: false,
            generation: 0,
            service: doorbell,
            service_kind: doorbell_kind,
            pool,
            pool_kind,
            as_cap,
            as_kind,
        };
        // The ring on the connection's own sender (COPY — the server
        // maps it, the client keeps ownership and frees it at drop).
        let word = wire::doorbell(wire::door::CONNECT_REPLY, 1, 0, wire::RING_PAGES as u64);
        if let Err(error) = check(ipc::ipc_send_cap(
            door,
            door_kind,
            word as usize,
            frame,
            CapKind::Owned,
            true,
        )) {
            session.disconnect(as_cap, as_kind);
            return Err(error);
        }

        Ok(session)
    }

    /// A synchronous call: publishes the frame, sends the cap train,
    /// blocks for the reply, reads `r1..r10` back into `msg`.
    ///
    /// `r0` of the reply (the status word) is returned; `caps` carries
    /// the caller's capability handles to convey (moved to the server),
    /// and `reply_caps` receives the handles the server conveyed back.
    pub fn call(
        &mut self,
        msg: &mut MsgRegs,
        caps: &[CapHandle; 4],
        reply_caps: &mut [CapHandle; 4],
    ) -> Result<u64, SessionError> {
        self.call_inner(msg, caps, reply_caps, None)
    }

    /// Call while servicing dependent requests or checking peer liveness.
    /// If progress refuses, the caller must retire the session because
    /// the outstanding reply could still arrive.
    pub fn call_with_progress(
        &mut self,
        msg: &mut MsgRegs,
        caps: &[CapHandle; 4],
        reply_caps: &mut [CapHandle; 4],
        mut progress: impl FnMut() -> Result<(), SessionError>,
    ) -> Result<u64, SessionError> {
        self.call_inner(msg, caps, reply_caps, Some(&mut progress))
    }

    /// [`call`](Self::call) that waits until `deadline` (`TIME_NOW`) at
    /// most, asleep on `bell`: a sleep handle the caller owns and does not
    /// wait on elsewhere meanwhile. The way for a server with a real-time
    /// priority: a yield gives up its budget and with it the class, for
    /// the rest of the period. After a refusal the caller retires the
    /// session: the reply could still arrive.
    pub fn call_until(
        &mut self,
        msg: &mut MsgRegs,
        caps: &[CapHandle; 4],
        reply_caps: &mut [CapHandle; 4],
        bell: CapHandle,
        deadline: usize,
    ) -> Result<u64, SessionError> {
        self.ready()?;
        if self.bell != Some(bell) {
            check(ipc::ipc_channel_notify(self.reply, CapKind::Owned, bell, CapKind::Owned, 1))?;
            self.bell = Some(bell);
        }
        let mut wait = || {
            check(crate::sleep::sleep_wait_until(bell, CapKind::Owned, deadline))?;
            // The clock decides, not the word: a reply may have come with
            // the timeout, and an earlier wait's may still be on its way.
            let late = crate::time::time_now().ok().is_none_or(|now| now >= deadline);
            if late { Err(SessionError::Closed) } else { Ok(()) }
        };
        self.call_inner(msg, caps, reply_caps, Some(&mut wait))
    }

    fn call_inner(
        &mut self,
        msg: &mut MsgRegs,
        caps: &[CapHandle; 4],
        reply_caps: &mut [CapHandle; 4],
        progress: Option<&mut dyn FnMut() -> Result<(), SessionError>>,
    ) -> Result<u64, SessionError> {
        self.ready()?;
        match self.call_once(msg, caps, reply_caps, progress) {
            Err(error) => Err(self.note_failure(error)),
            ok => ok,
        }
    }

    fn call_once(
        &mut self,
        msg: &mut MsgRegs,
        caps: &[CapHandle; 4],
        reply_caps: &mut [CapHandle; 4],
        mut progress: Option<&mut dyn FnMut() -> Result<(), SessionError>>,
    ) -> Result<u64, SessionError> {
        let seq = self.seq;
        let counter = self.publish_request(wire::door::REQ, msg, caps, false)?;

        let mut capbuf = [0usize; 5];
        let done = loop {
            let word = receive_reply(self.reply, &mut capbuf, &mut progress)?;
            if wire::doorbell_split(word as u64).0 != wire::door::PROBE {
                break word;
            }
            discard_reply_caps(&capbuf);
            capbuf = [0; 5];
        };
        let (kind, count, reply_seq, aux) = wire::doorbell_split(done as u64);
        if kind == wire::door::BYE {
            discard_reply_caps(&capbuf);
            self.closed = true;
            return Err(SessionError::Closed);
        }
        let index = u64::from(counter as u32);
        if (kind, reply_seq, aux) != (wire::door::DONE, seq, index)
            || count > 4 || capbuf[0] as u64 > count.min(1)
        {
            discard_reply_caps(&capbuf);
            return Err(SessionError::Protocol);
        }

        let mut got = [CapHandle(wire::VOID_CAP as usize); 4];
        let reply = (|| {
            collect_caps(&mut got[..count as usize], capbuf, (seq, index), |buf| {
                receive_reply(self.reply, buf, &mut progress)
            })?;
            // SAFETY: DONE names this call's slot, and the session has
            // not published another frame since starting the call.
            unsafe { RingConsume::bind(RingHeader::at(self.ring_va)).peek(counter, None) }
                .filter(|frame| (frame.kind, frame.seq) == (wire::door::DONE, seq))
                .ok_or(SessionError::Protocol)
        })();
        match reply {
            Ok(back) => {
                *reply_caps = got;
                msg.r = back.regs.r;
                Ok(back.regs.r[0])
            }
            Err(error) => {
                for cap in got.into_iter().filter(|cap| cap.0 != wire::VOID_CAP as usize) {
                    let _ = crate::cap::cap_destroy(cap);
                }
                Err(error)
            }
        }
    }

    /// A fire-and-forget send (the old `SYS_SEND`): publishes the
    /// frame with the no-reply flag and doorbells; never blocks
    /// waiting for the server.
    pub fn send(&mut self, msg: &MsgRegs, caps: &[CapHandle; 4]) -> Result<(), SessionError> {
        self.send_inner(msg, caps, false)
    }

    /// Non-blocking fire-and-forget send for `k == 0` notifications:
    /// uses `ipc_try_send` so a full doorbell queue never stalls the caller.
    pub fn try_send(&mut self, msg: &MsgRegs, caps: &[CapHandle; 4]) -> Result<(), SessionError> {
        self.send_inner(msg, caps, true)
    }

    fn send_inner(&mut self, msg: &MsgRegs, caps: &[CapHandle; 4], nonblocking: bool) -> Result<(), SessionError> {
        self.ready()?;
        match self.send_once(msg, caps, nonblocking) {
            Err(error) => Err(self.note_failure(error)),
            ok => ok,
        }
    }

    /// Before a call or a send: a session whose server is gone connects
    /// again (the server's restart keeps its door, see srv-init); one the
    /// server said BYE to stays closed.
    fn ready(&mut self) -> Result<(), SessionError> {
        if !self.closed {
            return Ok(());
        }
        if !self.peer_gone {
            return Err(SessionError::Closed);
        }
        self.reconnect()
    }

    /// A failed call or send: a lane the kernel closed (the server died,
    /// its door was revoked) marks the session for a reconnect and reads
    /// as `Closed` — the operation's outcome is unknown, the caller
    /// decides whether to repeat it.
    fn note_failure(&mut self, error: SessionError) -> SessionError {
        match error {
            SessionError::Kernel(crate::abi::code::IPC_CLOSED) => {
                self.closed = true;
                self.peer_gone = true;
                SessionError::Closed
            }
            SessionError::Protocol => {
                self.closed = true;
                SessionError::Protocol
            }
            other => other,
        }
    }

    /// Whether the server said BYE or is gone (the next call reconnects
    /// in the second case).
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// How many times this session connected again. Server-side state
    /// tied to the connection (open handles, subscriptions) does not
    /// survive a reconnect: a protocol client compares this number.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Connects again through the service sender the session was made
    /// with, at the same ring address: the server instance this session
    /// spoke to is gone. The old local resources go first. On a refusal
    /// the session stays closed and the next call tries again.
    pub fn reconnect(&mut self) -> Result<(), SessionError> {
        if !self.released {
            self.release_parts();
            self.released = true;
        }
        let fresh = Self::connect_with_kinds(
            self.service,
            self.service_kind,
            self.pool,
            self.pool_kind,
            self.as_cap,
            self.as_kind,
            self.ring_va,
            None,
        );
        match fresh {
            Ok(mut fresh) => {
                fresh.generation = self.generation.wrapping_add(1);
                *self = fresh;
                Ok(())
            }
            Err(SessionError::Kernel(crate::abi::code::IPC_CLOSED)) => Err(SessionError::Closed),
            Err(error) => Err(error),
        }
    }

    /// The local resources: the connection's own sender, the reply lane,
    /// the ring's mapping and frame.
    fn release_parts(&self) {
        if self.own_door {
            let _ = crate::cap::cap_destroy(self.doorbell);
        }
        take_back(self.reply);
        let _ = mem::mem_unmap_kind(self.as_cap, self.as_kind, self.ring_va, wire::RING_PAGES * 4096);
        take_back(self.ring_frame);
    }

    fn send_once(&mut self, msg: &MsgRegs, caps: &[CapHandle; 4], nonblocking: bool) -> Result<(), SessionError> {
        self.publish_request(wire::door::NOTIFY, msg, caps, nonblocking)
            .map(|_| ())
    }

    fn publish_request(
        &mut self,
        kind: u64,
        msg: &MsgRegs,
        caps: &[CapHandle; 4],
        nonblocking: bool,
    ) -> Result<u64, SessionError> {
        let mut train = caps.iter().copied().filter(|c| c.0 != wire::VOID_CAP as usize);
        let k = train.clone().count() as u64;
        let first = train.next();
        let frame = SlotFrame {
            kind,
            seq: self.seq,
            no_reply: kind == wire::door::NOTIFY,
            regs: *msg,
            caps: [wire::VOID_CAP; 4],
        };
        let ring = RingPublish::bind(unsafe { RingHeader::at(self.ring_va) });
        let counter = ring.publish_with(&frame, |counter| {
            let word = wire::doorbell(kind, k, frame.seq, counter) as usize;
            let result = match first {
                Some(cap) => ipc::ipc_send_cap(self.doorbell, self.doorbell_kind, word, cap, CapKind::Ref, false),
                None if nonblocking => ipc::ipc_try_send(self.doorbell, self.doorbell_kind, word),
                None => ipc::ipc_send(self.doorbell, self.doorbell_kind, word),
            };
            check(result).map(|_| ())
        })??;
        self.seq = self.seq.wrapping_add(1) & 0xFFFF;
        for cap in train {
            let word = wire::doorbell(wire::door::TRAIN, 1, frame.seq, counter);
            check(ipc::ipc_send_cap(
                self.doorbell,
                self.doorbell_kind,
                word as usize,
                cap,
                CapKind::Ref,
                false,
            ))?;
        }
        Ok(counter)
    }

    /// The session's ring VA (for window bookkeeping at teardown).
    pub fn ring_va(&self) -> usize {
        self.ring_va
    }

    /// Retire a connection and release its local resources (the
    /// connection's own sender included). The caller still owns the
    /// service sender it originally supplied.
    pub fn disconnect(self, as_cap: CapHandle, as_kind: CapKind) {
        if !self.released && !self.peer_gone {
            let word = wire::doorbell(wire::door::BYE, 0, 0, 0);
            let _ = ipc::ipc_send(self.doorbell, self.doorbell_kind, word as usize);
        }
        self.release_local(as_cap, as_kind);
    }

    /// Release the local end after the server has replaced this connection.
    pub fn release_local(self, as_cap: CapHandle, as_kind: CapKind) {
        if self.released {
            return;
        }
        if self.own_door {
            let _ = crate::cap::cap_destroy(self.doorbell);
        }
        take_back(self.reply);
        let _ = mem::mem_unmap_kind(as_cap, as_kind, self.ring_va, wire::RING_PAGES * 4096);
        take_back(self.ring_frame);
    }
}

/// Ends an object the server shares (the reply lane, the ring): revoked,
/// not destroyed. The server lets its references go when it reads the
/// BYE, usually later than this; a destroy was then refused
/// (`HasReferences`) and the object stayed for good — after some 480
/// launches the kernel's frame table was full, for every process
/// (2026-12-19). The server's mapping of the ring is pinned: it outlives
/// the revoke, and the frame goes back with it.
fn take_back(cap: CapHandle) {
    let _ = crate::cap::cap_revoke(cap);
}

/// Wait for a local IPC peer whose service capability is revoked on exit.
/// The upper bound also covers a peer that has stopped handling requests.
pub fn peer_progress(
    doorbell: CapHandle,
    kind: CapKind,
) -> impl FnMut() -> Result<(), SessionError> {
    progress(doorbell, kind, 10, None)
}

/// [`peer_progress`] with the bound the peer's own work needs: a wait
/// shorter than that turns a slow answer into a dead session. A short wait
/// yields; past [`YIELD_MS`] it naps, so a peer busy for seconds does not
/// cost a CPU. Not for a caller that serves others between two steps: they
/// would wait for each nap.
pub fn peer_progress_for(
    doorbell: CapHandle,
    kind: CapKind,
    seconds: usize,
) -> impl FnMut() -> Result<(), SessionError> {
    progress(doorbell, kind, seconds, Some(Nap(None)))
}

fn progress(
    doorbell: CapHandle,
    kind: CapKind,
    seconds: usize,
    mut nap: Option<Nap>,
) -> impl FnMut() -> Result<(), SessionError> {
    let freq = crate::time::time_freq().ok().filter(|&freq| freq != 0);
    let start = crate::time::time_now().ok();
    let clock = start.zip(freq);
    move || {
        let mut info = [0u64; 4];
        check(crate::cap::cap_info(doorbell, kind, info.as_mut_ptr() as usize, 32))?;
        if let Some(((start, freq), now)) = clock.zip(crate::time::time_now().ok()) {
            let waited = now.saturating_sub(start);
            if waited >= freq.saturating_mul(seconds) {
                return Err(SessionError::Closed);
            }
            let long = waited >= freq / 1000 * YIELD_MS;
            if let Some(nap) = nap.as_mut().filter(|_| long)
                && nap.until(now.saturating_add(freq / 1000))
            {
                return Ok(());
            }
        }
        check(crate::task::task_yield()).map(|_| ())
    }
}

const YIELD_MS: usize = 5;

/// A sleep handle made at the first long wait and given back with it.
struct Nap(Option<CapHandle>);

impl Nap {
    fn until(&mut self, deadline: usize) -> bool {
        if self.0.is_none() {
            self.0 = crate::sleep::sleep_handle_create().ok().map(CapHandle);
        }
        self.0.is_some_and(|handle| {
            crate::sleep::sleep_wait_until(handle, CapKind::Owned, deadline).err().is_none()
        })
    }
}

impl Drop for Nap {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            let _ = crate::cap::cap_destroy_owned(handle);
        }
    }
}

fn discard_reply_caps(buf: &[usize; 5]) {
    for &cap in buf.iter().skip(1).take(buf[0]) {
        let _ = crate::cap::cap_destroy(CapHandle(cap));
    }
}

/// The caps a DONE word announced, each into its place in `got`: the first
/// rode DONE itself (`first`), every other one has a TRAIN word of its own
/// (`next` receives it). A word whose cap died on the way leaves the place
/// as it is. After an error `got` holds what had come.
fn collect_caps(
    got: &mut [CapHandle],
    first: [usize; 5],
    (seq, index): (u64, u64),
    mut next: impl FnMut(&mut [usize; 5]) -> Result<usize, SessionError>,
) -> Result<(), SessionError> {
    let mut buf = first;
    for (i, cap) in got.iter_mut().enumerate() {
        if i > 0 {
            buf = [0; 5];
            let word = next(&mut buf)?;
            if wire::doorbell_split(word as u64) != (wire::door::TRAIN, 1, seq, index) || buf[0] > 1 {
                discard_reply_caps(&buf);
                return Err(SessionError::Protocol);
            }
        }
        if let Some(ridden) = wire::ridden_cap(&buf) {
            *cap = CapHandle(ridden as usize);
        }
    }
    Ok(())
}

fn receive_reply(
    reply: CapHandle,
    caps: &mut [usize; 5],
    progress: &mut Option<&mut dyn FnMut() -> Result<(), SessionError>>,
) -> Result<usize, SessionError> {
    let addr = caps.as_mut_ptr() as usize;
    let Some(progress) = progress else {
        return check(ipc::ipc_recv_buf(reply, CapKind::Owned, addr, caps.len()).0);
    };
    loop {
        let (result, _) = ipc::ipc_try_recv_buf(reply, CapKind::Owned, addr, caps.len());
        match result {
            SysResult::Err(crate::abi::code::IPC_WOULD_BLOCK) => progress()?,
            result => return check(result),
        }
    }
}

fn check(res: SysResult) -> Result<usize, SessionError> {
    match res {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(c) => Err(SessionError::Kernel(c)),
    }
}

// ---------------------------------------------------------------------------
// The server half
// ---------------------------------------------------------------------------

/// A request or notification whose cap train is still arriving: the
/// `REQ`/`NOTIFY` word and the caps so far. It waits in its own
/// connection's row, so a client that announces caps and never sends
/// them holds up nobody else.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Train {
    pub kind: u64,
    pub seq: u64,
    pub aux: u64,
    pub want: usize,
    pub have: usize,
    pub caps: [u64; 4],
}

/// One connected client, as the server sees it: the mapped ring, the
/// reply lane, and the identity the connection speaks for.
#[derive(Clone, Copy)]
pub struct ServerSession {
    /// The ring's VA in the server's window.
    pub ring_va: usize,
    /// The reply channel's sender cap (conveyed at CONNECT).
    pub reply_sender: CapHandle,
    /// The identity (the service sender's badge the CONNECT arrived
    /// under): the handler's `badge` — policy keys on it, never on the
    /// connection's own badge.
    pub principal: u64,
    /// The message whose cap train is still arriving.
    pub(crate) train: Option<Train>,
}

/// The server's connection table, keyed by the connection's badge (the
/// server-minted sender's — or, without door-mint authority, the
/// identity's own). It grows a page of rows at a time from the pool
/// (2026-12-08; it was a fixed 64 rows): the pool's budget is the
/// ceiling.
pub struct SessionTable {
    sessions: crate::grow::GrowTable<Option<(u64, ServerSession)>>,
}

/// How many low bits of a connection's own badge name its row.
pub(crate) const ROW_BITS: u32 = 16;

/// The row a connection's badge names: where it is if that row was free.
pub(crate) fn row_of(badge: u64) -> usize {
    badge as usize & ((1 << ROW_BITS) - 1)
}

impl SessionTable {
    /// An empty table; the rows map into `as_cap` (the own AS, a ref).
    pub const fn new(as_cap: CapHandle) -> Self {
        Self { sessions: crate::grow::GrowTable::new(as_cap, None) }
    }

    /// Registers (or replaces) the connection under `badge`; `false`
    /// when there is no free row and the pool refuses a new page (the
    /// caller refuses the connection — never a silent eviction of a
    /// live one).
    pub fn put(&mut self, badge: u64, session: ServerSession) -> bool {
        if self.find(badge).is_none() && !self.reserve() {
            return false;
        }
        let slots = self.sessions.slots();
        let named = row_of(badge);
        let row = self
            .find(badge)
            .or_else(|| slots.get(named).is_some_and(|s| s.is_none()).then_some(named))
            .or_else(|| slots.iter().position(|s| s.is_none()));
        let Some(row) = row else { return false };
        self.sessions.slots_mut()[row] = Some((badge, session));
        true
    }

    /// The connection's row: the one its badge names, or the one it had to
    /// take instead.
    fn find(&self, badge: u64) -> Option<usize> {
        let slots = self.sessions.slots();
        let here = |s: &Option<(u64, ServerSession)>| s.as_ref().is_some_and(|(b, _)| *b == badge);
        let named = row_of(badge);
        if slots.get(named).is_some_and(here) {
            return Some(named);
        }
        slots.iter().position(here)
    }

    /// A free row not `taken` by somebody still on the way (growing if
    /// needed); any number past the rows when the budget is spent.
    pub(crate) fn free_row(&mut self, taken: impl Fn(usize) -> bool) -> usize {
        loop {
            let slots = self.sessions.slots();
            if let Some(row) = (0..slots.len()).find(|&i| slots[i].is_none() && !taken(i)) {
                return row.min((1 << ROW_BITS) - 1);
            }
            if !self.sessions.grow() {
                return (1 << ROW_BITS) - 1;
            }
        }
    }

    /// Makes sure one free row exists (growing if needed); `false` — the
    /// budget is spent.
    pub fn reserve(&mut self) -> bool {
        self.sessions.slots().iter().any(|s| s.is_none()) || self.sessions.grow()
    }

    /// Looks the connection up.
    pub fn get(&self, badge: u64) -> Option<ServerSession> {
        self.sessions.slots()[self.find(badge)?].map(|(_, session)| session)
    }

    /// Sets (or clears) the connection's unfinished cap train.
    pub(crate) fn set_train(&mut self, badge: u64, train: Option<Train>) {
        let row = self.find(badge);
        if let Some((_, s)) = row.and_then(|row| self.sessions.slots_mut()[row].as_mut()) {
            s.train = train;
        }
    }

    /// Drops a connection (a BYE or a dead client).
    pub fn remove(&mut self, badge: u64) -> Option<ServerSession> {
        let row = self.find(badge)?;
        self.sessions.slots_mut()[row].take().map(|(_, session)| session)
    }

    /// How many live connections speak for `principal`.
    pub fn principal_count(&self, principal: u64) -> usize {
        self.sessions.slots().iter().flatten().filter(|(_, s)| s.principal == principal).count()
    }

    /// The row `i`'s badge, reply lane, and principal, if live (the sweep
    /// walks rows by index so it can tear down as it goes).
    pub fn lane_at(&self, i: usize) -> Option<(u64, CapHandle, u64)> {
        self.sessions.slots().get(i).copied().flatten().map(|(b, s)| (b, s.reply_sender, s.principal))
    }

    /// How many rows there are (live or free).
    pub fn rows(&self) -> usize {
        self.sessions.capacity()
    }

    /// How many connections are live.
    pub fn len(&self) -> usize {
        self.sessions.slots().iter().filter(|s| s.is_some()).count()
    }

    /// Whether every existing row is live (a sweep may free some before
    /// the table grows).
    pub fn is_full(&self) -> bool {
        self.len() == self.rows()
    }

    /// Whether no connection is live.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_table_roundtrip() {
        let mut t = SessionTable::new(CapHandle(0));
        assert!(t.is_empty());
        let sess = ServerSession {
            ring_va: 0x1000,
            reply_sender: CapHandle(7),
            principal: 0x77,
            train: None,
        };
        assert!(t.put(0xA, sess));
        assert!(t.put(0xB, sess));
        assert_eq!(t.principal_count(0x77), 2);
        assert_eq!(t.len(), 2);
        assert_eq!(t.get(0xA).map(|s| s.ring_va), Some(0x1000));
        assert!(t.get(0xC).is_none());
        // Replace is in place.
        let sess2 = ServerSession {
            ring_va: 0x2000,
            reply_sender: CapHandle(8),
            principal: 0x78,
            train: None,
        };
        assert!(t.put(0xA, sess2));
        assert_eq!(t.len(), 2);
        assert_eq!(t.get(0xA).map(|s| s.ring_va), Some(0x2000));
        // Remove returns the session.
        assert_eq!(t.remove(0xA).map(|s| s.ring_va), Some(0x2000));
        assert!(t.remove(0xA).is_none());
        assert_eq!(t.len(), 1);
        assert_eq!(t.principal_count(0x77), 1);
        // No fixed row count: the table grows past the old 64.
        for b in 0..200u64 {
            assert!(t.put(0x100 + b, sess));
        }
        assert_eq!(t.len(), 201);
        assert!(t.rows() >= 201);
        assert_eq!(t.get(0xB).map(|s| s.ring_va), Some(0x1000));
    }

    /// Runs [`collect_caps`] for a reply that announced `count` caps:
    /// `words` = what each word's buffer held, DONE's first. Answers the
    /// places and how many TRAIN words were waited for.
    fn collected(count: usize, words: &[[usize; 5]]) -> (Result<(), SessionError>, [usize; 4], usize) {
        let mut got = [CapHandle(wire::VOID_CAP as usize); 4];
        let mut waited = 0;
        let result = collect_caps(&mut got[..count], words[0], (7, 3), |buf| {
            waited += 1;
            *buf = *words.get(waited).expect("waits for a word nobody sends");
            Ok(wire::doorbell(wire::door::TRAIN, 1, 7, 3) as usize)
        });
        (result, got.map(|cap| cap.0), waited)
    }

    #[test]
    fn a_reply_waits_for_words_not_for_caps() {
        const V: usize = wire::VOID_CAP as usize;
        const DEAD: [usize; 5] = [0; 5];
        let cap = |handle| [1, handle, 0, 0, 0];
        assert_eq!(collected(0, &[DEAD]), (Ok(()), [V; 4], 0));
        assert_eq!(collected(1, &[cap(11)]), (Ok(()), [11, V, V, V], 0));
        // The program ended before its launch was read: DONE says one cap
        // and brings none. There is no other word to wait for.
        assert_eq!(collected(1, &[DEAD]), (Ok(()), [V; 4], 0));
        // Any place may be the empty one, the others keep theirs.
        assert_eq!(collected(3, &[DEAD, cap(12), cap(13)]), (Ok(()), [V, 12, 13, V], 2));
        assert_eq!(collected(3, &[cap(11), DEAD, cap(13)]), (Ok(()), [11, V, 13, V], 2));
        assert_eq!(collected(4, &[cap(11), cap(12), cap(13), DEAD]), (Ok(()), [11, 12, 13, V], 3));
    }

    #[test]
    fn a_reply_refuses_another_calls_train() {
        let mut got = [CapHandle(wire::VOID_CAP as usize); 2];
        let other = |_: &mut [usize; 5]| Ok(wire::doorbell(wire::door::TRAIN, 1, 8, 3) as usize);
        assert_eq!(collect_caps(&mut got, [1, 11, 0, 0, 0], (7, 3), other), Err(SessionError::Protocol));
        assert_eq!(got[0].0, 11, "the caller frees what had come");
    }

    #[test]
    fn void_cap_marks_empty_train_slots() {
        // The train's cap count: only non-VOID handles ride.
        let caps = [
            CapHandle(1),
            CapHandle(wire::VOID_CAP as usize),
            CapHandle(3),
            CapHandle(wire::VOID_CAP as usize),
        ];
        assert_eq!(
            caps.iter().filter(|c| c.0 != wire::VOID_CAP as usize).count(),
            2
        );
    }
}
