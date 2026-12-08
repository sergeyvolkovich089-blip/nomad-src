//! srv-auth's client half of the NSOCK plane (AUTH-REMOTE-DESIGN.md §1,
//! BRIEF-5 §1 "phase 0′"): the datagram frame pool drawn from the boot
//! tranche's `ROLE_POOL`, the call seam over srv-net's session plane,
//! and the datagram transport that walks [`crate::authr::AuthrTransport`]
//! on top of both.
//!
//! Three pieces, one discipline:
//!
//! * [`NetPool`] — the frame slots (the srv-net stack's `FrameBook`/`
//!   FramePool` twin: one order-0 page per slot, a free-list mask for
//!   the book, exhaustion = an honest refusal). A datagram ≤
//!   [`netsockabi::MAX_DGRAM`] is one slot — the page has room to spare.
//! * [`NsCall`] — the seam every request rides: one shaped
//!   [`netsockabi::Request`] plus the caller's frame cap, one shaped
//!   [`netsockabi::Reply`] back. The real half ([`NsClient`]) is one
//!   [`nomad::session::ClientSession`] connected to srv-net's doorbell
//!   (the `NET_SERVICE_BRAND` connect grant, `connect_conveyed` — the
//!   conveyed shape every spawned server holds); the fake half is the
//!   host tests' scripted answer book (the house rule: the seam and its
//!   fake live together).
//! * [`NsTransport`] — [`crate::authr::AuthrTransport`] over the seam:
//!   a lazy `DIAL` at the first roundtrip (one lane per server, the
//!   source port this module owns), then `SEND`(slot) → poll/receive
//!   until the reply or the deadline. The deadline is
//!   [`RECV_TIMEOUT_MS`] — 500 ms: srv-net's loop period is 100 ms, so
//!   a live roundtrip settles in ~200–300 ms (the loop's own wake
//!   cadence — documented, not magic). A timeout or a dead lane is the
//!   caller's unreachable word ([`crate::authr::E_UNREACHABLE`] at the
//!   client), never a silent hang.
//!
//! **Runs only on the nomad target** for the real halves (the libnomad
//! syscall stubs); the pool's book discipline and the whole transport
//! walk are pure over the seams and host-tested right here.

use core::cell::RefCell;

use authrabi::DGRAM_MAX;
use netsockabi::{
    E_BAD_ARGS, E_BAD_HANDLE, E_EMPTY, E_REFUSED, E_TOO_LARGE, Reply, Request, MAX_DGRAM, NO_HANDLE,
};
use nomad::cap::{CapHandle, CapKind};
use nomad::session::ClientSession;
use nomad::wire::MsgRegs;

use crate::authr::AuthrTransport;

// ---------------------------------------------------------------------------
// The frame pool (the srv-net stack's own twin)
// ---------------------------------------------------------------------------

/// Where the pool's pages map in this server's own space — the auth
/// server's low window arena, clear of the credential frame
/// (`CRED_WINDOW`) and the config reader's window (`CONFIG_WINDOW`, the
/// same VA — the loader's table shares them by lifetime).
pub const NET_POOL_WINDOW: u64 = 0x0000_0002_2000_0000;

/// How many datagram slots the pool keeps (each one order-0 page: a
/// datagram is under 1472 bytes, the page 4096 — one slot per
/// datagram, always).
pub const NET_SLOTS: usize = 8;

/// One slot's bytes (a pool page).
pub const SLOT_BYTES: usize = 4096;

/// The frame book: one bit per slot, 1 = free (the srv-net `FrameBook`
/// twin — single-threaded by the auth server's own discipline, no CAS).
pub struct NetBook {
    free: u64,
    count: usize,
}

impl NetBook {
    /// The mask is one word.
    pub const MAX: usize = 64;

    /// A book of `count` free slots.
    pub fn new(count: usize) -> Self {
        debug_assert!(count <= Self::MAX);
        let all_free = if count >= 64 {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        Self { free: all_free, count }
    }

    /// The first free slot (first-fit — the oldest frame recycles
    /// first); `None` — the book is exhausted (the honest refusal).
    pub fn take(&mut self) -> Option<usize> {
        if self.free == 0 {
            return None;
        }
        let slot = self.free.trailing_zeros() as usize;
        if slot >= self.count {
            return None;
        }
        self.free &= !(1 << slot);
        Some(slot)
    }

    /// Returns a slot to the book.
    pub fn put(&mut self, slot: usize) {
        debug_assert!(slot < self.count);
        self.free |= 1 << slot;
    }

    /// Whether every slot is out (the exhaustion probe).
    pub fn is_empty(&self) -> bool {
        self.free == 0
    }
}

/// The frame plane the transport walks: slot ↔ cap ↔ bytes. The real
/// half is [`NetPool`] (pool pages mapped at the window); the host
/// tests drive their own book (the seam's own rule — the trait and the
/// fakes live together).
pub trait FramePlane {
    /// Takes a slot for one datagram's flight; `None` — exhausted.
    fn take(&mut self) -> Option<usize>;
    /// Returns the slot (the datagram is done).
    fn put(&mut self, slot: usize);
    /// The slot's frame cap — the word that rides the cap train.
    fn cap(&self, slot: usize) -> u64;
    /// Writes the outgoing datagram into the slot (all-or-nothing: a
    /// datagram past the plane's ceiling refuses before any wire word).
    fn write(&mut self, slot: usize, bytes: &[u8]) -> Result<(), u64>;
    /// Reads the incoming datagram (the server wrote the slot through
    /// the conveyed cap — the RECV reply's `len` bounds it).
    fn read(&self, slot: usize, len: usize, out: &mut [u8]) -> Result<(), u64>;
}

/// The real frame pool: `NET_SLOTS` order-0 pages drawn from the boot
/// tranche's `ROLE_POOL` (a conveyed reference — `mem_alloc_kind`'s
/// Ref form) and mapped read-write at this server's own window.
///
/// **Runs only on the nomad target** (the draw and the map are
/// syscalls); the book discipline is pure and host-tested.
pub struct NetPool {
    book: NetBook,
    caps: [u64; NET_SLOTS],
}

impl NetPool {
    /// Draws and maps the pool's pages. **Target only.**
    pub fn new(pool_cap: u64, as_cap: u64) -> Result<Self, u64> {
        let mut caps = [0u64; NET_SLOTS];
        for slot in 0..NET_SLOTS {
            let frame = match nomad::mem::mem_alloc_kind(
                CapHandle(pool_cap as usize),
                CapKind::Ref,
                0,
            ) {
                nomad::SysResult::Ok(h) => h as u64,
                nomad::SysResult::Err(c) => return Err(c as u64),
            };
            let va = NET_POOL_WINDOW + slot as u64 * SLOT_BYTES as u64;
            match nomad::mem::mem_map(
                CapHandle(frame as usize),
                CapKind::Owned,
                CapHandle(as_cap as usize),
                CapKind::Ref,
                va as usize,
                nomad::cap::Rights::READ.union(nomad::cap::Rights::WRITE),
            ) {
                nomad::SysResult::Ok(_) => {}
                nomad::SysResult::Err(c) => return Err(c as u64),
            }
            caps[slot] = frame;
        }
        Ok(Self { book: NetBook::new(NET_SLOTS), caps })
    }
}

impl FramePlane for NetPool {
    fn take(&mut self) -> Option<usize> {
        self.book.take()
    }

    fn put(&mut self, slot: usize) {
        self.book.put(slot)
    }

    fn cap(&self, slot: usize) -> u64 {
        self.caps[slot]
    }

    fn write(&mut self, slot: usize, bytes: &[u8]) -> Result<(), u64> {
        if bytes.len() > SLOT_BYTES || bytes.len() as u64 > MAX_DGRAM {
            return Err(E_TOO_LARGE);
        }
        // SAFETY: the slot's page is this pool's own live RW mapping
        // (drawn and mapped at bring-up, alive for the process's life);
        // the length is bounded by the check above.
        unsafe {
            let va = NET_POOL_WINDOW + slot as u64 * SLOT_BYTES as u64;
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                va as *mut u8,
                bytes.len(),
            );
        }
        Ok(())
    }

    fn read(&self, slot: usize, len: usize, out: &mut [u8]) -> Result<(), u64> {
        if len > SLOT_BYTES || out.len() < len {
            return Err(E_BAD_ARGS);
        }
        // SAFETY: as `write` — the pool's own live mapping, bounded.
        unsafe {
            let va = NET_POOL_WINDOW + slot as u64 * SLOT_BYTES as u64;
            core::ptr::copy_nonoverlapping(va as *const u8, out.as_mut_ptr(), len);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The call seam
// ---------------------------------------------------------------------------

/// One NSOCK request through the session plane: the shaped request's
/// data words ride `r2..r5`, the datagram's frame cap rides the cap
/// train (`u64::MAX` = the void word — no cap), the shaped reply's
/// words come back `r2..r5`. `Err` — the session refused (a dead
/// lane; the caller maps it to its own unreachable word).
pub trait NsCall {
    fn call(&mut self, req: &Request, frame_cap: u64) -> Result<Reply, u64>;
}

/// The no-cap word (the session plane's void cap — nomad's own).
const VOID: u64 = u64::MAX;

/// Where the real client's conversation ring maps (one 8 KiB ring per
/// session — below the pool window, clear of every fixed window this
/// server keeps).
pub const NS_RING_VA: u64 = 0x0000_0002_3000_0000;

/// The real call half: one [`ClientSession`] to srv-net's doorbell,
/// connected once at bring-up (the conveyed shape — the tranche's
/// `ROLE_SERVICE` grant under `netsockabi::NET_SERVICE_BRAND`, the
/// `ROLE_POOL` and self-AS refs the tranche also carries).
///
/// **Runs only on the nomad target.**
pub struct NsClient {
    session: RefCell<ClientSession>,
    /// The correlation word every request echoes (one lane, one
    /// counter — the session's own `seq` rides the wire's rings).
    tag: core::cell::Cell<u64>,
}

impl NsClient {
    /// Connects the session. `doorbell` — the minted sender of srv-net
    /// (the connect grant); `pool`/`as_cap` — this server's conveyed
    /// pool and self-AS. **Target only.**
    pub fn new(
        doorbell: CapHandle,
        pool: CapHandle,
        as_cap: CapHandle,
    ) -> Result<Self, u64> {
        let session = ClientSession::connect_conveyed(
            doorbell,
            CapKind::Ref,
            pool,
            as_cap,
            NS_RING_VA as usize,
        )
        .map_err(|_| 0x1E0u64)?;
        Ok(Self {
            session: RefCell::new(session),
            tag: core::cell::Cell::new(1),
        })
    }
}

impl NsCall for NsClient {
    fn call(&mut self, req: &Request, frame_cap: u64) -> Result<Reply, u64> {
        let tag = self.tag.get().wrapping_add(1) & 0xFFFF_FFFF;
        self.tag.set(tag);
        let data = Request { tag, ..*req }.data();
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = data[0];
        msg.r[2] = data[1];
        msg.r[3] = data[2];
        msg.r[4] = data[3];
        // The frame rides the train as a fresh one-shot REF minted from
        // the pool's OWNED cap (READ|WRITE for the copy, MAP for the
        // stack's scratch mapping, TRANSFER for the move) — the
        // session's train MOVES refs out of the REF table, so the
        // owned handle itself never travels (polygon 2026-12-06: the
        // owned handle sent as a REF answered CAP_NOT_FOUND on authrem,
        // and on srv-auth it moved a foreign REF of the same index).
        // The stack destroys the moved REF after its copy; a refused
        // call shepherds it home here (srv-net's `client.rs`
        // `mint_frame_ref` is the same discipline).
        let mut caps = [CapHandle(VOID as usize); 4];
        let mut minted = None;
        if frame_cap != VOID {
            let reference = match nomad::cap::cap_mint(
                CapHandle(frame_cap as usize),
                CapKind::Owned,
                nomad::cap::Rights::READ
                    .union(nomad::cap::Rights::WRITE)
                    .union(nomad::cap::Rights::MAP)
                    .union(nomad::cap::Rights::TRANSFER),
                0,
            ) {
                nomad::SysResult::Ok(h) => h,
                nomad::SysResult::Err(_) => return Err(0x1E3),
            };
            caps[0] = CapHandle(reference);
            minted = Some(reference);
        }
        let mut reply_caps = [CapHandle(VOID as usize); 4];
        let mut session = self.session.borrow_mut();
        let r0 = match session.call(&mut msg, &caps, &mut reply_caps) {
            Ok(r0) => r0,
            Err(_) => {
                // Not moved (or already gone — the destroy then
                // answers NotFound, harmless).
                if let Some(reference) = minted {
                    let _ = nomad::cap::cap_destroy(CapHandle(reference));
                }
                return Err(0x1E1);
            }
        };
        if r0 != 0 {
            // The invocation itself refused (the reply's own status
            // rides the data words; r0 is the transport's word).
            return Err(0x1E2);
        }
        Ok(Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]]))
    }
}

// ---------------------------------------------------------------------------
// The datagram transport
// ---------------------------------------------------------------------------

/// The roundtrip deadline (ms). srv-net's loop parks on a 100 ms
/// period; 500 ms was the old ceiling, but the NSOCK chain of one
/// exchange (B: rx → POLL → RECV → SEND_TO, A: rx → POLL) is an
/// estimated 4–6 srv-net periods (2026-12-06 review) — a late answer
/// would degrade a live server to the local store. 2 s now; past it
/// the server is unreachable, the
/// caller degrades (never a silent hang).
pub const RECV_TIMEOUT_MS: u64 = 2000;

/// The client lane's source port — this module's own constant (one
/// lane per server: srv-auth dials out from here; the KDC lane rides
/// the same discipline on the destination's port).
pub const SRC_PORT: u16 = 4465;

/// The clock the transport reads (ms since boot — the same word the
/// AUTHR window checks): `TIME_NOW / 1_000_000` on the target.
fn target_now_ms() -> u64 {
    // TIME_NOW is the kernel's TSC scale (ticks), not ns — TIME_FREQ
    // converts (polygon 2026-12-06: the old `/ 1_000_000` read a 2 GHz
    // TSC as ns, so every deadline ran at half speed).
    match (nomad::time::time_now(), nomad::time::time_freq()) {
        (nomad::SysResult::Ok(ticks), nomad::SysResult::Ok(freq)) if freq != 0 => {
            (ticks as u128 * 1000 / freq as u128) as u64
        }
        _ => 0,
    }
}

/// Why a roundtrip refused — the caller's own words (the transport
/// keeps the AUTHR client's mapping table small).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NsError {
    /// The pool is exhausted (no slot for the datagram).
    NoSlot,
    /// The datagram is past the plane's ceiling.
    TooLarge,
    /// The lane refused (a dead dial, a foreign handle).
    BadLane,
    /// The receive never answered within the deadline.
    Timeout,
}

impl NsError {
    /// The seam's word (the AUTHR client maps it to its own
    /// unreachable marker).
    pub const fn word(self) -> u64 {
        match self {
            NsError::NoSlot => E_REFUSED,
            NsError::TooLarge => E_TOO_LARGE,
            NsError::BadLane => E_BAD_HANDLE,
            NsError::Timeout => E_EMPTY,
        }
    }
}

/// The NSOCK datagram transport — one `AuthrTransport` lane: a lazy
/// `DIAL` (the first roundtrip dials; the lane stays for the gate's
/// life), then `SEND` the outgoing datagram out of a pool slot and
/// poll/receive the answer into the same slot, yielding between polls
/// (the target's own discipline — the host tests' clock runs the
/// deadline without the yield).
pub struct NsTransport<S: NsCall, P: FramePlane> {
    calls: S,
    frames: P,
    /// The lane's destination (the AUTHR server's `dst_ip:dst_port`;
    /// the KDC lane is the same class on port 88).
    dst_ip: u64,
    dst_port: u16,
    /// The dialed lane's handle — `None` until the first roundtrip.
    handle: Option<u64>,
    /// The clock the deadline reads (the target's `TIME_NOW`; the
    /// host tests inject their own).
    clock: fn() -> u64,
}

impl<S: NsCall, P: FramePlane> NsTransport<S, P> {
    /// A transport over the call seam and the frame plane, aimed at
    /// `dst_ip:dst_port`, the deadline on the target's clock.
    pub fn new(calls: S, frames: P, dst_ip: u64, dst_port: u16) -> Self {
        Self { calls, frames, dst_ip, dst_port, handle: None, clock: target_now_ms }
    }

    /// The transport with an injected clock (the host tests' own word
    /// — the deadline walk stays pure).
    pub fn with_clock(calls: S, frames: P, dst_ip: u64, dst_port: u16, clock: fn() -> u64) -> Self {
        Self { calls, frames, dst_ip, dst_port, handle: None, clock }
    }

    /// The lazy dial: bind this module's source port, aim at the lane's
    /// destination. The handle stays for the transport's life (one
    /// lane per server — the AUTHR shape).
    fn dial(&mut self) -> Result<u64, NsError> {
        let req = Request::dial(0, self.dst_ip, self.dst_port as u64, SRC_PORT as u64);
        match self.calls.call(&req, VOID) {
            Ok(reply) if reply.status == netsockabi::NS_OK && reply.r0 != NO_HANDLE => {
                Ok(reply.r0)
            }
            _ => Err(NsError::BadLane),
        }
    }

    /// The readiness probe of the lane's handle.
    fn poll(&mut self, handle: u64) -> Result<bool, NsError> {
        let req = Request::poll(0, handle);
        match self.calls.call(&req, VOID) {
            Ok(reply) if reply.status == netsockabi::NS_OK => Ok(reply.r0 != 0),
            _ => Err(NsError::BadLane),
        }
    }
}

impl<S: NsCall, P: FramePlane> AuthrTransport for NsTransport<S, P> {
    fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64> {
        if out.len() > DGRAM_MAX || out.is_empty() {
            return Err(NsError::TooLarge.word());
        }
        // The lazy lane: dial at the first word.
        let handle = match self.handle {
            Some(h) => h,
            None => match self.dial() {
                Ok(h) => {
                    self.handle = Some(h);
                    h
                }
                Err(e) => return Err(e.word()),
            },
        };
        // One datagram, one slot: the outgoing bytes in, the answer
        // back through the same page.
        let Some(slot) = self.frames.take() else {
            return Err(NsError::NoSlot.word());
        };
        let verdict = (|| -> Result<usize, u64> {
            self.frames.write(slot, out).map_err(|w| w)?;
            let cap = self.frames.cap(slot);
            // SEND: the datagram rides the conveyed frame.
            let send = Request::send(0, handle, out.len() as u64);
            match self.calls.call(&send, cap) {
                Ok(reply) if reply.status == netsockabi::NS_OK => {}
                _ => return Err(NsError::BadLane.word()),
            }
            // The receive: poll, yield, poll — until the deadline.
            let deadline = (self.clock)().saturating_add(RECV_TIMEOUT_MS);
            loop {
                match self.poll(handle) {
                    Ok(true) => break,
                    Ok(false) => {
                        if (self.clock)() >= deadline {
                            return Err(NsError::Timeout.word());
                        }
                        // The target's cheap preemption point; the host
                        // tests' clock runs the deadline without it.
                        #[cfg(target_os = "none")]
                        let _ = nomad::task::task_yield();
                        #[cfg(not(target_os = "none"))]
                        core::hint::spin_loop();
                    }
                    Err(e) => return Err(e.word()),
                }
            }
            let recv = Request::recv(0, handle, in_buf.len() as u64);
            match self.calls.call(&recv, cap) {
                Ok(reply) if reply.status == netsockabi::NS_OK && reply.r0 != 0 => {
                    let len = reply.r0 as usize;
                    if len > in_buf.len() {
                        return Err(E_TOO_LARGE);
                    }
                    self.frames.read(slot, len, in_buf).map_err(|w| w)?;
                    Ok(len)
                }
                Ok(reply) if reply.status == netsockabi::NS_OK => Err(E_BAD_ARGS),
                Ok(_) => Err(E_EMPTY),
                Err(_) => Err(NsError::BadLane.word()),
            }
        })();
        // The slot goes back whatever came (the book's own discipline).
        self.frames.put(slot);
        verdict
    }

    fn now_ms(&self) -> u64 {
        (self.clock)()
    }
}

// ---------------------------------------------------------------------------
// Host tests: the book's discipline and the transport over the fake
// (the house rule — the seams and their fakes together)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use netsockabi::{NS_OP_CLOSE, NS_OP_DIAL, NS_OP_POLL, NS_OP_RECV, NS_OP_SEND};
    use std::vec::Vec;
    use std::vec;

    /// The fake frame plane: the slots' bytes in host memory, the caps
    /// their slot ids (the tests' own book).
    struct FakeFrames {
        slots: [[u8; SLOT_BYTES]; NET_SLOTS],
        free: NetBook,
    }

    impl FakeFrames {
        fn new() -> Self {
            Self { slots: [[0; SLOT_BYTES]; NET_SLOTS], free: NetBook::new(NET_SLOTS) }
        }
    }

    impl FramePlane for FakeFrames {
        fn take(&mut self) -> Option<usize> {
            self.free.take()
        }
        fn put(&mut self, slot: usize) {
            self.free.put(slot)
        }
        fn cap(&self, slot: usize) -> u64 {
            0x1000 + slot as u64
        }
        fn write(&mut self, slot: usize, bytes: &[u8]) -> Result<(), u64> {
            if bytes.len() > SLOT_BYTES {
                return Err(E_TOO_LARGE);
            }
            self.slots[slot][..bytes.len()].copy_from_slice(bytes);
            Ok(())
        }
        fn read(&self, slot: usize, len: usize, out: &mut [u8]) -> Result<(), u64> {
            if len > SLOT_BYTES || out.len() < len {
                return Err(E_BAD_ARGS);
            }
            out[..len].copy_from_slice(&self.slots[slot][..len]);
            Ok(())
        }
    }

    /// The scripted calls seam: every request logged, every answer
    /// from the script (the fake's own book, the house rule).
    struct FakeCalls {
        log: Vec<Request>,
        script: Vec<Result<Reply, u64>>,
    }

    impl NsCall for FakeCalls {
        fn call(&mut self, req: &Request, _frame_cap: u64) -> Result<Reply, u64> {
            self.log.push(*req);
            match self.script.remove(0) {
                Ok(reply) => Ok(reply),
                Err(word) => Err(word),
            }
        }
    }

    #[test]
    fn the_book_hands_out_returns_and_exhausts() {
        let mut book = NetBook::new(NET_SLOTS);
        for i in 0..NET_SLOTS {
            assert_eq!(book.take(), Some(i), "first-fit hands the oldest slot");
        }
        assert!(book.is_empty(), "the book is exhausted");
        assert_eq!(book.take(), None, "exhaustion is the honest refusal");
        // The returned slot recycles first.
        book.put(3);
        assert_eq!(book.take(), Some(3));
        // A short book stays honest past its count.
        let mut two = NetBook::new(2);
        assert_eq!(two.take(), Some(0));
        assert_eq!(two.take(), Some(1));
        assert_eq!(two.take(), None);
    }

    #[test]
    fn the_pool_frame_plane_is_all_or_nothing() {
        let mut frames = FakeFrames::new();
        let slot = frames.take().unwrap();
        // The write and the read through the cap's own slot.
        assert!(frames.write(slot, b"HELLO-AUTHR").is_ok());
        let mut back = [0u8; 16];
        assert!(frames.read(slot, 11, &mut back).is_ok());
        assert_eq!(&back[..11], b"HELLO-AUTHR");
        // Overlong writes refuse before any wire word; short reads
        // refuse the geometry.
        assert_eq!(frames.write(slot, &[0u8; SLOT_BYTES + 1]).unwrap_err(), E_TOO_LARGE);
        let mut small = [0u8; 4];
        assert_eq!(frames.read(slot, 11, &mut small).unwrap_err(), E_BAD_ARGS);
    }

    /// The happy path's script: DIAL answers a handle, SEND accepts,
    /// POLL answers ready, RECV answers the datagram.
    fn happy_script() -> Vec<Result<Reply, u64>> {
        vec![
            Ok(Reply::ok(0, 7, 0)),      // DIAL → handle 7
            Ok(Reply::ok(0, 0, 0)),      // SEND
            Ok(Reply::ok(0, 1, 0)),      // POLL → ready
            Ok(Reply::ok(0, 5, 0)),      // RECV → len 5
        ]
    }

    #[test]
    fn the_transport_walks_dial_send_poll_recv() {
        let calls = FakeCalls { log: Vec::new(), script: happy_script() };
        let frames = FakeFrames::new();
        // A scriptable clock: parked at one word (no deadline race).
        static NOW: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1_000);
        let clock = || NOW.load(core::sync::atomic::Ordering::Relaxed);
        let mut tp = NsTransport::with_clock(
            calls,
            frames,
            netsockabi::ip_pack(10, 0, 0, 2),
            authrabi::PORT,
            clock,
        );
        let mut in_buf = [0u8; DGRAM_MAX];
        let n = tp.roundtrip(b"HELLO", &mut in_buf).expect("the happy path answers");
        // The fake's answer rides the same slot the outgoing words
        // wrote (the fake's echo book — the RECV script's len).
        assert_eq!(&in_buf[..n], b"HELLO");
        // The wire's own words, in the walk's order.
        let log = &tp.calls.log;
        assert_eq!(log[0].op, NS_OP_DIAL);
        assert_eq!((log[0].a0, log[0].a1 & 0xFFFF_FFFF, log[0].a1 >> 32),
            (netsockabi::ip_pack(10, 0, 0, 2), authrabi::PORT as u64, SRC_PORT as u64));
        assert_eq!(log[1].op, NS_OP_SEND);
        assert_eq!(log[1].a0, 7);
        assert_eq!(log[2].op, NS_OP_POLL);
        assert_eq!(log[3].op, NS_OP_RECV);
        // The lane is dialed once: the second roundtrip rides it.
        tp.calls.script = happy_script()[1..].to_vec();
        let _ = tp.roundtrip(b"AGAIN", &mut in_buf).expect("the lane stays");
        assert_eq!(tp.calls.log[4].op, NS_OP_SEND, "no second DIAL");
    }

    #[test]
    fn the_timeout_is_the_unreachable_word() {
        // POLL never answers ready: the deadline walks, the transport
        // refuses — the client's degrade marker.
        let script: Vec<Result<Reply, u64>> = vec![
            Ok(Reply::ok(0, 7, 0)),  // DIAL
            Ok(Reply::ok(0, 0, 0)),  // SEND
        ]
        .into_iter()
        .chain(std::iter::repeat(Ok(Reply::ok(0, 0, 0)) /* POLL: not ready */).take(64))
        .collect();
        let calls = FakeCalls { log: Vec::new(), script };
        let frames = FakeFrames::new();
        // A walking clock: 100 ms per poll — the 500 ms deadline lands
        // on the fifth look.
        static TICK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let clock = || TICK.fetch_add(100, core::sync::atomic::Ordering::Relaxed) + 100;
        let mut tp = NsTransport::with_clock(
            calls,
            frames,
            netsockabi::ip_pack(10, 0, 0, 2),
            authrabi::PORT,
            clock,
        );
        let mut in_buf = [0u8; DGRAM_MAX];
        assert_eq!(
            tp.roundtrip(b"HELLO", &mut in_buf).unwrap_err(),
            NsError::Timeout.word()
        );
        // The slot went back (the book survived the timeout).
        assert!(tp.frames.free.take().is_some());
    }

    #[test]
    fn a_dead_lane_and_a_foreign_handle_refuse() {
        // The DIAL itself refuses: no lane, no roundtrip.
        let calls = FakeCalls {
            log: Vec::new(),
            script: vec![Ok(Reply::err(0, E_REFUSED))],
        };
        let mut tp = NsTransport::with_clock(
            calls,
            FakeFrames::new(),
            netsockabi::ip_pack(10, 0, 0, 2),
            authrabi::PORT,
            || 0,
        );
        let mut in_buf = [0u8; DGRAM_MAX];
        assert_eq!(tp.roundtrip(b"X", &mut in_buf).unwrap_err(), NsError::BadLane.word());
        // A foreign handle: the seam's own refusal word comes back.
        let calls = FakeCalls {
            log: Vec::new(),
            script: vec![
                Ok(Reply::ok(0, 7, 0)),           // DIAL
                Ok(Reply::err(0, E_BAD_HANDLE)),  // SEND refuses the foreign lane
            ],
        };
        let mut tp = NsTransport::with_clock(
            calls,
            FakeFrames::new(),
            netsockabi::ip_pack(10, 0, 0, 2),
            authrabi::PORT,
            || 0,
        );
        assert_eq!(tp.roundtrip(b"X", &mut in_buf).unwrap_err(), NsError::BadLane.word());
    }

    #[test]
    fn the_deadline_constant_is_the_documented_two_seconds() {
        assert_eq!(RECV_TIMEOUT_MS, 2000);
        assert_eq!(SRC_PORT, 4465);
        assert_eq!(NS_OP_CLOSE, 4, "the v1 opcodes stay frozen");
    }
}
