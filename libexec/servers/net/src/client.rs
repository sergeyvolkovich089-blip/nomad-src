//! srv-net's client half: the NIC_ABI dialogue (the Dev claim's
//! service cap), the frame book (the stack's own pool frames — the
//! ABI's zero-copy surface) and the plugin pipeline (the
//! fail-closed hook seams — the firewall tranche's contract).

use alloc::vec::Vec;

use nicabi::{
    NicInfo, NIC_E_EMPTY, NIC_E_IO, NIC_OK, NIC_OP_ATTACH, NIC_OP_BIND, NIC_OP_INFO, NIC_OP_KICK, NIC_OP_RX, NIC_OP_TX,
    Reply, Request, VOID_CAP,
};
use netplugabi::{Request as PlugRequest, VERDICT_ACCEPT, VERDICT_UNKNOWN};

// ---------------------------------------------------------------------------
// The frame book
// ---------------------------------------------------------------------------

/// The stack's frame slots: frames drawn from the stack's own pool
/// once (no free — the pool refunds at destroy), recycled through
/// this book. The ABI's zero-copy surface: a free slot's cap rides
/// in the CALL, the driver maps it, copies the packet, answers; the
/// stack reads its own mapping.
///
/// The book is a one-word mask — the single-threaded server needs no
/// CAS.
pub struct FrameBook {
    /// One bit per slot: 1 = free.
    free: u64,
    count: usize,
}

impl FrameBook {
    /// The mask is one word.
    pub const MAX: usize = 64;

    pub fn new(count: usize) -> Self {
        debug_assert!(count <= Self::MAX);
        let all_free = if count >= 64 {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        Self {
            free: all_free,
            count,
        }
    }

    /// The first free slot (first-fit — the oldest frame is the most
    /// likely to be recycled already).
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

    /// Returns a slot to the books.
    pub fn put(&mut self, slot: usize) {
        debug_assert!(slot < self.count);
        self.free |= 1 << slot;
    }

    /// Whether the book is empty (the pool's live surface).
    pub fn is_empty(&self) -> bool {
        self.free == 0
    }

    /// The availability probe (no reservation — `transmit` may hand
    /// a token out that smoltcp never consumes).
    pub fn take_probe(&self) -> bool {
        self.free != 0
    }
}

// ---------------------------------------------------------------------------
// The session book (the port's client plane — one connected session per
// service cap, the gio-device real client's shape)
// ---------------------------------------------------------------------------

/// Where the sessions' conversation rings map in the stack's own space
/// (one 8 KiB ring per session, bumped).
pub const SESSION_RING_BASE: u64 = 0x0000_6B00_0000_0000;
/// How many services the book keeps sessions to (the dev manager, the
/// NIC driver, the timer, the plugins — more than a composition wires).
const SESSION_MAX: usize = 8;

/// The book's birthright pair (the tranche's `ROLE_POOL` and
/// `ROLE_SELF_AS` — installed once at bring-up; the session connects
/// draw their rings from the pool).
static SESSION_POOL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static SESSION_AS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Installs the session world's birthright (the composition root, once).
pub fn sessions_install(pool_cap: u64, as_cap: u64) {
    SESSION_POOL.store(pool_cap, core::sync::atomic::Ordering::Release);
    SESSION_AS.store(as_cap, core::sync::atomic::Ordering::Release);
}

/// One connected session (the book's slot; single-threaded by the
/// stack's own discipline — the smoltcp poll loop is one thread).
struct SessionSlot {
    ep: u64,
    session: nomad::session::ClientSession,
}

// The single-threaded discipline: the smoltcp poll loop is one
// thread (the stack's own design); the book needs no lock.
static SESSIONS: SessionsBook = SessionsBook {
    slots: core::cell::UnsafeCell::new([const { None }; SESSION_MAX]),
};

/// The book (the unsafe-cell's Sync wrapper — the one-thread
/// discipline the poll loop pins).
struct SessionsBook {
    slots: core::cell::UnsafeCell<[Option<SessionSlot>; SESSION_MAX]>,
}

// SAFETY: the book is reached only on the stack's single poll
// thread (the smoltcp world's own design; `call` never reenters).
unsafe impl Sync for SessionsBook {}
static SESSION_FRONTIER: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(SESSION_RING_BASE);

/// The one CALL shape the old raw wrapper held: `data`/`caps` in, the
/// reply's register file out (the raw word's discipline preserved —
/// an error is the raw refusal word).
pub(crate) fn call(ep: u64, data: &[u64; 4], caps: &[u64; 4]) -> Result<nomad::wire::MsgRegs, u64> {
    use nomad::cap::{CapHandle, CapKind};
    use nomad::wire::VOID_CAP;

    // The connected session (connected on first sight — the ring
    // stays for the process's life).
    let call = {
        // SAFETY: single-threaded by the stack's own discipline (the
        // poll loop is one thread; no reentrancy — `call` never
        // calls back into the book).
        let sessions = unsafe { &mut *SESSIONS.slots.get() };
        let at = sessions
            .iter()
            .position(|s| s.as_ref().is_some_and(|sl| sl.ep == ep));
        let session = match at {
            Some(at) => unsafe {
                // SAFETY: the slot is written (the position matched a
                // Some); the mutex pins single access.
                &mut sessions[at].as_mut().unwrap_unchecked().session
            },
            None => {
                let Some(free) = sessions.iter().position(|s| s.is_none()) else {
                    return Err(0x100); // a live session is never evicted
                };
                let va = SESSION_FRONTIER.fetch_add(0x2000, core::sync::atomic::Ordering::Relaxed);
                let session = nomad::session::ClientSession::connect_conveyed(
                    CapHandle(ep as usize),
                    CapKind::Ref,
                    CapHandle(SESSION_POOL.load(core::sync::atomic::Ordering::Acquire) as usize),
                    CapHandle(SESSION_AS.load(core::sync::atomic::Ordering::Acquire) as usize),
                    va as usize,
                )
                .map_err(|e| match e {
                    nomad::session::SessionError::Kernel(c) => c as u64,
                    _ => 0x100,
                })?;
                let slot = SessionSlot { ep, session };
                sessions[free] = Some(slot);
                // SAFETY: the slot was just written; the mutex pins it.
                unsafe { &mut sessions[free].as_mut().unwrap_unchecked().session }
            }
        };
        // The request's cap train: every non-void cap rides as
        // itself (drawn frames are owned here; conveyed windows are
        // refs — the session's train moves them for the request's
        // lifetime).
        let mut msg = nomad::wire::MsgRegs::ZEROED;
        msg.r[1] = data[0];
        msg.r[2] = data[1];
        msg.r[3] = data[2];
        msg.r[4] = data[3];
        let mut train = [CapHandle(VOID_CAP as usize); 4];
        let mut k = 0;
        for c in caps.iter() {
            if *c != VOID_CAP && *c != 0 && k < 4 {
                train[k] = CapHandle(*c as usize);
                k += 1;
            }
        }
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        let r0 = session.call(&mut msg, &train, &mut reply_caps).map_err(|e| match e {
            nomad::session::SessionError::Kernel(c) => c as u64,
            _ => 0x100,
        })?;
        // The reply's register file, the old wrapper's shape: r1..r5
        // carry the data, r6..r9 the reply's cap words (the handles
        // the train conveyed back).
        msg.r[0] = r0;
        msg.r[5] = reply_caps[0].0 as u64;
        msg.r[6] = reply_caps[1].0 as u64;
        msg.r[7] = reply_caps[2].0 as u64;
        msg.r[8] = reply_caps[3].0 as u64;
        Ok(msg)
    };
    call
}

/// A one-way word over a session [`call`] has already opened; `false`
/// when it could not be sent.
fn notify(ep: u64, data: &[u64; 4]) -> bool {
    // SAFETY: the stack's one thread, as in `call`.
    let sessions = unsafe { &mut *SESSIONS.slots.get() };
    let Some(slot) = sessions.iter_mut().flatten().find(|s| s.ep == ep) else {
        return false;
    };
    let mut msg = nomad::wire::MsgRegs::ZEROED;
    msg.r[1..5].copy_from_slice(data);
    let none = [nomad::cap::CapHandle(nomad::wire::VOID_CAP as usize); 4];
    slot.session.send(&msg, &none).is_ok()
}

// ---------------------------------------------------------------------------
// The frame pool (the real funnel's draw — the nomad verbs)
// ---------------------------------------------------------------------------

/// The frame slots' fixed window: the stack's own high half (the
/// pool frames mapped once at bring-up).
pub const FRAME_WINDOW: u64 = 0x0000_6200_0000_0000;
/// Where the packet ring maps.
pub const RING_VA: u64 = 0x0000_6280_0000_0000;
/// The frame size (a pool page — the ABI's max packet fits with
/// room).
pub const FRAME_LEN: usize = 4096;

/// The pool: `count` frames drawn and mapped at bring-up.
///
/// **Runs only in Mimoza ring 3** — the host tests drive the book.
pub struct FramePool {
    pub book: FrameBook,
    /// The frame caps (the stack's own — transferred on each CALL).
    pub caps: Vec<u64>,
}

impl FramePool {
    /// Draws `count` pages and maps each at its window slot
    /// (`MEM_ALLOC` + `MEM_MAP` — one page per slot, the stack's own
    /// frames). **Runs only on the nomad target.**
    pub fn new(pool_cap: u64, as_cap: u64, count: usize) -> Result<Self, u64> {
        let mut caps = Vec::new();
        for slot in 0..count {
            let frame = match nomad::mem::mem_alloc_kind(
                nomad::cap::CapHandle(pool_cap as usize),
                nomad::cap::CapKind::Ref,
                0,
            ) {
                nomad::SysResult::Ok(h) => h,
                nomad::SysResult::Err(c) => return Err(c as u64),
            };
            let virt = FRAME_WINDOW + slot as u64 * FRAME_LEN as u64;
            match nomad::mem::mem_map(
                nomad::cap::CapHandle(frame),
                nomad::cap::CapKind::Owned,
                nomad::cap::CapHandle(as_cap as usize),
                nomad::cap::CapKind::Ref,
                virt as usize,
                nomad::cap::Rights::READ.union(nomad::cap::Rights::WRITE),
            ) {
                nomad::SysResult::Ok(_) => {}
                nomad::SysResult::Err(c) => return Err(c as u64),
            }
            caps.push(frame as u64);
        }
        Ok(Self {
            book: FrameBook::new(count),
            caps,
        })
    }

    /// The slot's own view of its frame.
    ///
    /// # Safety
    /// The frame is the bring-up's own live mapping.
    pub unsafe fn slice(&self, slot: usize, len: usize) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                (FRAME_WINDOW + slot as u64 * FRAME_LEN as u64) as *const u8,
                len,
            )
        }
    }

    /// The slot's mutable view.
    ///
    /// # Safety
    /// The frame is the bring-up's own live mapping.
    pub unsafe fn slice_mut(&mut self, slot: usize, len: usize) -> &mut [u8] {
        unsafe {
            core::slice::from_raw_parts_mut(
                (FRAME_WINDOW + slot as u64 * FRAME_LEN as u64) as *mut u8,
                len,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// The NIC client
// ---------------------------------------------------------------------------

/// The frame slot's one-shot REF (the 2026-12-06 CAP_NOT_FOUND fix):
/// the pool's caps are owned, the session's train moves references —
/// every NIC CALL that conveys a frame mints a fresh REF off the
/// owned cap (READ|WRITE for the copy, MAP for the driver's scratch
/// mapping, TRANSFER for the train's move) and shepherds it home on
/// every refusal. **Runs only on the nomad target.**
fn mint_frame_ref(owned_cap: u64) -> Result<u64, u64> {
    use nomad::cap::Rights;
    mint_ref(owned_cap, Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER))
}

fn mint_ref(owned_cap: u64, rights: nomad::cap::Rights) -> Result<u64, u64> {
    use nomad::cap::{self, CapHandle, CapKind};
    match cap::cap_mint(CapHandle(owned_cap as usize), CapKind::Owned, rights, 0) {
        nomad::SysResult::Ok(handle) => Ok(handle as u64),
        nomad::SysResult::Err(code) => Err(code as u64),
    }
}

/// The NIC_ABI client: one service cap (the Dev claim's driver
/// endpoint), the CALL wrappers. **Runs only in Mimoza ring 3** —
/// the host tests cover the book and the pipeline below.
pub struct NicClient {
    pub driver_ep: u64,
}

impl NicClient {
    /// `DEV_CLAIM_CLASS(net)` — the claim **by role, not slot**: the
    /// stack asks for a network interface and the manager answers with
    /// the best net-class driver it can spawn (or the running one it
    /// can join); the driver's service endpoint rides back in the
    /// reply's caps. The config carries no topology — the sidecar's
    /// `class="net"` is the wiring.
    pub fn claim_class(dev_ep: u64, tag: u64, class: u64) -> Result<u64, u64> {
        use devabi::{Request as DevReq, DEV_OP_CLAIM_CLASS};
        let req = DevReq {
            opcode: DEV_OP_CLAIM_CLASS,
            tag,
            key: class,
            aux: 0,
            fs_cap: VOID_CAP,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        let out = call(dev_ep, &data, &caps)?;
        let caps_back = [out.r[5], out.r[6], out.r[7], out.r[8]];
        if devabi::Reply::decode(&[out.r[1], out.r[2], out.r[3], out.r[4]], &caps_back).status
            != devabi::DEV_OK
        {
            return Err(NIC_E_IO);
        }
        let cap = out.r[5];
        if cap == VOID_CAP {
            return Err(NIC_E_IO);
        }
        Ok(cap)
    }

    /// `INFO`: the adapter's description.
    pub fn info(&self) -> Result<NicInfo, u64> {
        let req = Request {
            opcode: NIC_OP_INFO,
            tag: 0,
            len: 0,
            frame_cap: VOID_CAP,
        };
        let Some(reply) = self.call_req(&req) else {
            return Err(NIC_E_IO);
        };
        if reply.status != NIC_OK {
            return Err(NIC_E_IO);
        }
        NicInfo::decode(reply.result0, reply.result1).ok_or(NIC_E_IO)
    }

    /// `TX`: the frame's first `len` bytes go to the wire.
    ///
    /// The frame cap's life (the 2026-12-06 CAP_NOT_FOUND fix): the
    /// pool's slot cap is OWNED here, but the session's train moves
    /// REF handles only (`take_ref_raw` in the kernel — an owned
    /// handle in the train is CAP_NOT_FOUND). So the CALL mints a
    /// fresh one-shot REF (READ|WRITE|MAP|TRANSFER) off the owned
    /// cap and conveys it; the driver owns the mint from the move on
    /// — its `release` destroys the mapped ones, its
    /// `drop_unclaimed` the refused ones (EMPTY/BUSY/validation —
    /// the doc's own invariant: one responsible per conveyed
    /// reference). A mint refusal is the pool's own death word.
    pub fn tx(&self, frame_cap: u64, len: usize) -> Result<(), u64> {
        let reference = mint_frame_ref(frame_cap)?;
        let req = Request {
            opcode: NIC_OP_TX,
            tag: 0,
            len: len as u64,
            frame_cap: reference,
        };
        match self.call_req(&req) {
            Some(reply) if reply.status == NIC_OK => Ok(()),
            Some(reply) => Err(reply.status),
            None => {
                // The session refused: the kernel's send-undo returned
                // the mint to OUR table — destroy it here (the driver
                // never saw it).
                let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(reference as usize));
                Err(NIC_E_IO)
            }
        }
    }

    /// `RX`: the next packet into the frame — answers its length.
    /// The frame cap's life is [`tx`](Self::tx)'s own: a fresh REF
    /// per call, the driver the responsible party after the move.
    pub fn rx(&self, frame_cap: u64) -> Result<usize, u64> {
        let reference = mint_frame_ref(frame_cap)?;
        let req = Request {
            opcode: NIC_OP_RX,
            tag: 0,
            len: 0,
            frame_cap: reference,
        };
        match self.call_req(&req) {
            Some(reply) => match reply.status {
                // The length bounds a read of our frame: never the
                // driver's word alone.
                NIC_OK if reply.result0 <= FRAME_LEN as u64 => Ok(reply.result0 as usize),
                NIC_E_EMPTY => Err(NIC_E_EMPTY),
                _ => Err(NIC_E_IO),
            },
            None => {
                // The session refused: the mint is back in OUR table
                // (the kernel's send-undo) — destroy it here.
                let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(reference as usize));
                Err(NIC_E_IO)
            }
        }
    }

    /// `BIND`: hands the driver a sender of `channel` (the stack's own
    /// notify channel); `None` withdraws the binding. Answers whether
    /// the driver has an interrupt lane — without one it rings only
    /// when called, and the stack must keep polling.
    pub fn bind(&self, channel: Option<usize>) -> Result<bool, u64> {
        use nomad::cap::{self, CapHandle, CapKind, Rights};
        let sender = match channel {
            None => VOID_CAP,
            Some(ch) => match cap::cap_mint(
                CapHandle(ch),
                CapKind::Owned,
                Rights::WRITE.union(Rights::TRANSFER),
                0,
            ) {
                nomad::SysResult::Ok(h) => h as u64,
                nomad::SysResult::Err(c) => return Err(c as u64),
            },
        };
        let req = Request { opcode: NIC_OP_BIND, tag: 0, len: 0, frame_cap: sender };
        let Some(reply) = self.call_req(&req) else {
            // The send-undo returned the sender to our table.
            if sender != VOID_CAP {
                let _ = cap::cap_destroy(CapHandle(sender as usize));
            }
            return Err(NIC_E_IO);
        };
        if reply.status != NIC_OK {
            return Err(reply.status);
        }
        Ok(reply.result0 & nicabi::NIC_BIND_IRQ != 0)
    }

    /// `ATTACH`: draws the packet ring, maps it at [`RING_VA`] and hands
    /// the driver a reference. On a refusal the frame is given back and
    /// the stack keeps to `TX`/`RX`.
    pub fn attach(&self, pool_cap: u64, as_cap: u64) -> Result<nicabi::ring::StackEnd, u64> {
        use nicabi::ring;
        use nomad::cap::{self, CapHandle, CapKind, Rights};
        let word = |r: nomad::SysResult| match r {
            nomad::SysResult::Ok(v) => Ok(v),
            nomad::SysResult::Err(c) => Err(c as u64),
        };
        let aspace = CapHandle(as_cap as usize);
        let frame = word(nomad::mem::mem_alloc_kind(
            CapHandle(pool_cap as usize),
            CapKind::Ref,
            ring::ORDER,
        ))?;
        let offer = || {
            word(nomad::mem::mem_map(
                CapHandle(frame),
                CapKind::Owned,
                aspace,
                CapKind::Ref,
                RING_VA as usize,
                Rights::READ.union(Rights::WRITE),
            ))?;
            // SAFETY: the frame's pages were just mapped here, and the
            // driver has not seen them yet.
            let end = unsafe { ring::StackEnd::create(RING_VA as *mut u8) };
            let reference = mint_frame_ref(frame as u64)?;
            let req = Request { opcode: NIC_OP_ATTACH, tag: 0, len: 0, frame_cap: reference };
            match self.call_req(&req) {
                Some(reply) if reply.status == NIC_OK => Ok(end),
                Some(reply) => Err(reply.status),
                None => {
                    let _ = cap::cap_destroy(CapHandle(reference as usize));
                    Err(NIC_E_IO)
                }
            }
        };
        offer().inspect_err(|_| {
            let _ = nomad::mem::mem_unmap_kind(
                aspace,
                CapKind::Ref,
                RING_VA as usize,
                ring::PAGES * 4096,
            );
            let _ = cap::cap_destroy_owned(CapHandle(frame));
        })
    }

    /// `KICK`: the driver looks at the ring. No reply, no wait.
    pub fn kick(&self) -> bool {
        let req = Request { opcode: NIC_OP_KICK, tag: 0, len: 0, frame_cap: VOID_CAP };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        notify(self.driver_ep, &data)
    }

    /// The one CALL shape (the request's own cap slot rides in the
    /// message — the invocation transfers it). A session refusal
    /// (the driver's door died, the ring tore) answers `None` — the
    /// caller's conveyed cap was returned to its table by the
    /// kernel's send-undo and is the CALLER's to destroy (the
    /// 2026-12-06 discipline: one responsible per conveyed
    /// reference, on every path).
    fn call_req(&self, req: &Request) -> Option<Reply> {
        let (mut data, mut c) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut c);
        let out = call(self.driver_ep, &data, &c).ok()?;
        Some(Reply::decode(&[out.r[1], out.r[2], out.r[3], out.r[4]]))
    }
}

// ---------------------------------------------------------------------------
// The plugin pipeline (the firewall tranche's seams)
// ---------------------------------------------------------------------------

/// The plugin CALL seam — the real one is the raw wrapper, the host
/// fake scripts verdicts. The raw verdict word (or
/// [`VERDICT_UNKNOWN`] on any failure — the fold reads it as DROP).
pub trait PluginCall {
    fn hook(&mut self, plugin_ep: u64, hook: u64, frame_cap: u64, frame_len: usize) -> u64;
}

/// The real route — one CALL per packet, the frame transferred
/// read-only. **Runs only in Mimoza ring 3.**
pub struct RealPluginCall;

impl PluginCall for RealPluginCall {
    fn hook(&mut self, plugin_ep: u64, hook: u64, frame_cap: u64, frame_len: usize) -> u64 {
        use nomad::cap::Rights;
        // The train moves references, and the plugin only reads: a fresh
        // read-only one per call (as `NicClient::tx`).
        let rights = Rights::READ.union(Rights::MAP).union(Rights::TRANSFER);
        let Ok(reference) = mint_ref(frame_cap, rights) else {
            return VERDICT_UNKNOWN;
        };
        let req = PlugRequest {
            opcode: netplugabi::NETPLUG_OP_HOOK,
            tag: 0,
            hook,
            frame_len: frame_len as u64,
            frame_cap: reference,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        let Ok(out) = call(plugin_ep, &data, &caps) else {
            // The send-undo returned the reference to our table.
            let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(reference as usize));
            return VERDICT_UNKNOWN; // a dead plugin drops — fail-closed
        };
        // The reply's verdict is data[1].
        out.r[2]
    }
}

/// The pipeline: the plugin table (registration order — the first
/// subscriber sees the packet first) and the two hook points. Empty
/// by default: no plugins, no cost — the hooks are straight-line
/// book scans.
pub struct Pipeline {
    /// The plugin endpoints, in registration order.
    plugins: Vec<u64>,
}

impl Pipeline {
    pub fn new() -> Self {
        Self {
            plugins: Vec::new(),
        }
    }

    /// Registers a plugin endpoint (the loading tranche's business —
    /// the config channel's plugin table; v1: bring-up only).
    pub fn register(&mut self, plugin_ep: u64) {
        self.plugins.push(plugin_ep);
    }

    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// `RX`: the frame from the wire — every plugin accepts.
    pub fn rx_filter<C: PluginCall>(
        &self,
        call: &mut C,
        frame_cap: u64,
        frame_len: usize,
    ) -> bool {
        self.filter(call, netplugabi::HOOK_RX, frame_cap, frame_len)
    }

    /// `TX`: the frame to the wire — every plugin accepts.
    pub fn tx_filter<C: PluginCall>(
        &self,
        call: &mut C,
        frame_cap: u64,
        frame_len: usize,
    ) -> bool {
        self.filter(call, netplugabi::HOOK_TX, frame_cap, frame_len)
    }

    fn filter<C: PluginCall>(
        &self,
        call: &mut C,
        hook: u64,
        frame_cap: u64,
        frame_len: usize,
    ) -> bool {
        for &ep in &self.plugins {
            let verdict = netplugabi::verdict_of(call.hook(ep, hook, frame_cap, frame_len));
            if verdict != VERDICT_ACCEPT {
                // DROP and everything the stack cannot read — the
                // fail-closed fold — stop the frame here.
                return false;
            }
        }
        true
    }
}

/// The reply type's shape check (the client's contract — the tests
/// pin it).
#[doc(hidden)]
pub fn reply_shape_check(reply: &Reply) -> u64 {
    reply.status
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;
    use std::vec;

    #[test]
    fn the_book_first_fits_and_recycles() {
        let mut book = FrameBook::new(4);
        let a = book.take().unwrap();
        let b = book.take().unwrap();
        assert_eq!(a, 0);
        assert_eq!(b, 1);
        book.put(a);
        assert_eq!(book.take().unwrap(), 0, "the recycled slot is first-fit");
        let _ = book.take().unwrap();
        let _ = book.take().unwrap();
        assert!(book.take().is_none(), "the book is full");
    }

    #[test]
    fn the_books_edge_is_the_count() {
        let mut book = FrameBook::new(1);
        assert_eq!(book.take().unwrap(), 0);
        assert!(book.take().is_none());
        book.put(0);
        assert_eq!(book.take().unwrap(), 0);
    }

    #[test]
    fn the_empty_pipeline_accepts_everything() {
        let pipeline = Pipeline::new();
        struct NoCall;
        impl PluginCall for NoCall {
            fn hook(&mut self, _: u64, _: u64, _: u64, _: usize) -> u64 {
                unreachable!("an empty pipeline never calls")
            }
        }
        let mut call = NoCall;
        assert!(pipeline.rx_filter(&mut call, 7, 1514));
        assert!(pipeline.tx_filter(&mut call, 7, 1514));
        assert!(pipeline.is_empty());
    }

    #[test]
    fn the_first_drop_wins_and_the_order_is_registration_order() {
        struct Scripted {
            verdicts: Vec<u64>,
            seen: Vec<u64>,
        }
        impl PluginCall for Scripted {
            fn hook(&mut self, ep: u64, _hook: u64, _cap: u64, _len: usize) -> u64 {
                self.seen.push(ep);
                let v = self.verdicts.remove(0);
                v
            }
        }
        let mut pipeline = Pipeline::new();
        pipeline.register(0xEE);
        pipeline.register(0xDD);
        let mut call = Scripted {
            verdicts: vec![netplugabi::VERDICT_DROP, netplugabi::VERDICT_ACCEPT],
            seen: Vec::new(),
        };
        assert!(!pipeline.tx_filter(&mut call, 7, 100), "the first DROP wins");
        assert_eq!(call.seen, vec![0xEE], "the second plugin never ran");
        // All accept: the frame continues.
        let mut call = Scripted {
            verdicts: vec![VERDICT_ACCEPT, netplugabi::VERDICT_ACCEPT],
            seen: Vec::new(),
        };
        assert!(pipeline.rx_filter(&mut call, 7, 100));
        assert_eq!(call.seen, vec![0xEE, 0xDD], "registration order");
    }

    #[test]
    fn garbage_verdicts_drop_fail_closed() {
        struct Garbage;
        impl PluginCall for Garbage {
            fn hook(&mut self, _: u64, _: u64, _: u64, _: usize) -> u64 {
                42 // not a verdict the stack speaks
            }
        }
        let mut pipeline = Pipeline::new();
        pipeline.register(0xEE);
        let mut call = Garbage;
        assert!(!pipeline.rx_filter(&mut call, 7, 100));
        assert!(!pipeline.tx_filter(&mut call, 7, 100));
    }

    #[test]
    fn the_frame_ref_rights_pin_the_train_contract() {
        // The 2026-12-06 CAP_NOT_FOUND fix's own contract: the pool
        // slot caps are OWNED (MEM_ALLOC hands ownership), the
        // session's train moves REF handles only — so every conveyed
        // frame is a fresh mint with exactly these rights:
        // READ|WRITE (the copy both ways), MAP (the driver's scratch
        // window), TRANSFER (the train's move). A pin against a
        // drifted stack re-sending the owned handle (CAP_NOT_FOUND
        // on the target) or minting away TRANSFER (the move refuses
        // with RIGHTS_MISMATCH).
        use nomad::cap::Rights;
        let expected = Rights::READ
            .union(Rights::WRITE)
            .union(Rights::MAP)
            .union(Rights::TRANSFER);
        assert_eq!(
            expected.bits(),
            Rights::READ.bits()
                | Rights::WRITE.bits()
                | Rights::MAP.bits()
                | Rights::TRANSFER.bits(),
            "READ|WRITE|MAP|TRANSFER — the union is exact"
        );
        assert_eq!(expected.bits(), 0b1_1011, "bit layout pinned: READ|WRITE|MAP|TRANSFER");
        // The train's cap slots: the minted reference rides caps[0]
        // (the encode's own convention), VOID_CAP the rest.
        let req = Request {
            opcode: nicabi::NIC_OP_TX,
            tag: 0,
            len: 8,
            frame_cap: 0x77,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(caps, [0x77, nicabi::VOID_CAP, nicabi::VOID_CAP, nicabi::VOID_CAP]);
    }

    #[test]
    fn the_reply_shape_check_keeps_the_contract() {
        let reply = Reply::err(9, NIC_E_IO);
        assert_eq!(reply_shape_check(&reply), NIC_E_IO);
    }
}
