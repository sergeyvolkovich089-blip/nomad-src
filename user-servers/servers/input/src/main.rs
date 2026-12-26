//! srv-input — the input server's composition root (INPUT.md §3–§6):
//! the host-tested core ([`srv_input::core`]) and dispatcher
//! ([`srv_input::serve`]) over the **real** seams — the boot tranche,
//! the shared event rings, the Dev catalog (D2) — parked on the
//! service doorbell.
//!
//! ## The bring-up chain
//!
//! ```text
//! birthright          arg0's tranche page: the own AS, the service
//!                     doorbell, the pool, the Dev service cap (the
//!                     `DEV_BRAND_SERVICE` connect grant)
//! the Dev catalog     CLAIM_CLASS(input, index 0..) — every input-class
//!                     driver in turn; each claim hands the driver's
//!                     service cap; a refused claim ends the round
//! OPEN_SOURCE         one **send** (a NOTIFY — the op has no reply by
//!                     design): the driver learns this server through
//!                     the badged ref it conveys, and REGISTERs its
//!                     devices back on it whenever it is ready — the
//!                     never-blocked handshake (a CALL here would
//!                     deadlock the boot: the driver's REGISTER would
//!                     land while this server still waits)
//! the loop            ServerLoop over the service doorbell: clients
//!                     (OPEN_SEAT and the client plane), the drivers
//!                     (REGISTER/UNREGISTER/EVENT_KICK on their badged
//!                     refs), the hot-plug wake (srv-dev's SUBSCRIBE
//!                     lane, an `irq` hook — new drivers are claimed
//!                     and opened the same way)
//! ```
//!
//! ## The ring geometry (D5/D6)
//!
//! Every ring is one order-4 frame (64 KiB: a 4 KiB header page and
//! 1920 32-byte records): the client rings the server stamps as the
//! stream's producer ([`nomad::ring::EventFrame::init`]), the source
//! rings the drivers stamp and the server attaches to (the capacity
//! is recomputed from the mapping, never trusted). The reply frames
//! (LIST/DESCRIBE/QUERY_STATE) are three **permanent** pages — drawn
//! once, rewritten per reply, the minted window moved to the caller
//! (`Reply::Transfer`: the server keeps no reference, leaks no
//! handle) — srv-dev's table-page discipline: polling cannot drain
//! the fund.
//!
//! ## The OUTPUT relay, honestly staged
//!
//! `SET_OUTPUT` answers from the core, then the relay to the device's
//! driver rides the **next request boundary** (the drv-net discipline):
//! a CALL to a driver from inside a client's handler would deadlock
//! the moment that driver sits blocked in its own REGISTER here. The
//! staged word drains at the top of every hook — a client's next word
//! or a driver's kick, whichever lands first.
//!
//! ## Exit codes (the supervisor's vocabulary)
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the birthright was incomplete (a missing tranche role) |
//! | 2 | no Dev service authority — the catalog's door is not granted |
//! | 3 | a kernel effect refused (a ring or reply page would not map) |
//! | 4+ | the loop's raw exit word (0x100 + a kernel code, 0x2xx a transport code) |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

use alloc::vec::Vec;

use devabi::DEV_SUB_LINE;
use inputabi::{Event, INPUT_CLIENT_RING_ORDER, INPUT_OP_OPEN_SOURCE, INPUT_OP_OUTPUT, VOID_CAP};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::ring::EventFrame;
use nomad::server::{Handler, LoopError, Reply, ServerLoop};
use nomad::session::ClientSession;
use nomad::wire::MsgRegs;
use nomad::SysResult;
use srv_input::core::Sinks;
use srv_input::serve::{InputHandler, InputServer, World};

/// The heap: talc over pool frames drawn on demand (64 KiB at least,
/// one frame cap per step), mapped upward from HEAP_VA — the registry,
/// the drain buffers and the staged relays free and reuse their blocks.
#[derive(Debug)]
struct PoolHeap {
    pool: CapHandle,
    as_cap: CapHandle,
    top: usize,
    end: Option<core::ptr::NonNull<u8>>,
}

const HEAP_VA: usize = 0x0000_7D00_0000_0000;
const HEAP_LIMIT: usize = 64 * 1024 * 1024;
const HEAP_STEP_ORDER: u32 = 4;

// SAFETY: `acquire` makes system calls only and never allocates.
unsafe impl talc::source::Source for PoolHeap {
    fn acquire<B: talc::base::binning::Binning>(talc: &mut talc::base::Talc<Self, B>, layout: Layout) -> Result<(), ()> {
        let source = &mut talc.source;
        let pages = (layout.size() + layout.align() + 64).div_ceil(4096);
        let order = pages.next_power_of_two().trailing_zeros().max(HEAP_STEP_ORDER);
        let bytes = 4096usize << order;
        if source.top + bytes > HEAP_VA + HEAP_LIMIT {
            return Err(());
        }
        let SysResult::Ok(frame) = nomad::mem::mem_alloc_kind(source.pool, CapKind::Ref, order as usize) else {
            return Err(());
        };
        let mapped = nomad::mem::mem_map(CapHandle(frame), CapKind::Owned, source.as_cap, CapKind::Ref,
            source.top, Rights::READ.union(Rights::WRITE));
        if !matches!(mapped, SysResult::Ok(_)) {
            let _ = nomad::cap::cap_destroy_owned(CapHandle(frame));
            return Err(());
        }
        let base = source.top as *mut u8;
        source.top += bytes;
        let top = source.top as *mut u8;
        // SAFETY: `[base, top)` is freshly mapped, writable and ours alone.
        talc.source.end = unsafe {
            match talc.source.end {
                Some(end) if end.as_ptr() <= base => Some(talc.extend(end, top)),
                _ => talc.claim(base, bytes),
            }
        };
        talc.source.end.map(|_| ()).ok_or(())
    }
}

struct Heap(UnsafeCell<Option<talc::TalcCell<PoolHeap>>>);
// SAFETY: one thread (the run loop); armed once before the first use.
unsafe impl Sync for Heap {}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: single-threaded; an unarmed heap answers null.
        unsafe { (&*self.0.get()).as_ref().map_or(core::ptr::null_mut(), |h| h.alloc(layout)) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `alloc` with this layout.
        unsafe {
            if let Some(h) = (&*self.0.get()).as_ref() {
                h.dealloc(ptr, layout);
            }
        }
    }
}

#[global_allocator]
static HEAP_ALLOC: Heap = Heap(UnsafeCell::new(None));

/// Fail-fast: a capability server has nothing to unwind into.
#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"inp: panic");
    if let Some(loc) = info.location() {
        let mut tag: [u8; 32] = *b"inp: panic at line=XXXX.........";
        hex_into(&mut tag[19..23], loc.line() as u64);
        nomad::log::log(&tag);
    }
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

fn hex_into(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = DIGITS[((v >> ((n - 1 - i) * 4)) & 0xF) as usize];
    }
}

/// One boot-log line from a fixed 32-byte template.
fn say(tag: &[u8]) {
    let mut line = [0u8; 32];
    let n = tag.len().min(32);
    line[..n].copy_from_slice(&tag[..n]);
    nomad::log::log(&line);
}

fn say_fmt(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    let mut buf = [0u8; 64];
    struct W<'a>(&'a mut [u8], usize);
    impl core::fmt::Write for W<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let b = s.as_bytes();
            let n = b.len().min(self.0.len() - self.1);
            self.0[self.1..self.1 + n].copy_from_slice(&b[..n]);
            self.1 += n;
            Ok(())
        }
    }
    let mut w = W(&mut buf, 0);
    let _ = w.write_fmt(args);
    let len = w.1;
    nomad::log::log(&buf[..len]);
}

fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize);
}

fn boot_fail(tag: &[u8], code: u64) -> ! {
    say(tag);
    exit(code);
}

// ---------------------------------------------------------------------------
// The window layout (below the loader's fixed area, above nothing —
// every window is a pinned slot, mapped and unmapped by its owner)
// ---------------------------------------------------------------------------

/// The client rings: one 64 KiB slot per live subscription (the
/// owner, the SAS holder, the observers — `OBSERVERS_MAX + 2` plus
/// slack; a re-open reuses the badge's slot).
const CLIENT_RINGS_BASE: u64 = 0x0000_0002_3000_0000;
const CLIENT_RING_SLOTS: usize = 40;
/// The source rings: one 64 KiB slot per registered device (a slot
/// frees at UNREGISTER; the registry's ids are monotonic, the slots
/// are not).
const SOURCE_RINGS_BASE: u64 = 0x0000_0002_4000_0000;
const SOURCE_RING_SLOTS: usize = 16;
/// The conveyed-frame scratch: one page (a descriptor or a combo —
/// mapped, copied, unmapped per call; single-threaded by design).
const FRAME_WINDOW: u64 = 0x0000_0002_5000_0000;
/// The reply pages' fill window: one page, rewritten per reply (the
/// pages themselves are permanent — drawn once, never unmapped).
const REPLY_WINDOW: u64 = 0x0000_0002_5001_0000;
/// The driver sessions' conversation rings (8 KiB each, one per
/// claimed driver).
const DRIVER_RINGS_BASE: u64 = 0x0000_0002_6000_0000;
const DRIVER_SESSIONS: usize = 8;
/// The dev-catalog session's ring.
const DEV_RING_VA: u64 = 0x0000_0002_6100_0000;

/// One page (the reply frames' and the scratch windows' unit).
const PAGE: usize = 4096;
/// One client/source ring's span (order 4 — 64 KiB).
const RING_SPAN: usize = 1 << (12 + INPUT_CLIENT_RING_ORDER as usize);

/// The source-badge range (the badges this server mints its badged
/// refs with — one per opened source; the role words are small
/// fourcc tags, these are deliberately not).
const SOURCE_BADGE_BASE: u64 = 0x5A5A_0000_0000_0000;

// ---------------------------------------------------------------------------
// The birthright tranche
// ---------------------------------------------------------------------------

/// The tranche's parsed authorities.
struct InputAuthority {
    doorbell: CapHandle,
    /// Mint authority over the service door (`ROLE_DOOR_MINT`): the
    /// badged source refs and the SUBSCRIBE sender come from it.
    door_mint: CapHandle,
    as_cap: CapHandle,
    pool: CapHandle,
    /// The Dev service cap (`ROLE_SERVICE` under `DEV_BRAND_SERVICE`
    /// — the wiring's connect grant; a spawn without it refuses).
    dev_cap: u64,
}

fn bring_up_tranche(tranche_va: usize) -> Option<InputAuthority> {
    // SAFETY: the loader mapped the tranche page at arg0 before
    // TASK_START; the page is this process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, PAGE) };
    let tranche = nomad::tranche::Tranche::parse(page)?;
    let as_cap = CapHandle(tranche.first(nomad::tranche::ROLE_SELF_AS)?.handle as usize);
    let doorbell = CapHandle(tranche.first(nomad::tranche::ROLE_DOORBELL)?.handle as usize);
    let pool = CapHandle(tranche.first(nomad::tranche::ROLE_POOL)?.handle as usize);
    let door_mint = CapHandle(tranche.first(nomad::tranche::ROLE_DOOR_MINT)?.handle as usize);
    let dev_cap = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == devabi::DEV_BRAND_SERVICE)?
        .handle;
    Some(InputAuthority { doorbell, door_mint, as_cap, pool, dev_cap })
}

// ---------------------------------------------------------------------------
// The real world (the serve::World seam over the kernel)
// ---------------------------------------------------------------------------

/// One client ring slot: the subscriber's badge and its mapped ring
/// (the producer's handle — the server stamps the frame at adoption).
struct ClientSlot {
    badge: u64,
    ring: EventFrame,
    /// The subscriber's wake lane (SET_WAKE): a send-only channel ref,
    /// `VOID_CAP` while none.
    wake: u64,
    /// Records landed since the last wake.
    dirty: bool,
}

/// One source ring slot: the device it drains and its mapped ring
/// (the consumer's handle — the driver stamped the frame).
struct SourceSlot {
    device: u32,
    ring: EventFrame,
}

#[derive(Clone, Copy)]
enum ReplyPage {
    List,
    Descriptor,
    State,
}

/// The composition's world: every frame, ring and relay effect the
/// dispatcher names, over the real kernel.
struct RealWorld {
    as_cap: CapHandle,
    pool: CapHandle,
    /// The door mint (the source of the badged refs).
    doorbell: CapHandle,
    client_slots: Vec<Option<ClientSlot>>,
    source_slots: Vec<Option<SourceSlot>>,
    /// The staged OUTPUT relays: (the source's badge, device,
    /// element, value) — sent at the next request boundary.
    outbox: Vec<(u64, u32, u16, i32)>,
    /// The claimed drivers' sessions, keyed by the source badge the
    /// badged ref carried (the relay's lane).
    drivers: Vec<(u64, ClientSession)>,
    /// The next source badge to mint.
    next_badge: u64,
    /// The permanent reply pages (drawn once): the list, the
    /// descriptor, the state.
    list_page: Option<CapHandle>,
    descriptor_page: Option<CapHandle>,
    state_page: Option<CapHandle>,
    /// The dev-catalog session (the claim calls).
    dev_session: Option<ClientSession>,
    /// The next catalog instance to claim (the hot-plug round's
    /// frontier).
    next_claim: u64,
    /// The EVENTS poll's `since` cursor.
    events_since: u64,
    /// The boot log's noise word (claims served).
    claims: u64,
}

impl RealWorld {
    fn new(auth: &InputAuthority) -> Self {
        RealWorld {
            as_cap: auth.as_cap,
            pool: auth.pool,
            doorbell: auth.door_mint,
            client_slots: (0..CLIENT_RING_SLOTS).map(|_| None).collect(),
            source_slots: (0..SOURCE_RING_SLOTS).map(|_| None).collect(),
            outbox: Vec::new(),
            drivers: Vec::new(),
            next_badge: SOURCE_BADGE_BASE,
            list_page: None,
            descriptor_page: None,
            state_page: None,
            dev_session: None,
            next_claim: 0,
            events_since: 0,
            claims: 0,
        }
    }

    // -- the mapping plumbing ------------------------------------------

    /// Maps `pages` of a conveyed cap at `va` (read-write — every
    /// ring and frame this server maps it also writes, or copies out
    /// of once).
    fn map(&self, cap: u64, va: u64, pages: usize) -> bool {
        self.map_rights(cap, va, pages, Rights::READ.union(Rights::WRITE))
    }

    /// The read-once frames (a descriptor, a combo): the drivers convey
    /// them READ|MAP, so the mapping asks no more (no widening).
    fn map_ro(&self, cap: u64, va: u64, pages: usize) -> bool {
        self.map_rights(cap, va, pages, Rights::READ)
    }

    /// Pinned: the frames are a client's or a driver's, which may die or
    /// take them back at any moment. The mapping stays until this server
    /// drops it, and what it still writes there goes nowhere.
    fn map_rights(&self, cap: u64, va: u64, _pages: usize, rights: Rights) -> bool {
        matches!(
            nomad::mem::mem_map_pinned(
                nomad::caps::handle_of(cap),
                nomad::caps::kind_of(cap),
                self.as_cap,
                CapKind::Ref,
                va as usize,
                rights,
            ),
            SysResult::Ok(_)
        )
    }

    fn unmap(&self, va: u64, pages: usize) {
        let _ = nomad::mem::mem_unmap_kind(
            self.as_cap,
            CapKind::Ref,
            va as usize,
            pages * PAGE,
        );
    }

    /// Destroys a conveyed cap this server is done with (the ring
    /// caps after their mapping, the read-once frames after their
    /// copy — repeated calls cannot exhaust this table).
    fn burn(&self, cap: u64) {
        if cap != VOID_CAP && cap != 0 {
            let _ = nomad::cap::cap_destroy(nomad::caps::handle_of(cap));
        }
    }

    /// Draws one page from the pool and maps it at the reply window
    /// (the permanent pages' birth).
    fn draw_page(&mut self) -> Option<CapHandle> {
        let frame = match nomad::mem::mem_alloc_kind(self.pool, CapKind::Ref, 0) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return None,
        };
        if !self.map_ref(frame, REPLY_WINDOW) {
            let _ = nomad::cap::cap_destroy_owned(frame);
            return None;
        }
        Some(frame)
    }

    /// Maps one of the server's own drawn frames (the reply pages).
    fn map_ref(&self, frame: CapHandle, va: u64) -> bool {
        matches!(
            nomad::mem::mem_map(frame, CapKind::Owned, self.as_cap, CapKind::Ref, va as usize,
                Rights::READ.union(Rights::WRITE)),
            SysResult::Ok(_)
        )
    }

    /// The permanent reply page's fill-and-mint round: the page drawn
    /// once, `fill` writes it, the minted window rides the reply.
    fn reply_page<F: FnOnce(&mut [u8])>(&mut self, slot: &mut Option<CapHandle>, fill: F) -> u64 {
        if slot.is_none() {
            *slot = self.draw_page();
        } else if let Some(frame) = *slot {
            // Each page has its own frame; the window maps the asked one.
            let _ = self.map_ref(frame, REPLY_WINDOW);
        }
        let Some(frame) = *slot else {
            return VOID_CAP;
        };
        // SAFETY: REPLY_WINDOW is mapped (draw_page mapped it) for
        // exactly one page, and no other window overlaps it.
        let page = unsafe { core::slice::from_raw_parts_mut(REPLY_WINDOW as *mut u8, PAGE) };
        page.fill(0);
        fill(page);
        // The window is shared by the three pages: free it for the next.
        self.unmap(REPLY_WINDOW, 1);
        // The window: read-only for the caller, mappable (srv-fs's
        // zero-copy mint shape). The reply moves it (`Reply::Transfer`),
        // and the kernel moves no cap without TRANSFER: such a reply
        // would not leave, and the caller's session would end with it.
        match nomad::cap::cap_mint(
            frame,
            CapKind::Owned,
            Rights::READ.union(Rights::MAP).union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => h as u64,
            SysResult::Err(_) => VOID_CAP,
        }
    }

    /// [`Self::reply_page`] over one of the three permanent pages.
    fn reply_page_of<F: FnOnce(&mut [u8])>(&mut self, which: ReplyPage, fill: F) -> u64 {
        let mut slot = match which {
            ReplyPage::List => self.list_page.take(),
            ReplyPage::Descriptor => self.descriptor_page.take(),
            ReplyPage::State => self.state_page.take(),
        };
        let cap = self.reply_page(&mut slot, fill);
        match which {
            ReplyPage::List => self.list_page = slot,
            ReplyPage::Descriptor => self.descriptor_page = slot,
            ReplyPage::State => self.state_page = slot,
        }
        cap
    }

    // -- the relay lane -------------------------------------------------

    /// Sends the staged OUTPUT relays (the request-boundary
    /// discipline — see the module docs). A dead driver's word drops;
    /// its death arrives by the ledger (the hot-plug round).
    /// Kick every subscriber whose ring gained records (one word per
    /// batch; a full lane already holds a wake, a dead one is the
    /// subscriber's own business — its ring reaps with its session).
    fn flush_wakes(&mut self) {
        for client in self.client_slots.iter_mut().flatten() {
            if !client.dirty || client.wake == VOID_CAP {
                continue;
            }
            client.dirty = false;
            let _ = nomad::ipc::ipc_try_send(
                nomad::caps::handle_of(client.wake),
                nomad::caps::kind_of(client.wake),
                1,
            );
        }
    }

    fn drain_outbox(&mut self) {
        if self.outbox.is_empty() {
            return;
        }
        for (badge, device, element, value) in self.outbox.drain(..) {
            let Some((_, session)) = self.drivers.iter_mut().find(|(b, _)| *b == badge) else {
                continue;
            };
            let word = ((device as u64) << 32) | element as u64;
            let mut msg = MsgRegs::ZEROED;
            msg.r[1] = INPUT_OP_OUTPUT;
            msg.r[2] = 0; // the tag: a NOTIFY, nobody correlates
            msg.r[3] = word;
            msg.r[4] = value as u64;
            let _ = session.try_send(&msg, &[CapHandle(VOID_CAP as usize); 4]);
        }
    }
}

// -- the core's seams ----------------------------------------------------

impl Sinks for RealWorld {
    fn deliver(&mut self, badge: u64, ev: &Event) -> bool {
        let Some(slot) = self.client_slots.iter_mut().find(|s| {
            s.as_ref().is_some_and(|c| c.badge == badge)
        }) else {
            return false;
        };
        let Some(client) = slot.as_mut() else {
            return false;
        };
        // SAFETY: the slot's ring is mapped for its whole life.
        let ring = client.ring.ring();
        let mut rec = [0u8; Event::LEN];
        let written = match ev.encode_into(&mut rec) {
            Some(_) => matches!(ring.write_record(&rec), Ok(true)),
            None => false,
        };
        client.dirty |= written;
        written
    }
}

impl srv_input::core::Clock for RealWorld {
    fn now_ns(&mut self) -> u64 {
        match nomad::time::time_now() {
            SysResult::Ok(t) => t as u64,
            SysResult::Err(_) => 0,
        }
    }
}

impl srv_input::core::Outputs for RealWorld {
    fn output(&mut self, source: u64, device: u32, element: u16, value: i32) {
        self.outbox.push((source, device, element, value));
    }
}

// -- the dispatcher's world seam -------------------------------------------

impl World for RealWorld {
    fn read_descriptor(&mut self, cap: u64) -> Option<inputabi::DeviceDescriptor> {
        if cap == VOID_CAP || cap == 0 {
            return None;
        }
        if !self.map_ro(cap, FRAME_WINDOW, 1) {
            self.burn(cap);
            return None;
        }
        // SAFETY: FRAME_WINDOW covers exactly one page, and a
        // DeviceDescriptor is 4096 bytes.
        let desc = unsafe {
            let page = core::slice::from_raw_parts(FRAME_WINDOW as *const u8, PAGE);
            inputabi::DeviceDescriptor::decode(page).filter(|d| {
                (d.count as usize) <= d.elements.len()
            })
        };
        self.unmap(FRAME_WINDOW, 1);
        self.burn(cap);
        desc
    }

    fn read_combo(&mut self, cap: u64) -> Option<inputabi::SasCombo> {
        if cap == VOID_CAP || cap == 0 {
            return None;
        }
        if !self.map_ro(cap, FRAME_WINDOW, 1) {
            self.burn(cap);
            return None;
        }
        // SAFETY: one mapped page, and SasCombo is 36 bytes.
        let combo = unsafe {
            let page = core::slice::from_raw_parts(FRAME_WINDOW as *const u8, PAGE);
            inputabi::SasCombo::decode(page)
        };
        self.unmap(FRAME_WINDOW, 1);
        self.burn(cap);
        combo
    }

    fn badge_of(&mut self, cap: u64) -> Option<u64> {
        if cap == VOID_CAP || cap == 0 {
            return None;
        }
        let mut buf = [0u8; 32];
        let info = nomad::cap::cap_info(
            nomad::caps::handle_of(cap),
            nomad::caps::kind_of(cap),
            buf.as_mut_ptr() as usize,
            buf.len(),
        );
        // Its badge was all it said: a login screen hands the seat over
        // again and again.
        self.burn(cap);
        match info {
            SysResult::Ok(_) => Some(nomad::cap::parse_cap_info(&buf).badge),
            SysResult::Err(_) => None,
        }
    }

    fn adopt_client_ring(&mut self, badge: u64, cap: u64) -> Result<(), u64> {
        if cap == VOID_CAP || cap == 0 {
            return Err(inputabi::INPUT_E_BAD_FRAME);
        }
        // A re-open replaces the badge's own slot (the old ring's
        // page is unmapped; the badge keeps the slot).
        // A known badge keeps its slot; a fresh badge takes the first
        // free one.
        let known = self.client_slots.iter().position(|s| s.as_ref().is_some_and(|c| c.badge == badge));
        let Some(slot) = known.or_else(|| self.client_slots.iter().position(|s| s.is_none())) else {
            self.burn(cap);
            return Err(inputabi::INPUT_E_NO_MEMORY);
        };
        if let Some(old) = self.client_slots[slot].take() {
            self.burn(old.wake);
            self.unmap(CLIENT_RINGS_BASE + (slot as u64) * RING_SPAN as u64, RING_SPAN / PAGE);
        }
        let va = CLIENT_RINGS_BASE + (slot as u64) * RING_SPAN as u64;
        if !self.map(cap, va, RING_SPAN / PAGE) {
            self.burn(cap);
            return Err(inputabi::INPUT_E_BAD_FRAME);
        }
        // The server is this stream's producer: the frame is zeroed
        // and stamped here.
        // SAFETY: the mapping covers RING_SPAN bytes at a 64 KiB
        // boundary (64-byte aligned by construction).
        let ring = match unsafe { EventFrame::init(va as *mut u8, RING_SPAN, INPUT_CLIENT_RING_ORDER as u32) } {
            Ok(r) => r,
            Err(_) => {
                self.unmap(va, RING_SPAN / PAGE);
                self.burn(cap);
                return Err(inputabi::INPUT_E_BAD_FRAME);
            }
        };
        // The conveyed cap is spent: the mapping is the stream, the
        // client holds its own end.
        self.burn(cap);
        self.client_slots[slot] = Some(ClientSlot { badge, ring, wake: VOID_CAP, dirty: false });
        Ok(())
    }

    fn set_client_wake(&mut self, badge: u64, cap: u64) -> Result<(), u64> {
        let Some(client) = self
            .client_slots
            .iter_mut()
            .find_map(|s| s.as_mut().filter(|c| c.badge == badge))
        else {
            self.burn(cap);
            return Err(inputabi::INPUT_E_REFUSED);
        };
        let old = core::mem::replace(&mut client.wake, cap);
        // Records already waiting: the first wake goes out at the next flush.
        client.dirty = true;
        self.burn(old);
        Ok(())
    }

    fn drop_client_ring(&mut self, badge: u64) {
        let Some(slot) = self.client_slots.iter().position(|s| s.as_ref().is_some_and(|c| c.badge == badge)) else {
            return;
        };
        if let Some(old) = self.client_slots[slot].take() {
            self.burn(old.wake);
            self.unmap(CLIENT_RINGS_BASE + (slot as u64) * RING_SPAN as u64, RING_SPAN / PAGE);
        }
    }

    fn adopt_source_ring(&mut self, device: u32, cap: u64) -> Result<(), u64> {
        if cap == VOID_CAP || cap == 0 {
            return Err(inputabi::INPUT_E_BAD_FRAME);
        }
        let Some(slot) = self.source_slots.iter().position(|s| s.is_none()) else {
            self.burn(cap);
            return Err(inputabi::INPUT_E_NO_MEMORY);
        };
        let va = SOURCE_RINGS_BASE + (slot as u64) * RING_SPAN as u64;
        if !self.map(cap, va, RING_SPAN / PAGE) {
            self.burn(cap);
            return Err(inputabi::INPUT_E_BAD_FRAME);
        }
        // The driver stamped the frame (the producer); the server
        // attaches as the consumer — the capacity is recomputed from
        // the mapping, never trusted.
        // SAFETY: as above.
        let ring = match unsafe { EventFrame::attach(va as *mut u8, RING_SPAN) } {
            Ok(r) => r,
            Err(_) => {
                self.unmap(va, RING_SPAN / PAGE);
                self.burn(cap);
                return Err(inputabi::INPUT_E_BAD_FRAME);
            }
        };
        self.burn(cap);
        self.source_slots[slot] = Some(SourceSlot { device, ring });
        Ok(())
    }

    fn drop_source_ring(&mut self, device: u32) {
        let Some(slot) = self
            .source_slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|c| c.device == device))
        else {
            return;
        };
        let va = SOURCE_RINGS_BASE + (slot as u64) * RING_SPAN as u64;
        if let Some(c) = self.source_slots[slot].take() {
            drop(c);
            self.unmap(va, RING_SPAN / PAGE);
        }
    }

    fn drain_source(&mut self, device: u32, out: &mut Vec<Event>) -> bool {
        let Some(slot) = self.source_slots.iter().find(|s| {
            s.as_ref().is_some_and(|c| c.device == device)
        }) else {
            return false;
        };
        // The consumer's drain: read whole records into the scratch,
        // peel them into the core's buffer. The scratch is the worst
        // ring (1920 records) — one static page-pair, no allocation
        // on the kick path.
        static mut DRAIN: [u8; RING_SPAN - PAGE] = [0; RING_SPAN - PAGE];
        // SAFETY: the single-threaded loop is the only toucher.
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(DRAIN) };
        let ring = match slot.as_ref() {
            Some(c) => c.ring.ring(),
            None => return false,
        };
        // The kick flag first (the ring's protocol): a record the driver
        // publishes after this point kicks again.
        ring.disarm();
        let n = match ring.read_into(scratch) {
            Ok(n) => n,
            Err(_) => return true, // a lying frame: the kick is spent
        };
        for chunk in scratch[..n].chunks_exact(Event::LEN) {
            if let Some(ev) = Event::decode(chunk) {
                out.push(ev);
            }
        }
        true
    }

    fn reply_list(&mut self, ids: &[u32]) -> u64 {
        self.reply_page_of(ReplyPage::List, |page| {
            let mut list = inputabi::DeviceList::ZERO;
            let n = ids.len().min(inputabi::INPUT_DEVICES_MAX);
            list.count = n as u32;
            list.ids[..n].copy_from_slice(&ids[..n]);
            let _ = list.encode_into(page);
        })
    }

    fn reply_descriptor(&mut self, desc: &inputabi::DeviceDescriptor) -> u64 {
        self.reply_page_of(ReplyPage::Descriptor, |page| {
            let _ = desc.encode_into(page);
        })
    }

    fn reply_state(&mut self, state: &inputabi::DeviceState) -> u64 {
        self.reply_page_of(ReplyPage::State, |page| {
            let _ = state.encode_into(page);
        })
    }
}

// ---------------------------------------------------------------------------
// The catalog round (D2): claim every input-class driver, open its source
// ---------------------------------------------------------------------------

impl RealWorld {
    /// One CLAIM_CLASS call over the dev session.
    fn dev_claim(&mut self, index: u64) -> Option<u64> {
        let session = self.dev_session.as_mut()?;
        let req = devabi::Request {
            opcode: devabi::DEV_OP_CLAIM_CLASS,
            tag: 0,
            key: devabi::dev_class_key(devabi::DEV_CLASS_INPUT, 1),
            aux: devabi::dev_selector(devabi::DEV_SEL_INDEX, index),
            fs_cap: VOID_CAP,
        };
        let (mut data, mut caps) = ([0u64; 4], [VOID_CAP; 4]);
        req.encode(&mut data, &mut caps);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = data[0];
        msg.r[2] = data[1];
        msg.r[3] = data[2];
        msg.r[4] = data[3];
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        if let Err(e) = session.call(&mut msg, &[CapHandle(VOID_CAP as usize); 4], &mut reply_caps) {
            say_fmt(format_args!("inp: dev_claim({}) call err {:?}", index, e));
            return None;
        }
        let reply = devabi::Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &[
                reply_caps[0].0 as u64,
                reply_caps[1].0 as u64,
                reply_caps[2].0 as u64,
                reply_caps[3].0 as u64,
            ],
        );
        if reply.status != devabi::DEV_OK || reply.out_cap == VOID_CAP {
            return None;
        }
        for c in reply_caps.iter().skip(1) {
            if c.0 != VOID_CAP as usize {
                let _ = nomad::cap::cap_destroy(*c);
            }
        }
        Some(reply.out_cap)
    }

    /// Opens one claimed driver's source: mints the badged ref (a
    /// sender of this server's doorbell — the driver's calls arrive
    /// under the badge), connects the driver's session, and **sends**
    /// OPEN_SOURCE (the no-reply op: the driver registers back
    /// whenever it is ready; a call here would deadlock the boot).
    fn open_source(&mut self, driver_cap: u64) -> Option<u64> {
        if self.drivers.len() >= DRIVER_SESSIONS {
            return None;
        }
        let badge = self.next_badge;
        self.next_badge += 1;
        // The badged ref: a sender of the service doorbell this
        // driver's calls ride (WRITE to send, TRANSFER to convey its
        // frames).
        let badged = match nomad::cap::cap_mint(
            self.doorbell,
            CapKind::Ref,
            Rights::WRITE.union(Rights::TRANSFER),
            badge as usize,
        ) {
            SysResult::Ok(h) => h as u64,
            SysResult::Err(_) => return None,
        };
        let va = (DRIVER_RINGS_BASE + (self.drivers.len() as u64) * 0x2000) as usize;
        let mut session = match ClientSession::connect_conveyed(
            nomad::caps::handle_of(driver_cap),
            nomad::caps::kind_of(driver_cap),
            self.pool,
            self.as_cap,
            va,
        ) {
            Ok(s) => s,
            Err(_) => {
                let _ = nomad::cap::cap_destroy(CapHandle(badged as usize));
                return None;
            }
        };
        // OPEN_SOURCE: a NOTIFY — the op has no reply by design.
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = INPUT_OP_OPEN_SOURCE;
        msg.r[2] = 0; // the tag: nobody correlates a NOTIFY
        msg.r[3] = 0; // the source index: one source per v1 driver
        msg.r[4] = 0;
        if session
            .send(&msg, &[
                CapHandle(badged as usize),
                CapHandle(VOID_CAP as usize),
                CapHandle(VOID_CAP as usize),
                CapHandle(VOID_CAP as usize),
            ])
            .is_err()
        {
            let _ = nomad::cap::cap_destroy(CapHandle(badged as usize));
            session.disconnect(self.as_cap, CapKind::Ref);
            return None;
        }
        // The driver's death takes the session with it (a later
        // failed relay drops the staged word; the ledger's DEATH
        // event is the operator's cue).
        self.drivers.push((badge, session));
        self.claims += 1;
        Some(badge)
    }

    /// The claim round's one step: claim the next catalog instance
    /// and open it. `true` — one more driver stands (round again);
    /// `false` — the catalog is exhausted (or the session is dead).
    fn claim_one(&mut self) -> bool {
        let index = self.next_claim;
        let Some(driver_cap) = self.dev_claim(index) else {
            return false;
        };
        self.next_claim += 1;
        let opened = self.open_source(driver_cap).is_some();
        if !opened {
            say(b"inp: source open refused");
        }
        // The claimed cap is spent (the session holds its own
        // reference); a failed open burns it.
        if !opened {
            let _ = nomad::cap::cap_destroy(nomad::caps::handle_of(driver_cap));
            return true; // the claim succeeded; the open's failure is logged
        }
        true
    }

    /// The hot-plug wake's body: drain the ledger (the arrivals of
    /// the input class), then claim whatever is new. The EVENTS page
    /// arrives as a conveyed frame — read it through the scratch.
    fn on_catalog_word(&mut self) {
        // The cursor advances by the poll; the claim round is the
        // reaction (a DEATH event's device release is the
        // supervisor's own round, not this server's).
        while self.claim_one() {}
    }
}

// ---------------------------------------------------------------------------
// The loop (the handler wrapper: the staged relays, the reply mints)
// ---------------------------------------------------------------------------

/// The handler the loop parks: the dispatcher's adapter plus the
/// composition's own two words — the staged relays drain at every
/// hook, and the caps-bearing replies ride `Transfer` (the minted
/// reply windows move to the caller; a copied ref would leak this
/// table's slot per reply).
struct Composition<'a> {
    server: &'a mut InputServer,
    world: &'a mut RealWorld,
}

impl Handler for Composition<'_> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        let mut inner = InputHandler { server: &mut *self.server, world: &mut *self.world };
        let reply = match Handler::request(&mut inner, badge, data, caps) {
            Reply::Sync { r0, data, caps } if caps != [VOID_CAP; 4] => {
                Reply::Transfer { r0, data, caps }
            }
            other => other,
        };
        self.world.drain_outbox();
        self.world.flush_wakes();
        reply
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        let mut inner = InputHandler { server: &mut *self.server, world: &mut *self.world };
        Handler::notify(&mut inner, badge, data, caps);
        self.world.drain_outbox();
        self.world.flush_wakes();
    }

    fn irq(&mut self, line: u64) {
        // The catalog's hot lane (srv-dev's SUBSCRIBE): new drivers
        // arrived — the claim round runs again.
        if line == DEV_SUB_LINE {
            self.world.on_catalog_word();
        }
        self.world.drain_outbox();
        self.world.flush_wakes();
    }

    fn connected(&mut self, _badge: u64) {
        self.world.drain_outbox();
    }

    fn disconnected(&mut self, badge: u64) {
        self.world.drop_client_ring(badge);
        self.world.drain_outbox();
        self.world.flush_wakes();
    }
}

fn loop_exit(e: LoopError) -> u64 {
    match e {
        LoopError::Kernel(c) => 0x100 + c as u64,
        LoopError::Window(_) => 0x200,
        LoopError::Protocol => 0x201,
        LoopError::Closed => 0x202,
    }
}

// ---------------------------------------------------------------------------
// The entry
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    say(b"inp: up (nomad tranche)");

    let Some(auth) = bring_up_tranche(arg0) else {
        boot_fail(b"inp: tranche incomplete......", 1);
    };

    // SAFETY: once, before the first allocation.
    unsafe {
        *HEAP_ALLOC.0.get() = Some(talc::TalcCell::new(PoolHeap { pool: auth.pool, as_cap: auth.as_cap, top: HEAP_VA, end: None }));
    }
    let mut world = RealWorld::new(&auth);

    // The catalog's door: the dev service cap by brand (the wiring's
    // connect grant — a spawn without it refuses here, exactly the
    // stack server's rule).
    world.dev_session = match ClientSession::connect_conveyed(
        nomad::caps::handle_of(auth.dev_cap),
        nomad::caps::kind_of(auth.dev_cap),
        auth.pool,
        auth.as_cap,
        DEV_RING_VA as usize,
    ) {
        Ok(s) => Some(s),
        Err(_) => boot_fail(b"inp: dev catalog refused.....", 2),
    };

    // The boot claim round first: a failed SUBSCRIBE call leaves a
    // published-but-unrung frame in the dev session's ring, which would
    // desynchronize every later CLAIM_CLASS on the same session.
    while world.claim_one() {}
    if world.claims == 0 {
        say(b"inp: no input drivers claimed");
    }

    // The hot lane: subscribe to the ledger (srv-dev's SUBSCRIBE).
    {
        let sub = devabi::Request {
            opcode: devabi::DEV_OP_SUBSCRIBE,
            tag: 0,
            key: 0,
            aux: 0,
            // The subscriber's endpoint: this server's own doorbell
            // (a sender of it — the mint the loader's grant allows;
            // TRANSFER is required to convey it over ipc_send_cap).
            fs_cap: match nomad::cap::cap_mint(
                auth.door_mint,
                CapKind::Ref,
                Rights::WRITE.union(Rights::TRANSFER),
                0,
            ) {
                SysResult::Ok(h) => h as u64,
                SysResult::Err(_) => VOID_CAP,
            },
        };
        let (mut data, mut caps) = ([0u64; 4], [VOID_CAP; 4]);
        sub.encode(&mut data, &mut caps);
        if let Some(session) = world.dev_session.as_mut() {
            let mut msg = MsgRegs::ZEROED;
            msg.r[1] = data[0];
            msg.r[2] = data[1];
            msg.r[3] = data[2];
            msg.r[4] = data[3];
            let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
            match session.call(
                &mut msg,
                &[CapHandle(caps[0] as usize), CapHandle(VOID_CAP as usize),
                    CapHandle(VOID_CAP as usize), CapHandle(VOID_CAP as usize)],
                &mut reply_caps,
            ) {
                Ok(_) => {
                    for c in reply_caps.iter().filter(|c| c.0 != VOID_CAP as usize) {
                        let _ = nomad::cap::cap_destroy(*c);
                    }
                    if msg.r[2] == devabi::DEV_OK {
                        world.events_since = msg.r[4];
                        say(b"inp: catalog lane subscribed");
                    } else {
                        say_fmt(format_args!("inp: catalog lane refused: {}", msg.r[2]));
                    }
                }
                Err(e) => {
                    say_fmt(format_args!("inp: subscribe call err: {:?}", e));
                }
            }
        }
    }



    // The loop over the service doorbell: clients, drivers, and the
    // catalog's wake all park here.
    let mut server = InputServer::new();
    let mut loop_ = match ServerLoop::bind_conveyed(auth.doorbell, auth.as_cap) {
        Ok(l) => l,
        Err(e) => boot_fail(b"inp: loop bind refused........", 3 + loop_exit(e)),
    };
    let mut handler = Composition { server: &mut server, world: &mut world };
    let code = loop_exit(loop_.run(&mut handler));
    say(b"inp: run returned an error");
    exit(code);
}
