//! The NIC_ABI surface: the IOServer.Net **NIC role** — the virtio-net
//! core behind the protocol's four opcodes, one CALL per request,
//! all-or-nothing packets, zero-copy at the ABI boundary (the packet
//! is copied exactly once: DMA slab → caller's frame).
//!
//! ## The books
//!
//! * **RX slots** — `RX_SLOTS` pages pre-submitted to the receive
//!   queue (`fill_header` + `rx_submit`, the virtio header rewritten
//!   on every recycle); the token→slot book maps a used-ring token
//!   back to its slab page. A completed packet whose caller offered
//!   too small a frame stays *pending* — a bigger frame delivers it
//!   later (all-or-nothing: nothing is dropped silently).
//! * **TX slots** — `TX_SLOTS` pages for packets in flight: `TX`
//!   copies the packet in (the virtio header first), queues it
//!   (`tx_submit` — one descriptor, no bounce), replies *queued* —
//!   the used-ring entry recycles the slot on a later call's drain.
//!   The device's free-descriptor count is the `E_BUSY`
//!   backpressure.
//! * **notify** — the stack's `BIND` endpoint (or none): the bound
//!   line's steal fires the edges (the ISR tranche — the manifest's
//!   GSI, bound at bring-up), and the poll path keeps its honest
//!   fallback — after a `TX` reply, the classic TX-ping RX-pong. While
//!   parked in the kernel the driver sees only what the bound line
//!   steals for it. The **MSI-X tranche** adds the message-signaled
//!   twin: the queues' own vectors (entries 0/1, the `dmsx` brand),
//!   wired at bring-up when the card and the kernel both agree — a
//!   refusal degrades to the line, never dies.
//!
//! The device seam ([`NicDevice`]) is the virtio core's ops — the
//! real one wraps `VirtIONetRaw` over the composition's Hal, the host
//! fake scripts them. Every packet byte crosses the ABI exactly once;
//! every device byte lives in the slab.

use core::ptr;

use alloc::vec;
use alloc::vec::Vec;

use nicabi::ring::{Corrupt, DriverEnd};
use nicabi::{
    NicInfo, NIC_E_BAD_OPCODE, NIC_E_BUFFER_RANGE, NIC_E_BUSY, NIC_E_EMPTY, NIC_E_IO,
    NIC_E_NO_BUFFER, NIC_E_REFUSED, NIC_NOTIFY_RX, NIC_NOTIFY_TX, NIC_OP_ATTACH, NIC_OP_BIND, NIC_OP_INFO,
    NIC_OP_KICK, NIC_OP_RX, NIC_OP_TX, Request, Reply, VOID_CAP,
};

/// The receive slot geometry: one page per slot (the packet lives at
/// `hdr..hdr+len` — 2048 bytes ≥ the core's `MIN_BUFFER_LEN` 1526).
pub const RX_SLOTS: usize = 14;
/// The transmit slot geometry: one page per slot.
pub const TX_SLOTS: usize = 8;
/// The slot's packet capacity (the virtio header + the packet must
/// fit the slot page's first 2048 bytes).
pub const SLOT_BUF_LEN: usize = 2048;

/// The queue size the core compiles for (64 descriptors per ring —
/// the driver's slots are the flow-control window, the queue is the
/// device's).
pub const QUEUE_SIZE: usize = 64;

/// The adapter's max packet: the slot's packet capacity minus the
/// virtio header the core prepends (modern: 12 bytes; the core's
/// negotiated truth answers at run time — this bound is the caller's
/// sizing rule from `INFO`).
pub const MAX_PACKET: usize = SLOT_BUF_LEN - 12;

// ---------------------------------------------------------------------------
// The device seam
// ---------------------------------------------------------------------------

/// The virtio net device's ops, instance-shaped — the real one wraps
/// the core, the host fake scripts them. Error discipline:
/// `Err(true)` = the queue is full (backpressure, retry), `Err(false)`
/// = the device failed (`E_IO`).
pub trait NicDevice {
    /// The hardware MAC (6 octets, first octet first).
    fn mac(&self) -> [u8; 6];
    /// The transmit queue's descriptor headroom (`can_send`).
    fn can_send(&self) -> bool;
    /// Rewrites the virtio header at the slice's head — answers its
    /// length (the packet starts there).
    fn fill_header(&mut self, buf: &mut [u8]) -> Result<usize, ()>;
    /// Submits one buffer (header + packet, contiguous) to the
    /// transmit queue — the caller promises not to touch it until
    /// `tx_complete` with the returned token.
    fn tx_submit(&mut self, buf: &[u8]) -> Result<u16, bool>;
    /// The next completed transmission's token, without popping.
    fn tx_poll(&mut self) -> Option<u16>;
    /// Pops the transmission (the same buffer as `tx_submit`) —
    /// answers the transmitted length.
    fn tx_complete(&mut self, token: u16, buf: &[u8]) -> Result<usize, ()>;
    /// Submits one buffer (≥ the core's minimum) to the receive
    /// queue — the device will write it; the caller promises not to
    /// touch it until `rx_complete` with the returned token.
    fn rx_submit(&mut self, buf: &mut [u8]) -> Result<u16, bool>;
    /// The next completed reception's token, without popping.
    fn rx_poll(&mut self) -> Option<u16>;
    /// Pops the reception (the same buffer as `rx_submit`) — answers
    /// `(header_len, packet_len)`; the buffer then holds
    /// `header || packet`.
    fn rx_complete(&mut self, token: u16, buf: &mut [u8]) -> Result<(usize, usize), ()>;
    /// Clears the device's own interrupt cause (a ring NIC's ICR/ISR
    /// read-or-write-to-clear) before the line is acked. Virtio's ISR
    /// is read by the core, so the default does nothing.
    fn irq_ack(&mut self) {}
}

/// The SEND seam — the bound endpoint's notification fires through
/// it (the real one is the raw wrapper; the host fake records).
pub trait NotifyRoute {
    /// The fire-and-forget SEND (event bits in `data[0]`) — never
    /// blocks (a full or dead channel answers `false`).
    fn send(&mut self, ep: u64, events: u64) -> bool;
    /// Drops a bound endpoint the driver no longer keeps (a re-BIND or
    /// an unbind — the BIND branch owns the conveyed cap; without the
    /// destroy every re-bind leaked one table slot).
    fn release(&mut self, _ep: u64) {}
    /// Maps a conveyed packet ring, pinned, and takes its capability
    /// (destroyed here: a pinned mapping outlives it). `None`: refused.
    fn map_ring(&mut self, _cap: u64) -> Option<*mut u8> {
        None
    }
    /// Unmaps what [`map_ring`](Self::map_ring) mapped.
    fn unmap_ring(&mut self, _base: *mut u8) {}
}

/// The driver's RX voice (32-byte chunks — the log ring's line
/// budget; nomad has no `SYS_LOG`, PORT.md's gap, [`nomad::log`] is
/// the in-process ring). run9's RX plane had zero observability —
/// every boot was a black box; this line separates "the device never
/// delivered" from "the driver never fetched" (the rx hunt's finding
/// F2).
#[allow(dead_code)]
fn rx_log(text: &str) {
    for chunk in text.as_bytes().chunks(32) {
        nomad::log::log(chunk);
    }
}

/// `prefix` + a decimal number, built on the stack (no heap — the RX
/// path's own rule).
fn rx_log_num(prefix: &[u8], mut n: u64) {
    let mut line = [0u8; 32];
    let p = prefix.len().min(16);
    line[..p].copy_from_slice(&prefix[..p]);
    let mut digits = [0u8; 20];
    let mut k = 0;
    loop {
        digits[k] = b'0' + (n % 10) as u8;
        k += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut at = p;
    while k > 0 && at < line.len() {
        k -= 1;
        line[at] = digits[k];
        at += 1;
    }
    nomad::log::log(&line[..at]);
}

/// The real route: a **non-blocking** `IPC_TRY_SEND` of the event
/// bits at the stack's bound notify channel. **Runs only in nomad
/// ring 3.**
///
/// History: the old kernel only had the rendezvous SEND — fired from
/// inside a CALL context (op_tx before the reply, op_rx after the
/// delivery, on_irq) it deadlocked against the single-threaded stack
/// (the 2026-11-15 rx hunt's finding F1), so this route was a no-op
/// and the stack polled every 100 ms. Nomad's channels have
/// `IPC_TRY_SEND`: a full ring answers `IPC_WOULD_BLOCK` and the
/// driver moves on (the stack is already due to wake — the ring holds
/// unread events), a dead stack answers an error — both are the
/// best-effort contract, never a block. The stack binds the channel
/// to its sleep handle (`IPC_CHANNEL_NOTIFY`), so the send is its wake.
pub struct RealNotifyRoute {
    /// The driver's own address space (the ring's mapping).
    pub as_cap: u64,
}

/// Where the packet ring maps (one at a time).
#[cfg(target_os = "none")]
const RING_VA: usize = 0x0000_6A80_0000_0000;

impl NotifyRoute for RealNotifyRoute {
    fn send(&mut self, ep: u64, events: u64) -> bool {
        #[cfg(target_os = "none")]
        {
            matches!(
                nomad::ipc::ipc_try_send(
                    nomad::cap::CapHandle(ep as usize),
                    nomad::cap::CapKind::Ref,
                    events as usize,
                ),
                nomad::SysResult::Ok(_)
            )
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (ep, events);
            true
        }
    }

    fn release(&mut self, ep: u64) {
        #[cfg(target_os = "none")]
        {
            let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(ep as usize));
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = ep;
        }
    }

    #[cfg(target_os = "none")]
    fn map_ring(&mut self, cap: u64) -> Option<*mut u8> {
        use nomad::cap::{CapHandle, CapKind, Rights};
        // Exactly the ring's pages: a shorter frame is the kernel's
        // refusal, a longer one shows nothing more.
        let mapped = nomad::mem::mem_map_range_pinned(
            CapHandle(cap as usize),
            CapKind::Ref,
            CapHandle(self.as_cap as usize),
            CapKind::Ref,
            RING_VA,
            Rights::READ.union(Rights::WRITE),
            0,
            nicabi::ring::PAGES,
        );
        let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
        matches!(mapped, nomad::SysResult::Ok(_)).then_some(RING_VA as *mut u8)
    }

    #[cfg(target_os = "none")]
    fn unmap_ring(&mut self, base: *mut u8) {
        let _ = nomad::mem::mem_unmap_kind(
            nomad::cap::CapHandle(self.as_cap as usize),
            nomad::cap::CapKind::Ref,
            base as usize,
            nicabi::ring::PAGES * 4096,
        );
    }
}

// ---------------------------------------------------------------------------
// The slot books
// ---------------------------------------------------------------------------

/// One slot region: `count` slots of `stride` bytes at `base` (raw —
/// the slab's window or a host buffer).
#[derive(Clone, Copy)]
pub struct Slots {
    pub base: *mut u8,
    pub count: usize,
    pub stride: usize,
}

impl Slots {
    /// The slot's buffer, cleared to `SLOT_BUF_LEN` bytes.
    ///
    /// # Safety
    /// The region is live for the volume's life; one volume at a
    /// time touches it (the single-threaded server's discipline).
    unsafe fn slice(&self, index: usize) -> &mut [u8] {
        debug_assert!(index < self.count);
        unsafe {
            core::slice::from_raw_parts_mut(
                self.base.add(index * self.stride),
                SLOT_BUF_LEN,
            )
        }
    }
}

// SAFETY: the regions are the driver's own slab windows — the
// composition's promise is one volume at a time.
unsafe impl Send for Slots {}

// ---------------------------------------------------------------------------
// The volume
// ---------------------------------------------------------------------------

/// The NIC server's runtime: the device seam, the slot books, the
/// notify state. Generic over the seam — the composition root builds
/// the real one, the host tests the fake.
pub struct Volume<D: NicDevice, N: NotifyRoute> {
    pub dev: D,
    rx: Slots,
    tx: Slots,
    /// `token → rx slot` (the submission's book).
    rx_by_token: Vec<Option<u8>>,
    tx_by_token: Vec<Option<u8>>,
    /// One bit per TX slot: 1 = free.
    tx_free: u64,
    /// The in-flight transmission count (the drain's edge book).
    tx_live: u8,
    /// The completed packet that still awaits a caller's frame:
    /// `(slot, header_len, packet_len)`.
    rx_pending: Option<(u8, usize, usize)>,
    /// The BIND endpoint (`VOID_CAP` = none) and the notify book.
    notify_ep: u64,
    notify: N,
    rx_notified: bool,
    /// The interrupt lane is up (the demux worker holds the lines) —
    /// BIND's answer tells the stack whether it may sleep.
    pub irq_live: bool,
    tx_was_drained: bool,
    /// The packet ring (`ATTACH`); without one the stack uses `TX`/`RX`.
    ring: Option<DriverEnd>,
}

impl<D: NicDevice, N: NotifyRoute> Volume<D, N> {
    /// Assembles the runtime: the device seam, the two slot
    /// regions (the caller's — the slab's fixed pages) and the
    /// notification route.
    pub fn new(dev: D, rx: Slots, tx: Slots, tokens: usize, notify: N) -> Self {
        Self {
            dev,
            notify,
            rx,
            tx,
            rx_by_token: vec![None; tokens],
            tx_by_token: vec![None; tokens],
            tx_free: if TX_SLOTS >= 64 { u64::MAX } else { (1u64 << TX_SLOTS) - 1 },
            tx_live: 0,
            rx_pending: None,
            notify_ep: VOID_CAP,
            rx_notified: false,
            irq_live: false,
            tx_was_drained: false,
            ring: None,
        }
    }

    /// The adapter's `INFO` description.
    pub fn info(&self) -> NicInfo {
        let mac = self.dev.mac();
        let mut packed = 0u64;
        for &b in mac.iter() {
            packed = (packed << 8) | b as u64;
        }
        NicInfo {
            mac: packed,
            max_packet: MAX_PACKET as u64,
        }
    }

    /// Pre-submits every RX slot (bring-up): the device has its
    /// whole receive surface from the first packet on.
    ///
    /// # Safety
    /// The slot regions are live (the mount's own promise).
    pub unsafe fn bring_rx(&mut self) -> Result<(), u64> {
        for i in 0..self.rx.count {
            unsafe { self.refill_rx(i as u8)? };
        }
        Ok(())
    }

    /// Recycles one RX slot: header rewrite + resubmit, the token
    /// booked back to the slot.
    ///
    /// # Safety
    /// The slot regions are live.
    unsafe fn refill_rx(&mut self, slot: u8) -> Result<(), u64> {
        // SAFETY: the slot regions are live for the volume's life.
        let buf = unsafe { self.rx.slice(slot as usize) };
        let _hdr = self.dev.fill_header(buf).map_err(|_| NIC_E_IO)?;
        match self.dev.rx_submit(buf) {
            Ok(token) => {
                self.rx_by_token[token as usize] = Some(slot);
                Ok(())
            }
            Err(true) => Err(NIC_E_BUSY),
            Err(false) => Err(NIC_E_IO),
        }
    }

    /// The request-word check (the driver performs it before touching
    /// the device or any buffer).
    pub fn validate(&self, req: &Request) -> Result<(), u64> {
        match req.opcode {
            NIC_OP_INFO | NIC_OP_TX | NIC_OP_RX | NIC_OP_BIND | NIC_OP_ATTACH | NIC_OP_KICK => {}
            _ => return Err(NIC_E_BAD_OPCODE),
        }
        if req.opcode == NIC_OP_TX {
            if req.len == 0 || req.len > MAX_PACKET as u64 {
                return Err(NIC_E_BUFFER_RANGE);
            }
        }
        Ok(())
    }

    /// One protocol request — the reply to stamp (the caller's route
    /// carries it out). The frame resolver maps the caller's frame
    /// into the driver's space and releases it before the answer;
    /// the GIO codes it reports map onto the NIC ones at this one
    /// boundary.
    pub fn on_call(&mut self, req: &Request, resolver: &mut dyn FrameResolver) -> Reply {
        // The device's completed transmissions recycle first — a TX
        // caller's slot is the drain's business (and the drain is
        // what fires the TX-drain notification).
        self.drain_tx();

        match req.opcode {
            NIC_OP_INFO => Reply::info(req.tag, &self.info()),
            NIC_OP_TX => self.op_tx(req, resolver),
            NIC_OP_RX => self.op_rx(req, resolver),
            NIC_OP_BIND => self.op_bind(req),
            NIC_OP_ATTACH => self.op_attach(req),
            NIC_OP_KICK => {
                self.pump();
                Reply::ok(req.tag, 0, 0)
            }
            _ => Reply::err(req.tag, NIC_E_BAD_OPCODE),
        }
    }

    /// `TX`: the frame's first `len` bytes go to the wire.
    fn op_tx(&mut self, req: &Request, resolver: &mut dyn FrameResolver) -> Reply {
        if self.tx_free == 0 || !self.dev.can_send() {
            // Backpressure — retry after the notification (or a poll).
            self.fire_notify(NIC_NOTIFY_TX);
            return Reply::err(req.tag, NIC_E_BUSY);
        }
        // The frame must cover the whole packet.
        let frame = match resolver.resolve(req.frame_cap, req.len as usize) {
            Ok(frame) => frame,
            Err(code) => return Reply::err(req.tag, map_resolver_code(code)),
        };
        let slot = self.tx_free.trailing_zeros() as u8;
        // SAFETY: the slot regions are live for the volume's life.
        let buf = unsafe { self.tx.slice(slot as usize) };
        let hdr = match self.dev.fill_header(buf) {
            Ok(hdr) => hdr,
            Err(()) => {
                resolver.release(frame);
                return Reply::err(req.tag, NIC_E_IO);
            }
        };
        let len = req.len as usize;
        if hdr + len > buf.len() {
            resolver.release(frame);
            return Reply::err(req.tag, NIC_E_BUFFER_RANGE);
        }
        // SAFETY: the resolved window is live until `release`.
        unsafe {
            ptr::copy_nonoverlapping(frame.ptr, buf.as_mut_ptr().add(hdr), len);
        }
        let submit = self.dev.tx_submit(&buf[..hdr + len]);
        // The frame is copied out — the caller may reuse it now.
        resolver.release(frame);
        let submit_reply = match submit {
            Ok(token) => {
                self.tx_by_token[token as usize] = Some(slot);
                self.tx_free &= !(1 << slot);
                self.tx_live += 1;
                self.tx_was_drained = false;
                Reply::transferred(req.tag, len as u64)
            }
            Err(true) => Reply::err(req.tag, NIC_E_BUSY),
            Err(false) => Reply::err(req.tag, NIC_E_IO),
        };
        // The TX-ping RX-pong: the driver is running — an unnotified
        // RX availability rings the stack now.
        self.fire_notify_rx_available_if_bound();
        submit_reply
    }

    /// `RX`: the next packet into the caller's frame.
    fn op_rx(&mut self, req: &Request, resolver: &mut dyn FrameResolver) -> Reply {
        // A pending packet is the first claim (its frame was too
        // small once — a bigger one delivers it now).
        if self.rx_pending.is_none() {
            let Some(token) = self.dev.rx_poll() else {
                // The edge book: the next TX-ping delivers the
                // notification.
                self.rx_notified = false;
                static EMPTY: core::sync::atomic::AtomicUsize =
                    core::sync::atomic::AtomicUsize::new(0);
                let n = EMPTY.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                // The hot path never allocates (the driver's heap is a
                // bump arena — a per-poll `format!` leaked it dry);
                // a rare stack-built line keeps the observability.
                if n % 1024 == 0 {
                    rx_log_num(b"nic: rx empty #", n as u64);
                }
                return Reply::err(req.tag, NIC_E_EMPTY);
            };
            let slot = match self.rx_by_token[token as usize] {
                Some(slot) => slot,
                None => return Reply::err(req.tag, NIC_E_IO),
            };
            self.rx_by_token[token as usize] = None;
            // SAFETY: the slot regions are live.
            let buf = unsafe { self.rx.slice(slot as usize) };
            match self.dev.rx_complete(token, buf) {
                Ok((hdr, pkt_len)) if pkt_len > 0 => {
                    self.rx_pending = Some((slot, hdr, pkt_len));
                }
                _ => {
                    // A zero-length or failed reception: recycle
                    // immediately, report nothing yet.
                    return match unsafe { self.refill_rx(slot) } {
                        Ok(()) => Reply::err(req.tag, NIC_E_EMPTY),
                        Err(code) => Reply::err(req.tag, code),
                    };
                }
            }
        }
        let Some((slot, hdr, pkt_len)) = self.rx_pending else {
            unreachable!("the pending slot was just checked")
        };
        // The frame must cover the whole received packet.
        let frame = match resolver.resolve(req.frame_cap, pkt_len) {
            Ok(frame) => frame,
            Err(code) => {
                // All-or-nothing: the packet stays pending for a
                // bigger frame.
                return Reply::err(req.tag, map_resolver_code(code));
            }
        };
        // SAFETY: the resolved window is live until `release`; the
        // packet starts past the slot's own virtio header.
        unsafe {
            ptr::copy_nonoverlapping(
                self.rx.base.add(slot as usize * self.rx.stride + hdr),
                frame.ptr,
                pkt_len,
            );
        }
        resolver.release(frame);
        self.rx_pending = None;
        // The slot returns to the receive queue — after the copy-out,
        // never before it (the device would be free to overwrite the
        // packet mid-copy). Without the recycle the receive surface is
        // exactly the `RX_SLOTS` pre-submissions: the ninth packet has
        // no buffer to land in and the queue goes silently dry
        // (`virtio_net_has_buffers` just refuses).
        //
        // The resubmit cannot meet `QueueFull` (a descriptor was just
        // freed); an `E_IO` here is a dead device — the slot is lost,
        // the next polls answer `NIC_E_EMPTY` forever. The delivery's
        // reply stays `transferred`: this request's truth is the packet
        // that landed, not the queue that died after it.
        let _ = unsafe { self.refill_rx(slot) };
        // The delivery clears the notification book (the stack saw
        // the packet — the next arrival rings again).
        self.rx_notified = false;
        self.fire_notify_rx_available_if_bound();
        Reply::transferred(req.tag, pkt_len as u64)
    }

    /// `BIND`: the stack's notification endpoint (or none).
    fn op_bind(&mut self, req: &Request) -> Reply {
        // The previous binding is the driver's own conveyed cap: drop
        // it before the new one takes its place (a re-BIND or the
        // stack's VOID unbind).
        let old = self.notify_ep;
        if old != VOID_CAP && old != 0 && old != req.frame_cap {
            self.notify.release(old);
        }
        self.notify_ep = if req.frame_cap == 0 { VOID_CAP } else { req.frame_cap };
        self.rx_notified = false;
        Reply::ok(req.tag, if self.irq_live { nicabi::NIC_BIND_IRQ } else { 0 }, 0)
    }

    /// `ATTACH`: the packet ring. Each attach replaces the last one (a
    /// restarted stack brings a new frame).
    fn op_attach(&mut self, req: &Request) -> Reply {
        if req.frame_cap == VOID_CAP || req.frame_cap == 0 {
            return Reply::err(req.tag, NIC_E_NO_BUFFER);
        }
        self.detach();
        let Some(base) = self.notify.map_ring(req.frame_cap) else {
            return Reply::err(req.tag, NIC_E_IO);
        };
        // SAFETY: `map_ring` mapped the ring's pages, pinned, until
        // `unmap_ring`.
        match unsafe { DriverEnd::open(base) } {
            Some(ring) => {
                self.ring = Some(ring);
                self.pump();
                Reply::ok(req.tag, 0, 0)
            }
            None => {
                self.notify.unmap_ring(base);
                Reply::err(req.tag, NIC_E_REFUSED)
            }
        }
    }

    /// Drops the packet ring.
    fn detach(&mut self) {
        if let Some(ring) = self.ring.take() {
            self.notify.unmap_ring(ring.base());
        }
    }

    /// Moves packets between the ring and the device until neither side
    /// can go on, then wakes the stack if it has to know.
    fn pump(&mut self) {
        let Some(mut ring) = self.ring.take() else { return };
        match self.pump_ring(&mut ring) {
            Ok(()) => self.ring = Some(ring),
            Err(Corrupt) => {
                rx_log_num(b"nic: bad ring ", 0);
                self.notify.unmap_ring(ring.base());
            }
        }
    }

    fn pump_ring(&mut self, ring: &mut DriverEnd) -> Result<(), Corrupt> {
        // Transmit. What the device has no room for stays in the ring:
        // the next completion pumps again.
        ring.tx.arm();
        while self.tx_free != 0 && self.dev.can_send() && ring.tx.ready()? {
            let slot = self.tx_free.trailing_zeros() as u8;
            // SAFETY: the slot is free, so no device owns it.
            let buf = unsafe { self.tx.slice(slot as usize) };
            let Ok(hdr) = self.dev.fill_header(buf) else { break };
            let Some(len) = ring.tx.pop(&mut buf[hdr..])? else { break };
            match self.dev.tx_submit(&buf[..hdr + len]) {
                Ok(token) => {
                    self.tx_by_token[token as usize] = Some(slot);
                    self.tx_free &= !(1 << slot);
                    self.tx_live += 1;
                    self.tx_was_drained = false;
                }
                // The wire loses packets; the protocols above resend.
                Err(_) => break,
            }
        }
        if ring.tx.must_wake_producer() {
            self.fire_notify(NIC_NOTIFY_TX);
        }

        // Receive. Without room the packets stay in the device and the
        // stack's kick pumps again.
        let mut fresh = false;
        while self.dev.rx_poll().is_some() && ring.rx.has_room()? {
            let Some(token) = self.dev.rx_poll() else { break };
            let Some(slot) = self.rx_by_token[token as usize].take() else { break };
            // SAFETY: the device gave the slot back.
            let buf = unsafe { self.rx.slice(slot as usize) };
            if let Ok((hdr, len)) = self.dev.rx_complete(token, buf) {
                if len > 0 && hdr + len <= buf.len() {
                    fresh |= ring.rx.push(&buf[hdr..hdr + len])?;
                }
            }
            // SAFETY: the slot regions are live.
            if unsafe { self.refill_rx(slot) }.is_err() {
                break;
            }
        }
        // No flag without a channel to ring: the stack polls, and the
        // first packet after its BIND must still wake it.
        if fresh && self.notify_ep != VOID_CAP && ring.rx.must_kick() {
            if !self.notify.send(self.notify_ep, NIC_NOTIFY_RX) {
                ring.rx.kick_failed();
            }
        }
        Ok(())
    }

    /// The transmit drain: pops every completed transmission,
    /// recycles its slot, takes the drain edge when the in-flight
    /// count reaches zero.
    fn drain_tx(&mut self) {
        while let Some(token) = self.dev.tx_poll() {
            let slot = match self.tx_by_token[token as usize] {
                Some(slot) => slot,
                None => break, // the books lie — the device failed
            };
            self.tx_by_token[token as usize] = None;
            // SAFETY: the slot regions are live.
            let buf = unsafe { self.tx.slice(slot as usize) };
            if self.dev.tx_complete(token, buf).is_err() {
                return; // the device failed — the next drain sees it
            }
            self.tx_free |= 1 << slot;
            self.tx_live -= 1;
        }
        if self.tx_live == 0 && !self.tx_was_drained {
            self.tx_was_drained = true;
            if self.ring.is_none() {
                self.fire_notify(NIC_NOTIFY_TX);
            }
        }
    }

    /// The TX-ping RX-pong: after a TX reply, an unnotified RX
    /// availability rings the stack.
    fn fire_notify_rx_available_if_bound(&mut self) {
        // With a ring the pump does the waking.
        if self.ring.is_none() && self.dev.rx_poll().is_some() && self.notify_ep != VOID_CAP && !self.rx_notified {
            self.fire_notify(NIC_NOTIFY_RX);
            self.rx_notified = true;
        }
    }

    /// The bound line's steal — the IRQ branch's body (the ISR
    /// tranche, docs/servers.md §8): the completed transmissions
    /// recycle (the drain edge rings the stack), then an unnotified
    /// RX availability rings it once. No CALL context, no reply — the
    /// re-checking stack polls the queues it was told about.
    pub fn on_irq(&mut self) {
        self.dev.irq_ack();
        self.drain_tx();
        self.pump();
        self.fire_notify_rx_available_if_bound();
    }

    /// The SEND at the bound endpoint, through the route (best
    /// effort — a dead stack's endpoint fails silently; the next
    /// poll delivers anyway).
    fn fire_notify(&mut self, events: u64) {
        if self.notify_ep != VOID_CAP {
            let _ = self.notify.send(self.notify_ep, events);
        }
    }
}

/// The resolver's GIO error code → the NIC one (the codes are
/// per-protocol stable — the numbers differ).
fn map_resolver_code(gio: u64) -> u64 {
    match gio {
        3 => NIC_E_NO_BUFFER,    // GIO_E_NO_BUFFER → NIC_E_NO_BUFFER
        4 => NIC_E_BUFFER_RANGE, // GIO_E_BUFFER_RANGE → NIC_E_BUFFER_RANGE
        _ => NIC_E_IO,           // GIO_E_IO (and any kernel refusal)
    }
}

/// The frame seam (libdrv's — the GIO codes are its contract).
pub use drv::frame::FrameResolver;

// ---------------------------------------------------------------------------
// The real serve loop (the composition root's exit)
// ---------------------------------------------------------------------------

/// One conveyed IRQ line (the tranche's `ROLE_IRQ` entry
/// materialized: the cap handle and the GSI badge).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqLine {
    /// The line's cap handle (the tranche's `ROLE_IRQ` handle).
    pub cap: u64,
    /// The GSI line (the entry's badge).
    pub line: u64,
}

/// The driver's tranche-derived run authority (BRIEF-6's Kit port: the
/// composition root parses the boot tranche directly — srv-serial's
/// discipline — so the loop's park and ack levers ride this word, not
/// the old libdrv `Kit`): the service doorbell, the own-AS cap, and
/// the conveyed IRQ lines (the v1 poll's held caps, the demux
/// worker's bind set).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authority {
    /// The service doorbell (`ROLE_DOORBELL` — the loop parks here).
    pub service_ep: u64,
    /// The driver's own AS cap (`ROLE_SELF_AS` — window mappings).
    pub as_cap: u64,
    /// The conveyed lines (`ROLE_IRQ`: cap + GSI badge, loader order).
    pub irqs: Vec<IrqLine>,
}

/// The driver's life: NIC_ABI CALLs in, one answer per wake out, the
/// bound IRQ line's notification the other wake (the ISR tranche —
/// [`Volume::on_irq`] is the branch's host-tested body). Returns the
/// exit code on a kernel error (a failed WAIT is the supervisor's
/// business).
///
/// The NIC server's [`nomad::server::Handler`]: one NIC request in,
/// one reply out — the dispatcher's `Volume` under the seam, with
/// the v1 poll-on-boundary in front of every delivery (the serial
/// driver's discipline: nomad binds lines to sleep handles, not
/// channels, and the demux worker is v2 — until then every boundary
/// services the rings).
struct NetHandler<'a, D: NicDevice, N: NotifyRoute> {
    volume: &'a mut Volume<D, N>,
    resolver: &'a mut dyn FrameResolver,
    auth: &'a Authority,
    /// The wired MSI/MSI-X claims' line caps (the `Handler::irq` ack
    /// lane: a claim's own handle is its line word — the demux worker
    /// forwards it, this branch acks it Owned).
    msi_lines: &'a [u64],
}

impl<D: NicDevice, N: NotifyRoute> NetHandler<'_, D, N> {
    /// The unclaimed request cap's destroy (the 2026-12-06 NIC IPC
    /// fix): the client conveys a fresh REF per CALL, the move is
    /// one-way — the reply train carries no cap back. The resolver's
    /// `release` destroys the REF of every frame it mapped (the copy
    /// paths own their `release` calls). What this branch catches is
    /// the REF that arrived and was never resolved — without the
    /// destroy each of those leaked one reference per CALL (the cap
    /// table fills, the long run's quota invariant breaks). The
    /// decision itself is [`conveyed_ref_unclaimed`] — the host
    /// tests pin it.
    fn drop_unclaimed(&mut self, req: &Request, reply: &Reply) {
        if let Some(cap) = conveyed_ref_unclaimed(req, reply) {
            let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(cap as usize));
        }
    }
}

/// Whether the conveyed request cap went unclaimed — `Some(cap)` when
/// the driver must destroy it, `None` when it must not.
///
/// The rule (the cap-life doc's own words): a conveyed frame REF is
/// the DRIVER's from the move on — the copy paths release it
/// (resolved windows), EMPTY/BUSY/validation answers never resolved
/// it (destroy here), and BIND keeps the endpoint as its own state
/// (never destroyed). VOID_CAP and cap id 0 never ride.
pub fn conveyed_ref_unclaimed(req: &Request, reply: &Reply) -> Option<u64> {
    let conveyed = req.frame_cap;
    if conveyed == VOID_CAP || conveyed == 0 {
        return None;
    }
    // BIND keeps the endpoint cap as its own state — never destroyed.
    // ATTACH consumes its frame cap in `map_ring`.
    if req.opcode == NIC_OP_BIND || req.opcode == NIC_OP_ATTACH {
        return None;
    }
    // INFO conveys no frame in this protocol's discipline; the copy
    // paths (TX/RX) released inside `on_call` when they mapped. The
    // statuses below are exactly the "never mapped" words.
    let unclaimed = matches!(
        reply.status,
        NIC_E_EMPTY | NIC_E_BUSY | NIC_E_NO_BUFFER | NIC_E_BUFFER_RANGE
    );
    if unclaimed {
        Some(conveyed)
    } else {
        None
    }
}

impl<D: NicDevice, N: NotifyRoute> nomad::server::Handler
    for NetHandler<'_, D, N>
{
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        // The poll: the rings service before the answer (the v1
        // discipline — no demux worker, the boundary is the wake).
        self.volume.on_irq();
        let req = Request::decode(&data, &caps);
        let reply = match self.volume.validate(&req) {
            Ok(()) => self.volume.on_call(&req, self.resolver),
            Err(code) => Reply::err(req.tag, code),
        };
        self.drop_unclaimed(&req, &reply);
        nomad::server::Reply::ok([reply.tag, reply.status, reply.result0, reply.result1])
    }

    fn notify(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // A fire-and-forget frame rides the same body (the old
        // SYS_SEND shape): the rings poll, the request serves, no
        // reply follows.
        self.volume.on_irq();
        let req = Request::decode(&data, &caps);
        let reply = match self.volume.validate(&req) {
            Ok(()) => self.volume.on_call(&req, self.resolver),
            Err(code) => Reply::err(req.tag, code),
        };
        self.drop_unclaimed(&req, &reply);
    }

    fn irq(&mut self, line: u64) {
        // The demux worker's lane: the device's edges service, the
        // line acks (nomad's `IRQ_ACK` is the EOI) — a conveyed GSI
        // by its tranche cap (Ref), an MSI claim by its own handle
        // (Owned; the worker forwards a claim's handle as its line
        // word, so the lookup is the same word).
        self.volume.on_irq();
        if let Some(irq) = self.auth.irqs.iter().find(|i| i.line == line) {
            let _ = nomad::sleep::irq_ack(
                nomad::cap::CapHandle(irq.cap as usize),
                nomad::cap::CapKind::Ref,
            );
        } else if self.msi_lines.contains(&line) {
            let _ = nomad::sleep::irq_ack(
                nomad::cap::CapHandle(line as usize),
                nomad::cap::CapKind::Owned,
            );
        }
    }
}

/// The run loop: [`nomad::server::ServerLoop`] over the birthright
/// doorbell and self-AS (both loader-conveyed references — see
/// `ServerLoop::bind_conveyed`), the [`NetHandler`] under it.
///
/// The demux worker first: every held line — the conveyed GSIs plus
/// the two `MSI_ALLOC` claims (their own handles are their line
/// words) — binds to one park handle, and a second context of this
/// process forwards each wake as an `IRQ` doorbell word (the
/// [`NetHandler::irq`] lane). Any refusal rolls the binds back and
/// degrades to the request-boundary poll — nothing dies.
/// **Runs only on the nomad target.**
pub fn run<D: NicDevice, N: NotifyRoute>(
    volume: &mut Volume<D, N>,
    resolver: &mut dyn FrameResolver,
    auth: &Authority,
    msi_lines: &[u64],
) -> u64 {
    let claims: alloc::vec::Vec<nomad::demux::DemuxLine> = msi_lines
        .iter()
        .map(|&cap| nomad::demux::DemuxLine {
            cap: nomad::cap::CapHandle(cap as usize),
            kind: nomad::cap::CapKind::Owned,
            line: cap,
        })
        .collect();
    let mut lines: alloc::vec::Vec<nomad::demux::DemuxLine> = auth
        .irqs
        .iter()
        .map(|i| nomad::demux::DemuxLine {
            cap: nomad::cap::CapHandle(i.cap as usize),
            kind: nomad::cap::CapKind::Ref,
            line: i.line,
        })
        .collect();
    lines.extend_from_slice(&claims);
    let bound = !lines.is_empty()
        && drv::serve::spawn_demux_lines(auth.as_cap, auth.service_ep, &lines);
    // Only message vectors count as a live lane: the kernel binds an
    // INTx line but leaves its IO-APIC pin masked, so it never rings
    // (2026-12-11).
    volume.irq_live = bound && !msi_lines.is_empty();
    let mut loop_ = match nomad::server::ServerLoop::bind_conveyed(
        nomad::cap::CapHandle(auth.service_ep as usize),
        nomad::cap::CapHandle(auth.as_cap as usize),
    ) {
        Ok(l) => l,
        Err(e) => return loop_exit(e) as u64,
    };
    let mut handler = NetHandler { volume, resolver, auth, msi_lines };
    loop_exit(loop_.run(&mut handler)) as u64
}

/// The loop's error word as the process exit code.
fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}

// ---------------------------------------------------------------------------
// The host tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::cell::RefCell;
    use alloc::rc::Rc;
    use std::vec::Vec;
    use std::collections::VecDeque;

    use drv::frame::ResolvedFrame;
    use nicabi::NIC_OK;

    /// The scripted device state: RX packets queue up, TX is
    /// observed. Shared between the volume's handle and the test's
    /// observer (the volume owns its clone).
    struct FakeState {
        /// Packets at the wire, not yet bound to a buffer.
        rx_queue: Vec<Vec<u8>>,
        /// Submitted, still-unused receive buffers (their tokens,
        /// FIFO — the avail ring's order).
        rx_avail: VecDeque<u16>,
        /// Completed receptions: `(token, packet)` in completion
        /// order — the used ring.
        rx_done: VecDeque<(u16, Vec<u8>)>,
        tx_log: Vec<Vec<u8>>,
        /// Submitted, still-unreaped transmit tokens (FIFO — the used
        /// ring's order; the RX book's mirror).
        tx_tokens: VecDeque<u16>,
        can_send: bool,
        token: u16,
        /// The receive-queue submit count (the recycle book — the
        /// happy path must return every delivered slot).
        rx_submits: usize,
    }

    /// The scripted device: a handle over the shared state.
    struct FakeNic(Rc<RefCell<FakeState>>);

    impl NicDevice for FakeNic {
        fn mac(&self) -> [u8; 6] {
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
        }
        fn can_send(&self) -> bool {
            self.0.borrow().can_send
        }
        fn fill_header(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
            if buf.len() < 12 {
                return Err(());
            }
            Ok(12)
        }
        fn tx_submit(&mut self, buf: &[u8]) -> Result<u16, bool> {
            assert!(buf.len() >= 12);
            let mut st = self.0.borrow_mut();
            st.tx_log.push(buf[12..].to_vec());
            let token = st.token;
            st.token += 1;
            st.tx_tokens.push_back(token);
            Ok(token)
        }
        fn tx_poll(&mut self) -> Option<u16> {
            let st = self.0.borrow();
            if st.tx_log.is_empty() {
                None
            } else {
                // The next completed transmission's token — the used
                // ring's head, peeked (the pop is tx_complete's).
                st.tx_tokens.front().copied()
            }
        }
        fn tx_complete(&mut self, _token: u16, buf: &[u8]) -> Result<usize, ()> {
            let mut st = self.0.borrow_mut();
            st.tx_tokens.pop_front();
            st.tx_log.clear();
            Ok(buf.len() - 12)
        }
        fn rx_submit(&mut self, _buf: &mut [u8]) -> Result<u16, bool> {
            let mut st = self.0.borrow_mut();
            let token = st.token;
            st.token += 1;
            st.rx_submits += 1;
            st.rx_avail.push_back(token);
            Ok(token)
        }
        fn rx_poll(&mut self) -> Option<u16> {
            let mut st = self.0.borrow_mut();
            // The device binds each arrived packet to the oldest
            // unused buffer, in submission order (the avail ring's).
            while let (Some(_), Some(_)) = (st.rx_queue.first(), st.rx_avail.front()) {
                let packet = st.rx_queue.remove(0);
                let token = st.rx_avail.pop_front().unwrap();
                st.rx_done.push_back((token, packet));
            }
            st.rx_done.front().map(|(token, _)| *token)
        }
        fn rx_complete(&mut self, _token: u16, buf: &mut [u8]) -> Result<(usize, usize), ()> {
            let mut st = self.0.borrow_mut();
            let (_, packet) = st.rx_done.pop_front().expect("a completed reception");
            buf[12..12 + packet.len()].copy_from_slice(&packet);
            Ok((12, packet.len()))
        }
    }

    /// The recorded notification route — the volume owns one handle,
    /// the test reads the other.
    struct FakeNotify(Rc<RefCell<(u64, Vec<u64>)>>);

    impl NotifyRoute for FakeNotify {
        fn send(&mut self, ep: u64, events: u64) -> bool {
            self.0.borrow_mut().0 = ep;
            self.0.borrow_mut().1.push(events);
            true
        }
        fn release(&mut self, ep: u64) {
            RELEASED.with(|r| r.borrow_mut().push(ep));
        }
        fn map_ring(&mut self, cap: u64) -> Option<*mut u8> {
            // The test's capability is the buffer's address.
            (cap != 0xBAD).then_some(cap as *mut u8)
        }
    }

    std::thread_local! {
        /// The released endpoints (the re-BIND's destroy book).
        static RELEASED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }

    #[test]
    fn rebind_releases_the_previous_endpoint_once() {
        let (mut vol, _dev, _notify, _rx, _tx) = volume();
        RELEASED.with(|r| r.borrow_mut().clear());
        let bind = |cap| Request { opcode: NIC_OP_BIND, tag: TAG, len: 0, frame_cap: cap };
        assert_eq!(vol.on_call(&bind(0xE1), &mut FakeResolver::new()).status, NIC_OK);
        assert_eq!(vol.on_call(&bind(0xE2), &mut FakeResolver::new()).status, NIC_OK);
        // The same cap again is not a release (nothing changes hands);
        // the interrupt lane shows in the answer.
        vol.irq_live = true;
        assert_eq!(vol.on_call(&bind(0xE2), &mut FakeResolver::new()).result0, nicabi::NIC_BIND_IRQ);
        assert_eq!(vol.on_call(&bind(0xE2), &mut FakeResolver::new()).status, NIC_OK);
        assert_eq!(vol.on_call(&bind(VOID_CAP), &mut FakeResolver::new()).status, NIC_OK);
        assert_eq!(vol.notify_ep, VOID_CAP);
        RELEASED.with(|r| assert_eq!(*r.borrow(), vec![0xE1, 0xE2]));
    }

    /// The fake resolver: one leaked buffer per resolve.
    struct FakeResolver {
        frame: *mut u8,
        last_need: usize,
        cap_ok: bool,
        small: bool,
    }

    impl FakeResolver {
        fn new() -> Self {
            Self {
                frame: std::boxed::Box::leak(vec![0xA5; 4096].into_boxed_slice()).as_mut_ptr(),
                last_need: 0,
                cap_ok: true,
                small: false,
            }
        }
    }

    impl FrameResolver for FakeResolver {
        fn resolve(&mut self, _frame_cap: u64, need: usize) -> Result<ResolvedFrame, u64> {
            self.last_need = need;
            if !self.cap_ok {
                return Err(3); // GIO_E_NO_BUFFER
            }
            if self.small && need > 1024 {
                return Err(4); // GIO_E_BUFFER_RANGE
            }
            Ok(ResolvedFrame {
                ptr: self.frame,
                len: if self.small { 1024 } else { 4096 },
                read_only: false,
                phys: 0x2000_0000,
                virt: self.frame as u64,
                pages: 1,
            })
        }
        fn release(&mut self, _frame: ResolvedFrame) {}
    }

    fn leaked_region(count: usize) -> &'static mut [u8] {
        std::boxed::Box::leak(vec![0u8; 4096 * count].into_boxed_slice())
    }

    type TestVolume = Volume<FakeNic, FakeNotify>;

    /// The fixture: the volume owns clones of the shared device and
    /// notify state; the test keeps the observer handles.
    fn volume() -> (TestVolume, FakeNic, FakeNotify, &'static mut [u8], &'static mut [u8]) {
        let dev_shared = Rc::new(RefCell::new(FakeState {
            rx_queue: Vec::new(),
            rx_avail: VecDeque::new(),
            rx_done: VecDeque::new(),
            tx_log: Vec::new(),
            tx_tokens: VecDeque::new(),
            can_send: true,
            token: 0,
            rx_submits: 0,
        }));
        let dev = FakeNic(Rc::clone(&dev_shared));
        let notify_shared = Rc::new(RefCell::new((0u64, Vec::new())));
        let notify = FakeNotify(Rc::clone(&notify_shared));
        let rx_mem = leaked_region(RX_SLOTS);
        let tx_mem = leaked_region(TX_SLOTS);
        let rx = Slots {
            base: rx_mem.as_mut_ptr(),
            count: RX_SLOTS,
            stride: 4096,
        };
        let tx = Slots {
            base: tx_mem.as_mut_ptr(),
            count: TX_SLOTS,
            stride: 4096,
        };
        (
            Volume::new(dev, rx, tx, QUEUE_SIZE, notify),
            FakeNic(Rc::clone(&dev_shared)),
            FakeNotify(Rc::clone(&notify_shared)),
            rx_mem,
            tx_mem,
        )
    }

    const TAG: u64 = 0xAB;

    /// A page-aligned ring frame, leaked: its address is the capability.
    fn ring_frame() -> *mut u8 {
        let layout = std::alloc::Layout::from_size_align(nicabi::ring::PAGES * 4096, 4096).unwrap();
        // SAFETY: a nonzero layout.
        unsafe { std::alloc::alloc_zeroed(layout) }
    }

    fn word(opcode: u64, cap: u64) -> Request {
        Request { opcode, tag: TAG, len: 0, frame_cap: cap }
    }

    #[test]
    fn the_ring_carries_packets_both_ways_with_one_wake_per_batch() {
        use nicabi::ring::{StackEnd, SLOT_LEN};
        let (mut vol, dev, notify, _rx, _tx) = volume();
        let mut res = FakeResolver::new();
        // SAFETY: the device is a fake, the regions are leaked.
        unsafe { vol.bring_rx() }.unwrap();
        vol.on_call(&word(NIC_OP_BIND, 0xE1), &mut res);
        let base = ring_frame();
        // SAFETY: the frame is PAGES pages and nobody has it yet.
        let mut stack = unsafe { StackEnd::create(base) };
        assert_eq!(vol.on_call(&word(NIC_OP_ATTACH, base as u64), &mut res).status, NIC_OK);

        stack.tx.push(b"one").unwrap();
        stack.tx.push(b"two").unwrap();
        assert!(stack.tx.must_kick());
        vol.on_call(&word(NIC_OP_KICK, VOID_CAP), &mut res);
        assert_eq!(dev.0.borrow().tx_log, vec![b"one".to_vec(), b"two".to_vec()]);

        notify.0.borrow_mut().1.clear();
        let before = dev.0.borrow().rx_submits;
        dev.0.borrow_mut().rx_queue.extend([vec![1u8; 60], vec![2u8; 1514]]);
        vol.on_irq();
        assert_eq!(notify.0.borrow().1, vec![NIC_NOTIFY_RX], "one wake for the batch");
        assert_eq!(dev.0.borrow().rx_submits, before + 2, "both buffers went back to the device");
        let mut buf = [0u8; SLOT_LEN];
        stack.rx.arm();
        assert_eq!(stack.rx.pop(&mut buf), Ok(Some(60)));
        assert_eq!(stack.rx.pop(&mut buf), Ok(Some(1514)));
        assert_eq!(buf[1513], 2);
        assert_eq!(stack.rx.pop(&mut buf), Ok(None));
    }

    #[test]
    fn a_full_ring_leaves_packets_in_the_device_until_the_stack_makes_room() {
        use nicabi::ring::{StackEnd, RX_SLOTS as RING_RX, SLOT_LEN};
        let (mut vol, dev, _notify, _rx, _tx) = volume();
        let mut res = FakeResolver::new();
        // SAFETY: as above.
        unsafe { vol.bring_rx() }.unwrap();
        let base = ring_frame();
        // SAFETY: as above.
        let mut stack = unsafe { StackEnd::create(base) };
        vol.on_call(&word(NIC_OP_ATTACH, base as u64), &mut res);
        let total = RING_RX as usize + 3;
        // The fake's token book is QUEUE_SIZE long: feed in two parts.
        dev.0.borrow_mut().rx_queue.extend((0..total).map(|i| vec![i as u8; 64]));
        vol.rx_by_token.resize(512, None);
        vol.on_irq();
        let mut buf = [0u8; SLOT_LEN];
        for i in 0..RING_RX {
            assert_eq!(stack.rx.pop(&mut buf), Ok(Some(64)));
            assert_eq!(buf[0], i as u8);
        }
        assert_eq!(stack.rx.pop(&mut buf), Ok(None));
        assert!(stack.rx.must_wake_producer(), "the driver waits for room");
        vol.on_call(&word(NIC_OP_KICK, VOID_CAP), &mut res);
        for i in RING_RX as usize..total {
            assert_eq!(stack.rx.pop(&mut buf), Ok(Some(64)));
            assert_eq!(buf[0], i as u8);
        }
    }

    #[test]
    fn bad_rings_are_refused_and_a_broken_one_is_dropped() {
        use nicabi::ring::StackEnd;
        let (mut vol, _dev, _notify, _rx, _tx) = volume();
        let mut res = FakeResolver::new();
        assert_eq!(vol.on_call(&word(NIC_OP_ATTACH, VOID_CAP), &mut res).status, NIC_E_NO_BUFFER);
        assert_eq!(vol.on_call(&word(NIC_OP_ATTACH, 0xBAD), &mut res).status, NIC_E_IO);
        let base = ring_frame();
        assert_eq!(vol.on_call(&word(NIC_OP_ATTACH, base as u64), &mut res).status, NIC_E_REFUSED);
        // SAFETY: as above.
        let _stack = unsafe { StackEnd::create(base) };
        assert_eq!(vol.on_call(&word(NIC_OP_ATTACH, base as u64), &mut res).status, NIC_OK);
        // The TX lane's head jumps past its slots.
        // SAFETY: inside the frame.
        unsafe { (base.add(320) as *mut u32).write_volatile(1000) };
        vol.on_call(&word(NIC_OP_KICK, VOID_CAP), &mut res);
        assert!(vol.ring.is_none());
    }

    #[test]
    fn info_encodes_the_mac_and_the_bound() {
        let (mut vol, _dev, _notify, _rx, _tx) = volume();
        let req = Request {
            opcode: NIC_OP_INFO,
            tag: TAG,
            len: 0,
            frame_cap: VOID_CAP,
        };
        assert_eq!(vol.validate(&req), Ok(()));
        let reply = vol.on_call(&req, &mut FakeResolver::new());
        assert_eq!(reply.status, NIC_OK);
        let info = NicInfo::decode(reply.result0, reply.result1).unwrap();
        assert_eq!(info.mac, 0x52_54_00_12_34_56);
        assert_eq!(info.max_packet, MAX_PACKET as u64);
    }

    #[test]
    fn validation_rejects_unknown_opcodes_and_bad_lengths() {
        let (vol, _dev, _notify, _rx, _tx) = volume();
        let req = |opcode: u64, len: u64| Request {
            opcode,
            tag: 0,
            len,
            frame_cap: VOID_CAP,
        };
        assert_eq!(vol.validate(&req(NIC_OP_TX, 0)), Err(NIC_E_BUFFER_RANGE));
        assert_eq!(
            vol.validate(&req(NIC_OP_TX, MAX_PACKET as u64 + 1)),
            Err(NIC_E_BUFFER_RANGE)
        );
        assert_eq!(vol.validate(&req(99, 0)), Err(NIC_E_BAD_OPCODE));
        assert_eq!(vol.validate(&req(NIC_OP_RX, 0)), Ok(()));
        assert_eq!(vol.validate(&req(NIC_OP_BIND, 0)), Ok(()));
    }

    #[test]
    fn tx_copies_the_packet_and_books_the_token() {
        let (mut vol, dev, _notify, _rx, _tx) = volume();
        let mut resolver = FakeResolver::new();
        let req = Request {
            opcode: NIC_OP_TX,
            tag: TAG,
            len: 42,
            frame_cap: 7,
        };
        let reply = vol.on_call(&req, &mut resolver);
        assert_eq!(reply, Reply::transferred(TAG, 42));
        // The packet reached the device: the frame's bytes (0xA5) and
        // the header before them.
        let st = dev.0.borrow();
        assert_eq!(st.tx_log.len(), 1);
        assert_eq!(st.tx_log[0], vec![0xA5; 42]);
        drop(st);
        assert_eq!(vol.tx_live, 1);
        // The resolver saw the frame-coverage ask.
        assert_eq!(resolver.last_need, 42);
    }

    #[test]
    fn tx_backpressure_is_busy() {
        let (mut vol, dev, _notify, _rx, _tx) = volume();
        dev.0.borrow_mut().can_send = false;
        let req = Request {
            opcode: NIC_OP_TX,
            tag: TAG,
            len: 8,
            frame_cap: 7,
        };
        let reply = vol.on_call(&req, &mut FakeResolver::new());
        assert_eq!(reply.status, NIC_E_BUSY);
    }

    #[test]
    fn tx_frame_too_small_is_buffer_range() {
        let (mut vol, _dev, _notify, _rx, _tx) = volume();
        let mut resolver = FakeResolver::new();
        resolver.small = true;
        let req = Request {
            opcode: NIC_OP_TX,
            tag: TAG,
            len: 1100,
            frame_cap: 7,
        };
        let reply = vol.on_call(&req, &mut resolver);
        assert_eq!(reply.status, NIC_E_BUFFER_RANGE);
    }

    #[test]
    fn tx_missing_frame_is_no_buffer() {
        let (mut vol, _dev, _notify, _rx, _tx) = volume();
        let mut resolver = FakeResolver::new();
        resolver.cap_ok = false;
        let req = Request {
            opcode: NIC_OP_TX,
            tag: TAG,
            len: 8,
            frame_cap: 7,
        };
        let reply = vol.on_call(&req, &mut resolver);
        assert_eq!(reply.status, NIC_E_NO_BUFFER);
    }

    #[test]
    fn rx_delivers_the_packet_and_refills() {
        let (mut vol, dev, _notify, _rx, _tx) = volume();
        // SAFETY: the slot regions are the fixture's own buffers.
        unsafe { vol.bring_rx() }.unwrap();
        dev.0.borrow_mut().rx_queue.push(vec![0x11; 64]);
        let mut resolver = FakeResolver::new();
        let req = Request {
            opcode: NIC_OP_RX,
            tag: TAG,
            len: 0,
            frame_cap: 7,
        };
        let reply = vol.on_call(&req, &mut resolver);
        assert_eq!(reply, Reply::transferred(TAG, 64));
        // The packet landed past the header in the frame.
        assert_eq!(unsafe { *(resolver.frame as *const u8) }, 0x11);
        // The resolver saw the received length, not the bound.
        assert_eq!(resolver.last_need, 64);
        // The delivery cleared the book.
        assert!(vol.rx_pending.is_none());
        assert!(!vol.rx_notified);
        // The delivery returned the slot: the 8 bring-up
        // submissions plus the delivery's resubmit.
        assert_eq!(dev.0.borrow().rx_submits, RX_SLOTS + 1);
    }

    #[test]
    fn rx_past_the_slots_still_delivers_every_packet() {
        let (mut vol, dev, _notify, _rx, _tx) = volume();
        // SAFETY: the slot regions are the fixture's own buffers.
        unsafe { vol.bring_rx() }.unwrap();
        let req = Request {
            opcode: NIC_OP_RX,
            tag: TAG,
            len: 0,
            frame_cap: 7,
        };
        // More packets than the pre-submitted slots: every delivery
        // must return its slot to the receive queue — the ninth packet
        // has no buffer without the recycles (the queue was drained
        // dry on the happy path before the fix).
        for i in 0..RX_SLOTS + 4 {
            dev.0.borrow_mut().rx_queue.push(vec![i as u8; 16]);
            let reply = vol.on_call(&req, &mut FakeResolver::new());
            assert_eq!(reply, Reply::transferred(TAG, 16), "packet {} delivered", i);
        }
        // Every delivery resubmitted: 8 at bring-up + one per packet.
        assert_eq!(dev.0.borrow().rx_submits, RX_SLOTS + RX_SLOTS + 4);
    }

    #[test]
    fn rx_empty_is_empty_not_a_failure() {
        let (mut vol, _dev, _notify, _rx, _tx) = volume();
        let req = Request {
            opcode: NIC_OP_RX,
            tag: TAG,
            len: 0,
            frame_cap: 7,
        };
        let reply = vol.on_call(&req, &mut FakeResolver::new());
        assert_eq!(reply.status, NIC_E_EMPTY);
    }

    #[test]
    fn rx_small_frame_leaves_the_packet_pending() {
        let (mut vol, dev, _notify, _rx, _tx) = volume();
        // SAFETY: the slot regions are the fixture's own buffers.
        unsafe { vol.bring_rx() }.unwrap();
        dev.0.borrow_mut().rx_queue.push(vec![0x22; 1200]);
        // The fake's small frame (1024) refuses the 1200-byte packet.
        let mut resolver = FakeResolver::new();
        resolver.small = true;
        let req = Request {
            opcode: NIC_OP_RX,
            tag: TAG,
            len: 0,
            frame_cap: 7,
        };
        let reply = vol.on_call(&req, &mut resolver);
        assert_eq!(reply.status, NIC_E_BUFFER_RANGE);
        assert!(vol.rx_pending.is_some());
        // A big frame delivers the pending packet.
        let mut resolver = FakeResolver::new();
        let reply = vol.on_call(&req, &mut resolver);
        assert_eq!(reply, Reply::transferred(TAG, 1200));
        assert!(vol.rx_pending.is_none());
    }

    #[test]
    fn bind_stores_the_endpoint_and_the_notify_fires_at_the_tx_edge() {
        let (mut vol, dev, notify, _rx, _tx) = volume();
        // SAFETY: the slot regions are the fixture's own buffers.
        unsafe { vol.bring_rx() }.unwrap();
        let bind = Request {
            opcode: NIC_OP_BIND,
            tag: TAG,
            len: 0,
            frame_cap: 0xEE, // a real cap id, not VOID
        };
        let reply = vol.on_call(&bind, &mut FakeResolver::new());
        assert_eq!(reply.status, NIC_OK);
        assert_eq!(vol.notify_ep, 0xEE);

        // A packet arrives; the stack is parked — the notification
        // fires at the next running edge (the TX's drain).
        dev.0.borrow_mut().rx_queue.push(vec![0x33; 16]);
        let tx = Request {
            opcode: NIC_OP_TX,
            tag: 1,
            len: 8,
            frame_cap: 7,
        };
        let reply = vol.on_call(&tx, &mut FakeResolver::new());
        assert_eq!(reply, Reply::transferred(1, 8));
        assert!(vol.rx_notified, "the RX edge was taken");
        let (ep, log) = &*notify.0.borrow();
        assert_eq!(*ep, 0xEE, "the SEND went to the bound endpoint");
        assert_eq!(log, &vec![nicabi::NIC_NOTIFY_RX], "the SEND fired once");
    }

    #[test]
    fn bind_void_is_no_notifications() {
        let (mut vol, _dev, _notify, _rx, _tx) = volume();
        let bind = Request {
            opcode: NIC_OP_BIND,
            tag: TAG,
            len: 0,
            frame_cap: VOID_CAP,
        };
        assert_eq!(vol.on_call(&bind, &mut FakeResolver::new()).status, NIC_OK);
        assert_eq!(vol.notify_ep, VOID_CAP);
    }

    #[test]
    fn the_drain_recycles_tx_slots() {
        let (mut vol, dev, notify, _rx, _tx) = volume();
        // The notification route is bound (the TX-drain SEND is the
        // claim under test).
        let bind = Request {
            opcode: NIC_OP_BIND,
            tag: 9,
            len: 0,
            frame_cap: 0xEE,
        };
        assert_eq!(vol.on_call(&bind, &mut FakeResolver::new()).status, NIC_OK);
        // One TX in flight.
        let tx = Request {
            opcode: NIC_OP_TX,
            tag: 1,
            len: 32,
            frame_cap: 7,
        };
        let _ = vol.on_call(&tx, &mut FakeResolver::new());
        assert_eq!(vol.tx_live, 1);
        assert_eq!(vol.tx_free, (1 << TX_SLOTS) - 1 - 1);
        // The next call (any op) drains the completion first: an
        // INFO request rides the drain.
        let info = Request {
            opcode: NIC_OP_INFO,
            tag: 2,
            len: 0,
            frame_cap: VOID_CAP,
        };
        let _ = vol.on_call(&info, &mut FakeResolver::new());
        assert_eq!(vol.tx_live, 0);
        assert_eq!(vol.tx_free, (1 << TX_SLOTS) - 1);
        assert!(vol.tx_was_drained, "the drain edge was taken");
        // The drain fired the TX-drain notification.
        let (_, log) = &*notify.0.borrow();
        assert_eq!(log, &vec![nicabi::NIC_NOTIFY_TX]);
        let _ = dev;
    }

    #[test]
    fn the_irq_edge_drains_tx_and_rings_the_bound_stack_once() {
        let (mut vol, dev, notify, _rx, _tx) = volume();
        // SAFETY: the slot regions are the fixture's own buffers (the
        // receive surface the arrived packet binds to — the honest
        // fake models the avail ring, and an un-brought queue has no
        // buffer for the packet).
        unsafe { vol.bring_rx() }.unwrap();
        // BIND: the stack's endpoint (the fire book records it).
        let bind = Request {
            opcode: NIC_OP_BIND,
            tag: 9,
            len: 0,
            frame_cap: 0x77,
        };
        assert_eq!(vol.on_call(&bind, &mut FakeResolver::new()).status, NIC_OK);
        // One transmission in flight (the fake completes it on the
        // next poll), a packet waiting behind it.
        let tx = Request {
            opcode: NIC_OP_TX,
            tag: 1,
            len: 32,
            frame_cap: 7,
        };
        assert_eq!(vol.on_call(&tx, &mut FakeResolver::new()).status, NIC_OK);
        dev.0.borrow_mut().rx_queue.push(vec![0x33; 16]);

        // The line's steal: the completion recycles (the TX-drain
        // event), the packet's availability rings the stack.
        vol.on_irq();
        assert_eq!(vol.tx_live, 0, "the in-flight transmission drained");
        assert_eq!(vol.tx_free, (1 << TX_SLOTS) - 1, "the slot returned to the books");
        let (ep, log) = &*notify.0.borrow();
        assert_eq!(*ep, 0x77);
        assert_eq!(log, &vec![nicabi::NIC_NOTIFY_TX, nicabi::NIC_NOTIFY_RX]);

        // The second steal does not ring twice: the drain edge was
        // taken, the RX notification book is spent until the stack
        // polls the packet away.
        vol.on_irq();
        let (ep, log) = &*notify.0.borrow();
        assert_eq!(*ep, 0x77);
        assert_eq!(
            log,
            &vec![nicabi::NIC_NOTIFY_TX, nicabi::NIC_NOTIFY_RX],
            "the books do not ring twice"
        );
    }

    #[test]
    fn an_unbound_volume_fires_nothing_on_the_line() {
        let (mut vol, dev, notify, _rx, _tx) = volume();
        // SAFETY: the slot regions are the fixture's own buffers (the
        // arrived packet needs a posted buffer for the RX edge to
        // exist at all — the edge fires and finds no endpoint).
        unsafe { vol.bring_rx() }.unwrap();
        // No BIND: the line's edges still drain, the notifications
        // have nowhere to go (the poll is the only delivery).
        let tx = Request {
            opcode: NIC_OP_TX,
            tag: 1,
            len: 32,
            frame_cap: 7,
        };
        assert_eq!(vol.on_call(&tx, &mut FakeResolver::new()).status, NIC_OK);
        dev.0.borrow_mut().rx_queue.push(vec![0x33; 16]);
        vol.on_irq();
        assert_eq!(vol.tx_live, 0, "the drain still ran");
        let (_, log) = &*notify.0.borrow();
        assert!(log.is_empty(), "no endpoint, no SEND");
    }

    #[test]
    fn the_gio_codes_map_onto_the_nic_ones() {
        assert_eq!(map_resolver_code(3), NIC_E_NO_BUFFER);
        assert_eq!(map_resolver_code(4), NIC_E_BUFFER_RANGE);
        assert_eq!(map_resolver_code(6), NIC_E_IO);
        assert_eq!(map_resolver_code(99), NIC_E_IO);
    }

    /// The conveyed frame REF's life (the 2026-12-06 NIC IPC fix):
    /// the never-mapped answers destroy the reference HERE, the
    /// mapped paths released it in the resolver, BIND keeps its
    /// endpoint. One responsible per conveyed reference — the long
    /// run's quota invariant.
    #[test]
    fn the_unclaimed_ref_row() {
        let req = |opcode: u64, cap: u64| Request {
            opcode,
            tag: 0,
            len: 0,
            frame_cap: cap,
        };
        // EMPTY (the RX poll), BUSY (the TX backpressure), the
        // resolver's refusals — never mapped, the driver destroys.
        assert_eq!(
            conveyed_ref_unclaimed(&req(NIC_OP_RX, 0x77), &Reply::err(0, NIC_E_EMPTY)),
            Some(0x77)
        );
        assert_eq!(
            conveyed_ref_unclaimed(&req(NIC_OP_TX, 0x77), &Reply::err(0, NIC_E_BUSY)),
            Some(0x77)
        );
        assert_eq!(
            conveyed_ref_unclaimed(
                &req(NIC_OP_TX, 0x77),
                &Reply::err(0, NIC_E_BUFFER_RANGE)
            ),
            Some(0x77)
        );
        assert_eq!(
            conveyed_ref_unclaimed(&req(NIC_OP_TX, 0x77), &Reply::err(0, NIC_E_NO_BUFFER)),
            Some(0x77)
        );
        // The delivered answers: the copy paths released the mapped
        // windows (release → cap destroy) — never destroyed here (a
        // double destroy would eat a neighbour's handle).
        assert_eq!(
            conveyed_ref_unclaimed(&req(NIC_OP_TX, 0x77), &Reply::transferred(0, 42)),
            None
        );
        assert_eq!(
            conveyed_ref_unclaimed(&req(NIC_OP_RX, 0x77), &Reply::transferred(0, 64)),
            None
        );
        // BIND keeps the endpoint cap as its own state.
        assert_eq!(
            conveyed_ref_unclaimed(&req(NIC_OP_BIND, 0xEE), &Reply::ok(0, 0, 0)),
            None
        );
        // VOID_CAP and cap id 0 never ride (0 is a real id elsewhere;
        // here it is the plain "no cap" word the client sends for
        // INFO/wordless ops).
        assert_eq!(
            conveyed_ref_unclaimed(&req(NIC_OP_INFO, VOID_CAP), &Reply::info(0, &NicInfo {
                mac: 0,
                max_packet: 0
            })),
            None
        );
        assert_eq!(
            conveyed_ref_unclaimed(&req(NIC_OP_RX, 0), &Reply::err(0, NIC_E_EMPTY)),
            None
        );
    }
}
