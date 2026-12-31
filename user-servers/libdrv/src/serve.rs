//! The serve loop: the delivered invocation → stream dispatch →
//! reply, the IRQ branch, and the run loop (the composition root's
//! business).
//!
//! ## The message round trip (both branches)
//!
//! A client's CALL steals the parked driver: the delivered register
//! file is `r0` = brand, `r1` = the CALL marker, `r2..r5` = the
//! request data, `r6..r9` = the transferred capability ids **in the
//! driver's space**, `r10` = the one-shot resume capability. The
//! reply is `SYS_RETURN` through that resume — which parks in
//! return-and-wait, so the loop never re-WAITs after a reply.
//!
//! A bound IRQ line's notification steals the same wait: `r0` = the
//! binding brand (`DRIVER_IRQ_BRAND`), `r1` = the notify marker,
//! `r2` = the GSI line, no resume capability. The branch services
//! the device, acks the line (`SYS_IRQ_ACK` — the kernel unmasks and
//! ends the in-flight notification), and WAITs again.
//!
//! A bound **MSI-X vector's** notification steals the same wait the
//! same way (`r0` = `DRIVER_MSIX_BRAND`, `r2` = the table entry) —
//! no ack: a message has no line to end, a storm is masked, not
//! EOId.
//!
//! One wait, two branches, zero locks — the UDI region, transplanted.

use crate::chardev::{CharDev, CharInfo};
use crate::frame::FrameResolver;
use crate::kit::Kit;
use devabi::{DRIVER_IRQ_BRAND, DRIVER_MSIX_BRAND};
use gio::{Reply, Request, VOID_CAP};

/// The invocation marker of a CALL (the kernel's `SYS_CALL` opcode
/// value — the steal reuses the opcode space; pinned by the test
/// below).
pub const OPC_CALL: u64 = 1;
/// The invocation marker of an asynchronous notification (the
/// kernel's `OPC_NOTIFY`).
pub const OPC_NOTIFY: u64 = 6;

/// The invocation message the driver sees, unpacked.
pub struct Invocation {
    /// The caller's brand (`r0`) — or the notification's binding
    /// brand, in the IRQ branch.
    pub brand: u64,
    /// The marker (`r1`): [`OPC_CALL`] or [`OPC_NOTIFY`].
    pub marker: u64,
    /// The resume capability id (`r10`) — the reply's route back
    /// (meaningless in the IRQ branch: notifications carry no reply).
    pub resume_cap: u64,
    /// The request's four data slots (`r2..r5`) — or, in the IRQ
    /// branch, `data[0]` = the GSI line.
    pub data: [u64; 4],
    /// The request's four capability ids in the driver's space
    /// (`r6..r9`).
    pub caps: [u64; 4],
}

impl Invocation {
    /// Unpacks a delivered register file (`m.r` — logical `r1..r10`).
    pub fn unpack(regs: &[u64; 10], brand: u64) -> Self {
        Self {
            brand,
            marker: regs[0],
            resume_cap: regs[9],
            data: [regs[1], regs[2], regs[3], regs[4]],
            caps: [regs[5], regs[6], regs[7], regs[8]],
        }
    }

    /// Whether this delivery is a bound IRQ line's notification (the
    /// brand must be the driver's own — a foreign notification is
    /// none of the runtime's business and waits out).
    pub fn is_irq(&self) -> bool {
        self.marker == OPC_NOTIFY && self.brand == DRIVER_IRQ_BRAND
    }

    /// The GSI line a notification carries (`r2`).
    pub const fn irq_line(&self) -> u64 {
        self.data[0]
    }

    /// Whether this delivery is a bound **MSI-X vector's**
    /// notification — the message-signaled twin of [`is_irq`]: same
    /// wait, same steal, a different brand and a different payload
    /// word (the table entry, never a GSI).
    pub fn is_msix(&self) -> bool {
        self.marker == OPC_NOTIFY && self.brand == DRIVER_MSIX_BRAND
    }

    /// The MSI-X **table entry** a notification carries (`r2` — the
    /// kernel's own payload: the entry that fired, paired with `r3` =
    /// the device; the driver names its entries, the kernel numbers
    /// the vectors).
    pub const fn msix_entry(&self) -> u64 {
        self.data[0]
    }

    /// Decodes the GIO request from the payload.
    pub fn request(&self) -> Request {
        Request::decode(&self.data, &self.caps)
    }
}

/// Serves one delivered invocation (both branches, host-tested):
///
/// * the IRQ branch — [`CharDev::intr`], then `ack(line)` (the
///   composition passes the `SYS_IRQ_ACK` of the matching cap), no
///   reply;
/// * the CALL branch — the GIO-stream dispatch over the frame
///   resolver, the reply's four data words.
///
/// Any other marker (a foreign brand's notification, a fault echo)
/// answers `None` and no reply — the loop simply parks again.
pub fn dispatch<D: CharDev, R: FrameResolver>(
    dev: &mut D,
    resolver: &mut R,
    inv: &Invocation,
    ack: &mut dyn FnMut(u64),
) -> Option<[u64; 4]> {
    if inv.marker == OPC_NOTIFY {
        if !inv.is_irq() {
            return None; // a foreign notification: not ours to serve
        }
        dev.intr(inv.irq_line());
        ack(inv.irq_line());
        return None;
    }
    if inv.marker != OPC_CALL {
        return None; // unknown delivery: park again
    }
    let req = inv.request();
    let reply = serve_stream(dev, resolver, &req);
    let mut out = [0u64; 4];
    reply.encode(&mut out);
    Some(out)
}

/// The GIO-stream dispatcher (the CALL branch's body).
fn serve_stream<D: CharDev, R: FrameResolver>(
    dev: &mut D,
    resolver: &mut R,
    req: &Request,
) -> Reply {
    let tag = req.tag;
    if !req.known_opcode() {
        return Reply::err(tag, gio::GIO_E_BAD_OPCODE);
    }
    match req.opcode {
        gio::GIO_OP_INFO => {
            let CharInfo { rx_capacity } = dev.info();
            // `result0` = the ring's capacity; `result1` = the byte
            // unit (a stream's "block" — 1, never read-only).
            Reply::ok(tag, rx_capacity as u64, 1)
        }
        gio::GIO_OP_READ | gio::GIO_OP_WRITE => {
            if req.count == 0 {
                return Reply::err(tag, gio::GIO_E_BOUNDS);
            }
            if req.frame_cap == VOID_CAP {
                return Reply::err(tag, gio::GIO_E_NO_BUFFER);
            }
            match resolver.resolve(req.frame_cap, req.count as usize) {
                Ok(frame) => {
                    let count = req.count.min(frame.len as u64) as usize;
                    // SAFETY: the resolver contract — one live mapped
                    // window per resolve, valid until `release`; the
                    // slices below stay inside `count` ≤ frame.len.
                    let moved = unsafe {
                        if req.opcode == gio::GIO_OP_READ {
                            if frame.read_only {
                                // A read-only frame cannot convey a
                                // device write — the disk server's rule.
                                resolver.release(frame);
                                return Reply::err(tag, gio::GIO_E_NO_BUFFER);
                            }
                            let buf = core::slice::from_raw_parts_mut(frame.ptr, count);
                            dev.read(buf)
                        } else {
                            let buf = core::slice::from_raw_parts(frame.ptr, count);
                            dev.write(buf)
                        }
                    };
                    resolver.release(frame);
                    Reply::ok(tag, moved as u64, 0)
                }
                Err(status) => Reply::err(tag, status),
            }
        }
        gio::GIO_OP_FLUSH => {
            if dev.flush() {
                Reply::ok(tag, 0, 0)
            } else {
                Reply::err(tag, gio::GIO_E_IO)
            }
        }
        // `known_opcode` filtered the rest.
        _ => Reply::err(tag, gio::GIO_E_BAD_OPCODE),
    }
}

/// The run loop: [`nomad::server::ServerLoop`] over the birthright
/// doorbell and self-AS (both loader-conveyed references — see
/// `ServerLoop::bind_conveyed`), the [`KitHandler`] under it.
///
/// ## The wait discipline (v1: the poll)
///
/// The IRQ lines never arrive in v1: nomad binds lines to **sleep
/// handles**, not channels (PORT.md's gap table), and the demux
/// worker — a second context that `SLEEP_WAIT`s the bound lines and
/// forwards `IRQ` doorbell words — is not spawned yet. Until it is,
/// every request boundary **polls** the device (the timer server's
/// poll-on-boundary discipline): the handler's `service` runs before
/// the answer, so a READ observes what the (missing) interrupt would
/// have moved. The honest cost: no requests, no drains.
///
/// Returns the loop's error word as the process exit code (the old
/// ABI's error-word discipline, carried over for the supervisor's
/// logs). **Runs only on the nomad target.**
pub fn run<D: CharDev, R: FrameResolver>(
    dev: &mut D,
    resolver: &mut R,
    kit: &Kit,
) -> u64 {
    let mut loop_ = match nomad::server::ServerLoop::bind_conveyed(
        nomad::cap::CapHandle(kit.service_ep as usize),
        nomad::cap::CapHandle(kit.as_cap as usize),
    ) {
        Ok(l) => l,
        Err(e) => return loop_exit(e) as u64,
    };
    // The poll's word: the first bound line (the manifest's own
    // order); a lineless device (a polled-only card) polls on zero.
    let line = kit.irqs.first().map(|i| i.line as u64).unwrap_or(0);
    let mut handler = KitHandler { dev, resolver, kit, line };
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

/// The kit's [`nomad::server::Handler`]: one GIO-stream request in,
/// one reply out — the dispatcher above under the seam, with the v1
/// poll-on-boundary in front of every delivery and the demux-worker
/// lane wired for the round that spawns it.
pub struct KitHandler<'a, D: CharDev, R: FrameResolver> {
    /// The device.
    pub dev: &'a mut D,
    /// The frame resolver (the conveyed buffers).
    pub resolver: &'a mut R,
    /// The kit (the IRQ caps' ack levers — `ROLE_IRQ` handles).
    pub kit: &'a Kit,
    /// The poll's word (the first bound line; zero for a lineless
    /// device).
    pub line: u64,
}

impl<'a, D: CharDev, R: FrameResolver> KitHandler<'a, D, R> {
    /// The v1 poll: the receive IRQ never arrives (no demux worker),
    /// so every boundary services the device itself.
    fn service(&mut self) {
        if self.line != 0 {
            self.dev.intr(self.line);
        }
    }
}

impl<D: CharDev, R: FrameResolver> nomad::server::Handler for KitHandler<'_, D, R> {
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        self.service();
        let req = Request::decode(&data, &caps);
        let reply = serve_stream(self.dev, self.resolver, &req);
        let mut out = [0u64; 4];
        reply.encode(&mut out);
        nomad::server::Reply::ok(out)
    }

    fn notify(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // A fire-and-forget frame rides the same body (the old
        // SYS_SEND shape).
        self.service();
        let req = Request::decode(&data, &caps);
        let _ = serve_stream(self.dev, self.resolver, &req);
    }

    fn irq(&mut self, line: u64) {
        // The demux worker's lane (v2 on target, host-pinned by the
        // dispatch tests below): service the device on the fired
        // line, then ack it (nomad's `IRQ_ACK` is the EOI).
        self.dev.intr(line);
        if let Some(irq) = self.kit.irqs.iter().find(|i| i.line as u64 == line) {
            let _ = nomad::sleep::irq_ack(
                nomad::cap::CapHandle(irq.cap as usize),
                nomad::cap::CapKind::Ref,
            );
        }
    }
}

/// Spawns the demux worker for a driver's own lines — the v2 IRQ
/// lane (PORT.md's gap №4, closed in the port): every conveyed
/// `ROLE_IRQ` line (plus the caller's own claims — `MSI_ALLOC`
/// handles) binds to one park handle, and a second context of this
/// same process forwards each wake as an `IRQ` doorbell word into the
/// loop ([`nomad::server::Handler::irq`] services the device and
/// acks, as ever).
///
/// Any refusal — a line that won't bind, a context that won't spawn —
/// rolls the binds back and **degrades to the v1 discipline** (the
/// request-boundary poll; see [`bind_irqs`]): the worker is a
/// throughput lane, never a dependency. Returns whether the worker
/// lives. **Runs only on the target** (the real spawn dialogue).
pub fn spawn_demux(kit: &Kit, extra: &[nomad::demux::DemuxLine]) -> bool {
    let mut lines: alloc::vec::Vec<nomad::demux::DemuxLine> = alloc::vec::Vec::new();
    for irq in kit.irqs.iter() {
        // A conveyed birthright line: the badge (the GSI word) is the
        // line word the loop's irq branch already knows how to ack.
        lines.push(nomad::demux::DemuxLine {
            cap: nomad::cap::CapHandle(irq.cap as usize),
            kind: nomad::cap::CapKind::Ref,
            line: irq.line as u64,
        });
    }
    lines.extend_from_slice(extra);
    spawn_demux_lines(kit.as_cap, kit.service_ep, &lines)
}

/// The tranche-parsed twin of [`spawn_demux`] (BRIEF-6's Kit port: the
/// drivers that parse the boot tranche directly — drv-net's own
/// discipline, srv-serial's precedent — carry no [`Kit`]): the same
/// spawn over the primitive parts — the own-AS cap, the service
/// doorbell, the lines already collected (the conveyed `ROLE_IRQ` caps
/// plus the caller's own claims). The refusal and the degrade are the
/// same rule: the worker is a throughput lane, never a dependency.
/// **Runs only on the target** (the real spawn dialogue).
pub fn spawn_demux_lines(
    as_cap: u64,
    service_ep: u64,
    lines: &[nomad::demux::DemuxLine],
) -> bool {
    use nomad::demux::{RealDemuxSys, SpawnPlan};
    use nomad::log;
    let plan = SpawnPlan {
        as_cap: nomad::cap::CapHandle(as_cap as usize),
        as_kind: nomad::cap::CapKind::Ref,
        doorbell: nomad::cap::CapHandle(service_ep as usize),
        doorbell_kind: nomad::cap::CapKind::Ref,
        lines,
        prio: nomad::demux::DEFAULT_PRIO,
        tick: None,
    };
    match nomad::demux::spawn(&mut RealDemuxSys, &plan) {
        Ok(_) => true,
        Err(why) => {
            log::log(alloc::format!("demux: refused, {why:?}").as_bytes());
            false
        }
    }
}

/// Holds the kit's IRQ line caps — **the honest v1 shape** (PORT.md's
/// gap table, the IRQ plane): nomad binds lines to **sleep handles**,
/// not channels, so the old `SYS_IRQ_BIND(irq, ep, brand)`'s
/// stolen-wake shape has no counterpart. The v2 lane is
/// [`spawn_demux_lines`] below (a second context sleeping on the
/// lines and forwarding `IRQ` doorbell words); this function keeps
/// the C-veneer composition's shape (capi.rs) — the caps' books stay
/// held, the loop polls on request boundaries.
pub fn bind_irqs(kit: &Kit) -> u64 {
    // The caps stay on the kit's books; the poll covers v1. The
    // returned word is always success — the function's contract (a
    // future bind would surface the kernel's refusal word here).
    let _ = kit.irqs;
    0
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::frame::FrameResolverFake;
    use alloc::vec::Vec;

    /// The markers are the dispatch vocabulary's frozen words (the
    /// old kernel's opcode space; the port keeps the numbers so every
    /// handler below the seam survives — pinned so the loop cannot
    /// drift).
    #[test]
    fn the_markers_are_the_frozen_words() {
        assert_eq!(OPC_CALL, 1);
        // OPC_NOTIFY is the IPC layer's 6 (SYS_YIELD is 5, the notify
        // marker one past it — the subsystem's own constant, restated).
        assert_eq!(OPC_NOTIFY, 6);
    }

    /// A scripted character device: a ring the tests fill and drain.
    struct ScriptDev {
        rx: Vec<u8>,
        tx: Vec<u8>,
        flushed: usize,
        interrupted: Vec<u64>,
        rx_capacity: u32,
        flush_ok: bool,
    }

    impl ScriptDev {
        fn new(rx: Vec<u8>) -> Self {
            Self {
                rx,
                tx: Vec::new(),
                flushed: 0,
                interrupted: Vec::new(),
                rx_capacity: 256,
                flush_ok: true,
            }
        }
    }

    impl CharDev for ScriptDev {
        fn info(&self) -> CharInfo {
            CharInfo { rx_capacity: self.rx_capacity }
        }

        fn read(&mut self, buf: &mut [u8]) -> usize {
            let n = buf.len().min(self.rx.len());
            buf[..n].copy_from_slice(&self.rx[..n]);
            self.rx.drain(..n);
            n
        }

        fn write(&mut self, buf: &[u8]) -> usize {
            self.tx.extend_from_slice(buf);
            buf.len()
        }

        fn flush(&mut self) -> bool {
            self.flushed += 1;
            self.flush_ok
        }

        fn intr(&mut self, line: u64) {
            self.interrupted.push(line);
        }
    }

    fn call(op: u64, tag: u64, count: u64, frame: u64) -> Invocation {
        Invocation {
            brand: 0xCD,
            marker: OPC_CALL,
            resume_cap: 0x91,
            data: [op, tag, 0, count],
            caps: [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        }
    }

    fn notify(brand: u64, line: u64) -> Invocation {
        Invocation {
            brand,
            marker: OPC_NOTIFY,
            resume_cap: 0,
            data: [line, 0, 0, 0],
            caps: [VOID_CAP; 4],
        }
    }

    #[test]
    fn info_answers_the_ring_capacity_and_the_byte_unit() {
        let mut dev = ScriptDev::new(Vec::new());
        dev.rx_capacity = 512;
        let mut resolver = FrameResolverFake::new();
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_INFO, 7, 0, VOID_CAP), &mut |_| {})
            .unwrap();
        assert_eq!(out, [7, gio::GIO_OK, 512, 1]);
    }

    #[test]
    fn read_drains_what_is_pending_into_the_frame() {
        let mut dev = ScriptDev::new(alloc::vec![b'h', b'i', b'!']);
        let mut resolver = FrameResolverFake::new();
        resolver.add(0x50, alloc::vec![0u8; 16], false);

        // Ask for 8, the ring holds 3: result0 = 3, the frame holds them.
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_READ, 3, 8, 0x50), &mut |_| {})
            .unwrap();
        assert_eq!(out, [3, gio::GIO_OK, 3, 0]);
        assert_eq!(&resolver.bytes(0x50).unwrap()[..3], b"hi!");

        // An empty ring answers a legal zero (nothing pending).
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_READ, 4, 8, 0x50), &mut |_| {})
            .unwrap();
        assert_eq!(out, [4, gio::GIO_OK, 0, 0], "zero is not an error");
    }

    #[test]
    fn write_pushes_from_the_frame_and_reports_the_count() {
        let mut dev = ScriptDev::new(Vec::new());
        let mut resolver = FrameResolverFake::new();
        resolver.add(0x51, alloc::vec![b'A', b'B', b'C', b'D'], false);

        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_WRITE, 5, 4, 0x51), &mut |_| {})
            .unwrap();
        assert_eq!(out, [5, gio::GIO_OK, 4, 0]);
        assert_eq!(dev.tx, b"ABCD");
    }

    #[test]
    fn the_frame_rules_are_the_disk_servers_rules() {
        let mut dev = ScriptDev::new(alloc::vec![b'x']);
        let mut resolver = FrameResolverFake::new();

        // No frame on READ/WRITE.
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_READ, 1, 1, VOID_CAP), &mut |_| {})
            .unwrap();
        assert_eq!(out[1], gio::GIO_E_NO_BUFFER);
        // Zero count.
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_WRITE, 2, 0, 0x51), &mut |_| {})
            .unwrap();
        assert_eq!(out[1], gio::GIO_E_BOUNDS);
        // The frame too small.
        resolver.add(0x52, alloc::vec![0u8; 4], false);
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_READ, 3, 8, 0x52), &mut |_| {})
            .unwrap();
        assert_eq!(out[1], gio::GIO_E_BUFFER_RANGE);
        // A read-only frame cannot convey a device write (READ).
        resolver.add(0x53, alloc::vec![0u8; 8], true);
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_READ, 4, 8, 0x53), &mut |_| {})
            .unwrap();
        assert_eq!(out[1], gio::GIO_E_NO_BUFFER);
        // ... but WRITE accepts one gladly.
        resolver.add(0x54, alloc::vec![b'Z'; 8], true);
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_WRITE, 5, 8, 0x54), &mut |_| {})
            .unwrap();
        assert_eq!(out, [5, gio::GIO_OK, 8, 0]);
        // An unknown cap.
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_READ, 6, 1, 0x99), &mut |_| {})
            .unwrap();
        assert_eq!(out[1], gio::GIO_E_NO_BUFFER);
    }

    #[test]
    fn flush_reports_the_transmitters_refusal() {
        let mut dev = ScriptDev::new(Vec::new());
        let mut resolver = FrameResolverFake::new();
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_FLUSH, 9, 0, VOID_CAP), &mut |_| {})
            .unwrap();
        assert_eq!(out, [9, gio::GIO_OK, 0, 0]);
        assert_eq!(dev.flushed, 1);

        dev.flush_ok = false;
        let out = dispatch(&mut dev, &mut resolver, &call(gio::GIO_OP_FLUSH, 10, 0, VOID_CAP), &mut |_| {})
            .unwrap();
        assert_eq!(out, [10, gio::GIO_E_IO, 0, 0]);
    }

    #[test]
    fn an_unknown_opcode_answers_the_stable_code() {
        let mut dev = ScriptDev::new(Vec::new());
        let mut resolver = FrameResolverFake::new();
        let out = dispatch(&mut dev, &mut resolver, &call(99, 11, 0, VOID_CAP), &mut |_| {})
            .unwrap();
        assert_eq!(out, [11, gio::GIO_E_BAD_OPCODE, 0, 0]);
    }

    #[test]
    fn the_irq_branch_services_then_acks_and_answers_nothing() {
        let mut dev = ScriptDev::new(Vec::new());
        let mut resolver = FrameResolverFake::new();
        let mut acked = Vec::new();

        let out = dispatch(
            &mut dev,
            &mut resolver,
            &notify(DRIVER_IRQ_BRAND, 4),
            &mut |line| acked.push(line),
        );
        assert!(out.is_none(), "a notification carries no reply");
        assert_eq!(dev.interrupted, alloc::vec![4]);
        assert_eq!(acked, alloc::vec![4], "the ack follows the service");
    }

    #[test]
    fn a_foreign_notification_is_not_ours_to_serve() {
        let mut dev = ScriptDev::new(Vec::new());
        let mut resolver = FrameResolverFake::new();
        let mut acked = Vec::new();
        // A notification under another brand (another endpoint's line
        // sharing the wait — cannot happen today, must not crash if it
        // ever does): no service, no ack, no reply.
        let out = dispatch(&mut dev, &mut resolver, &notify(0xDEAD, 7), &mut |line| acked.push(line));
        assert!(out.is_none());
        assert!(dev.interrupted.is_empty());
        assert!(acked.is_empty());
    }

    #[test]
    fn the_unpack_splits_the_register_file_the_documented_way() {
        let mut regs = nomad::wire::MsgRegs::ZEROED;
        regs.r[0] = OPC_CALL;
        regs.r[1] = gio::GIO_OP_READ;
        regs.r[2] = 0xAB;
        regs.r[3] = 0;
        regs.r[4] = 8;
        regs.r[5] = 0x50;
        regs.r[9] = 0x91;
        let inv = Invocation::unpack(&regs.r, 0xCD);
        assert_eq!(inv.brand, 0xCD);
        assert_eq!(inv.marker, OPC_CALL);
        assert_eq!(inv.resume_cap, 0x91);
        assert_eq!(inv.data, [gio::GIO_OP_READ, 0xAB, 0, 8]);
        assert_eq!(inv.caps[0], 0x50);
        assert_eq!(inv.request(), Request::decode(&inv.data, &inv.caps));
        assert!(!inv.is_irq());
    }
}
