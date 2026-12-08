//! The server loop: the delivered request → GIO-stream dispatch →
//! reply, the entry contract, and the run loop (the composition
//! root's business).
//!
//! ## The entry contract (the port's birthright tranche)
//!
//! The loader bakes the driver's birthright into one page (the boot
//! tranche, `arg0`): the `ROLE_SELF_AS` and `ROLE_DOORBELL` entries
//! are this server's whole transport authority; the `ROLE_MMIO`
//! entries carry the device (the ECAM config slice first, the BARs
//! after — the loader's order). The message round trip is the port's
//! hybrid transport: the request frame rides the session's shared
//! ring (doorbell = the channel word, caps = the train), the reply
//! overwrites the request's in-out slot and the DONE word carries it
//! home. The loop itself is [`nomad::server::ServerLoop`] — shared
//! with every ported server, one park point, no per-server drift.
//!
//! ## The wait discipline (v1: the poll)
//!
//! The receive IRQ never arrives in v1: nomad binds lines to **sleep
//! handles**, not channels, and the demux worker — a second context
//! that `SLEEP_WAIT`s the bound line and forwards `IRQ` doorbell
//! words — is not spawned yet (PORT.md's gap table owns the
//! pipeline). Until it is, every request boundary **polls** the
//! device (the timer server's poll-on-boundary discipline): the
//! receiver's FIFO drains into the ring before the answer, so a READ
//! (or any next request) observes pending bytes. The honest cost: no
//! requests, no drains — a silent line holds its bytes until the
//! next client word.
//!
//! ## The notification plane, honestly
//!
//! * the **IRQ** branch ([`Handler::irq`]) is the demux worker's
//!   future lane, wired and ready: service the device, ack the line.
//! * the old runtime's **MSI-X** branch is gone with the old kernel:
//!   // KERNEL GAP (PORT.md, MSI-X): nomad exposes no MSI-X vectors
//!   (the net driver's gap) — the old `DRIVER_MSIX_BRAND` stolen-wait
//!   branch has no counterpart here. A 16550 raises a line IRQ, never
//!   a vector; the branch is this comment, never a silent success.

use crate::chardev::{CharDev, CharInfo};
use crate::frame::FrameResolver;
use gio::{Reply, Request, VOID_CAP};

/// Serves one delivered GIO request — the stream dispatcher (libdrv's
/// `serve_stream`, the pinned stream semantics, unchanged): `INFO`
/// answers the ring's capacity and the byte unit, `READ`/`WRITE`
/// move bytes through the conveyed frame, `FLUSH` drains the
/// transmitter. Host-tested below; every GIO code is the ABI's stable
/// word.
pub fn serve_stream<D: CharDev, R: FrameResolver>(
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
        // `known_opcode` filtered the rest (WRITE_FUA included — it is
        // a *block* opcode, not a stream's; the stream dictionary
        // refuses it, never guesses).
        _ => Reply::err(tag, gio::GIO_E_BAD_OPCODE),
    }
}

/// Serves one delivered request's payload — the handler's
/// host-tested body: the GIO request decoded from the four data words
/// and four cap words, the reply encoded back into the four data
/// words.
pub fn handle<D: CharDev, R: FrameResolver>(
    dev: &mut D,
    resolver: &mut R,
    data: &[u64; 4],
    caps: &[u64; 4],
) -> [u64; 4] {
    let req = Request::decode(data, caps);
    let reply = serve_stream(dev, resolver, &req);
    let mut out = [0u64; 4];
    reply.encode(&mut out);
    out
}

/// The serial driver's [`nomad::server::Handler`]: one GIO-stream
/// request in, one reply out — the dispatcher above under the seam,
/// with the v1 poll-on-boundary in front of every delivery.
pub struct SerialHandler<'a, D: CharDev, R: FrameResolver> {
    /// The device (the register model behind the `UartIo` seam).
    pub dev: &'a mut D,
    /// The frame resolver (the conveyed buffers).
    pub resolver: &'a mut R,
    /// The line the device's IRQ delivers on (the tranche's
    /// `ROLE_IRQ` badge) — the poll's word for [`CharDev::intr`].
    pub line: u64,
    /// The line cap, when the birthright conveys one (`ROLE_IRQ`):
    /// the demux-worker round's ack lever. `None` on host tests.
    pub irq: Option<nomad::cap::CapHandle>,
}

impl<'a, D: CharDev, R: FrameResolver> SerialHandler<'a, D, R> {
    /// The v1 poll: the receive IRQ never arrives (no demux worker),
    /// so every boundary drains the receiver itself.
    fn service(&mut self) {
        self.dev.intr(self.line);
    }
}

impl<D: CharDev, R: FrameResolver> nomad::server::Handler for SerialHandler<'_, D, R> {
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        // The poll first: pending bytes land in the ring before the
        // answer (a READ observes them; the ring's bound is the
        // device's own).
        self.service();
        let out = handle(self.dev, self.resolver, &data, &caps);
        destroy_received_caps(caps);
        // The stream is chatty — per-request log lines would bury the
        // ring's 128 slots in one transfer; the loop logs connects,
        // the dispatcher's replies are the client's own observable.
        nomad::server::Reply::ok(out)
    }

    fn notify(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // A fire-and-forget frame rides the same body (the client
        // that never reads the reply — the old SYS_SEND shape).
        self.service();
        let _ = handle(self.dev, self.resolver, &data, &caps);
        destroy_received_caps(caps);
    }

    fn irq(&mut self, line: u64) {
        // The demux worker's lane (v2 on target, host-pinned here):
        // service the device on the fired line, then ack it (the
        // worker's word ends the in-flight wake — nomad's IRQ_ACK is
        // the EOI). With no cap (the host shape) the service is the
        // whole branch, exactly like the poll.
        self.dev.intr(line);
        if let Some(irq) = self.irq {
            let _ = nomad::sleep::irq_ack(irq, nomad::cap::CapKind::Ref);
        }
    }

    fn connected(&mut self, badge: u64) {
        // One line per session (the ring's budget): who plugged in.
        let mut tag: [u8; 32] = *b"ser: session badge=XXXXXXXX.....";
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, slot) in tag[19..27].iter_mut().enumerate() {
            *slot = HEX[((badge >> (4 * (7 - i))) & 0xF) as usize];
        }
        nomad::log::log(&tag);
    }
}

/// The session train moved these references into the driver. Drop them
/// after each operation, including requests rejected before mapping.
fn destroy_received_caps(caps: [u64; 4]) {
    #[cfg(target_os = "none")]
    for cap in caps {
        if cap != gio::VOID_CAP && cap != 0 {
            let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(cap as usize));
        }
    }
    #[cfg(not(target_os = "none"))]
    let _ = caps;
}

/// The run loop: [`nomad::server::ServerLoop`] over the tranche's
/// doorbell and self-AS (both loader-conveyed references — see
/// `ServerLoop::bind_conveyed`), the [`SerialHandler`] under it.
///
/// `line` is the device's GSI (the poll's word); `irq` the tranche's
/// `ROLE_IRQ` cap when one was conveyed (the demux round's lever).
/// Returns the loop's error word as the process exit code (the old
/// ABI's error-word discipline, carried over for the supervisor's
/// logs). **Runs only on the nomad target.**
pub fn run<D: CharDev, R: FrameResolver>(
    dev: &mut D,
    resolver: &mut R,
    line: u64,
    irq: Option<nomad::cap::CapHandle>,
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
) -> u32 {
    let mut loop_ = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(l) => l,
        Err(e) => return loop_exit(e),
    };
    let mut handler = SerialHandler { dev, resolver, line, irq };
    // The supervisor's cue: the doorbell died or the kernel refused.
    loop_exit(loop_.run(&mut handler))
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

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::frame::FrameResolverFake;
    use alloc::vec::Vec;

    /// The scripted character device: a hardware FIFO the "interrupt"
    /// drains into a ring, the ring the reads drain — the 16550's own
    /// shape (the poll tests' whole point).
    struct ScriptDev {
        /// The device's receive FIFO (the hardware's pending bytes —
        /// only `intr` moves them).
        fifo: Vec<u8>,
        /// The drained ring (the readable bytes).
        ring: Vec<u8>,
        tx: Vec<u8>,
        flushed: usize,
        interrupted: Vec<u64>,
        rx_capacity: u32,
        flush_ok: bool,
    }

    impl ScriptDev {
        fn new() -> Self {
            Self {
                fifo: Vec::new(),
                ring: Vec::new(),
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
            let n = buf.len().min(self.ring.len());
            buf[..n].copy_from_slice(&self.ring[..n]);
            self.ring.drain(..n);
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
            self.ring.extend(self.fifo.drain(..));
        }
    }

    fn call(op: u64, tag: u64, count: u64, frame: u64) -> ([u64; 4], [u64; 4]) {
        ([op, tag, 0, count], [frame, VOID_CAP, VOID_CAP, VOID_CAP])
    }

    #[test]
    fn info_answers_the_ring_capacity_and_the_byte_unit() {
        let mut dev = ScriptDev::new();
        dev.rx_capacity = 512;
        let mut resolver = FrameResolverFake::new();
        let (data, caps) = call(gio::GIO_OP_INFO, 7, 0, VOID_CAP);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [7, gio::GIO_OK, 512, 1]
        );
    }

    #[test]
    fn read_drains_what_is_pending_into_the_frame() {
        let mut dev = ScriptDev::new();
        dev.ring.extend_from_slice(b"hi!");
        let mut resolver = FrameResolverFake::new();
        resolver.add(0x50, alloc::vec![0u8; 16], false);

        // Ask for 8, the ring holds 3: result0 = 3, the frame holds them.
        let (data, caps) = call(gio::GIO_OP_READ, 3, 8, 0x50);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [3, gio::GIO_OK, 3, 0]
        );
        assert_eq!(&resolver.bytes(0x50).unwrap()[..3], b"hi!");

        // An empty ring answers a legal zero (nothing pending).
        let (data, caps) = call(gio::GIO_OP_READ, 4, 8, 0x50);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [4, gio::GIO_OK, 0, 0],
            "zero is not an error"
        );
    }

    #[test]
    fn write_pushes_from_the_frame_and_reports_the_count() {
        let mut dev = ScriptDev::new();
        let mut resolver = FrameResolverFake::new();
        resolver.add(0x51, alloc::vec![b'A', b'B', b'C', b'D'], false);

        let (data, caps) = call(gio::GIO_OP_WRITE, 5, 4, 0x51);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [5, gio::GIO_OK, 4, 0]
        );
        assert_eq!(dev.tx, b"ABCD");
    }

    #[test]
    fn the_frame_rules_are_the_disk_servers_rules() {
        let mut dev = ScriptDev::new();
        dev.ring.extend_from_slice(b"x");
        let mut resolver = FrameResolverFake::new();

        // No frame on READ/WRITE.
        let (data, caps) = call(gio::GIO_OP_READ, 1, 1, VOID_CAP);
        assert_eq!(handle(&mut dev, &mut resolver, &data, &caps)[1], gio::GIO_E_NO_BUFFER);
        // Zero count.
        let (data, caps) = call(gio::GIO_OP_WRITE, 2, 0, 0x51);
        assert_eq!(handle(&mut dev, &mut resolver, &data, &caps)[1], gio::GIO_E_BOUNDS);
        // The frame too small.
        resolver.add(0x52, alloc::vec![0u8; 4], false);
        let (data, caps) = call(gio::GIO_OP_READ, 3, 8, 0x52);
        assert_eq!(handle(&mut dev, &mut resolver, &data, &caps)[1], gio::GIO_E_BUFFER_RANGE);
        // A read-only frame cannot convey a device write (READ).
        resolver.add(0x53, alloc::vec![0u8; 8], true);
        let (data, caps) = call(gio::GIO_OP_READ, 4, 8, 0x53);
        assert_eq!(handle(&mut dev, &mut resolver, &data, &caps)[1], gio::GIO_E_NO_BUFFER);
        // ... but WRITE accepts one gladly.
        resolver.add(0x54, alloc::vec![b'Z'; 8], true);
        let (data, caps) = call(gio::GIO_OP_WRITE, 5, 8, 0x54);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [5, gio::GIO_OK, 8, 0]
        );
        // An unknown cap.
        let (data, caps) = call(gio::GIO_OP_READ, 6, 1, 0x99);
        assert_eq!(handle(&mut dev, &mut resolver, &data, &caps)[1], gio::GIO_E_NO_BUFFER);
    }

    #[test]
    fn flush_reports_the_transmitters_refusal() {
        let mut dev = ScriptDev::new();
        let mut resolver = FrameResolverFake::new();
        let (data, caps) = call(gio::GIO_OP_FLUSH, 9, 0, VOID_CAP);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [9, gio::GIO_OK, 0, 0]
        );
        assert_eq!(dev.flushed, 1);

        dev.flush_ok = false;
        let (data, caps) = call(gio::GIO_OP_FLUSH, 10, 0, VOID_CAP);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [10, gio::GIO_E_IO, 0, 0]
        );
    }

    #[test]
    fn unknown_and_block_opcodes_answer_the_stable_code() {
        let mut dev = ScriptDev::new();
        let mut resolver = FrameResolverFake::new();
        // A genuinely unknown opcode.
        let (data, caps) = call(99, 11, 0, VOID_CAP);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [11, gio::GIO_E_BAD_OPCODE, 0, 0]
        );
        // WRITE_FUA is a *block* opcode — the stream dictionary
        // refuses it (gio knows it; this server does not serve it).
        let (data, caps) = call(gio::GIO_OP_WRITE_FUA, 12, 1, 0x51);
        assert_eq!(
            handle(&mut dev, &mut resolver, &data, &caps),
            [12, gio::GIO_E_BAD_OPCODE, 0, 0]
        );
    }

    #[test]
    fn the_handler_polls_the_device_on_request_boundaries() {
        // The v1 discipline: with no demux worker, the receive IRQ
        // never arrives — every request boundary drains the receiver
        // itself, so a READ observes bytes that only the (missing)
        // interrupt would have moved.
        let mut dev = ScriptDev::new();
        dev.fifo.extend_from_slice(b"hi"); // pending in the hardware
        let mut resolver = FrameResolverFake::new();
        resolver.add(0x50, alloc::vec![0u8; 8], false);
        let mut handler = SerialHandler {
            dev: &mut dev,
            resolver: &mut resolver,
            line: 4,
            irq: None,
        };
        let (data, caps) = call(gio::GIO_OP_READ, 7, 8, 0x50);
        let reply = nomad::server::Handler::request(&mut handler, 0xCD, data, caps);
        assert_eq!(
            reply,
            nomad::server::Reply::ok([7, gio::GIO_OK, 2, 0]),
            "the poll drained the FIFO before the answer"
        );
        assert_eq!(handler.dev.interrupted, alloc::vec![4], "the poll used the line's word");
        assert_eq!(&resolver.bytes(0x50).unwrap()[..2], b"hi");
    }

    #[test]
    fn the_irq_branch_services_the_device() {
        // The demux worker's lane (v2 on target, host-pinned here):
        // one IRQ word, one service — the FIFO drains, the ring holds.
        let mut dev = ScriptDev::new();
        dev.fifo.extend_from_slice(b"ok");
        let mut resolver = FrameResolverFake::new();
        let mut handler = SerialHandler {
            dev: &mut dev,
            resolver: &mut resolver,
            line: 4,
            irq: None,
        };
        nomad::server::Handler::irq(&mut handler, 4);
        assert_eq!(handler.dev.interrupted, alloc::vec![4]);
        assert!(handler.dev.fifo.is_empty(), "the FIFO drained");
        assert_eq!(handler.dev.ring, b"ok", "the ring holds the bytes");
    }

    #[test]
    fn the_notify_branch_dispatches_without_a_reply() {
        // A fire-and-forget WRITE: the device is serviced and the
        // bytes move — the answer's absence is the NOTIFY's own shape.
        let mut dev = ScriptDev::new();
        let mut resolver = FrameResolverFake::new();
        resolver.add(0x51, alloc::vec![b'!', b'!'], false);
        let mut handler = SerialHandler {
            dev: &mut dev,
            resolver: &mut resolver,
            line: 4,
            irq: None,
        };
        let (data, caps) = call(gio::GIO_OP_WRITE, 3, 2, 0x51);
        nomad::server::Handler::notify(&mut handler, 0xCD, data, caps);
        assert_eq!(handler.dev.tx, b"!!");
        assert_eq!(handler.dev.interrupted, alloc::vec![4], "the boundary polled");
    }
}
