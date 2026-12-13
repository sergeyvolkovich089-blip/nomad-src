//! The GIO-volume dispatcher — the block runtime's loop over the
//! `ahci-driver` state machines (docs/servers.md §6a, the AHCI
//! milestone's second half).
//!
//! The `rdif-block` contract puts the *runtime* on the OS side: the
//! crate's group and port controllers advance through events, the
//! hardware queue receives request batches and drains completions
//! after acknowledged IRQs, and the shared IRQ handler's `ack` is the
//! top half. Mimoza's runtime is this module — the libdrv serve
//! loop's "one wait, two branches", transplanted to block semantics:
//!
//! * **CALL** (`gio` volume opcodes) — validated against the queue's
//!   own `QueueInfo`, the client's frame resolved, the DMA buffer cut
//!   from the slab, the `OwnedRequest` submitted in a batch — the
//!   ticket goes *in flight*;
//! * **notification** (`DRIVER_IRQ_BRAND`) — the handler acks the HBA
//!   (top half, no allocation), the published events advance the
//!   member/group machines, the queue drains completions, and every
//!   drained request turns its ticket *ready*;
//! * **the reply discipline** — one ready ticket per wake, FIFO: an
//!   async GIO request answers through the one-shot resume its CALL
//!   minted, whenever the completion's turn comes.
//!
//! The group machine rides a seam ([`GroupAdvance`]) so the whole
//! dispatcher is host-testable over fakes — the real hardware enters
//! only in the composition root.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use core::num::NonZeroUsize;

use ahci_driver::AhciHost;
use dma_api::{
    CpuDmaBuffer, DmaDirection, DeviceDma,
};
use rdif_block::{
    BatchSubmitDisposition, BlockController, BlockControllerGroup, BlockGroupMember, BlkError,
    CompletionSink, CompletedRequest, ControllerEvent, ControllerState, GroupControllerEvent, GroupControllerUpdate, GroupIrqEvent, GroupIrqSink,
    GroupIrqTarget, HardwareQueue, IrqDisposition, OwnedRequest, OwnedRequestBatch, RequestFlags,
    RequestId, RequestOp, SharedHardIrqHandler, SharedIrqEndpoint, SubmissionSink,
};

use drv::frame::{FrameResolver, ResolvedFrame};
use drv::kit::Kit;
use drv::serve::{Invocation, OPC_CALL};
use gio::{Reply, Request};

// ---------------------------------------------------------------------------
// The local sink adapters (the rdif queue's collectors)
// ---------------------------------------------------------------------------

/// Collects the accepted request ids (the submission sink).
pub(crate) struct IdSink<'a>(pub(crate) &'a mut alloc::vec::Vec<RequestId>);

impl SubmissionSink for IdSink<'_> {
    fn accepted(&mut self, id: RequestId) {
        self.0.push(id);
    }
}

/// Collects the IRQ events (the group IRQ sink).
pub(crate) struct EventsSink<'a>(pub(crate) &'a mut alloc::vec::Vec<GroupIrqEvent>);

impl GroupIrqSink for EventsSink<'_> {
    fn publish(&mut self, event: GroupIrqEvent) {
        self.0.push(event);
    }
}

/// Collects the drained completions (the completion sink).
pub(crate) struct DrainedSink<'a>(pub(crate) &'a mut alloc::vec::Vec<CompletedRequest>);

impl CompletionSink for DrainedSink<'_> {
    fn complete(&mut self, request: CompletedRequest) {
        self.0.push(request);
    }
}

/// The group's IRQ source id — the crate's only shared source (its
/// `IRQ_SOURCE_ID`, restated here because the constant is private).
pub const IRQ_SOURCE_ID: usize = 0;

// ---------------------------------------------------------------------------
// The seams
// ---------------------------------------------------------------------------

/// The group machine, behind a seam: the dispatcher drives
/// `Irq`/`Rearm`/`Shutdown` transitions; the real implementation is
/// the crate's own `BlockControllerGroup` (the composition
/// instantiates it over `AhciHost`), the host tests record the events.
pub trait GroupAdvance {
    fn advance_group(
        &mut self,
        event: GroupControllerEvent,
    ) -> Result<GroupControllerUpdate, BlkError>;
}

impl GroupAdvance for AhciHost {
    fn advance_group(
        &mut self,
        event: GroupControllerEvent,
    ) -> Result<GroupControllerUpdate, BlkError> {
        BlockControllerGroup::advance(self, event)
    }
}

/// The reply route: the return path of a deferred GIO answer. The
/// real seam is `mimoza_return` on the one-shot resume the CALL
/// minted — the kernel re-parks the driver in return-and-wait, and
/// the call's result is the *next* steal's brand. **Runs only in
/// Mimoza ring 3.**
pub struct RealReplyRoute;



// ---------------------------------------------------------------------------
// The tickets (the books)
// ---------------------------------------------------------------------------

/// One GIO request's lifecycle record — the books that make an
/// asynchronous device answer a synchronous protocol. `resume` is the
/// CALL's one-shot reply capability, `None` until the loop stamps it
/// (the staging path cannot know the invocation's own cap id — the
/// loop does, right after the dispatch).
enum Ticket {
    /// Answered already; awaits its reply turn (FIFO with the rest).
    Ready {
        resume: Option<u64>,
        out: [u64; 4],
    },
    /// Submitted to hardware; completes through the IRQ branch.
    Wait {
        resume: Option<u64>,
        tag: u64,
        id: RequestId,
        blocks: u64,
        /// The exact transfer length in bytes (the device's real
        /// block size counted) — the completion's copy sizes by it,
        /// not by a hardcoded 512.
        bytes: usize,
        /// `READ`: the client's mapped window, released at completion.
        sink: Option<ResolvedFrame>,
    },
}

/// The GIO-volume dispatcher: the crate's runtime half over the
/// driver's birthrights.
pub struct Volume {
    group: Box<dyn GroupAdvance>,
    /// The single disk served by this volume and its group-local identity.
    member_id: usize,
    controller: Box<dyn BlockController>,
    /// The member's hardware queue (until its `Start` produces one).
    queue: Option<Box<dyn HardwareQueue>>,
    irq_handler: Option<Box<dyn SharedHardIrqHandler>>,
    /// The slab-backed DMA authority the request buffers cut from.
    dma: DeviceDma,
    tickets: VecDeque<Ticket>,
}

impl Volume {
    /// Takes the runtime's resources: the group machine, the group
    /// update's members and IRQ endpoints, the DMA authority. One
    /// member and one endpoint are kept (the volume's v1 shape);
    /// extras are dropped with a note — the smoke boots one disk, and
    /// a second port wants its own endpoint task anyway.
    pub fn new(
        group: Box<dyn GroupAdvance>,
        members: Vec<BlockGroupMember>,
        endpoints: Vec<SharedIrqEndpoint>,
        dma: DeviceDma,
    ) -> Option<Self> {
        let mut member = members.into_iter();
        let (member_id, controller) = member.next()?.into_parts();
        let extra_members = member.count();
        let mut endpoint = endpoints.into_iter();
        let irq_handler = endpoint.next().map(|e| e.into_handler());
        let extra_endpoints = endpoint.count();
        // The dropped resources: the port controllers behind them hold
        // HBA register clones only — dropping has no hardware effect;
        // the real multi-port shape wants them served (M2).
        let _ = (extra_members, extra_endpoints);
        Some(Self {
            group,
            member_id,
            controller,
            queue: None,
            irq_handler,
            dma,
            tickets: VecDeque::new(),
        })
    }

    /// Drives the member's own state machine until the queue exists
    /// and the port reports `Ready`. Poll the HBA while the identify
    /// command is in flight, then tell the port about its completion.
    pub fn bring_member(&mut self, retries: usize) -> Result<(), BlkError> {
        let mut update = self
            .controller
            .advance(ControllerEvent::Start { target_queues: 1 })?;
        for _ in 0..retries {
            // The queue resource emerges at `WaitingForIrq`.
            if update.controller_state() == ControllerState::WaitingForIrq && self.queue.is_none()
            {
                self.queue = update.take_queues().into_iter().next();
                // The targets are installed: rearm the member's PxIE
                // and the group's GHC.IE — the identify's completion
                // IRQ can now fire.
                let _ = self
                    .controller
                    .advance(ControllerEvent::Rearm { source_id: IRQ_SOURCE_ID });
                let _ = self
                    .group
                    .advance_group(GroupControllerEvent::Rearm { source_id: IRQ_SOURCE_ID });
            }
            match update.controller_state() {
                ControllerState::Ready => return Ok(()),
                ControllerState::WaitingForIrq => {
                    if self.poll_irq(None)? == Some(ControllerState::Ready) {
                        return Ok(());
                    }
                    core::hint::spin_loop();
                }
                _ => update = self.controller.advance(ControllerEvent::RegisterRetry)?,
            }
        }
        Err(BlkError::TimedOut)
    }

    /// The volume's GIO description (`INFO`'s payload).
    pub fn volume_info(&self) -> Option<gio::DeviceInfo> {
        let queue = self.queue.as_ref()?;
        let device = queue.info().device;
        Some(gio::DeviceInfo {
            lba_count: device.num_blocks,
            block_size: device.logical_block_size as u64,
            media_ro: device.read_only,
        })
    }

    /// The delivered GIO CALL → validation → the frame → the DMA
    /// buffer → the batch. `Ok` leaves a ticket in the books
    /// (immediate or in flight, resume unstamped); `Err` is the GIO
    /// code of a stage-time refusal — the loop answers it immediately.
    pub fn on_call(&mut self, req: &Request, resolver: &mut dyn FrameResolver) -> Result<(), u64> {
        let tag = req.tag;
        if !req.known_opcode() {
            return Err(gio::GIO_E_BAD_OPCODE);
        }
        let info = self.volume_info().ok_or(gio::GIO_E_IO)?;
        req.validate(&info)?;
        if req.opcode == gio::GIO_OP_INFO {
            let mut out = [0u64; 4];
            Reply::info(tag, &info).encode(&mut out);
            self.tickets.push_back(Ticket::Ready {
                resume: None,
                out,
            });
            return Ok(());
        }
        // The queue's own shape bounds what one request may ask.
        let Some(limits) = self.queue.as_ref().map(|q| q.info().limits) else {
            return Err(gio::GIO_E_IO);
        };
        if req.count > limits.max_blocks_per_request as u64 {
            return Err(gio::GIO_E_REFUSED);
        }

        match req.opcode {
            gio::GIO_OP_READ | gio::GIO_OP_WRITE => {
                let bytes = info.transfer_bytes(req.count).ok_or(gio::GIO_E_BOUNDS)? as usize;
                let read = req.opcode == gio::GIO_OP_READ;
                let frame = resolver.resolve(req.frame_cap, bytes)?;
                // The disk server's rule: a read-only frame cannot
                // convey a device write, so `READ` refuses it before
                // any byte moves; `WRITE` accepts one gladly.
                if read && frame.read_only {
                    resolver.release(frame);
                    return Err(gio::GIO_E_NO_BUFFER);
                }
                let direction = if read {
                    DmaDirection::FromDevice
                } else {
                    DmaDirection::ToDevice
                };
                let Some(len) = NonZeroUsize::new(bytes) else {
                    return Err(gio::GIO_E_BOUNDS);
                };
                // The element alignment is the queue's own
                // `dma_length_alignment` (the LBA unit) — not a
                // hardcoded 512: a 4Kn disk's transfer needs the
                // device's alignment (the 2026-11-14 audit).
                let align = limits.dma_length_alignment.max(1);
                let mut buf = match CpuDmaBuffer::new_zero(&self.dma, len, align, direction) {
                    Ok(buf) => buf,
                    Err(_) => {
                        resolver.release(frame);
                        return Err(gio::GIO_E_REFUSED);
                    }
                };
                let sink = if read {
                    // The device writes the client's frame at
                    // completion — the window lives until then.
                    Some(frame)
                } else {
                    // SAFETY: the resolver contract — the window covers
                    // `bytes` until released; the copy reads it.
                    let src = unsafe { core::slice::from_raw_parts(frame.ptr, bytes) };
                    buf.copy_from_slice_cpu(src);
                    resolver.release(frame);
                    None
                };
                let prepared = buf.prepare_for_device();
                let request = OwnedRequest {
                    op: if read { RequestOp::Read } else { RequestOp::Write },
                    lba: req.lba,
                    block_count: req.count as u32,
                    data: Some(prepared),
                    flags: RequestFlags::NONE,
                };
                self.submit(tag, req.count, bytes, read, sink, request, resolver)
            }
            gio::GIO_OP_FLUSH => {
                if !limits.supports_flush {
                    // No volatile caches behind this volume: the flush
                    // is trivially satisfied (the disk server's shape).
                    let out = [tag, gio::GIO_OK, 0, 0];
                    self.tickets.push_back(Ticket::Ready {
                        resume: None,
                        out,
                    });
                    return Ok(());
                }
                let request = OwnedRequest {
                    op: RequestOp::Flush,
                    lba: 0,
                    block_count: 0,
                    data: None,
                    flags: RequestFlags::NONE,
                };
                self.submit(tag, 0, 0, false, None, request, resolver)
            }
            gio::GIO_OP_WRITE_FUA => {
                // A known opcode (the gio ABI lists it; the disk
                // server serves it through its cache tier). The AHCI
                // queue's `supported_flags` carries no verified FUA
                // bit in this rdif-block rev, and a NONE-flags write
                // would silently downgrade the durability contract —
                // refuse honestly. The pre-fix fall-through answered
                // the `BAD_OPCODE` lie for a known opcode (the
                // 2026-11-14 audit).
                Err(gio::GIO_E_REFUSED)
            }
            _ => Err(gio::GIO_E_BAD_OPCODE),
        }
    }

    /// One batch into the queue: accepted → an in-flight ticket;
    /// refused (the queue's depth, or a fatal submit) → the GIO code
    /// surfaces to the loop. Every refusal releases the READ's client
    /// window first — `ResolvedFrame` has no `Drop`, a skipped release
    /// leaks the mapping (the 2026-11-14 audit).
    fn submit(
        &mut self,
        tag: u64,
        blocks: u64,
        bytes: usize,
        read: bool,
        sink: Option<ResolvedFrame>,
        request: OwnedRequest,
        resolver: &mut dyn FrameResolver,
    ) -> Result<(), u64> {
        let Some(queue) = self.queue.as_mut() else {
            if let Some(frame) = sink {
                resolver.release(frame);
            }
            return Err(gio::GIO_E_IO);
        };
        let mut batch = OwnedRequestBatch::with_capacity(1);
        batch.push_back(request);
        let mut ids: Vec<RequestId> = Vec::new();
        let result = queue.submit_batch_owned(&mut batch, &mut IdSink(&mut ids));
        let nothing_accepted = match result.disposition() {
            BatchSubmitDisposition::Continue => ids.is_empty(),
            _ => ids.is_empty(),
        };
        if nothing_accepted {
            // The batch's leftovers (the DMA buffer) recycle through
            // the slab when the batch drops; the client's window
            // releases too (the pre-fix refusal dropped the READ's
            // mapping unreleased).
            if let Some(frame) = sink {
                resolver.release(frame);
            }
            return Err(gio::GIO_E_REFUSED);
        }
        // Commit is the doorbell: once accepted, the requests may
        // execute whether or not the ring's write reports success.
        // The pre-fix error arm answered `GIO_E_IO` here — the client
        // walked away, the buffers dropped back to the slab, and the
        // possibly-still-running device wrote into recycled pages
        // (the 2026-11-14 audit). In-flight is the only memory-safe
        // reading: the ticket waits for the completion — a truly dead
        // queue wedges the CALL (a supervisor-recoverable hang,
        // never corruption).
        let _ = queue.commit_submissions();
        let Some(id) = ids.first().copied() else {
            // Unreachable behind the nothing_accepted guard; kept
            // honest — the window releases before the refusal.
            if let Some(frame) = sink {
                resolver.release(frame);
            }
            return Err(gio::GIO_E_IO);
        };
        let _ = batch; // leftovers (a partial accept) recycle on drop
        self.tickets.push_back(Ticket::Wait {
            resume: None,
            tag,
            id,
            blocks,
            bytes,
            sink: if read { sink } else { None },
        });
        Ok(())
    }

    /// A stage-time refusal, answered immediately (its own ticket,
    /// FIFO with the rest).
    pub fn refuse(&mut self, resume: u64, req: &Request, code: u64) {
        self.tickets.push_back(Ticket::Ready {
            resume: Some(resume),
            out: [req.tag, code, 0, 0],
        });
    }

    /// The IRQ branch: the handler's ack (top half), the published
    /// events into the member/group machines, the completions into
    /// the books, rearm where the handler masked. The resolver
    /// releases the READ's client frame at completion.
    pub fn on_irq(&mut self, resolver: &mut dyn FrameResolver) {
        let _ = self.poll_irq(Some(resolver));
    }

    fn poll_irq(
        &mut self,
        resolver: Option<&mut dyn FrameResolver>,
    ) -> Result<Option<ControllerState>, BlkError> {
        let Some(handler) = self.irq_handler.as_mut() else {
            return Ok(None);
        };
        let mut events: Vec<GroupIrqEvent> = Vec::new();
        let disposition = handler.ack(&mut EventsSink(&mut events));
        if disposition == IrqDisposition::Spurious {
            return Ok(None);
        }
        // Draining the identify command updates the queue's shared geometry.
        // The member must observe the IRQ after that update to become ready.
        if let Some(queue) = self.queue.as_mut() {
            let mut drained = Vec::new();
            let result = queue.drain_completions(&mut DrainedSink(&mut drained));
            if let Some(resolver) = resolver {
                for completed in drained {
                    self.complete(completed, resolver);
                }
            } else {
                result?;
            }
        }
        let mut state = None;
        for event in events {
            match event.target() {
                GroupIrqTarget::Member(id) if id == self.member_id => {
                    state = Some(self.controller.advance(ControllerEvent::Irq(event.control()))?.controller_state());
                    if event.disposition() == IrqDisposition::MaskedNeedsRearm {
                        self.controller.advance(ControllerEvent::Rearm { source_id: IRQ_SOURCE_ID })?;
                    }
                }
                _ => {
                    let _ = self
                        .group
                        .advance_group(GroupControllerEvent::Irq(event.control()));
                }
            }
        }
        if disposition == IrqDisposition::MaskedNeedsRearm {
            let _ = self
                .group
                .advance_group(GroupControllerEvent::Rearm { source_id: IRQ_SOURCE_ID });
        }
        Ok(state)
    }

    /// One drained completion: the READ's data lands in the client's
    /// frame, every ticket turns Ready (the books keep FIFO order).
    /// Every arm releases the READ's client window — `ResolvedFrame`
    /// has no `Drop`, a skipped release leaks the mapping (the
    /// 2026-11-14 audit).
    fn complete(&mut self, completed: CompletedRequest, resolver: &mut dyn FrameResolver) {
        let position = self.tickets.iter().position(|ticket| {
            matches!(ticket, Ticket::Wait { id, .. } if *id == completed.id)
        });
        let Some(position) = position else {
            return; // nobody waits for this id — drop it
        };
        let Some(ticket) = self.tickets.remove(position) else {
            return;
        };
        let Ticket::Wait {
            resume,
            tag,
            blocks,
            bytes,
            sink,
            ..
        } = ticket
        else {
            return;
        };
        let out = match (completed.result, completed.data, sink) {
            (Err(_), _, sink) => {
                // The hardware refused: the mapped window (a READ's)
                // releases all the same — the pre-fix arm dropped it
                // unreleased, the mapping set grew without bound.
                if let Some(frame) = sink {
                    resolver.release(frame);
                }
                [tag, gio::GIO_E_IO, 0, 0]
            }
            (Ok(()), Some(data), Some(frame)) => {
                // The window was mapped for exactly `bytes` (the
                // device's real block size counted) — the pre-fix
                // copy hardcoded 512-byte sectors and truncated
                // every 4Kn transfer (the 2026-11-14 audit).
                // SAFETY: the resolver contract — the window covers
                // the transfer until released; the copy writes it.
                let dst = unsafe { core::slice::from_raw_parts_mut(frame.ptr, bytes) };
                data.copy_to_slice_cpu(dst);
                resolver.release(frame);
                [tag, gio::GIO_OK, blocks, 0]
            }
            (Ok(()), None, Some(frame)) => {
                // A mapped READ's completion without a data buffer:
                // the contract broke mid-line. Fail closed — the
                // client gets an error, never silence (the pre-fix
                // arm returned without answering: the client waited
                // forever and the window leaked) — and the window
                // releases all the same.
                resolver.release(frame);
                [tag, gio::GIO_E_IO, 0, 0]
            }
            (Ok(()), data, None) => {
                // WRITE/FLUSH: the DMA buffer was consumed; its slab
                // slot recycles when the completed data drops.
                let _ = data;
                [tag, gio::GIO_OK, blocks, 0]
            }
        };
        self.tickets.push_back(Ticket::Ready { resume, out });
    }

    /// The oldest answered ticket — the loop replies exactly one per
    /// wake (FIFO discipline).
    pub fn pop_ready(&mut self) -> Option<(u64, [u64; 4])> {
        let position = self
            .tickets
            .iter()
            .position(|ticket| matches!(ticket, Ticket::Ready { resume: Some(_), .. }))?;
        let ticket = self.tickets.remove(position)?;
        match ticket {
            Ticket::Ready {
                resume: Some(resume),
                out,
            } => Some((resume, out)),
            _ => None,
        }
    }

    /// Stamps the invocation's own resume onto the oldest unstamped
    /// ticket (the loop's first act after every CALL dispatch — the
    /// staging path cannot know the invocation's own cap id).
    pub fn stamp_resume(&mut self, resume: u64) {
        for ticket in self.tickets.iter_mut() {
            let unstamped = match ticket {
                Ticket::Ready { resume: r, .. } | Ticket::Wait { resume: r, .. } => r.is_none(),
            };
            if unstamped {
                match ticket {
                    Ticket::Ready { resume: r, .. } | Ticket::Wait { resume: r, .. } => {
                        *r = Some(resume)
                    }
                }
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The loop
// ---------------------------------------------------------------------------

/// The run loop: the libdrv serve loop's shape over block semantics —
/// park on the service endpoint, dispatch (the IRQ branch completes,
/// the CALL branch stages), reply every ready ticket per wake. The
/// The run loop: [`nomad::server::ServerLoop`] over the birthright
/// doorbell and self-AS (both loader-conveyed references — see
/// `ServerLoop::bind_conveyed`), the [`AhciHandler`] under it.
///
/// ## The v1 wait discipline (the poll)
///
/// The old loop's stolen wakes (the GSI line's notification, the
/// MSI-X vector's) have no v1 nomad counterpart — lines bind to
/// **sleep handles**, not channels (PORT.md's gap table; the demux
/// worker is the v2 pipeline). Until it is, every request boundary
/// **polls**: the handler drains the completions (the IRQ top half)
/// before the submit and after it, spinning until THIS client's
/// ticket is ready (the honest cost: the single-threaded driver
/// serves one CALL at a time — the FS server blocks on its call
/// either way, the latency is the device's own; the old one-shot
/// resume plane is now the badge-keyed ticket: the reply rides the
/// CURRENT session's slot, exactly where the loop writes it).
///
/// Returns the loop's error word as the process exit code.
/// **Runs only on the nomad target.**
pub fn run(volume: &mut Volume, resolver: &mut dyn FrameResolver, kit: &Kit) -> u64 {
    // The demux worker first: every conveyed GSI line binds to one
    // park handle, and a second context of this process forwards
    // each wake as an `IRQ` doorbell word (the `AhciHandler::irq`
    // lane — the completions' drain). A refused spawn rolls the
    // binds back and degrades to the request-boundary poll.
    let _worker = drv::serve::spawn_demux(kit, &[]);
    let mut loop_ = match nomad::server::ServerLoop::bind_conveyed(
        nomad::cap::CapHandle(kit.service_ep as usize),
        nomad::cap::CapHandle(kit.as_cap as usize),
    ) {
        Ok(l) => l,
        Err(e) => return loop_exit(e) as u64,
    };
    let mut handler = AhciHandler { volume, resolver, kit };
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

/// The AHCI driver's [`nomad::server::Handler`]: the volume's whole
/// ticket discipline under the loop's session model — the badge is
/// the resume key (the old one-shot resume cap's client identity,
/// now the doorbell badge the loop hands the handler).
struct AhciHandler<'a> {
    volume: &'a mut Volume,
    resolver: &'a mut dyn FrameResolver,
    kit: &'a Kit,
}

impl AhciHandler<'_> {
    /// The poll: the IRQ top half (the completions' drain) — the
    /// boundary's wake.
    fn drain(&mut self) {
        self.volume.on_irq(self.resolver);
    }

    /// Pops THIS badge's ready ticket (the reply must ride the
    /// current session's slot — another client's ticket stays queued
    /// for its own boundary).
    fn my_ready(&mut self, badge: u64) -> Option<[u64; 4]> {
        let at = self.volume.tickets.iter().position(|t| {
            matches!(t, Ticket::Ready { resume: Some(r), .. } if *r == badge)
        })?;
        match self.volume.tickets.remove(at) {
            Some(Ticket::Ready { out, .. }) => Some(out),
            _ => None,
        }
    }

    /// Drains until this badge's ticket is ready (the v1 spin: the
    /// device's completion is the only waiter left — single-client
    /// by the single-threaded loop's own discipline).
    fn spin_my_ready(&mut self, badge: u64) -> Option<[u64; 4]> {
        for _ in 0..1_000_000 {
            if let Some(out) = self.my_ready(badge) {
                return Some(out);
            }
            self.drain();
        }
        self.my_ready(badge)
    }
}

impl nomad::server::Handler for AhciHandler<'_> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        // The boundary's poll: pending completions land before the
        // submit (the serial driver's discipline).
        self.drain();
        let inv = Invocation {
            brand: badge,
            marker: OPC_CALL,
            resume_cap: badge, // the badge IS the resume key
            data,
            caps,
        };
        let req = inv.request();
        match self.volume.on_call(&req, self.resolver) {
            Ok(()) => self.volume.stamp_resume(badge),
            Err(code) => self.volume.refuse(badge, &req, code),
        }
        // The v1 spin: the submit's own completions drain until THIS
        // client's answer is ready (the ticket the submit created).
        match self.spin_my_ready(badge) {
            Some(out) => nomad::server::Reply::ok(out),
            None => {
                nomad::log::log(b"ahci: no ticket after the drain");
                nomad::server::Reply::err(gio::GIO_E_IO)
            }
        }
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // A fire-and-forget frame rides the same body; the answers it
        // mints stay queued for their own badges' boundaries.
        self.drain();
        let inv = Invocation {
            brand: badge,
            marker: OPC_CALL,
            resume_cap: badge,
            data,
            caps,
        };
        let req = inv.request();
        match self.volume.on_call(&req, self.resolver) {
            Ok(()) => self.volume.stamp_resume(badge),
            Err(code) => self.volume.refuse(badge, &req, code),
        }
    }

    fn irq(&mut self, line: u64) {
        // The demux worker's lane (v2 on target): the top half
        // drains, the line acks (nomad's `IRQ_ACK` is the EOI).
        self.drain();
        if let Some(irq) = self.kit.irqs.iter().find(|i| i.line as u64 == line) {
            let _ = nomad::sleep::irq_ack(
                nomad::cap::CapHandle(irq.cap as usize),
                nomad::cap::CapKind::Ref,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use core::cell::UnsafeCell;

    /// The fake's DMA element alignment — a 512-byte LBA device, the
    /// shape the real queue's `dma_length_alignment` names (the
    /// staging path reads it; the pre-fix runtime hardcoded this
    /// 512 everywhere — the 2026-11-14 audit).
    const BLOCK_ALIGN: usize = 512;

    use crate::adapter::{DMA_ARENA, PAGE};
    use dma_api::{DmaCoherency, DmaConstraints, DmaDeviceInfo, DmaDomainId};
    use drv::frame::FrameResolverFake;
    use rdif_block::{ControlEvent, ControllerUpdate, QueueInfo};

    // -- the funnel fake (the adapter tests' shape, self-contained) --

    struct Grid {
        #[allow(dead_code)]
        free_pages: Vec<u64>,
    }

    struct FakeSlabSys {
        #[allow(dead_code)]
        grid: UnsafeCell<Grid>,
    }

    unsafe impl Sync for FakeSlabSys {}

    impl FakeSlabSys {
        fn new(pages: usize) -> Self {
            Self {
                grid: UnsafeCell::new(Grid {
                    free_pages: (0..pages as u64)
                        .map(|k| 0x1000_0000 + k * PAGE)
                        .collect(),
                }),
            }
        }
    }

    impl crate::adapter::SlabSys for FakeSlabSys {
        fn pool_alloc_order(&self, _order: u64) -> Result<u64, u64> {
            // One contiguous range per draw — the one-run discipline.
            Ok(0x30)
        }
        fn map(&self, _v: u64, _n: u64, _f: u64) -> Result<(), u64> {
            let _ = (_n, _f);
            Ok(())
        }
        fn dma_map(&self, _f: u64, perms: u64) -> Result<(u64, u64), u64> {
            let _ = _f;
            assert_eq!(perms, 3, "READ | WRITE");
            Ok((0x9000, DMA_ARENA))
        }
        fn dma_unmap(&self, _m: u64) -> Result<(), u64> {
            let _ = _m;
            Ok(())
        }
        fn dma_sync(&self, _i: u64, _b: u64, _d: u64) -> Result<(), u64> {
            Ok(())
        }
    }

    /// A page-aligned host arena the slab's slots really live in.
    fn aligned_window(pages: usize) -> (u64, usize, Vec<u8>) {
        let buf = vec![0u8; pages * (PAGE as usize) + PAGE as usize];
        let base = buf.as_ptr() as u64;
        let aligned = (base + PAGE - 1) & !(PAGE - 1);
        (aligned, (aligned - base) as usize, buf)
    }

    /// The leaked slab (the tests' own `&'static dyn DmaOp`).
    fn leaked_slab(pages: usize, window: u64) -> &'static crate::adapter::DmaSlab<FakeSlabSys> {
        let slab = crate::adapter::DmaSlab::new(FakeSlabSys::new(pages), pages, DMA_ARENA, window)
            .expect("the slab draws");
        Box::leak(Box::new(slab))
    }

    // -- the runtime fakes --

    struct FakeGroup {
        events: Vec<GroupControllerEvent>,
    }

    impl GroupAdvance for FakeGroup {
        fn advance_group(
            &mut self,
            event: GroupControllerEvent,
        ) -> Result<GroupControllerUpdate, BlkError> {
            self.events.push(event);
            Ok(GroupControllerUpdate::state(ControllerState::Ready))
        }
    }

    /// The group behind a raw pointer (the rig owns the real one —
    /// the tests' single-threaded aliasing).
    struct GroupPtr(*mut FakeGroup);

    impl GroupAdvance for GroupPtr {
        fn advance_group(
            &mut self,
            event: GroupControllerEvent,
        ) -> Result<GroupControllerUpdate, BlkError> {
            // SAFETY: the rig owns the group and outlives the volume.
            unsafe { (*self.0).advance_group(event) }
        }
    }

    struct FakeController;

    impl rdif_block::DriverGeneric for FakeController {
        fn name(&self) -> &str {
            "fake"
        }
    }

    impl BlockController for FakeController {
        fn device_info(&self) -> rdif_block::DeviceInfo {
            rdif_block::DeviceInfo::new(100, 512)
        }
        fn max_io_queues(&self) -> usize {
            1
        }
        fn advance(&mut self, _event: ControllerEvent) -> Result<ControllerUpdate, BlkError> {
            Ok(ControllerUpdate::state(ControllerState::Ready))
        }
    }

    /// The scripted member controller: every `advance` consumes the
    /// next record (state + queue resources).
    struct ScriptedController {
        states: Vec<ControllerUpdate>,
        events: Vec<ControllerEvent>,
    }

    impl ScriptedController {
        fn queue_info() -> QueueInfo {
            QueueInfo {
                id: 0,
                device: rdif_block::DeviceInfo::new(100, 512),
                limits: rdif_block::QueueLimits {
                    dma: DmaDeviceInfo::new(
                        DmaDomainId::Direct,
                        DmaCoherency::Coherent,
                        DmaConstraints::new(u64::MAX),
                    ),
                    dma_length_alignment: BLOCK_ALIGN,
                    max_inflight: 1,
                    max_submit_batch: 1,
                    max_blocks_per_request: 16,
                    max_segments: 1,
                    supported_flags: RequestFlags::NONE,
                    supports_flush: true,
                },
            }
        }

        /// WaitingForIrq (the queue resource) → Ready.
        fn waiting() -> Self {
            let queue: Box<dyn HardwareQueue> = Box::new(FakeQueue::new(Self::queue_info()));
            let with_queue =
                ControllerUpdate::with_resources(ControllerState::WaitingForIrq, vec![queue], Vec::new());
            let ready = ControllerUpdate::state(ControllerState::Ready);
            Self {
                states: vec![with_queue, ready],
                events: Vec::new(),
            }
        }
    }

    impl rdif_block::DriverGeneric for ScriptedController {
        fn name(&self) -> &str {
            "scripted"
        }
    }

    impl BlockController for ScriptedController {
        fn device_info(&self) -> rdif_block::DeviceInfo {
            rdif_block::DeviceInfo::new(100, 512)
        }
        fn max_io_queues(&self) -> usize {
            1
        }
        fn advance(&mut self, event: ControllerEvent) -> Result<ControllerUpdate, BlkError> {
            self.events.push(event);
            // The rearm/quiesce events preserve the lifecycle state
            // (the real machine's shape).
            if matches!(
                event,
                ControllerEvent::Rearm { .. } | ControllerEvent::QuiesceIrqs
            ) {
                return Ok(ControllerUpdate::state(ControllerState::Ready));
            }
            if self.states.is_empty() {
                return Ok(ControllerUpdate::state(ControllerState::Shutdown));
            }
            Ok(self.states.remove(0))
        }
    }

    struct FakeIrq {
        events: Vec<GroupIrqEvent>,
        disposition: IrqDisposition,
    }

    impl SharedHardIrqHandler for FakeIrq {
        fn ack(&mut self, sink: &mut dyn GroupIrqSink) -> IrqDisposition {
            for event in self.events.drain(..) {
                sink.publish(event);
            }
            self.disposition
        }
    }

    /// The scripted hardware queue: batches recorded, completions
    /// queued by the test. The script mutates through `&self` — the
    /// tests' single-threaded discipline (the volume owns the box;
    /// the rig reaches the same cells through the pointer captured
    /// before the hand-over).
    struct Script {
        info: QueueInfo,
        submitted: Vec<OwnedRequest>,
        completions: Vec<CompletedRequest>,
        disposition: BatchSubmitDisposition,
    }

    struct FakeQueue {
        script: UnsafeCell<Script>,
    }

    unsafe impl Sync for FakeQueue {}

    impl FakeQueue {
        fn new(info: QueueInfo) -> Self {
            Self {
                script: UnsafeCell::new(Script {
                    info,
                    submitted: Vec::new(),
                    completions: Vec::new(),
                    disposition: BatchSubmitDisposition::Continue,
                }),
            }
        }

        fn script(&self) -> &mut Script {
            // SAFETY: the tests' single-threaded discipline.
            unsafe { &mut *self.script.get() }
        }
    }

    impl HardwareQueue for FakeQueue {
        fn id(&self) -> usize {
            0
        }
        fn info(&self) -> QueueInfo {
            self.script().info.clone()
        }
        fn submit_batch_owned(
            &mut self,
            requests: &mut OwnedRequestBatch,
            sink: &mut dyn SubmissionSink,
        ) -> rdif_block::BatchSubmitResult {
            let script = self.script();
            let disposition = script.disposition;
            match disposition {
                BatchSubmitDisposition::Continue => {
                    let mut accepted = 0;
                    while let Some(request) = requests.pop_front() {
                        sink.accepted(RequestId::new(script.submitted.len()));
                        script.submitted.push(request);
                        accepted += 1;
                    }
                    rdif_block::BatchSubmitResult::new(accepted, disposition)
                }
                other => rdif_block::BatchSubmitResult::new(0, other),
            }
        }
        fn commit_submissions(&mut self) -> Result<(), BlkError> {
            Ok(())
        }
        fn drain_completions(&mut self, sink: &mut dyn CompletionSink) -> Result<(), BlkError> {
            let script = self.script();
            for request in script.completions.drain(..) {
                sink.complete(request);
            }
            Ok(())
        }
        fn shutdown(&mut self, _sink: &mut dyn CompletionSink) -> Result<(), BlkError> {
            Err(BlkError::Io)
        }
    }

    // -- the rig --

    /// The full stack: the slab-backed `DeviceDma` over a real host
    /// window, the scripted fakes, the scripted frame resolver.
    struct Rig {
        volume: Volume,
        /// The volume queue's script — captured before the box moved
        /// in (the single-threaded aliasing the tests own).
        script: *mut Script,
        resolver: FrameResolverFake,
        _arena: Vec<u8>,
        _slab: &'static crate::adapter::DmaSlab<FakeSlabSys>,
    }

    fn rig() -> Rig {
        let (window, _off, arena) = aligned_window(8);
        let slab = leaked_slab(8, window);
        let dma = DeviceDma::new(
            DmaDeviceInfo::new(
                DmaDomainId::Direct,
                DmaCoherency::Coherent,
                DmaConstraints::new(u64::MAX),
            ),
            slab,
        );
        let queue = Box::new(FakeQueue::new(ScriptedController::queue_info()));
        let script = queue.script() as *mut Script;
        let volume = Volume {
            member_id: 0,
            group: Box::new(FakeGroup {
                events: Vec::new(),
            }),
            controller: Box::new(FakeController),
            queue: Some(queue),
            irq_handler: Some(Box::new(FakeIrq {
                events: Vec::new(),
                disposition: IrqDisposition::Cleared,
            })),
            dma,
            tickets: VecDeque::new(),
        };
        Rig {
            volume,
            script,
            resolver: FrameResolverFake::new(),
            _arena: arena,
            _slab: slab,
        }
    }

    fn call(op: u64, tag: u64, lba: u64, count: u64, frame: u64) -> Invocation {
        Invocation {
            brand: 0xCD,
            marker: OPC_CALL,
            resume_cap: 0x91,
            data: [op, tag, lba, count],
            caps: [frame, gio::VOID_CAP, gio::VOID_CAP, gio::VOID_CAP],
        }
    }

    fn inv_of(req: Request) -> Invocation {
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        Invocation {
            brand: 0xCD,
            marker: OPC_CALL,
            resume_cap: 0x91,
            data,
            caps,
        }
    }

    #[test]
    fn info_answers_the_volume_from_the_queue() {
        let mut rig = rig();
        let inv = call(gio::GIO_OP_INFO, 7, 0, 0, gio::VOID_CAP);
        rig.volume
            .on_call(&inv.request(), &mut rig.resolver)
            .expect("INFO stages");
        rig.volume.stamp_resume(inv.resume_cap);
        let (resume, out) = rig.volume.pop_ready().expect("INFO answered");
        assert_eq!(resume, 0x91);
        assert_eq!(out, [7, gio::GIO_OK, 100, 512]);
    }

    #[test]
    fn a_write_copies_the_frame_into_the_slab_buffer_and_submits() {
        let mut rig = rig();
        rig.resolver.add(0x51, vec![0xA5u8; 1024], false);
        let inv = inv_of(Request {
            opcode: gio::GIO_OP_WRITE,
            tag: 5,
            lba: 8,
            count: 2,
            frame_cap: 0x51,
        });
        rig.volume
            .on_call(&inv.request(), &mut rig.resolver)
            .expect("WRITE stages");
        rig.volume.stamp_resume(inv.resume_cap);

        // The batch holds one request: a write of the right shape.
        let script = unsafe { &mut *rig.script };
        assert_eq!(script.submitted.len(), 1);
        let request = script.submitted.first().expect("one request");
        assert_eq!(request.op, RequestOp::Write);
        assert_eq!(request.lba, 8);
        assert_eq!(request.block_count, 2);
        // The frame was released (one live window per resolve).
        // No ready ticket yet: the answer waits for the completion.
        assert!(rig.volume.pop_ready().is_none());
    }

    #[test]
    fn a_read_completion_lands_in_the_clients_frame_and_answers() {
        let mut rig = rig();
        rig.resolver.add(0x50, vec![0u8; 1024], false);
        let inv = inv_of(Request {
            opcode: gio::GIO_OP_READ,
            tag: 3,
            lba: 4,
            count: 2,
            frame_cap: 0x50,
        });
        rig.volume
            .on_call(&inv.request(), &mut rig.resolver)
            .expect("READ stages");
        rig.volume.stamp_resume(inv.resume_cap);

        // The device "wrote" its block: take the staged request's own
        // backing, write through its CPU view, complete it.
        let script = unsafe { &mut *rig.script };
        let request = script.submitted.first_mut().expect("the read");
        assert_eq!(request.op, RequestOp::Read);
        let data = request.data.take().expect("the read's backing");
        // The fake quiesced the engine; the buffer is ours.
        let mut buffer = data.into_cpu_buffer();
        let mut scratch = [0u8; 1024];
        scratch[..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        buffer.copy_from_slice_cpu(&scratch);
        let completed = CompletedRequest::new(
            RequestId::new(0),
            Ok(()),
            Some(unsafe {
                buffer
                    .prepare_for_device()
                    .into_in_flight()
                    .complete_after_quiesce()
            }),
        );
        script.completions.push(completed);

        // The IRQ branch: ack → events → drain → the books.
        rig.volume.on_irq(&mut rig.resolver);
        let (resume, out) = rig.volume.pop_ready().expect("the READ answered");
        assert_eq!(resume, 0x91);
        assert_eq!(out, [3, gio::GIO_OK, 2, 0]);
        // The client's frame holds the device's bytes.
        assert_eq!(
            rig.resolver.bytes(0x50).expect("the frame")[..4],
            [0xDE, 0xAD, 0xBE, 0xEF]
        );
    }

    #[test]
    fn a_failed_completion_answers_e_io() {
        let mut rig = rig();
        rig.resolver.add(0x50, vec![0u8; 512], false);
        let inv = inv_of(Request {
            opcode: gio::GIO_OP_READ,
            tag: 3,
            lba: 4,
            count: 1,
            frame_cap: 0x50,
        });
        rig.volume
            .on_call(&inv.request(), &mut rig.resolver)
            .expect("READ stages");
        rig.volume.stamp_resume(inv.resume_cap);
        let script = unsafe { &mut *rig.script };
        script
            .submitted
            .first_mut()
            .expect("the read")
            .data
            .take()
            .expect("the backing"); // dropped: the slab slot recycles
        script.completions.push(CompletedRequest::new(
            RequestId::new(0),
            Err(BlkError::Io),
            None,
        ));
        rig.volume.on_irq(&mut rig.resolver);
        let (_resume, out) = rig.volume.pop_ready().expect("the failure answered");
        assert_eq!(out, [3, gio::GIO_E_IO, 0, 0]);
    }

    #[test]
    fn the_stage_time_refusals_are_the_gio_codes() {
        let mut rig = rig();
        // Out of bounds.
        let inv = call(gio::GIO_OP_READ, 1, 99, 4, 0x50);
        assert_eq!(
            rig.volume.on_call(&inv.request(), &mut rig.resolver),
            Err(gio::GIO_E_BOUNDS)
        );
        // Zero count.
        let inv = call(gio::GIO_OP_READ, 2, 0, 0, 0x50);
        assert_eq!(
            rig.volume.on_call(&inv.request(), &mut rig.resolver),
            Err(gio::GIO_E_BOUNDS)
        );
        // No frame.
        let inv = call(gio::GIO_OP_READ, 3, 0, 1, gio::VOID_CAP);
        assert_eq!(
            rig.volume.on_call(&inv.request(), &mut rig.resolver),
            Err(gio::GIO_E_NO_BUFFER)
        );
        // The frame too small (2 blocks need 1024 bytes).
        rig.resolver.add(0x52, vec![0u8; 512], false);
        let inv = call(gio::GIO_OP_READ, 4, 0, 2, 0x52);
        assert_eq!(
            rig.volume.on_call(&inv.request(), &mut rig.resolver),
            Err(gio::GIO_E_BUFFER_RANGE)
        );
        // A read-only frame cannot convey a device write (READ).
        rig.resolver.add(0x53, vec![0u8; 512], true);
        let inv = call(gio::GIO_OP_READ, 5, 0, 1, 0x53);
        assert_eq!(
            rig.volume.on_call(&inv.request(), &mut rig.resolver),
            Err(gio::GIO_E_NO_BUFFER)
        );
        // ... but WRITE accepts one gladly.
        let inv = call(gio::GIO_OP_WRITE, 6, 0, 1, 0x53);
        assert!(rig.volume.on_call(&inv.request(), &mut rig.resolver).is_ok());
        // Past the queue's block bound (16).
        let inv = call(gio::GIO_OP_READ, 7, 0, 17, 0x53);
        assert_eq!(
            rig.volume.on_call(&inv.request(), &mut rig.resolver),
            Err(gio::GIO_E_REFUSED)
        );
        // An unknown opcode.
        let inv = call(99, 8, 0, 1, gio::VOID_CAP);
        assert_eq!(
            rig.volume.on_call(&inv.request(), &mut rig.resolver),
            Err(gio::GIO_E_BAD_OPCODE)
        );
        // WRITE_FUA: a KNOWN opcode the AHCI queue cannot honour —
        // an honest refusal, never the BAD_OPCODE lie (the
        // 2026-11-14 audit).
        let inv = call(gio::GIO_OP_WRITE_FUA, 10, 0, 1, 0x53);
        assert_eq!(
            rig.volume.on_call(&inv.request(), &mut rig.resolver),
            Err(gio::GIO_E_REFUSED)
        );
    }

    #[test]
    fn a_failed_completion_releases_the_clients_window() {
        // The 2026-11-14 audit: `complete`'s error arm dropped the
        // READ's mapped window unreleased (`ResolvedFrame` has no
        // Drop) — the resolver's mapping set grew without bound under
        // a failing disk. The refusal releases.
        let mut rig = rig();
        rig.resolver.add(0x50, vec![0u8; 512], false);
        let inv = inv_of(Request {
            opcode: gio::GIO_OP_READ,
            tag: 3,
            lba: 4,
            count: 1,
            frame_cap: 0x50,
        });
        rig.volume
            .on_call(&inv.request(), &mut rig.resolver)
            .expect("READ stages");
        rig.volume.stamp_resume(inv.resume_cap);
        assert_eq!(rig.resolver.releases(), 0, "the window lives in flight");
        let script = unsafe { &mut *rig.script };
        script
            .submitted
            .first_mut()
            .expect("the read")
            .data
            .take()
            .expect("the backing"); // dropped: the slab slot recycles
        script.completions.push(CompletedRequest::new(
            RequestId::new(0),
            Err(BlkError::Io),
            None,
        ));
        rig.volume.on_irq(&mut rig.resolver);
        let (_resume, out) = rig.volume.pop_ready().expect("the failure answered");
        assert_eq!(out, [3, gio::GIO_E_IO, 0, 0]);
        assert_eq!(rig.resolver.releases(), 1, "the refusal releases the window");
    }

    #[test]
    fn flush_stages_without_data_and_answers_zero_blocks() {
        let mut rig = rig();
        let inv = call(gio::GIO_OP_FLUSH, 9, 0, 0, gio::VOID_CAP);
        rig.volume
            .on_call(&inv.request(), &mut rig.resolver)
            .expect("FLUSH stages");
        rig.volume.stamp_resume(inv.resume_cap);
        let script = unsafe { &mut *rig.script };
        assert!(
            script
                .submitted
                .first()
                .expect("the flush request")
                .data
                .is_none()
        );
        script.completions.push(CompletedRequest::new(
            RequestId::new(0),
            Ok(()),
            None,
        ));
        rig.volume.on_irq(&mut rig.resolver);
        let (_resume, out) = rig.volume.pop_ready().expect("the flush answered");
        assert_eq!(out, [9, gio::GIO_OK, 0, 0]);
    }

    #[test]
    fn the_irq_branch_forwards_events_and_rearms_where_masked() {
        let (window, _off, _arena) = aligned_window(4);
        let slab = leaked_slab(4, window);
        let dma = DeviceDma::new(
            DmaDeviceInfo::new(
                DmaDomainId::Direct,
                DmaCoherency::Coherent,
                DmaConstraints::new(u64::MAX),
            ),
            slab,
        );
        let group = core::cell::UnsafeCell::new(FakeGroup {
            events: Vec::new(),
        });
        let group_ptr = group.get();
        let mut volume = Volume {
            member_id: 0,
            group: Box::new(GroupPtr(group_ptr)),
            controller: Box::new(FakeController),
            queue: Some(Box::new(FakeQueue::new(ScriptedController::queue_info()))),
            irq_handler: Some(Box::new(FakeIrq {
                events: vec![GroupIrqEvent::member(
                    0,
                    IrqDisposition::MaskedNeedsRearm,
                    rdif_block::IrqQueueMask::from_queue(0),
                    ControlEvent::new(IRQ_SOURCE_ID, 1),
                )],
                disposition: IrqDisposition::MaskedNeedsRearm,
            })),
            dma,
            tickets: VecDeque::new(),
        };
        let mut resolver = FrameResolverFake::new();
        volume.on_irq(&mut resolver);
        // The group saw the rearm; the member event went to the
        // member controller (the fake ignores it by design).
        let group = unsafe { &mut *group_ptr };
        assert!(group
            .events
            .iter()
            .any(|e| matches!(e, GroupControllerEvent::Rearm { source_id: IRQ_SOURCE_ID })));
    }

    #[test]
    fn the_fifo_discipline_answers_one_per_wake_in_order() {
        let mut rig = rig();
        // Two immediate answers staged: the INFO, then a refusal —
        // each wearing its own CALL's resume.
        let info = call(gio::GIO_OP_INFO, 1, 0, 0, gio::VOID_CAP);
        rig.volume
            .on_call(&info.request(), &mut rig.resolver)
            .expect("INFO stages");
        rig.volume.stamp_resume(info.resume_cap);
        let bad = call(99, 2, 0, 0, gio::VOID_CAP);
        let code = rig
            .volume
            .on_call(&bad.request(), &mut rig.resolver)
            .expect_err("the opcode refuses");
        rig.volume.refuse(bad.resume_cap, &bad.request(), code);

        // FIFO: the INFO answers first, the refusal second — one per
        // pop.
        let (first_resume, first_out) = rig.volume.pop_ready().expect("the first");
        assert_eq!(first_resume, 0x91);
        assert_eq!(first_out, [1, gio::GIO_OK, 100, 512]);
        let (second_resume, second_out) = rig.volume.pop_ready().expect("the second");
        assert_eq!(second_resume, 0x91);
        assert_eq!(second_out, [2, gio::GIO_E_BAD_OPCODE, 0, 0]);
        assert!(rig.volume.pop_ready().is_none());
    }

    #[test]
    fn bring_member_rearms_after_the_queue_emerges() {
        let (window, _off, _arena) = aligned_window(4);
        let slab = leaked_slab(4, window);
        let dma = DeviceDma::new(
            DmaDeviceInfo::new(
                DmaDomainId::Direct,
                DmaCoherency::Coherent,
                DmaConstraints::new(u64::MAX),
            ),
            slab,
        );
        let group = core::cell::UnsafeCell::new(FakeGroup {
            events: Vec::new(),
        });
        let group_ptr = group.get();
        let mut volume = Volume {
            member_id: 4,
            group: Box::new(GroupPtr(group_ptr)),
            controller: Box::new(ScriptedController::waiting()),
            queue: None,
            irq_handler: Some(Box::new(FakeIrq {
                events: vec![GroupIrqEvent::member(
                    4,
                    IrqDisposition::Cleared,
                    rdif_block::IrqQueueMask::from_queue(0),
                    rdif_block::ControlEvent::new(IRQ_SOURCE_ID, 1),
                )],
                disposition: IrqDisposition::Cleared,
            })),
            dma,
            tickets: VecDeque::new(),
        };
        volume.bring_member(10).expect("the member comes up");
        // The queue resource was taken (the scripted one).
        assert!(volume.queue.is_some());
        // The group saw exactly one Rearm (the identify's IRQ opener).
        let group = unsafe { &mut *group_ptr };
        assert_eq!(
            group.events,
            vec![GroupControllerEvent::Rearm { source_id: IRQ_SOURCE_ID }]
        );
    }
}
