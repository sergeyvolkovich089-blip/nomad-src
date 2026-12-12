//! The server loop: the delivered invocation → GIO dispatch → reply, the
//! entry contract, and the run loop (the composition root's business).
//!
//! ## The entry contract (the port's birthright tranche)
//!
//! The loader bakes the server's birthright into one page (the boot
//! tranche, `arg0`): the `ROLE_SELF_AS` and `ROLE_DOORBELL` entries are
//! this server's whole authority. The message round trip is the port's
//! hybrid transport: the request frame rides the session's shared ring
//! (doorbell = the channel word, caps = the train), the reply overwrites
//! the request's in-out slot and the DONE word carries it home. The
//! loop itself is [`nomad::server::ServerLoop`] — shared with every
//! ported server, one park point, no per-server drift.

use crate::frame::FrameResolver;
use crate::server::Volume;
use crate::device::BlockDevice;
use gio::{Reply, Request};


/// The invocation message the server sees, unpacked into the protocol's
/// payload shapes.
pub struct Invocation {
    /// The caller's brand (`r0` — the raw return word of the blocking
    /// call; not part of `MsgRegs`, which spans `r1..r10`).
    pub brand: u64,
    /// The resume capability id (`r10`) — the reply's route back.
    pub resume_cap: u64,
    /// The request's four data slots (`r2..r5`).
    pub data: [u64; 4],
    /// The request's four capability ids in the server's space (`r6..r9`).
    pub caps: [u64; 4],
}

impl Invocation {
    /// Unpacks a delivered register file (`m.r` — logical `r1..r10`).
    pub fn unpack(regs: &[u64; 10], brand: u64) -> Self {
        Self {
            brand,
            resume_cap: regs[9],
            data: [regs[1], regs[2], regs[3], regs[4]],
            caps: [regs[5], regs[6], regs[7], regs[8]],
        }
    }

    /// Decodes the GIO request from the payload.
    pub fn request(&self) -> Request {
        Request::decode(&self.data, &self.caps)
    }
}

/// Serves one delivered invocation: resolve the frame (if the request
/// carries one), publish the window to the share ledger (the Hal's
/// zero-copy class finds it there by vaddr — without the publication
/// every client buffer falls through to the internal bounce arena),
/// dispatch, unpublish, release, and encode the
/// reply's payload.
///
/// The reply carries no capabilities (`VOID_CAP` everywhere — cap id `0`
/// is a real id, never a "no cap" marker). Host-tested: this is the
/// whole server behavior minus the register-file plumbing.
pub fn handle<D: BlockDevice, R: FrameResolver>(
    vol: &mut Volume<D>,
    resolver: &mut R,
    invocation: &Invocation,
) -> [u64; 4] {
    let req = invocation.request();
    let tag = req.tag;
    // A frame is resolved only for a well-formed READ/WRITE/WRITE_FUA —
    // a bad request never touches the resolver (its error code comes
    // from the dispatcher's own validation below).
    let needs_frame = matches!(
        req.opcode,
        gio::GIO_OP_READ | gio::GIO_OP_WRITE | gio::GIO_OP_WRITE_FUA
    ) && req.known_opcode()
        && req.validate(vol.info()).is_ok();
    let reply = if needs_frame {
        let need = vol
            .info()
            .transfer_bytes(req.count)
            .unwrap_or(usize::MAX as u64) as usize;
        match resolver.resolve(req.frame_cap, need) {
            Ok(frame) => {
                // The live window: published for the device's DMA (the
                // frame cap rides along — `share`'s translation needs
                // it), unpublished before the release tears the mapping
                // down.
                crate::virtio::track_window(
                    frame.virt,
                    frame.len as u64,
                    frame.cap,
                    frame.phys,
                    frame.pages,
                );
                // SAFETY: the resolver contract — one live mapped window
                // per resolve, valid until `release`.
                let bytes = unsafe { core::slice::from_raw_parts_mut(frame.ptr, frame.len) };
                let reply = vol.serve(
                    req,
                    Some(crate::server::ClientBuffer {
                        bytes,
                        read_only: frame.read_only,
                    }),
                );
                crate::virtio::untrack_window(frame.virt);
                resolver.release(frame);
                reply
            }
            Err(status) => Reply::err(tag, status),
        }
    } else {
        // INFO/FLUSH and every rejected request: the dispatcher produces
        // the exact stable code (including GIO_E_NO_BUFFER for a frame
        // operation with an absent frame).
        vol.serve(req, None)
    };
    let mut out = [0u64; 4];
    reply.encode(&mut out);
    out
}

/// The entry contract (the port's birthright tranche):
///
/// | tranche role | cap |
/// |---|---|
/// | `ROLE_SELF_AS` | the server's own address space (windows) |
/// | `ROLE_DOORBELL` | the GIO service channel (the loop parks here) |
///
/// The run loop is [`nomad::server::ServerLoop`] — the generic park /
/// dispatch / reply machine every ported server shares — with the disk
/// [`Handler`] below: the GIO dispatcher (`handle`) unchanged under
/// the seam.
pub fn run<D: BlockDevice, R: FrameResolver>(
    vol: &mut Volume<D>,
    resolver: &mut R,
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
) -> u32 {
    let mut server = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(s) => s,
        Err(e) => return loop_exit(e),
    };
    let mut handler = DiskHandler { vol, resolver };
    // The supervisor's cue: the doorbell died or the kernel refused —
    // the composition root turns the code into TASK_EXIT.
    loop_exit(server.run(&mut handler))
}

/// The loop's error word as the process exit code (the old ABI's
/// error-word discipline, carried over for the supervisor's logs).
pub fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}

/// The disk server's [`nomad::server::Handler`]: one GIO request in,
/// one reply out — the dispatcher and the frame plumbing untouched.
pub struct DiskHandler<'a, D: BlockDevice, R: FrameResolver> {
    vol: &'a mut Volume<D>,
    resolver: &'a mut R,
}

impl<'a, D: BlockDevice, R: FrameResolver> DiskHandler<'a, D, R> {
    pub fn new(vol: &'a mut Volume<D>, resolver: &'a mut R) -> Self {
        Self { vol, resolver }
    }
}

impl<'a, D: BlockDevice, R: FrameResolver> nomad::server::Handler
    for DiskHandler<'a, D, R>
{
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        let invocation = Invocation {
            brand: badge,
            resume_cap: 0, // the reply lane is the session's channel
            data,
            caps,
        };
        // The arrival's anatomy on the boot log (the old loop's
        // discipline, kept): the first words of the request.
        let mut t1: [u8; 32] = *b"d: r1=XXXXXXXX r2=XXXXXXXXXXXXXX";
        hex_into(&mut t1[5..13], data[0]);
        hex_into(&mut t1[18..26], data[1]);
        nomad::log::log(&t1);
        let out = crate::shim::handle(self.vol, self.resolver, &invocation);
        #[cfg(target_os = "none")]
        for cap in caps {
            if cap != gio::VOID_CAP && cap != 0 {
                let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(cap as usize));
            }
        }
        nomad::server::Reply::ok(out)
    }
}

/// Writes `v` as lowercase hex into `out`, right-aligned (the low
/// digits for a short slice — the old renderer always drew digits 7..0
/// of the u64, so a two-byte slice printed bits 24..31 and every small
/// value read as "00"; the init twin of this grain, 2026-11-14).
fn hex_into(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = DIGITS[((v >> ((n - 1 - i) * 4)) & 0xF) as usize];
    }
}
