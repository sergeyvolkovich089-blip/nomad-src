//! The run loop — the shared [`nomad::server::ServerLoop`] over the
//! gate's doorbell: a **request** frame serves the AUTHORIZE
//! dispatcher (the reply over the session's lane); a notification
//! parks again — the gate has no children, no death watches, nothing
//! to reap (the loader split took the whole process plane to
//! SRV.Exec; the branch is the honest no-op, pinned so the loop's
//! contract stays the shared one).

use permabi::Request;

use crate::serve::{serve, FrameSeam, Perm};
use permgate::LocalGate;

/// The loop's world: the gate (the verdict's own authority) and the
/// frame-read seam.
pub struct LoopWorld<'a> {
    pub gate: &'a LocalGate,
}

/// The run loop over the shared transport: park on the service
/// doorbell (the tranche's `ROLE_DOORBELL`, a conveyed reference),
/// serve every AUTHORIZE request. Returns the loop's error word when
/// the doorbell dies — the composition root turns that into the task
/// exit (the supervisor's cue). **Runs only on the nomad target**
/// (the libnomad syscall stubs); the host tests drive `serve`
/// directly.
pub fn run(world: &mut LoopWorld<'_>, seam: &mut dyn FrameSeam, doorbell: nomad::cap::CapHandle, as_cap: nomad::cap::CapHandle) -> u32 {
    let mut server = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(s) => s,
        Err(e) => return loop_exit(e),
    };
    let mut handler = GateHandler { world, seam };
    // The supervisor's cue: the doorbell died or the kernel refused.
    loop_exit(server.run(&mut handler))
}

/// The loop's error word as the process exit code (the disk shim's
/// vocabulary).
fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}

/// The gate server's [`nomad::server::Handler`]: a request frame in,
/// one reply out (the dispatcher unchanged under the adapter); a
/// notification carries no reply and wants none — the gate's own
/// no-op world.
struct GateHandler<'a, 'w> {
    world: &'a mut LoopWorld<'w>,
    seam: &'a mut dyn FrameSeam,
}

impl nomad::server::Handler for GateHandler<'_, '_> {
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        // The cap ids are already the server's own views (the request
        // train moved them); the decode normalizes zero slots. The
        // brand is not the gate's word — the consult's authority is
        // the conveyance itself.
        let req = Request::decode(&data, &caps);
        let mut state = Perm { gate: self.world.gate };
        let reply = serve(&mut state, self.seam, req);
        let (mut out_data, mut out_caps) = ([0u64; 4], [0u64; 4]);
        reply.encode(&mut out_data, &mut out_caps);
        nomad::server::Reply::Sync { r0: 0, data: out_data, caps: out_caps }
    }

    fn notify(&mut self, _badge: u64, _data: [u64; 4], _caps: [u64; 4]) {
        // The gate's no-reap world (the loader split's word): nothing
        // to zombie, nothing to wake — the branch is the shared
        // loop's contract, kept honestly.
    }
}
