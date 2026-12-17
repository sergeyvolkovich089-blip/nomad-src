//! The keys core as a [`nomad::server::Handler`]: one request in, one
//! reply out. Every cap a request carries is the core's to read and
//! drop, so the handler never keeps one.

use crate::core::{Clock, Frames, Keys};
use keysabi::VOID_CAP;
use nomad::server::{Handler, Reply};

pub struct KeysHandler<'a, F: Frames, C: Clock> {
    pub keys: &'a mut Keys<F, C>,
}

impl<F: Frames, C: Clock> Handler for KeysHandler<'_, F, C> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        let answer = self.keys.serve(badge, data, caps);
        Reply::Sync { r0: 0, data: answer.data, caps: [VOID_CAP; 4] }
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // Nobody reads a NOTIFY's answer; the core drops its caps.
        let _ = self.keys.serve(badge, data, caps);
    }
}

/// The run loop over the tranche's doorbell and self-AS. Returns the
/// loop's error word as the exit code. **Runs only on the nomad target.**
pub fn run<F: Frames, C: Clock>(
    keys: &mut Keys<F, C>,
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
) -> u32 {
    let mut server = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(server) => server,
        Err(e) => return loop_exit(e),
    };
    loop_exit(server.run(&mut KeysHandler { keys }))
}

fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}
