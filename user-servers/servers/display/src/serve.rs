//! The display state as a [`nomad::server::Handler`]: one request in,
//! one reply out; a gone identity frees its buffers.

use crate::core::{Display, Memory};
use crate::modeset::Backend;
use displayabi::VOID_CAP;
use nomad::server::{Handler, Reply};

pub struct DisplayHandler<'a, M: Memory, B: Backend> {
    pub display: &'a mut Display<M, B>,
}

impl<M: Memory, B: Backend> Handler for DisplayHandler<'_, M, B> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        let answer = self.display.serve(badge, data, caps);
        if answer.caps == [VOID_CAP; 4] {
            Reply::Sync { r0: 0, data: answer.data, caps: answer.caps }
        } else {
            // The piece refs were minted for this reply: they move.
            Reply::Transfer { r0: 0, data: answer.data, caps: answer.caps }
        }
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // Nobody reads a NOTIFY's answer: refs minted for it die here.
        let answer = self.display.serve(badge, data, caps);
        for cap in answer.caps {
            if cap != VOID_CAP {
                self.display.memory.drop_cap(cap);
            }
        }
    }

    fn undelivered(&mut self, reply: Reply) {
        if let Reply::Sync { caps, .. } | Reply::Transfer { caps, .. } = reply {
            for cap in caps {
                if cap != VOID_CAP {
                    self.display.memory.drop_cap(cap);
                }
            }
        }
    }

    /// The video driver's wake word. Any client can send one too, and it
    /// costs no more than a GET_INFO.
    fn irq(&mut self, _line: u64) {
        self.display.card_event();
    }

    fn disconnected(&mut self, badge: u64) {
        self.display.disconnected(badge);
    }
}

/// The run loop over the tranche's doorbell and self-AS. Returns the
/// loop's error word as the exit code. **Runs only on the nomad target.**
pub fn run<M: Memory, B: Backend>(
    display: &mut Display<M, B>,
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
) -> u32 {
    let mut server = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(server) => server,
        Err(e) => return loop_exit(e),
    };
    loop_exit(server.run(&mut DisplayHandler { display }))
}

fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}
