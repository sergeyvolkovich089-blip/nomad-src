//! `PkgServer` as a [`nomad::server::Handler`].

use crate::nomad::server::{Handler, Reply, ReplyToken};
use npkg_server::{Answer, Lane, PkgServer, ServerIo};
use npkg_store::PkgFs;
use npkg_trust::TrustOracle;
use pkgabi::VOID_CAP;

/// The IRQ line `srv-keys` rings on our own doorbell: `WATCH` takes the word to
/// send in place of the event, so a revocation arrives as [`Handler::irq`].
pub const KEYS_LINE: u64 = 0x4B;
/// The line of our own worker.
pub const WORKER_LINE: u64 = 0x57;

pub struct PkgHandler<F: PkgFs, T: TrustOracle, IO: ServerIo, L: Lane> {
    pub server: PkgServer<F, T, IO, L, ReplyToken>,
}

fn reply(answer: Answer) -> Reply {
    Reply::Sync { r0: 0, data: answer.data, caps: [VOID_CAP; 4] }
}

impl<F: PkgFs, T: TrustOracle, IO: ServerIo, L: Lane> Handler for PkgHandler<F, T, IO, L> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        self.server.serve(badge, data, caps, None).map_or(Reply::None, reply)
    }

    fn request_token(&mut self, token: ReplyToken, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        self.server.serve(badge, data, caps, Some(token)).map_or(Reply::Deferred, reply)
    }

    fn take_completed(&mut self) -> Option<(ReplyToken, Reply)> {
        self.server.take_ready().map(|(token, answer)| (token, reply(answer)))
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // Nobody reads a NOTIFY's answer; the core still drops its caps.
        let _ = self.server.serve(badge, data, caps, None);
    }

    fn irq(&mut self, line: u64) {
        match line {
            KEYS_LINE => self.server.on_keys_event(),
            WORKER_LINE => self.server.on_worker(),
            _ => {}
        }
    }

    fn disconnected(&mut self, badge: u64) {
        self.server.disconnected(badge);
    }
}
