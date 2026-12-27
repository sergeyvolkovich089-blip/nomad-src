//! `PkgServer` as a [`nomad::server::Handler`].

use nomad::server::{Handler, Reply};
use npkg_abi::VOID_CAP;
use npkg_server::{PkgServer, ServerIo};
use npkg_store::PkgFs;
use npkg_trust::TrustOracle;

/// The IRQ line `srv-keys` rings on our own doorbell: `WATCH` takes the word to
/// send in place of the event, so a revocation arrives as [`Handler::irq`] and
/// needs no second thread.
pub const KEYS_LINE: u64 = 0x4B;

pub struct PkgHandler<F: PkgFs, T: TrustOracle, IO: ServerIo> {
    pub server: PkgServer<F, T, IO>,
}

impl<F: PkgFs, T: TrustOracle, IO: ServerIo> Handler for PkgHandler<F, T, IO> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        let answer = self.server.serve(badge, data, caps);
        Reply::Sync { r0: 0, data: answer.data, caps: [VOID_CAP; 4] }
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // Nobody reads a NOTIFY's answer; the core still drops its caps.
        let _ = self.server.serve(badge, data, caps);
    }

    fn irq(&mut self, line: u64) {
        if line == KEYS_LINE {
            self.server.on_keys_event();
        }
    }

    fn disconnected(&mut self, badge: u64) {
        self.server.disconnected(badge);
    }
}
