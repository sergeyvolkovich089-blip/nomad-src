//! The `audio_backend` protocol over the controller.

use crate::codec::{Jack, Route};
use crate::controller::{Bus, Controller, Player};
use audioabi::backend::*;
use nomad::server::{Handler, Reply};

/// What the kernel does for the driver.
pub trait Host {
    /// Maps the server's buffer for the card's reads and returns its
    /// device address. The reference is the host's from now on.
    fn map(&mut self, frame: u64) -> Option<u64>;
    /// Undoes [`Host::map`]. The card has stopped reading.
    fn unmap(&mut self);
    fn drop_cap(&mut self, cap: u64);
    /// Takes a new lane for wake words; the old one is dropped
    /// (`VOID_CAP`: none).
    fn set_wake(&mut self, lane: u64);
    /// One wake word (AUDIO_BACKEND_WAKE_*), without waiting.
    fn wake(&mut self, word: u64);
    /// The interrupt line is served: it may fire again.
    fn ack(&mut self, line: u64);
}

pub struct Card<B: Bus, H: Host> {
    controller: Controller<B>,
    pub host: H,
    player: Option<Player>,
    jacks: u64,
    chip: u32,
}

/// The JACK_* bits of the open ways.
fn jack_bits(routes: &[Route]) -> u64 {
    routes.iter().fold(0, |bits, route| {
        bits | match route.jack {
            Jack::LineOut => AUDIO_BACKEND_JACK_LINE_OUT,
            Jack::Speaker => AUDIO_BACKEND_JACK_SPEAKER,
            Jack::Headphone => AUDIO_BACKEND_JACK_HEADPHONE,
        }
    })
}

impl<B: Bus, H: Host> Card<B, H> {
    /// The card with its codec's ways already open.
    pub fn new(controller: Controller<B>, host: H, routes: &[Route], chip: u32) -> Self {
        Card { controller, host, player: None, jacks: jack_bits(routes), chip }
    }

    /// The hardware (tests, diagnostics).
    pub fn bus(&mut self) -> &mut B {
        &mut self.controller.bus
    }

    /// Stops the stream, then lets the buffer go.
    fn stop(&mut self) {
        if let Some(mut player) = self.player.take() {
            player.pause(&mut self.controller);
            self.host.unmap();
        }
    }

    fn set_buffer(&mut self, period: u64, periods: u64, memory: u64) -> Result<(), u64> {
        self.stop();
        let (Ok(period), Ok(periods)) = (u32::try_from(period), u32::try_from(periods)) else {
            self.host.drop_cap(memory);
            return Err(AUDIO_BACKEND_E_BAD_ARG);
        };
        let address = self.host.map(memory).ok_or(AUDIO_BACKEND_E_NO_MEMORY)?;
        match self.controller.play(address, period, periods) {
            Ok(player) => {
                self.player = Some(player);
                Ok(())
            }
            Err(_) => {
                self.host.unmap();
                Err(AUDIO_BACKEND_E_BAD_ARG)
            }
        }
    }

    fn fill(&mut self, position: u64) -> Result<(u64, u64), u64> {
        let player = self.player.as_mut().ok_or(AUDIO_BACKEND_E_NO_BUFFER)?;
        if !player.fill(&mut self.controller, position) {
            return Err(AUDIO_BACKEND_E_BAD_ARG);
        }
        Ok((player.played(), player.is_running() as u64))
    }

    /// One request: the words in, the reply's words out (`[tag, status,
    /// r0, r1]`). Every cap of the request is used or dropped here.
    pub fn serve(&mut self, data: [u64; 4], mut caps: [u64; 4]) -> [u64; 4] {
        let [op, tag, a, b] = data;
        let takes_cap = op == AUDIO_BACKEND_OP_BUFFER || op == AUDIO_BACKEND_OP_SET_WAKE;
        let cap = if takes_cap { core::mem::replace(&mut caps[0], VOID_CAP) } else { VOID_CAP };
        for stray in caps.into_iter().filter(|&c| c != VOID_CAP) {
            self.host.drop_cap(stray);
        }
        let result = match op {
            _ if takes_cap && cap == VOID_CAP => Err(AUDIO_BACKEND_E_BAD_ARG),
            AUDIO_BACKEND_OP_CARD_INFO => Ok((self.jacks, self.chip as u64)),
            AUDIO_BACKEND_OP_BUFFER => self.set_buffer(a, b, cap).map(|()| (0, 0)),
            AUDIO_BACKEND_OP_FILL => self.fill(a),
            AUDIO_BACKEND_OP_STOP => {
                self.stop();
                Ok((0, 0))
            }
            AUDIO_BACKEND_OP_SET_WAKE => {
                self.host.set_wake(cap);
                Ok((0, 0))
            }
            _ => Err(AUDIO_BACKEND_E_BAD_OPCODE),
        };
        match result {
            Ok((r0, r1)) => [tag, AUDIO_BACKEND_OK, r0, r1],
            Err(status) => [tag, status, 0, 0],
        }
    }

    /// The card's interrupt line fired.
    pub fn interrupt(&mut self, line: u64) {
        let over = self.player.as_mut().is_some_and(|p| p.interrupt(&mut self.controller));
        self.host.ack(line);
        if over {
            self.host.wake(AUDIO_BACKEND_WAKE_PERIOD);
        }
    }

    /// The server is gone: silence, and nothing of its is held.
    pub fn reset(&mut self) {
        self.stop();
        self.host.set_wake(VOID_CAP);
    }
}

impl<B: Bus, H: Host> Handler for Card<B, H> {
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        Reply::ok(self.serve(data, caps))
    }

    fn notify(&mut self, _badge: u64, _data: [u64; 4], caps: [u64; 4]) {
        // The protocol has no notifications.
        for cap in caps.into_iter().filter(|&c| c != VOID_CAP) {
            self.host.drop_cap(cap);
        }
    }

    fn irq(&mut self, line: u64) {
        self.interrupt(line);
    }

    /// srv-dev gives this door to srv-audio alone, so a connection that
    /// ends is the server's.
    fn connection_closed(&mut self, _conn: u64, _principal: u64) {
        self.reset();
    }
}
