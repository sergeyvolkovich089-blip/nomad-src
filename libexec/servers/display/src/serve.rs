//! The display state as a [`nomad::server::Handler`]: one request in,
//! one reply out, a PRESENT's when the card has shown it; a gone
//! identity frees its buffers.

use crate::core::{Answer, Display, Memory, Served};
use crate::modeset::Backend;
use alloc::vec::Vec;
use displayabi::backend::DISPLAY_BACKEND_WAKE_FLIP;
use displayabi::VOID_CAP;
use nomad::cap::{CapHandle, CapKind};
use nomad::server::{Handler, LoopError, Reply, ReplyToken, ServerLoop};
use nomad::SysResult;

pub struct DisplayHandler<'a, M: Memory, B: Backend> {
    pub display: &'a mut Display<M, B>,
    /// The PRESENTs without an answer yet, by number.
    waiting: Vec<(u64, ReplyToken)>,
}

impl<'a, M: Memory, B: Backend> DisplayHandler<'a, M, B> {
    pub fn new(display: &'a mut Display<M, B>) -> Self {
        DisplayHandler { display, waiting: Vec::new() }
    }
}

fn reply(answer: Answer) -> Reply {
    if answer.caps == [VOID_CAP; 4] {
        Reply::Sync { r0: 0, data: answer.data, caps: answer.caps }
    } else {
        // The piece refs were minted for this reply: they move.
        Reply::Transfer { r0: 0, data: answer.data, caps: answer.caps }
    }
}

impl<M: Memory, B: Backend> Handler for DisplayHandler<'_, M, B> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        reply(self.display.serve(badge, data, caps))
    }

    fn request_token(&mut self, token: ReplyToken, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        match self.display.request(badge, data, caps) {
            Served::Now(answer) => reply(answer),
            Served::Later(sequence) => {
                self.waiting.push((sequence, token));
                Reply::Deferred
            }
        }
    }

    fn take_completed(&mut self) -> Option<(ReplyToken, Reply)> {
        loop {
            let (sequence, answer) = self.display.take_answer()?;
            if let Some(at) = self.waiting.iter().position(|(s, _)| *s == sequence) {
                return Some((self.waiting.swap_remove(at).1, reply(answer)));
            }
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

    /// The video driver's wake word, or srv-dev's: some driver came, went
    /// or died, maybe ours. Any client can send one too, and it costs no
    /// more than a GET_INFO.
    fn irq(&mut self, line: u64) {
        if line == DISPLAY_BACKEND_WAKE_FLIP {
            self.display.flip_event();
        } else {
            self.display.card_event();
        }
    }

    fn disconnected(&mut self, badge: u64) {
        self.display.disconnected(badge);
    }

    /// A killed client says no BYE, and the next desktop has its badge: the
    /// buffers of the last one, with its picture, go before this one comes.
    fn sweep_on_connect(&self, _principal: u64) -> bool {
        true
    }
}

/// How often a server that waits for the card looks for itself: the
/// driver's wake word may be lost on a full doorbell, and a card that
/// died sends none.
const LOOKS_PER_SECOND: usize = 10;

/// The run loop over the tranche's doorbell and self-AS. Returns the
/// loop's error word as the exit code. **Runs only on the nomad target.**
pub fn run<M: Memory, B: Backend>(display: &mut Display<M, B>, doorbell: CapHandle, as_cap: CapHandle) -> u32 {
    let mut server = match ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(server) => server,
        Err(e) => return loop_exit(e),
    };
    let alarm = Alarm::new(doorbell);
    let mut handler = DisplayHandler::new(display);
    loop {
        if handler.display.card.is_lost() {
            // Those who wait learn of it before the restart: it takes
            // seconds when the card does not come back.
            if let Err(e) = server.flush_deferred(&mut handler) {
                return loop_exit(e);
            }
            handler.display.restart();
        }
        let turn = match &alarm {
            Some(alarm) if handler.display.is_waiting() => match server.poll_once(&mut handler) {
                Ok(false) if alarm.sleep() => {
                    handler.display.flip_event();
                    server.flush_deferred(&mut handler)
                }
                other => other.map(|_| ()),
            },
            _ => server.wait_once(&mut handler),
        };
        if let Err(e) = turn {
            return loop_exit(e);
        }
    }
}

/// A sleep that ends with a word at the door or after a while.
struct Alarm {
    sync: CapHandle,
    /// `TIME_NOW` ticks.
    period: usize,
}

impl Alarm {
    /// `None`: the kernel refused, and only the door wakes the server.
    fn new(doorbell: CapHandle) -> Option<Self> {
        let period = nomad::time::time_freq().ok()? / LOOKS_PER_SECOND;
        let sync = CapHandle(nomad::sleep::sleep_handle_create().ok()?);
        nomad::ipc::ipc_channel_notify(doorbell, CapKind::Ref, sync, CapKind::Owned, 1).ok()?;
        Some(Alarm { sync, period })
    }

    /// `true`: nothing came.
    fn sleep(&self) -> bool {
        let Some(now) = nomad::time::time_now().ok() else { return true };
        match nomad::sleep::sleep_wait_until(self.sync, CapKind::Owned, now.saturating_add(self.period)) {
            SysResult::Ok(word) => word & nomad::abi::FUTEX_TIMEOUT_BADGE != 0,
            SysResult::Err(_) => true,
        }
    }
}

fn loop_exit(e: LoopError) -> u32 {
    match e {
        LoopError::Kernel(c) => 0x100 + c,
        LoopError::Window(_) => 0x200,
        LoopError::Protocol => 0x201,
        LoopError::Closed => 0x202,
    }
}
