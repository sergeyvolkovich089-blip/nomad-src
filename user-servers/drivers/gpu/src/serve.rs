//! The `display_backend` protocol over the card.

use crate::card::{Card, Control, Dma, REFRESH_MHZ};
use displayabi::backend::*;
use displayabi::{Layout, Rect, DISPLAY_FORMAT_XBGR8888, DISPLAY_FORMAT_XRGB8888, VOID_CAP};
use nomad::server::{Handler, Reply};

/// CARD_INFO's format mask.
const FORMATS: u64 = 1 << DISPLAY_FORMAT_XRGB8888 | 1 << DISPLAY_FORMAT_XBGR8888;

/// One request: the words in, the reply's words out (`[tag, status, r0,
/// r1]`). Every cap of the request is used or dropped here.
pub fn serve<C: Control, D: Dma>(card: &mut Card<C, D>, data: [u64; 4], caps: [u64; 4]) -> [u64; 4] {
    let [op, tag, a, b] = data;
    let (low, high) = (a as u32, (a >> 32) as u32);
    if op != DISPLAY_BACKEND_OP_BUF_PIECES {
        for cap in caps.into_iter().filter(|&c| c != VOID_CAP) {
            card.dma.drop_cap(cap);
        }
    }
    let result = match op {
        DISPLAY_BACKEND_OP_CARD_INFO => card.refresh().map(|revision| {
            let info = card.outputs() as u64 | DISPLAY_BACKEND_FLAG_SYNC << 8 | FORMATS << 16;
            (info, revision as u64)
        }),
        DISPLAY_BACKEND_OP_OUTPUT => match card.output(a) {
            Some((id, connected)) => {
                let modes = card.modes(id).len() as u64;
                Ok((id as u64 | (connected as u64) << 32 | modes << 40, 0))
            }
            None => Err(DISPLAY_BACKEND_E_BAD_OUTPUT),
        },
        DISPLAY_BACKEND_OP_MODE => {
            let modes = u32::try_from(a).map(|id| card.modes(id)).unwrap_or_default();
            match usize::try_from(b).ok().and_then(|i| modes.get(i)) {
                Some(m) => Ok((m.id as u64 | (m.width as u64) << 32, m.height as u64 | (REFRESH_MHZ as u64) << 32)),
                None => Err(DISPLAY_BACKEND_E_BAD_MODE),
            }
        }
        DISPLAY_BACKEND_OP_BUF_BEGIN => {
            let layout = Layout::from_word(b);
            card.begin(low, high & 0xFFFF, high >> 16, layout, b >> 56).map(|()| (0, 0))
        }
        DISPLAY_BACKEND_OP_BUF_PIECES => {
            // The frames are the leading caps; `count` must agree.
            let held = caps.iter().take_while(|&&c| c != VOID_CAP).count();
            let dense = caps[held..].iter().all(|&c| c == VOID_CAP);
            if b == held as u64 && dense {
                card.pieces(low, &caps[..held]).map(|()| (0, 0))
            } else {
                for cap in caps.into_iter().filter(|&c| c != VOID_CAP) {
                    card.dma.drop_cap(cap);
                }
                Err(DISPLAY_BACKEND_E_BAD_ARG)
            }
        }
        DISPLAY_BACKEND_OP_BUF_REMOVE => card.remove(low).map(|()| (0, 0)),
        DISPLAY_BACKEND_OP_STAGE => card.stage(b >> 32, low, high, b as u32).map(|()| (0, 0)),
        DISPLAY_BACKEND_OP_CHECK => card.check(a).map(|()| (0, 0)),
        DISPLAY_BACKEND_OP_APPLY => card.apply(a).map(|()| (0, 0)),
        DISPLAY_BACKEND_OP_PRESENT => card.present(high, low, Rect::from_word(b)).map(|()| (0, 0)),
        _ => Err(DISPLAY_BACKEND_E_BAD_OPCODE),
    };
    match result {
        Ok((r0, r1)) => [tag, DISPLAY_BACKEND_OK, r0, r1],
        Err(status) => [tag, status, 0, 0],
    }
}

pub struct CardHandler<'a, C: Control, D: Dma> {
    pub card: &'a mut Card<C, D>,
}

impl<C: Control, D: Dma> Handler for CardHandler<'_, C, D> {
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        Reply::ok(serve(self.card, data, caps))
    }

    fn notify(&mut self, _badge: u64, _data: [u64; 4], caps: [u64; 4]) {
        // The protocol has no notifications.
        for cap in caps.into_iter().filter(|&c| c != VOID_CAP) {
            self.card.dma.drop_cap(cap);
        }
    }

    /// srv-dev gives this door to srv-display alone, so a connection
    /// that ends is the server's. A restarted server replaces the old
    /// connection, and that ends it as well.
    fn connection_closed(&mut self, _conn: u64, _principal: u64) {
        self.card.reset();
    }
}
