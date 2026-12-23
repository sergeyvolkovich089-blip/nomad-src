//! A video card behind its driver (DISPLAY.md §12): the
//! `display_backend` protocol as a [`Backend`].
//!
//! Every call waits for the driver's answer, and the answer comes when
//! the card has done the work. Only a present may be left pending. The
//! link gives up after a deadline, and a card that missed one is lost:
//! nobody knows what it still reads.

use crate::modeset::{Active, ApplyError, Backend, Flip, Image, ModeInfo, Output, Refusal, ShowError, Topology, Traits};
use alloc::vec::Vec;
use displayabi::backend::*;
use displayabi::{size_word, Cursor, Rect, DISPLAY_FORMAT_XBGR8888, DISPLAY_FORMAT_XRGB8888, VOID_CAP};

/// The link broke or went silent. It is never used again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkDown;

/// One call to the driver.
pub trait Link {
    /// Sends `[op, tag, a, b]` with its caps (they move) and returns
    /// `[tag, status, r0, r1]`.
    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<[u64; 4], LinkDown>;
    /// Drops a minted reference that was never sent.
    fn drop_cap(&mut self, cap: u64);
}

/// The modes of one output the server keeps at most.
const MODES_MAX: u64 = 64;

pub struct Remote<L: Link> {
    link: L,
    topology: Topology,
    formats: Vec<u64>,
    /// DISPLAY_BACKEND_FLAG_*.
    flags: u64,
    /// The driver can tell when a pending present is over.
    pub(crate) wakes: bool,
}

impl<L: Link> Remote<L> {
    /// Reads the card. The link comes back when the card does not answer
    /// or shows no format this server knows.
    pub fn new(link: L, generation: u32) -> Result<Self, L> {
        let topology = Topology { generation, revision: 0, outputs: Vec::new() };
        let mut card = Remote { link, topology, formats: Vec::new(), flags: 0, wakes: false };
        match card.read() {
            Ok(()) if !card.formats.is_empty() => Ok(card),
            _ => Err(card.link),
        }
    }

    /// Hands the driver the lane for its wake words. A driver that
    /// refuses it leaves the server to find changes when it looks.
    pub fn set_wake(&mut self, lane: u64) {
        self.wakes = self.call_with(DISPLAY_BACKEND_OP_SET_WAKE, 0, 0, [lane, VOID_CAP, VOID_CAP, VOID_CAP]).is_ok();
        // A change before the lane was there woke nobody.
        let _ = self.refresh();
    }

    /// Whether somebody can see what the card shows.
    pub fn has_monitor(&self) -> bool {
        self.topology.default_route().is_some()
    }

    pub fn set_generation(&mut self, generation: u32) {
        self.topology.generation = generation;
    }

    /// Gives the card up for its link.
    pub fn into_link(self) -> L {
        self.link
    }

    fn read(&mut self) -> Result<(), u64> {
        let (info, revision) = self.call(DISPLAY_BACKEND_OP_CARD_INFO, 0, 0)?;
        self.flags = info >> 8 & 0xFF;
        self.formats = [DISPLAY_FORMAT_XRGB8888, DISPLAY_FORMAT_XBGR8888]
            .into_iter()
            .filter(|f| info >> (16 + f) & 1 != 0)
            .collect();
        self.walk(info & 0xFF, revision as u32)
    }

    /// One call; an error is the driver's status.
    fn call(&mut self, op: u64, a: u64, b: u64) -> Result<(u64, u64), u64> {
        self.call_with(op, a, b, [VOID_CAP; 4])
    }

    fn call_with(&mut self, op: u64, a: u64, b: u64, caps: [u64; 4]) -> Result<(u64, u64), u64> {
        match self.link.call([op, 0, a, b], caps) {
            Ok([_, DISPLAY_BACKEND_OK, r0, r1]) => Ok((r0, r1)),
            Ok([_, status, ..]) => Err(status),
            Err(LinkDown) => Err(DISPLAY_BACKEND_E_LOST),
        }
    }

    /// Reads the outputs and modes of one revision.
    fn walk(&mut self, count: u64, revision: u32) -> Result<(), u64> {
        let mut outputs: Vec<Output> = Vec::new();
        for i in 0..count.min(DISPLAY_BACKEND_OUTPUTS_MAX) {
            let (word, _) = self.call(DISPLAY_BACKEND_OP_OUTPUT, i, 0)?;
            let id = word as u32;
            let mut modes = Vec::new();
            for m in 0..(word >> 40).min(MODES_MAX) {
                let (id_width, height_refresh) = self.call(DISPLAY_BACKEND_OP_MODE, id as u64, m)?;
                modes.push(ModeInfo {
                    id: id_width as u32,
                    width: (id_width >> 32) as u32,
                    height: height_refresh as u32,
                    refresh_mhz: (height_refresh >> 32) as u32,
                });
            }
            outputs.push(Output { id, connected: word >> 32 & 1 != 0, modes });
        }
        self.topology.outputs = outputs;
        self.topology.revision = revision;
        Ok(())
    }

    fn stage(&mut self, active: &[Active]) -> Result<(), u64> {
        for (i, a) in active.iter().enumerate() {
            let route = a.output as u64 | (a.mode as u64) << 32;
            self.call(DISPLAY_BACKEND_OP_STAGE, route, a.buffer as u64 | (i as u64) << 32)?;
        }
        Ok(())
    }
}

/// A status outside the modeset calls.
fn show_error(status: u64) -> ShowError {
    match status {
        DISPLAY_BACKEND_E_LOST => ShowError::Lost,
        DISPLAY_BACKEND_E_NO_MEMORY => ShowError::NoMemory,
        _ => ShowError::Refused,
    }
}

fn flip_of((state, time): (u64, u64)) -> Flip {
    if state == DISPLAY_BACKEND_FLIP_PENDING { Flip::Pending } else { Flip::Shown { time } }
}

impl<L: Link> Backend for Remote<L> {
    fn topology(&self) -> &Topology {
        &self.topology
    }

    fn refresh(&mut self) -> Result<(), ShowError> {
        let (info, revision) = self.call(DISPLAY_BACKEND_OP_CARD_INFO, 0, 0).map_err(show_error)?;
        if revision as u32 != self.topology.revision {
            self.walk(info & 0xFF, revision as u32).map_err(show_error)?;
        }
        Ok(())
    }

    fn traits(&self) -> Traits {
        let has = |flag| self.flags & flag != 0;
        Traits {
            copies: false,
            sync: has(DISPLAY_BACKEND_FLAG_SYNC),
            vblank: has(DISPLAY_BACKEND_FLAG_VBLANK),
            cursor: has(DISPLAY_BACKEND_FLAG_CURSOR),
        }
    }

    fn formats(&self) -> &[u64] {
        &self.formats
    }

    fn check(&mut self, active: &[Active]) -> Result<(), Refusal> {
        self.stage(active)
            .and_then(|()| self.call(DISPLAY_BACKEND_OP_CHECK, active.len() as u64, 0))
            .map(|_| ())
            .map_err(|status| match status {
                DISPLAY_BACKEND_E_LOST => Refusal::Lost,
                // The server checked the routes against its snapshot,
                // so the monitors changed since.
                DISPLAY_BACKEND_E_BAD_OUTPUT | DISPLAY_BACKEND_E_BAD_MODE => Refusal::Stale,
                _ => Refusal::Resources,
            })
    }

    fn apply(&mut self, active: &[Active]) -> Result<(), ApplyError> {
        self.stage(active)
            .and_then(|()| self.call(DISPLAY_BACKEND_OP_APPLY, active.len() as u64, 0))
            .map(|_| ())
            .map_err(|status| match status {
                DISPLAY_BACKEND_E_LOST => ApplyError::Unrecoverable,
                DISPLAY_BACKEND_E_ROLLED_BACK => ApplyError::RolledBack,
                _ => ApplyError::Untouched,
            })
    }

    fn attach(&mut self, image: &Image, piece: &mut dyn FnMut(usize) -> Option<u64>) -> Result<(), ShowError> {
        let a = image.id as u64 | (image.width as u64) << 32 | (image.height as u64) << 48;
        let b = image.layout.word() | image.format << 56;
        self.call(DISPLAY_BACKEND_OP_BUF_BEGIN, a, b).map_err(show_error)?;
        let total = image.layout.pieces as usize;
        for first in (0..total).step_by(4) {
            let count = (total - first).min(4);
            let mut caps = [VOID_CAP; 4];
            for i in 0..count {
                let Some(cap) = piece(first + i) else {
                    for &minted in &caps[..i] {
                        self.link.drop_cap(minted);
                    }
                    // Half a buffer is of no use to the driver.
                    let dropped = self.call(DISPLAY_BACKEND_OP_BUF_REMOVE, image.id as u64, 0);
                    return Err(dropped.err().map_or(ShowError::NoMemory, |_| ShowError::Lost));
                };
                caps[i] = cap;
            }
            // A refusal drops the buffer on the driver's side.
            self.call_with(DISPLAY_BACKEND_OP_BUF_PIECES, image.id as u64, count as u64, caps).map_err(show_error)?;
        }
        Ok(())
    }

    fn detach(&mut self, id: u32) -> Result<(), ShowError> {
        self.call(DISPLAY_BACKEND_OP_BUF_REMOVE, id as u64, 0).map(|_| ()).map_err(show_error)
    }

    fn present(&mut self, output: u32, image: &Image, rect: Rect) -> Result<Flip, ShowError> {
        let target = image.id as u64 | (output as u64) << 32;
        let flip = self.call(DISPLAY_BACKEND_OP_PRESENT, target, rect.word()).map(flip_of).map_err(show_error)?;
        // Without the lane nobody would say when it is over.
        if flip == Flip::Pending && !self.wakes { self.flip(output, true) } else { Ok(flip) }
    }

    fn flip(&mut self, output: u32, wait: bool) -> Result<Flip, ShowError> {
        self.call(DISPLAY_BACKEND_OP_FLIP_STATE, output as u64, wait as u64).map(flip_of).map_err(show_error)
    }

    fn cursor_set(&mut self, cursor: Cursor) -> Result<(), ShowError> {
        let (image, position) = cursor.words();
        self.call(DISPLAY_BACKEND_OP_CURSOR_SET, image, position).map(|_| ()).map_err(show_error)
    }

    fn cursor_move(&mut self, output: u32, at: (u32, u32)) -> Result<(), ShowError> {
        self.call(DISPLAY_BACKEND_OP_CURSOR_MOVE, output as u64, size_word(at.0, at.1)).map(|_| ()).map_err(show_error)
    }
}
