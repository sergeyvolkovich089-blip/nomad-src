//! What the server draws on (DISPLAY.md §12): the machine's video card
//! while it works, the boot framebuffer without one.
//!
//! **A lost card.** Its driver died, or the card fell silent. The driver
//! is stopped, srv-dev resets the card and starts a new one. If that
//! fails, or the card is lost too often, the framebuffer takes over: the
//! reset gave a card with a VGA half its boot picture back.
//!
//! **A card without a monitor** shows nobody anything, so the framebuffer
//! is used and the card waits as a spare. Its driver's wake word says when
//! a monitor comes, and the card takes over ([`Backend::better`]).

use crate::gop::Gop;
use crate::modeset::{Active, ApplyError, Backend, Flip, Image, Refusal, ShowError, Topology, Traits};
use crate::remote::{Link, Remote};
use alloc::vec::Vec;
use displayabi::{Cursor, Rect};

/// The way to the machine's video cards: srv-dev and the driver it runs.
pub trait Cards {
    type Link: Link;
    /// The first card with a driver, with or without a monitor. Its
    /// topology gets `generation`.
    fn open(&mut self, generation: u32) -> Option<Remote<Self::Link>>;
    /// Ends the link to a lost card. A driver that still runs is stopped
    /// and the card reset before this returns.
    fn retire(&mut self, link: Self::Link);
    /// A steady clock, in milliseconds.
    fn now_ms(&mut self) -> u64;
}

/// This many losses within the window get a new driver. srv-dev counts
/// the drivers that die by themselves; a silent card's is stopped by us.
pub const RESTARTS_MAX: usize = 3;
pub const RESTARTS_WINDOW_MS: u64 = 60_000;

pub struct Screen<C: Cards> {
    cards: C,
    /// The card in use. `None`: the framebuffer is.
    card: Option<Remote<C::Link>>,
    /// A card without a monitor, while the framebuffer is in use.
    spare: Option<Remote<C::Link>>,
    gop: Gop,
    /// The times of the latest losses.
    losses: Vec<u64>,
}

impl<C: Cards> Screen<C> {
    /// Looks for a card; `gop` has the first generation.
    pub fn new(mut cards: C, gop: Gop) -> Self {
        let found = cards.open(gop.topology().generation);
        let mut screen = Screen { cards, card: None, spare: None, gop, losses: Vec::new() };
        screen.place(found);
        screen
    }

    /// Puts a card just opened to use, or aside.
    fn place(&mut self, found: Option<Remote<C::Link>>) {
        match found {
            Some(card) if card.has_monitor() => self.card = Some(card),
            other => self.spare = other,
        }
    }

    /// Stops the driver of a lost card and opens the next card, unless
    /// that has happened too often.
    fn exchange(&mut self, lost: Remote<C::Link>, generation: u32) -> Option<Remote<C::Link>> {
        self.cards.retire(lost.into_link());
        let now = self.cards.now_ms();
        self.losses.retain(|&at| now.saturating_sub(at) < RESTARTS_WINDOW_MS);
        self.losses.push(now);
        if self.losses.len() <= RESTARTS_MAX { self.cards.open(generation) } else { None }
    }

    /// Zero is never a generation.
    fn next_generation(&self) -> u32 {
        self.shown().topology().generation.wrapping_add(1).max(1)
    }

    pub fn has_card(&self) -> bool {
        self.card.is_some()
    }

    fn shown(&self) -> &dyn Backend {
        match &self.card {
            Some(card) => card,
            None => &self.gop,
        }
    }

    fn shown_mut(&mut self) -> &mut dyn Backend {
        match &mut self.card {
            Some(card) => card,
            None => &mut self.gop,
        }
    }
}

impl<C: Cards> Backend for Screen<C> {
    fn restart(&mut self) -> bool {
        let generation = self.next_generation();
        if let Some(lost) = self.card.take() {
            let found = self.exchange(lost, generation);
            self.place(found);
        } else if let Some(mut card) = self.spare.take_if(|s| s.has_monitor()) {
            card.set_generation(generation);
            self.card = Some(card);
        } else {
            // The framebuffer cannot be lost.
            return false;
        }
        self.gop.set_generation(generation);
        true
    }

    fn better(&mut self) -> bool {
        let Some(spare) = &mut self.spare else { return false };
        if spare.refresh().is_err() {
            // The spare's driver died, or its card fell silent.
            let generation = self.next_generation();
            if let Some(lost) = self.spare.take() {
                self.spare = self.exchange(lost, generation);
            }
        }
        self.spare.as_ref().is_some_and(Remote::has_monitor)
    }

    fn topology(&self) -> &Topology {
        self.shown().topology()
    }
    fn refresh(&mut self) -> Result<(), ShowError> {
        self.shown_mut().refresh()
    }
    fn traits(&self) -> Traits {
        self.shown().traits()
    }
    fn formats(&self) -> &[u64] {
        self.shown().formats()
    }
    fn check(&mut self, active: &[Active]) -> Result<(), Refusal> {
        self.shown_mut().check(active)
    }
    fn apply(&mut self, active: &[Active]) -> Result<(), ApplyError> {
        self.shown_mut().apply(active)
    }
    fn attach(&mut self, image: &Image, piece: &mut dyn FnMut(usize) -> Option<u64>) -> Result<(), ShowError> {
        self.shown_mut().attach(image, piece)
    }
    fn detach(&mut self, id: u32) -> Result<(), ShowError> {
        self.shown_mut().detach(id)
    }
    fn present(&mut self, output: u32, image: &Image, rect: Rect) -> Result<Flip, ShowError> {
        self.shown_mut().present(output, image, rect)
    }
    fn flip(&mut self, output: u32, wait: bool) -> Result<Flip, ShowError> {
        self.shown_mut().flip(output, wait)
    }
    fn cursor_set(&mut self, cursor: Cursor) -> Result<(), ShowError> {
        self.shown_mut().cursor_set(cursor)
    }
    fn cursor_move(&mut self, output: u32, at: (u32, u32)) -> Result<(), ShowError> {
        self.shown_mut().cursor_move(output, at)
    }
}
