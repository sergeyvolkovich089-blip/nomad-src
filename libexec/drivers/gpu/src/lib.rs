//! The virtio video card behind the `display_backend` protocol
//! (DISPLAY.md §12).
//!
//! * [`wire`]: the control queue's commands as bytes.
//! * [`card`]: the card's state (outputs, buffers, scanouts) over the
//!   [`card::Control`] and [`card::Dma`] seams.
//! * [`serve`]: the protocol over the card.
//!
//! The host tests live with srv-display (`src/tests/card.rs`): they run
//! the server, this card and a model of the device as one piece.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod card;
pub mod serve;
pub mod wire;
