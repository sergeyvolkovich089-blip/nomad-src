//! SRV.Display — the display class server (DISPLAY.md). The graphical
//! session's compositor is its master client: it allocates buffers
//! here, composes into them and presents them on the output. The
//! recovery console (lwsyslogin) does not come here; it keeps the boot
//! framebuffer to itself.
//!
//! * [`core`] — the state machine behind the [`core::Memory`] and
//!   [`modeset::Backend`] seams (host-tested).
//! * [`modeset`] — one card's configuration and its transactions.
//! * [`gop`] — the boot framebuffer as a card.
//! * [`remote`] — a video card behind its driver's private protocol.
//! * [`screen`] — the card in use, and what replaces a lost one.
//! * [`serve`] — the [`nomad::server::Handler`] over the core.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod core;
pub mod gop;
pub mod modeset;
pub mod remote;
pub mod screen;
pub mod serve;

#[cfg(test)]
mod tests;
