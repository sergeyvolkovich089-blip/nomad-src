//! SRV.Display — the display class server (DISPLAY.md). The graphical
//! session's compositor is its master client: it allocates buffers
//! here, composes into them and presents them on the output. The
//! recovery console (lwsyslogin) does not come here; it keeps the boot
//! framebuffer to itself.
//!
//! * [`core`] — the state machine behind the [`core::Memory`] and
//!   [`core::Scanout`] seams (host-tested).
//! * [`gop`] — the boot-framebuffer backend.
//! * [`serve`] — the [`nomad::server::Handler`] over the core.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod core;
pub mod gop;
pub mod modeset;
pub mod serve;

#[cfg(test)]
mod tests;
