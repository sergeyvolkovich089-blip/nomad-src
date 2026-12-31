//! SRV.Keys — the keyring server (KEYS.md), stage 2: the public plane.
//!
//! * [`core`] — the state (an immutable snapshot of anchors, revocations,
//!   the epoch and the developer mode), the verify cache and the
//!   dispatcher, behind the [`core::Frames`] and [`core::Clock`] seams
//!   (host-tested). The verdicts are `libtrust`'s.
//! * [`serve`] — the [`nomad::server::Handler`] over the core.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod core;
pub mod serve;
pub mod sync;

#[cfg(test)]
mod tests;
