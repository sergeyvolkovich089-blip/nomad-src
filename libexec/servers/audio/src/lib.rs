//! The sound server (AUDIO.md).
//!
//! * [`mixer`]: many streams into one, without a click.
//! * [`core`]: the programs' streams, and the card's buffer kept filled.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod core;
pub mod mixer;
