//! An Intel High Definition Audio driver (AUDIO.md).
//!
//! * [`codec`]: what a codec is made of, and the way from a converter to
//!   the jacks. It speaks verbs through [`codec::Link`] and knows nothing
//!   of the controller that carries them.
//! * [`controller`]: the registers, the command rings and the one playing
//!   stream, over [`controller::Bus`].
//! * [`serve`]: the `audio_backend` protocol over the two.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod codec;
pub mod controller;
pub mod serve;
