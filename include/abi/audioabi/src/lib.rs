//! The protocols of sound (AUDIO.md), generated from `proto/`: here a
//! program's with srv-audio.

#![no_std]

mod backend_proto;
mod proto;

pub use proto::*;

/// The private protocol between srv-audio and a sound card's driver
/// (`include/proto/audio_backend.nidl`).
pub mod backend {
    pub use crate::backend_proto::*;
}
