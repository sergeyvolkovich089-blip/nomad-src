//! The protocols of sound (AUDIO.md), generated from `proto/`.

#![no_std]

mod backend_proto;

/// The private protocol between srv-audio and a sound card's driver
/// (`proto/audio_backend.nidl`).
pub mod backend {
    pub use crate::backend_proto::*;
}
