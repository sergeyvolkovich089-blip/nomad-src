//! pipeabi — the cross-process pipe page, generated from
//! `include/proto/pipe.nidl`, and the byte ring over it.

#![no_std]

mod proto;
pub mod ring;

/// The shapes generated from `include/proto/pipe.nidl`.
pub use proto::*;
