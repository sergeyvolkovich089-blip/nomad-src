//! padabi — the pad plane's wire shapes, generated from
//! `include/proto/pad.nidl` (see there for the model: the provider owns the
//! ring frame; the client appends records, never control bytes).

#![no_std]

mod proto;

/// The wire shapes generated from `include/proto/pad.nidl`.
pub use proto::*;
