//! termabi — the terminal plane's wire shapes, generated from
//! `include/proto/term.nidl` (see there for the model: the provider owns the
//! grid frame and the input ring; the client writes cells, never VT).

#![no_std]

mod proto;

/// The wire shapes generated from `include/proto/term.nidl`.
pub use proto::*;
