//! A program's window in the shell. `println!` writes there by itself; this
//! is for more than plain lines: a line in a style, a table, a question.
//!
//! ```ignore
//! use nomad_pad::{Pad, Style};
//! let Some(pad) = Pad::open() else { return };
//! pad.text(Style::Strong, "Hello from Rust");
//! if let nomad_pad::Answer::Line(name) = pad.ask("your name: ", false) {
//!     pad.text(Style::Normal, &format!("Hello, {name}"));
//! }
//! ```
//!
//! A program started without a shell has no window: `open` says `None`, and
//! what it prints goes to the system's log.
#![cfg_attr(target_os = "nomad", feature(nomad_ext, rustc_private))]

pub mod text;
#[cfg(target_os = "nomad")]
mod session;
#[cfg(target_os = "nomad")]
pub use session::Pad;
#[cfg(target_os = "nomad")]
pub mod output;

/// The longest payload of a record.
pub const PAYLOAD: usize = padabi::PAD_RECORD_MAX - 8;

/// The longest start of `s` that is at most `max` bytes of whole characters.
fn cut(s: &str, max: usize) -> usize {
    if s.len() <= max { s.len() } else { s.floor_char_boundary(max) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Style {
    Normal = padabi::PAD_STYLE_NORMAL,
    Dim = padabi::PAD_STYLE_DIM,
    Strong = padabi::PAD_STYLE_STRONG,
    Error = padabi::PAD_STYLE_ERROR,
    Ok = padabi::PAD_STYLE_OK,
}

/// What came of a question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Line(String),
    /// The user pressed Escape.
    Escape,
    /// The console is gone; no answer will come.
    Gone,
}
