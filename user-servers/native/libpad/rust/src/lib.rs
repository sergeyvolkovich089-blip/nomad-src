//! A program's window in the shell. `println!` goes to the system log;
//! what the user should see is a record on the pad the shell gave the
//! program: a line in a style, a table, or a question.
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
//! A program started without a shell (or with its output in a pipe) has
//! no pad: `open` says `None`, and the program prints to stdout. A program
//! that only prints calls [`output::open`] instead.
#![cfg_attr(target_os = "nomad", feature(nomad_ext, rustc_private))]

pub mod ring;
#[cfg(target_os = "nomad")]
mod session;
#[cfg(target_os = "nomad")]
pub use session::Pad;
#[cfg(target_os = "nomad")]
pub mod output;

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
