//! A program that only prints needs nothing for it: `println!` writes into
//! its window. This is the window beside that.
use std::sync::OnceLock;

use crate::Pad;

static WINDOW: OnceLock<Option<Pad>> = OnceLock::new();

/// The window, kept for the program's life. `None`: there is none, and what
/// is printed goes to the system's log.
pub fn open() -> Option<&'static Pad> {
    WINDOW.get_or_init(Pad::open).as_ref()
}
