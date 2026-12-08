//! The input source plane lives in `libdrv::inputsrc` (shared with
//! drv-ps2); this module keeps drv-usb's own word: its source badge.

pub use libdrv::inputsrc::{InputPlane, Layout, BUS_USB};

/// The badge the input server's claimed session arrives under (the
/// high bit keeps it apart from the GIO media generations, which are
/// clock readings).
pub const SOURCE_BADGE: u64 = 1 << 63 | u32::from_le_bytes(*b"usbi") as u64;
