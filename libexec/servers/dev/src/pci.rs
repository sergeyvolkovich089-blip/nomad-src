//! The enumeration half — now the `mimoza-pci` library's (the crate
//! the device manager, the future bus-bridge server and the drivers
//! link alike; see `shared/pci`'s docs). This module keeps the
//! server's vocabulary stable: the names `serve`, `registry`, `main`
//! and the tests below already speak.
//!
//! The window arrives as a `GRANT_BOOT_FRAME` device-memory grant,
//! which the entry binary maps into its own window space (the base it
//! hands the walkers is that mapping's, virtual — the library is
//! agnostic), covering `bus_range + 1` buses of PCIe configuration
//! space.

pub use pci::{
    bar, enumerate, BarInfo, BarSpace, ConfigWindow, EcamImage, EcamWindow, FunctionInfo,
    FunctionWindow,
};
