//! libdevice — the object API to devices.
//!
//! A device on this system is an **object**: a capability on a service
//! endpoint. Its **interface** is the protocol the endpoint speaks, and
//! its **class** in srv-dev's catalog names that interface. Every
//! library that touches devices (libc's stdio and `open("/dev/…")`, a
//! language's std, a server) talks to the device's server directly over
//! IPC through this crate; there is no emulation layer and no kernel
//! device API in between.
//!
//! ```text
//!   Catalog (srv-dev's door)            the directory of objects
//!     ├─ open(Stream, Select::Name("console"))  ─┐
//!     ├─ open(Clock,  Select::Any)              │ CLAIM_CLASS + selector
//!     └─ provide(Stream, my_endpoint)           │ PROVIDE (a software provider)
//!                                               ▼
//!   Claimed { id, cap }  ──connect──▶  Stream<Channel, Buffer>
//!                                       Clock<Channel> / Power<Channel>
//! ```
//!
//! * **Interfaces** ([`Interface`]): [`stream::Stream`] (GIO-stream),
//!   [`clock::Clock`] and [`clock::Power`] (PLAT_ABI). One class is one
//!   interface; any provider of the class is interchangeable: a PCI
//!   driver, a platform driver, a software multiplexer.
//! * **Instances** ([`catalog::Select`]): any, by index within the class
//!   (`stream1`), by catalog id, or by name: an automatic `<stem><n>`
//!   or a configured alias (`console`).
//! * **Transport** ([`Channel`]): one CALL, four data words and four
//!   cap words each way. The real one is a [`nomad::session`]
//!   conversation; host tests script it.
//! * **C ABI** (`capi` feature): `nomad_device_*`, the seam libc's OS
//!   layer calls.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod catalog;
pub mod clock;
pub mod stream;

#[cfg(target_os = "none")]
pub mod real;

#[cfg(all(target_os = "none", feature = "capi"))]
pub mod capi;

pub use catalog::{Catalog, Claimed, Select};

/// Why a device call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The transport refused (the raw word: a kernel or session code).
    Transport(u64),
    /// The server answered with a protocol status (the protocol's own
    /// stable code: `DEV_E_*`, `GIO_E_*`, `PLAT_E_*`).
    Status(u64),
    /// The reply broke the protocol (a wrong tag, a missing cap).
    Protocol,
    /// Memory for a buffer or a ring could not be drawn.
    NoMemory,
}

/// One CALL on a service: four data words and four cap words out, the
/// reply's four data words and four cap words back. `VOID` cap words
/// (`u64::MAX`) mark the empty slots both ways.
pub trait Channel {
    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<([u64; 4], [u64; 4]), Error>;
}

/// The empty cap word.
pub const VOID: u64 = u64::MAX;

/// An interface: the protocol a class of devices speaks.
///
/// A new device role (an accelerator, an FPGA region) is a crate of its
/// own implementing this for an extension class
/// (`devabi::dev_class_ext(vendor, n)`): neither devabi nor srv-dev
/// changes.
pub trait Interface {
    /// The catalog class word (`devabi::DEV_CLASS_*`, or an extension
    /// class).
    const CLASS: u32;
    /// The interface version this client speaks: the minimum an
    /// instance must serve (a newer one answers the older requests the
    /// older way).
    const VERSION: u16 = devabi::DEV_VERSION_DEFAULT;
    /// The automatic name stem (`stream`, `rtc`, …).
    const STEM: &'static [u8];
}

/// The byte-stream interface (GIO-stream).
pub struct StreamIface;
impl Interface for StreamIface {
    const CLASS: u32 = devabi::DEV_CLASS_STREAM;
    const STEM: &'static [u8] = b"stream";
}

/// The wall-clock interface (PLAT_ABI RTC).
pub struct ClockIface;
impl Interface for ClockIface {
    const CLASS: u32 = devabi::DEV_CLASS_RTC;
    const STEM: &'static [u8] = b"rtc";
}

/// The machine-power interface (PLAT_ABI power).
pub struct PowerIface;
impl Interface for PowerIface {
    const CLASS: u32 = devabi::DEV_CLASS_POWER;
    const STEM: &'static [u8] = b"power";
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::collections::VecDeque;
    use std::vec::Vec;

    /// A scripted channel: records every call, answers from a queue.
    #[derive(Default)]
    pub struct FakeChannel {
        pub calls: Vec<([u64; 4], [u64; 4])>,
        pub replies: VecDeque<Result<([u64; 4], [u64; 4]), Error>>,
    }

    impl FakeChannel {
        pub fn answer(&mut self, data: [u64; 4], caps: [u64; 4]) {
            self.replies.push_back(Ok((data, caps)));
        }
    }

    impl Channel for FakeChannel {
        fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<([u64; 4], [u64; 4]), Error> {
            self.calls.push((data, caps));
            self.replies.pop_front().unwrap_or(Err(Error::Transport(0xDEAD)))
        }
    }
}
