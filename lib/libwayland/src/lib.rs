//! libwayland — Wayland on the nomad kernel's IPC.
//!
//! The Wayland *protocol* is kept byte-for-byte (message framing,
//! argument encoding, object id rules, the core-protocol semantics of
//! `wl_display` and `wl_registry`). What changes is the *transport*,
//! which on Linux is a unix socket with `SCM_RIGHTS`:
//!
//! | Linux | nomad |
//! |---|---|
//! | `$XDG_RUNTIME_DIR/wayland-0` | a *public door*: a sender cap to the compositor's listening channel |
//! | `connect(2)` / `accept(2)` | CONNECT / ACCEPT: the compositor mints a personal door with a per-client badge |
//! | the socket's byte stream | two SPSC byte rings in one frame range mapped by both ([`ring`]) |
//! | `poll(2)` readiness | kernel channel doorbells with kick suppression |
//! | `SCM_RIGHTS` fd passing | `h` arguments are capabilities sent on the channel, in message order |
//! | `memfd` + `mmap(MAP_SHARED)` for `wl_shm` | a frame-range cap mapped by the compositor |
//!
//! Layers, bottom up: [`wire`] (codec), [`iface`] (libwayland-layout
//! interface tables), [`protocol`] (generated tables), [`ring`], [`link`]
//! (the kernel seam: [`link::nomad_link::NomadLink`] on the target,
//! [`link::host::HostKernel`] on the host), [`conn`], [`map`], and the
//! two halves [`client`] and [`server`]. See `WAYLAND.md`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod client;
pub mod conn;
pub mod iface;
pub mod link;
pub mod map;
pub mod protocol;
pub mod server;
pub mod shm;
pub mod wire;

/// The shared-frame rings, moved to libnomad (D6, 2026-12-08): one
/// ring machinery for Wayland connections and input event streams.
/// Re-exported as a module so `crate::ring::*` paths keep resolving.
pub use nomad::ring;

/// The connection's schema (include/proto/stream.nidl), for the C side and other
/// protocols over the same transport. The checks keep [`ring`] and
/// [`link::door`] on it.
#[allow(dead_code)]
#[path = "stream_proto.rs"]
pub mod stream;
const _: () = {
    use link::door;
    use nomad::ring::{RingCtl, DATA_OFFSET, FRAME_MAGIC, FRAME_VERSION};
    assert!(FRAME_MAGIC == stream::STREAM_MAGIC && FRAME_VERSION as u64 == stream::STREAM_FRAME_VERSION);
    assert!(DATA_OFFSET == stream::STREAM_DATA_OFFSET && size_of::<RingCtl>() == 64);
    assert!(core::mem::offset_of!(RingCtl, tail) == 8 && core::mem::offset_of!(RingCtl, notify) == 16);
    assert!(core::mem::offset_of!(RingCtl, closed) == 20 && core::mem::offset_of!(RingCtl, want_space) == 24);
    assert!(door::CONNECT == stream::STREAM_CONNECT && door::ACCEPT == stream::STREAM_ACCEPT);
    assert!(door::FRAME == stream::STREAM_FRAME && door::KICK == stream::STREAM_KICK);
    assert!(door::CAP == stream::STREAM_CAP && door::BYE == stream::STREAM_BYE);
    assert!(door::REFUSE == stream::STREAM_REFUSE);
};

#[cfg(test)]
mod tests;
