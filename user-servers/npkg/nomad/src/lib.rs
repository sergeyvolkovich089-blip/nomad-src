//! The Nomad half of the package manager, over std.
//!
//! `fs_client`, `keys_client` and `pkg_client` speak the protocols of `srv-fs`,
//! `srv-keys` and `srv-pkg` itself over a one-call seam; `handler` puts
//! `PkgServer` on the server loop. These run on the host too, against the
//! servers' own cores (`host_tests`). `real` is the thin part that touches the
//! kernel, `program` what a client does over std.

#![cfg_attr(target_os = "nomad", feature(nomad_ext, rustc_private), allow(exported_private_dependencies))]
#![deny(unsafe_op_in_unsafe_fn)]

/// The system's interface. On Nomad it comes with std, as a program has one
/// runtime.
#[cfg(not(target_os = "nomad"))]
pub use ::nomad;
#[cfg(target_os = "nomad")]
pub use std::os::nomad::rt::nomad;

pub mod fs_client;
pub mod handler;
pub mod keys_client;
pub mod pkg_client;
#[cfg(target_os = "nomad")]
pub mod program;
pub mod real;
pub mod repos;

#[cfg(test)]
mod host_tests;
