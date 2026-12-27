//! The Nomad half of the package manager.
//!
//! `fs_client`, `keys_client` and `pkg_client` speak the protocols of `srv-fs`,
//! `srv-keys` and `srv-pkg` itself over a one-call seam; `handler` puts
//! `PkgServer` on the server loop. These
//! run on the host too, against the servers' own cores (`host_tests`). `real`
//! and `launcher` are the thin part that touches the kernel.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod fs_client;
pub mod handler;
pub mod keys_client;
pub mod launcher;
pub mod pkg_client;
pub mod real;

#[cfg(test)]
mod host_tests;
