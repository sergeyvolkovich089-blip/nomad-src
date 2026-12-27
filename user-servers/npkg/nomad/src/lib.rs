//! The Nomad half of the package manager.
//!
//! `fs_client` and `keys_client` speak the `srv-fs` and `srv-keys` protocols
//! over a one-call seam; `handler` puts `PkgServer` on the server loop. These
//! run on the host too, against the servers' own cores (`host_tests`). `real`
//! and `launcher` are the thin part that touches the kernel.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod fs_client;
pub mod handler;
pub mod keys_client;
pub mod launcher;
pub mod real;

#[cfg(test)]
mod host_tests;
