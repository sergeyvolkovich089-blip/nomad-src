//! Nomad beyond std: the runtime std itself stands on (launches with
//! narrowed rights, sockets), with the system interface at `rt::nomad`.
//! A program cannot link libnomad a second time, so this is the way to
//! it. Nothing here is stable: `#![feature(nomad_ext, rustc_private)]`.
#![unstable(feature = "nomad_ext", issue = "none")]

#[unstable(feature = "nomad_ext", issue = "none")]
pub use nomad_rt as rt;
