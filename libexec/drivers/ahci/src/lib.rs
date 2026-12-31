//! The SATA (AHCI 1.3.1) disk driver's portable half: the controller, its
//! ports and the disks on them, over the [`Hba`] seam. The binaries
//! (`--features boot`) add the birthright, the mappings and the server loop.
//!
//! One command runs at a time, through one buffer the driver owns: a client's
//! memory is never given to the controller, so nothing the hardware does late
//! can reach it.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod controller;
mod disk;
mod identify;
#[cfg(test)]
mod model;
mod regs;
#[cfg(test)]
mod tests;

pub use controller::{Area, Controller, Fault, Hba, StartError, reaches_64_bits};
pub use disk::Disk;
pub use identify::Identity;
