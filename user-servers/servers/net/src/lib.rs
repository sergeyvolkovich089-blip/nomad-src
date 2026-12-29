//! srv-net's library half: the pieces the composition root wires —
//! host-testable against fakes.

#![no_std]
extern crate alloc;

pub mod client;
pub mod phy;
pub mod sockets;
pub mod store;
