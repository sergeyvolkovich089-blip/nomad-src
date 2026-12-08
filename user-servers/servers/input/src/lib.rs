//! srv-input's modules: the server core (the registry, the state, the
//! router — INPUT.md, behind seams) and the dispatcher that speaks the
//! generated protocol over it. The entry binary (the `boot` feature)
//! wires the real seams over the boot tranche and the Dev catalog;
//! everything decidable is host-tested.

#![no_std]

extern crate alloc;

pub mod core;
pub mod serve;
