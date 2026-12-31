//! srv-timer's modules: the `timer.*` facts reader (host-side — the
//! `ROLE_CONFIG` window is the coordinator round's conveyance), the
//! clock-source backends and the deadline server. The entry binary
//! wires the real seams over the boot tranche; everything decidable is
//! host-tested.

#![no_std]

extern crate alloc;

pub mod clock;
pub mod serve;

/// The `timer.*` facts reader. Host-only for now: the bootcfg crate is
/// not `no_std` (its types are core-compatible; the one-line fix
/// belongs to its owner) and the v1 composition derives the backend
/// facts from the boot tranche itself (`ROLE_MMIO`'s badge is the
/// block's base, `ROLE_IRQ`'s badge the line) — PORT.md carries the
/// note.
#[cfg(not(target_os = "none"))]
pub mod vars;
