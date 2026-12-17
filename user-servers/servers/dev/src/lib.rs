//! SRV.Dev — the device manager (docs/servers.md §6): the UDI
//! management-metalanguage role in Mimoza's terms, one userspace
//! server. The layering follows the disk and link servers' convention:
//! everything decidable — the ECAM walk, the manifest grammar, the
//! rank math, the registry state machine, the spawn dialogue — lives in
//! host-tested modules behind seams; the entry binary only wires the
//! birthright authority to them.
//!
//! ## The five steps of the driver lifecycle (§6)
//!
//! 1. **Enumeration** ([`pci`]): the PCI walk over the ECAM window
//!    grant — buses through bridges, functions through the multi-
//!    function bit — behind the [`pci::ConfigWindow`] seam.
//! 2. **Matching** ([`manifest`], [`registry`]): the udiprops-style
//!    sidecar (name, exec, rank, `match` rules, irq lines, dma quota)
//!    parsed fail-closed and ranked against the enumerated attributes —
//!    exact vendor:device beats the 24-bit class triple, which beats
//!    the 16-bit subclass pair (UDI's exact > subsystem > class).
//! 3. **Spawn** ([`spawn`]): suspended `LINK_LOAD` through the Link
//!    client cap, the birthright grants minted back-to-back into the
//!    suspended task (own proc, service endpoint, exactly one device,
//!    the manifest's IRQ lines, the DMA pool), then the lift — the
//!    spawner's `SYS_TASK_START`, the stack top Link handed back.
//! 4. **Service** ([`serve`]): the DEV_ABI dispatcher — `ENUM` answers
//!    a repr(C) table page in a read-only frame grant, `CLAIM` mints a
//!    client cap of the driver's service endpoint with the claimer's
//!    brand, `RELEASE` retires the driver, `LOAD` installs a manifest
//!    by the caller's FS authority.
//! 5. **Supervision** ([`registry`], [`quiesce`]): the restart policy —
//!    failure accounting per device, `N` strikes and the device goes
//!    dead for Init to see. The death *notification* is the kernel seam
//!    `SYS_WATCH` (§11.1, **wired**): every spawn arms a one-shot
//!    watch on the driver's task under `DEV_BRAND_DEATH`, landing on
//!    Dev's own service endpoint — the run loop's notify branch maps
//!    the dead task to its device ([`registry::Registry::note_death`]
//!    through [`serve::Dev::note_task_death`]) and runs the verdict.
//!    Before the books move, the manifest's **quiesce program** (UDI's
//!    abort sequence, declarative) stops the device: bounded MMIO
//!    stores through Dev's own BAR-frame authority, on death and on a
//!    planned release alike — a killed driver never leaves a running
//!    engine behind.
//!
//! ## Seams (two implementations each, core logic knows neither)
//!
//! * [`pci::ConfigWindow`] — the real ECAM grant / the host image.
//! * [`transport::CallTransport`] — one endpoint CALL (FS or Link) /
//!   the scripted fake.
//! * [`transport::KernelSeam`] — every kernel effect the server causes
//!   (endpoint create/grant, cap mint, device grant, irq claim, pool
//!   cut, task start/destroy, death watch, frame draw/map/unmap/info) /
//!   the recording fake.

#![no_std]

#[cfg(feature = "manager")]
extern crate alloc;

#[cfg(feature = "manager")]
pub mod config;
#[cfg(feature = "manager")]
pub mod fsread;
#[cfg(feature = "manager")]
pub mod heap;
#[cfg(feature = "manager")]
pub mod hotplug;
pub mod ledger;
#[cfg(feature = "manager")]
pub mod manifest;
#[cfg(feature = "manager")]
pub mod pci;

pub mod platform;
#[cfg(feature = "manager")]
pub mod quiesce;
#[cfg(feature = "manager")]
pub mod registry;
#[cfg(feature = "manager")]
pub mod serve;
#[cfg(feature = "manager")]
pub mod shim;
#[cfg(feature = "manager")]
pub mod spawn;
#[cfg(feature = "manager")]
pub mod standreg;
#[cfg(feature = "manager")]
pub mod transport;

pub mod vbios;

pub mod reset;

pub mod bootstrap;
