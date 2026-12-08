//! drv-ahci — the SATA/AHCI HBA driver crate (the driver track's AHCI
//! milestone, docs/servers.md §6a): the seams the crates.io
//! **`ahci-driver`** core injects, Mimoza's answers.
//!
//! The crate owns all AHCI logic and asks its OS for exactly two
//! services, both global trait objects it never sees behind:
//!
//! * `mmio_api::MmioOp` — "map this physical aperture" — answered from
//!   the BAR frames the kernel granted at spawn (the v3 register-file
//!   authority), already mapped into the driver's window space by
//!   libdrv's [`mimoza-drv`](drv) mapper: [`adapter::BarOp`];
//! * `dma_api::DmaOp` — "give the engine memory" — answered from the
//!   driver's DMA pool under the two-authority contract
//!   (`SYS_POOL_ALLOC` draws, `SYS_MAP` gives the CPU its window,
//!   `SYS_DMA_MAP` gives the device its translation):
//!   [`adapter::DmaSlab`].
//!
//! The slab is the honest shape for the pool's economics — Mimoza
//! frames never return to their pool (the KeyKOS space-bank rule;
//! refund comes only at task destroy), while the driver's data
//! buffers churn per request — so the slab draws its pages **once**
//! at bring-up and recycles slots in its own books. The kernel sees a
//! bounded, launch-time DMA surface (exactly the manifest's
//! `dma pages=` line) and per-request buffer traffic never crosses
//! the boundary again.
//!
//! Both adapters are single-threaded by the driver's nature (one
//! task, one device — the capability discipline *is* the lock), which
//! is why their mutable state is a written-once `UnsafeCell` rather
//! than a lock. The entry binary (`--features boot`,
//! `x86_64-unknown-none`) wires the kit's birthrights to both and
//! steps the crate's group state machine to Ready; [`dispatch`] is
//! the GIO-volume runtime over the crate's machines (CALL → staged
//! batches, the IRQ branch → drained completions, one FIFO answer
//! per wake).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod adapter;
pub mod dispatch;
