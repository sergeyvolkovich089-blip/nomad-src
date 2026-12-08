//! libdrv — the driver runtime kit (docs/servers.md §6a).
//!
//! A Mimoza driver is an ordinary single-threaded server: the whole
//! difference from a disk or link server is *what it was born holding*
//! (the devabi birthright contract) and *what it serves* (a device's
//! registers). This crate is the boilerplate every driver would
//! otherwise copy:
//!
//! * [`kit`] — birthright discovery: the capability table is
//!   enumerated once (`SYS_CAP_ENUM`) and the authorities picked by
//!   kind and brand — the own proc cap, the service endpoint
//!   (`DRIVER_EP_BRAND`), exactly one device cap, the manifest's IRQ
//!   lines, the pool, and (v2) the function's 4 KiB config-space
//!   window. Behind the [`kit::CapScan`] seam, host-testable.
//! * [`mmio`] — the register-file mapper: a frame cap becomes a
//!   volatile window in the driver's own address space (the kernel
//!   forces the device memory type — a register file can never be
//!   mapped cacheable).
//! * [`serve`] — the run loop: park on the service endpoint; a
//!   delivered CALL is a GIO-stream request (INFO/READ/WRITE/FLUSH,
//!   the frame in `caps[0]` the buffer), a delivered *notification*
//!   (`r1 = OPC_NOTIFY` under `DRIVER_IRQ_BRAND`) is a line firing —
//!   service the device, then `SYS_IRQ_ACK`. One wait, two branches,
//!   zero locks: the UDI region, transplanted.
//! * [`frame`] — the client buffer resolver (the disk server's frame
//!   seam, in library form).
//! * [`dma`] — the DMA session (UDI's prepare/buf_map/sync/unmap):
//!   constraint-checked mappings over `SYS_DMA_MAP` — an IOVA arena
//!   under the engine's addressable ceiling, the sync doorbell
//!   discipline over `SYS_DMA_SYNC` — for rings and descriptor
//!   queues.
//! * [`capi`] — the C veneer: a `repr(C)` ops table ([`capi::DrvOps`])
//!   plus `drv.h` / `netbsd_compat.h`, so a driver is a language
//!   choice, not a rewrite. The Rust [`char::CharDev`] and the C
//!   vtable meet at one dispatch.
//! * [`classsess`] — the class server's client sessions (DRIVER-MODEL
//!   §4): watch-ticket redeem at the keeper, per-client frames revoked
//!   on death/exec, forged death words told apart by the sink badge.
//! * [`plugin`] — the plugin host (docs/drivers.md §7a): dlopen-a-driver
//!   over libshared's `Shared*` API and the `drvplugabi` descriptor —
//!   the driver-as-shared-object shape (probe + entry doors), the
//!   eager binding and TLS.
//!
//! ## The GIO-stream convention
//!
//! A character device speaks GIO's opcodes with stream semantics
//! (GIO is a volume's protocol; a stream is not a volume, and the
//! reinterpretation is pinned here so every driver agrees):
//!
//! * `INFO` — `result0` = the receive ring's capacity in bytes,
//!   `result1` = 1 (the "block size" — a stream's unit is the byte).
//! * `READ` — drain up to `count` bytes into the frame; `result0` =
//!   how many (0 is legal: *nothing was pending*, not an error).
//! * `WRITE` — push up to `count` bytes from the frame; `result0` =
//!   how many (the transmitter's bound; the caller retries the tail).
//! * `FLUSH` — drain the transmitter (`result0` = 0).
//!
//! ## What this crate deliberately does not do
//!
//! DMA pools, MSI-X vectors, worker tasks: a driver that needs them
//! holds the caps (the birthright) and drives the funnel itself — the
//! kit is the floor, not the ceiling. (The [`dma`] session rides the
//! funnels over caps the driver already holds; it draws no authority
//! of its own.)

#![no_std]

extern crate alloc;

pub mod classsess;
pub mod capi;
pub mod chardev;
pub mod dma;
pub mod frame;
pub mod inputsrc;
pub mod kit;
pub mod mmio;
pub mod plugin;
pub mod serve;
