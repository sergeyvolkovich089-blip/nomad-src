//! IOServer.Disk — the block-I/O server, the deliberate **monolithic
//! exception** to Mimoza's driver model.
//!
//! Every other driver splits into a control-plane server and a client-side
//! data plane (the UDI-derived design); the disk server does not, for two
//! reasons the design settled on: NVMe/AHCI command lists are *arbitrary*
//! DMA (a client-controlled data plane would hand the client a scatter
//! engine), and disk latency amortizes the IPC round trip that the split
//! would save. So the server holds the device, its IRQ and its DMA
//! authority itself. The caller's frame rides in the request, so writes
//! can read from that frame through DMA and successful reads can publish
//! the completed data there.
//!
//! The layers:
//!
//! * [`device`] — the [`BlockDevice`](device::BlockDevice) seam and the
//!   backends (the RAM-disk mock now; the virtio-blk backend behind the
//!   `virtio-drivers` Hal next). The syscall-facing glue (capability
//!   resolution, `SYS_DMA_MAP`, the IRQ loop, the endpoint WAIT) lives in
//!   the entry shim, above this library — the same split the kernel
//!   itself uses (library + composition binary).
//! * [`server`] — the request dispatcher: protocol validation, frame
//!   coverage, and full-transfer success replies. Pure logic, host-tested;
//!   the protocol lives in the zero-dep [`gio`] crate both sides share.
//! * [`cache`] — the block cache: a write-back LRU block cache (ЗД-1:
//!   writes land dirty, `FLUSH` sweeps them down in ascending LBA order
//!   before the device's flush, `WRITE_FUA` bypasses the dirty tier) as
//!   a [`BlockDevice`](device::BlockDevice) decorator, invisible to the
//!   dispatcher and every backend — the composition root wraps the
//!   device once (`Volume::new(BlockCache::new(blk, CAPACITY))`).
//! * [`readahead`] — the adaptive readahead policy the cache's read
//!   path drives (the port's VFS optimization): sequential misses
//!   fetch a doubling window of blocks past the run in the same
//!   coalesced device read; random misses cool it. Pure policy,
//!   host-tested; the clamps live in the cache.

#![no_std]

extern crate alloc;

pub mod cache;
pub mod device;
pub mod frame;
pub mod media;
pub mod platform;
pub mod readahead;
pub mod server;
pub mod shim;
pub mod virtio;
