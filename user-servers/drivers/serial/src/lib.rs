//! SRV.Serial — the MMIO 16550-compatible PCI UART, the first stream
//! speaker (docs/servers.md §6a). The house layering: the register
//! model and the device logic ([`uart`]) behind the [`uart::UartIo`]
//! seam — the mapped register file / the scripted UART — and the
//! GIO-stream surface ([`server`], [`shim`]) over the nomad server
//! loop; the entry binary only wires the birthright tranche to them.
//!
//! The register model is the 16550A's (NetBSD `com(4)`'s, the port's
//! reference): eight byte registers at `stride`-spaced offsets, the
//! divisor latch behind LCR's DLAB bit, the FIFO through FCR, the
//! line status in LSR. The quirks a real card adds (register strides,
//! extra bits) live in the adapter, never in the model.
//!
//! ## The port's layout (v1)
//!
//! libdrv — the old runtime this driver spoke (the Kit discovery,
//! the endpoint-park loop, the CharDev metalanguage) — rides the old
//! kernel's ABI and is mid-port in its own batch, so this crate is
//! self-contained for the nomad round: the metalanguage seam
//! ([`chardev`]), the register-file window ([`mmio`]), the frame
//! plumbing ([`frame`]) and the serve loop ([`shim`]) are vendored
//! here from libdrv's pure halves, unchanged in shape. The shared
//! home returns when libdrv's round lands (PORT.md's layout note).
//!
//! ## The sidecar this driver ships with
//!
//! ```text
//! name = pci-serial-16550
//! exec = /drv/serial.elf
//! rank = 100
//! match = pci 1415:c158      # Oxford OXPCIe952, the house MMIO card
//! match = pci class=070002   # any 16550-compatible serial controller
//! irq = 4
//! ```
//!
//! (the GSI line is the loader's to bake — the manifest's `irq` is
//! the machine's routing, not the ISA COM1 habit).

#![no_std]

extern crate alloc;

pub mod chardev;
pub mod frame;
pub mod mmio;
pub mod plugin;
pub mod server;
pub mod shim;
pub mod uart;
