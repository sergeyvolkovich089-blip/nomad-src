//! The bus/device/function vocabulary — the triple every PCI speaker
//! in the userspace spells, in one place.
//!
//! The virtio transport's own `PciRoot` / `ConfigurationAccess` /
//! `DeviceFunction` come from the crates.io `virtio-drivers` crate
//! (`virtio_drivers::transport::pci::bus`) — the drivers import them
//! from there, not from this crate. This module is only the shared
//! triple itself: the decode the ECAM id packs
//! (`(bus << 8) | (device << 3) | function`, the GRANT_DEVICE word),
//! the well-formedness rule, and nothing else.

/// A PCI function's coordinates: bus, device, function — the triple
/// the ECAM layout and the kernel's device grants are addressed by.
///
/// Mirrors the virtio transport's own `DeviceFunction` shape (same
/// fields, same [`valid`](DeviceFunction::valid) rule), so a driver
/// can build one from either vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFunction {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl DeviceFunction {
    /// The triple, well-formed: PCI device numbers are `0..32` and
    /// function numbers `0..8` — anything else is not a function the
    /// bus could name (a decode of a word that was never an ECAM id).
    pub const fn valid(&self) -> bool {
        self.device < 32 && self.function < 8
    }

    /// The ECAM id — `(bus << 8) | (device << 3) | function`, the
    /// same word `devabi::ecam_id` packs (the kernel's GRANT_DEVICE,
    /// the DEV_ENUM record key, the DEV_CLAIM argument).
    pub const fn ecam_id(&self) -> u64 {
        ((self.bus as u64) << 8) | ((self.device as u64) << 3) | self.function as u64
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn a_bdf_is_valid_within_the_architectural_bounds() {
        assert!(DeviceFunction { bus: 0, device: 31, function: 7 }.valid());
        assert!(!DeviceFunction { bus: 0, device: 32, function: 0 }.valid());
        assert!(!DeviceFunction { bus: 0, device: 0, function: 8 }.valid());
    }

    #[test]
    fn the_ecam_id_is_the_grant_device_word() {
        let bdf = DeviceFunction { bus: 1, device: 2, function: 3 };
        assert_eq!(bdf.ecam_id(), (1 << 8) | (2 << 3) | 3);
    }
}
