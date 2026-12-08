//! `VIRTIO_F_ACCESS_PLATFORM` (feature bit 33) negotiation over any
//! `virtio-drivers` transport.
//!
//! The queues' DMA addresses this driver hands the device are
//! **IOVAs** — the kernel's `DMA_ADDRESS` answer (`adapter.rs`), not
//! guest-physical addresses. A virtio device only routes its DMA
//! through the platform IOMMU when the driver accepts
//! `ACCESS_PLATFORM` (virtio 1.1 §6.1). `virtio-drivers` 0.13's net
//! device never asks for it (its `SUPPORTED_FEATURES` is private to
//! the crate), which breaks either way on QEMU q35 + `intel-iommu`:
//!
//! * the device does not offer the bit (`iommu_platform=off`, the
//!   default) — QEMU bypasses VT-d and reads the IOVAs as GPAs: the
//!   avail ring is someone else's memory, TX never pops, RX never
//!   lands (polygon 2026-12-06: `iova 0x4c000` vs `gpa 0x2c28c000`);
//! * the device offers it (`iommu_platform=on`) and the driver
//!   declines — QEMU's `virtio_validate_features` refuses
//!   `FEATURES_OK`, the status sticks at `ACKNOWLEDGE | DRIVER` and the
//!   TX bottom half bails before its first pop.
//!
//! [`PlatformTransport`] wraps the transport and ORs the bit into the
//! driver's feature word whenever the device offers it — the core's
//! own `begin_init` drives the wrapped `read_device_features` /
//! `write_driver_features` pair, so the negotiation stays the crate's.

use virtio_drivers::PhysAddr;
use virtio_drivers::transport::{DeviceStatus, DeviceType, InterruptStatus, Transport};
use zerocopy::{FromBytes, Immutable, IntoBytes};

/// `VIRTIO_F_ACCESS_PLATFORM` — the device's DMA goes through the
/// platform's translation (the IOMMU), not straight to guest memory.
pub const F_ACCESS_PLATFORM: u64 = 1 << 33;

/// A transport whose driver-feature word accepts `ACCESS_PLATFORM`
/// whenever the device offers it.
pub struct PlatformTransport<T: Transport> {
    inner: T,
    /// The device offered the bit (the last `read_device_features`).
    offered: bool,
}

impl<T: Transport> PlatformTransport<T> {
    pub fn new(inner: T) -> Self {
        Self { inner, offered: false }
    }

    /// The wrapped transport.
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T: Transport> Transport for PlatformTransport<T> {
    fn device_type(&self) -> DeviceType {
        self.inner.device_type()
    }

    fn read_device_features(&mut self) -> u64 {
        let features = self.inner.read_device_features();
        self.offered = features & F_ACCESS_PLATFORM != 0;
        features
    }

    fn write_driver_features(&mut self, driver_features: u64) {
        let features = if self.offered {
            driver_features | F_ACCESS_PLATFORM
        } else {
            driver_features
        };
        self.inner.write_driver_features(features)
    }

    fn max_queue_size(&mut self, queue: u16) -> u32 {
        self.inner.max_queue_size(queue)
    }

    fn notify(&mut self, queue: u16) {
        self.inner.notify(queue)
    }

    fn get_status(&self) -> DeviceStatus {
        self.inner.get_status()
    }

    fn set_status(&mut self, status: DeviceStatus) {
        self.inner.set_status(status)
    }

    fn set_guest_page_size(&mut self, guest_page_size: u32) {
        self.inner.set_guest_page_size(guest_page_size)
    }

    fn requires_legacy_layout(&self) -> bool {
        self.inner.requires_legacy_layout()
    }

    fn queue_set(
        &mut self,
        queue: u16,
        size: u32,
        descriptors: PhysAddr,
        driver_area: PhysAddr,
        device_area: PhysAddr,
    ) {
        self.inner
            .queue_set(queue, size, descriptors, driver_area, device_area)
    }

    fn queue_unset(&mut self, queue: u16) {
        self.inner.queue_unset(queue)
    }

    fn queue_used(&mut self, queue: u16) -> bool {
        self.inner.queue_used(queue)
    }

    fn ack_interrupt(&mut self) -> InterruptStatus {
        self.inner.ack_interrupt()
    }

    fn read_config_generation(&self) -> u32 {
        self.inner.read_config_generation()
    }

    fn read_config_space<V: FromBytes + IntoBytes>(
        &self,
        offset: usize,
    ) -> virtio_drivers::Result<V> {
        self.inner.read_config_space(offset)
    }

    fn write_config_space<V: IntoBytes + Immutable>(
        &mut self,
        offset: usize,
        value: V,
    ) -> virtio_drivers::Result<()> {
        self.inner.write_config_space(offset, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::rc::Rc;
    use core::cell::Cell;

    /// The feature words only — every other verb is unreachable here.
    struct Features {
        device: u64,
        driver: Rc<Cell<Option<u64>>>,
    }

    impl Transport for Features {
        fn device_type(&self) -> DeviceType {
            DeviceType::Network
        }
        fn read_device_features(&mut self) -> u64 {
            self.device
        }
        fn write_driver_features(&mut self, driver_features: u64) {
            self.driver.set(Some(driver_features));
        }
        fn max_queue_size(&mut self, _: u16) -> u32 {
            unreachable!()
        }
        fn notify(&mut self, _: u16) {
            unreachable!()
        }
        fn get_status(&self) -> DeviceStatus {
            DeviceStatus::empty()
        }
        fn set_status(&mut self, _: DeviceStatus) {}
        fn set_guest_page_size(&mut self, _: u32) {}
        fn requires_legacy_layout(&self) -> bool {
            false
        }
        fn queue_set(&mut self, _: u16, _: u32, _: PhysAddr, _: PhysAddr, _: PhysAddr) {
            unreachable!()
        }
        fn queue_unset(&mut self, _: u16) {}
        fn queue_used(&mut self, _: u16) -> bool {
            false
        }
        fn ack_interrupt(&mut self) -> InterruptStatus {
            InterruptStatus::empty()
        }
        fn read_config_generation(&self) -> u32 {
            0
        }
        fn read_config_space<V: FromBytes + IntoBytes>(
            &self,
            _: usize,
        ) -> virtio_drivers::Result<V> {
            unreachable!()
        }
        fn write_config_space<V: IntoBytes + Immutable>(
            &mut self,
            _: usize,
            _: V,
        ) -> virtio_drivers::Result<()> {
            unreachable!()
        }
    }

    /// The device-independent part of the net core's subset
    /// (INDIRECT_DESC | EVENT_IDX | VERSION_1) — the bits `begin_init`
    /// keeps (the net crate's own flag type is private; the common one
    /// carries these).
    const CORE: u64 = 1 << 28 | 1 << 29 | 1 << 32;

    fn negotiate(device: u64) -> u64 {
        let driver = Rc::new(Cell::new(None));
        let mut t = PlatformTransport::new(Features { device, driver: driver.clone() });
        let _ = t.begin_init(virtio_drivers::device::common::Feature::from_bits_truncate(CORE));
        driver.get().expect("begin_init writes the driver features")
    }

    #[test]
    fn offered_access_platform_is_accepted() {
        let got = negotiate(CORE | F_ACCESS_PLATFORM | 1 << 0);
        assert_eq!(got, CORE | F_ACCESS_PLATFORM);
    }

    #[test]
    fn unoffered_access_platform_is_not_claimed() {
        assert_eq!(negotiate(CORE), CORE);
    }
}
