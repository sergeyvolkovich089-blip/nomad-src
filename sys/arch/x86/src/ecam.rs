//! PCI configuration space as the kernel reads it: to find out which
//! bridges sign for a device's requests. Everything else about the bus is
//! user space's.

use system_types::requesters::{self, Requesters, UnknownPath};
use system_types::traits::iommu::DeviceId;
use system_types::traits::vm::{MapError, PhysicalAddress};

/// The configuration window (ECAM) of segment 0, in the direct map.
pub struct Ecam {
    window: usize,
    /// The buses it covers.
    first: u8,
    last: u8,
}

impl Ecam {
    /// `base` — the configuration space of bus `first`.
    ///
    /// # Safety
    /// The firmware says (MCFG) that the window is there. Boot only, before
    /// the first address space of user space.
    pub unsafe fn new(base: u64, first: u8, last: u8) -> Result<Self, MapError> {
        let len = (usize::from(last.saturating_sub(first)) + 1) << 20;
        let base = PhysicalAddress::new(base as usize);
        crate::vm::direct::extend(base, len)?;
        // SAFETY: only forms the address; it is mapped now.
        let window = unsafe { crate::state::hhdm().ptr(base.as_usize()) } as usize;
        Ok(Self { window, first, last })
    }

    /// Under which IDs the device's requests reach the IOMMU, as the
    /// bridges are set up now.
    pub fn requesters(&self, device: DeviceId) -> Result<Requesters, UnknownPath> {
        let read = |bus: u8, slot: u8, offset: u16| {
            if !(self.first..=self.last).contains(&bus) {
                return u32::MAX;
            }
            let at = usize::from(bus - self.first) << 20 | usize::from(slot) << 12 | usize::from(offset & 0xFFC);
            // SAFETY: inside the window. Reading a function that is not
            // there gives all ones.
            unsafe { core::ptr::read_volatile((self.window + at) as *const u32) }
        };
        requesters::of_device(&read, (self.first, self.last), device)
    }
}
