//! PCI resource discovery shared by early init and the device manager.
//! Firmware assigns BAR addresses. This pass runs before drivers start.
use nomad::boot::{
    RES_CACHE_UC, RES_CACHE_WC, RES_IOPORT, RES_IRQ, RES_MMIO, RES_R, RES_W, ResDesc,
};
use pci::{BarSpace, ConfigWindow, FunctionInfo};

/// Roles selected by PCI identity. The stand provides one driver per role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootRole {
    Serial,
    Net,
}

pub fn boot_role(info: &FunctionInfo) -> Option<BootRole> {
    if !info.is_endpoint() {
        return None;
    }
    match (info.vendor, info.device_id, info.class_code >> 8) {
        (_, _, 0x0700) => Some(BootRole::Serial),
        (0x1af4, _, 0x0200) => Some(BootRole::Net),
        _ => None,
    }
}

pub struct EcamMapping {
    pub base: usize,
    pub bus_lo: u8,
    pub bus_hi: u8,
}

impl EcamMapping {
    fn address(&self, bus: u8, device: u8, function: u8, offset: u16) -> Option<usize> {
        if bus < self.bus_lo || bus > self.bus_hi || device >= 32 || function >= 8
            || !pci::access::in_config_space(offset)
        {
            return None;
        }
        Some(
            self.base
                + (((bus - self.bus_lo) as usize) << 20)
                + ((device as usize) << 15)
                + ((function as usize) << 12)
                + offset as usize,
        )
    }
}

impl ConfigWindow for EcamMapping {
    fn read32(&self, bus: u8, device: u8, function: u8, offset: u16) -> u32 {
        self.address(bus, device, function, offset)
            .map(|address| unsafe { core::ptr::read_volatile(address as *const u32) })
            .unwrap_or(u32::MAX)
    }
    fn write32(&mut self, bus: u8, device: u8, function: u8, offset: u16, value: u32) {
        if let Some(address) = self.address(bus, device, function, offset) {
            unsafe { core::ptr::write_volatile(address as *mut u32, value) }
        }
    }
}

/// The largest BAR the pass publishes: 256 GiB. Resizable-BAR GPUs
/// (24–32 GiB of VRAM behind `BAR0` with ReBAR, PCIe extended cap
/// `0x0015`) and their successors fit; anything larger is a decode
/// error rather than a window.
pub const MAX_BAR_SIZE: u64 = 1 << 38;

/// Publish each assigned endpoint BAR and the firmware's INTx line.
/// The callback registers the resource and retains its capability.
pub fn probe<W: ConfigWindow, E>(
    window: &mut W,
    bus_lo: u8,
    bus_hi: u8,
    mut found: impl FnMut(FunctionInfo) -> Result<(), E>,
    mut publish: impl FnMut(ResDesc) -> Result<(), E>,
) -> Result<(), E> {
    // Keep the topology pass separate from writes, using a fixed bitmap of functions.
    // A bus has 256 functions. Each bus is fully read before its BAR pass.
    for bus in bus_lo..=bus_hi {
        let mut endpoints = [false; 256];
        pci::visit_functions(window, bus, bus, |info| {
            if info.is_endpoint() {
                endpoints[info.device as usize * 8 + info.function as usize] = true;
            }
            found(info)
        })?;
        for (index, present) in endpoints.iter().enumerate() {
            if !present {
                continue;
            }
            let device = (index / 8) as u8;
            let function = (index % 8) as u8;
            let devid = ((bus as u64) << 20) | ((device as u64) << 15) | ((function as u64) << 12);
            let command = window.read32(bus, device, function, 4) & 0xffff;
            // Disable I/O, memory decoding and bus mastering during size probes.
            window.write32(bus, device, function, 4, command & !7);
            let bars = pci::bar::bars(window, bus, device, function);
            window.write32(bus, device, function, 4, command);
            for bar in bars.iter().flatten() {
                if !bar.live() || !bar.size.is_power_of_two() || bar.size > MAX_BAR_SIZE {
                    continue;
                }
                let (kind, base, len, flags) = match bar.space {
                    BarSpace::Memory => {
                        let Some(end) = bar
                            .base
                            .checked_add(bar.size)
                            .and_then(|end| end.checked_add(4095))
                        else {
                            continue;
                        };
                        let base = bar.base & !4095;
                        (
                            RES_MMIO,
                            base,
                            (end & !4095) - base,
                            RES_R
                                | RES_W
                                | if bar.prefetchable {
                                    RES_CACHE_WC
                                } else {
                                    RES_CACHE_UC
                                },
                        )
                    }
                    BarSpace::Io if bar.base < 65536 && bar.size <= 65536 - bar.base => {
                        (RES_IOPORT, bar.base, bar.size, RES_R | RES_W)
                    }
                    _ => continue,
                };
                publish(ResDesc {
                    kind,
                    phys: base,
                    len,
                    flags,
                    devid,
                    badge: 0,
                })?;
            }
            let irq = window.read32(bus, device, function, 0x3c);
            let line = irq & 255;
            let pin = (irq >> 8) & 255;
            if (1..=4).contains(&pin) && (1..255).contains(&line) {
                publish(ResDesc {
                    kind: RES_IRQ,
                    phys: line as u64,
                    len: 1,
                    flags: 0,
                    devid,
                    badge: 0,
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "manager"))]
mod tests {
    extern crate std;
    use super::*;
    use pci::EcamImage;
    use std::vec::Vec;

    #[test]
    fn publishes_assigned_endpoint_resources_and_restores_config() {
        let mut image = EcamImage::new();
        image.add_function(0, 1, 0, 0x1234, 0x5678, 0x060400);
        image.set_bridge(0, 1, 1, 1);
        image.set_bar(0, 1, 0, 0, 0xd000_0000, 0, 4096);
        image.add_function(1, 4, 0, 0x1415, 0xc158, 0x070002);
        image.set_bar(1, 4, 0, 0, 0xc050, 1, 16);
        image.set_bar(1, 4, 0, 1, 0xf000_1000, 0, 4096);
        image.write32(1, 4, 0, 4, 7);
        image.write32(1, 4, 0, 0x3c, 11 | (1 << 8));
        let mut found = Vec::new();
        probe(&mut image, 0, 1, |_| Ok::<_, ()>(()), |descriptor| {
            found.push(descriptor);
            Ok::<_, ()>(())
        }).unwrap();
        assert_eq!(found.len(), 3);
        assert!(found.iter().all(|d| d.devid == (1 << 20 | 4 << 15)));
        assert!(found.iter().any(|d| d.kind == RES_IOPORT && d.phys == 0xc050 && d.len == 16));
        assert!(found.iter().any(|d| d.kind == RES_MMIO && d.phys == 0xf000_1000 && d.len == 4096));
        assert!(found.iter().any(|d| d.kind == RES_IRQ && d.phys == 11));
        assert_eq!(image.read32(1, 4, 0, 4) & 0xffff, 7);
        assert_eq!(image.read32(1, 4, 0, 0x10), 0xc051);
        assert_eq!(image.read32(1, 4, 0, 0x14), 0xf000_1000);
    }

    #[test]
    fn selects_roles_by_identity_across_bus_and_slot_changes() {
        let mut image = EcamImage::new();
        image.add_function(2, 7, 0, 0x1415, 0xc158, 0x070002);
        image.add_function(2, 9, 0, 0x1af4, 0x1041, 0x020000);
        image.add_function(2, 10, 0, 0x8086, 0x100e, 0x020000);
        let mut roles = Vec::new();
        pci::visit_functions(&image, 2, 2, |info| {
            if let Some(role) = boot_role(&info) {
                roles.push((role, info.ecam_id()));
            }
            Ok::<_, ()>(())
        }).unwrap();
        assert_eq!(roles, [(BootRole::Serial, (2 << 8) | (7 << 3)), (BootRole::Net, (2 << 8) | (9 << 3))]);
    }
}
