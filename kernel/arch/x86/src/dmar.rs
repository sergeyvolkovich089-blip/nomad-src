//! What the ACPI DMAR table says about the platform: which VT-d unit
//! serves which device and IO-APIC, and which memory the firmware
//! reserves for its devices.
//!
//! Devices are named by paths from a root bus through bridges; the bus
//! numbers behind a bridge are the firmware's and are read from its
//! configuration space ([`BridgeBuses`]). A wrong entry costs its own
//! device, not the boot: it is logged and skipped.

use alloc::vec::Vec;

use intel_iommu::dmar::{DeviceScope, DmarTable, RemapStruct, ScopeType};
use system_types::traits::iommu::{DeviceId, DmaFlags};

use crate::debug;
use crate::iommu_tables::FirmwareRegion;

/// `(bus, device, function)` of segment 0 → the secondary and the
/// subordinate bus of the PCI bridge there; `None` — no bridge.
pub type BridgeBuses<'a> = &'a dyn Fn(u8, u8, u8) -> Option<(u8, u8)>;

/// Reads a bridge's bus numbers through the configuration ports.
///
/// # Safety
/// Boot only, one CPU: see [`crate::ioport::pci_config_read32`].
pub unsafe fn bridge_buses(bus: u8, device: u8, function: u8) -> Option<(u8, u8)> {
    // SAFETY: the caller's contract.
    let read = |offset| unsafe { crate::ioport::pci_config_read32(bus, device, function, offset) };
    if read(0x00) as u16 == 0xFFFF || (read(0x0C) >> 16) & 0x7F != 1 {
        return None;
    }
    let buses = read(0x18);
    let (secondary, subordinate) = ((buses >> 8) as u8, (buses >> 16) as u8);
    (secondary > bus && secondary <= subordinate).then_some((secondary, subordinate))
}

/// Requester IDs a device scope names: the function its path ends at
/// and, for a bridge scope, every bus below it.
fn requesters(scope: &DeviceScope<'_>, bridge: BridgeBuses<'_>) -> Option<(u16, Option<(u16, u16)>)> {
    if scope.path.len() % 2 != 0 {
        return None;
    }
    let mut bus = scope.bus;
    let mut path = scope.path_pairs().peekable();
    while let Some((device, function)) = path.next() {
        if device >= 32 || function >= 8 {
            return None;
        }
        if path.peek().is_some() {
            bus = bridge(bus, device, function)?.0;
            continue;
        }
        let below = match scope.ty {
            ScopeType::PciSubhierarchy => bridge(bus, device, function),
            _ => None,
        };
        let id = u16::from(bus) << 8 | u16::from(device) << 3 | u16::from(function);
        return Some((id, below.map(|(first, last)| (u16::from(first) << 8, u16::from(last) << 8 | 0xFF))));
    }
    None
}

/// Which unit (by its place in the table) serves whom.
pub(crate) struct Topology {
    /// `(segment, first, last, unit)`: requesters a unit names.
    named: Vec<(u16, u16, u16, usize)>,
    /// `(segment, unit)`: the unit of everyone else (`INCLUDE_PCI_ALL`).
    rest: Vec<(u16, usize)>,
    /// `(ID, unit, requester ID)` of the IO-APICs.
    ioapics: Vec<(u8, usize, u16)>,
}

impl Topology {
    pub fn read(dmar: &DmarTable<'_>, bridge: BridgeBuses<'_>) -> Self {
        let mut found = Self { named: Vec::new(), rest: Vec::new(), ioapics: Vec::new() };
        for (unit, drhd) in dmar.drhd_units().enumerate() {
            let segment = drhd.segment();
            if drhd.include_pci_all() {
                found.rest.push((segment, unit));
            }
            for scope in drhd.scopes() {
                let ids = requesters(&scope, bridge);
                match (scope.ty, ids) {
                    (ScopeType::PciEndpoint | ScopeType::PciSubhierarchy, Some((id, below))) => {
                        found.named.push((segment, id, id, unit));
                        found.named.extend(below.map(|(first, last)| (segment, first, last, unit)));
                    }
                    (ScopeType::Ioapic, Some((id, _))) => found.ioapics.push((scope.enumeration_id, unit, id)),
                    (ScopeType::PciEndpoint | ScopeType::PciSubhierarchy | ScopeType::Ioapic, None) => {
                        debug::log(&alloc::format!("vtd[{unit}]: scope {scope:?} leads nowhere, skipped\n"));
                    }
                    // Not PCI devices the kernel gives to drivers.
                    _ => {}
                }
            }
        }
        found
    }

    /// The unit that sees the device's requests.
    pub fn unit_of(&self, dev: DeviceId) -> Option<usize> {
        let (segment, id) = ((dev.as_u32() >> 16) as u16, dev.as_u32() as u16);
        self.named
            .iter()
            .find(|&&(s, first, last, _)| s == segment && (first..=last).contains(&id))
            .map(|&(.., unit)| unit)
            .or_else(|| self.rest.iter().find(|&&(s, _)| s == segment).map(|&(_, unit)| unit))
    }

    /// The unit behind which the IO-APIC stands and the requester ID of
    /// its messages. One the firmware forgot to list is behind the unit
    /// for the rest of segment 0, its requester ID unknown.
    pub fn ioapic(&self, id: u8) -> Option<(usize, Option<u16>)> {
        self.ioapics
            .iter()
            .find(|a| a.0 == id)
            .map(|&(_, unit, source)| (unit, Some(source)))
            .or_else(|| self.rest.iter().find(|r| r.0 == 0).map(|&(_, unit)| (unit, None)))
    }

    /// Requester ID ranges named by `unit`, for the boot log.
    pub fn named_by(&self, unit: usize) -> usize {
        self.named.iter().filter(|n| n.3 == unit).count()
    }
}

/// The reserved memory regions (RMRR), one per device or bus range.
/// `ours(base, len)` — does the kernel give this memory out: such a
/// region would let the device into someone else's frames.
pub(crate) fn reserved_regions(
    dmar: &DmarTable<'_>,
    bridge: BridgeBuses<'_>,
    ours: &dyn Fn(u64, u64) -> bool,
) -> Vec<FirmwareRegion> {
    let mut out = Vec::new();
    for entry in dmar.structs() {
        let RemapStruct::Rmrr(region) = entry else { continue };
        // Whole pages: the unit cannot give less.
        let base = region.base() & !0xFFF;
        let end = region.limit().checked_add(0x1000).map(|end| end & !0xFFF);
        let Some(len) = end.and_then(|end| end.checked_sub(base)).filter(|&len| {
            region.base() <= region.limit() && region.limit() >> 52 == 0 && !ours(base, len)
        }) else {
            debug::log(&alloc::format!(
                "vtd: reserved region {:#x}..{:#x} is not one, skipped\n",
                region.base(),
                region.limit()
            ));
            continue;
        };
        for scope in region.scopes() {
            let Some((id, below)) = requesters(&scope, bridge) else {
                debug::log(&alloc::format!("vtd: region {base:#x}: scope {scope:?} leads nowhere, skipped\n"));
                continue;
            };
            let ranges = core::iter::once((id, id)).chain(below);
            out.extend(ranges.map(|(first, last)| FirmwareRegion {
                segment: Some(region.segment()),
                first,
                last,
                base,
                len,
                rights: DmaFlags::READ | DmaFlags::WRITE,
            }));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    /// `(type, enumeration ID, bus, path)`.
    pub type Scope<'a> = (u8, u8, u8, &'a [u8]);

    fn scopes(list: &[Scope<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(ty, id, bus, path) in list {
            out.extend([ty, 6 + path.len() as u8, 0, 0, id, bus]);
            out.extend(path);
        }
        out
    }

    fn structure(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(ty.to_le_bytes());
        out.extend((4 + body.len() as u16).to_le_bytes());
        out.extend(body);
        out
    }

    pub fn drhd(all: bool, base: u64, list: &[Scope<'_>]) -> Vec<u8> {
        let mut body = vec![u8::from(all), 0, 0, 0];
        body.extend(base.to_le_bytes());
        body.extend(scopes(list));
        structure(0, &body)
    }

    pub fn rmrr(base: u64, limit: u64, list: &[Scope<'_>]) -> Vec<u8> {
        let mut body = vec![0u8; 4];
        body.extend(base.to_le_bytes());
        body.extend(limit.to_le_bytes());
        body.extend(scopes(list));
        structure(1, &body)
    }

    /// A whole DMAR with a valid checksum.
    pub fn dmar(structures: &[Vec<u8>]) -> Vec<u8> {
        let mut table = vec![0u8; 48];
        table[..4].copy_from_slice(b"DMAR");
        table[8] = 1;
        table[36] = 38;
        table[37] = 1;
        for s in structures {
            table.extend(s);
        }
        let len = table.len() as u32;
        table[4..8].copy_from_slice(&len.to_le_bytes());
        let sum = table.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        table[9] = 0u8.wrapping_sub(sum);
        table
    }

    /// 00:01.0 leads to buses 1..=3, 01:00.0 to bus 2.
    pub fn buses(bus: u8, device: u8, function: u8) -> Option<(u8, u8)> {
        match (bus, device, function) {
            (0, 1, 0) => Some((1, 3)),
            (1, 0, 0) => Some((2, 2)),
            _ => None,
        }
    }

    fn id(bus: u32, device: u32, function: u32) -> DeviceId {
        DeviceId::new(bus << 8 | device << 3 | function)
    }

    #[test]
    fn a_device_belongs_to_the_unit_that_names_it() {
        // A desktop board: graphics, a slot behind a bridge, the rest.
        let table = dmar(&[
            drhd(false, 0xFED9_0000, &[(1, 0, 0, &[2, 0])]),
            drhd(false, 0xFED8_4000, &[(2, 0, 0, &[1, 0])]),
            drhd(true, 0xFED9_1000, &[(3, 2, 0xF0, &[31, 0]), (4, 0, 0, &[31, 0])]),
        ]);
        let t = Topology::read(&DmarTable::new(&table).unwrap(), &buses);
        assert_eq!(t.unit_of(id(0, 2, 0)), Some(0));
        assert_eq!(t.unit_of(id(0, 2, 1)), Some(2), "another function is not named");
        assert_eq!(t.unit_of(id(0, 1, 0)), Some(1), "the bridge itself is in its scope");
        assert_eq!(t.unit_of(id(1, 0, 0)), Some(1));
        assert_eq!(t.unit_of(id(3, 31, 7)), Some(1));
        assert_eq!(t.unit_of(id(4, 0, 0)), Some(2));
        assert_eq!(t.unit_of(id(0, 20, 0)), Some(2));
        assert_eq!(t.unit_of(DeviceId::new(1 << 16 | 2 << 3)), None, "another segment has no unit");
        assert_eq!(t.ioapic(2), Some((2, Some(0xF0F8))));
        assert_eq!(t.ioapic(9), Some((2, None)), "forgotten by the firmware");
        assert_eq!((t.named_by(0), t.named_by(1), t.named_by(2)), (1, 2, 0));
    }

    #[test]
    fn a_path_goes_through_bridges() {
        let table = dmar(&[
            drhd(false, 0x1000, &[(1, 0, 0, &[1, 0, 0, 0, 4, 1])]),
            drhd(false, 0x2000, &[
                (1, 0, 0, &[9, 0, 4, 0]), // no bridge at 00:09.0
                (1, 0, 0, &[32, 0]),
                (1, 0, 0, &[1]),
                (1, 0, 0, &[]),
                (2, 0, 0, &[9, 0]), // a bridge scope without a bridge: the function alone
            ]),
        ]);
        let t = Topology::read(&DmarTable::new(&table).unwrap(), &buses);
        assert_eq!(t.unit_of(id(2, 4, 1)), Some(0));
        assert_eq!(t.unit_of(id(0, 9, 0)), Some(1));
        assert_eq!(t.named_by(1), 1, "the broken scopes name nobody");
        assert_eq!(t.unit_of(id(0, 5, 0)), None, "no unit for the rest");
        assert_eq!(t.ioapic(2), None);
    }

    #[test]
    fn reserved_regions_are_whole_pages_of_their_devices() {
        let table = dmar(&[
            rmrr(0x7B00_0000, 0x7F7F_FFFF, &[(1, 0, 0, &[2, 0])]),
            rmrr(0x7A10_0800, 0x7A10_1FFF, &[(1, 0, 0, &[20, 0]), (2, 0, 0, &[1, 0]), (1, 0, 0, &[9, 0, 0, 0])]),
            rmrr(0x5000, 0x4FFF, &[(1, 0, 0, &[20, 0])]),
            rmrr(0x6000, u64::MAX, &[(1, 0, 0, &[20, 0])]),
            rmrr(0x10_0000, 0x10_0FFF, &[(1, 0, 0, &[20, 0])]),
        ]);
        let got = reserved_regions(&DmarTable::new(&table).unwrap(), &buses, &|base, _| base == 0x10_0000);
        let brief: Vec<_> = got.iter().map(|r| (r.segment, r.first, r.last, r.base, r.len)).collect();
        assert_eq!(
            brief,
            [
                (Some(0), 0x10, 0x10, 0x7B00_0000, 0x480_0000),
                (Some(0), 0xA0, 0xA0, 0x7A10_0000, 0x2000),
                (Some(0), 0x08, 0x08, 0x7A10_0000, 0x2000),
                (Some(0), 0x100, 0x3FF, 0x7A10_0000, 0x2000),
            ],
            "the inverted, the endless and the kernel's own ones are skipped"
        );
        assert!(got.iter().all(|r| r.rights == DmaFlags::READ | DmaFlags::WRITE));
    }
}
