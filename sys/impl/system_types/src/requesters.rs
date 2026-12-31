//! Under which requester IDs a device's requests reach the IOMMU.
//!
//! On PCI Express a request carries the ID of the function that sent it.
//! A conventional PCI bus has no such thing: a bridge to it signs for
//! everything behind it. A PCIe-to-PCI bridge puts its secondary bus and
//! 00.0 there (PCI Express to PCI/PCI-X Bridge Specification, 2.3), a
//! PCI-to-PCI bridge its own ID. A PCI-X bus may pass the ID of the
//! function on, so the function's own ID counts too.
//!
//! Devices that share an ID are one device for the IOMMU: only one of them
//! can have a domain and interrupts ([`Requesters::shares_with`]).
//!
//! Which bridges a device is behind is read from configuration space, and
//! read anew for every new claim: with hotplug it changes.

use crate::traits::iommu::DeviceId;

/// The requester IDs of one device. All are in its segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requesters {
    device: DeviceId,
    ids: [u16; Requesters::MOST],
    len: u8,
    sender: Sender,
}

/// Who signs the device's interrupt messages at the IOMMU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender {
    /// Exactly this requester.
    Id(u16),
    /// Anyone on these buses. They are below one PCIe-to-PCI bridge, so
    /// whoever is on them shares an ID with the device.
    Buses(u8, u8),
}

/// The bridges above a device cannot be told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownPath;

impl Requesters {
    /// IDs a set can hold: the function's own, and one for each
    /// conventional bridge above it.
    pub const MOST: usize = 8;

    /// A device that signs for itself.
    pub const fn alone(device: DeviceId) -> Self {
        let id = device.as_u32() as u16;
        let mut ids = [0; Self::MOST];
        ids[0] = id;
        Self { device, ids, len: 1, sender: Sender::Id(id) }
    }

    /// The device itself.
    pub const fn device(&self) -> DeviceId {
        self.device
    }

    /// The device's own ID, then the others.
    pub fn ids(&self) -> &[u16] {
        &self.ids[..usize::from(self.len)]
    }

    /// The same as devices of the segment.
    pub fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        let segment = self.device.as_u32() & !0xFFFF;
        self.ids().iter().map(move |&id| DeviceId::new(segment | u32::from(id)))
    }

    pub const fn sender(&self) -> Sender {
        self.sender
    }

    /// One more ID the requests may carry: a bridge's, or one the firmware
    /// names.
    pub fn also(&mut self, id: u16) -> Result<(), UnknownPath> {
        if !self.ids().contains(&id) {
            *self.ids.get_mut(usize::from(self.len)).ok_or(UnknownPath)? = id;
            self.len += 1;
        }
        Ok(())
    }

    /// The IOMMU cannot tell the two devices apart.
    pub fn shares_with(&self, other: &Self) -> bool {
        self.device.as_u32() >> 16 == other.device.as_u32() >> 16
            && self.ids().iter().any(|id| other.ids().contains(id))
    }
}

/// Reads a dword of configuration space: `(bus, device << 3 | function,
/// offset)`. Nobody there — all ones.
pub type ReadConfig<'a> = &'a dyn Fn(u8, u8, u16) -> u32;

/// What a bridge does to the requests that pass it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A port of PCI Express: nothing.
    Port,
    /// PCIe above, conventional below: `(secondary bus, 00.0)`.
    ToConventional,
    /// Conventional above: its own ID.
    Conventional,
}

struct Bridge {
    id: u16,
    kind: Kind,
    secondary: u8,
    subordinate: u8,
}

/// A bridge at this place of a bus, if there is one that is set up.
fn bridge(read: ReadConfig<'_>, bus: u8, slot: u8, above: Option<Kind>) -> Option<Bridge> {
    const CAPABILITIES: u32 = 1 << 20;
    const PCI_EXPRESS: u32 = 0x10;
    if read(bus, slot, 0x0C) >> 16 & 0x7F != 1 {
        return None;
    }
    let buses = read(bus, slot, 0x18);
    let (secondary, subordinate) = ((buses >> 8) as u8, (buses >> 16) as u8);
    if secondary <= bus || subordinate < secondary {
        return None;
    }
    let mut express = None;
    if read(bus, slot, 0x04) & CAPABILITIES != 0 {
        let mut at = read(bus, slot, 0x34) as u16 & 0xFC;
        // As many as fit: a list that is a ring ends too.
        for _ in 0..48 {
            if at < 0x40 {
                break;
            }
            let head = read(bus, slot, at);
            if head & 0xFF == PCI_EXPRESS {
                express = Some(head >> 20 & 0xF);
                break;
            }
            at = (head >> 8) as u16 & 0xFC;
        }
    }
    let kind = match express {
        Some(7) => Kind::ToConventional,
        // A reverse bridge: conventional above, PCIe below.
        Some(8) => Kind::Conventional,
        Some(_) => Kind::Port,
        // Some PCIe-to-PCI bridges have no such capability. What is above
        // them gives them away.
        None if above == Some(Kind::Port) => Kind::ToConventional,
        None => Kind::Conventional,
    };
    Some(Bridge { id: u16::from(bus) << 8 | u16::from(slot), kind, secondary, subordinate })
}

/// The bridge on `bus` that leads to `target`.
fn towards(read: ReadConfig<'_>, bus: u8, target: u8, above: Option<Kind>) -> Option<Bridge> {
    for device in 0..32u8 {
        let first = device << 3;
        if read(bus, first, 0x00) as u16 == 0xFFFF {
            continue;
        }
        let functions = if read(bus, first, 0x0C) >> 23 & 1 != 0 { 8 } else { 1 };
        for slot in first..=first + (functions - 1) {
            if let Some(b) = bridge(read, bus, slot, above)
                && (b.secondary..=b.subordinate).contains(&target)
            {
                return Some(b);
            }
        }
    }
    None
}

/// The requester IDs of a device: its own and those of the bridges above
/// it. `first..=last` are the buses `read` covers.
pub fn of_device(read: ReadConfig<'_>, (first, last): (u8, u8), device: DeviceId) -> Result<Requesters, UnknownPath> {
    let mut found = Requesters::alone(device);
    let target = (device.as_u32() >> 8) as u8;
    if !(first..=last).contains(&target) {
        return Err(UnknownPath);
    }
    // From a root bus down. There may be several: what is not below one is
    // on the next, or below that.
    let mut root = first;
    let mut path = None;
    while root < target {
        path = towards(read, root, target, None);
        if path.is_some() {
            break;
        }
        root += 1;
    }
    while let Some(b) = path {
        let sender = match b.kind {
            Kind::Port => None,
            // On a PCI-X bus the function's own ID may pass, or that of a
            // bridge between.
            Kind::ToConventional => {
                found.also(u16::from(b.secondary) << 8)?;
                Some(Sender::Buses(b.secondary, target))
            }
            Kind::Conventional => {
                found.also(b.id)?;
                Some(Sender::Id(b.id))
            }
        };
        // The bridge nearest the root signs last.
        if found.sender == Sender::Id(device.as_u32() as u16) {
            found.sender = sender.unwrap_or(found.sender);
        }
        if b.secondary == target {
            return Ok(found);
        }
        path = Some(towards(read, b.secondary, target, Some(b.kind)).ok_or(UnknownPath)?);
    }
    // A root bus of its own.
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    const ROOT_PORT: u32 = 4;
    const DOWN: u32 = 6;
    const TO_PCI: u32 = 7;
    const REVERSE: u32 = 8;

    /// Configuration space of a board: functions by `(bus, slot)`.
    #[derive(Default)]
    struct Board(BTreeMap<(u8, u8), BTreeMap<u16, u32>>);

    impl Board {
        fn card(mut self, bus: u8, slot: u8) -> Self {
            self.0.insert((bus, slot), BTreeMap::from([(0, 0x1234_8086), (0x0C, 0)]));
            self
        }

        /// `express` — the port type, `None` — no such capability.
        fn bridge(mut self, bus: u8, slot: u8, (secondary, subordinate): (u8, u8), express: Option<u32>) -> Self {
            let mut regs = BTreeMap::from([(0, 0x5678_8086), (0x0C, 1 << 16)]);
            regs.insert(0x18, u32::from(bus) | u32::from(secondary) << 8 | u32::from(subordinate) << 16);
            // Behind another capability.
            regs.insert(0x04, 1 << 20);
            regs.insert(0x34, 0x40);
            regs.insert(0x40, 0x01 | express.map_or(0, |_| 0x50 << 8));
            regs.insert(0x50, express.map_or(0, |ty| 0x10 | 2 << 16 | ty << 20));
            self.0.insert((bus, slot), regs);
            self
        }

        fn several_functions(mut self, bus: u8, device: u8) -> Self {
            *self.0.get_mut(&(bus, device << 3)).unwrap().entry(0x0C).or_default() |= 1 << 23;
            self
        }

        fn find(&self, id: u16) -> Result<Requesters, UnknownPath> {
            let read = |bus, slot, offset| {
                self.0.get(&(bus, slot)).map_or(u32::MAX, |regs| regs.get(&offset).copied().unwrap_or(0))
            };
            of_device(&read, (0, 0xFF), DeviceId::new(u32::from(id)))
        }

        fn ids(&self, id: u16) -> (Vec<u16>, Sender) {
            let found = self.find(id).unwrap();
            (found.ids().to_vec(), found.sender())
        }
    }

    #[test]
    fn on_pci_express_everybody_signs_for_himself() {
        let b = Board::default()
            .card(0, 0x18)
            .bridge(0, 0xE0, (1, 1), Some(ROOT_PORT))
            .bridge(0, 0xE8, (2, 5), Some(ROOT_PORT))
            .bridge(2, 0, (3, 5), Some(5))
            .bridge(3, 0x08, (4, 4), Some(DOWN))
            .bridge(3, 0x10, (5, 5), Some(DOWN))
            .card(1, 0)
            .card(5, 0);
        for id in [0x0018, 0x0100, 0x0500] {
            assert_eq!(b.ids(id), (vec![id], Sender::Id(id)));
        }
        assert!(!b.find(0x0100).unwrap().shares_with(&b.find(0x0500).unwrap()));
    }

    #[test]
    fn a_bridge_signs_for_the_cards_behind_it() {
        // A PCIe-to-PCI bridge in a slot; a second bridge behind it.
        let b = Board::default()
            .bridge(0, 0xE0, (3, 6), Some(ROOT_PORT))
            .bridge(3, 0, (4, 6), Some(TO_PCI))
            .card(4, 0x10)
            .card(4, 0x18)
            .bridge(4, 0x20, (5, 6), None)
            .card(5, 0x08);
        assert_eq!(b.ids(0x0410), (vec![0x0410, 0x0400], Sender::Buses(4, 4)));
        assert_eq!(b.ids(0x0508), (vec![0x0508, 0x0400, 0x0420], Sender::Buses(4, 5)));
        let [one, two, deep] = [0x0410, 0x0418, 0x0508].map(|id| b.find(id).unwrap());
        assert!(one.shares_with(&two) && two.shares_with(&deep) && deep.shares_with(&one));
        // The bridge itself is a PCIe function.
        assert!(!b.find(0x0300).unwrap().shares_with(&one));
    }

    #[test]
    fn a_conventional_bridge_on_the_root_bus_signs_with_its_own_id() {
        // An old chipset's 00:1e.0, and a bridge behind it.
        let b = Board::default()
            .bridge(0, 0xF0, (5, 7), None)
            .card(5, 0x10)
            .bridge(5, 0x20, (6, 6), None)
            .card(6, 0);
        assert_eq!(b.ids(0x0510), (vec![0x0510, 0x00F0], Sender::Id(0x00F0)));
        assert_eq!(b.ids(0x0600), (vec![0x0600, 0x00F0, 0x0520], Sender::Id(0x00F0)));
        // PCIe again below a conventional bus, and PCI below that.
        let b = Board::default()
            .bridge(0, 0xF0, (5, 7), None)
            .bridge(5, 0x08, (6, 7), Some(REVERSE))
            .bridge(6, 0, (7, 7), Some(TO_PCI))
            .card(6, 0x08)
            .card(7, 0);
        assert_eq!(b.ids(0x0608), (vec![0x0608, 0x00F0, 0x0508], Sender::Id(0x00F0)));
        assert_eq!(b.ids(0x0700), (vec![0x0700, 0x00F0, 0x0508], Sender::Id(0x00F0)));
    }

    #[test]
    fn a_bridge_that_hides_what_it_is_is_told_by_its_place() {
        let b = Board::default()
            .bridge(0, 0xE1, (1, 2), Some(ROOT_PORT))
            .card(0, 0xE0)
            .several_functions(0, 0x1C)
            .bridge(1, 0, (2, 2), None)
            .card(2, 0x08);
        assert_eq!(b.ids(0x0208), (vec![0x0208, 0x0200], Sender::Buses(2, 2)));
    }

    #[test]
    fn a_second_root_bus_is_found() {
        let b = Board::default()
            .bridge(0, 0xE0, (1, 1), Some(ROOT_PORT))
            .card(0x40, 0x08)
            .bridge(0x40, 0x10, (0x41, 0x42), Some(TO_PCI))
            .card(0x41, 0x08);
        assert_eq!(b.ids(0x4008), (vec![0x4008], Sender::Id(0x4008)));
        assert_eq!(b.ids(0x4108), (vec![0x4108, 0x4100], Sender::Buses(0x41, 0x41)));
    }

    #[test]
    fn a_path_that_breaks_off_is_an_error() {
        // The port says that bus 3 is below it; nobody there leads to it.
        let b = Board::default().bridge(0, 0xE0, (1, 4), Some(ROOT_PORT)).card(1, 0).card(3, 0);
        assert_eq!(b.find(0x0300), Err(UnknownPath));
        // More bridges than a set holds.
        let mut b = Board::default();
        for bus in 0..9 {
            b = b.bridge(bus, 0x08, (bus + 1, 9), None);
        }
        assert_eq!(b.card(9, 0).find(0x0900), Err(UnknownPath));
        // A bus the window does not have.
        let read = |_, _, _| u32::MAX;
        assert_eq!(of_device(&read, (0, 0x3F), DeviceId::new(0x4000)), Err(UnknownPath));
    }

    #[test]
    fn an_id_the_firmware_names_joins_the_set() {
        let mut card = Requesters::alone(DeviceId::new(0x0208));
        card.also(0x0300).unwrap();
        card.also(0x0300).unwrap();
        assert_eq!(card.ids(), [0x0208, 0x0300]);
        assert!(card.shares_with(&Requesters::alone(DeviceId::new(0x0300))));
        assert!(!card.shares_with(&Requesters::alone(DeviceId::new(0x0301))));
        assert_eq!(card.sender(), Sender::Id(0x0208));
    }
}
