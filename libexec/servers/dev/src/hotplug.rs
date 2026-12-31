//! The PCI half of a device's arrival: the walk that notices it and the
//! placing of its registers. Firmware assigns BARs at boot only; a card
//! plugged in later comes up with none, inside a window its port was
//! given in advance.

use crate::pci::{bar, BarSpace, ConfigWindow, FunctionInfo};
use pci::cap;
use crate::registry::BarSpan;
use alloc::vec::Vec;

const PAGE: u64 = 4096;
const COMMAND: u16 = 0x04;
/// I/O and memory decode, bus mastering.
const COMMAND_LIVE: u32 = 7;
/// The largest BAR span worth caching (the kernel's `BAR_SPAN_MAX`).
const BAR_SPAN_MAX: u64 = 1 << 40;

/// Every function on `buses` and behind the bridges found there, up to
/// bus `last`. Only existing buses are read: the walk runs periodically,
/// and a read of an absent bus is as slow as any other.
pub fn walk<W: ConfigWindow>(window: &W, buses: impl Iterator<Item = u8>, last: u8) -> Vec<FunctionInfo> {
    let mut queue: Vec<u8> = Vec::new();
    for bus in buses.filter(|&b| b <= last) {
        if !queue.contains(&bus) {
            queue.push(bus);
        }
    }
    let mut found: Vec<FunctionInfo> = Vec::new();
    let mut at = 0;
    while let Some(&bus) = queue.get(at) {
        at += 1;
        let from = found.len();
        let _ = pci::visit_functions(window, bus, bus, |info| {
            found.push(info);
            Ok::<_, ()>(())
        });
        for info in &found[from..] {
            if info.header_type & 0x7F == 1 {
                let below = secondary(window, info);
                if below != 0 && below <= last && !queue.contains(&below) {
                    queue.push(below);
                }
            }
        }
    }
    found
}

/// Every bridge's `(ECAM id, secondary bus)` among `known` — the
/// catalog tree's edges (`DEV_OP_TREE`).
pub fn secondaries<W: ConfigWindow>(window: &W, known: &[FunctionInfo]) -> Vec<(u64, u8)> {
    known
        .iter()
        .filter(|b| b.header_type & 0x7F == 1)
        .map(|b| (b.ecam_id(), secondary(window, b)))
        .filter(|&(_, bus)| bus != 0)
        .collect()
}

fn secondary<W: ConfigWindow>(window: &W, bridge: &FunctionInfo) -> u8 {
    (window.read32(bridge.bus, bridge.device, bridge.function, 0x18) >> 8) as u8
}

/// The bridge that signs for what `f` sends: the one nearest the root
/// among those `f` is behind that lead to a conventional PCI bus. The
/// IOMMU cannot tell the functions behind one such bridge apart. `None`:
/// `f` signs for itself. The kernel's rule, which it enforces for DMA and
/// interrupts (kernel/NOTES.md, «Устройства, которых IOMMU не различает»).
pub fn signer<W: ConfigWindow>(window: &W, known: &[FunctionInfo], f: &FunctionInfo) -> Option<u64> {
    let mut bus = f.bus;
    let mut found = None;
    // Each step leads to a lower bus number: it ends.
    while let Some(bridge) =
        known.iter().find(|b| b.header_type & 0x7F == 1 && b.bus < bus && secondary(window, b) == bus)
    {
        if !is_port(window, bridge) {
            found = Some(bridge.ecam_id());
        }
        bus = bridge.bus;
    }
    found
}

/// A bridge between PCI Express links: it passes requests on as they are.
fn is_port<W: ConfigWindow>(window: &W, b: &FunctionInfo) -> bool {
    const TO_CONVENTIONAL: u32 = 7;
    const FROM_CONVENTIONAL: u32 = 8;
    cap::find_capability(window, b.bus, b.device, b.function, cap::CAP_ID_PCIE).is_some_and(|at| {
        let kind = window.read32(b.bus, b.device, b.function, at) >> 20 & 0xF;
        kind != TO_CONVENTIONAL && kind != FROM_CONVENTIONAL
    })
}

/// The bridge's memory windows, `[base, end)`: plain and prefetchable.
fn bridge_windows<W: ConfigWindow>(window: &W, b: &FunctionInfo) -> [Option<(u64, u64)>; 2] {
    let read = |reg| window.read32(b.bus, b.device, b.function, reg);
    let decode = |word: u32, high: (u32, u32)| {
        let base = (high.0 as u64) << 32 | ((word & 0xFFF0) as u64) << 16;
        let end = (high.1 as u64) << 32 | (word & 0xFFF0_0000) as u64 | 0xF_FFFF;
        (base != 0 && base < end).then_some((base, end + 1))
    };
    let pref = read(0x24);
    let high = if pref & 0xF == 1 { (read(0x28), read(0x2C)) } else { (0, 0) };
    [decode(read(0x20), (0, 0)), decode(pref, high)]
}

/// The function's live memory BARs; decoding is off during the size
/// probe and as it was afterwards. The function must be quiescent.
pub fn memory_bars<W: ConfigWindow>(window: &mut W, f: &FunctionInfo) -> Vec<BarSpan> {
    let command = window.read32(f.bus, f.device, f.function, COMMAND) & 0xFFFF;
    window.write32(f.bus, f.device, f.function, COMMAND, command & !COMMAND_LIVE);
    let spans = bar::bars(window, f.bus, f.device, f.function)
        .iter()
        .flatten()
        .filter(|b| {
            b.space == BarSpace::Memory
                && b.live()
                && b.size.is_power_of_two()
                && b.size >= 16
                && b.size <= BAR_SPAN_MAX
        })
        .map(|b| BarSpan { bar: b.index, base: b.base, size: b.size })
        .collect();
    window.write32(f.bus, f.device, f.function, COMMAND, command);
    spans
}

/// Gives every unassigned memory BAR of the arrived function `f` a place
/// in the window of the bridge above it. `known` is every function of
/// the machine, `used` the memory others decode. `false` — a BAR found
/// no place: the function cannot be driven.
pub fn place_bars<W: ConfigWindow>(
    window: &mut W,
    f: &FunctionInfo,
    known: &[FunctionInfo],
    used: &[BarSpan],
) -> bool {
    let (bus, dev, func) = (f.bus, f.device, f.function);
    let command = window.read32(bus, dev, func, COMMAND) & 0xFFFF;
    window.write32(bus, dev, func, COMMAND, command & !COMMAND_LIVE);

    let bridges = || known.iter().filter(|b| b.header_type & 0x7F == 1);
    let above = bridges().find(|b| secondary(&*window, b) == bus);
    let [plain, pref] = above.map_or([None, None], |b| bridge_windows(&*window, b));
    let mut taken: Vec<(u64, u64)> = used.iter().map(|s| (s.base, s.base.saturating_add(s.size))).collect();
    for b in bridges().filter(|b| b.bus == bus) {
        taken.extend(bridge_windows(&*window, b).into_iter().flatten());
    }

    let mut index = 0u8;
    while index < 6 {
        let reg = 0x10 + index as u16 * 4;
        let low = window.read32(bus, dev, func, reg);
        let wide = low & 7 == 4;
        index += if wide { 2 } else { 1 };
        if low & 1 != 0 || (wide && reg == 0x24) {
            continue; // a port BAR: PCIe drivers live without it
        }
        let high = if wide { window.read32(bus, dev, func, reg + 4) } else { 0 };
        if low & !0xF != 0 || high != 0 {
            continue; // assigned
        }
        window.write32(bus, dev, func, reg, u32::MAX);
        let mut mask = 0xFFFF_FFFF_0000_0000 | (window.read32(bus, dev, func, reg) & !0xF) as u64;
        window.write32(bus, dev, func, reg, low);
        if wide {
            window.write32(bus, dev, func, reg + 4, u32::MAX);
            mask = (mask & 0xFFFF_FFFF) | (window.read32(bus, dev, func, reg + 4) as u64) << 32;
            window.write32(bus, dev, func, reg + 4, 0);
        }
        if mask & 0xFFFF_FFFF == 0 && (!wide || mask == 0) {
            continue; // not implemented
        }
        let size = (!mask).wrapping_add(1);
        if !size.is_power_of_two() || size > BAR_SPAN_MAX {
            return false;
        }
        // A prefetchable window may merge reads: only a BAR that says it
        // bears that goes there.
        let candidates = if low & 8 != 0 { [pref, plain] } else { [plain, None] };
        let Some(base) = candidates.into_iter().flatten().find_map(|range| fit(range, size, wide, &taken)) else {
            return false;
        };
        taken.push((base, base + size.max(PAGE)));
        window.write32(bus, dev, func, reg, base as u32 | low & 0xF);
        if wide {
            window.write32(bus, dev, func, reg + 4, (base >> 32) as u32);
        }
    }
    // Decode on; mastering the bus is the driver's word.
    window.write32(bus, dev, func, COMMAND, (command & !COMMAND_LIVE) | 2);
    true
}

/// The lowest free `size`-aligned place in `[lo, hi)`. Whole pages, so no
/// two functions share one.
fn fit((lo, hi): (u64, u64), size: u64, wide: bool, taken: &[(u64, u64)]) -> Option<u64> {
    let step = size.max(PAGE);
    let hi = if wide { hi } else { hi.min(1 << 32) };
    let mut base = lo.checked_next_multiple_of(step)?;
    loop {
        let end = base.checked_add(step)?;
        if end > hi {
            return None;
        }
        match taken.iter().find(|&&(s, e)| s < end && base < e) {
            None => return Some(base),
            Some(&(_, e)) => base = e.checked_next_multiple_of(step)?,
        }
    }
}

#[cfg(test)]
pub mod tests {
    extern crate std;

    use super::*;
    use crate::pci::EcamImage;

    /// A port at 00:01.0 with bus 1 behind it, its windows 2 MiB at
    /// 0xC000_0000 (plain) and at 0x8_0000_0000 (prefetchable).
    pub fn port() -> EcamImage {
        let mut img = EcamImage::new();
        img.add_function(0, 1, 0, 0x1B36, 0x000C, 0x0604_00);
        img.set_bridge(0, 1, 1, 1);
        img.write32(0, 1, 0, 0x20, 0xC010_C000);
        img.write32(0, 1, 0, 0x24, 0x0011_0001);
        img.write32(0, 1, 0, 0x28, 8);
        img.write32(0, 1, 0, 0x2C, 8);
        img
    }

    /// A virtio-rng as it looks just plugged in: no BAR assigned.
    pub fn plug(img: &mut EcamImage) {
        img.add_function(1, 0, 0, 0x1AF4, 0x1044, 0x00FF_00);
        for absent in [0, 2, 3] {
            img.set_bar(1, 0, 0, absent, 0, 0, 1 << 32); // not one writable bit
        }
        img.set_bar(1, 0, 0, 1, 0, 0, 4096);
        img.set_bar(1, 0, 0, 4, 0, 0xC, 16384);
    }

    #[test]
    fn the_walk_follows_the_bridges_only() {
        let mut img = port();
        plug(&mut img);
        let ids = |v: Vec<FunctionInfo>| v.iter().map(|f| f.ecam_id()).collect::<Vec<_>>();
        assert_eq!(ids(walk(&img, [0].into_iter(), 1)), [8, 0x100]);
        assert_eq!(ids(walk(&img, [0].into_iter(), 0)), [8], "past the window's last bus");
    }

    #[test]
    fn an_arrived_card_gets_its_registers_in_the_ports_window() {
        let mut img = port();
        plug(&mut img);
        let known = walk(&img, [0].into_iter(), 1);
        // The first page of the plain window is someone's already.
        let used = [BarSpan { bar: 0, base: 0xC000_0000, size: 0x1000 }];
        assert!(place_bars(&mut img, &known[1], &known, &used));
        assert_eq!(
            memory_bars(&mut img, &known[1]),
            [BarSpan { bar: 1, base: 0xC000_1000, size: 4096 }, BarSpan { bar: 4, base: 0x8_0000_0000, size: 16384 }]
        );
        assert_eq!(img.read32(1, 0, 0, COMMAND) & 7, 2, "decodes, does not master");
        // Once more: assigned BARs stay where they are.
        assert!(place_bars(&mut img, &known[1], &known, &[]));
        assert_eq!(memory_bars(&mut img, &known[1])[0].base, 0xC000_1000);
    }

    #[test]
    fn a_bar_without_a_place_refuses_the_card() {
        let mut img = port();
        plug(&mut img);
        let known = walk(&img, [0].into_iter(), 1);
        let used = [BarSpan { bar: 0, base: 0xC000_0000, size: 2 << 20 }];
        assert!(!place_bars(&mut img, &known[1], &known, &used));
        assert_eq!(img.read32(1, 0, 0, COMMAND) & 7, 0, "and leaves it silent");
    }

    /// Gives a bridge the PCI Express capability with this port type.
    pub fn express(img: &mut EcamImage, bus: u8, device: u8, kind: u32) {
        img.set_status(bus, device, 0, 1 << 4);
        img.write32(bus, device, 0, 0x34, 0x40);
        img.write32(bus, device, 0, 0x40, kind << 20 | 0x10);
    }

    /// Two root ports with a card each (buses 1 and 2), a third with a
    /// PCIe-to-PCI bridge (bus 3) that leads to bus 4: two cards there, and
    /// two behind one more bridge (bus 5).
    pub fn conventional() -> EcamImage {
        let mut img = EcamImage::new();
        for (port, bus, last) in [(1, 1, 1), (2, 2, 2), (3, 3, 5)] {
            img.add_function(0, port, 0, 0x1B36, 0x000C, 0x0604_00);
            img.set_bridge(0, port, bus, last);
            express(&mut img, 0, port, 4);
        }
        img.add_function(3, 0, 0, 0x1B36, 0x000E, 0x0604_00);
        img.set_bridge(3, 0, 4, 5);
        express(&mut img, 3, 0, 7);
        img.add_function(4, 9, 0, 0x1B36, 0x0001, 0x0604_00);
        img.set_bridge(4, 9, 5, 5);
        for (bus, device) in [(1, 0), (2, 0), (4, 1), (4, 2), (5, 1), (5, 2)] {
            img.add_function(bus, device, 0, 0x1AF4, 0x1044, 0x00FF_00);
        }
        img
    }

    fn signers(img: &EcamImage) -> Vec<(u64, Option<u64>)> {
        let known = walk(img, [0].into_iter(), 5);
        let cards = known.iter().filter(|f| f.is_endpoint());
        cards.map(|f| (f.ecam_id(), signer(img, &known, f))).collect()
    }

    const fn id(bus: u8, device: u8) -> u64 {
        devabi::ecam_id(bus, device, 0)
    }

    #[test]
    fn a_bridge_to_conventional_pci_signs_for_everything_behind_it() {
        let mut img = conventional();
        let behind = |first: Option<u64>, second| {
            [(id(1, 0), None), (id(2, 0), None), (id(4, 1), first), (id(4, 2), first), (id(5, 1), second), (id(5, 2), second)]
        };
        let bridge = Some(id(3, 0));
        assert_eq!(signers(&img), behind(bridge, bridge), "the one nearest the root");
        // One without the capability is conventional too.
        img.set_status(3, 0, 0, 0);
        assert_eq!(signers(&img), behind(bridge, bridge));
        // A reverse bridge: conventional above it.
        express(&mut img, 3, 0, 8);
        assert_eq!(signers(&img), behind(bridge, bridge));
        // A switch in its place signs for nothing: the bridge below does.
        express(&mut img, 3, 0, 5);
        assert_eq!(signers(&img), behind(None, Some(id(4, 9))));
    }

    #[test]
    fn bridges_that_lead_to_each_other_end_the_climb() {
        let mut img = conventional();
        img.set_bridge(4, 9, 3, 5); // back up
        let known = walk(&img, [4, 0].into_iter(), 5); // that one first
        let card = known.iter().find(|f| (f.bus, f.device) == (4, 1)).unwrap();
        assert_eq!(signer(&img, &known, card), Some(id(3, 0)));
    }
}
