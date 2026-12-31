//! USB HID: report descriptor → `inputabi` device, input report →
//! events, LED state → output report (INPUT.md §7.2, HID class in
//! `drv-usb`).
//!
//! The descriptor is parsed by `hidparser` (Microsoft's `mu_rust_hid`,
//! the parser their UEFI USB keyboard and mouse drivers run on). The
//! per-report hot path does not use its field accessors (each one
//! allocates): the bit ranges are copied out once and read here.
//!
//! # Elements
//!
//! The input server's descriptor holds at most
//! [`inputabi::DeviceDescriptor`]'s 160 elements, one per key. A
//! keyboard's key array usually declares the whole page 0x07 (QEMU's:
//! 0x00..=0xFF), so the array side keeps the keys that exist on real
//! keyboards ([`keyboard_key`]); every other page's array usages are
//! taken in order while the budget lasts. Usages that got no element are
//! dropped from reports.
//!
//! # Events
//!
//! * a variable 0/1 field (a modifier, a button) is a KEY element,
//!   reported on change;
//! * a relative field (mouse motion, the wheel) is REL, reported when
//!   nonzero;
//! * any other variable field is ABS, reported on change;
//! * an array field is diffed against the keys it held in the previous
//!   report: releases first, then presses;
//! * a report carrying `ErrorRollOver` (0x07:0x01, too many keys down)
//!   leaves the array state as it was — the keys did not change, the
//!   keyboard just cannot say which are down.

use alloc::vec::Vec;
use core::ops::Range;

use hidparser::{ReportField, parse_report_descriptor};
use inputabi::{
    Element, INPUT_CLASS_KEYBOARD, INPUT_CLASS_OTHER, INPUT_CLASS_POINTER, INPUT_KIND_ABS,
    INPUT_KIND_KEY, INPUT_KIND_OUTPUT, INPUT_KIND_REL,
};

/// The descriptor's element capacity.
pub const ELEMENTS_MAX: usize = 160;

const PAGE_KEYBOARD: u32 = 0x07;
const PAGE_LED: u32 = 0x08;
const ERROR_ROLL_OVER: u32 = 0x0007_0001;
const DESKTOP_X: u32 = 0x0001_0030;
const DESKTOP_Y: u32 = 0x0001_0031;

/// Page 0x07 usages that get an element when a key array declares them:
/// the 104/105-key set with F13..F24 and the edit cluster extras
/// (0x04..=0x73), the international keys (0x87..=0x8B) and Lang1/Lang2
/// (0x90..=0x91). Modifiers (0xE0..=0xE7) are variable fields and are
/// always kept.
pub fn keyboard_key(usage: u32) -> bool {
    usage >> 16 == PAGE_KEYBOARD
        && matches!(usage & 0xFFFF, 0x04..=0x73 | 0x87..=0x8B | 0x90..=0x91 | 0xE0..=0xE7)
}

/// Why a descriptor is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `hidparser` refused it.
    Parse,
    /// No input field the driver can report.
    Empty,
}

#[derive(Debug)]
struct Variable {
    bits: Range<u32>,
    signed: bool,
    element: u16,
    usage: u32,
    kind: u32,
    /// The last value reported (`None` before the first report: an ABS
    /// field's first value is always news).
    last: Option<i32>,
}

#[derive(Debug)]
struct Array {
    bits: Range<u32>,
    logical_min: i32,
    /// `usage_list` flattened: an index past `logical_min` picks the
    /// n-th usage of the concatenated ranges.
    ranges: Vec<(u32, u32)>,
    /// Usages down after the previous report (only those with elements).
    down: Vec<u32>,
}

#[derive(Debug)]
struct InputReport {
    id: Option<u8>,
    variables: Vec<Variable>,
    arrays: Vec<Array>,
}

/// The LED output report.
#[derive(Debug)]
struct OutputReport {
    id: Option<u8>,
    bytes: usize,
    /// `(element, bit)` of every LED field (one bit each).
    leds: Vec<(u16, u32)>,
}

/// One HID interface, ready to report.
#[derive(Debug)]
pub struct HidDevice {
    elements: Vec<Element>,
    /// `usage → element`, sorted by usage (array lookups).
    by_usage: Vec<(u32, u16)>,
    classes: u32,
    reports: Vec<InputReport>,
    output: Option<OutputReport>,
    /// LED values by element (OUTPUT elements only).
    led_state: Vec<(u16, bool)>,
}

/// One event: `(element, usage, value)`.
pub type Change = (u16, u32, i32);

impl HidDevice {
    /// Builds the element table and the report readers from a report
    /// descriptor.
    pub fn new(report_descriptor: &[u8]) -> Result<HidDevice, Error> {
        let parsed = parse_report_descriptor(report_descriptor).map_err(|_| Error::Parse)?;
        let mut dev = HidDevice {
            elements: Vec::new(),
            by_usage: Vec::new(),
            classes: 0,
            reports: Vec::new(),
            output: None,
            led_state: Vec::new(),
        };
        // Variable fields first: modifiers, buttons and axes must not
        // lose their elements to a long array.
        for report in &parsed.input_reports {
            let mut input = InputReport {
                id: report.report_id.map(|id| u32::from(id) as u8),
                variables: Vec::new(),
                arrays: Vec::new(),
            };
            for field in &report.fields {
                let ReportField::Variable(f) = field else { continue };
                if f.attributes.constant {
                    continue;
                }
                let usage = u32::from(f.usage);
                let (min, max) = (i32::from(f.logical_minimum), i32::from(f.logical_maximum));
                if usage & 0xFFFF == 0 {
                    continue;
                }
                let kind = if f.attributes.relative {
                    INPUT_KIND_REL
                } else if min == 0 && max == 1 {
                    INPUT_KIND_KEY
                } else {
                    INPUT_KIND_ABS
                } as u32;
                let Some(element) = dev.element(usage, kind, min, max) else { continue };
                input.variables.push(Variable {
                    bits: f.bits.clone(),
                    signed: min < 0,
                    element,
                    usage,
                    kind,
                    last: None,
                });
            }
            dev.reports.push(input);
        }
        for (index, report) in parsed.input_reports.iter().enumerate() {
            let mut arrays = Vec::new();
            for field in &report.fields {
                let ReportField::Array(f) = field else { continue };
                if f.attributes.constant {
                    continue;
                }
                let ranges: Vec<(u32, u32)> =
                    f.usage_list.iter().map(|r| (r.start(), r.end())).collect();
                for &(start, end) in &ranges {
                    for usage in start..=end {
                        if usage & 0xFFFF == 0 || usage == ERROR_ROLL_OVER {
                            continue;
                        }
                        if usage >> 16 == PAGE_KEYBOARD && !keyboard_key(usage) {
                            continue;
                        }
                        dev.element(usage, INPUT_KIND_KEY as u32, 0, 1);
                    }
                }
                // hidparser yields one field per array slot.
                arrays.push(Array {
                    bits: f.bits.clone(),
                    logical_min: i32::from(f.logical_minimum),
                    ranges,
                    down: Vec::new(),
                });
            }
            dev.reports[index].arrays = arrays;
        }
        // LEDs: the keyboard's output report.
        for report in &parsed.output_reports {
            let mut leds = Vec::new();
            for field in &report.fields {
                let ReportField::Variable(f) = field else { continue };
                let usage = u32::from(f.usage);
                if usage >> 16 != PAGE_LED || f.attributes.constant || f.bits.len() != 1 {
                    continue;
                }
                if let Some(element) = dev.element(usage, INPUT_KIND_OUTPUT as u32, 0, 1) {
                    leds.push((element, f.bits.start));
                    dev.led_state.push((element, false));
                }
            }
            if !leds.is_empty() && dev.output.is_none() {
                dev.output = Some(OutputReport {
                    id: report.report_id.map(|id| u32::from(id) as u8),
                    bytes: report.size_in_bits.div_ceil(8),
                    leds,
                });
            }
        }
        dev.reports.retain(|r| !r.variables.is_empty() || !r.arrays.is_empty());
        if dev.reports.is_empty() {
            return Err(Error::Empty);
        }
        dev.classes = dev.classify();
        Ok(dev)
    }

    /// The element for `usage`, made on first sight while the budget
    /// lasts. A second field with the same usage shares it.
    fn element(&mut self, usage: u32, kind: u32, min: i32, max: i32) -> Option<u16> {
        match self.by_usage.binary_search_by_key(&usage, |&(u, _)| u) {
            Ok(i) => Some(self.by_usage[i].1),
            Err(i) => {
                if self.elements.len() == ELEMENTS_MAX {
                    return None;
                }
                let index = self.elements.len() as u16;
                self.elements.push(Element { usage, kind, min, max, ..Element::ZERO });
                self.by_usage.insert(i, (usage, index));
                Some(index)
            }
        }
    }

    fn element_of(&self, usage: u32) -> Option<u16> {
        self.by_usage
            .binary_search_by_key(&usage, |&(u, _)| u)
            .ok()
            .map(|i| self.by_usage[i].1)
    }

    fn classify(&self) -> u32 {
        let mut classes = 0u64;
        for e in &self.elements {
            if e.usage >> 16 == PAGE_KEYBOARD && e.kind == INPUT_KIND_KEY as u32 {
                classes |= INPUT_CLASS_KEYBOARD;
            }
            if e.usage == DESKTOP_X || e.usage == DESKTOP_Y {
                classes |= INPUT_CLASS_POINTER;
            }
        }
        if classes == 0 {
            classes = INPUT_CLASS_OTHER;
        }
        classes as u32
    }

    /// The element table for the input server's descriptor.
    pub fn elements(&self) -> &[Element] {
        &self.elements
    }

    /// `INPUT_CLASS_*` bits.
    pub fn classes(&self) -> u32 {
        self.classes
    }

    /// Whether reports start with a report ID byte.
    fn numbered(&self) -> bool {
        self.reports.iter().any(|r| r.id.is_some())
    }

    /// Folds one input report into the state and appends what changed.
    /// A report the descriptor does not describe changes nothing.
    pub fn process(&mut self, report: &[u8], out: &mut Vec<Change>) {
        let (id, data) = if self.numbered() {
            match report.split_first() {
                Some((&id, rest)) => (Some(id), rest),
                None => return,
            }
        } else {
            (None, report)
        };
        let Some(index) = self.reports.iter().position(|r| r.id == id) else { return };
        // Arrays need the usage → element table while the report is
        // borrowed mutably: split the borrow by taking the report out.
        let mut input = core::mem::replace(
            &mut self.reports[index],
            InputReport { id, variables: Vec::new(), arrays: Vec::new() },
        );
        for v in &mut input.variables {
            let Some(raw) = read_bits(data, &v.bits) else { continue };
            let value = if v.signed { sign_extend(raw, v.bits.len() as u32) } else { raw as i32 };
            let news = match v.kind {
                k if k == INPUT_KIND_REL as u32 => value != 0,
                _ => v.last != Some(value),
            };
            if v.kind == INPUT_KIND_KEY as u32 && v.last.is_none() && value == 0 {
                // A key that starts up is no news.
                v.last = Some(0);
                continue;
            }
            v.last = Some(value);
            if news {
                out.push((v.element, v.usage, value));
            }
        }
        // Arrays: the report's keys; ErrorRollOver freezes them.
        let mut now: Vec<u32> = Vec::new();
        let mut rollover = false;
        for a in &input.arrays {
            let Some(raw) = read_bits(data, &a.bits) else { continue };
            let Some(usage) = a.usage_at(raw as i32) else { continue };
            if usage == ERROR_ROLL_OVER {
                rollover = true;
            } else if usage & 0xFFFF != 0 && self.element_of(usage).is_some() && !now.contains(&usage) {
                now.push(usage);
            }
        }
        if !rollover && !input.arrays.is_empty() {
            // One shared key set per report: every array slot of a
            // keyboard carries the same kind of thing.
            let before = core::mem::take(&mut input.arrays[0].down);
            for &usage in before.iter().filter(|u| !now.contains(u)) {
                if let Some(e) = self.element_of(usage) {
                    out.push((e, usage, 0));
                }
            }
            for &usage in now.iter().filter(|u| !before.contains(u)) {
                if let Some(e) = self.element_of(usage) {
                    out.push((e, usage, 1));
                }
            }
            input.arrays[0].down = now;
        }
        self.reports[index] = input;
    }

    /// Records an OUTPUT element's new value; `true` when the LED report
    /// changed and should be sent ([`Self::led_report`]).
    pub fn set_output(&mut self, element: u16, on: bool) -> bool {
        match self.led_state.iter_mut().find(|(e, _)| *e == element) {
            Some((_, state)) if *state != on => {
                *state = on;
                true
            }
            _ => false,
        }
    }

    /// The output report carrying the current LED state (the report ID
    /// first when the descriptor numbers reports), and the ID for
    /// SET_REPORT's `wValue`. `None`: the device has no LEDs.
    pub fn led_report(&self) -> Option<(u8, Vec<u8>)> {
        let out = self.output.as_ref()?;
        let mut bytes = alloc::vec![0u8; out.bytes];
        for &(element, bit) in &out.leds {
            let on = self.led_state.iter().any(|&(e, s)| e == element && s);
            if on {
                bytes[(bit / 8) as usize] |= 1 << (bit % 8);
            }
        }
        let id = out.id.unwrap_or(0);
        if out.id.is_some() {
            bytes.insert(0, id);
        }
        Some((id, bytes))
    }
}

impl Array {
    /// The usage a slot value names: `value - logical_min` indexes the
    /// concatenated usage ranges.
    fn usage_at(&self, value: i32) -> Option<u32> {
        let mut index = u32::try_from(value.checked_sub(self.logical_min)?).ok()?;
        for &(start, end) in &self.ranges {
            let len = end - start + 1;
            if index < len {
                return Some(start + index);
            }
            index -= len;
        }
        None
    }
}

/// The unsigned value of `bits` (little-endian bit order, at most 32
/// bits); `None` when the report is too short.
fn read_bits(data: &[u8], bits: &Range<u32>) -> Option<u32> {
    let width = bits.len();
    if width == 0 || width > 32 || bits.end as usize > data.len() * 8 {
        return None;
    }
    let mut value = 0u64;
    let first = bits.start as usize / 8;
    let last = (bits.end as usize - 1) / 8;
    for (i, byte) in data[first..=last].iter().enumerate() {
        value |= u64::from(*byte) << (8 * i);
    }
    value >>= bits.start % 8;
    Some((value & ((1u64 << width) - 1)) as u32)
}

fn sign_extend(raw: u32, width: u32) -> i32 {
    let shift = 32 - width;
    ((raw << shift) as i32) >> shift
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// The HID 1.11 Appendix B.1 boot keyboard (QEMU usb-kbd's shape).
    const BOOT_KEYBOARD: &[u8] = &[
        0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x75, 0x01, 0x95, 0x08, 0x05, 0x07, 0x19, 0xE0, 0x29,
        0xE7, 0x15, 0x00, 0x25, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x03, 0x95, 0x05,
        0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91,
        0x03, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xff, 0x00, 0x05, 0x07, 0x19, 0x00, 0x2a,
        0xff, 0x00, 0x81, 0x00, 0xc0,
    ];

    /// A wheel mouse: 3 buttons, X/Y/wheel relative, signed bytes.
    const MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
        0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75,
        0x08, 0x95, 0x03, 0x81, 0x06, 0xc0, 0xc0,
    ];

    const A: u32 = 0x0007_0004;
    const B: u32 = 0x0007_0005;
    const LSHIFT: u32 = 0x0007_00E1;

    fn usages(changes: &[Change]) -> Vec<(u32, i32)> {
        changes.iter().map(|&(_, u, v)| (u, v)).collect()
    }

    /// SINO WEALTH Gaming KB (258a:002a), interface 0: the boot keyboard.
    const SINO_IF0: &[u8] = &[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x95, 0x08, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x03, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xff, 0x00, 0x05, 0x07, 0x19, 0x00, 0x2a, 0xff, 0x00, 0x81, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x03, 0xc0];
    /// The same keyboard's interface 1: system and consumer controls,
    /// vendor features, an NKRO key bitmap (report 6) and a mouse.
    const SINO_IF1: &[u8] = &[0x05, 0x01, 0x09, 0x80, 0xa1, 0x01, 0x85, 0x01, 0x19, 0x81, 0x29, 0x83, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x03, 0x81, 0x02, 0x95, 0x05, 0x81, 0x01, 0xc0, 0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x02, 0x19, 0x00, 0x2a, 0x3c, 0x02, 0x15, 0x00, 0x26, 0x3c, 0x02, 0x95, 0x01, 0x75, 0x10, 0x81, 0x00, 0xc0, 0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x05, 0x15, 0x00, 0x26, 0xff, 0x00, 0x19, 0x01, 0x29, 0x02, 0x75, 0x08, 0x95, 0x05, 0xb1, 0x02, 0xc0, 0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x06, 0x05, 0x07, 0x19, 0x04, 0x29, 0x70, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x78, 0x81, 0x02, 0xc0, 0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x09, 0x15, 0x00, 0x26, 0xff, 0x00, 0x09, 0x00, 0x75, 0x08, 0x96, 0xf8, 0x01, 0xb1, 0x02, 0xc0, 0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x0a, 0x15, 0x00, 0x26, 0xff, 0x00, 0x09, 0x00, 0x75, 0x08, 0x95, 0x29, 0xb1, 0x02, 0xc0, 0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x0b, 0x15, 0x00, 0x26, 0xff, 0x00, 0x09, 0x00, 0x75, 0x08, 0x95, 0x7e, 0xb1, 0x02, 0xc0, 0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x0d, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x15, 0x00, 0x25, 0x01, 0x19, 0x01, 0x29, 0x05, 0x75, 0x01, 0x95, 0x05, 0x81, 0x02, 0x95, 0x03, 0x81, 0x01, 0x05, 0x01, 0x16, 0x00, 0x80, 0x26, 0xff, 0x7f, 0x09, 0x30, 0x09, 0x31, 0x75, 0x10, 0x95, 0x02, 0x81, 0x06, 0x15, 0x81, 0x25, 0x7f, 0x09, 0x38, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0x05, 0x0c, 0x0a, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, 0xc0, 0xc0, 0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x0c, 0x15, 0x00, 0x26, 0xff, 0x00, 0x09, 0x00, 0x75, 0x08, 0x96, 0x80, 0x07, 0xb1, 0x02, 0xc0];

    #[test]
    fn a_sino_wealth_gaming_keyboard_types_on_both_interfaces() {
        let mut boot = HidDevice::new(SINO_IF0).expect("interface 0 parses");
        assert_eq!(boot.classes() & INPUT_CLASS_KEYBOARD as u32, INPUT_CLASS_KEYBOARD as u32);
        let mut out = Vec::new();
        boot.process(&[0, 0, 0x04, 0, 0, 0, 0, 0], &mut out);
        assert_eq!(usages(&out), vec![(A, 1)]);

        let mut nkro = HidDevice::new(SINO_IF1).expect("interface 1 parses");
        assert!(nkro.elements().len() <= ELEMENTS_MAX);
        assert!(nkro.elements().iter().any(|e| e.usage == A), "the NKRO bitmap keeps its keys");
        out.clear();
        // Report 6: bit 0 of the bitmap is usage 0x04 (A).
        let mut report = vec![0u8; 16];
        report[0] = 6;
        nkro.process(&report, &mut out);
        assert!(out.is_empty());
        report[1] = 1;
        nkro.process(&report, &mut out);
        assert_eq!(usages(&out), vec![(A, 1)]);
    }

    #[test]
    fn keyboard_elements_fit_and_classify() {
        let dev = HidDevice::new(BOOT_KEYBOARD).unwrap();
        assert_eq!(dev.classes(), INPUT_CLASS_KEYBOARD as u32);
        let n = dev.elements().len();
        assert!(n <= ELEMENTS_MAX);
        // 8 modifiers + 119 array keys + 5 LEDs.
        assert_eq!(n, 8 + 119 + 5);
        assert!(dev.elements().iter().any(|e| e.usage == A && e.kind == INPUT_KIND_KEY as u32));
        assert!(!dev.elements().iter().any(|e| e.usage == ERROR_ROLL_OVER));
        assert_eq!(
            dev.elements().iter().filter(|e| e.kind == INPUT_KIND_OUTPUT as u32).count(),
            5
        );
    }

    #[test]
    fn keyboard_presses_releases_and_modifiers() {
        let mut dev = HidDevice::new(BOOT_KEYBOARD).unwrap();
        let mut out = Vec::new();
        dev.process(&[0, 0, 0, 0, 0, 0, 0, 0], &mut out);
        assert!(out.is_empty(), "idle report is no news: {out:?}");
        dev.process(&[0x02, 0, 0x04, 0, 0, 0, 0, 0], &mut out);
        assert_eq!(usages(&out), vec![(LSHIFT, 1), (A, 1)]);
        out.clear();
        // B joins, A stays (in another slot).
        dev.process(&[0x02, 0, 0x05, 0x04, 0, 0, 0, 0], &mut out);
        assert_eq!(usages(&out), vec![(B, 1)]);
        out.clear();
        // Rollover: nothing changes.
        dev.process(&[0x02, 0, 1, 1, 1, 1, 1, 1], &mut out);
        assert!(out.is_empty());
        dev.process(&[0, 0, 0, 0, 0, 0, 0, 0], &mut out);
        // Releases come in the order the previous report listed the keys.
        assert_eq!(usages(&out), vec![(LSHIFT, 0), (B, 0), (A, 0)]);
    }

    #[test]
    fn element_indexes_match_usages() {
        let mut dev = HidDevice::new(BOOT_KEYBOARD).unwrap();
        let mut out = Vec::new();
        dev.process(&[0, 0, 0x29, 0, 0, 0, 0, 0], &mut out); // Escape
        let (element, usage, _) = out[0];
        assert_eq!(dev.elements()[element as usize].usage, usage);
    }

    #[test]
    fn keys_outside_the_kept_set_are_dropped() {
        let mut dev = HidDevice::new(BOOT_KEYBOARD).unwrap();
        let mut out = Vec::new();
        dev.process(&[0, 0, 0xA5, 0, 0, 0, 0, 0], &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn leds_build_the_output_report() {
        let mut dev = HidDevice::new(BOOT_KEYBOARD).unwrap();
        let caps = dev.elements().iter().position(|e| e.usage == 0x0008_0002).unwrap() as u16;
        assert_eq!(dev.led_report(), Some((0, vec![0])));
        assert!(dev.set_output(caps, true));
        assert!(!dev.set_output(caps, true));
        assert_eq!(dev.led_report(), Some((0, vec![0b10])));
    }

    #[test]
    fn mouse_relative_axes_and_buttons() {
        let mut dev = HidDevice::new(MOUSE).unwrap();
        assert_eq!(dev.classes(), INPUT_CLASS_POINTER as u32);
        let mut out = Vec::new();
        dev.process(&[0x01, 0x05, 0xFB, 0x00], &mut out);
        assert_eq!(
            usages(&out),
            vec![(0x0009_0001, 1), (DESKTOP_X, 5), (DESKTOP_Y, -5)]
        );
        out.clear();
        // Motion again: REL repeats; the held button is no news.
        dev.process(&[0x01, 0x05, 0x00, 0xFF], &mut out);
        assert_eq!(usages(&out), vec![(DESKTOP_X, 5), (0x0001_0038, -1)]);
    }

    #[test]
    fn bits_and_signs() {
        assert_eq!(read_bits(&[0b1010_0000, 0b11], &(5..10)), Some(0b11101));
        assert_eq!(read_bits(&[0xFF], &(0..9)), None);
        assert_eq!(sign_extend(0xFB, 8), -5);
        assert_eq!(sign_extend(0x7F, 8), 127);
    }

    #[test]
    fn garbage_is_refused() {
        assert!(HidDevice::new(&[0xFF, 0xFF, 0xFF]).is_err());
    }
}
