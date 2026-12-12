//! Which devices of `srv-acpi`'s table the manager takes in.
//!
//! The table is firmware's word, passed through a server that holds no
//! authority of its own, while the manager can claim anything. So a
//! device comes in only when every resource of it is free and may belong
//! to a driver: one bad record and the whole device stays out (a driver
//! with half its registers is worse than none).

use crate::registry::PlatResource;
use alloc::vec::Vec;
use devabi::pltb::{Record, Table};
use nomad::boot::{RES_IOPORT, RES_IRQ, RES_MMIO};
use platabi::window::{ports_denied, MSI_RANGE};

const PAGE: u64 = 4096;
/// The largest register window a platform device may name.
const MMIO_MAX: u64 = 16 << 20;
/// The timer's and the PIC cascade's lines.
const LINES_DENIED: &[u64] = &[0, 2];

/// A resource somebody already has: kind (`RES_*`), base, length.
pub type Taken = (u64, u64, u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub hid: u32,
    pub uid: u16,
    pub cid: u32,
    /// Not claimed yet (`cap` is 0): that waits for a driver.
    pub resources: Vec<PlatResource>,
}

/// The devices of `table` that may come in, in its order. `taken` gains
/// their resources.
pub fn admit(table: &Table, taken: &mut Vec<Taken>) -> Vec<Found> {
    if let Some(sci) = table.sci() {
        taken.push((RES_IRQ, sci as u64, 1));
    }
    let records: Vec<Record> = table.records().collect();
    let mut found = Vec::new();
    for device in records.chunk_by(|a, b| (a.hid, a.uid) == (b.hid, b.uid)) {
        let resources: Option<Vec<PlatResource>> = device.iter().map(|r| admit_one(r, taken)).collect();
        let Some(resources) = resources else { continue };
        taken.extend(resources.iter().map(|r| (r.kind, r.phys, r.len)));
        found.push(Found { hid: device[0].hid, uid: device[0].uid, cid: device[0].cid, resources });
    }
    found
}

fn admit_one(r: &Record, taken: &[Taken]) -> Option<PlatResource> {
    let end = r.phys.checked_add(r.len)?;
    if r.hid == 0 || r.len == 0 {
        return None;
    }
    let (phys, len, aux) = match r.kind {
        RES_MMIO => {
            let base = r.phys & !(PAGE - 1);
            let len = end.checked_next_multiple_of(PAGE)? - base;
            if base == 0 || len > MMIO_MAX || MSI_RANGE.overlaps(base, len) {
                return None;
            }
            // Whole pages are claimed; the driver finds its registers at
            // the offset.
            (base, len, (r.phys - base) as u16)
        }
        RES_IOPORT => {
            if end > 0x1_0000 || ports_denied(r.phys as u32, r.len as u32) {
                return None;
            }
            (r.phys, r.len, 0)
        }
        RES_IRQ => {
            if r.len != 1 || LINES_DENIED.contains(&r.phys) {
                return None;
            }
            (r.phys, 1, 0)
        }
        _ => return None,
    };
    let free = taken
        .iter()
        .all(|&(kind, base, n)| kind != r.kind || phys >= base.saturating_add(n) || base >= phys + len);
    free.then_some(PlatResource { kind: r.kind, phys, len, aux, cap: 0 })
}

#[cfg(test)]
pub mod tests {
    extern crate std;

    use super::*;
    use devabi::pltb::PLTB_BYTES;

    pub type Row = (u32, u16, u64, u64, u64);

    /// A table page of `(hid, uid, kind, base, length)` rows; SCI 9.
    pub fn page(rows: &[Row]) -> [u8; PLTB_BYTES] {
        let mut p = [0u8; PLTB_BYTES];
        p[..4].copy_from_slice(b"PLTB");
        p[4] = 1;
        p[6] = 1;
        p[8] = rows.len() as u8;
        p[12] = 9;
        for (r, &(hid, uid, kind, base, len)) in p[16..].chunks_exact_mut(32).zip(rows) {
            r[0..4].copy_from_slice(&hid.to_le_bytes());
            r[4..6].copy_from_slice(&uid.to_le_bytes());
            r[6] = kind as u8;
            r[16..24].copy_from_slice(&base.to_le_bytes());
            r[24..32].copy_from_slice(&len.to_le_bytes());
        }
        p
    }

    fn hids(rows: &[Row], taken: &[Taken]) -> Vec<u32> {
        let p = page(rows);
        admit(&Table::parse(&p).unwrap(), &mut taken.to_vec()).iter().map(|f| f.hid).collect()
    }

    #[test]
    fn a_device_comes_in_whole_or_not_at_all() {
        let rows = [
            (1, 0, RES_IOPORT, 0x2F8, 8),
            (1, 0, RES_IRQ, 3, 1),
            // The keyboard's data port beside a harmless one.
            (2, 0, RES_IOPORT, 0x300, 1),
            (2, 0, RES_IOPORT, 0x60, 1),
            (3, 0, RES_MMIO, 0xFED4_0010, 0x20),
        ];
        assert_eq!(hids(&rows, &[]), [1, 3]);
        let p = page(&rows);
        let found = admit(&Table::parse(&p).unwrap(), &mut Vec::new());
        assert_eq!(found[0].resources.len(), 2);
        let m = found[1].resources[0];
        assert_eq!((m.phys, m.len, m.aux, m.cap), (0xFED4_0000, 0x1000, 0x10, 0));
    }

    #[test]
    fn what_others_have_is_refused() {
        let bar = [(RES_MMIO, 0xFEB0_0000, 0x1000), (RES_IRQ, 11, 1)];
        assert_eq!(hids(&[(1, 0, RES_MMIO, 0xFEB0_0800, 4)], &bar), [0u32; 0]);
        assert_eq!(hids(&[(1, 0, RES_IRQ, 11, 1)], &bar), [0u32; 0]);
        assert_eq!(hids(&[(1, 0, RES_IOPORT, 11, 1)], &[]), [0u32; 0], "DMA controller");
        assert_eq!(hids(&[(1, 0, RES_IOPORT, 0x200, 4)], &[(RES_MMIO, 0x200, 4)]), [1], "another space");
        // The second of two that name one port.
        assert_eq!(hids(&[(1, 0, RES_IOPORT, 0x200, 4), (2, 0, RES_IOPORT, 0x203, 1)], &[]), [1]);
        assert_eq!(hids(&[(1, 0, RES_IRQ, 9, 1)], &[]), [0u32; 0], "the SCI");
    }

    #[test]
    fn nonsense_is_refused() {
        for row in [
            (1, 0, RES_MMIO, u64::MAX - 8, 4),
            (1, 0, RES_MMIO, u64::MAX, 2),
            (1, 0, RES_MMIO, 0, 0x1000),
            (1, 0, RES_MMIO, 0xFEE0_0000, 0x1000),
            (1, 0, RES_MMIO, 0xC000_0000, 1 << 30),
            (1, 0, RES_IOPORT, 0xFFFF, 2),
            (1, 0, RES_IOPORT, 1 << 32, 1),
            (1, 0, RES_IRQ, 5, 2),
            (1, 0, 7, 5, 1),
            (0, 0, RES_IRQ, 5, 1),
        ] {
            assert_eq!(hids(&[row], &[]), [0u32; 0], "{row:?}");
        }
    }
}
