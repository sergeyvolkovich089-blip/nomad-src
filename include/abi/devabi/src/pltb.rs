//! The platform device table (`PLTB`): the page `srv-acpi` sends with
//! [`crate::DEV_OP_PLATFORM`]. Written by
//! `libexec/servers/acpi/include/plat_table.h`, which describes it.
//!
//! ```text
//! [0..4) "PLTB"  [4..6) version  [6..8) flags  [8..10) records
//! [12..16) the SCI line
//! [16..) records, 32 bytes each, one per resource:
//!   [0..4) hid  [4..6) uid  [6] kind (RES_*)  [7] line flags
//!   [8..10) aux  [12..16) compatible hid (0: none)
//!   [16..24) base (a line's number)  [24..32) length
//! ```

pub const PLTB_BYTES: usize = 4096;
pub const PLTB_VERSION: u16 = 1;
/// The table came from ACPI: its SCI word counts.
pub const PLTB_FLAG_ACPI: u16 = 1 << 0;
const HEADER: usize = 16;
const RECORD: usize = 32;

/// One resource of one device. A device's records stand together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub hid: u32,
    pub uid: u16,
    pub kind: u64,
    pub cid: u32,
    pub phys: u64,
    pub len: u64,
}

#[derive(Clone, Copy)]
pub struct Table<'a> {
    page: &'a [u8; PLTB_BYTES],
    count: usize,
}

impl<'a> Table<'a> {
    pub fn parse(page: &'a [u8; PLTB_BYTES]) -> Option<Self> {
        let half = |at: usize| u16::from_le_bytes([page[at], page[at + 1]]);
        let count = half(8) as usize;
        if &page[..4] != b"PLTB" || half(4) != PLTB_VERSION || count > (PLTB_BYTES - HEADER) / RECORD {
            return None;
        }
        Some(Self { page, count })
    }

    /// The line ACPI events arrive on.
    pub fn sci(&self) -> Option<u32> {
        let flags = u16::from_le_bytes([self.page[6], self.page[7]]);
        (flags & PLTB_FLAG_ACPI != 0).then(|| u32::from_le_bytes(self.page[12..16].try_into().unwrap()))
    }

    pub fn records(&self) -> impl Iterator<Item = Record> + 'a {
        let body = &self.page[HEADER..HEADER + self.count * RECORD];
        body.chunks_exact(RECORD).map(|r| Record {
            hid: u32::from_le_bytes(r[0..4].try_into().unwrap()),
            uid: u16::from_le_bytes([r[4], r[5]]),
            kind: r[6] as u64,
            cid: u32::from_le_bytes(r[12..16].try_into().unwrap()),
            phys: u64::from_le_bytes(r[16..24].try_into().unwrap()),
            len: u64::from_le_bytes(r[24..32].try_into().unwrap()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_srv_acpi_writes() {
        let mut page = [0u8; PLTB_BYTES];
        // The same bytes libexec/servers/acpi/tests/test_acpi.c checks.
        page[..16].copy_from_slice(b"PLTB\x01\0\x01\0\x01\0\0\0\x09\0\0\0");
        page[16..32].copy_from_slice(b"\x41\xD0\x05\x01\x02\0\x03\0\0\0\0\0\x41\xD0\x0D\x15");
        page[32] = 0xF8;
        page[33] = 0x02;
        page[40] = 8;
        let t = Table::parse(&page).unwrap();
        assert_eq!(t.sci(), Some(9));
        let r: [Record; 1] = [t.records().next().unwrap()];
        assert_eq!(
            r[0],
            Record { hid: 0x0105_D041, uid: 2, kind: 3, cid: 0x150D_D041, phys: 0x2F8, len: 8 }
        );
        assert_eq!(t.records().count(), 1);
        page[8] = 128;
        assert!(Table::parse(&page).is_none(), "more records than fit");
        page[8] = 1;
        page[4] = 2;
        assert!(Table::parse(&page).is_none(), "another version");
    }
}
