//! Event log entries — section 2.5.
//!
//! Event log entries are 128 bits. The IO_PAGE_FAULT entry (rev 3.10
//! format, figure 56 / table 57) is laid out as:
//!
//! * dword 0: `DeviceID` (15:0), `PASID[19:16]` (19:16, valid when GN = 1);
//!   bits 31:28 carry the vIOMMU status bits (`VCmd`, `VPpr`, `VEvent`,
//!   `VNR`) and are zero when the vIOMMU feature is disabled.
//! * dword 1: event code (31:28), reserved (27:25), then the flag bits
//!   `TR` (24), `RZ` (23), `PE` (22), `RW` (21), `PR` (20), `I` (19),
//!   `US` (18), `NX` (17), `GN` (16), and the 16-bit
//!   DomainID/PASID[15:0] (`D/P`) field (15:0).
//! * dword 2: `Address[31:0]`.
//! * dword 3: `Address[63:32]`.
//!
//! ```
//! use amd_iommu::events::{Event, EventCode, PageFaultEvent};
//!
//! let pf = PageFaultEvent {
//!     device_id: 0x1234,
//!     domain_id: 5,
//!     addr: 0xdead_b000,
//!     write: true,
//!     ..PageFaultEvent::default()
//! };
//! let words = Event::PageFault(pf).words();
//! assert_eq!((words[1] >> 28) & 0xf, 0x2); // IO_PAGE_FAULT
//! assert_eq!(words[0] & 0xffff, 0x1234);
//! assert_eq!(words[1] & 0xffff, 5);        // D/P = DomainID
//! assert_eq!(words[2], 0xdead_b000);       // Address[31:0]
//! assert!(words[1] & (1 << 21) != 0);      // RW flag
//! ```

/// Event codes (section 2.5, table 58).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EventCode(pub u8);

impl EventCode {
    /// ILLEGAL_DEVICE_EVENT.
    pub const ILLEGAL_DEVICE: EventCode = EventCode(0x1);
    /// IO_PAGE_FAULT.
    pub const IO_PAGE_FAULT: EventCode = EventCode(0x2);
    /// DEV_TAB_HARDWARE_ERROR.
    pub const DEV_TAB_HARDWARE_ERROR: EventCode = EventCode(0x3);
    /// PAGE_TAB_HARDWARE_ERROR.
    pub const PAGE_TAB_HARDWARE_ERROR: EventCode = EventCode(0x4);
    /// ILLEGAL_COMMAND_ERROR.
    pub const ILLEGAL_COMMAND_ERROR: EventCode = EventCode(0x5);
    /// COMMAND_HARDWARE_ERROR.
    pub const COMMAND_HARDWARE_ERROR: EventCode = EventCode(0x6);
    /// IOTLB_INV_TIMEOUT.
    pub const IOTLB_INV_TIMEOUT: EventCode = EventCode(0x7);
    /// INVALID_DEVICE_REQUEST.
    pub const INVALID_DEVICE_REQUEST: EventCode = EventCode(0x8);
    /// INVALID_PPR_REQUEST.
    pub const INVALID_PPR_REQUEST: EventCode = EventCode(0x9);
    /// RMP_FAULT (SEV-SNP).
    pub const RMP_FAULT: EventCode = EventCode(0xd);
    /// RMP_HARDWARE_ERROR (SEV-SNP).
    pub const RMP_HARDWARE_ERROR: EventCode = EventCode(0xe);

    /// Extract from dword 1.
    #[must_use]
    pub const fn from_dword1(d: u32) -> Self {
        EventCode((d >> 28) as u8)
    }
}

/// IO_PAGE_FAULT event payload (section 2.5.3, figure 56 / table 57).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PageFaultEvent {
    /// DeviceID of the faulting device.
    pub device_id: u16,
    /// DomainID / PASID[15:0] (`D/P`, dword 1 bits 15:0): the DomainID
    /// from the DTE, or the guest PASID[15:0] for a GVA request.
    pub domain_id: u16,
    /// Guest PASID (the [19:16] half lives in dword 0 bits 19:16; the
    /// low half shares the D/P field with the domain id and is only
    /// meaningful when `guest_nested` is set).
    pub pasid: u32,
    /// Faulting address (full 64-bit DVA across dwords 2/3).
    pub addr: u64,
    /// TR flag: transaction was a translation request.
    pub translation: bool,
    /// RZ flag: reserved bit not zero / invalid level encoding.
    pub reserved: bool,
    /// PE flag: permission violation.
    pub permission: bool,
    /// RW flag: transaction was a write.
    pub write: bool,
    /// PR flag: page (or IRTE) marked present.
    pub present: bool,
    /// I flag: transaction was an interrupt request.
    pub interrupt: bool,
    /// US flag: user (vs supervisor) privileges.
    pub user: bool,
    /// NX flag: no-execute as requested by the peripheral.
    pub nx: bool,
    /// GN flag: guest/nested — address is a GVA and PASID is valid.
    pub guest_nested: bool,
}

impl PageFaultEvent {
    /// Encode into the four dwords of the event entry.
    #[must_use]
    pub const fn words(&self) -> [u32; 4] {
        // D/P carries PASID[15:0] for a GVA request, DomainID otherwise.
        let d_over_p = if self.guest_nested {
            (self.pasid & 0xffff) as u16
        } else {
            self.domain_id
        };
        let d0 = (self.device_id as u32) | (((self.pasid >> 16) & 0xf) << 16);
        let d1 = (EventCode::IO_PAGE_FAULT.0 as u32) << 28
            | ((self.translation as u32) << 24)
            | ((self.reserved as u32) << 23)
            | ((self.permission as u32) << 22)
            | ((self.write as u32) << 21)
            | ((self.present as u32) << 20)
            | ((self.interrupt as u32) << 19)
            | ((self.user as u32) << 18)
            | ((self.nx as u32) << 17)
            | ((self.guest_nested as u32) << 16)
            | (d_over_p as u32);
        let d2 = self.addr as u32;
        let d3 = (self.addr >> 32) as u32;
        [d0, d1, d2, d3]
    }
}

/// One event log entry (parsed/typed view).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// IO_PAGE_FAULT.
    PageFault(PageFaultEvent),
    /// Any other event: keep the raw words and code.
    Raw {
        /// Event code.
        code: EventCode,
        /// Raw dwords.
        words: [u32; 4],
    },
}

impl Event {
    /// Event code.
    #[must_use]
    pub const fn code(&self) -> EventCode {
        match self {
            Event::PageFault(_) => EventCode::IO_PAGE_FAULT,
            Event::Raw { code, .. } => *code,
        }
    }

    /// Encode as four dwords.
    #[must_use]
    pub const fn words(&self) -> [u32; 4] {
        match self {
            Event::PageFault(f) => f.words(),
            Event::Raw { words, .. } => *words,
        }
    }

    /// Decode from raw dwords; unrecognized codes yield [`Event::Raw`].
    #[must_use]
    pub const fn from_words(words: [u32; 4]) -> Self {
        let code = EventCode::from_dword1(words[1]);
        match code {
            EventCode::IO_PAGE_FAULT => {
                let guest_nested = words[1] & (1 << 16) != 0;
                let d_over_p = words[1] & 0xffff;
                let pasid = if guest_nested {
                    (((words[0] >> 16) & 0xf) << 16) | d_over_p
                } else {
                    ((words[0] >> 16) & 0xf) << 16
                };
                let f = PageFaultEvent {
                    device_id: (words[0] & 0xffff) as u16,
                    domain_id: d_over_p as u16,
                    pasid,
                    addr: ((words[3] as u64) << 32) | (words[2] as u64),
                    translation: words[1] & (1 << 24) != 0,
                    reserved: words[1] & (1 << 23) != 0,
                    permission: words[1] & (1 << 22) != 0,
                    write: words[1] & (1 << 21) != 0,
                    present: words[1] & (1 << 20) != 0,
                    interrupt: words[1] & (1 << 19) != 0,
                    user: words[1] & (1 << 18) != 0,
                    nx: words[1] & (1 << 17) != 0,
                    guest_nested,
                };
                Event::PageFault(f)
            }
            _ => Event::Raw { code, words },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_fault_roundtrip() {
        // GVA request: GN=1, D/P carries PASID[15:0].
        let e = Event::PageFault(PageFaultEvent {
            device_id: 0x0bad,
            pasid: 0x9_a5a5,
            addr: 0x1234_5678_9000,
            write: true,
            permission: true,
            guest_nested: true,
            ..PageFaultEvent::default()
        });
        let w = e.words();
        assert_eq!(EventCode::from_dword1(w[1]), EventCode::IO_PAGE_FAULT);
        // PASID[19:16] lives in dword 0 bits 19:16, PASID[15:0] in D/P.
        assert_eq!((w[0] >> 16) & 0xf, 0x9);
        assert_eq!(w[1] & 0xffff, 0xa5a5);
        // Full 64-bit address across dwords 2/3.
        assert_eq!(w[2], 0x5678_9000);
        assert_eq!(w[3], 0x1234);
        match Event::from_words(w) {
            Event::PageFault(f) => {
                assert_eq!(f.device_id, 0x0bad);
                assert_eq!(f.pasid, 0x9_a5a5);
                assert_eq!(f.domain_id, 0xa5a5);
                assert_eq!(f.addr, 0x1234_5678_9000);
                assert!(f.write && f.permission && f.guest_nested);
                assert!(!f.nx && !f.interrupt);
            }
            other => panic!("unexpected {other:?}"),
        }

        // GPA request: GN=0, D/P carries the DomainID.
        let e = Event::PageFault(PageFaultEvent {
            device_id: 0x0bad,
            domain_id: 0x12,
            addr: 0xdead_b000,
            ..PageFaultEvent::default()
        });
        let w = e.words();
        assert_eq!((w[0] >> 16) & 0xf, 0); // PASID[19:16] is 0 when GN=0
        assert_eq!(w[1] & 0xffff, 0x12);
        match Event::from_words(w) {
            Event::PageFault(f) => {
                assert_eq!(f.domain_id, 0x12);
                assert_eq!(f.pasid, 0);
                assert_eq!(f.addr, 0xdead_b000);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn flag_bit_positions() {
        // Flag bits live in dword 1: TR 24, RZ 23, PE 22, RW 21, PR 20,
        // I 19, US 18, NX 17, GN 16.
        let e = PageFaultEvent {
            translation: true,
            reserved: true,
            permission: true,
            write: true,
            present: true,
            interrupt: true,
            user: true,
            nx: true,
            guest_nested: true,
            ..PageFaultEvent::default()
        };
        let d1 = e.words()[1];
        for (bit, set) in [
            (24u32, true),
            (23, true),
            (22, true),
            (21, true),
            (20, true),
            (19, true),
            (18, true),
            (17, true),
            (16, true),
        ] {
            assert_eq!(d1 & (1 << bit) != 0, set, "flag bit {bit}");
        }
    }
}
