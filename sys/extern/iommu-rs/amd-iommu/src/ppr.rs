//! Peripheral page request (PPR) log entries — section 2.6.3, figure 74 /
//! table 74.
//!
//! PAGE_SERVICE_REQUEST entries are 128 bits:
//!
//! * dword 0: `DeviceID` (15:0), `PASID[15:0]` (31:16).
//! * dword 1: `PPRCode` (31:28), reserved (27:25), `GN` (24), `RZ` (23),
//!   `US` (22), `WP` (21), reserved (20:19), `RP` (18), `NX` (17),
//!   reserved (16:14), `PASID[19:16]` (13:10), `PPRtag` (9:0).
//! * dword 2: `Address[31:12]` (31:12).
//! * dword 3: `Address[63:32]`.
//!
//! ```
//! use amd_iommu::ppr::{PprEntry, PprCode};
//!
//! let e = PprEntry {
//!     device_id: 0x1234,
//!     pasid: 0x1_0405,
//!     ppr_tag: 0x107,
//!     addr: 0x1234_5000,
//!     ..PprEntry::default()
//! };
//! let words = e.words();
//! assert_eq!((words[1] >> 28) & 0xf, PprCode::PAGE_SERVICE_REQUEST.0 as u32);
//! assert_eq!(words[0] & 0xffff, 0x1234);
//! assert_eq!(words[0] >> 16, 0x0405);          // PASID[15:0]
//! assert_eq!((words[1] >> 10) & 0xf, 0x1);     // PASID[19:16]
//! assert_eq!(words[1] & 0x3ff, 0x107);         // PPRtag[9:0]
//! ```

/// PPR log entry codes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PprCode(pub u8);

impl PprCode {
    /// PAGE_SERVICE_REQUEST (0001b).
    pub const PAGE_SERVICE_REQUEST: PprCode = PprCode(0x1);

    /// Extract from dword 1.
    #[must_use]
    pub const fn from_dword1(d: u32) -> Self {
        PprCode((d >> 28) as u8)
    }
}

/// A PAGE_SERVICE_REQUEST PPR log entry (figure 74, table 74).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PprEntry {
    /// DeviceID of the requester.
    pub device_id: u16,
    /// PASID of the request (20 bits; valid only when `gn` is set).
    pub pasid: u32,
    /// PPR tag echoed by the COMPLETE_PPR_REQUEST command
    /// (bits 9:0: bit 9 is the PRI L bit, bits 8:0 the PRG index).
    pub ppr_tag: u16,
    /// Requested guest address.
    pub addr: u64,
    /// GN: guest/nested — GVA request, PASID is valid.
    pub gn: bool,
    /// RZ: reserved bit not zero or reserved encoding.
    pub rz: bool,
    /// US: user (vs supervisor) access requested.
    pub user: bool,
    /// WP: write permission requested.
    pub write: bool,
    /// RP: read permission requested.
    pub read: bool,
    /// NX: no-execute handling requested (0 = instruction fetches are
    /// treated as reads).
    pub nx: bool,
}

impl PprEntry {
    /// Encode into the four dwords of the log entry.
    #[must_use]
    pub const fn words(&self) -> [u32; 4] {
        let d0 = (self.device_id as u32) | ((self.pasid & 0xffff) << 16);
        let d1 = (PprCode::PAGE_SERVICE_REQUEST.0 as u32) << 28
            | ((self.gn as u32) << 24)
            | ((self.rz as u32) << 23)
            | ((self.user as u32) << 22)
            | ((self.write as u32) << 21)
            | ((self.read as u32) << 18)
            | ((self.nx as u32) << 17)
            | (((self.pasid >> 16) & 0xf) << 10)
            | (self.ppr_tag as u32 & 0x3ff);
        let d2 = (((self.addr >> 12) as u32) & 0xf_ffff) << 12;
        let d3 = (self.addr >> 32) as u32;
        [d0, d1, d2, d3]
    }

    /// Decode from raw dwords (PAGE_SERVICE_REQUEST format).
    #[must_use]
    pub const fn from_words(words: [u32; 4]) -> Self {
        PprEntry {
            device_id: (words[0] & 0xffff) as u16,
            pasid: (words[0] >> 16) | (((words[1] >> 10) & 0xf) << 16),
            ppr_tag: (words[1] & 0x3ff) as u16,
            addr: ((words[3] as u64) << 32) | ((words[2] as u64) & 0xffff_f000),
            gn: words[1] & (1 << 24) != 0,
            rz: words[1] & (1 << 23) != 0,
            user: words[1] & (1 << 22) != 0,
            write: words[1] & (1 << 21) != 0,
            read: words[1] & (1 << 18) != 0,
            nx: words[1] & (1 << 17) != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppr_roundtrip() {
        let e = PprEntry {
            device_id: 0x0bad,
            pasid: 0x9_a5a5,
            ppr_tag: 0x1ff,
            addr: 0x1234_5678_9000,
            gn: true,
            rz: true,
            user: true,
            write: true,
            read: true,
            nx: true,
        };
        let w = e.words();
        assert_eq!(PprCode::from_dword1(w[1]), PprCode::PAGE_SERVICE_REQUEST);
        assert_eq!(w[0] & 0xffff, 0x0bad);
        assert_eq!(w[0] >> 16, 0xa5a5); // PASID[15:0]
        assert_eq!((w[1] >> 10) & 0xf, 0x9); // PASID[19:16]
        assert_eq!(w[1] & 0x3ff, 0x1ff); // PPRtag
                                         // Flag bits: GN 24, RZ 23, US 22, WP 21, RP 18, NX 17.
        for bit in [24u32, 23, 22, 21, 18, 17] {
            assert_ne!(w[1] & (1 << bit), 0, "flag bit {bit} not set");
        }
        // Reserved positions (27:25, 20:19, 16:14) must stay clear.
        assert_eq!(w[1] & (0x7 << 25), 0);
        assert_eq!(w[1] & (0x3 << 19), 0);
        assert_eq!(w[1] & (0x7 << 14), 0);
        // Address across dwords 2/3.
        assert_eq!(w[2] >> 12, 0x56789);
        assert_eq!(w[3], 0x1234);
        let back = PprEntry::from_words(w);
        assert_eq!(back.device_id, 0x0bad);
        assert_eq!(back.pasid, 0x9_a5a5);
        assert_eq!(back.ppr_tag, 0x1ff);
        assert_eq!(back.addr, 0x1234_5678_9000);
        assert!(back.gn && back.rz && back.user && back.write && back.read && back.nx);
    }

    #[test]
    fn pasid_bit_19_roundtrip() {
        // Regression: the PASID[19:16] field is 4 bits wide (dword 1 bits
        // 13:10) and must not lose its top bit.
        let e = PprEntry {
            device_id: 1,
            pasid: 0xf_0001,
            ppr_tag: 0,
            ..PprEntry::default()
        };
        let back = PprEntry::from_words(e.words());
        assert_eq!(back.pasid, 0xf_0001);
    }
}
