//! Interrupt remapping table entry (IRTE) — section 2.2.5, figure 15 /
//! table 20.
//!
//! The basic (non-GA) IRTE is a 32-bit entry; the remapping table it lives
//! in is pointed to by the DTE `IV` / `IntCtl` / `IntTabLen` / interrupt
//! table root pointer fields. The entry is 4-byte aligned; when the GA
//! (128-bit) IRTE format is enabled the same low dword layout is used for
//! the remapped (non-guest) case.
//!
//! Basic format (dword 0):
//!
//! | Bits    | Field                                  |
//! |---------|----------------------------------------|
//! | 0       | `RemapEn` — interrupt is remapped      |
//! | 1       | `SupIOPF` — suppress IO_PAGE_FAULT log |
//! | 4:2     | `IntType` — fixed / arbitrated         |
//! | 5       | `RqEoi` — EOI cycle required           |
//! | 6       | `DM` — destination mode                |
//! | 7       | `GuestMode` (must be 0 in this format) |
//! | 15:8    | `Destination` — APIC ID                |
//! | 23:16   | `Vector`                               |
//!
//! ```
//! use amd_iommu::irte::{Irte, IntType};
//!
//! let irte = Irte::new()
//!     .with_remap_enable(true)
//!     .with_int_type(IntType::Fixed)
//!     .with_destination_mode(false)
//!     .with_destination(0x0a)
//!     .with_vector(0x51);
//!
//! let words: [u32; 4] = irte.words();
//! assert_eq!(words[0] & 1, 1);               // RemapEn
//! assert_eq!((words[0] >> 4) & 0x7, 0);      // IntType = Fixed
//! assert_eq!((words[0] >> 15) & 1, 0);       // DM = physical
//! assert_eq!((words[0] >> 8) & 0xff, 0x0a);  // Destination
//! assert_eq!((words[0] >> 16) & 0xff, 0x51); // Vector
//! ```

use zerocopy::FromBytes;

/// Interrupt type (`IntType`, bits 4:2).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum IntType {
    /// `000b` — fixed interrupt.
    #[default]
    Fixed,
    /// `001b` — arbitrated interrupt.
    Arbitrated,
    /// `010b`–`111b` — reserved encodings.
    Reserved(u8),
}

impl IntType {
    /// Decode from the raw 3-bit field.
    #[must_use]
    pub const fn from_bits(v: u8) -> Self {
        match v & 0x7 {
            0 => IntType::Fixed,
            1 => IntType::Arbitrated,
            other => IntType::Reserved(other),
        }
    }

    /// Raw 3-bit encoding.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            IntType::Fixed => 0,
            IntType::Arbitrated => 1,
            IntType::Reserved(v) => v & 0x7,
        }
    }
}

/// One interrupt remapping table entry.
///
/// The architecturally defined fields all live in dword 0; dwords 1..3 are
/// reserved in the basic format (used only by the guest-vAPIC formats).
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    zerocopy::FromBytes,
    zerocopy::Immutable,
    zerocopy::KnownLayout,
)]
#[repr(C)]
pub struct Irte {
    /// Dword 0: RemapEn, SupIOPF, IntType, RqEoi, DM, GuestMode,
    /// Destination, Vector.
    pub d0: u32,
    /// Dword 1 (reserved in the basic format).
    pub d1: u32,
    /// Dword 2 (reserved in the basic format).
    pub d2: u32,
    /// Dword 3 (reserved in the basic format).
    pub d3: u32,
}

impl Irte {
    /// A zeroed entry.
    #[must_use]
    pub const fn new() -> Self {
        Irte {
            d0: 0,
            d1: 0,
            d2: 0,
            d3: 0,
        }
    }

    /// Remap enable (bit 0): 1 = the interrupt is remapped,
    /// 0 = the interrupt is target aborted.
    #[must_use]
    pub const fn remap_enable(&self) -> bool {
        self.d0 & 1 != 0
    }

    /// Alias of [`Self::remap_enable`].
    #[must_use]
    pub const fn valid(&self) -> bool {
        self.remap_enable()
    }

    /// Set the remap-enable bit.
    #[must_use]
    pub const fn with_remap_enable(mut self, v: bool) -> Self {
        self.d0 = (self.d0 & !1) | (v as u32);
        self
    }

    /// Suppress IO_PAGE_FAULT logging (SupIOPF, bit 1).
    #[must_use]
    pub const fn sup_iopf(&self) -> bool {
        self.d0 & (1 << 1) != 0
    }

    /// Set SupIOPF.
    #[must_use]
    pub const fn with_sup_iopf(mut self, v: bool) -> Self {
        self.d0 = (self.d0 & !(1 << 1)) | ((v as u32) << 1);
        self
    }

    /// Interrupt type (IntType, bits 4:2).
    #[must_use]
    pub const fn int_type(&self) -> IntType {
        IntType::from_bits((self.d0 >> 2) as u8)
    }

    /// Set the interrupt type.
    #[must_use]
    pub const fn with_int_type(mut self, ty: IntType) -> Self {
        self.d0 = (self.d0 & !(0x7 << 2)) | (((ty.bits() & 0x7) as u32) << 2);
        self
    }

    /// Request EOI (RqEoi, bit 5).
    #[must_use]
    pub const fn rq_eoi(&self) -> bool {
        self.d0 & (1 << 5) != 0
    }

    /// Set RqEoi.
    #[must_use]
    pub const fn with_rq_eoi(mut self, v: bool) -> Self {
        self.d0 = (self.d0 & !(1 << 5)) | ((v as u32) << 5);
        self
    }

    /// Destination mode (DM, bit 6): `false` = physical, `true` = logical.
    #[must_use]
    pub const fn destination_mode(&self) -> bool {
        self.d0 & (1 << 6) != 0
    }

    /// Set the destination mode.
    #[must_use]
    pub const fn with_destination_mode(mut self, logical: bool) -> Self {
        self.d0 = (self.d0 & !(1 << 6)) | ((logical as u32) << 6);
        self
    }

    /// Guest mode (GuestMode, bit 7): must be zero in the basic format.
    #[must_use]
    pub const fn guest_mode(&self) -> bool {
        self.d0 & (1 << 7) != 0
    }

    /// Destination APIC ID (bits 15:8).
    #[must_use]
    pub const fn destination(&self) -> u8 {
        ((self.d0 >> 8) & 0xff) as u8
    }

    /// Set the destination APIC ID.
    #[must_use]
    pub const fn with_destination(mut self, dst: u8) -> Self {
        self.d0 = (self.d0 & !0xff_00) | ((dst as u32) << 8);
        self
    }

    /// Interrupt vector (bits 23:16).
    #[must_use]
    pub const fn vector(&self) -> u8 {
        ((self.d0 >> 16) & 0xff) as u8
    }

    /// Set the interrupt vector.
    #[must_use]
    pub const fn with_vector(mut self, vector: u8) -> Self {
        self.d0 = (self.d0 & !(0xff << 16)) | ((vector as u32) << 16);
        self
    }

    /// Raw words.
    #[must_use]
    pub const fn words(&self) -> [u32; 4] {
        [self.d0, self.d1, self.d2, self.d3]
    }

    /// Interpret `bytes` as an IRTE (returns `None` when too short).
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<&Irte> {
        Irte::ref_from_bytes(bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irte_roundtrip() {
        let irte = Irte::new()
            .with_remap_enable(true)
            .with_int_type(IntType::Arbitrated)
            .with_rq_eoi(true)
            .with_destination_mode(true)
            .with_destination(0x2a)
            .with_vector(0x51);
        assert!(irte.remap_enable());
        assert_eq!(irte.int_type(), IntType::Arbitrated);
        assert!(irte.rq_eoi());
        assert!(irte.destination_mode());
        assert_eq!(irte.destination(), 0x2a);
        assert_eq!(irte.vector(), 0x51);
        // Wire layout of dword 0.
        let d0 = irte.d0;
        assert_eq!(d0 & 1, 1);
        assert_eq!((d0 >> 2) & 0x7, 1);
        assert_eq!((d0 >> 5) & 1, 1);
        assert_eq!((d0 >> 6) & 1, 1);
        assert_eq!((d0 >> 8) & 0xff, 0x2a);
        assert_eq!((d0 >> 16) & 0xff, 0x51);
        // Reserved dword positions stay zero.
        assert_eq!(irte.words()[1], 0);
        assert_eq!(irte.words()[2], 0);
        assert_eq!(irte.words()[3], 0);
    }

    #[test]
    fn reserved_int_type_roundtrip() {
        let irte = Irte::new().with_int_type(IntType::Reserved(0b101));
        assert_eq!(irte.int_type(), IntType::Reserved(0b101));
        assert_eq!((irte.d0 >> 2) & 0x7, 0b101);
    }
}
