//! ACPI IVRS (I/O Virtualization Reporting Structure) — appendix A.
//!
//! The IVRS table contains:
//!
//! * one or more **IVHD** (I/O Virtualization Hardware Definition) blocks
//!   describing each IOMMU: type `10h` (legacy), `11h` (v2 features) and
//!   `40h` (mixed format — fixed and variable device entries);
//! * zero or more **IVMD** (I/O Virtualization Memory Definition) blocks
//!   (types `20h` all devices, `21h` specified device, `22h` device range).
//!
//! Device entries inside an IVHD are 4-byte (types `00h–3Fh`), 8-byte
//! (types `40h–7Fh`) or variable length (`80h–FFh`; byte 1 carries the
//! total entry length, e.g. `F0h` ACPI HID entries).
//!
//! ```
//! use amd_iommu::ivrs::{IvrsTable, Ivhd, EntryType, DeviceEntry, DeviceType};
//!
//! // Minimal IVRS: 36-byte ACPI header + IVInfo[4] + reserved[8] + a
//! // type-10h IVHD (24-byte header) with one 4-byte Select device entry.
//! static IVRS: &[u8] = &[
//!     b'I', b'V', b'R', b'S',                   // signature
//!     76, 0, 0, 0,                              // length (u32)
//!     2, 0x7A,                                  // revision, checksum
//!     b'A', b'M', b'D', b' ', b' ', b' ',       // OEM id
//!     b'I', b'V', b'R', b'S', b' ', b' ', b' ', b' ', // OEM table id
//!     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,       // OEM rev, creator id/rev
//!     0, 0, 0, 0,                               // IVInfo (offset 36)
//!     0, 0, 0, 0, 0, 0, 0, 0,                   // reserved (offset 40, 8 bytes)
//!     // IVHD type 10h at offset 48: type, flags, length = 28, DeviceID = 0x0002,
//!     0x10, 0x00, 28, 0,
//!     0x02, 0x00,
//!     // capability offset = 0x40,
//!     0x40, 0x00,
//!     // base address (u64) = 0xfed8_0000, segment = 0,
//!     0x00, 0x00, 0xd8, 0xfe, 0, 0, 0, 0, 0, 0,
//!     // IOMMU info = 0, feature reporting = 0,
//!     0, 0, 0, 0, 0, 0,
//!     // one Select device entry: DevID = 0x0bad, DTE setting = 0.
//!     0x02, 0xad, 0x0b, 0x00,
//! ];
//!
//! let ivrs = IvrsTable::new(IVRS).unwrap();
//! let hd = ivrs.ivhd_units().next().unwrap();
//! assert_eq!(hd.entry_type(), EntryType::IvhdType10);
//! assert_eq!(hd.device_id(), 0x0002);
//! assert_eq!(hd.capability_offset(), 0x40);
//! assert_eq!(hd.base_address(), 0xfed8_0000);
//! assert_eq!(hd.segment(), 0);
//! assert_eq!(hd.devices().count(), 1);
//! match hd.devices().next().unwrap() {
//!     DeviceEntry::Short { ty, device_id, dte_setting } => {
//!         assert_eq!(ty, DeviceType::Select);
//!         assert_eq!(device_id, 0x0bad);
//!         assert_eq!(dte_setting, 0);
//!     }
//!     other => panic!("unexpected {other:?}"),
//! }
//! ```

use core::fmt;

/// Error returned while interpreting an IVRS table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IvrsError {
    /// Table shorter than 44 bytes.
    TooShort {
        /// Actual length.
        len: usize,
    },
    /// Signature is not `IVRS`.
    BadSignature([u8; 4]),
    /// Header length inconsistent with buffer, or a block overruns it.
    BadLength {
        /// Claimed length.
        claimed: usize,
        /// Available bytes.
        available: usize,
    },
    /// ACPI checksum mismatch.
    BadChecksum,
}

impl fmt::Display for IvrsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IvrsError::TooShort { len } => write!(f, "IVRS table too short: {len} bytes"),
            IvrsError::BadSignature(sig) => write!(f, "bad IVRS signature: {sig:02x?}"),
            IvrsError::BadLength { claimed, available } => {
                write!(f, "bad length: claimed {claimed}, available {available}")
            }
            IvrsError::BadChecksum => write!(f, "checksum mismatch"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for IvrsError {}

/// Offset of the first block: 36-byte ACPI header + IVInfo[4] +
/// reserved[8] (AMD IOMMU spec, appendix A; Linux: IVRS_HEADER_LENGTH = 48,
/// QEMU: build_amd_iommu appends 4 + 8 bytes after the header).
const BLOCKS_OFFSET: usize = 48;

/// Fixed part of an IVHD block: 24 bytes for type 10h, 40 for 11h/40h
/// (the extra dwords are the IOMMU attributes plus the EFR register images).
const fn ivhd_header_len(ty: u8) -> usize {
    match ty {
        0x10 => 24,
        _ => 40, // 0x11 and 0x40
    }
}

/// A parsed view of the ACPI IVRS table.
#[derive(Debug, Clone, Copy)]
pub struct IvrsTable<'a> {
    raw: &'a [u8],
}

impl<'a> IvrsTable<'a> {
    /// Validate `raw` as an IVRS table.
    pub fn new(raw: &'a [u8]) -> Result<Self, IvrsError> {
        if raw.len() < BLOCKS_OFFSET {
            return Err(IvrsError::TooShort { len: raw.len() });
        }
        if raw[..4] != *b"IVRS" {
            return Err(IvrsError::BadSignature(raw[..4].try_into().unwrap()));
        }
        let total = u32::from_le_bytes(raw[4..8].try_into().expect("4 bytes")) as usize;
        if total < BLOCKS_OFFSET || total > raw.len() {
            return Err(IvrsError::BadLength {
                claimed: total,
                available: raw.len(),
            });
        }
        if raw[..total].iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
            return Err(IvrsError::BadChecksum);
        }
        Ok(IvrsTable { raw: &raw[..total] })
    }

    /// Table revision.
    #[must_use]
    pub fn revision(&self) -> u8 {
        self.raw[8]
    }

    /// ACPI checksum byte.
    #[must_use]
    pub fn checksum(&self) -> u8 {
        self.raw[9]
    }

    /// Iterate over all IVHD / IVMD blocks in declaration order.
    #[must_use]
    pub fn blocks(&self) -> BlockIter<'a> {
        BlockIter {
            bytes: &self.raw[BLOCKS_OFFSET..],
        }
    }

    /// All IVHD (hardware definition) blocks.
    pub fn ivhd_units(&self) -> impl Iterator<Item = Ivhd<'a>> {
        self.blocks().filter_map(|b| match b {
            Block::Ivhd(h) => Some(h),
            _ => None,
        })
    }

    /// All IVMD (memory definition) blocks.
    pub fn ivmd_units(&self) -> impl Iterator<Item = Ivmd<'a>> {
        self.blocks().filter_map(|b| match b {
            Block::Ivmd(m) => Some(m),
            _ => None,
        })
    }
}

/// Block type codes (appendix A, tables 88/93/97/109).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EntryType {
    /// `10h` — IVHD, legacy device entry formats.
    IvhdType10,
    /// `11h` — IVHD with EFR register images.
    IvhdType11,
    /// `40h` — IVHD mixed format (fixed and variable device entries).
    IvhdType40,
    /// `20h`–`22h` — IVMD (all devices / specified device / device range).
    Ivmd,
    /// Any other / reserved type.
    Reserved(u8),
}

impl From<u8> for EntryType {
    fn from(v: u8) -> Self {
        match v {
            0x10 => EntryType::IvhdType10,
            0x11 => EntryType::IvhdType11,
            0x20..=0x22 => EntryType::Ivmd,
            0x40 => EntryType::IvhdType40,
            other => EntryType::Reserved(other),
        }
    }
}

/// One IVRS block, borrowed from the table.
#[derive(Debug)]
pub enum Block<'a> {
    /// I/O virtualization hardware definition.
    Ivhd(Ivhd<'a>),
    /// I/O virtualization memory definition.
    Ivmd(Ivmd<'a>),
    /// Unknown block type.
    Unknown {
        /// Block type.
        ty: u8,
        /// Raw bytes.
        raw: &'a [u8],
    },
}

/// Iterator over IVRS blocks; stops on a length-inconsistent tail.
#[derive(Debug, Clone)]
pub struct BlockIter<'a> {
    bytes: &'a [u8],
}

impl<'a> Iterator for BlockIter<'a> {
    type Item = Block<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.len() < 4 {
            return None;
        }
        let ty = self.bytes[0];
        let len = u16::from_le_bytes([self.bytes[2], self.bytes[3]]) as usize;
        if len < 4 || len > self.bytes.len() {
            return None;
        }
        let (raw, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Some(match EntryType::from(ty) {
            EntryType::IvhdType10 | EntryType::IvhdType11 | EntryType::IvhdType40 => {
                Block::Ivhd(Ivhd { raw })
            }
            EntryType::Ivmd => Block::Ivmd(Ivmd { raw }),
            EntryType::Reserved(_) => Block::Unknown { ty, raw },
        })
    }
}

/// I/O Virtualization Hardware Definition block (IVHD, tables 88/93/97).
///
/// Common layout for all IVHD types:
///
/// | Offset | Size | Field                                |
/// |--------|------|--------------------------------------|
/// | 0      | 1    | Type (10h/11h/40h)                   |
/// | 1      | 1    | Flags                                |
/// | 2      | 2    | Length (block size in bytes)         |
/// | 4      | 2    | DeviceID of the IOMMU                |
/// | 6      | 2    | Capability offset                    |
/// | 8      | 8    | IOMMU base address (MMIO)            |
/// | 16     | 2    | PCI segment group                    |
/// | 18     | 2    | IOMMU info (UnitID + MSInum)         |
/// | 20     | 4    | Feature reporting (10h) / attributes (11h/40h) |
/// | 24     | 8    | EFR register image (11h/40h only)    |
/// | 32     | 8    | EFR register image 2 (11h/40h only)  |
/// | 24/40  | …    | Device entries                       |
#[derive(Debug, Clone, Copy)]
pub struct Ivhd<'a> {
    raw: &'a [u8],
}

impl<'a> Ivhd<'a> {
    /// Block type.
    #[must_use]
    pub fn entry_type(&self) -> EntryType {
        EntryType::from(self.raw[0])
    }

    /// Block flags (bit 0: HtTunEn, bit 1: PassPW, bit 2: ResPassPW,
    /// bit 3: Isoc, bit 4: IotlbSup, bit 5: Coherent, bit 6: PreFSup,
    /// bit 7: PPRSup for type 10h; bits 7:6 reserved for 11h/40h).
    #[must_use]
    pub fn flags(&self) -> u8 {
        self.raw[1]
    }

    /// Block length in bytes, including device entries.
    #[must_use]
    pub fn length(&self) -> u16 {
        u16::from_le_bytes([self.raw[2], self.raw[3]])
    }

    /// DeviceID of the IOMMU (offset 4).
    #[must_use]
    pub fn device_id(&self) -> u16 {
        u16::from_le_bytes([self.raw[4], self.raw[5]])
    }

    /// Offset in PCI capability space of the IOMMU control fields
    /// (offset 6).
    #[must_use]
    pub fn capability_offset(&self) -> u16 {
        u16::from_le_bytes([self.raw[6], self.raw[7]])
    }

    /// Base address of the IOMMU control registers in MMIO space
    /// (offset 8).
    #[must_use]
    pub fn base_address(&self) -> u64 {
        match self.raw.get(8..16) {
            Some(b) => u64::from_le_bytes(b.try_into().expect("8 bytes")),
            None => 0,
        }
    }

    /// PCI segment group number (offset 16).
    #[must_use]
    pub fn segment(&self) -> u16 {
        u16::from_le_bytes([self.raw[16], self.raw[17]])
    }

    /// IOMMU info (offset 18): MSInum (bits 4:0) and UnitID (bits 12:8).
    #[must_use]
    pub fn iommu_info(&self) -> u16 {
        u16::from_le_bytes([self.raw[18], self.raw[19]])
    }

    /// IOMMU feature reporting dword (offset 20, type 10h only —
    /// table 92: HATS, GATS, MsiNumPPR, PNBanks, PNCounters, PASmax, …).
    #[must_use]
    pub fn feature_reporting(&self) -> Option<u32> {
        if !matches!(self.entry_type(), EntryType::IvhdType10) {
            return None;
        }
        let b = self.raw.get(20..24)?;
        Some(u32::from_le_bytes(b.try_into().expect("4 bytes")))
    }

    /// IOMMU attributes dword (offset 20, types 11h/40h — tables 96/100:
    /// MsiNumPPR, PNBanks, PNCounters).
    #[must_use]
    pub fn iommu_attributes(&self) -> Option<u32> {
        if !matches!(
            self.entry_type(),
            EntryType::IvhdType11 | EntryType::IvhdType40
        ) {
            return None;
        }
        let b = self.raw.get(20..24)?;
        Some(u32::from_le_bytes(b.try_into().expect("4 bytes")))
    }

    /// Extended feature register image (offset 24, types 11h/40h only):
    /// exact copy of MMIO offset 0030h.
    #[must_use]
    pub fn efr(&self) -> Option<u64> {
        if !matches!(
            self.entry_type(),
            EntryType::IvhdType11 | EntryType::IvhdType40
        ) {
            return None;
        }
        let b = self.raw.get(24..32)?;
        Some(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    /// Extended feature register image 2 (offset 32, types 11h/40h only):
    /// exact copy of MMIO offset 01A0h.
    #[must_use]
    pub fn efr2(&self) -> Option<u64> {
        if !matches!(
            self.entry_type(),
            EntryType::IvhdType11 | EntryType::IvhdType40
        ) {
            return None;
        }
        let b = self.raw.get(32..40)?;
        Some(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    /// Device entries declared in this IVHD.
    pub fn devices(&self) -> DeviceEntryIter<'a> {
        let hdr = ivhd_header_len(self.raw[0]);
        DeviceEntryIter {
            bytes: self.raw.get(hdr..).unwrap_or(&[]),
        }
    }

    /// The DeviceIDs behind this IOMMU, as ranges with their settings.
    pub fn device_ranges(&self) -> DeviceRangeIter<'a> {
        DeviceRangeIter::new(self.devices())
    }
}

/// I/O Virtualization Memory Definition block (IVMD, types 20h–22h,
/// table 109/110).
///
/// | Offset | Size | Field                                   |
/// |--------|------|-----------------------------------------|
/// | 0      | 1    | Type (20h all / 21h device / 22h range) |
/// | 1      | 1    | Flags                                   |
/// | 2      | 2    | Length (32 bytes)                       |
/// | 4      | 2    | DeviceID (21h/22h; reserved for 20h)    |
/// | 6      | 2    | Auxiliary data (22h: end of range)      |
/// | 8      | 2    | PCI segment group (21h/22h)             |
/// | 10     | 6    | Reserved                                |
/// | 16     | 8    | Start address of the memory block       |
/// | 24     | 8    | Length of the memory block in bytes     |
#[derive(Debug, Clone, Copy)]
pub struct Ivmd<'a> {
    raw: &'a [u8],
}

impl<'a> Ivmd<'a> {
    /// Raw block type byte: `20h` all devices, `21h` one device, `22h`
    /// a device range.
    #[must_use]
    pub fn type_byte(&self) -> u8 {
        self.raw[0]
    }

    /// Block type (`20h` all devices, `21h` specified device,
    /// `22h` device range).
    #[must_use]
    pub fn entry_type(&self) -> EntryType {
        EntryType::from(self.raw[0])
    }

    /// Block flags (table 111): bit 0 Unity, bit 1 IR (readable),
    /// bit 2 IW (writeable), bit 3 ExclusionRange.
    #[must_use]
    pub fn flags(&self) -> u8 {
        self.raw[1]
    }

    /// Block length in bytes.
    #[must_use]
    pub fn length(&self) -> u16 {
        u16::from_le_bytes([self.raw[2], self.raw[3]])
    }

    /// DeviceID the block applies to (type 21h), or the first DeviceID of
    /// the range (type 22h); reserved for type 20h (offset 4).
    #[must_use]
    pub fn device_id(&self) -> u16 {
        u16::from_le_bytes([self.raw[4], self.raw[5]])
    }

    /// Auxiliary data (offset 6): the last DeviceID of the range for type
    /// 22h, reserved otherwise.
    #[must_use]
    pub fn aux_data(&self) -> u16 {
        u16::from_le_bytes([self.raw[6], self.raw[7]])
    }

    /// PCI segment group of the DeviceID(s) (offset 8; types 21h/22h).
    #[must_use]
    pub fn segment(&self) -> u16 {
        u16::from_le_bytes([self.raw[8], self.raw[9]])
    }

    /// System physical start address of the memory block (offset 16).
    #[must_use]
    pub fn base(&self) -> u64 {
        let b = self.raw.get(16..24).unwrap_or(&[0; 8]);
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        u64::from_le_bytes(a)
    }

    /// Length of the memory block in bytes (offset 24).
    #[must_use]
    pub fn length_bytes(&self) -> u64 {
        let b = self.raw.get(24..32).unwrap_or(&[0; 8]);
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        u64::from_le_bytes(a)
    }
}

/// Device entry type codes (appendix A, tables 101–108).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeviceType {
    /// `01h` — DTE setting applies to all DeviceIDs (4-byte entry).
    All,
    /// `02h` — Select: DTE setting applies to the DevID (4-byte entry).
    Select,
    /// `03h` — Start of range (4-byte entry).
    StartOfRange,
    /// `04h` — End of range (4-byte entry).
    EndOfRange,
    /// `42h` — Alias select (8-byte entry).
    AliasSelect,
    /// `43h` — Alias start of range (8-byte entry).
    AliasStartOfRange,
    /// `46h` — Extended select (8-byte entry).
    ExtendedSelect,
    /// `47h` — Extended start of range (8-byte entry).
    ExtendedStartOfRange,
    /// `48h` — Special device, e.g. IOAPIC/HPET (8-byte entry).
    Special,
    /// `F0h` — ACPI HID named device (variable-length entry).
    AcpiHid,
    /// Any other / reserved code.
    Reserved(u8),
}

impl From<u8> for DeviceType {
    fn from(v: u8) -> Self {
        match v {
            0x01 => DeviceType::All,
            0x02 => DeviceType::Select,
            0x03 => DeviceType::StartOfRange,
            0x04 => DeviceType::EndOfRange,
            0x42 => DeviceType::AliasSelect,
            0x43 => DeviceType::AliasStartOfRange,
            0x46 => DeviceType::ExtendedSelect,
            0x47 => DeviceType::ExtendedStartOfRange,
            0x48 => DeviceType::Special,
            0xf0 => DeviceType::AcpiHid,
            other => DeviceType::Reserved(other),
        }
    }
}

/// One device entry (parsed view, tables 102/103/105/108).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceEntry<'a> {
    /// 4-byte entry (types `00h–3Fh`): type, DevID and DTE setting.
    Short {
        /// Entry type.
        ty: DeviceType,
        /// DeviceID the DTE setting applies to (ignored for `All`).
        device_id: u16,
        /// DTE setting byte (table 104: Lint1Pass, Lint0Pass, SysMgt,
        /// ATCPermit, NMIPass, EIntPass, INITPass).
        dte_setting: u8,
    },
    /// 8-byte entry (types `40h–7Fh`): type, DevIDa, DTE setting and a
    /// 4-byte payload.
    Long {
        /// Entry type.
        ty: DeviceType,
        /// DeviceID the DTE setting applies to.
        device_id: u16,
        /// DTE setting byte (table 104).
        dte_setting: u8,
        /// Bytes 4..8: `DevIDb + 00h` for alias entries (42h/43h), the
        /// extended DTE setting for 46h/47h, or `Handle + DevIDb +
        /// Variety` for special devices (48h).
        payload: [u8; 4],
    },
    /// Variable-length entry (types `80h–FFh`, e.g. `F0h` ACPI HID).
    Variable {
        /// Entry type.
        ty: DeviceType,
        /// Full raw bytes of the entry (byte 1 is the entry length).
        raw: &'a [u8],
    },
}

impl DeviceEntry<'_> {
    /// DeviceID of the entry (bytes 1..3); `None` for variable entries.
    #[must_use]
    pub fn device_id(&self) -> Option<u16> {
        match self {
            DeviceEntry::Short { device_id, .. } | DeviceEntry::Long { device_id, .. } => {
                Some(*device_id)
            }
            DeviceEntry::Variable { raw, .. } => {
                raw.get(1..3).map(|b| u16::from_le_bytes([b[0], b[1]]))
            }
        }
    }

    /// DTE setting byte (byte 3); `None` for variable entries.
    #[must_use]
    pub fn dte_setting(&self) -> Option<u8> {
        match self {
            DeviceEntry::Short { dte_setting, .. } | DeviceEntry::Long { dte_setting, .. } => {
                Some(*dte_setting)
            }
            DeviceEntry::Variable { raw, .. } => raw.get(3).copied(),
        }
    }

    /// Source DeviceID (bytes 5..7) of an alias entry (42h/43h).
    #[must_use]
    pub fn source_id(&self) -> Option<u16> {
        match self {
            DeviceEntry::Long {
                ty: DeviceType::AliasSelect | DeviceType::AliasStartOfRange,
                payload,
                ..
            } => Some(u16::from_le_bytes([payload[1], payload[2]])),
            _ => None,
        }
    }

    /// Extended DTE setting (bytes 4..8) of a 46h/47h entry.
    #[must_use]
    pub fn extended_setting(&self) -> Option<u32> {
        match self {
            DeviceEntry::Long {
                ty: DeviceType::ExtendedSelect | DeviceType::ExtendedStartOfRange,
                payload,
                ..
            } => Some(u32::from_le_bytes(*payload)),
            _ => None,
        }
    }

    /// `(handle, variety)` of a 48h special-device entry; variety `01h`
    /// is an IOAPIC (handle = APIC ID), `02h` an HPET (handle = number).
    #[must_use]
    pub fn special_handle(&self) -> Option<(u8, u8)> {
        match self {
            DeviceEntry::Long {
                ty: DeviceType::Special,
                payload,
                ..
            } => Some((payload[0], payload[3])),
            _ => None,
        }
    }

    /// DeviceID (DevIDb, bytes 5..7) of a 48h special-device entry: the
    /// requester ID the IOAPIC/HPET uses for its interrupt messages. Bytes
    /// 1..3 of a 48h entry are reserved, so [`DeviceEntry::device_id`]
    /// does not name the device.
    #[must_use]
    pub fn special_device_id(&self) -> Option<u16> {
        match self {
            DeviceEntry::Long {
                ty: DeviceType::Special,
                payload,
                ..
            } => Some(u16::from_le_bytes([payload[1], payload[2]])),
            _ => None,
        }
    }
}

/// Special device of a 48h entry (table 108, Variety).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpecialDevice {
    /// `01h` — IOAPIC; the handle is its IOAPIC ID.
    IoApic(u8),
    /// `02h` — HPET; the handle is its number.
    Hpet(u8),
    /// Any other variety, with its handle.
    Other(u8, u8),
}

/// A run of DeviceIDs an IVHD puts behind its IOMMU, with what the
/// firmware says about them. Ranges (03h/04h, 43h/04h, 47h/04h) and the
/// "all devices" entry (01h) come out as one item each.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceRange {
    /// First DeviceID of the run.
    pub first: u16,
    /// Last DeviceID of the run (inclusive).
    pub last: u16,
    /// DTE setting byte (table 104).
    pub setting: u8,
    /// Requester ID the devices' requests arrive under (42h/43h).
    pub alias: Option<u16>,
    /// The device is an IOAPIC or HPET (48h).
    pub special: Option<SpecialDevice>,
}

/// DTE setting bits (table 104) and where they land in a DTE.
pub mod dte_setting {
    /// INIT interrupts pass (DTE bit 184).
    pub const INIT_PASS: u8 = 1 << 0;
    /// ExtInt interrupts pass (DTE bit 185).
    pub const EINT_PASS: u8 = 1 << 1;
    /// NMI interrupts pass (DTE bit 186).
    pub const NMI_PASS: u8 = 1 << 2;
    /// SysMgt field, two bits (DTE bits 105:104).
    pub const SYS_MGT: u8 = 0b11 << 4;
    /// LINT0 interrupts pass (DTE bit 190).
    pub const LINT0_PASS: u8 = 1 << 6;
    /// LINT1 interrupts pass (DTE bit 191).
    pub const LINT1_PASS: u8 = 1 << 7;

    /// Bits of DTE quadword 1 (bits 127:64) for a setting byte.
    #[must_use]
    pub const fn q1_bits(setting: u8) -> u64 {
        (((setting & SYS_MGT) >> 4) as u64) << (104 - 64)
    }

    /// Bits of DTE quadword 2 (bits 191:128) for a setting byte.
    #[must_use]
    pub const fn q2_bits(setting: u8) -> u64 {
        let s = setting as u64;
        (s & 0b111) << (184 - 128) | ((s >> 6) & 0b11) << (190 - 128)
    }
}

/// Iterator turning device entries into [`DeviceRange`]s.
#[derive(Debug, Clone)]
pub struct DeviceRangeIter<'a> {
    entries: DeviceEntryIter<'a>,
    /// Open range: start, setting, alias.
    open: Option<(u16, u8, Option<u16>)>,
}

impl<'a> DeviceRangeIter<'a> {
    /// Ranges of the given device entries.
    #[must_use]
    pub fn new(entries: DeviceEntryIter<'a>) -> Self {
        Self { entries, open: None }
    }
}

impl Iterator for DeviceRangeIter<'_> {
    type Item = DeviceRange;

    fn next(&mut self) -> Option<DeviceRange> {
        loop {
            let entry = self.entries.next()?;
            let id = entry.device_id().unwrap_or(0);
            let setting = entry.dte_setting().unwrap_or(0);
            let one = |alias, special| DeviceRange { first: id, last: id, setting, alias, special };
            let ty = match &entry {
                DeviceEntry::Short { ty, .. } | DeviceEntry::Long { ty, .. } | DeviceEntry::Variable { ty, .. } => *ty,
            };
            match ty {
                DeviceType::All => {
                    return Some(DeviceRange { first: 0, last: u16::MAX, setting, alias: None, special: None })
                }
                DeviceType::Select | DeviceType::ExtendedSelect | DeviceType::AcpiHid => return Some(one(None, None)),
                DeviceType::AliasSelect => return Some(one(entry.source_id(), None)),
                DeviceType::StartOfRange | DeviceType::ExtendedStartOfRange => self.open = Some((id, setting, None)),
                DeviceType::AliasStartOfRange => self.open = Some((id, setting, entry.source_id())),
                DeviceType::EndOfRange => {
                    if let Some((first, setting, alias)) = self.open.take() {
                        if first <= id {
                            return Some(DeviceRange { first, last: id, setting, alias, special: None });
                        }
                    }
                }
                DeviceType::Special => {
                    let (Some(dev), Some((handle, variety))) = (entry.special_device_id(), entry.special_handle()) else {
                        continue;
                    };
                    let special = match variety {
                        1 => SpecialDevice::IoApic(handle),
                        2 => SpecialDevice::Hpet(handle),
                        v => SpecialDevice::Other(v, handle),
                    };
                    return Some(DeviceRange { first: dev, last: dev, setting, alias: None, special: Some(special) });
                }
                DeviceType::Reserved(_) => {}
            }
        }
    }
}

/// Iterator over device entries in an IVHD.
///
/// Entry lengths follow table 101: types `00h–3Fh` occupy 4 bytes, types
/// `40h–7Fh` occupy 8 bytes, and types `80h–FFh` are variable length with
/// the total length in byte 1.
#[derive(Debug, Clone)]
pub struct DeviceEntryIter<'a> {
    bytes: &'a [u8],
}

impl<'a> Iterator for DeviceEntryIter<'a> {
    type Item = DeviceEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let first = *self.bytes.first()?;
        let ty = DeviceType::from(first);
        if first >= 0x80 {
            // Variable-length: byte 1 is the total entry length.
            let len = *self.bytes.get(1)? as usize;
            if len < 4 || len > self.bytes.len() {
                return None;
            }
            let (raw, rest) = self.bytes.split_at(len);
            self.bytes = rest;
            return Some(DeviceEntry::Variable { ty, raw });
        }
        // Fixed length per table 101: 4 bytes for 00h-3Fh, 8 for 40h-7Fh.
        let needed = if first <= 0x3f { 4 } else { 8 };
        if self.bytes.len() < needed {
            return None;
        }
        let (raw, rest) = self.bytes.split_at(needed);
        self.bytes = rest;
        let device_id = u16::from_le_bytes([raw[1], raw[2]]);
        match needed {
            4 => Some(DeviceEntry::Short {
                ty,
                device_id,
                dte_setting: raw[3],
            }),
            _ => Some(DeviceEntry::Long {
                ty,
                device_id,
                dte_setting: raw[3],
                payload: [raw[4], raw[5], raw[6], raw[7]],
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;
    use std::vec::Vec;

    fn ranges(bytes: &[u8]) -> Vec<DeviceRange> {
        DeviceRangeIter::new(DeviceEntryIter { bytes }).collect()
    }

    #[test]
    fn device_ranges_cover_every_kind() {
        let bytes = [
            0x02, 0x08, 0x00, 0x00, // select 00:01.0
            0x03, 0x00, 0x01, 0x40, // start 01:00.0, LINT0
            0x04, 0xFF, 0x01, 0x00, // end 01:1f.7
            0x42, 0x00, 0x03, 0x00, 0x00, 0xA0, 0x02, 0x00, // 03:00.0 as 02:14.0
            0x43, 0x00, 0x04, 0x00, 0x00, 0x10, 0x00, 0x00, // 04:xx as 00:02.0
            0x04, 0x07, 0x04, 0x00, // ... to 04:00.7
            0x48, 0x00, 0x00, 0xD7, 0x21, 0xA0, 0x00, 0x01, // IOAPIC 0x21 at 00:14.0
            0x48, 0x00, 0x00, 0x00, 0x00, 0xA2, 0x00, 0x02, // HPET 0 at 00:14.2
        ];
        let r = ranges(&bytes);
        assert_eq!(r.len(), 6);
        assert_eq!((r[5].first, r[5].special), (0xA2, Some(SpecialDevice::Hpet(0))));
        assert_eq!(r[0], DeviceRange { first: 8, last: 8, setting: 0, alias: None, special: None });
        assert_eq!((r[1].first, r[1].last, r[1].setting), (0x100, 0x1FF, 0x40));
        assert_eq!((r[2].first, r[2].alias), (0x300, Some(0x2A0)));
        assert_eq!((r[3].first, r[3].last, r[3].alias), (0x400, 0x407, Some(0x10)));
        assert_eq!((r[4].first, r[4].special, r[4].setting), (0xA0, Some(SpecialDevice::IoApic(0x21)), 0xD7));
    }

    #[test]
    fn special_entries_and_all() {
        let bytes = [
            0x01, 0x00, 0x00, 0x00, // all devices
            0x48, 0x00, 0x00, 0x00, 0x00, 0xA2, 0x00, 0x02, // HPET 0 at 00:14.2
        ];
        let r = ranges(&bytes);
        assert_eq!((r[0].first, r[0].last), (0, 0xFFFF));
        assert_eq!((r[1].first, r[1].special), (0xA2, Some(SpecialDevice::Hpet(0))));
    }

    #[test]
    fn dte_setting_bits_land_in_place() {
        use dte_setting::*;
        assert_eq!(q2_bits(INIT_PASS | EINT_PASS | NMI_PASS), 0b111 << 56);
        assert_eq!(q2_bits(LINT0_PASS | LINT1_PASS), 0b11 << 62);
        assert_eq!(q1_bits(SYS_MGT), 0b11 << 40);
        assert_eq!(q2_bits(SYS_MGT), 0);
    }
}
