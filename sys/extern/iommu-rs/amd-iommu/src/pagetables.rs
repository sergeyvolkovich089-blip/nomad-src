//! IOMMU page tables.
//!
//! Two distinct formats are covered:
//!
//! * **Host (nested) tables** — section 2.2.3 "I/O Page Tables for Host
//!   Translations" (GPA-to-SPA, referenced by `DTE[Mode]`/page-table root
//!   pointer). Entries use `PR` (bit 0), accessed/dirty (bits 5/6), a
//!   3-bit **`NextLevel`** field (bits 11:9) that selects between "this
//!   entry is a page" (`000b`/`111b`) and "this entry points at the next
//!   table of level N", plus `IR`/`IW` read/write permissions at bits
//!   61/62. Large pages are expressed by a leaf at a high level, and
//!   levels may be *skipped* via `NextLevel` (figure 11).
//! * **Guest tables** — section 2.2.6 (GVA-to-GPA, rooted through the
//!   GCR3 table). These reuse the AMD64 long-mode layout: `P` (bit 0),
//!   `RW` (bit 1), `US` (bit 2), `A` (bit 5), `D` (bit 6), `PS` (bit 7),
//!   `G` (bit 8) and `NX` (bit 63), with 4- or 5-level walks.
//!
//! Walkers are closure-driven: the caller maps a physical *entry* address
//! to its current 64-bit value, keeping the crate allocation-free.
//!
//! ```
//! use amd_iommu::pagetables::{self, Format, Perm};
//!
//! // A guest (AMD64-style) 4-level tree: PML4 -> PDPT -> PD -> PT.
//! let fetch = |paddr: u64| -> u64 {
//!     match paddr {
//!         0x1000 => 0x2000 | Perm::P_RW.bits() | 1, // PML4[0] -> PDPT, present
//!         0x2000 => 0x3000 | Perm::P_RW.bits() | 1, // PDPT[0] -> PD
//!         0x3000 => 0x4000 | Perm::P_RW.bits() | 1, // PD[0] -> PT
//!         0x4000 => 0x1234_5000 | Perm::P_RW.bits() | 1, // PT[0]: 4 KiB RW page
//!         _ => 0,
//!     }
//! };
//!
//! let r = pagetables::walk(Format::V2, 4, 0x1000, 0x123, &fetch).unwrap();
//! assert_eq!(r.physical, 0x1234_5000 + 0x123);
//! assert_eq!(r.level, 1);
//! ```

use crate::bits::extract_bits;
use bitflags::bitflags;
use core::fmt;

/// Page-table format.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Format {
    /// IOMMU host (nested) tables, section 2.2.3: `NextLevel`-based walk
    /// with `IR`/`IW` permissions (bits 61/62) and no PS/NX bits.
    V1,
    /// AMD64 long-mode guest tables, section 2.2.6: PS-based leaves with
    /// `RW`/`US`/`NX` permissions.
    V2,
}

bitflags! {
    /// Page-table entry bits.
    ///
    /// The positions shared by both formats are `P`/`PR` (bit 0),
    /// accessed (bit 5), dirty (bit 6, PTE only in v1) and the `PS` bit
    /// (bit 7, v2 only — ignored in v1). Format-specific flags are
    /// grouped below; see the specification tables before using them
    /// across formats.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct Perm: u64 {
        /// Present (v1 `PR`, v2 `P`, bit 0).
        const P = 1 << 0;
        /// v2 read-write (bit 1). Ignored in v1, where effective write
        /// permission comes from `IW` (bit 62) instead.
        const RW = 1 << 1;
        /// v2 user/supervisor (bit 2): 1 = user. Ignored in v1.
        const US = 1 << 2;
        /// v1 attribute bit `U` (bit 59): passed to peripherals in ATS
        /// responses (GPA translations only).
        const U = 1 << 59;
        /// v1 force-coherent `FC` (bit 60, leaf entries).
        const FC = 1 << 60;
        /// v1 read permission `IR` (bit 61).
        const IR = 1 << 61;
        /// v1 write permission `IW` (bit 62).
        const IW = 1 << 62;
        /// Accessed (bit 5, both formats; v1 requires HDSup/HAD).
        const ACCESSED = 1 << 5;
        /// Dirty (bit 6: v2 leaf PTEs; v1 leaf PTEs with HAD=11b).
        const DIRTY = 1 << 6;
        /// Page size / large page (bit 7, v2 only; ignored by v1).
        const PS = 1 << 7;
        /// Global (bit 8, v2 only).
        const G = 1 << 8;
        /// No-execute (bit 63, v2 only; bit 63 is ignored in v1).
        const NX = 1 << 63;
        /// Combined present + read-write (v2 form).
        const P_RW = Self::P.bits() | Self::RW.bits();
    }
}

/// Mask of the `NextLevel` field (bits 11:9) of a v1 entry.
const NEXT_LEVEL_MASK: u64 = 0x7 << 9;
/// Encoding of a v1 leaf ("this entry maps a page").
const NEXT_LEVEL_LEAF: u64 = 0x7 << 9;

/// Result of a successful walk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WalkResult {
    /// Resolved system physical address.
    pub physical: u64,
    /// Leaf level (1 = 4 KiB … 6 = 64-bit space).
    pub level: u8,
    /// Leaf permission bits.
    pub perms: Perm,
    /// Leaf was a large page: level > 1 for v1 leaves, `PS` = 1 above
    /// level 1 for v2.
    pub huge: bool,
}

/// Walk error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WalkError {
    /// A non-leaf entry was not present.
    NotPresent {
        /// Level at which the walk stopped.
        level: u8,
    },
    /// The input address exceeded the table width.
    AddressTooLarge {
        /// Bits covered by the table.
        bits: u32,
    },
    /// A v1 page-directory entry pointed at the same or a higher level
    /// (malformed `NextLevel`).
    BadNextLevel {
        /// Level of the offending entry.
        level: u8,
        /// The (invalid) next-level value it referenced.
        next: u8,
    },
}

impl fmt::Display for WalkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalkError::NotPresent { level } => write!(f, "not present at level {level}"),
            WalkError::AddressTooLarge { bits } => {
                write!(f, "address exceeds {bits}-bit table width")
            }
            WalkError::BadNextLevel { level, next } => {
                write!(f, "bad NextLevel {next} at level {level}")
            }
        }
    }
}

/// Level shift for level `n` (1 = 12, 2 = 21, … 6 = 57; table 15).
const LEVEL_SHIFT: [u32; 6] = [12, 21, 30, 39, 48, 57];

/// Mask of physical address bits carried by a table entry (bits 51:12).
const PA_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Walk a host (v1) or guest (v2) page table for `iova`.
///
/// `levels` is the start level from the DTE (`Mode` for v1 host tables,
/// 4 or 5 for v2 guest tables); `root` is the physical address of the
/// top-level table (the DTE page-table root pointer for v1, the GCR3
/// entry for v2).
///
/// * v1 walks descend according to each entry's `NextLevel` field
///   (bits 11:9), so intermediate levels may be skipped (figure 11); a
///   leaf is an entry with `NextLevel` = `000b` or `111b`.
/// * v2 walks descend one level at a time and stop at level 1 or when
///   the `PS` bit (bit 7) marks a large page.
pub fn walk<F>(
    format: Format,
    levels: u8,
    root: u64,
    iova: u64,
    fetch: &F,
) -> Result<WalkResult, WalkError>
where
    F: Fn(u64) -> u64,
{
    if levels == 0 || levels as usize > LEVEL_SHIFT.len() {
        return Err(WalkError::AddressTooLarge { bits: 0 });
    }
    let top_shift = LEVEL_SHIFT[(levels - 1) as usize];
    let addr_bits = top_shift + 9;
    // v1 host tables may use 6 levels (full 64-bit space) — nothing to
    // check then; otherwise the input address must fit the tree.
    if addr_bits < 64 && iova >> addr_bits != 0 {
        return Err(WalkError::AddressTooLarge { bits: addr_bits });
    }
    let mut table = root;
    let mut level = levels;
    loop {
        let shift = LEVEL_SHIFT[(level - 1) as usize];
        // Level 6 indexes address bits 63:57 (7 bits); other levels 9.
        let hi: u8 = if shift + 8 > 63 {
            63
        } else {
            (shift + 8) as u8
        };
        let index = extract_bits(iova, hi, shift as u8);
        let entry = fetch(table + (index << 3));
        if entry & 1 == 0 {
            return Err(WalkError::NotPresent { level });
        }
        let perms = Perm::from_bits_retain(entry);
        let base = entry & PA_MASK;
        let off_mask = (1u64 << shift) - 1;
        match format {
            Format::V1 => {
                // Leaf: NextLevel (bits 11:9) = 000b or 111b.
                let next_field = entry & NEXT_LEVEL_MASK;
                if next_field == 0 || next_field == NEXT_LEVEL_LEAF {
                    return Ok(WalkResult {
                        physical: base | (iova & off_mask),
                        level,
                        perms,
                        huge: level > 1,
                    });
                }
                let next = (next_field >> 9) as u8;
                if next >= level {
                    return Err(WalkError::BadNextLevel { level, next });
                }
                table = base;
                level = next;
            }
            Format::V2 => {
                let ps = entry & Perm::PS.bits() != 0;
                if ps || level == 1 {
                    return Ok(WalkResult {
                        physical: base | (iova & off_mask),
                        level,
                        perms,
                        huge: ps && level > 1,
                    });
                }
                table = base;
                level -= 1;
            }
        }
    }
}

/// Build a v1 (host-table) present leaf entry: `PR` + `IR`/`IW`
/// permissions and `NextLevel` = 000b (a page at the current level).
#[must_use]
pub const fn v1_page(paddr: u64, read: bool, write: bool) -> u64 {
    let mut v = (paddr & PA_MASK) | Perm::P.bits();
    if read {
        v |= Perm::IR.bits();
    }
    if write {
        v |= Perm::IW.bits();
    }
    v
}

/// Build a v1 present page-directory entry pointing at the `next_level`
/// table (1..=6) located at `next` (`NextLevel` != 000b/111b).
#[must_use]
pub const fn v1_table(next: u64, next_level: u8) -> u64 {
    (next & PA_MASK) | Perm::P.bits() | (((next_level & 0x7) as u64) << 9)
}

/// Build a v2 (AMD64-style) present leaf entry.
#[must_use]
pub const fn v2_page(paddr: u64, rw: bool, user: bool) -> u64 {
    let mut v = (paddr & PA_MASK) | Perm::P.bits() | Perm::ACCESSED.bits() | Perm::DIRTY.bits();
    if rw {
        v |= Perm::RW.bits();
    }
    if user {
        v |= Perm::US.bits();
    }
    v
}

/// Build a v2 present non-leaf (next table) entry.
#[must_use]
pub const fn v2_table(next: u64) -> u64 {
    (next & PA_MASK) | Perm::P_RW.bits() | Perm::US.bits() | Perm::ACCESSED.bits()
}

/// Index of `iova` at a given level.
#[must_use]
pub const fn index_at(iova: u64, level: u8) -> usize {
    let shift = LEVEL_SHIFT[(level - 1) as usize];
    let hi: u8 = if shift + 8 > 63 {
        63
    } else {
        (shift + 8) as u8
    };
    extract_bits(iova, hi, shift as u8) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walks_v2_leaf() {
        let fetch = |p: u64| match p {
            0x1000 => v2_table(0x2000),
            0x2000 => v2_table(0x3000),
            0x3000 => v2_table(0x4000),
            0x4000 => v2_page(0x1234_5000, true, false),
            _ => 0,
        };
        let r = walk(Format::V2, 4, 0x1000, 0x123, &fetch).unwrap();
        assert_eq!(r.physical, 0x1234_5000 + 0x123);
        assert_eq!(r.level, 1);
        assert!(!r.huge);
        assert!(r.perms.contains(Perm::P | Perm::RW));
        assert!(!r.perms.contains(Perm::US));
    }

    #[test]
    fn walks_v1_huge_page() {
        // v1 host table, 2-level tree: the level-2 entry is a leaf
        // (NextLevel=000b), i.e. a 2 MiB page.
        let fetch = |p: u64| match p {
            0x1000 => v1_page(0x1_0000_0000, true, true),
            _ => 0,
        };
        // iova within the first 2 MiB so the level-2 index is 0.
        let r = walk(Format::V1, 2, 0x1000, 0x123_456, &fetch).unwrap();
        assert_eq!(r.level, 2);
        assert!(r.huge);
        assert_eq!(r.physical, 0x1_0000_0000 | (0x123_456 & 0x1f_ffff));
        assert!(r.perms.contains(Perm::IR | Perm::IW));
        // The NextLevel field of a leaf is 000b — bit 7 (PS) stays clear.
        assert_eq!(fetch(0x1000) & NEXT_LEVEL_MASK, 0);
    }

    #[test]
    fn walks_v1_skipped_level() {
        // A 4-level v1 tree whose level-4 entry jumps straight to a
        // level-1 table (NextLevel=001b), figure 11-style level skip.
        let fetch = |p: u64| match p {
            0x4000 => v1_table(0x5000, 1), // level-4 PDE -> level-1 table
            0x5000 => v1_page(0x1234_5000, true, true), // level-1 leaf
            _ => 0,
        };
        // Level-4 index selects entry 0 (iova < 512 GiB).
        let r = walk(Format::V1, 4, 0x4000, 0x123, &fetch).unwrap();
        assert_eq!(r.level, 1);
        assert!(!r.huge);
        assert_eq!(r.physical, 0x1234_5000 + 0x123);
    }

    #[test]
    fn not_present_reported() {
        let fetch = |_p: u64| 0u64;
        let e = walk(Format::V2, 4, 0x1000, 0, &fetch).unwrap_err();
        assert_eq!(e, WalkError::NotPresent { level: 4 });
    }

    #[test]
    fn v2_range_check() {
        let fetch = |_p: u64| 0u64;
        let e = walk(Format::V2, 4, 0x1000, 1u64 << 48, &fetch).unwrap_err();
        assert_eq!(e, WalkError::AddressTooLarge { bits: 48 });
    }

    #[test]
    fn v1_range_check() {
        // A 3-level v1 host table covers a 39-bit GPA space.
        let fetch = |_p: u64| 0u64;
        let e = walk(Format::V1, 3, 0x1000, 1u64 << 39, &fetch).unwrap_err();
        assert_eq!(e, WalkError::AddressTooLarge { bits: 39 });
    }

    #[test]
    fn v1_bad_next_level() {
        // A level-2 entry pointing "down" to level 2 itself is malformed.
        let fetch = |p: u64| match p {
            0x1000 => v1_table(0x2000, 2),
            _ => 0,
        };
        let e = walk(Format::V1, 2, 0x1000, 0, &fetch).unwrap_err();
        assert_eq!(e, WalkError::BadNextLevel { level: 2, next: 2 });
    }
}
