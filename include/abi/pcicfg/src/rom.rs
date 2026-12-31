//! The PCI Expansion ROM (`0x30`) and the VBIOS image behind it.
//!
//! A discrete GPU keeps its video BIOS behind the Expansion ROM base
//! address register (PCI 3.0 §6.2.5.2): address bits 31:11, the decoder
//! enable in bit 0. The size is measured the way a BAR's is — write
//! the address mask, read back, restore — and the ROM answers reads
//! only while both the enable bit and command-register memory decoding
//! are on. The device may share the decoder with a memory BAR, so the
//! ROM stays enabled only for the copy and is switched off right after
//! ([`rom_decode`]).
//!
//! The image is a chain of PCI ROM images (`0x55 0xAA`, a PCI Data
//! Structure `"PCIR"` at the pointer in `0x18`, the last image flagged
//! in the indicator byte). [`vbios_len`] walks it and reports how many
//! bytes are worth copying; [`is_atombios`] checks AMD's ATOM table
//! signature the way Linux `amdgpu_bios.c::check_atom_bios` does.

use crate::access::{ConfigWindow, REG_EXPANSION_ROM};

/// Expansion ROM register bit 0: the ROM decoder is enabled.
pub const ROM_ENABLE: u32 = 0x1;
/// Expansion ROM register: the address bits (31:11).
pub const ROM_ADDRESS_MASK: u32 = 0xFFFF_F800;
/// The largest ROM the decoder accepts: 16 MiB (the PCI spec allows
/// up to 16 MiB; real GPUs carry 64 KiB..1 MiB).
pub const ROM_MAX_SIZE: u64 = 16 << 20;

/// An assigned Expansion ROM window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RomBar {
    /// The assigned base (address bits only).
    pub base: u64,
    /// The size measured by the probe.
    pub size: u64,
    /// Whether the decoder was enabled when probed.
    pub enabled: bool,
}

/// Probes the Expansion ROM register: base, size and enable state.
/// The register is restored bit-exact. `None` for an absent function,
/// an unimplemented ROM (size 0), an unassigned one (base 0) or a size
/// past [`ROM_MAX_SIZE`]. Run it against a quiescent function — the
/// probe briefly writes the address mask.
pub fn expansion_rom<W: ConfigWindow + ?Sized>(
    w: &mut W,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<RomBar> {
    if w.read32(bus, device, function, 0) & 0xFFFF == 0xFFFF {
        return None;
    }
    let original = w.read32(bus, device, function, REG_EXPANSION_ROM);
    // The probe writes the address mask with the enable bit off: a
    // decoder must not answer at the probe pattern.
    w.write32(bus, device, function, REG_EXPANSION_ROM, ROM_ADDRESS_MASK);
    let probed = w.read32(bus, device, function, REG_EXPANSION_ROM) & ROM_ADDRESS_MASK;
    w.write32(bus, device, function, REG_EXPANSION_ROM, original);
    if probed == 0 {
        return None; // no ROM implemented
    }
    let size = (!probed).wrapping_add(1) as u64;
    let base = (original & ROM_ADDRESS_MASK) as u64;
    if base == 0 || size > ROM_MAX_SIZE || base % size != 0 {
        return None;
    }
    Some(RomBar { base, size, enabled: original & ROM_ENABLE != 0 })
}

/// Switches the ROM decoder on or off, keeping the assigned address.
pub fn rom_decode<W: ConfigWindow + ?Sized>(
    w: &mut W,
    bus: u8,
    device: u8,
    function: u8,
    on: bool,
) {
    let word = w.read32(bus, device, function, REG_EXPANSION_ROM);
    let next = if on { word | ROM_ENABLE } else { word & !ROM_ENABLE };
    w.write32(bus, device, function, REG_EXPANSION_ROM, next);
}

/// The code type of the x86 legacy image (PCIR offset `0x14`).
pub const ROM_CODE_X86: u8 = 0x00;
/// The code type of the UEFI image.
pub const ROM_CODE_EFI: u8 = 0x03;

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

/// One image of the ROM chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RomImage {
    /// The image's offset inside the ROM.
    pub offset: usize,
    /// The image's length (PCIR, in bytes).
    pub len: usize,
    /// The PCIR code type ([`ROM_CODE_X86`], [`ROM_CODE_EFI`], ...).
    pub code_type: u8,
    /// PCIR vendor / device ids.
    pub vendor: u16,
    pub device: u16,
}

/// Walks the ROM chain and calls `visit` per image; returns the bytes
/// covered by the chain (the copy length), `None` if the first image
/// is not a PCI ROM image at all.
pub fn walk_images(rom: &[u8], mut visit: impl FnMut(RomImage)) -> Option<usize> {
    let mut offset = 0usize;
    let mut first = true;
    // At most 16 images: real GPUs carry two (legacy + UEFI).
    for _ in 0..16 {
        let image = rom.get(offset..)?;
        if le16(image, 0)? != 0xAA55 {
            return if first { None } else { Some(offset) };
        }
        let pcir = le16(image, 0x18)? as usize;
        if image.get(pcir..pcir + 4)? != b"PCIR" {
            return if first { None } else { Some(offset) };
        }
        let vendor = le16(image, pcir + 4)?;
        let device = le16(image, pcir + 6)?;
        let len = le16(image, pcir + 0x10)? as usize * 512;
        let code_type = *image.get(pcir + 0x14)?;
        let indicator = *image.get(pcir + 0x15)?;
        if len == 0 {
            return if first { None } else { Some(offset) };
        }
        visit(RomImage { offset, len, code_type, vendor, device });
        first = false;
        offset = offset.checked_add(len)?.min(rom.len());
        if indicator & 0x80 != 0 || offset >= rom.len() {
            return Some(offset);
        }
    }
    Some(offset)
}

/// The number of ROM bytes worth copying (the whole image chain), or
/// `None` if `rom` does not start with a PCI ROM image.
pub fn vbios_len(rom: &[u8]) -> Option<usize> {
    walk_images(rom, |_| {})
}

/// Whether the image carries AMD's ATOM BIOS tables: `0x55 0xAA` at the
/// start, the ATOM ROM header pointer at `0x48`, and `"ATOM"` (or the
/// byte-swapped `"MOTA"`) four bytes into that header.
pub fn is_atombios(rom: &[u8]) -> bool {
    if le16(rom, 0) != Some(0xAA55) {
        return false;
    }
    let Some(header) = le16(rom, 0x48) else {
        return false;
    };
    let at = header as usize + 4;
    matches!(rom.get(at..at + 4), Some(b"ATOM") | Some(b"MOTA"))
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    extern crate std;

    use super::*;
    use crate::access::EcamImage;
    use std::vec::Vec;

    /// A ROM register that answers the probe like silicon: only the
    /// address bits above the size stick.
    struct Rom {
        word: u32,
        size: u32,
    }

    impl ConfigWindow for Rom {
        fn read32(&self, _b: u8, _d: u8, _f: u8, off: u16) -> u32 {
            match off {
                0 => 0x67DF_1002,
                REG_EXPANSION_ROM => self.word,
                _ => 0,
            }
        }
        fn write32(&mut self, _b: u8, _d: u8, _f: u8, off: u16, v: u32) {
            if off == REG_EXPANSION_ROM {
                let writable = !(self.size - 1) & ROM_ADDRESS_MASK | ROM_ENABLE;
                self.word = v & writable;
            }
        }
    }

    #[test]
    fn the_rom_probe_measures_and_restores() {
        let mut rom = Rom { word: 0xFE00_0000, size: 128 << 10 };
        let bar = expansion_rom(&mut rom, 0, 0, 0).unwrap();
        assert_eq!(bar, RomBar { base: 0xFE00_0000, size: 128 << 10, enabled: false });
        assert_eq!(rom.word, 0xFE00_0000, "restored");
        rom_decode(&mut rom, 0, 0, 0, true);
        assert_eq!(rom.word, 0xFE00_0001);
        rom_decode(&mut rom, 0, 0, 0, false);
        assert_eq!(rom.word, 0xFE00_0000);
    }

    #[test]
    fn no_rom_or_an_unassigned_rom_is_none() {
        let mut img = EcamImage::new();
        img.add_function(0, 3, 0, 0x1234, 0x1111, 0x0300_00);
        assert_eq!(expansion_rom(&mut img, 0, 3, 0), None, "the register reads 0");
        let mut rom = Rom { word: 0, size: 64 << 10 };
        assert_eq!(expansion_rom(&mut rom, 0, 0, 0), None, "base 0");
        assert_eq!(expansion_rom(&mut img, 0, 9, 0), None, "absent function");
    }

    fn image(len_blocks: u16, code: u8, last: bool, atom: bool) -> Vec<u8> {
        let mut v = std::vec![0u8; len_blocks as usize * 512];
        v[0] = 0x55;
        v[1] = 0xAA;
        v[0x18] = 0x80; // PCIR at 0x80
        v[0x80..0x84].copy_from_slice(b"PCIR");
        v[0x84..0x86].copy_from_slice(&0x1002u16.to_le_bytes());
        v[0x86..0x88].copy_from_slice(&0x67DFu16.to_le_bytes());
        v[0x90..0x92].copy_from_slice(&len_blocks.to_le_bytes());
        v[0x94] = code;
        v[0x95] = if last { 0x80 } else { 0 };
        if atom {
            v[0x48..0x4A].copy_from_slice(&0x0100u16.to_le_bytes());
            v[0x104..0x108].copy_from_slice(b"ATOM");
        }
        v
    }

    #[test]
    fn the_chain_covers_legacy_and_efi_images() {
        let mut rom = image(2, ROM_CODE_X86, false, true);
        rom.extend(image(1, ROM_CODE_EFI, true, false));
        rom.extend(std::vec![0xFFu8; 4096]); // the rest of the ROM BAR
        let mut seen = Vec::new();
        assert_eq!(walk_images(&rom, |i| seen.push(i)), Some(1536));
        assert_eq!(seen.len(), 2);
        assert_eq!((seen[0].offset, seen[0].code_type), (0, ROM_CODE_X86));
        assert_eq!((seen[1].offset, seen[1].len, seen[1].code_type), (1024, 512, ROM_CODE_EFI));
        assert_eq!(vbios_len(&rom), Some(1536));
        assert!(is_atombios(&rom));
    }

    #[test]
    fn garbage_is_not_a_rom() {
        assert_eq!(vbios_len(&[0xFF; 1024]), None);
        assert_eq!(vbios_len(&[]), None);
        assert!(!is_atombios(&image(1, 0, true, false)));
        let mut cut = image(4, 0, true, true);
        cut.truncate(700);
        assert_eq!(vbios_len(&cut), Some(700), "a short read stops at the end");
    }
}
