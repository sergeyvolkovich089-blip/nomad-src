//! Test-only ELF64 splicing: minimal images assembled by hand so the
//! refuse-paths (and the relocation driver) run without a linker.

#![cfg(test)]

extern crate std;

use std::prelude::rust_2024::*;

/// One program header: `(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)`.
pub type Ph = (u32, u32, u64, u64, u64, u64);

/// One RELA entry.
pub struct RelaSpec {
    pub off: u64,
    pub ty: u32,
    /// The symbol index (`r_info >> 32`) — the inter-object half's input.
    pub sym: u32,
    pub addend: i64,
}

const EHDR: usize = 64;
const PHDR: usize = 56;
const RELA: usize = 24;
const SHDR: usize = 64;
const SHT_RELA: u32 = 4;

/// A minimal little-endian ELF64: one `Ehdr`, the caller's program
/// headers, zero-extended to cover every segment's file range (the
/// `elf` crate's `minimal_parse` reads exactly this prefix; `parse`
/// bounds-checks the segments against the length).
pub fn elf64(e_type: u16, entry: u64, phdrs: &[Ph]) -> Vec<u8> {
    splice(e_type, entry, phdrs, &[], false)
}

/// The same, plus a section-header table carrying one `SHT_RELA`
/// section with the caller's entries (how the relocation tests drive
/// `for_each_rela` without a linker).
pub fn elf64_with_relas(e_type: u16, entry: u64, phdrs: &[Ph], relas: &[RelaSpec]) -> Vec<u8> {
    splice(e_type, entry, phdrs, relas, true)
}

fn splice(e_type: u16, entry: u64, phdrs: &[Ph], relas: &[RelaSpec], shdrs: bool) -> Vec<u8> {
    let r_off = (EHDR + phdrs.len() * PHDR) as u64;
    let s_off = r_off + (relas.len() * RELA) as u64;
    let table_end = if shdrs { (s_off + 2 * SHDR as u64) as usize } else { r_off as usize };
    let data_end = phdrs
        .iter()
        .map(|&(_, _, off, _, filesz, _)| (off + filesz) as usize)
        .max()
        .unwrap_or(0);
    let mut v = vec![0u8; table_end.max(data_end)];
    v[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    v[4] = 2; // ELFCLASS64
    v[5] = 1; // ELFDATA2LSB
    v[6] = 1; // EV_CURRENT
    v[16..18].copy_from_slice(&e_type.to_le_bytes());
    v[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    v[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    v[24..32].copy_from_slice(&entry.to_le_bytes());
    v[32..40].copy_from_slice(&(EHDR as u64).to_le_bytes()); // e_phoff
    v[52..54].copy_from_slice(&(EHDR as u16).to_le_bytes()); // e_ehsize
    v[54..56].copy_from_slice(&(PHDR as u16).to_le_bytes()); // e_phentsize
    v[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes()); // e_phnum
    if shdrs {
        v[40..48].copy_from_slice(&s_off.to_le_bytes()); // e_shoff
        v[58..60].copy_from_slice(&(SHDR as u16).to_le_bytes()); // e_shentsize
        v[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum: NULL + RELA
        v[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx
        // shdr[0]: NULL (all zero). shdr[1]: the RELA section.
        let sh = s_off as usize + SHDR;
        v[sh + 4..sh + 8].copy_from_slice(&SHT_RELA.to_le_bytes());
        v[sh + 24..sh + 32].copy_from_slice(&r_off.to_le_bytes()); // sh_offset
        v[sh + 32..sh + 40].copy_from_slice(&((relas.len() * RELA) as u64).to_le_bytes()); // sh_size
        v[sh + 56..sh + 64].copy_from_slice(&(RELA as u64).to_le_bytes()); // sh_entsize
        for (i, &RelaSpec { off, ty, sym, addend }) in relas.iter().enumerate() {
            let p = r_off as usize + i * RELA;
            v[p..p + 8].copy_from_slice(&off.to_le_bytes());
            // r_info = (r_sym << 32) | r_type.
            v[p + 8..p + 16].copy_from_slice(&(((sym as u64) << 32) | ty as u64).to_le_bytes());
            v[p + 16..p + 24].copy_from_slice(&addend.to_le_bytes());
        }
    }
    for (i, &(ty, flags, off, vaddr, filesz, memsz)) in phdrs.iter().enumerate() {
        let p = EHDR + i * PHDR;
        v[p..p + 4].copy_from_slice(&ty.to_le_bytes());
        v[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
        v[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
        v[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
        v[p + 32..p + 40].copy_from_slice(&filesz.to_le_bytes());
        v[p + 40..p + 48].copy_from_slice(&memsz.to_le_bytes());
    }
    v
}

/// Appends one RELA entry to a `splice`d image's single `SHT_RELA`
/// section: the entry lands at the table's end (the section-header
/// table shifts down, `e_shoff` and the section's `sh_size` are fixed).
/// How the symbol-index tests extend a house image in place.
pub fn append_rela(bytes: &mut Vec<u8>, spec: RelaSpec) {
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let mut entry = [0u8; RELA];
    entry[0..8].copy_from_slice(&spec.off.to_le_bytes());
    entry[8..16].copy_from_slice(&(((spec.sym as u64) << 32) | spec.ty as u64).to_le_bytes());
    entry[16..24].copy_from_slice(&spec.addend.to_le_bytes());
    // The RELA table ends where the section headers began.
    let mut grown = bytes[..shoff].to_vec();
    grown.extend_from_slice(&entry);
    grown.extend_from_slice(&bytes[shoff..]);
    *bytes = grown;
    // e_shoff moves by one entry; shdr[1]'s size grows by one.
    let new_shoff = (shoff + RELA) as u64;
    bytes[40..48].copy_from_slice(&new_shoff.to_le_bytes());
    let sh = new_shoff as usize + SHDR; // shdr[1]
    let size = u64::from_le_bytes(bytes[sh + 32..sh + 40].try_into().unwrap()) + RELA as u64;
    bytes[sh + 32..sh + 40].copy_from_slice(&size.to_le_bytes());
}
