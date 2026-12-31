//! Minimal, zero-unsafe `no_std` ELF64 inspector for extracting `PT_DYNAMIC`
//! metadata (`DT_SONAME` and `DT_NEEDED`) without pulling in external crates.

use alloc::string::String;
use alloc::vec::Vec;

use crate::FormatError;

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfDynamicInfo {
    pub is_dyn: bool,
    pub soname: Option<String>,
    pub needed: Vec<String>,
}

fn read_u16(b: &[u8], off: usize) -> Result<u16, FormatError> {
    let s = b.get(off..off + 2).ok_or(FormatError::BadElf("truncated u16"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, FormatError> {
    let s = b.get(off..off + 4).ok_or(FormatError::BadElf("truncated u32"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, FormatError> {
    let s = b.get(off..off + 8).ok_or(FormatError::BadElf("truncated u64"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

fn read_i64(b: &[u8], off: usize) -> Result<i64, FormatError> {
    Ok(read_u64(b, off)? as i64)
}

#[derive(Clone, Copy)]
struct LoadSeg {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

fn vaddr_to_offset(loads: &[LoadSeg], vaddr: u64) -> Option<usize> {
    for seg in loads {
        if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.filesz) {
            let delta = vaddr - seg.vaddr;
            return usize::try_from(seg.offset.saturating_add(delta)).ok();
        }
    }
    None
}

fn read_cstr(strtab: &[u8], off: u64) -> Result<String, FormatError> {
    let start = usize::try_from(off).map_err(|_| FormatError::BadElf("string offset overflow"))?;
    let tail = strtab.get(start..).ok_or(FormatError::BadElf("string offset out of strtab"))?;
    let end = tail.iter().position(|&b| b == 0).ok_or(FormatError::BadElf("unterminated string"))?;
    let s = core::str::from_utf8(&tail[..end]).map_err(|_| FormatError::BadElf("non-utf8 string"))?;
    if s.is_empty() || s.contains('/') || s == "." || s == ".." {
        return Err(FormatError::BadElf("invalid DT_NEEDED/DT_SONAME value"));
    }
    Ok(String::from(s))
}

/// Returns `true` if `bytes` starts with the ELF magic header.
pub fn is_elf(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == ELF_MAGIC
}

/// Inspects an ELF64 little-endian executable or shared object for `DT_SONAME` and `DT_NEEDED`.
pub fn inspect_elf64(bytes: &[u8]) -> Result<ElfDynamicInfo, FormatError> {
    if bytes.len() < 64 || !is_elf(bytes) {
        return Err(FormatError::BadElf("not an ELF64 file"));
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(FormatError::BadElf("only ELF64 little-endian is supported"));
    }
    let e_type = read_u16(bytes, 16)?;
    let is_dyn = match e_type {
        ET_DYN => true,
        ET_EXEC => false,
        _ => return Err(FormatError::BadElf("unsupported e_type")),
    };
    let e_phoff = usize::try_from(read_u64(bytes, 32)?).map_err(|_| FormatError::BadElf("phoff overflow"))?;
    let e_phentsize = read_u16(bytes, 54)? as usize;
    let e_phnum = read_u16(bytes, 56)? as usize;
    if e_phentsize < 56 || e_phnum > 128 {
        return Err(FormatError::BadElf("invalid program header table"));
    }

    let mut loads = Vec::new();
    let mut dynamic_range: Option<(usize, usize)> = None;

    for i in 0..e_phnum {
        let base = e_phoff
            .checked_add(i.checked_mul(e_phentsize).ok_or(FormatError::BadElf("phdr overflow"))?)
            .ok_or(FormatError::BadElf("phdr overflow"))?;
        let p_type = read_u32(bytes, base)?;
        let p_offset = read_u64(bytes, base + 8)?;
        let p_vaddr = read_u64(bytes, base + 16)?;
        let p_filesz = read_u64(bytes, base + 32)?;

        let end = p_offset.checked_add(p_filesz).ok_or(FormatError::BadElf("segment overflow"))?;
        if end as usize > bytes.len() {
            return Err(FormatError::BadElf("segment extends past EOF"));
        }
        match p_type {
            PT_LOAD => loads.push(LoadSeg { vaddr: p_vaddr, offset: p_offset, filesz: p_filesz }),
            PT_DYNAMIC => {
                dynamic_range = Some((p_offset as usize, end as usize));
            }
            _ => {}
        }
    }

    let Some((dyn_start, dyn_end)) = dynamic_range else {
        return Ok(ElfDynamicInfo { is_dyn, soname: None, needed: Vec::new() });
    };

    let mut strtab_va: Option<u64> = None;
    let mut strsz: Option<u64> = None;
    let mut soname_off: Option<u64> = None;
    let mut needed_offs: Vec<u64> = Vec::new();

    let mut off = dyn_start;
    while off + 16 <= dyn_end {
        let d_tag = read_i64(bytes, off)?;
        let d_val = read_u64(bytes, off + 8)?;
        off += 16;
        match d_tag {
            DT_NULL => break,
            DT_STRTAB => strtab_va = Some(d_val),
            DT_STRSZ => strsz = Some(d_val),
            DT_SONAME => soname_off = Some(d_val),
            DT_NEEDED => needed_offs.push(d_val),
            _ => {}
        }
    }

    if soname_off.is_none() && needed_offs.is_empty() {
        return Ok(ElfDynamicInfo { is_dyn, soname: None, needed: Vec::new() });
    }

    let strtab_va = strtab_va.ok_or(FormatError::BadElf("missing DT_STRTAB"))?;
    let strtab_off = vaddr_to_offset(&loads, strtab_va)
        .ok_or(FormatError::BadElf("DT_STRTAB not mapped by any PT_LOAD segment"))?;
    let strtab_slice = if let Some(sz) = strsz {
        let sz = usize::try_from(sz).map_err(|_| FormatError::BadElf("DT_STRSZ overflow"))?;
        bytes
            .get(strtab_off..strtab_off.saturating_add(sz))
            .ok_or(FormatError::BadElf("DT_STRTAB extends past EOF"))?
    } else {
        bytes.get(strtab_off..).ok_or(FormatError::BadElf("DT_STRTAB offset past EOF"))?
    };

    let soname = match soname_off {
        Some(o) => Some(read_cstr(strtab_slice, o)?),
        None => None,
    };
    let mut needed = Vec::with_capacity(needed_offs.len());
    for o in needed_offs {
        needed.push(read_cstr(strtab_slice, o)?);
    }

    Ok(ElfDynamicInfo { is_dyn, soname, needed })
}

/// Builds a minimal valid ELF64 `ET_DYN` image carrying `PT_LOAD`, `PT_DYNAMIC`,
/// `DT_STRTAB`, `DT_STRSZ`, optional `DT_SONAME`, and `DT_NEEDED` entries.
#[cfg(any(test, feature = "test-helpers"))]
pub fn build_test_elf(soname: Option<&str>, needed: &[&str], payload_tag: &[u8]) -> Vec<u8> {
    let mut strtab = Vec::new();
    strtab.push(0); // index 0 = empty string
    let soname_off = soname.map(|s| {
        let o = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        o
    });
    let mut needed_offs = Vec::with_capacity(needed.len());
    for n in needed {
        let o = strtab.len() as u64;
        strtab.extend_from_slice(n.as_bytes());
        strtab.push(0);
        needed_offs.push(o);
    }

    let mut dyn_entries: Vec<(i64, u64)> = Vec::new();
    for o in needed_offs {
        dyn_entries.push((DT_NEEDED, o));
    }
    if let Some(o) = soname_off {
        dyn_entries.push((DT_SONAME, o));
    }
    let dyn_off = 64u64 + 2 * 56; // 176
    let dyn_count = dyn_entries.len() + 3; // STRTAB, STRSZ, NULL
    let dyn_size = (dyn_count * 16) as u64;
    let strtab_off = dyn_off + dyn_size;
    let strtab_size = strtab.len() as u64;
    let total_size = strtab_off as usize + strtab.len() + payload_tag.len();

    let mut out = alloc::vec![0u8; total_size];
    // ELF64 header
    out[0..4].copy_from_slice(&ELF_MAGIC);
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    // PHDR 0: PT_LOAD covering entire file at vaddr 0
    let p0 = 64;
    out[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    out[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    out[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
    out[p0 + 16..p0 + 24].copy_from_slice(&0u64.to_le_bytes());
    out[p0 + 32..p0 + 40].copy_from_slice(&(total_size as u64).to_le_bytes());
    out[p0 + 40..p0 + 48].copy_from_slice(&(total_size as u64).to_le_bytes());

    // PHDR 1: PT_DYNAMIC
    let p1 = 64 + 56;
    out[p1..p1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    out[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
    out[p1 + 8..p1 + 16].copy_from_slice(&dyn_off.to_le_bytes());
    out[p1 + 16..p1 + 24].copy_from_slice(&dyn_off.to_le_bytes());
    out[p1 + 32..p1 + 40].copy_from_slice(&dyn_size.to_le_bytes());
    out[p1 + 40..p1 + 48].copy_from_slice(&dyn_size.to_le_bytes());

    // Dynamic entries
    dyn_entries.push((DT_STRTAB, strtab_off));
    dyn_entries.push((DT_STRSZ, strtab_size));
    dyn_entries.push((DT_NULL, 0));
    let mut cur = dyn_off as usize;
    for (tag, val) in dyn_entries {
        out[cur..cur + 8].copy_from_slice(&tag.to_le_bytes());
        out[cur + 8..cur + 16].copy_from_slice(&val.to_le_bytes());
        cur += 16;
    }

    // String table + payload tag (for distinct library versions)
    out[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(&strtab);
    let pstart = strtab_off as usize + strtab.len();
    out[pstart..pstart + payload_tag.len()].copy_from_slice(payload_tag);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf64_extracts_soname_and_needed() {
        let lib = build_test_elf(Some("libui.so"), &["libgfx.so", "libfont.so"], b"v2");
        let info = inspect_elf64(&lib).unwrap();
        assert!(info.is_dyn);
        assert_eq!(info.soname.as_deref(), Some("libui.so"));
        assert_eq!(info.needed, alloc::vec!["libgfx.so", "libfont.so"]);
    }

    #[test]
    fn elf64_rejects_bad_headers() {
        assert!(inspect_elf64(b"not an elf").is_err());
        let mut bad = build_test_elf(None, &["libx.so"], b"");
        bad[4] = 1; // ELFCLASS32
        assert!(inspect_elf64(&bad).is_err());
    }
}
