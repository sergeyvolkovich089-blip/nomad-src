//! The dynamic-table parser: the `PT_DYNAMIC` view of an ELF64 shared
//! object — the loader-grade plane (works with no section headers at
//! all), one refusal per lying shape.
//!
//! `elfobj` owns the *program-header* view ([`elfobj::parse`]); this
//! module owns everything the dynamic linker reads past it: `DT_SONAME`,
//! `DT_NEEDED`, the dynsym/strtab geometry (sized by `DT_HASH`'s
//! `nchain`, falling back to an `SHT_DYNSYM` section), and the
//! relocation tables (`DT_RELA` + `DT_JMPREL`, the REL form refused).
//!
//! Every address the table names is bounds-checked against the image's
//! own `PT_LOAD` file ranges ([`va_range`]) — a crafted `DT_SYMTAB`
//! cannot walk the parse outside the file it came from.

use alloc::string::String;
use alloc::vec::Vec;

use elf::abi::{
    DT_HASH, DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_JMPREL, DT_NEEDED, DT_NULL, DT_PLTREL, DT_PLTRELSZ, DT_RELA, DT_RELAENT,
    DT_RELASZ, DT_SONAME, DT_STRSZ, DT_STRTAB, DT_SYMENT, DT_SYMTAB, DT_TEXTREL, SHT_DYNSYM,
};
use elf::endian::LittleEndian;
use elf::file::Class;
use elf::string_table::StringTable;
use elf::symbol::SymbolTable;
use elf::ElfBytes;

use elfobj::{Image, reloc::Rela};

/// The dynamic tables of one shared object, sliced straight out of the
/// file bytes the source handed over (zero copy — the borrow is
/// [`crate::SharedSource`]'s contract).
pub struct Dynamic<'a> {
    /// `DT_SONAME` — the dedup key of the link map (absent: the path).
    pub soname: Option<String>,
    /// `DT_NEEDED` names, in table order (bounded by [`MAX_NEEDED`]).
    pub needed: Vec<String>,
    /// The dynamic symbol table (`DT_SYMTAB`, sized — see [`Dynamic::parse`]).
    symtab: SymbolTable<'a, LittleEndian>,
    /// The dynamic string table (`DT_STRTAB`/`DT_STRSZ`).
    strtab: StringTable<'a>,
    /// The `DT_RELA` table's entries (the data plane: `RELATIVE`,
    /// `GLOB_DAT`, the TLS trio), in table order.
    pub relas: Vec<Rela>,
    /// The `DT_JMPREL` table's entries (the PLT plane — `JUMP_SLOT`s,
    /// bound eagerly like the data plane).
    pub jmprel: Vec<Rela>,
    /// `DT_INIT` — the legacy constructor (a link-time address).
    pub init: Option<u64>,
    /// `DT_INIT_ARRAY` + `DT_INIT_ARRAYSZ` — (link-time address,
    /// entry count). The entries are read after relocation (they are
    /// `RELATIVE` targets), so only the geometry is checked here.
    pub init_array: Option<(u64, u64)>,
}

/// `DT_SYMENT` — the one entry size this parser speaks (Elf64_Sym).
pub const SYMENT: u64 = 24;
/// `DT_RELAENT` — likewise (Elf64_Rela).
pub const RELAENT: u64 = 24;
/// How many dynamic entries a sane object carries (fail-closed past it).
pub const MAX_DYNAMIC_ENTRIES: usize = 64;
/// How many `DT_NEEDED` entries one object may carry.
pub const MAX_NEEDED: usize = 16;
/// How many relocations one object may carry (both tables together). Each
/// is 24 bytes of the file, so the file's size is the real bound; a large
/// Rust or C++ library has hundreds of thousands.
pub const MAX_RELAS: usize = 1 << 22;
/// How many dynamic symbols one object may carry (the sizing sources
/// may not claim more).
pub const MAX_SYMS: usize = 65_536;
/// How many `DT_INIT_ARRAY` entries one object may carry.
pub const MAX_INITS: u64 = 1024;
/// `DT_PLTREL` must name `DT_RELA` — the REL packing is a refusal.
pub const DT_RELA_TAG: u64 = DT_RELA as u64;
/// `DF_TEXTREL` (the `DT_FLAGS` bit) — text relocations refuse either
/// way they are spelled.
pub const DF_TEXTREL: u64 = 0x4;
/// `DT_FLAGS`.
const DT_FLAGS: i64 = 30;
/// `DT_GNU_HASH` (present only as the sizing source this parser does
/// not speak — see the refusal below).
const DT_GNU_HASH: i64 = 0x6fff_fef5;

/// One symbol's link-time facts (the export recorder's input).
#[derive(Clone, Copy, Debug)]
pub struct SymFact<'a> {
    pub name: &'a str,
    pub value: u64,
    pub size: u64,
    /// `STB_*` (0 local, 1 global, 2 weak).
    pub bind: u8,
    /// `STT_*` (2 function, 6 TLS — the export recorder's two kinds).
    pub sym_type: u8,
    /// The defining section index — 0 is `SHN_UNDEF` (an import).
    pub shndx: u16,
    pub visibility: u8,
}

impl<'a> Dynamic<'a> {
    /// Parses the dynamic view of `bytes` (whose program-header view is
    /// `image`). Refuses: no `PT_DYNAMIC` (a self-contained image is
    /// SRV.Link's v1 load, not a dlopen), `DT_TEXTREL`/`DF_TEXTREL`,
    /// wrong `DT_SYMENT`/`DT_RELAENT`, the REL PLT packing, missing
    /// strtab/symtab, an unsizable symbol table (neither `DT_HASH` nor
    /// an `SHT_DYNSYM` section — a GNU-hash-only stripped object is the
    /// named seam), and any range the image's file-backed segments
    /// cannot cover.
    pub fn parse(bytes: &'a [u8], image: &Image) -> Result<Self, &'static str> {
        let elf =
            ElfBytes::<LittleEndian>::minimal_parse(bytes).map_err(|_| "elf: malformed image")?;
        let table = elfobj::dynamic_table(bytes)?
            .ok_or("shared: no PT_DYNAMIC (not a dynamic object)")?;

        // One bounded pass over the entries — the pair list every later
        // lookup consults.
        let mut entries: Vec<(i64, u64)> = Vec::new();
        for dyn_ in table.iter() {
            if dyn_.d_tag == DT_NULL {
                break;
            }
            if entries.len() == MAX_DYNAMIC_ENTRIES {
                return Err("shared: dynamic table too large");
            }
            entries.push((dyn_.d_tag, dyn_.d_val()));
        }

        // The refusals that are about *what the object asks for* rather
        // than where its tables live.
        if entries.iter().any(|&(tag, _)| tag == DT_TEXTREL) {
            return Err("shared: DT_TEXTREL (text relocations)");
        }
        for &(tag, val) in &entries {
            if tag == DT_FLAGS && val & DF_TEXTREL != 0 {
                return Err("shared: DF_TEXTREL (text relocations)");
            }
            if tag == DT_SYMENT && val != SYMENT {
                return Err("shared: DT_SYMENT is not Elf64_Sym");
            }
            if tag == DT_RELAENT && val != RELAENT {
                return Err("shared: DT_RELAENT is not Elf64_Rela");
            }
            if tag == DT_PLTREL && val != DT_RELA as u64 {
                return Err("shared: DT_PLTREL packs REL, not RELA");
            }
        }

        // The strtab/symtab geometry.
        let strtab_va = find(&entries, DT_STRTAB).ok_or("shared: no DT_STRTAB")?;
        let strtab_len = find(&entries, DT_STRSZ).ok_or("shared: no DT_STRSZ")?;
        let strtab_bytes =
            va_range(bytes, image, strtab_va, strtab_len).ok_or("shared: strtab outside the image")?;
        let strtab = StringTable::new(&bytes[strtab_bytes]);

        let symtab_va = find(&entries, DT_SYMTAB).ok_or("shared: no DT_SYMTAB")?;
        let count = symbol_count(bytes, image, &elf, &entries, symtab_va)?;
        let symtab_bytes = va_range(bytes, image, symtab_va, count * SYMENT)
            .ok_or("shared: symtab outside the image")?;
        let symtab = SymbolTable::new(LittleEndian, Class::ELF64, &bytes[symtab_bytes]);

        // The names: soname first, then the dependency list (both live
        // in the strtab; a name the strtab cannot produce is a refusal).
        let soname = match find(&entries, DT_SONAME) {
            Some(off) => Some(strtab.get(off as usize).map_err(|_| "shared: soname outside the strtab")?.into()),
            None => None,
        };
        let mut needed = Vec::new();
        for &(tag, val) in &entries {
            if tag != DT_NEEDED {
                continue;
            }
            if needed.len() == MAX_NEEDED {
                return Err("shared: too many DT_NEEDED");
            }
            needed.push(
                strtab.get(val as usize).map_err(|_| "shared: DT_NEEDED outside the strtab")?.into(),
            );
        }

        // The relocation tables, kept apart: DT_RELA is the data
        // plane, DT_JMPREL the PLT plane.
        let mut relas = Vec::new();
        if let Some(va) = find(&entries, DT_RELA) {
            let size = find(&entries, DT_RELASZ).unwrap_or(0);
            parse_relas(bytes, image, va, size, &mut relas)?;
        }
        let mut jmprel = Vec::new();
        if let Some(va) = find(&entries, DT_JMPREL) {
            let size = find(&entries, DT_PLTRELSZ).unwrap_or(0);
            parse_relas(bytes, image, va, size, &mut jmprel)?;
        }

        // The constructors: DT_INIT, then DT_INIT_ARRAY (its geometry
        // must sit inside the image; the words are relocated later).
        let in_image = |va: u64, len: u64| {
            va >= image.base_vaddr && va.checked_add(len).is_some_and(|end| end <= image.top_vaddr)
        };
        let init = match find(&entries, DT_INIT) {
            Some(0) | None => None,
            Some(va) if in_image(va, 1) => Some(va),
            Some(_) => return Err("shared: DT_INIT outside the image"),
        };
        let init_array = match (find(&entries, DT_INIT_ARRAY), find(&entries, DT_INIT_ARRAYSZ)) {
            (None, None) | (Some(_), Some(0)) => None,
            (Some(va), Some(size)) => {
                if size % 8 != 0 || va % 8 != 0 || !in_image(va, size) || size / 8 > MAX_INITS {
                    return Err("shared: DT_INIT_ARRAY outside the image");
                }
                Some((va, size / 8))
            }
            _ => return Err("shared: DT_INIT_ARRAY without its size"),
        };

        Ok(Self { soname, needed, symtab, strtab, relas, jmprel, init, init_array })
    }

    /// The symbol facts in table order (the export recorder walks these).
    pub fn facts(&self) -> Result<Vec<SymFact<'a>>, &'static str> {
        let mut out = Vec::new();
        for idx in 0..self.symtab.len() {
            out.push(self.fact(idx as u32)?);
        }
        Ok(out)
    }

    /// One symbol's facts by index (the relocation resolver reads the
    /// `r_sym`'s name this way).
    pub fn fact(&self, idx: u32) -> Result<SymFact<'a>, &'static str> {
        let sym = self
            .symtab
            .get(idx as usize)
            .map_err(|_| "shared: relocation symbol out of range")?;
        let name = if sym.st_name == 0 {
            ""
        } else {
            self.strtab.get(sym.st_name as usize).map_err(|_| "shared: symbol name outside the strtab")?
        };
        Ok(SymFact {
            name,
            value: sym.st_value,
            size: sym.st_size,
            bind: sym.st_bind(),
            sym_type: sym.st_symtype(),
            shndx: sym.st_shndx,
            visibility: sym.st_other & 3,
        })
    }
}

/// The first `d_val` of a tag, if the table carries it.
fn find(entries: &[(i64, u64)], tag: i64) -> Option<u64> {
    entries.iter().find(|&&(t, _)| t == tag).map(|&(_, v)| v)
}

/// How many symbols `DT_SYMTAB` holds. The dynamic table itself does
/// not say — the sizing sources, in order: `DT_HASH`'s `nchain` (the
/// gABI spelling), an `SHT_DYNSYM` section's `sh_size` (what unstripped
/// objects carry), and a refusal naming the seam (a GNU-hash-only
/// stripped object).
fn symbol_count(
    bytes: &[u8],
    image: &Image,
    elf: &ElfBytes<'_, LittleEndian>,
    entries: &[(i64, u64)],
    symtab_va: u64,
) -> Result<u64, &'static str> {
    if let Some(hash_va) = find(entries, DT_HASH) {
        let hash = va_range(bytes, image, hash_va, 8)
            .ok_or("shared: DT_HASH outside the image")?;
        let nchain = u32::from_le_bytes(
            bytes[hash.start + 4..hash.start + 8].try_into().unwrap(),
        ) as u64;
        if nchain > MAX_SYMS as u64 {
            return Err("shared: dynamic symbol table too large");
        }
        // The claim must agree with the table's own placement: nchain
        // entries at DT_SYMTAB have to fit the file-backed segments.
        va_range(bytes, image, symtab_va, nchain * SYMENT)
            .ok_or("shared: symtab outside the image")?;
        return Ok(nchain);
    }
    if let Some(shdrs) = elf.section_headers() {
        if let Some(shdr) = shdrs.iter().find(|s| s.sh_type == SHT_DYNSYM) {
            if shdr.sh_size % SYMENT != 0 {
                return Err("shared: SHT_DYNSYM size is not a whole symbol");
            }
            let count = shdr.sh_size / SYMENT;
            if count > MAX_SYMS as u64 {
                return Err("shared: dynamic symbol table too large");
            }
            return Ok(count);
        }
    }
    let Some(va) = find(entries, DT_GNU_HASH) else {
        return Err("shared: cannot size the dynamic symbol table");
    };
    let read = |offset: u64| -> Result<u64, &'static str> {
        let addr = va.checked_add(offset).ok_or("shared: DT_GNU_HASH overflows")?;
        let range = va_range(bytes, image, addr, 4).ok_or("shared: DT_GNU_HASH outside the image")?;
        Ok(u32::from_le_bytes(bytes[range].try_into().unwrap()) as u64)
    };
    let buckets = read(0)?;
    let first_sym = read(4)?;
    let bloom_words = read(8)?;
    let limit = MAX_SYMS as u64;
    if buckets == 0 || buckets > limit || bloom_words == 0 || bloom_words > limit || first_sym > limit {
        return Err("shared: invalid DT_GNU_HASH geometry");
    }
    let bucket_off = 16 + 8 * bloom_words;
    let chains = bucket_off + 4 * buckets;
    let mut highest = 0;
    for index in 0..buckets {
        let symbol = read(bucket_off + 4 * index)?;
        if symbol != 0 && (symbol < first_sym || symbol >= limit) {
            return Err("shared: DT_GNU_HASH bucket outside the symbol table");
        }
        highest = highest.max(symbol);
    }
    if highest == 0 {
        return Ok(first_sym);
    }
    for index in highest..limit {
        if read(chains + 4 * (index - first_sym))? & 1 != 0 {
            return Ok(index + 1);
        }
    }
    Err("shared: unterminated DT_GNU_HASH chain")
}

/// Appends one relocation table's entries (`va`, `size`) to `out`,
/// bounds-checked against the image and bounded by [`MAX_RELAS`].
fn parse_relas(
    bytes: &[u8],
    image: &Image,
    va: u64,
    size: u64,
    out: &mut Vec<Rela>,
) -> Result<(), &'static str> {
    if size == 0 {
        return Ok(());
    }
    if size % RELAENT != 0 {
        return Err("shared: relocation table is not whole entries");
    }
    let range = va_range(bytes, image, va, size)
        .ok_or("shared: relocation table outside the image")?;
    let count = (size / RELAENT) as usize;
    for i in 0..count {
        if out.len() == MAX_RELAS {
            return Err("shared: too many relocations");
        }
        let p = range.start + i * RELAENT as usize;
        let r_offset = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        let r_info = u64::from_le_bytes(bytes[p + 8..p + 16].try_into().unwrap());
        let r_addend = i64::from_le_bytes(bytes[p + 16..p + 24].try_into().unwrap());
        out.push(Rela {
            r_offset,
            r_type: r_info as u32,
            r_sym: (r_info >> 32) as u32,
            r_addend,
        });
    }
    Ok(())
}

/// Maps a link-time VA range onto the file bytes: the range must sit
/// inside **one** `PT_LOAD`'s file-backed span (`[p_vaddr,
/// p_vaddr + p_filesz)`) — the segment whose file image holds it. A
/// straddling or missing range is `None` (the caller's refusal).
fn va_range(bytes: &[u8], image: &Image, va: u64, len: u64) -> Option<core::ops::Range<usize>> {
    for seg in &image.segments[..image.count] {
        if va >= seg.vaddr && va < seg.vaddr + seg.filesz {
            let end = va.checked_add(len)?;
            if end > seg.vaddr + seg.filesz {
                return None;
            }
            let off = (seg.file_off + (va - seg.vaddr)) as usize;
            if off > bytes.len() || off + len as usize > bytes.len() {
                return None;
            }
            return Some(off..off + len as usize);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::testso::{DT_SYMTAB_T, SoRela, SoSpec, SoSym, build, corrupt_dynamic};
    use std::prelude::rust_2024::*;

    const RELATIVE: u32 = 8;
    const GLOB_DAT: u32 = 6;

    fn image_of(bytes: &[u8]) -> Image {
        elfobj::parse(bytes).expect("the splice parses")
    }

    #[test]
    fn a_house_object_parses_into_its_facts() {
        let spec = SoSpec {
            soname: Some("libhouse.so"),
            needed: vec!["libbase.so", "libother.so"],
            syms: vec![
                SoSym { name: "house_fn", value: 0x80, size: 0x20, bind: 1, sym_type: 2, defined: true },
                SoSym { name: "imported", value: 0, size: 0, bind: 1, sym_type: 2, defined: false },
            ],
            relas: vec![SoRela { off: 0x2010, ty: RELATIVE, sym: 0, addend: 0x80 }],
            jmprel: vec![SoRela { off: 0x2018, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..SoSpec::default()
        };
        let (bytes, facts) = build(&spec);
        let image = image_of(&bytes);
        let dyn_ = Dynamic::parse(&bytes, &image).expect("parses");

        assert_eq!(dyn_.soname.as_deref(), Some("libhouse.so"));
        assert_eq!(dyn_.needed, ["libbase.so", "libother.so"]);
        // The relocation tables kept apart: the data plane (DT_RELA)
        // and the PLT plane (DT_JMPREL).
        assert_eq!(dyn_.relas.len(), 1);
        assert_eq!((dyn_.relas[0].r_type, dyn_.relas[0].r_sym, dyn_.relas[0].r_offset), (RELATIVE, 0, 0x2010));
        assert_eq!(dyn_.jmprel.len(), 1);
        assert_eq!((dyn_.jmprel[0].r_type, dyn_.jmprel[0].r_sym, dyn_.jmprel[0].r_offset), (GLOB_DAT, 1, 0x2018));

        // The symbol facts: named, sized, bind, type and definition
        // carried.
        let facts_out = dyn_.facts().expect("walks");
        assert_eq!(facts_out.len(), facts.sym_count as usize);
        assert_eq!(facts_out[1].name, "house_fn");
        assert_eq!((facts_out[1].value, facts_out[1].size, facts_out[1].bind, facts_out[1].sym_type, facts_out[1].shndx), (0x80, 0x20, 1, 2, 1));
        assert_eq!(facts_out[2].shndx, 0, "the import is SHN_UNDEF");
        // By index too (the relocation resolver's read).
        assert_eq!(dyn_.fact(1).unwrap().name, "house_fn");
        assert_eq!(dyn_.fact(0).unwrap().name, "", "the null symbol");
    }

    #[test]
    fn a_self_contained_pie_has_no_dynamic_table() {
        // The v1 server-image shape: ET_DYN, RELATIVE relocations in
        // sections, no PT_DYNAMIC phdr — SRV.Link's load, not a dlopen.
        let (mut bytes, _) = build(&SoSpec::default());
        // Drop the PT_DYNAMIC phdr (the 4th) from the count: RX, R, RW.
        bytes[56..58].copy_from_slice(&3u16.to_le_bytes());
        let image = image_of(&bytes);
        assert_eq!(
            Dynamic::parse(&bytes, &image).err().unwrap(),
            "shared: no PT_DYNAMIC (not a dynamic object)"
        );
    }

    #[test]
    fn sizing_by_sysv_hash_section_or_gnu_hash() {
        // DT_HASH: nchain is the count.
        let (bytes, facts) = build(&SoSpec::default());
        let image = image_of(&bytes);
        let dyn_ = Dynamic::parse(&bytes, &image).expect("parses");
        let hash_nchain = {
            let p = facts.hash_va as usize + 4;
            u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap()) as u64
        };
        assert_eq!(hash_nchain, facts.sym_count, "the splice's DT_HASH is honest");
        assert_eq!(dyn_.relas.len(), 0, "no relocations, no tables");
        assert_eq!(dyn_.jmprel.len(), 0, "no PLT entries either");

        // SHT_DYNSYM (sections, no DT_HASH): sh_size/24 is the count.
        let (sec_bytes, sec_facts) = build(&SoSpec { sections: true, ..SoSpec::default() });
        let sec_image = image_of(&sec_bytes);
        let sec_dyn = Dynamic::parse(&sec_bytes, &sec_image).expect("parses");
        assert_eq!(sec_dyn.facts().unwrap().len(), sec_facts.sym_count as usize);

        let (mut gnu_bytes, gnu_facts) = build(&SoSpec {
            gnu_hash_only: true,
            syms: vec![
                crate::testso::SoSym::func("first", 0x80, 4, 1, true),
                crate::testso::SoSym::func("second", 0x90, 4, 1, true),
                crate::testso::SoSym::func("third", 0xa0, 4, 1, true),
                crate::testso::SoSym::func("fourth", 0xb0, 4, 1, true),
            ],
            ..SoSpec::default()
        });
        let at = gnu_facts.hash_va as usize;
        // One bloom word, one bucket at symbol 3, then a chain ending at 4.
        for (index, word) in [1u32, 3, 1, 5, 0, 0, 3, 2, 1].into_iter().enumerate() {
            gnu_bytes[at + 4 * index..at + 4 * (index + 1)].copy_from_slice(&word.to_le_bytes());
        }
        let gnu_image = image_of(&gnu_bytes);
        assert_eq!(Dynamic::parse(&gnu_bytes, &gnu_image).unwrap_or_else(|e| panic!("{e}"))
            .facts().unwrap().len(), 5);
        gnu_bytes[at + 24..at + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Dynamic::parse(&gnu_bytes, &gnu_image).err(),
            Some("shared: DT_GNU_HASH bucket outside the symbol table"));
    }

    #[test]
    fn the_geometry_refusals() {
        // A DT_SYMTAB pointing outside every file-backed segment.
        let (mut bytes, facts) = build(&SoSpec::default());
        corrupt_dynamic(&mut bytes, &facts, DT_SYMTAB_T, 0xdead_0000);
        let image = image_of(&bytes);
        assert_eq!(
            Dynamic::parse(&bytes, &image).err().unwrap(),
            "shared: symtab outside the image"
        );

        // A DT_STRSZ that overruns the segment.
        let (mut bytes, facts) = build(&SoSpec::default());
        corrupt_dynamic(&mut bytes, &facts, crate::testso::DT_STRSZ_T, 0x100000);
        let image = image_of(&bytes);
        assert!(Dynamic::parse(&bytes, &image).is_err(), "an oversized strtab refuses");

        // A DT_HASH whose nchain lies past the segment.
        let (mut bytes, facts) = build(&SoSpec::default());
        let p = facts.hash_va as usize + 4;
        bytes[p..p + 4].copy_from_slice(&4096u32.to_le_bytes());
        let image = image_of(&bytes);
        assert_eq!(
            Dynamic::parse(&bytes, &image).err().unwrap(),
            "shared: symtab outside the image",
            "a lying nchain cannot walk the file"
        );

        // A wrong DT_SYMENT.
        let (mut bytes, facts) = build(&SoSpec::default());
        corrupt_dynamic(&mut bytes, &facts, crate::testso::DT_SYMENT_T, 32);
        let image = image_of(&bytes);
        assert_eq!(
            Dynamic::parse(&bytes, &image).err().unwrap(),
            "shared: DT_SYMENT is not Elf64_Sym"
        );
    }

    #[test]
    fn the_relocation_table_shapes_refuse() {
        // A DT_RELASZ that is not whole entries.
        let (mut bytes, facts) = build(&SoSpec {
            relas: vec![SoRela { off: 0, ty: RELATIVE, sym: 0, addend: 0 }],
            ..SoSpec::default()
        });
        corrupt_dynamic(&mut bytes, &facts, crate::testso::DT_RELASZ_T, 25);
        let image = image_of(&bytes);
        assert_eq!(
            Dynamic::parse(&bytes, &image).err().unwrap(),
            "shared: relocation table is not whole entries"
        );

        // A DT_PLTREL packing REL.
        let (mut bytes, facts) = build(&SoSpec {
            jmprel: vec![SoRela { off: 0, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..SoSpec::default()
        });
        corrupt_dynamic(&mut bytes, &facts, crate::testso::DT_PLTREL_T, 17); // DT_REL
        let image = image_of(&bytes);
        assert_eq!(
            Dynamic::parse(&bytes, &image).err().unwrap(),
            "shared: DT_PLTREL packs REL, not RELA"
        );

        // A DT_RELA pointing into the void.
        let (mut bytes, facts) = build(&SoSpec {
            relas: vec![SoRela { off: 0, ty: RELATIVE, sym: 0, addend: 0 }],
            ..SoSpec::default()
        });
        corrupt_dynamic(&mut bytes, &facts, crate::testso::DT_RELA_T, 0xdead_0000);
        let image = image_of(&bytes);
        assert_eq!(
            Dynamic::parse(&bytes, &image).err().unwrap(),
            "shared: relocation table outside the image"
        );
    }

    #[test]
    fn a_bounded_dynamic_table_and_needed_list_refuse() {
        // 17 DT_NEEDED entries: past the cap.
        let needed: Vec<&'static str> = (0..17)
            .map(|i| {
                const NAMES: [&str; 17] = [
                    "n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9", "n10", "n11",
                    "n12", "n13", "n14", "n15", "n16",
                ];
                NAMES[i]
            })
            .collect();
        let (bytes, _) = build(&SoSpec { needed, ..SoSpec::default() });
        let image = image_of(&bytes);
        assert_eq!(
            Dynamic::parse(&bytes, &image).err().unwrap(),
            "shared: too many DT_NEEDED"
        );
    }
}
