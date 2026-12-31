//! Test-only shared-object splicing: minimal ET_DYN `.so` files
//! assembled by hand (the `PT_DYNAMIC` view, no linker involved) so the
//! dynamic parser and the dlopen core run their refusal paths on the
//! host.
//!
//! The layout keeps `p_offset == p_vaddr` (base_vaddr 0) — the identity
//! map the real placement math still walks through `va_range`'s
//! segment lookup. Three `PT_LOAD`s: RX (headers + text), R (dynsym +
//! strtab + hash + dynamic), RW (relocation tables + data + bss).

#![cfg(test)]

extern crate std;

use std::prelude::rust_2024::*;

pub const ET_DYN: u16 = 3;
pub const ET_EXEC: u16 = 2;
pub const PT_LOAD_T: u32 = 1;
pub const PT_DYNAMIC_T: u32 = 2;
pub const PT_TLS_T: u32 = 7;
pub const PF_X_T: u32 = 1;
pub const PF_W_T: u32 = 2;
pub const PF_R_T: u32 = 4;

pub const DT_NULL_T: i64 = 0;
pub const DT_NEEDED_T: i64 = 1;
pub const DT_PLTRELSZ_T: i64 = 2;
pub const DT_PLTREL_T: i64 = 20;
pub const DT_HASH_T: i64 = 4;
pub const DT_STRTAB_T: i64 = 5;
pub const DT_SYMTAB_T: i64 = 6;
pub const DT_RELA_T: i64 = 7;
pub const DT_RELASZ_T: i64 = 8;
pub const DT_RELAENT_T: i64 = 9;
pub const DT_STRSZ_T: i64 = 10;
pub const DT_SYMENT_T: i64 = 11;
pub const DT_SONAME_T: i64 = 14;
pub const DT_TEXTREL_T: i64 = 22;
pub const DT_JMPREL_T: i64 = 23;
pub const DT_GNU_HASH_T: i64 = 0x6fff_fef5;

/// One exported (or imported — `defined: false`) dynamic symbol.
pub struct SoSym {
    pub name: &'static str,
    pub value: u64,
    pub size: u64,
    /// STB_* (0 local, 1 global, 2 weak).
    pub bind: u8,
    /// STT_* (2 function — the default; 6 TLS — the block-offset
    /// kind: `value` is the offset within the module's TLS block).
    pub sym_type: u8,
    pub defined: bool,
}

impl SoSym {
    /// An `STT_FUNC` spelling for the `..SoSpec::default()` call sites
    /// that name no type.
    pub fn func(name: &'static str, value: u64, size: u64, bind: u8, defined: bool) -> Self {
        Self { name, value, size, bind, sym_type: 2, defined }
    }
}

/// One `PT_TLS` template the splice carries (the lazy-TLS fixture:
/// the template bytes live in the R segment, the phdr names them).
pub struct TlsSpec {
    /// The initialized prefix (`.tdata`) — its bytes are the template.
    pub template: Vec<u8>,
    /// The whole block (`.tdata` + `.tbss`) — `memsz`, ≥ the template.
    pub memsz: u64,
    /// `p_align` (the block's alignment discipline).
    pub align: u64,
}

/// One relocation entry (`sym` = the dynsym index it binds).
pub struct SoRela {
    pub off: u64,
    pub ty: u32,
    pub sym: u32,
    pub addend: i64,
}

/// The house shape and its refusal fixtures.
pub struct SoSpec {
    pub soname: Option<&'static str>,
    pub needed: Vec<&'static str>,
    pub syms: Vec<SoSym>,
    /// The `DT_RELA` table's entries.
    pub relas: Vec<SoRela>,
    /// The `DT_JMPREL` table's entries (the PLT plane).
    pub jmprel: Vec<SoRela>,
    /// Extra RW `p_memsz` over `p_filesz` (the BSS tail).
    pub bss: u64,
    /// Emit `PT_TLS` with this template (the lazy-TLS plane).
    pub tls: Option<TlsSpec>,
    /// `ET_EXEC` instead of `ET_DYN` (the refusal fixture).
    pub exec: bool,
    /// Emit `DT_TEXTREL` (the refusal fixture).
    pub textrel: bool,
    /// `DT_GNU_HASH` instead of `DT_HASH`, no sections (the sizing-seam
    /// fixture).
    pub gnu_hash_only: bool,
    /// Emit section headers (`SHT_DYNAMIC` + `SHT_DYNSYM` + strtab) but
    /// no `DT_HASH` — the sizing fallback fixture.
    pub sections: bool,
    /// Make the RX and R segments share a page (the W^X fixture).
    pub overlap: bool,
    pub relro: bool,
    /// Extra dynamic entries (`DT_INIT`, `DT_INIT_ARRAY`, …) verbatim.
    pub extra_dynamic: Vec<(i64, u64)>,
}

impl Default for SoSpec {
    fn default() -> Self {
        Self {
            soname: None,
            needed: Vec::new(),
            syms: Vec::new(),
            relas: Vec::new(),
            jmprel: Vec::new(),
            bss: 0,
            tls: None,
            exec: false,
            textrel: false,
            gnu_hash_only: false,
            sections: false,
            overlap: false,
            relro: false,
            extra_dynamic: Vec::new(),
        }
    }
}

/// Where everything landed — the facts tests corrupt surgically.
/// (The whole record stays even where a fixture reads one field —
/// the layout facts document the splice.)
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct SoFacts {
    pub rx_base: u64,
    pub r_base: u64,
    pub rw_base: u64,
    pub rw_filesz: u64,
    pub rw_memsz: u64,
    pub symtab_va: u64,
    pub strtab_va: u64,
    pub strsz: u64,
    pub hash_va: u64,
    pub rela_va: u64,
    pub jmprel_va: u64,
    pub dynamic_va: u64,
    pub dynamic_entries: usize,
    pub sym_count: u64,
    pub entry: u64,
    /// Where the `PT_TLS` template landed (0 — no template).
    pub tls_va: u64,
    /// The template's length (`p_filesz`; 0 — none).
    pub tls_filesz: u64,
}

const EHDR: usize = 64;
const PHDR: usize = 56;
const SYM: usize = 24;
const DYN: usize = 16;
const SHDR: usize = 64;

/// Assembles the object: `(bytes, facts)`.
pub fn build(spec: &SoSpec) -> (Vec<u8>, SoFacts) {
    // ---- the strtab: "\0" + every name the tables reference --------
    let mut strtab: Vec<u8> = vec![0];
    let mut name_off = |s: &str| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };
    let soname_off = spec.soname.map(|s| name_off(s));
    let needed_offs: Vec<u64> = spec.needed.iter().map(|&s| name_off(s)).collect();
    let sym_offs: Vec<u64> = spec.syms.iter().map(|s| name_off(s.name)).collect();

    // ---- the dynsym: the null symbol, then the caller's ------------
    let sym_count = (spec.syms.len() + 1) as u64;
    let mut dynsym: Vec<u8> = Vec::new();
    dynsym.extend_from_slice(&[0u8; SYM]); // st_name 0, SHN_UNDEF, everything 0
    for (i, sym) in spec.syms.iter().enumerate() {
        let info = (sym.bind << 4) | sym.sym_type;
        let shndx: u16 = if sym.defined { 1 } else { 0 };
        let mut e = [0u8; SYM];
        e[0..4].copy_from_slice(&(sym_offs[i] as u32).to_le_bytes());
        e[4] = info;
        e[6..8].copy_from_slice(&shndx.to_le_bytes());
        e[8..16].copy_from_slice(&sym.value.to_le_bytes());
        e[16..24].copy_from_slice(&sym.size.to_le_bytes());
        dynsym.extend_from_slice(&e);
    }

    // ---- the hash table: nbucket 1, nchain = sym_count -------------
    let mut hash: Vec<u8> = Vec::new();
    hash.extend_from_slice(&1u32.to_le_bytes());
    hash.extend_from_slice(&(sym_count as u32).to_le_bytes());
    hash.extend_from_slice(&0u32.to_le_bytes()); // bucket[0]
    hash.extend_from_slice(&vec![0u8; sym_count as usize * 4]); // chain[nchain]

    if spec.gnu_hash_only {
        hash.resize(hash.len().max(36), 0);
    }

    // ---- the relocation tables -------------------------------------
    let mut rela: Vec<u8> = Vec::new();
    for r in &spec.relas {
        rela.extend_from_slice(&r.off.to_le_bytes());
        rela.extend_from_slice(&(((r.sym as u64) << 32) | r.ty as u64).to_le_bytes());
        rela.extend_from_slice(&r.addend.to_le_bytes());
    }
    let mut jmprel: Vec<u8> = Vec::new();
    for r in &spec.jmprel {
        jmprel.extend_from_slice(&r.off.to_le_bytes());
        jmprel.extend_from_slice(&(((r.sym as u64) << 32) | r.ty as u64).to_le_bytes());
        jmprel.extend_from_slice(&r.addend.to_le_bytes());
    }

    // ---- the segment layout (offset == vaddr) ----------------------
    let phnum = 4 + spec.tls.is_some() as usize + spec.relro as usize; // RX, R, RW, DYNAMIC (+TLS)
    let r_base: u64 = if spec.overlap { 0xfc0 } else { 0x1000 };
    let rx_memsz = r_base; // headers + text live in [0, r_base)

    let symtab_va = r_base;
    let strtab_va = symtab_va + dynsym.len() as u64;
    let hash_va = strtab_va + strtab.len() as u64;
    let dynamic_va = hash_va + hash.len() as u64;
    // The TLS template rides the R segment's tail (the phdr's file
    // range names it — the loader-grade PT_TLS shape).
    let tls_va = dynamic_va + dynamic_size(spec) as u64;
    let tls_filesz = spec.tls.as_ref().map_or(0, |t| t.template.len() as u64);
    let r_filesz = tls_va + tls_filesz - r_base;
    let rw_base = (r_base + r_filesz + 0xfff) & !0xfff;

    let rela_va = rw_base;
    let jmprel_va = rela_va + rela.len() as u64;
    let rw_filesz = (rela.len() + jmprel.len()) as u64 + 0x18; // + a GOT/data word or three
    let rw_memsz = rw_filesz + spec.bss;

    // ---- the dynamic table ------------------------------------------
    let mut dynamic: Vec<(i64, u64)> = Vec::new();
    if let Some(off) = soname_off {
        dynamic.push((DT_SONAME_T, off));
    }
    for &off in &needed_offs {
        dynamic.push((DT_NEEDED_T, off));
    }
    dynamic.extend_from_slice(&[
        (DT_STRTAB_T, strtab_va),
        (DT_STRSZ_T, strtab.len() as u64),
        (DT_SYMTAB_T, symtab_va),
        (DT_SYMENT_T, 24),
        (DT_RELA_T, rela_va),
        (DT_RELASZ_T, rela.len() as u64),
        (DT_RELAENT_T, 24),
    ]);
    if !rela.is_empty() || !jmprel.is_empty() {
        dynamic.push((DT_PLTREL_T, DT_RELA_T as u64));
    }
    if !jmprel.is_empty() {
        dynamic.push((DT_JMPREL_T, jmprel_va));
        dynamic.push((DT_PLTRELSZ_T, jmprel.len() as u64));
    }
    if spec.gnu_hash_only {
        dynamic.push((DT_GNU_HASH_T, hash_va));
    } else if !spec.sections {
        dynamic.push((DT_HASH_T, hash_va));
    }
    if spec.textrel {
        dynamic.push((DT_TEXTREL_T, 0));
    }
    dynamic.extend(spec.extra_dynamic.iter().copied());
    dynamic.push((DT_NULL_T, 0));
    let dynamic_entries = dynamic.len();

    // ---- splice the file --------------------------------------------
    let file_end = (rw_base + rw_filesz) as usize;
    let mut v = vec![0u8; file_end];
    v[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    v[4] = 2; // ELFCLASS64
    v[5] = 1; // ELFDATA2LSB
    v[6] = 1; // EV_CURRENT
    v[16..18].copy_from_slice(&(if spec.exec { ET_EXEC } else { ET_DYN }).to_le_bytes());
    v[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    let entry = 0x40u64;
    v[24..32].copy_from_slice(&entry.to_le_bytes());
    v[32..40].copy_from_slice(&(EHDR as u64).to_le_bytes()); // e_phoff
    v[52..54].copy_from_slice(&(EHDR as u16).to_le_bytes());
    v[54..56].copy_from_slice(&(PHDR as u16).to_le_bytes());
    v[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    let mut phdrs: Vec<(u32, u32, u64, u64, u64, u64)> = vec![
        (PT_LOAD_T, PF_R_T | PF_X_T, 0, 0, rx_memsz, rx_memsz),
        (PT_LOAD_T, PF_R_T, r_base, r_base, r_filesz, r_filesz),
        (PT_LOAD_T, PF_R_T | PF_W_T, rw_base, rw_base, rw_filesz, rw_memsz),
        (PT_DYNAMIC_T, PF_R_T, dynamic_va, dynamic_va, (dynamic_entries * DYN) as u64, (dynamic_entries * DYN) as u64),
    ];
    // The TLS phdr carries its alignment at p_align (+48) — the only
    // phdr whose align word means something to the consumers.
    let tls_align = spec.tls.as_ref().map_or(0, |t| t.align);
    if let Some(t) = &spec.tls {
        phdrs.push((PT_TLS_T, PF_R_T, tls_va, tls_va, t.template.len() as u64, t.memsz));
    }
    if spec.relro {
        phdrs.push((elf::abi::PT_GNU_RELRO, PF_R_T, rw_base, rw_base, rw_filesz, 4096));
    }
    for (i, &(ty, flags, off, vaddr, filesz, memsz)) in phdrs.iter().enumerate() {
        let p = EHDR + i * PHDR;
        v[p..p + 4].copy_from_slice(&ty.to_le_bytes());
        v[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
        v[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
        v[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
        v[p + 32..p + 40].copy_from_slice(&filesz.to_le_bytes());
        v[p + 40..p + 48].copy_from_slice(&memsz.to_le_bytes());
        if ty == PT_TLS_T {
            v[p + 48..p + 56].copy_from_slice(&tls_align.to_le_bytes());
        }
    }

    let mut at = |va: u64, bytes: &[u8]| {
        let p = va as usize;
        v[p..p + bytes.len()].copy_from_slice(bytes);
    };
    at(symtab_va, &dynsym);
    at(strtab_va, &strtab);
    at(hash_va, &hash);
    at(dynamic_va, &dyn_bytes(&dynamic));
    at(rela_va, &rela);
    at(jmprel_va, &jmprel);
    if let Some(t) = &spec.tls {
        at(tls_va, &t.template);
    }

    // ---- optional section headers (the sizing fallback fixture) ----
    if spec.sections {
        // NULL + SHT_DYNAMIC + SHT_DYNSYM (sh_link -> strtab) + strtab.
        let shoff = file_end;
        v.resize(shoff + 4 * SHDR, 0);
        v[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
        v[58..60].copy_from_slice(&(SHDR as u16).to_le_bytes()); // e_shentsize
        v[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
        v[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx
        let mut sh = |i: usize, ty: u32, off: u64, size: u64, link: u32, entsize: u64| {
            let p = shoff + i * SHDR;
            v[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
            v[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
            v[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
            v[p + 40..p + 44].copy_from_slice(&link.to_le_bytes());
            v[p + 56..p + 64].copy_from_slice(&entsize.to_le_bytes());
        };
        sh(1, 6, dynamic_va, (dynamic_entries * DYN) as u64, 0, DYN as u64); // SHT_DYNAMIC
        sh(2, 11, symtab_va, dynsym.len() as u64, 3, SYM as u64); // SHT_DYNSYM
        sh(3, 3, strtab_va, strtab.len() as u64, 0, 0); // SHT_STRTAB
    }

    let facts = SoFacts {
        rx_base: 0,
        r_base,
        rw_base,
        rw_filesz,
        rw_memsz,
        symtab_va,
        strtab_va,
        strsz: strtab.len() as u64,
        hash_va,
        rela_va,
        jmprel_va,
        dynamic_va,
        dynamic_entries,
        sym_count,
        entry,
        tls_va,
        tls_filesz,
    };
    (v, facts)
}

fn dynamic_size(spec: &SoSpec) -> usize {
    // soname + needed + 7 fixed + pltrel pair + jmprel pair + hash/gnu
    // + textrel + NULL — the same arithmetic the builder pushes below.
    let n = spec.soname.is_some() as usize
        + spec.needed.len()
        + 7
        + (!spec.relas.is_empty() || !spec.jmprel.is_empty()) as usize
        + (!spec.jmprel.is_empty() as usize) * 2
        + (!spec.gnu_hash_only && !spec.sections || spec.gnu_hash_only) as usize
        + spec.textrel as usize
        + 1;
    n * DYN
}

fn dyn_bytes(table: &[(i64, u64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(table.len() * DYN);
    for &(tag, val) in table {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

/// Overwrites one dynamic entry's `d_val` by tag (the corruption
/// fixture: tests aim a table pointer out of the image).
pub fn corrupt_dynamic(bytes: &mut [u8], facts: &SoFacts, tag: i64, val: u64) {
    let mut va = facts.dynamic_va as usize;
    for _ in 0..facts.dynamic_entries {
        let t = i64::from_le_bytes(bytes[va..va + 8].try_into().unwrap());
        if t == tag {
            bytes[va + 8..va + 16].copy_from_slice(&val.to_le_bytes());
            return;
        }
        va += DYN;
    }
    std::panic!("corrupt_dynamic: tag {tag} not in the table");
}
