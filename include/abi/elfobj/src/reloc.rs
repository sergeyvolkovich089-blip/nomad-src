//! The relocation seam (docs/link-server.md §9): the type → handler
//! tables plus the [`PatchWriter`] every placement model implements.
//!
//! A relocation applies by *computing* a value from the [`RelocCtx`]
//! (base + placement map) and *writing* it through the writer — the
//! placement decides where "the image" physically is (the loader's flat
//! blob, Link's per-frame pages, a test double). The vocabulary has two
//! halves, one entry point each: [`apply_rela`] is the self-contained
//! half (`RELATIVE` — everything a v1 image may carry), [`apply_rela_sym`]
//! is the inter-object half: `GLOB_DAT`/`JUMP_SLOT` (v2 — the caller
//! supplies the resolved symbol value `S`, the policy that produced it
//! stays outside) and the TLS trio `TPOFF64`/`DTPMOD64`/`DTPOFF64` (v3 —
//! the caller's `S` is the TLS policy word the type names). Adding a
//! type is one more match arm and a test; the driving loop and the
//! placement models never change.

use elf::abi::SHT_RELA;
use elf::abi::R_X86_64_GLOB_DAT as GLOB_DAT;
use elf::abi::R_X86_64_64 as ABS64;
use elf::abi::R_X86_64_JUMP_SLOT as JUMP_SLOT;
use elf::abi::R_X86_64_RELATIVE as RELATIVE;
use elf::abi::R_X86_64_TPOFF64 as TPOFF64;
use elf::abi::R_X86_64_DTPMOD64 as DTPMOD64;
use elf::abi::R_X86_64_DTPOFF64 as DTPOFF64;
use elf::endian::LittleEndian;
use elf::ElfBytes;

/// `R_X86_64_RELATIVE`: `*(base + B + A)` — the only type a v1
/// self-contained image may carry (the relocation-type half of the
/// seam's stable vocabulary).
pub const R_X86_64_RELATIVE: u32 = RELATIVE;
/// `R_X86_64_GLOB_DAT`: `*(B + S + A)` — a data-slot binding to a
/// resolved symbol (v2; [`apply_rela_sym`]).
pub const R_X86_64_GLOB_DAT: u32 = GLOB_DAT;
/// `R_X86_64_64`: `*(S + A)` — the absolute word (v3). LLD spells a
/// GOT slot's binding to a **preemptible** symbol this way (GNU `ld`
/// uses `GLOB_DAT` there) — the same `S+A` policy word, one more arm
/// so a toolchain-baked object need not know which linker produced it.
/// Applied by [`apply_rela_sym`]; the in-process env resolves S
/// exactly like a `GLOB_DAT`.
pub const R_X86_64_64: u32 = ABS64;
/// `R_X86_64_JUMP_SLOT`: `*(B + S + A)` — a PLT/GOT slot binding
/// ([`apply_rela_sym`]; always bound eagerly at load — there is no
/// lazy PLT).
pub const R_X86_64_JUMP_SLOT: u32 = JUMP_SLOT;
/// `R_X86_64_TPOFF64`: `*(S + A)` — the thread-pointer offset of a TLS
/// symbol (the TLS half). The caller's `S` is the *policy word* the
/// dynamic linker computed — `(block + st_value) − TP` — the arithmetic
/// stays here, the TP and the block stay outside.
pub const R_X86_64_TPOFF64: u32 = TPOFF64;
/// `R_X86_64_DTPMOD64`: `*(S + A)` — the DTV module id of a TLS
/// symbol's defining object (the `__tls_get_addr` pair's first word;
/// the caller's `S` is the assigned module id).
pub const R_X86_64_DTPMOD64: u32 = DTPMOD64;
/// `R_X86_64_DTPOFF64`: `*(S + A)` — the offset of a TLS symbol within
/// its module's block (the `__tls_get_addr` pair's second word; the
/// caller's `S` is the symbol's `st_value`).
pub const R_X86_64_DTPOFF64: u32 = DTPOFF64;

/// Where relocations write: the linker-side half of the seam. The
/// writer's space is whatever the placement model is filling (a flat
/// blob for the loader, one frame for Link — addressed by its own
/// offsets).
pub trait PatchWriter {
    /// Writes `value` (little-endian u64) at byte offset `off`.
    fn patch(&mut self, off: u64, value: u64) -> Result<(), &'static str>;
}

impl PatchWriter for [u8] {
    fn patch(&mut self, off: u64, value: u64) -> Result<(), &'static str> {
        let off = off as usize;
        if off.checked_add(8).is_none_or(|e| e > self.len()) {
            return Err("elf: patch outside the image");
        }
        self[off..off + 8].copy_from_slice(&value.to_le_bytes());
        Ok(())
    }
}

/// The placement context: how a link-time address maps into the
/// writer's space, and what the load base is.
pub struct RelocCtx<'m> {
    /// The load base every absolute value is built against.
    pub base: u64,
    /// Link-time VA → writer-space byte offset (a flat PIE map is
    /// `addr − base_vaddr`; the loader's blob remaps through its slots).
    pub map: &'m dyn Fn(u64) -> Result<u64, &'static str>,
}

/// One raw RELA entry. `r_sym` rides along for the inter-object half
/// ([`apply_rela_sym`]); the self-contained half ignores it.
#[derive(Clone, Copy, Debug)]
pub struct Rela {
    pub r_offset: u64,
    pub r_type: u32,
    /// The symbol index (`r_info >> 32`) — which dynsym entry the
    /// relocation binds.
    pub r_sym: u32,
    pub r_addend: i64,
}

/// Runs `f` for every RELA of every `SHT_RELA` section (section order).
/// The caller owns the policy: filtering by type, bounds and target
/// kind all happen in `f` — this loop only finds the entries.
pub fn for_each_rela<F>(bytes: &[u8], mut f: F) -> Result<(), &'static str>
where
    F: FnMut(Rela) -> Result<(), &'static str>,
{
    let elf = ElfBytes::<LittleEndian>::minimal_parse(bytes).map_err(|_| "elf: malformed image")?;
    let shdrs = elf.section_headers().ok_or("elf: no section headers")?;
    for shdr in shdrs.iter() {
        if shdr.sh_type != SHT_RELA {
            continue;
        }
        let relas = elf
            .section_data_as_relas(&shdr)
            .map_err(|_| "elf: malformed relocations")?;
        for rela in relas {
            f(Rela {
                r_offset: rela.r_offset,
                r_type: rela.r_type,
                r_sym: rela.r_sym,
                r_addend: rela.r_addend,
            })?;
        }
    }
    Ok(())
}

/// Applies one RELA through the handler table: computes the value from
/// the context and writes it through the writer at the mapped offset.
/// v1 speaks only `RELATIVE`; a v1 image carrying anything else is a
/// refusal (the placement never guesses).
pub fn apply_rela<W: PatchWriter + ?Sized>(
    ctx: &RelocCtx,
    rela: Rela,
    writer: &mut W,
) -> Result<(), &'static str> {
    match rela.r_type {
        RELATIVE => {
            let value = ctx.base.wrapping_add((ctx.map)(rela.r_addend as u64)?);
            let off = (ctx.map)(rela.r_offset)?;
            writer.patch(off, value)
        }
        _ => Err("elf: non-RELATIVE relocation (not self-contained)"),
    }
}

/// The inter-object half of the vocabulary: a relocation whose value
/// is built from a *resolved symbol* `S` (the caller's policy — a link
/// map BFS, a test double — chose it; this table only does the
/// arithmetic). `GLOB_DAT` and `JUMP_SLOT` share the `*(B + S + A)`
/// shape; the TLS trio (`TPOFF64`/`DTPMOD64`/`DTPOFF64`) shares the
/// `*(S + A)` shape — the caller's `S` is the TLS policy word the type
/// names, and the base never enters it (a TLS word is not a placed
/// address). Anything else (including `RELATIVE`, whose half is
/// [`apply_rela`]) is a refusal.
pub fn apply_rela_sym<W: PatchWriter + ?Sized>(
    ctx: &RelocCtx,
    rela: Rela,
    sym_value: u64,
    writer: &mut W,
) -> Result<(), &'static str> {
    match rela.r_type {
        GLOB_DAT | JUMP_SLOT | ABS64 => {
            let value = sym_value.wrapping_add(rela.r_addend as u64);
            let off = (ctx.map)(rela.r_offset)?;
            writer.patch(off, value)
        }
        TPOFF64 | DTPMOD64 | DTPOFF64 => {
            let value = sym_value.wrapping_add(rela.r_addend as u64);
            let off = (ctx.map)(rela.r_offset)?;
            writer.patch(off, value)
        }
        _ => Err("elf: non-symbolic relocation (the S-based table)"),
    }
}

/// The flat PIE map: link-time VA → offset from the load base, refusing
/// addresses outside `[base_vaddr, top_vaddr)`. The map Link's pipeline
/// uses (one uniformly placed image per task space).
pub fn flat_map(
    base_vaddr: u64,
    top_vaddr: u64,
) -> impl Fn(u64) -> Result<u64, &'static str> {
    move |addr: u64| {
        if addr < base_vaddr || addr >= top_vaddr {
            return Err("elf: relocation address outside the image");
        }
        Ok(addr - base_vaddr)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::testelf::elf64_with_relas;
    use std::prelude::rust_2024::*;

    const ET_DYN: u16 = 3;
    const PT_LOAD_T: u32 = 1;
    const PF_X_T: u32 = 1;
    const PF_W_T: u32 = 2;
    const PF_R_T: u32 = 4;
    const JUMP_SLOT: u32 = 7;

    /// The house PIE: one RX page, one RW page; the relocation targets
    /// the data page's first word and points into the text.
    const BASE: u64 = 0x0010_0000;

    fn house(relas: &[(u64, u32, i64)]) -> Vec<u8> {
        let specs: Vec<_> = relas
            .iter()
            .map(|&(off, ty, addend)| crate::testelf::RelaSpec { off, ty, sym: 0, addend })
            .collect();
        elf64_with_relas(
            ET_DYN,
            BASE + 0x10,
            &[
                (PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, BASE, 0x1000, 0x1000),
                (PT_LOAD_T, PF_R_T | PF_W_T, 0x2000, BASE + 0x1000, 0x100, 0x200),
            ],
            &specs,
        )
    }

    fn ctx<'m>(base: u64, map: &'m impl Fn(u64) -> Result<u64, &'static str>) -> RelocCtx<'m> {
        RelocCtx { base, map }
    }

    #[test]
    fn a_relative_relocation_patches_base_plus_addend() {
        let bytes = house(&[(BASE + 0x1000, RELATIVE, (BASE + 0x80) as i64)]);
        let map = flat_map(BASE, BASE + 0x1200);
        let c = ctx(0x7_0000_0000, &map);
        let mut blob = vec![0u8; 0x1200];
        for_each_rela(&bytes, |rela| apply_rela(&c, rela, blob.as_mut_slice())).expect("applies");
        assert_eq!(
            u64::from_le_bytes(blob[0x1000..0x1008].try_into().unwrap()),
            0x7_0000_0000 + 0x80,
            "the pointer names the text at its runtime address"
        );
    }

    #[test]
    fn every_rela_entry_applies_in_section_order() {
        let bytes = house(&[
            (BASE + 0x1000, RELATIVE, (BASE + 0x80) as i64),
            (BASE + 0x1008, RELATIVE, (BASE + 0x90) as i64),
        ]);
        let map = flat_map(BASE, BASE + 0x1200);
        let c = ctx(0, &map);
        let mut blob = vec![0u8; 0x1200];
        for_each_rela(&bytes, |rela| apply_rela(&c, rela, blob.as_mut_slice())).expect("applies");
        assert_eq!(u64::from_le_bytes(blob[0x1000..0x1008].try_into().unwrap()), 0x80);
        assert_eq!(u64::from_le_bytes(blob[0x1008..0x1010].try_into().unwrap()), 0x90);
    }

    #[test]
    fn a_non_relative_relocation_refuses() {
        let bytes = house(&[(BASE + 0x1000, JUMP_SLOT, 0)]);
        let map = flat_map(BASE, BASE + 0x1200);
        let c = ctx(0, &map);
        let mut blob = vec![0u8; 0x1200];
        assert_eq!(
            for_each_rela(&bytes, |rela| apply_rela(&c, rela, blob.as_mut_slice())).unwrap_err(),
            "elf: non-RELATIVE relocation (not self-contained)"
        );
    }

    #[test]
    fn an_outside_address_refuses_through_the_map() {
        let _bytes = house(&[(BASE + 0x1000, RELATIVE, (BASE + 0x80) as i64)]);
        let map = flat_map(BASE, BASE + 0x1200);
        let c = ctx(0, &map);
        let mut blob = vec![0u8; 0x1200];
        // The addend sits in the image; an offset past the image top
        // refuses through the map.
        let bad = Rela {
            r_offset: BASE + 0x1200,
            r_type: RELATIVE,
            r_sym: 0,
            r_addend: (BASE + 0x80) as i64,
        };
        assert_eq!(
            apply_rela(&c, bad, blob.as_mut_slice()).unwrap_err(),
            "elf: relocation address outside the image"
        );
        // The driver relays the same refusal for a file-carried entry.
        let bytes = house(&[(BASE + 0x1200, RELATIVE, (BASE + 0x80) as i64)]);
        assert!(for_each_rela(&bytes, |rela| apply_rela(&c, rela, blob.as_mut_slice())).is_err());
    }
    #[test]
    fn the_slice_writer_bounds_checks() {
        let mut blob = [0u8; 16];
        assert_eq!(blob.patch(8, 1).map(|_| ()), Ok(()));
        assert_eq!(blob.patch(9, 1).unwrap_err(), "elf: patch outside the image");
        assert_eq!(blob.patch(u64::MAX, 1).unwrap_err(), "elf: patch outside the image");
    }

    #[test]
    fn the_sym_index_rides_along_from_r_info() {
        // A GLOB_DAT entry naming dynsym slot 5: the walker must surface
        // r_sym — the inter-object half's whole input.
        let mut bytes = house(&[]);
        crate::testelf::append_rela(&mut bytes, crate::testelf::RelaSpec {
            off: BASE + 0x1000,
            ty: GLOB_DAT,
            addend: 0,
            sym: 5,
        });
        let mut seen: Vec<Rela> = Vec::new();
        for_each_rela(&bytes, |rela| {
            seen.push(rela);
            Ok(())
        })
        .expect("walks");
        assert_eq!(seen.len(), 1);
        assert_eq!((seen[0].r_type, seen[0].r_sym), (GLOB_DAT, 5));
    }

    #[test]
    fn symbolic_relocations_bind_the_resolved_value() {
        // One GLOB_DAT and one JUMP_SLOT into the data page: both write
        // S + A at the mapped offset — the caller's S (0x7_0000_1000)
        // is policy, the arithmetic is this table's.
        let mut bytes = house(&[]);
        crate::testelf::append_rela(&mut bytes, crate::testelf::RelaSpec {
            off: BASE + 0x1000,
            ty: GLOB_DAT,
            addend: 0x10,
            sym: 1,
        });
        crate::testelf::append_rela(&mut bytes, crate::testelf::RelaSpec {
            off: BASE + 0x1008,
            ty: JUMP_SLOT,
            addend: -0x8,
            sym: 2,
        });
        let map = flat_map(BASE, BASE + 0x1200);
        let c = ctx(0, &map);
        let mut blob = vec![0u8; 0x1200];
        for_each_rela(&bytes, |rela| {
            apply_rela_sym(&c, rela, 0x7_0000_1000, blob.as_mut_slice())
        })
        .expect("applies");
        assert_eq!(
            u64::from_le_bytes(blob[0x1000..0x1008].try_into().unwrap()),
            0x7_0000_1010,
            "GLOB_DAT: S + A"
        );
        assert_eq!(
            u64::from_le_bytes(blob[0x1008..0x1010].try_into().unwrap()),
            0x7_0000_0FF8,
            "JUMP_SLOT: S + A (a negative addend wraps)"
        );
    }

    #[test]
    fn the_tls_trio_binds_the_policy_word() {
        // TPOFF64, DTPMOD64, DTPOFF64: each writes S + A at the mapped
        // offset — the caller's S is the TLS policy word the type
        // names (a tpoff is negative for a block below TP; the module
        // id and block offset are plain words). The base never enters.
        let map = flat_map(BASE, BASE + 0x1200);
        let c = ctx(0x9_0000_0000, &map);
        let mut blob = vec![0u8; 0x1200];
        for (i, &(ty, s, a)) in [
            (TPOFF64, (-0x18i64) as u64, 0),
            (DTPMOD64, 3, 0),
            (DTPOFF64, 0x20, 0),
        ]
        .iter()
        .enumerate()
        {
            let rela =
                Rela { r_offset: BASE + 0x1000 + i as u64 * 8, r_type: ty, r_sym: 1, r_addend: a };
            apply_rela_sym(&c, rela, s, blob.as_mut_slice()).expect("the TLS trio applies");
        }
        assert_eq!(
            u64::from_le_bytes(blob[0x1000..0x1008].try_into().unwrap()),
            (-0x18i64) as u64,
            "TPOFF64: the tpoff rides whole (a block below TP is negative)"
        );
        assert_eq!(
            u64::from_le_bytes(blob[0x1008..0x1010].try_into().unwrap()),
            3,
            "DTPMOD64: the assigned module id"
        );
        assert_eq!(
            u64::from_le_bytes(blob[0x1010..0x1018].try_into().unwrap()),
            0x20,
            "DTPOFF64: the symbol's offset within its block"
        );
    }

    #[test]
    fn the_absolute_word_binds_like_a_glob_dat() {
        // LLD spells a preemptible GOT slot as R_X86_64_64 (GNU ld uses
        // GLOB_DAT): the same S+A policy, one more arm.
        let map = flat_map(BASE, BASE + 0x1200);
        let c = ctx(0, &map);
        let mut blob = vec![0u8; 0x1200];
        let rela = Rela { r_offset: BASE + 0x1000, r_type: ABS64, r_sym: 1, r_addend: 0x18 };
        apply_rela_sym(&c, rela, 0x2000, blob.as_mut_slice()).expect("the absolute word binds");
        assert_eq!(
            u64::from_le_bytes(blob[0x1000..0x1008].try_into().unwrap()),
            0x2018,
            "S + A, the GLOB_DAT arithmetic"
        );
    }

    #[test]
    fn the_symbolic_table_refuses_every_other_type() {
        let map = flat_map(BASE, BASE + 0x1200);
        let c = ctx(0, &map);
        let mut blob = vec![0u8; 0x1200];
        // RELATIVE is the other half's type.
        for ty in [RELATIVE] {
            let rela = Rela { r_offset: BASE + 0x1000, r_type: ty, r_sym: 1, r_addend: 0 };
            assert_eq!(
                apply_rela_sym(&c, rela, 0x1000, blob.as_mut_slice()).unwrap_err(),
                "elf: non-symbolic relocation (the S-based table)",
                "type {ty}"
            );
        }
        // And an out-of-image target still refuses through the map —
        // the TLS trio takes the same road.
        let bad = Rela { r_offset: BASE + 0x2000, r_type: GLOB_DAT, r_sym: 1, r_addend: 0 };
        assert_eq!(
            apply_rela_sym(&c, bad, 0x1000, blob.as_mut_slice()).unwrap_err(),
            "elf: relocation address outside the image"
        );
        let tls_bad = Rela { r_offset: BASE + 0x2000, r_type: TPOFF64, r_sym: 1, r_addend: 0 };
        assert_eq!(
            apply_rela_sym(&c, tls_bad, 0x1000, blob.as_mut_slice()).unwrap_err(),
            "elf: relocation address outside the image"
        );
    }

    #[test]
    fn an_image_without_sections_refuses_the_driver() {
        // The plain phdr-only splice (no section headers): the driver
        // cannot find RELAs in a file that has none.
        let bytes = crate::testelf::elf64(
            ET_DYN,
            BASE,
            &[(PT_LOAD_T, PF_R_T | PF_W_T, 0x1000, BASE, 0x1000, 0x1000)],
        );
        let map = flat_map(BASE, BASE + 0x1000);
        let c = ctx(0, &map);
        let mut blob = vec![0u8; 0x1000];
        assert_eq!(
            for_each_rela(&bytes, |rela| apply_rela(&c, rela, blob.as_mut_slice())).unwrap_err(),
            "elf: no section headers"
        );
    }
}
