//! Load-time relocations of a raw ELF image (the file the FS serves,
//! not a flat memory image): the spawners' shared pass.
//!
//! Moved here from `srv-dev` (`spawn::apply_relative_relocs`, which
//! now delegates) so that every spawner relocates the same way —
//! `srv-exec` did not relocate at all before (2026-12-07).
//!
//! Applied per copy window: `dst` is the window's bytes, its first byte
//! the link-time VA `link_vaddr`; records whose target falls inside it
//! are written, everything else is skipped:
//!
//! * `R_X86_64_RELATIVE` → `base + addend`;
//! * `R_X86_64_TPOFF64` against a local symbol (symbol index 0) →
//!   the thread-pointer offset of `addend` in the static TLS block
//!   ([`crate::tls::tpoff`]); needs the image's template.
//!
//! Other kinds do not occur in freestanding static-PIE images (the
//! linker relaxes TLS accesses to local-exec in an executable) and are
//! skipped. A malformed table applies nothing.

use crate::tls::{self, Template};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const R_X86_64_RELATIVE: u64 = 8;
const R_X86_64_TPOFF64: u64 = 18;
const RELA_BYTES: usize = 24;

/// Applies the image's relocations landing in one copy window (see the
/// module docs). `tls` is the image's template, when it has one.
pub fn apply_raw(image: &[u8], link_vaddr: u64, dst: &mut [u8], base: u64, tls: Option<&Template>) {
    let win_end = link_vaddr.saturating_add(dst.len() as u64);
    each_raw(image, base, tls, |r_offset, value| {
        if r_offset >= link_vaddr && r_offset.saturating_add(8) <= win_end {
            let at = (r_offset - link_vaddr) as usize;
            dst[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
    });
}

/// Whether a relocation writes any byte of `range` (link addresses).
pub fn lands_in(image: &[u8], range: &core::ops::Range<u64>, tls: Option<&Template>) -> bool {
    let mut lands = false;
    each_raw(image, 0, tls, |r_offset, _| {
        lands |= r_offset < range.end && r_offset.saturating_add(8) > range.start;
    });
    lands
}

/// Every word the image's relocations write: its link address, the value.
fn each_raw(image: &[u8], base: u64, tls: Option<&Template>, mut each: impl FnMut(u64, u64)) {
    let rd16 = |off: usize| -> Option<u64> {
        image.get(off..off + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u64)
    };
    let rd32 = |off: usize| -> Option<u32> {
        image.get(off..off + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let rd64 = |off: usize| -> Option<u64> {
        let b = image.get(off..off + 8)?;
        let mut w = [0u8; 8];
        w.copy_from_slice(b);
        Some(u64::from_le_bytes(w))
    };
    let (Some(phoff), Some(phentsize), Some(phnum)) = (rd64(32), rd16(54), rd16(56)) else {
        return;
    };
    if phentsize != 56 || phnum == 0 || phnum > 64 {
        return;
    }
    let phdr = |i: u64| -> Option<(u32, u64, u64, u64)> {
        let p = phoff.checked_add(i * 56)? as usize;
        // (type, offset, vaddr, filesz)
        Some((rd32(p)?, rd64(p + 8)?, rd64(p + 16)?, rd64(p + 32)?))
    };
    // A link-time VA → its file offset (inside some PT_LOAD's file bytes).
    let file_of = |va: u64| -> Option<u64> {
        (0..phnum).filter_map(phdr).find_map(|(kind, off, vaddr, filesz)| {
            (kind == PT_LOAD && va >= vaddr && va - vaddr < filesz).then(|| off + (va - vaddr))
        })
    };
    let Some((_, dyn_off, _, dyn_sz)) =
        (0..phnum).filter_map(phdr).find(|(kind, ..)| *kind == PT_DYNAMIC)
    else {
        return;
    };
    let (mut rela_va, mut rela_sz) = (0u64, 0u64);
    let mut pos = 0u64;
    while pos + 16 <= dyn_sz {
        let (Some(tag), Some(val)) = (rd64((dyn_off + pos) as usize), rd64((dyn_off + pos + 8) as usize))
        else {
            return;
        };
        match tag {
            DT_RELA => rela_va = val,
            DT_RELASZ => rela_sz = val,
            DT_RELAENT if val != RELA_BYTES as u64 => return,
            DT_NULL => break,
            _ => {}
        }
        pos += 16;
    }
    if rela_va == 0 || rela_sz == 0 || rela_sz % RELA_BYTES as u64 != 0 {
        return;
    }
    let Some(rela_off) = file_of(rela_va) else { return };
    let Some(relas) = rela_off
        .checked_add(rela_sz)
        .and_then(|end| image.get(rela_off as usize..end as usize))
    else {
        return;
    };
    for rela in relas.chunks_exact(RELA_BYTES) {
        let word = |i: usize| {
            let mut w = [0u8; 8];
            w.copy_from_slice(&rela[i * 8..i * 8 + 8]);
            u64::from_le_bytes(w)
        };
        let (r_offset, r_info, addend) = (word(0), word(1), word(2));
        let value = match (r_info & 0xffff_ffff, r_info >> 32, tls) {
            (R_X86_64_RELATIVE, _, _) => base.wrapping_add(addend),
            (R_X86_64_TPOFF64, 0, Some(t)) => tls::tpoff(t, addend),
            _ => continue,
        };
        each(r_offset, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal raw ELF: one PT_LOAD (file 0, vaddr 0, 0x2000 bytes)
    /// and a PT_DYNAMIC at 0x1000 naming a RELA table at 0x1100.
    fn image(relas: &[(u64, u64, u64)]) -> Vec<u8> {
        let mut img = vec![0u8; 0x2000];
        img[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        img[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        img[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
        let ph = |img: &mut Vec<u8>, i: usize, kind: u32, off: u64, va: u64, sz: u64| {
            let p = 64 + i * 56;
            img[p..p + 4].copy_from_slice(&kind.to_le_bytes());
            img[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
            img[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
            img[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
        };
        ph(&mut img, 0, PT_LOAD, 0, 0, 0x2000);
        ph(&mut img, 1, PT_DYNAMIC, 0x1000, 0x1000, 0x40);
        let dynamic = [(DT_RELA, 0x1100u64), (DT_RELASZ, (relas.len() * 24) as u64), (DT_RELAENT, 24), (DT_NULL, 0)];
        for (i, (tag, val)) in dynamic.iter().enumerate() {
            let p = 0x1000 + i * 16;
            img[p..p + 8].copy_from_slice(&tag.to_le_bytes());
            img[p + 8..p + 16].copy_from_slice(&val.to_le_bytes());
        }
        for (i, (off, info, add)) in relas.iter().enumerate() {
            let p = 0x1100 + i * 24;
            img[p..p + 8].copy_from_slice(&off.to_le_bytes());
            img[p + 8..p + 16].copy_from_slice(&info.to_le_bytes());
            img[p + 16..p + 24].copy_from_slice(&add.to_le_bytes());
        }
        img
    }

    fn rd(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn relative_and_local_tpoff_land_in_their_window() {
        let img = image(&[
            (0x1808, R_X86_64_RELATIVE, 0x40),
            (0x1810, R_X86_64_TPOFF64, 8),
            (0x1818, R_X86_64_TPOFF64 | 5 << 32, 8), // a named symbol: skipped
            (0x0008, R_X86_64_RELATIVE, 0x10),       // another window
        ]);
        let tm = Template { vaddr: 0, filesz: 0x10, memsz: 0x40, align: 16 };
        let mut win = vec![0u8; 0x1000];
        apply_raw(&img, 0x1000, &mut win, 0x1_0000_0000, Some(&tm));
        assert_eq!(rd(&win, 0x808), 0x1_0000_0040);
        assert_eq!(rd(&win, 0x810) as i64, -0x38);
        assert_eq!(rd(&win, 0x818), 0, "named TPOFF needs a symbol table");
        assert!(win[..0x800].iter().all(|&b| b == 0), "the other window's record stays out");
    }

    #[test]
    fn tpoff_without_a_template_is_skipped() {
        let img = image(&[(0x1810, R_X86_64_TPOFF64, 8)]);
        let mut win = vec![0u8; 0x1000];
        apply_raw(&img, 0x1000, &mut win, 0x1_0000_0000, None);
        assert!(win.iter().all(|&b| b == 0));
    }

    #[test]
    fn lands_in_sees_a_word_across_the_edge() {
        let img = image(&[(0x1ffc, R_X86_64_RELATIVE, 0x40), (0x1810, R_X86_64_TPOFF64, 8)]);
        assert!(lands_in(&img, &(0x1000..0x2000), None));
        assert!(lands_in(&img, &(0x2000..0x3000), None), "its last four bytes");
        assert!(!lands_in(&img, &(0x3000..0x4000), None));
        assert!(!lands_in(&img, &(0x1000..0x1900), None), "no template, no word");
    }

    #[test]
    fn a_malformed_image_applies_nothing() {
        let mut win = vec![0u8; 0x100];
        apply_raw(&[0u8; 16], 0, &mut win, 0x1000, None);
        assert!(win.iter().all(|&b| b == 0));
    }
}
