//! ELF64 object loading shared by the loader, SRV.Link and librtld
//! (docs/link-server.md §9) — the one ELF implementation in the system.
//!
//! Zero-alloc, zero-copy parsing through the `elf` crate; every shape a
//! placement model cannot honor is a refusal, never a guess:
//!
//! * [`parse`] — `ET_EXEC`/`ET_DYN` `PT_LOAD`s normalized to the W^X
//!   kinds the kernel's records use (0 = RX, 1 = R, 2 = RW), with the
//!   hardening refusals both consumers need: no `PT_INTERP` (dynamic
//!   linking is *our* job, not an interpreter file's), no overlapping
//!   segments, no segment overrunning the file (`filesz > memsz`
//!   included), ≤ 8 load segments, the entry inside the image, at most
//!   one `PT_TLS` (recorded — the template both the loader and Link hand
//!   to the kernel's spawn path).
//! * [`reloc`] — the relocation seam: the type → handler table and the
//!   [`reloc::PatchWriter`] each placement model implements (the
//!   loader's flat blob, Link's per-frame pages).
//!
//! The crate carries no placement policy of its own: the loader re-slots
//! segments into its blob, Link maps raw `PT_LOAD`s page by page — both
//! on top of the same parsed [`Image`].

#![no_std]

use elf::abi::{ET_DYN, ET_EXEC, PF_W, PF_X, PT_GNU_RELRO, PT_INTERP, PT_LOAD, PT_TLS};
use elf::endian::LittleEndian;
use elf::file::Class;
use elf::ElfBytes;

pub mod reloc;

/// `Segment::kind`: read + execute (`.text`) — the kernel's encoding.
pub const KIND_RX: u64 = 0;
/// `Segment::kind`: read-only (`.rodata`).
pub const KIND_RO: u64 = 1;
/// `Segment::kind`: read + write, never executable (`.data`/`.bss`).
pub const KIND_RW: u64 = 2;

/// One loadable segment (W^X kind: 0 RX, 1 R, 2 RW — the kernel's
/// `KernelSegment`/`ServerSegment` encoding).
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub file_off: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub kind: u64,
}

/// The image's ELF type: a static executable (`ET_EXEC`) or a
/// position-independent one (`ET_DYN` — what servers and libraries are).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageKind {
    Exec,
    Dyn,
}

/// The `PT_TLS` template description (the kernel allocates the block;
/// the loader and Link only bake the template bytes into the task).
#[derive(Clone, Copy, Debug)]
pub struct Tls {
    /// Link-time VA of the template (inside a `PT_LOAD`).
    pub vaddr: u64,
    /// Template length (`.tdata`); must not exceed `memsz`.
    pub filesz: u64,
    /// The whole block's size (`.tdata` + `.tbss`).
    pub memsz: u64,
    /// The block's alignment (0 and 1 mean "none").
    pub align: u64,
}

/// A parsed static/PIE ELF image.
#[derive(Debug)]
pub struct Image {
    pub kind: ImageKind,
    pub entry: u64,
    /// Lowest `p_vaddr` — every placement maps segments at
    /// `base + (vaddr − base_vaddr)` (uniform layout: RIP-relative
    /// addressing, which no relocation can remap, resolves as
    /// assembled).
    pub base_vaddr: u64,
    /// Span end (the allocation size is `span()`, page-rounded by the
    /// caller).
    pub top_vaddr: u64,
    pub segments: [Segment; 8],
    pub count: usize,
    pub tls: Option<Tls>,
    /// Page range made read-only after relocations, in link-time addresses.
    pub relro: Option<core::ops::Range<u64>>,
}

impl Image {
    /// Total bytes the image occupies at its chosen base (not
    /// page-rounded — the caller rounds up).
    pub fn span(&self) -> u64 {
        self.top_vaddr - self.base_vaddr
    }
}

/// Parses the ELF header and program headers; refuses anything but
/// little-endian ELF64 executables (static or PIE) with ≤ 8 load
/// segments. Overlapping `PT_LOAD`s, a `PT_INTERP`, a segment
/// overrunning the file (`filesz > memsz` included) and an entry
/// outside every segment are refused — a lying image fails as a parse
/// error, never as a half-copied placement whose records disagree with
/// memory.
pub fn parse(bytes: &[u8]) -> Result<Image, &'static str> {
    let image =
        ElfBytes::<LittleEndian>::minimal_parse(bytes).map_err(|_| "elf: malformed image")?;
    if image.ehdr.class != Class::ELF64 {
        return Err("elf: not ELF64");
    }
    if image.ehdr.e_type != ET_EXEC && image.ehdr.e_type != ET_DYN {
        return Err("elf: neither ET_EXEC nor ET_DYN");
    }
    let segments = image.segments().ok_or("elf: no program header table")?;
    if segments.iter().any(|s| s.p_type == PT_INTERP) {
        // An interpreter means dynamic linking through a file — on this
        // side of the system the dynamic linker is the platform itself
        // (SRV.Link / librtld), never an interpreter image.
        return Err("elf: has an interpreter");
    }
    let mut out = Image {
        kind: if image.ehdr.e_type == ET_EXEC {
            ImageKind::Exec
        } else {
            ImageKind::Dyn
        },
        entry: image.ehdr.e_entry,
        base_vaddr: u64::MAX,
        top_vaddr: 0,
        segments: [Segment { file_off: 0, vaddr: 0, filesz: 0, memsz: 0, kind: 0 }; 8],
        count: 0,
        tls: None,
        relro: None,
    };
    for seg in segments.iter() {
        if seg.p_type != PT_LOAD {
            continue;
        }
        if seg.p_memsz == 0 {
            continue;
        }
        // Hardening: the segment must stay inside the file and inside
        // the image span — a crafted `p_vaddr + p_memsz` pair could
        // otherwise under-allocate the image and turn the placement's
        // copy into an out-of-bounds write.
        if seg.p_filesz > seg.p_memsz
            || seg.p_offset.checked_add(seg.p_filesz).is_none_or(|e| e > bytes.len() as u64)
        {
            return Err("elf: segment overruns the file");
        }
        if out.count == 8 {
            return Err("elf: more than 8 load segments");
        }
        // Hardening, strict W^X: no segment is both writable and
        // executable (it would have to be mapped one way or the other —
        // a silent downgrade hides a broken link; refuse instead).
        if seg.p_flags & PF_W != 0 && seg.p_flags & PF_X != 0 {
            return Err("elf: a writable and executable segment (W^X)");
        }
        // Hardening: link-time ranges must not overlap — two segments
        // naming the same pages would leave the placement's records
        // disagreeing with what memory actually holds.
        let seg_end = seg
            .p_vaddr
            .checked_add(seg.p_memsz)
            .ok_or("elf: segment end overflows")?;
        let kind = if seg.p_flags & PF_X != 0 {
            KIND_RX
        } else if seg.p_flags & PF_W != 0 {
            KIND_RW
        } else {
            KIND_RO
        };
        for s in &out.segments[..out.count] {
            if seg.p_vaddr < s.vaddr + s.memsz && s.vaddr < seg_end {
                return Err("elf: overlapping load segments");
            }
        }
        out.segments[out.count] = Segment {
            file_off: seg.p_offset,
            vaddr: seg.p_vaddr,
            filesz: seg.p_filesz,
            memsz: seg.p_memsz,
            kind,
        };
        out.count += 1;
        out.base_vaddr = out.base_vaddr.min(seg.p_vaddr);
        out.top_vaddr = out.top_vaddr.max(seg_end);
    }
    if out.count == 0 {
        return Err("elf: no load segments");
    }
    // Hardening: the first instruction must land inside the image — an
    // entry outside the segments is a jump to an unmapped address.
    if out.entry < out.base_vaddr || out.entry >= out.top_vaddr {
        return Err("elf: entry outside the load segments");
    }
    // The TLS template: at most one (two `PT_TLS`s is a broken image),
    // recorded for the kernel-allocated block both consumers describe.
    for seg in segments.iter() {
        if seg.p_type == PT_TLS {
            if out.tls.is_some() {
                return Err("elf: more than one PT_TLS");
            }
            out.tls = Some(Tls {
                vaddr: seg.p_vaddr,
                filesz: seg.p_filesz,
                memsz: seg.p_memsz,
                align: seg.p_align,
            });
        }
    }
    for seg in segments.iter().filter(|s| s.p_type == PT_GNU_RELRO && s.p_memsz != 0) {
        let end = seg.p_vaddr.checked_add(seg.p_memsz).ok_or("elf: RELRO overflows")?;
        if out.relro.is_some() || !out.segments[..out.count].iter().any(|load| {
            load.kind != KIND_RX && seg.p_vaddr >= load.vaddr
                && end <= (load.vaddr + load.memsz).checked_next_multiple_of(4096).unwrap_or(0)
        }) {
            return Err("elf: invalid PT_GNU_RELRO");
        }
        // The trailing partial page can contain ordinary writable data.
        out.relro = Some((seg.p_vaddr & !0xfff)..(end & !0xfff));
    }
    Ok(out)
}

/// Read the loader's dynamic table directly from the program headers.
pub fn dynamic_table(bytes: &[u8]) -> Result<Option<elf::dynamic::DynamicTable<'_, LittleEndian>>, &'static str> {
    let elf = ElfBytes::<LittleEndian>::minimal_parse(bytes).map_err(|_| "elf: malformed image")?;
    let segments = elf.segments().ok_or("elf: no program header table")?;
    let mut dynamic = segments.iter().filter(|seg| seg.p_type == elf::abi::PT_DYNAMIC);
    let Some(seg) = dynamic.next() else { return Ok(None) };
    if dynamic.next().is_some() || seg.p_filesz % 16 != 0 {
        return Err("elf: malformed PT_DYNAMIC");
    }
    let data = elf.segment_data(&seg).map_err(|_| "elf: malformed PT_DYNAMIC")?;
    Ok(Some(elf::dynamic::DynamicTable::new(LittleEndian, Class::ELF64, data)))
}

/// Whether the executable needs its runtime linker before entering main.
pub fn needs_dynamic_linker(bytes: &[u8]) -> Result<bool, &'static str> {
    Ok(dynamic_table(bytes)?.is_some_and(|table| {
        table.iter().take_while(|entry| entry.d_tag != elf::abi::DT_NULL)
            .any(|entry| entry.d_tag == elf::abi::DT_NEEDED)
    }))
}

/// Whether any two segments' page ranges overlap — the precondition of
/// every one-W^X-kind-per-page placement model: a page that is both text
/// and data cannot honor either flag, and the loader's blob records as
/// well as Link's per-frame mappings refuse instead of guessing.
pub fn segments_share_page(image: &Image) -> bool {
    for i in 0..image.count {
        for j in (i + 1)..image.count {
            let (a, b) = (&image.segments[i], &image.segments[j]);
            let a_lo = a.vaddr / 4096;
            let a_hi = (a.vaddr + a.memsz).div_ceil(4096);
            let b_lo = b.vaddr / 4096;
            let b_hi = (b.vaddr + b.memsz).div_ceil(4096);
            if a_lo < b_hi && b_lo < a_hi {
                return true;
            }
        }
    }
    false
}

/// Looks up one symbol's value (`st_value`) by name through the crate's
/// `.symtab`/`.strtab` pair — how the loader resolves the kernel's
/// `__krnl_ap_main` (the named-export contract).
pub fn symbol_value(bytes: &[u8], name: &str) -> Result<u64, &'static str> {
    let image = ElfBytes::<LittleEndian>::minimal_parse(bytes)
        .map_err(|_| "elf: malformed image")?;
    let Some((symtab, strtab)) = image
        .symbol_table()
        .map_err(|_| "elf: malformed symtab")?
    else {
        return Err("elf: no symtab (stripped kernel image?)");
    };
    for sym in symtab.iter() {
        if sym.st_name == 0 {
            continue;
        }
        let sym_name = strtab.get(sym.st_name as usize).map_err(|_| "elf: strtab range")?;
        if sym_name == name {
            return Ok(sym.st_value);
        }
    }
    Err("elf: symbol not found")
}

#[cfg(test)]
pub(crate) mod testelf;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::testelf::{elf64, Ph};
    use super::*;
    use std::prelude::rust_2024::*;

    const PT_LOAD_T: u32 = 1;
    const PT_INTERP_T: u32 = 3;
    const PT_TLS_T: u32 = 7;
    const PF_X_T: u32 = 1;
    const PF_W_T: u32 = 2;
    const PF_R_T: u32 = 4;

    /// The house shape: a higher-half static kernel — RX text, R
    /// rodata, RW data — with its entry inside the text.
    const TEXT: u64 = 0xffff_ffff_8000_0000;

    fn house_kernel() -> Vec<u8> {
        elf64(
            ET_EXEC,
            TEXT + 0x100,
            &[
                (PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, TEXT, 0x2000, 0x2000),
                (PT_LOAD_T, PF_R_T, 0x3000, TEXT + 0x2000, 0x800, 0x800),
                (PT_LOAD_T, PF_R_T | PF_W_T, 0x3800, TEXT + 0x3000, 0x400, 0x1000),
            ],
        )
    }

    #[test]
    fn a_static_kernel_parses_into_wx_segments() {
        let img = parse(&house_kernel()).expect("the house kernel parses");
        assert_eq!(img.kind, ImageKind::Exec);
        assert_eq!(img.count, 3);
        assert_eq!(img.entry, TEXT + 0x100);
        assert_eq!(img.base_vaddr, TEXT);
        assert_eq!(img.span(), 0x4000);
        assert_eq!((img.segments[0].kind, img.segments[1].kind, img.segments[2].kind), (0, 1, 2));
        assert!(img.tls.is_none());
    }

    #[test]
    fn overlapping_load_segments_refuse() {
        // The data segment starts inside the text segment's range.
        let f = elf64(
            ET_EXEC,
            TEXT + 0x100,
            &[
                (PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, TEXT, 0x2000, 0x2000),
                (PT_LOAD_T, PF_R_T | PF_W_T, 0x3000, TEXT + 0x1000, 0x800, 0x800),
            ],
        );
        assert_eq!(parse(&f).unwrap_err(), "elf: overlapping load segments");
    }

    #[test]
    fn strict_w_xor_x_refuses_wx_segments() {
        let wx = elf64(
            ET_EXEC,
            TEXT + 0x100,
            &[(PT_LOAD_T, PF_R_T | PF_W_T | PF_X_T, 0x1000, TEXT, 0x2000, 0x2000)],
        );
        assert_eq!(parse(&wx).unwrap_err(), "elf: a writable and executable segment (W^X)");
        // Shared pages are the loaders' refusal (segments_share_page).
    }

    #[test]
    fn an_interpreter_refuses() {
        // A PT_INTERP after the load segments: dynamic linking through
        // a file — not an image this platform places.
        let f = elf64(
            ET_EXEC,
            TEXT + 0x100,
            &[
                (PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, TEXT, 0x2000, 0x2000),
                (PT_INTERP_T, 0, 0x100, 0, 9, 0),
            ],
        );
        assert_eq!(parse(&f).unwrap_err(), "elf: has an interpreter");
    }

    #[test]
    fn filesz_over_memsz_refuses() {
        let f = elf64(
            ET_EXEC,
            TEXT + 0x100,
            &[(PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, TEXT, 0x2000, 0x1000)],
        );
        assert_eq!(parse(&f).unwrap_err(), "elf: segment overruns the file");
    }

    #[test]
    fn segment_past_the_file_refuses() {
        // Build the honest image, then truncate the data away: the
        // phdr still promises bytes the file no longer holds.
        let mut f = elf64(
            ET_EXEC,
            TEXT + 0x100,
            &[(PT_LOAD_T, PF_R_T | PF_X_T, 0xf000, TEXT, 0x2000, 0x2000)],
        );
        f.truncate(64 + 56);
        assert_eq!(parse(&f).unwrap_err(), "elf: segment overruns the file");
    }

    #[test]
    fn entry_outside_the_segments_refuses() {
        let f = elf64(
            ET_EXEC,
            TEXT + 0x9000, // far past the 0x4000-span image
            &[(PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, TEXT, 0x2000, 0x2000)],
        );
        assert_eq!(parse(&f).unwrap_err(), "elf: entry outside the load segments");
        // A zero entry is the same refusal.
        let f = elf64(
            ET_EXEC,
            0,
            &[(PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, TEXT, 0x2000, 0x2000)],
        );
        assert!(parse(&f).is_err());
    }

    #[test]
    fn more_than_eight_load_segments_refuse() {
        let phdrs: Vec<Ph> = (0..9)
            .map(|i| {
                (
                    PT_LOAD_T,
                    PF_R_T | PF_W_T,
                    0x1000,
                    TEXT + (i as u64) * 0x10_000,
                    0x1000,
                    0x1000,
                )
            })
            .collect();
        let f = elf64(ET_EXEC, TEXT, &phdrs);
        assert_eq!(parse(&f).unwrap_err(), "elf: more than 8 load segments");
    }

    #[test]
    fn a_pie_image_carries_its_kind_and_tls() {
        const BASE: u64 = 0x0010_0000;
        let f = elf64(
            ET_DYN,
            BASE + 0x10,
            &[
                (PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, BASE, 0x1000, 0x1000),
                (PT_LOAD_T, PF_R_T | PF_W_T, 0x2000, BASE + 0x1000, 0x100, 0x200),
                (PT_TLS_T, PF_R_T, 0x2000, BASE + 0x1000, 0x10, 0x20),
            ],
        );
        let img = parse(&f).expect("the house PIE parses");
        assert_eq!(img.kind, ImageKind::Dyn);
        assert_eq!(img.base_vaddr, BASE);
        assert_eq!(img.span(), 0x1200);
        let tls = img.tls.expect("the PT_TLS is recorded");
        assert_eq!((tls.vaddr, tls.filesz, tls.memsz, tls.align), (BASE + 0x1000, 0x10, 0x20, 0));
    }

    #[test]
    fn two_tls_headers_refuse() {
        const BASE: u64 = 0x0010_0000;
        let f = elf64(
            ET_DYN,
            BASE + 0x10,
            &[
                (PT_LOAD_T, PF_R_T | PF_W_T, 0x1000, BASE, 0x1000, 0x2000),
                (PT_TLS_T, PF_R_T, 0x1000, BASE, 0x10, 0x20),
                (PT_TLS_T, PF_R_T, 0x1000, BASE + 0x100, 0x10, 0x20),
            ],
        );
        assert_eq!(parse(&f).unwrap_err(), "elf: more than one PT_TLS");
    }

    #[test]
    fn shared_pages_are_detected_for_the_placement_models() {
        const BASE: u64 = 0x0010_0000;
        // Distinct pages: not shared.
        let f = elf64(
            ET_DYN,
            BASE,
            &[
                (PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, BASE, 0x1000, 0x1000),
                (PT_LOAD_T, PF_R_T | PF_W_T, 0x2000, BASE + 0x1000, 0x100, 0x200),
            ],
        );
        assert!(!segments_share_page(&parse(&f).unwrap()));
        // The segments' ranges stay disjoint but their page ranges
        // meet: the data segment ends the text's last page and runs
        // into the next one.
        let f = elf64(
            ET_DYN,
            BASE,
            &[
                (PT_LOAD_T, PF_R_T | PF_X_T, 0x1000, BASE, 0xff0, 0xff0),
                (PT_LOAD_T, PF_R_T | PF_W_T, 0x2000, BASE + 0xff0, 0x100, 0x200),
            ],
        );
        assert!(segments_share_page(&parse(&f).unwrap()));
    }
}
