//! Host tests of the plan parser: an ELF64 image blob read the way the
//! loader bakes it (link-time layout preserved, the first `PT_LOAD`
//! carrying the ELF header at file offset 0) into the page map + entry
//! + stack words the executor consumes — plus every loud refusal.

use srv_init::plan::{
    PlanError, SegmentKind, SpawnPlan, PAGE, PLAN_MAX_SEGMENTS, SERVER_STACK_BYTES,
};

/// The loader's arena placement (mirrored from `libmimoza::abi::loader`
/// — the test pins the plan's derivation against it).
const ARENA: u64 = 0x0000_0001_0000_0000;

/// Builds a loader-shaped module blob: an ELF64 header, `n` program
/// headers, and `body_pages` pages of image content. Segments are
/// placed at link-time offsets `0x1000, 0x2000, …` (page-separated, as
/// the loader's one-kind-per-page rule requires), the last one
/// writable; the module length covers the stack extension.
fn module(segments: &[(u64 /*memsz*/, SegmentKind)], stack_pages: u64) -> Vec<u8> {
    let mut phdrs = Vec::new();
    let mut body_end = 0u64;
    for (i, &(memsz, kind)) in segments.iter().enumerate() {
        let vaddr = 0x1000 * i as u64;
        let flags = match kind {
            SegmentKind::Rx => 0b101u64, // R | X
            SegmentKind::Ro => 0b100,    // R
            SegmentKind::Rw => 0b110,    // R | W
        };
        let words = [
            vaddr,     // p_offset (the blob keeps the link layout)
            vaddr,     // p_vaddr
            vaddr,     // p_paddr
            memsz,     // p_filesz
            memsz,     // p_memsz
            0x1000u64, // p_align
        ];
        // The 56-byte ELF64 phdr: two u32s then six u64s.
        phdrs.extend_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        phdrs.extend_from_slice(&(flags as u32).to_le_bytes()); // p_flags
        for word in words {
            phdrs.extend_from_slice(&word.to_le_bytes());
        }
        body_end = vaddr + memsz;
    }
    // The stack extension: the loader appends SERVER_STACK_BYTES to the
    // last writable segment's page-rounded end, and the module's length
    // is the page-rounded span.
    let span_pages = (body_end + SERVER_STACK_BYTES).div_ceil(PAGE);
    let module_len = (span_pages + stack_pages) * PAGE;

    let mut blob = vec![0u8; module_len as usize];
    // The ELF header.
    blob[0..4].copy_from_slice(b"\x7fELF");
    blob[4] = 2; // ELFCLASS64
    blob[5] = 1; // little endian
    blob[16..18].copy_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN (3; 2 — это ET_EXEC, полигон 2026-12-05)
    blob[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
    blob[24..32].copy_from_slice(&0x1500u64.to_le_bytes()); // e_entry
    blob[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    blob[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    let phnum = segments.len() as u16;
    blob[56..58].copy_from_slice(&phnum.to_le_bytes());
    blob[64..64 + phdrs.len()].copy_from_slice(&phdrs);
    // Some recognizable bytes in the first segment's page.
    blob[0x1000..0x1004].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    blob
}

#[test]
fn a_loader_shaped_module_plans_its_pages_and_words() {
    let segments = [
        (0x800u64, SegmentKind::Ro),
        (0x2000, SegmentKind::Rx),
        (0x1000, SegmentKind::Rw),
    ];
    let blob = module(&segments, 0);
    let base = ARENA + 3 * 0x0100_0000;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();

    assert_eq!(plan.base, base);
    assert_eq!(plan.entry, base + 0x1500);
    assert_eq!(plan.stack_top, base + blob.len() as u64);
    assert_eq!(plan.module_len, blob.len() as u64);
    assert_eq!(plan.count, 3);

    // Segment pages: the RO at 0 (1 page), the RX at 0x1000
    // (2 pages), the RW at 0x2000 extended to the module's end (the
    // stack rides it).
    assert_eq!(
        plan.segments[0],
        srv_init::plan::SegmentPlan {
            page_off: 0,
            pages: 1,
            kind: SegmentKind::Ro,
        }
    );
    assert_eq!(
        plan.segments[1],
        srv_init::plan::SegmentPlan {
            page_off: 0x1000,
            pages: 2,
            kind: SegmentKind::Rx,
        }
    );
    let rw_pages = (blob.len() as u64 - 0x2000) / PAGE;
    assert_eq!(
        plan.segments[2],
        srv_init::plan::SegmentPlan {
            page_off: 0x2000,
            pages: rw_pages,
            kind: SegmentKind::Rw,
        }
    );

    // The vaddr derivation the executor maps at.
    assert_eq!(plan.vaddr(0x1000), base + 0x1000);
    assert_eq!(plan.vaddr(0x2000), base + 0x2000);
}

#[test]
fn the_stack_extension_is_inside_the_planned_rw_pages() {
    let segments = [(0x100u64, SegmentKind::Rw)];
    let blob = module(&segments, 2);
    let plan = SpawnPlan::from_module(&blob, ARENA, blob.len() as u64).unwrap();
    // The RW segment starts at the link base and covers to the module's
    // end; the stack top is the module's end (the extension's last
    // byte).
    assert_eq!(plan.segments[0].page_off, 0);
    assert_eq!(plan.segments[0].pages, blob.len() as u64 / PAGE);
    assert_eq!(plan.stack_top, ARENA + blob.len() as u64);
}

/// Appends a `PT_TLS` program header (the space after the last header
/// is zero in the blob) and bumps `e_phnum`.
fn with_tls(blob: &[u8], vaddr: u64, filesz: u64, memsz: u64, align: u64) -> Vec<u8> {
    let mut out = blob.to_vec();
    let phnum = u16::from_le_bytes([out[56], out[57]]) as usize;
    let at = 64 + phnum * 56;
    let mut ph = Vec::new();
    ph.extend_from_slice(&7u32.to_le_bytes()); // p_type = PT_TLS
    ph.extend_from_slice(&4u32.to_le_bytes()); // p_flags = R
    for word in [vaddr, vaddr, vaddr, filesz, memsz, align] {
        ph.extend_from_slice(&word.to_le_bytes());
    }
    out[at..at + 56].copy_from_slice(&ph);
    out[56..58].copy_from_slice(&((phnum + 1) as u16).to_le_bytes());
    out
}

#[test]
fn a_tls_template_is_planned_module_relative() {
    let good = module(&[(0x800, SegmentKind::Ro), (0x1000, SegmentKind::Rw)], 0);
    // .tdata at the writable segment's start (link VA 0x1000), 0x10
    // bytes of it, 0x40 in all.
    let blob = with_tls(&good, 0x1000, 0x10, 0x40, 16);
    let plan = SpawnPlan::from_module(&blob, ARENA, blob.len() as u64).unwrap();
    let tls = plan.tls.expect("the template is recorded");
    assert_eq!((tls.voff, tls.filesz, tls.memsz, tls.align), (0x1000, 0x10, 0x40, 16));
    assert_eq!(plan.vaddr(tls.voff), ARENA + 0x1000);
    // Without PT_TLS: none.
    let plain = SpawnPlan::from_module(&good, ARENA, good.len() as u64).unwrap();
    assert_eq!(plain.tls, None);
}

#[test]
fn every_refusal_is_loud() {
    let good = module(
        &[(0x800, SegmentKind::Ro), (0x1000, SegmentKind::Rw)],
        0,
    );

    // Not an ELF.
    let mut bad = good.clone();
    bad[0] = 0;
    assert_eq!(
        SpawnPlan::from_module(&bad, 0, bad.len() as u64),
        Err(PlanError::NotElf)
    );

    // Wrong class / endian / machine.
    let mut bad = good.clone();
    bad[4] = 1;
    assert_eq!(
        SpawnPlan::from_module(&bad, 0, bad.len() as u64),
        Err(PlanError::WrongArch)
    );
    let mut bad = good.clone();
    bad[18..20].copy_from_slice(&0xB7u16.to_le_bytes()); // EM_AARCH64
    assert_eq!(
        SpawnPlan::from_module(&bad, 0, bad.len() as u64),
        Err(PlanError::WrongArch)
    );

    // Not PIE (ET_EXEC = 2; ET_DYN = 3 — валиден, полигон 2026-12-05).
    let mut bad = good.clone();
    bad[16..18].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        SpawnPlan::from_module(&bad, 0, bad.len() as u64),
        Err(PlanError::NotPie)
    );

    // A phentsize the parser does not speak.
    let mut bad = good.clone();
    bad[54..56].copy_from_slice(&32u16.to_le_bytes());
    assert_eq!(
        SpawnPlan::from_module(&bad, 0, bad.len() as u64),
        Err(PlanError::BadPhdrs)
    );

    // A malformed PT_TLS (filesz above memsz) is loud.
    let bad = with_tls(&good, 0x1000, 0x40, 0x20, 16);
    assert_eq!(
        SpawnPlan::from_module(&bad, 0, bad.len() as u64),
        Err(PlanError::BadTls)
    );
    // Two templates are a broken image.
    let two = with_tls(&with_tls(&good, 0x1000, 8, 8, 8), 0x1000, 8, 8, 8);
    assert_eq!(
        SpawnPlan::from_module(&two, 0, two.len() as u64),
        Err(PlanError::BadTls)
    );

    // A segment overhanging the module: memsz beyond the length.
    let mut overhang = good.clone();
    overhang[64 + 56 + 40..64 + 56 + 48].copy_from_slice(&(0x100_000u64).to_le_bytes());
    assert_eq!(
        SpawnPlan::from_module(&overhang, 0, overhang.len() as u64),
        Err(PlanError::BadSegment)
    );

    // A writable segment that is not the image top.
    let reversed = module(
        &[(0x1000, SegmentKind::Rw), (0x800, SegmentKind::Ro)],
        0,
    );
    assert_eq!(
        SpawnPlan::from_module(&reversed, 0, reversed.len() as u64),
        Err(PlanError::NoWritableTop)
    );

    // No PT_LOADs at all: a phnum of headers that are all GNU-stack.
    let mut none = vec![0u8; 64 + 56];
    none[0..4].copy_from_slice(b"\x7fELF");
    none[4] = 2;
    none[5] = 1;
    none[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (валидный тип; проверяем именно отсутствие LOAD)
    none[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    none[32..40].copy_from_slice(&64u64.to_le_bytes());
    none[54..56].copy_from_slice(&56u16.to_le_bytes());
    none[56..58].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        SpawnPlan::from_module(&none, 0, none.len() as u64),
        Err(PlanError::NoSegments)
    );
}

#[test]
fn more_loads_than_the_plan_carries_refuse() {
    let segments: Vec<(u64, SegmentKind)> = (0..PLAN_MAX_SEGMENTS + 1)
        .map(|i| if i == PLAN_MAX_SEGMENTS { (0x100, SegmentKind::Rw) } else { (0x100, SegmentKind::Ro) })
        .collect();
    let blob = module(&segments, 1);
    assert_eq!(
        SpawnPlan::from_module(&blob, 0, blob.len() as u64),
        Err(PlanError::TooManySegments)
    );
}

#[test]
fn a_truncated_window_is_not_an_elf() {
    let blob = module(&[(0x100, SegmentKind::Rw)], 0);
    assert_eq!(
        SpawnPlan::from_module(&blob[..16], 0, blob.len() as u64),
        Err(PlanError::NotElf)
    );
}

/// A real loader-baked module's first page starts with the ELF header —
/// and the parser reads the *blob's* headers, whose link-time values
/// survived the bake. Build one with an entry inside the first segment
/// (as the PIE convention places it) and pin the derivation.
#[test]
fn the_blob_keeps_the_link_layout() {
    // Segments like srv-timer: RO at the link base 0, RX at 0x1000,
    // RW at 0x2000 — the blob's first page carries the ELF header, and
    // the parser reads the blob's own (link-time) header values.
    let segments = [
        (0x800u64, SegmentKind::Ro),
        (0x2000, SegmentKind::Rx),
        (0x1000, SegmentKind::Rw),
    ];
    let mut blob = module(&segments, 0);
    // e_entry inside the RX segment.
    blob[24..32].copy_from_slice(&0x1000u64.to_le_bytes());

    let base = ARENA;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();
    assert_eq!(plan.entry, base + 0x1000);
    assert_eq!(plan.segments[0].page_off, 0); // the RO at the very base
    assert_eq!(plan.segments[1].page_off, 0x1000);
    assert_eq!(plan.segments[2].page_off, 0x2000);
    // The stack top is the module's end, inside the RW extension.
    assert_eq!(plan.stack_top, base + blob.len() as u64);
}
