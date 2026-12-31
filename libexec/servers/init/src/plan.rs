//! The spawn plan: an ELF64 server image read out of a loader module
//! window, turned into the page map + entry + stack words the executor
//! consumes.
//!
//! A loader module is the image's **memory blob**: every `PT_LOAD`
//! re-slotted to its link-time offset inside the module (the blob keeps
//! the link layout, so RIP-relative addressing resolves as assembled),
//! `R_X86_64_RELATIVE` applied against the module's own address, and a
//! 16 KiB stack extension appended to the last writable segment — the
//! module's page-rounded length *is* the blob's span. The first
//! `PT_LOAD` of these images begins at file offset 0, so the ELF header
//! and the program headers live inside the blob at their file offsets,
//! with their **link-time** values intact (the loader reads them; it
//! never rewrites them).
//!
//! The plan therefore parses the blob's own headers and derives:
//!
//! * per segment: the page range `[page_down(voff), page_ceil(voff +
//!   memsz))` (module-relative, bytes baked gap-inclusive) and the W^X
//!   kind of `p_flags` — the one-kind-per-page rule the loader enforced
//!   upstream;
//! * the last writable segment extended to the module's end (the stack
//!   extension rides it);
//! * `entry = module_base + e_entry` and
//!   `stack_top = module_base + module_len` (the extension's end).
//!
//! Re-spawn needs no relocation pass *because* the placement is fixed:
//! the executor maps the pages at exactly `module_base + voff`, the
//! address the loader already relocated against. (The FS round, whose
//! images arrive unplaced, moves placement into the loader role — the
//! parser's output grows a base word then.)
//!
//! `PT_TLS` (2026-12-07) is recorded as a [`TlsPlan`]: the template's
//! module-relative offset and sizes. The loader copies it below the
//! main thread's pointer (`nomad::tls`); a malformed template is a loud
//! [`PlanError::BadTls`].

/// How many `PT_LOAD`s a plan may carry (the loader's own cap — 8).
pub const PLAN_MAX_SEGMENTS: usize = 8;

/// The page granularity the plan works in (the protocol's own).
pub const PAGE: u64 = 4096;

/// The stack the loader reserves inside the last writable segment.
/// Recorded for validation; the plan's `stack_top` derives from the
/// module length, which already includes it.
pub const SERVER_STACK_BYTES: u64 = 0x4000;

/// A segment's W^X kind — the boot protocol's encoding (`kind` word of
/// a `ServerSegment`): 0 RX, 1 R, 2 RW.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentKind {
    /// Read + execute (`.text`).
    Rx,
    /// Read-only (`.rodata`).
    Ro,
    /// Read + write (`.data`, `.bss` — and the stack extension).
    Rw,
}

impl SegmentKind {
    /// The protocol's numeric encoding.
    pub const fn code(self) -> u64 {
        match self {
            SegmentKind::Rx => 0,
            SegmentKind::Ro => 1,
            SegmentKind::Rw => 2,
        }
    }
}

/// One planned segment: a page range in the module, mapped at
/// `module_base + page_off`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentPlan {
    /// The range's first page, module-relative (page-aligned).
    pub page_off: u64,
    /// Pages in the range.
    pub pages: u64,
    /// The W^X kind.
    pub kind: SegmentKind,
}

/// Why a plan was refused. Every variant is a loud refusal — a module
/// that is not the shape the loader bakes is not spawnable here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Not an ELF file (bad magic).
    NotElf,
    /// Not a 64-bit little-endian x86-64 ELF.
    WrongArch,
    /// Not `ET_DYN` — the loader builds server blobs from PIE images
    /// only, and a re-spawn assumes that shape.
    NotPie,
    /// The program-header table itself is unreadable or malformed.
    BadPhdrs,
    /// No `PT_LOAD` at all.
    NoSegments,
    /// More `PT_LOAD`s than the plan carries.
    TooManySegments,
    /// A segment's arithmetic wraps or leaves the module.
    BadSegment,
    /// The image's top segment is not writable — no stack extension,
    /// no spawn (the loader refuses the same shape at build time).
    NoWritableTop,
    /// The `PT_TLS` template is malformed: two of them, `filesz >
    /// memsz`, a size or alignment the loader refuses
    /// (`nomad::tls::Template::validate`), or `.tdata` outside the
    /// module.
    BadTls,
}

/// The spawn plan: everything the executor needs, derived once.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpawnPlan {
    /// The module's placement — the address the loader relocated the
    /// image against and the executor maps its pages at (see the
    /// module docs: re-spawn needs no relocation pass because the
    /// placement is fixed).
    pub base: u64,
    /// The first instruction (`base + e_entry`).
    pub entry: u64,
    /// The stack top (the module's end — the extension's last byte).
    pub stack_top: u64,
    /// The module's length in bytes (a page multiple, by construction).
    pub module_len: u64,
    /// The segments, in program-header order.
    pub segments: [SegmentPlan; PLAN_MAX_SEGMENTS],
    /// How many are live.
    pub count: usize,
    /// The `PT_TLS` template, when the module has one.
    pub tls: Option<TlsPlan>,
    /// The `PT_GNU_RELRO` range in the child's VA space (`[start, end)` page-aligned),
    /// sealed read-only after segment relocations.
    pub relro: Option<(u64, u64)>,
}

/// A module's `PT_TLS` template (module-relative: the flat blob keeps
/// the link layout, so the offset is also the bytes' offset in the
/// module window).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsPlan {
    /// `.tdata`'s offset from the module's start.
    pub voff: u64,
    /// `.tdata` bytes.
    pub filesz: u64,
    /// `.tdata` + `.tbss` bytes.
    pub memsz: u64,
    /// The block's alignment.
    pub align: u64,
}

impl SpawnPlan {
    /// The virtual address a module-relative byte offset maps at.
    pub const fn vaddr(&self, off: u64) -> u64 {
        self.base + off
    }

    /// Parses a module window of `module_len` bytes placed at
    /// `module_base`.
    pub fn from_module(
        window: &[u8],
        module_base: u64,
        module_len: u64,
    ) -> Result<Self, PlanError> {
        let h = Header::parse(window).ok_or(PlanError::NotElf)?;
        if h.class != 2 || h.data != 1 || h.machine != 0x3E {
            return Err(PlanError::WrongArch);
        }
        if h.etype != 3 {
            // ET_DYN — see the module docs. (Полигон 2026-12-05: здесь
            // стояла проверка `!= 2` — ET_EXEC, — и каждый PIE-блоб
            // отказывался как NotPie: дети не поднимались никогда.)
            return Err(PlanError::NotPie);
        }
        if h.phentsize != 56 || h.phnum == 0 || h.phnum > 64 {
            return Err(PlanError::BadPhdrs);
        }

        // First pass: collect the PT_LOADs, find the link base, record
        // the TLS template.
        let mut loads: [(u64, u64, u32); PLAN_MAX_SEGMENTS] = [(0, 0, 0); PLAN_MAX_SEGMENTS];
        let mut count = 0usize;
        let mut base_vaddr = u64::MAX;
        let mut tls_ph: Option<Phdr> = None;
        let mut relro_ph: Option<Phdr> = None;

        for i in 0..h.phnum as usize {
            let ph = Phdr::parse(window, h.phoff, h.phentsize, i).ok_or(PlanError::BadPhdrs)?;
            match ph.ptype {
                1 => {
                    // PT_LOAD: (vaddr, memsz, flags).
                    if count == PLAN_MAX_SEGMENTS {
                        return Err(PlanError::TooManySegments);
                    }
                    loads[count] = (ph.vaddr, ph.memsz, ph.flags);
                    count += 1;
                    base_vaddr = base_vaddr.min(ph.vaddr);
                }
                7 => {
                    // PT_TLS: at most one.
                    if tls_ph.is_some() {
                        return Err(PlanError::BadTls);
                    }
                    tls_ph = Some(ph);
                }
                0x6474_e552 => {
                    // PT_GNU_RELRO.
                    if ph.memsz != 0 {
                        relro_ph = Some(ph);
                    }
                }
                _ => {}
            }
        }
        if count == 0 {
            return Err(PlanError::NoSegments);
        }
        let tls = match tls_ph {
            None => None,
            Some(ph) => {
                let template = nomad::tls::Template {
                    vaddr: ph.vaddr,
                    filesz: ph.filesz,
                    memsz: ph.memsz,
                    align: ph.align,
                };
                template.validate().map_err(|_| PlanError::BadTls)?;
                let voff = ph.vaddr.checked_sub(base_vaddr).ok_or(PlanError::BadTls)?;
                if voff.checked_add(ph.filesz).is_none_or(|end| end > module_len) {
                    return Err(PlanError::BadTls);
                }
                Some(TlsPlan { voff, filesz: ph.filesz, memsz: ph.memsz, align: ph.align })
            }
        };

        // Second pass: page ranges against the link base; the last
        // writable segment extends to the module's end (the stack).
        let mut segments = [SegmentPlan {
            page_off: 0,
            pages: 0,
            kind: SegmentKind::Ro,
        }; PLAN_MAX_SEGMENTS];

        let module_pages = module_len / PAGE;
        let last = count - 1;

        for (i, &(vaddr, memsz, flags)) in loads[..count].iter().enumerate() {
            // The link-relative offset and its in-module end, both
            // checked: a wrapping or overhanging segment is a lie.
            let voff = vaddr.checked_sub(base_vaddr).ok_or(PlanError::BadSegment)?;
            let voff_end = voff
                .checked_add(memsz)
                .filter(|e| *e <= module_len)
                .ok_or(PlanError::BadSegment)?;
            let start = voff & !(PAGE - 1);
            let end = (voff_end + PAGE - 1) & !(PAGE - 1);
            let kind = match flags & 0b111 {
                f if f & 0x2 != 0 => SegmentKind::Rw,
                f if f & 0x1 != 0 => SegmentKind::Rx,
                _ => SegmentKind::Ro,
            };

            let pages = if i == last {
                if kind != SegmentKind::Rw {
                    // The loader's own rule: the writable segment is the
                    // image top (its tail carries the stack).
                    return Err(PlanError::NoWritableTop);
                }
                // Extended to the module's end — the stack rides the
                // tail. `end <= module_len` was checked above.
                module_pages - start / PAGE
            } else {
                end / PAGE - start / PAGE
            };

            if pages == 0 || start / PAGE + pages > module_pages {
                return Err(PlanError::BadSegment);
            }
            segments[i] = SegmentPlan {
                page_off: start,
                pages,
                kind,
            };
        }

        // The entry: the module window must hold the header's own entry
        // word (a PIE's e_entry is link-relative; the placement adds the
        // base). A module shorter than its header is not an ELF.
        if (window.len() as u64) < 32 || h.entry >= module_len {
            return Err(PlanError::BadSegment);
        }
        let relro = relro_ph.and_then(|ph| {
            let voff = ph.vaddr.checked_sub(base_vaddr)?;
            let end_off = voff.checked_add(ph.memsz)?;
            // Page-aligned interior: start rounds down to page, end rounds down to
            // page (matching elfobj/glibc RELRO convention so partial trailing RW
            // data on the last page stays writable).
            let start = (module_base + voff) & !0xFFF;
            let end = (module_base + end_off) & !0xFFF;
            (end > start).then_some((start, end))
        });
        Ok(Self {
            base: module_base,
            entry: module_base + h.entry,
            stack_top: module_base + module_len,
            module_len,
            segments,
            count,
            tls,
            relro,
        })
    }
}

/// The ELF64 header's parse-relevant fields.
struct Header {
    class: u8,
    data: u8,
    etype: u16,
    machine: u16,
    entry: u64,
    phoff: u64,
    phentsize: u16,
    phnum: u16,
}

impl Header {
    fn parse(w: &[u8]) -> Option<Self> {
        if w.len() < 64 || &w[..4] != b"\x7fELF" {
            return None;
        }
        Some(Self {
            class: w[4],
            data: w[5],
            etype: u16::from_le_bytes([w[16], w[17]]),
            machine: u16::from_le_bytes([w[18], w[19]]),
            entry: u64::from_le_bytes(w[24..32].try_into().ok()?),
            phoff: u64::from_le_bytes(w[32..40].try_into().ok()?),
            phentsize: u16::from_le_bytes([w[54], w[55]]),
            phnum: u16::from_le_bytes([w[56], w[57]]),
        })
    }
}

/// One 56-byte ELF64 program header.
#[derive(Clone, Copy)]
struct Phdr {
    ptype: u32,
    flags: u32,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

impl Phdr {
    fn parse(w: &[u8], phoff: u64, phentsize: u16, index: usize) -> Option<Self> {
        let at = phoff.checked_add(index as u64 * phentsize as u64)? as usize;
        let end = at.checked_add(56)?;
        let w = w.get(at..end)?;
        Some(Self {
            ptype: u32::from_le_bytes(w[0..4].try_into().ok()?),
            flags: u32::from_le_bytes(w[4..8].try_into().ok()?),
            vaddr: u64::from_le_bytes(w[16..24].try_into().ok()?),
            filesz: u64::from_le_bytes(w[32..40].try_into().ok()?),
            memsz: u64::from_le_bytes(w[40..48].try_into().ok()?),
            align: u64::from_le_bytes(w[48..56].try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod blob_tests {
    extern crate std;
    use super::*;
    use nomad::loader::layout::IMAGE_BASE;

    /// Полигон 2026-12-05: план на РЕАЛЬНОМ блобе гостя (не мок):
    /// отказ обязан быть нулевым — иначе старт детей невозможен.
    /// Образ собирает граф: `python3 scripts/build.py test` строит его и
    /// запускает этот тест.
    #[test]
    #[ignore = "needs out/common/images/srv-timer (scripts/build.py test)"]
    fn the_real_guest_disk_timer_blob_parses() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../out/common/images/srv-timer");
        let blob = &std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))[..];
        let plan = SpawnPlan::from_module(blob, IMAGE_BASE, blob.len() as u64)
            .unwrap_or_else(|e| panic!("srv-timer blob refused: {e:?}"));
        assert!(plan.segments[..plan.count].iter().any(|seg| seg.kind == SegmentKind::Rx));
        assert_eq!(plan.module_len, blob.len() as u64);
    }
}
