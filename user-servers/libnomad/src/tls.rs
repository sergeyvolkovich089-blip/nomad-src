//! Static TLS (`PT_TLS`): the block layout, the main thread's block and
//! the tranche word that tells a runtime how to build blocks for its
//! own threads.
//!
//! # Layout (x86-64, TLS variant II)
//!
//! The thread pointer (the FS base, `TASK_TLS`) points at the **TCB**;
//! the executable's static TLS lies **below** it:
//!
//! ```text
//! region_va                                  tp = region_va + tp_offset
//! │ pad │ .tdata (filesz) │ .tbss (zero) │ TCB page: [+0 self = tp] ... │
//!       └───── static_size = round_up(memsz, align) ─────┘
//! ```
//!
//! * `tp` is page-aligned, so any template alignment up to a page holds
//!   for the block's start (`tp - static_size`, a multiple of `align`).
//! * `fs:[0]` is the TCB's own address — the word compilers and
//!   runtimes read to learn the thread pointer without `rdfsbase`, and
//!   the word `libposix`'s thread blocks already keep (`tls::SELF`).
//! * A variable at template offset `o` lives at `tp - static_size + o`:
//!   the local-exec offset the linker bakes is `o - static_size`, and
//!   an `R_X86_64_TPOFF64` against a local symbol resolves to the same
//!   word ([`tpoff`]).
//!
//! Every process gets a TCB page, `PT_TLS` or not: `fs:[0]` is valid in
//! every thread the loaders start, and a runtime tells the main thread
//! from the others by comparing addresses, never by a zero base.
//!
//! # The tranche word ([`crate::tranche::ROLE_TLS`])
//!
//! No cap (`handle = 0`, like `ROLE_ARGV`): `badge` = the template's VA
//! in the child (0 without `PT_TLS`), `aux` = `memsz | filesz << 24 |
//! log2(align) << 48`. The template is the image's own `.tdata`, inside
//! a loaded (and relocated) writable segment, so a runtime builds a new
//! thread's block by copying from there ([`fill_region`]).

use core::sync::atomic::{AtomicPtr, Ordering};

use crate::host::OneOf;
use crate::tranche::{self, Entry};

/// Where the loaders place the main thread's region (between the
/// tranche/argv pages and the servers' fixed windows at
/// `0x2_1000_0000`).
pub const MAIN_REGION_VA: u64 = 0x0000_0002_0001_0000;
/// The largest static TLS a template may ask (`.tdata` + `.tbss`).
pub const MAX_STATIC: u64 = 0x10_0000;
/// The TCB the loaders reserve at the thread pointer: one page.
pub const TCB_BYTES: u64 = 0x1000;
/// The largest template alignment (the thread pointer's own).
pub const MAX_ALIGN: u64 = 0x1000;
/// The main region's reserved span: the largest static area plus the
/// TCB page (nothing else is placed in it).
pub const MAIN_REGION_SPAN: u64 = MAX_STATIC + TCB_BYTES;

/// The TCB page's last words are the library loader's. This one: the
/// thread's blocks of the objects opened after startup.
pub const LATE_BLOCKS: u64 = TCB_BYTES - 16;
/// Not 0: the startup libraries' blocks lie beside this thread pointer.
pub const LAID_OUT: u64 = TCB_BYTES - 8;
/// The words a runtime may use itself end here.
pub const RUNTIME_BYTES: u64 = LATE_BLOCKS;

const PAGE: u64 = 0x1000;

/// What a loader of libraries has to do with every thread of the process,
/// whoever starts it.
#[repr(C)]
pub struct Loader {
    /// Bytes (whole pages) below the executable's static area for the
    /// startup libraries' blocks.
    pub prefix: extern "C" fn() -> usize,
    /// Fills them. The thread's whole mapping is `len` bytes at `va`; the
    /// executable's part and the TCB are done. `false`: refused.
    ///
    /// # Safety
    /// It is mapped to read and write, and nothing runs in it yet.
    pub lay_out: unsafe extern "C" fn(va: usize, len: usize, tp: u64) -> bool,
    /// Frees what the thread got while it ran.
    ///
    /// # Safety
    /// The thread has ended or never ran, and its TCB is still mapped.
    pub bury: unsafe extern "C" fn(tp: u64),
}

/// A part of the process ([`crate::host`]).
pub static LOADER: OneOf<AtomicPtr<Loader>> = OneOf::new(AtomicPtr::new(core::ptr::null_mut()));

/// The process loads libraries from now on. Before its second thread, if
/// the loader has a prefix.
pub fn set_loader(loader: &'static Loader) {
    LOADER.store(core::ptr::from_ref(loader).cast_mut(), Ordering::Release);
}

/// The process's loader of libraries, if it has one.
pub fn loader() -> Option<&'static Loader> {
    // SAFETY: only ever a `&'static`.
    unsafe { LOADER.load(Ordering::Acquire).as_ref() }
}

/// Why a template is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsError {
    /// `filesz > memsz`, or `memsz` above [`MAX_STATIC`].
    BadSize,
    /// The alignment is not a power of two or exceeds [`MAX_ALIGN`].
    BadAlign,
    /// The region (or the template's source bytes) is too short.
    Short,
}

/// A `PT_TLS` template as the loaders and runtimes see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Template {
    /// The template's VA in the child (placement included); 0 = none.
    pub vaddr: u64,
    /// `.tdata` bytes.
    pub filesz: u64,
    /// `.tdata` + `.tbss` bytes.
    pub memsz: u64,
    /// The block's alignment (0 and 1 mean none).
    pub align: u64,
}

impl Template {
    /// No `PT_TLS`: the region is the TCB page alone.
    pub const NONE: Template = Template { vaddr: 0, filesz: 0, memsz: 0, align: 1 };

    /// The effective alignment (0 and 1 are both "none").
    pub const fn alignment(&self) -> u64 {
        if self.align == 0 { 1 } else { self.align }
    }

    /// Checks the sizes and the alignment.
    pub fn validate(&self) -> Result<(), TlsError> {
        if self.filesz > self.memsz || self.memsz > MAX_STATIC {
            return Err(TlsError::BadSize);
        }
        let a = self.alignment();
        if !a.is_power_of_two() || a > MAX_ALIGN {
            return Err(TlsError::BadAlign);
        }
        Ok(())
    }

    /// The static area below the thread pointer: `memsz` rounded up to
    /// the alignment (variant II's `tlsoffset`).
    pub const fn static_size(&self) -> u64 {
        let a = self.alignment();
        (self.memsz + a - 1) & !(a - 1)
    }

    /// Where the thread pointer sits from the region's start (the
    /// static area rounded up to whole pages).
    pub const fn tp_offset(&self) -> u64 {
        (self.static_size() + PAGE - 1) & !(PAGE - 1)
    }

    /// The region's length: the static pages plus the TCB page.
    pub const fn region_len(&self) -> u64 {
        self.tp_offset() + TCB_BYTES
    }
}

/// Builds one thread's region in `region` (its first byte is
/// `region_va`): zeroes the region, copies the template's `filesz`
/// bytes from `init`, writes the TCB's self word, and returns the
/// thread pointer (the `TASK_TLS` word).
pub fn fill_region(region: &mut [u8], region_va: u64, t: &Template, init: &[u8]) -> Result<u64, TlsError> {
    t.validate()?;
    let len = t.region_len() as usize;
    if region.len() < len || (init.len() as u64) < t.filesz {
        return Err(TlsError::Short);
    }
    region[..len].fill(0);
    let tp_off = t.tp_offset() as usize;
    let start = tp_off - t.static_size() as usize;
    let filesz = t.filesz as usize;
    region[start..start + filesz].copy_from_slice(&init[..filesz]);
    let tp = region_va + tp_off as u64;
    region[tp_off..tp_off + 8].copy_from_slice(&tp.to_le_bytes());
    Ok(tp)
}

/// The byte offset of the template's first byte inside the region
/// (where `.tdata` lands — the window a loader relocates).
pub const fn template_offset(t: &Template) -> u64 {
    t.tp_offset() - t.static_size()
}

/// The main thread's thread pointer for a template (the loaders place
/// the region at [`MAIN_REGION_VA`], so the word is a function of the
/// template alone).
pub const fn main_tp(t: &Template) -> u64 {
    MAIN_REGION_VA + t.tp_offset()
}

/// `R_X86_64_TPOFF64` against a local symbol: the thread-pointer
/// offset of template offset `value` (symbol value plus addend).
pub const fn tpoff(t: &Template, value: u64) -> u64 {
    value.wrapping_sub(t.static_size())
}

/// The tranche entry describing the template.
pub fn tranche_entry(t: &Template) -> Entry {
    let log2 = t.alignment().trailing_zeros() as u64;
    Entry {
        kind: tranche::ROLE_TLS,
        handle: 0,
        badge: t.vaddr,
        aux: (t.memsz & 0xFF_FFFF) | (t.filesz & 0xFF_FFFF) << 24 | log2 << 48,
    }
}

/// The template a `ROLE_TLS` entry describes (`None` for another role).
pub fn from_entry(e: &Entry) -> Option<Template> {
    if e.kind != tranche::ROLE_TLS {
        return None;
    }
    let log2 = (e.aux >> 48) & 0x3F;
    Some(Template {
        vaddr: e.badge,
        filesz: (e.aux >> 24) & 0xFF_FFFF,
        memsz: e.aux & 0xFF_FFFF,
        align: 1u64 << log2,
    })
}

/// The template's `.tdata` bytes in a raw ELF file: `loads` are the
/// image's `PT_LOAD`s as `(file_off, link vaddr, filesz)`, `vaddr` the
/// template's link VA. `None` when no load's file bytes hold all of
/// `.tdata` (a lying image).
pub fn init_bytes<'a>(
    image: &'a [u8],
    loads: impl IntoIterator<Item = (u64, u64, u64)>,
    vaddr: u64,
    filesz: u64,
) -> Option<&'a [u8]> {
    if filesz == 0 {
        return Some(&[]);
    }
    for (off, va, fsz) in loads {
        if vaddr >= va && (vaddr - va).checked_add(filesz)? <= fsz {
            let start = off.checked_add(vaddr - va)? as usize;
            return image.get(start..start.checked_add(filesz as usize)?);
        }
    }
    None
}

/// Why [`install_main_region`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// A kernel effect refused (the code rides along).
    Kernel(u32),
    /// The template or its bytes do not fit ([`fill_region`]).
    Template(TlsError),
}

/// The main thread's region for the raw-ELF spawners (`srv-exec`,
/// `srv-dev`; `nomad::loader` has its own over the `LoaderSys` seam):
/// one frame range from `purse`, mapped RW into `child` at
/// [`MAIN_REGION_VA`], built through the copy window `window_va` in
/// `own_as`, then `relocate` runs over the template copy (the image's
/// RELATIVE/TPOFF records at the template's VA). Returns the thread
/// pointer for `TASK_TLS` and the region's frame — the caller's to
/// destroy once the child is gone (the spawner owns its children's
/// memory); a refusal destroys the frame itself. **Runs only on the
/// nomad target.**
#[allow(clippy::too_many_arguments)]
pub fn install_main_region_at(
    region_va: u64,
    child: crate::CapHandle,
    purse: (crate::CapHandle, crate::CapKind),
    own_as: (crate::CapHandle, crate::CapKind),
    window_va: usize,
    t: &Template,
    init: &[u8],
    relocate: &dyn Fn(&mut [u8]),
) -> Result<u64, InstallError> {
    use crate::{CapKind, Rights};
    t.validate().map_err(InstallError::Template)?;
    let len = t.region_len().next_multiple_of(PAGE) as usize;
    let mut built = Err(TlsError::Short);
    crate::loader::anon_install(
        purse,
        own_as,
        (child, CapKind::Owned),
        window_va,
        region_va as usize,
        len,
        Rights::READ.union(Rights::WRITE),
        &mut |region| {
            built = fill_region(region, region_va, t, init);
            if built.is_ok() && t.filesz != 0 {
                let at = template_offset(t) as usize;
                relocate(&mut region[at..at + t.filesz as usize]);
            }
        },
    )
    .map_err(InstallError::Kernel)?;
    // A template refusal cannot happen past `validate` with a region of
    // `region_len` bytes; were it to, the child is aborted by the caller
    // (its pages go with its space).
    built.map_err(InstallError::Template)
}

pub fn install_main_region(
    child: crate::CapHandle,
    purse: (crate::CapHandle, crate::CapKind),
    own_as: (crate::CapHandle, crate::CapKind),
    window_va: usize,
    t: &Template,
    init: &[u8],
    relocate: &dyn Fn(&mut [u8]),
) -> Result<u64, InstallError> {
    install_main_region_at(MAIN_REGION_VA, child, purse, own_as, window_va, t, init, relocate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_template_bytes_come_from_the_load_holding_them() {
        let mut image = vec![0u8; 0x3000];
        image[0x2010..0x2018].copy_from_slice(b"TDATA!!!");
        // Load 0: file 0, VA 0, 0x1000; load 1: file 0x2000, VA 0x5000.
        let loads = [(0u64, 0u64, 0x1000u64), (0x2000, 0x5000, 0x800)];
        assert_eq!(init_bytes(&image, loads, 0x5010, 8), Some(&b"TDATA!!!"[..]));
        assert_eq!(init_bytes(&image, loads, 0x5000, 0), Some(&[][..]));
        assert_eq!(init_bytes(&image, loads, 0x57FC, 8), None, "crosses the load's file end");
        assert_eq!(init_bytes(&image, loads, 0x9000, 8), None, "in no load");
    }

    fn t(filesz: u64, memsz: u64, align: u64) -> Template {
        Template { vaddr: 0x1_0000_3000, filesz, memsz, align }
    }

    #[test]
    fn no_template_is_a_tcb_page() {
        let n = Template::NONE;
        assert_eq!(n.validate(), Ok(()));
        assert_eq!((n.static_size(), n.tp_offset(), n.region_len()), (0, 0, TCB_BYTES));
        assert_eq!(main_tp(&n), MAIN_REGION_VA);
        let mut region = [0xFFu8; 0x1000];
        let tp = fill_region(&mut region, MAIN_REGION_VA, &n, &[]).unwrap();
        assert_eq!(tp, MAIN_REGION_VA);
        assert_eq!(region[..8], MAIN_REGION_VA.to_le_bytes(), "fs:[0] is the TCB's own address");
        assert!(region[8..].iter().all(|&b| b == 0));
    }

    #[test]
    fn the_static_area_ends_at_the_thread_pointer() {
        // 0x10 bytes of .tdata, 0x30 of .tbss, 16-aligned.
        let tm = t(0x10, 0x40, 16);
        assert_eq!(tm.static_size(), 0x40);
        assert_eq!(tm.tp_offset(), 0x1000);
        assert_eq!(tm.region_len(), 0x2000);
        let init: Vec<u8> = (1..=0x10).collect();
        let mut region = vec![0xEEu8; 0x2000];
        let base = MAIN_REGION_VA;
        let tp = fill_region(&mut region, base, &tm, &init).unwrap();
        assert_eq!(tp, base + 0x1000);
        assert_eq!(tp, main_tp(&tm));
        let start = (tp - base - tm.static_size()) as usize;
        assert_eq!(start as u64, template_offset(&tm));
        assert_eq!(&region[start..start + 0x10], &init[..], ".tdata copied");
        assert!(region[start + 0x10..0x1000].iter().all(|&b| b == 0), ".tbss zero");
        assert!(region[..start].iter().all(|&b| b == 0), "padding zero");
        assert_eq!(region[0x1000..0x1008], tp.to_le_bytes());
        // A variable at template offset 8 is at tp - 0x40 + 8.
        assert_eq!(tpoff(&tm, 8) as i64, -0x38);
    }

    #[test]
    fn alignment_rounds_the_static_size() {
        let tm = t(0, 0x41, 64);
        assert_eq!(tm.static_size(), 0x80);
        let big = t(0, 0x1001, 8);
        assert_eq!(big.tp_offset(), 0x2000);
        assert_eq!(Template { align: 0, ..t(0, 3, 0) }.static_size(), 3, "align 0 = none");
    }

    #[test]
    fn bad_templates_refuse() {
        assert_eq!(t(0x20, 0x10, 8).validate(), Err(TlsError::BadSize));
        assert_eq!(t(0, MAX_STATIC + 1, 8).validate(), Err(TlsError::BadSize));
        assert_eq!(t(0, 8, 3).validate(), Err(TlsError::BadAlign));
        assert_eq!(t(0, 8, 0x2000).validate(), Err(TlsError::BadAlign));
        let mut short = [0u8; 0x1000];
        assert_eq!(fill_region(&mut short, 0, &t(8, 8, 8), &[0; 8]), Err(TlsError::Short));
        let mut ok = [0u8; 0x2000];
        assert_eq!(fill_region(&mut ok, 0, &t(8, 8, 8), &[0; 4]), Err(TlsError::Short));
    }

    #[test]
    fn the_tranche_word_round_trips() {
        for tm in [Template::NONE, t(0x10, 0x40, 16), t(0, MAX_STATIC, MAX_ALIGN), t(0xF_FFFF, MAX_STATIC, 1)] {
            let e = tranche_entry(&tm);
            assert_eq!(e.kind, tranche::ROLE_TLS);
            assert_eq!(e.handle, 0, "no cap");
            let back = from_entry(&e).unwrap();
            assert_eq!((back.vaddr, back.filesz, back.memsz, back.alignment()), (tm.vaddr, tm.filesz, tm.memsz, tm.alignment()));
        }
        let other = Entry { kind: tranche::ROLE_ARGV, handle: 0, badge: 0, aux: 0 };
        assert_eq!(from_entry(&other), None);
    }
}
