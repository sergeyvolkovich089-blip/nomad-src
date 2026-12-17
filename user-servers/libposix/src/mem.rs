//! The memory plane — `mmap`/`brk`/`mprotect`/`munmap`: the kernel's own
//! MEM verbs (PORTING-GUIDE's table — `MEM_ALLOC`/`MEM_MAP`/
//! `MEM_UNMAP`/`MEM_PROTECT` №35, `CAP_DESTROY_OWNED` returning the
//! frames to the pool) wearing the POSIX shape, client-side. The v8
//! round called mmap/brk a KERNEL GAP; the honest reading (this
//! round's own) is that it never was one: the verbs exist, the POSIX
//! shape — the VA ledger, the arenas, the `PROT_*` translation — is
//! THIS library's to own, exactly the `/dev`-and-`/proc` discipline.
//!
//! ## The arenas
//!
//! ```text
//! brk arena    [mem_base .. mem_base + brk_budget)   grows UP
//! mmap arena   [mmap_floor .. mem_ceiling)            grows DOWN from
//!                                                          the ceiling
//! ```
//!
//! `brk`/`sbrk` ride the first; `mmap` rides the second. (`malloc`
//! is not here: it lives in libmalloc, in an arena of its own.) The two cursators
//! meet at `mmap_floor` → `ENOMEM` (the classic UNIX geometry, the
//! client's own). The composition root overrides both words through
//! [`Posix::set_mem_arena`](crate::api::Posix::set_mem_arena) (the C
//! world through `posix_init_full`'s `mem_va_base`/`mem_va_ceiling`
//! row); the defaults follow the srv-fs heap's own `0x7D00…` layout
//! word with a 1 GiB budget.
//!
//! ## The pages (anonymous memory)
//!
//! Every mapping is anonymous kernel memory (`MEM_ANON`, 2026-12-08):
//! one call maps the whole span, any page count, no frame cap — the
//! pages belong to the address space. `munmap` is one `MEM_UNMAP` per
//! live run and the pages go back to the pool there and then, at PAGE
//! granularity (before, every span was a ledger of `MEM_ALLOC(2^order)`
//! buddy chunks, one cap each, and a straddling chunk kept its frames
//! until its last page died). The live-page ledger is a set of runs, not
//! of pages: a 1 GiB `mmap` is one entry.
//!
//! ## The honest subset (each refusal in its place below)
//!
//! * `MAP_SHARED` — `ENOSYS`: no cross-process sharing plane exists
//!   (the fork relay restarts from the image; there is no shared
//!   memory story to stand on);
//! * `PROT_WRITE|PROT_EXEC` — `EACCES`: the kernel's W^X discipline
//!   (`MEM_PROTECT` refuses `WRITE|EXEC` — `MAP_PERMISSION_DENIED`
//!   207) surfaces as POSIX's own word;
//! * `PROT_NONE` — the **guard word**: the pages are simply not
//!   mapped (a touch faults to the keeper — no `SIGSEGV` plane rides
//!   this library, the fault IS the word). `mprotect` off a guard
//!   refills anonymous spans with fresh zero frames; a file-backed
//!   guard's refill refuses `ENOSYS` (the honest edge — the content
//!   would need re-reading, and no such refill word exists yet);
//! * file-backed `MAP_PRIVATE` is a **loaded private copy**: the
//!   bytes are read through the `RW` fill window at map time
//!   (map-RW → read → `mprotect` to the asked rights — the loader's
//!   dual-install dance, the client's own), beyond-EOF bytes stay
//!   zero (the documented divergence: Linux answers `SIGBUS`, we
//!   answer zeros), `msync` is `ENOSYS` (there is nothing to write
//!   back — the copy was never shared);
//! * `MAP_FIXED` replaces overlapping regions (unmap-then-map, the
//!   Linux word) but refuses the brk arena (`ENOMEM` — the
//!   allocator's world is protected), and `munmap` likewise refuses
//!   the brk span (`EINVAL`).
//!
//! The `MemPlane` seam is the battery's twin [`FakeMem`] (a
//! capacity-limited page table with the W^X word enforced and the
//! destroy ledger); the target's [`crate::real::RealMem`] rides the
//! libnomad syscalls over the birthright pool and self-AS caps.

use crate::errno::Errno;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// The mapping granularity (the kernel's own frame word).
pub const PAGE: usize = 4096;

// -- the PROT row (musl's bits/mman.h, x86_64) ---------------------------

/// `PROT_NONE` (musl: 0) — the guard word: the pages stay unmapped.
pub const PROT_NONE: i32 = 0;
/// `PROT_READ` (musl: 1).
pub const PROT_READ: i32 = 1;
/// `PROT_WRITE` (musl: 2).
pub const PROT_WRITE: i32 = 2;
/// `PROT_EXEC` (musl: 4).
pub const PROT_EXEC: i32 = 4;

// -- the MAP row (musl's bits/mman.h, x86_64) ----------------------------

/// `MAP_SHARED` (musl: 0x01) — the C+ word: accepted with
/// `MAP_ANONYMOUS` (one address space — every thread of the process
/// shares the frames; the cross-process frame conveyance is the
/// plan's gap list's own round), refused `ENOSYS` file-backed (no
/// shared file cache plane).
pub const MAP_SHARED: i32 = 0x01;
/// `MAP_PRIVATE` (musl: 0x02) — the one mapping word this round owns.
pub const MAP_PRIVATE: i32 = 0x02;
/// `MAP_FIXED` (musl: 0x10) — replace overlapping mappings.
pub const MAP_FIXED: i32 = 0x10;
/// `MAP_ANONYMOUS` (musl: 0x20).
pub const MAP_ANONYMOUS: i32 = 0x20;

/// `MAP_NORESERVE` (musl: 0x4000) — PLAN 5.4: the span is a kernel
/// **reserve** (`MEM_RESERVE`): no page is drawn at map time, each page
/// is committed zeroed from the pool on its first touch (the quota
/// charged then). A touch with the pool empty faults to the program.
/// `PROT_NONE` with it is a plain guard (nothing ever commits).
pub const MAP_NORESERVE: i32 = 0x4000;
/// `MS_ASYNC` (musl: 1) — `msync`'s accepted-and-inert word (no
/// backing store exists to sync — the anonymous frames ARE the
/// mapping).
pub const MS_ASYNC: i32 = 1;
/// `MS_SYNC` (musl: 4).
pub const MS_SYNC: i32 = 4;
/// `MS_INVALIDATE` (musl: 2).
pub const MS_INVALIDATE: i32 = 2;

/// The default arena base — the srv-fs heap's own `0x7D00…` word (the
/// per-VA discipline: above the window bump, far below the stacks).
pub const MEM_VA_BASE: usize = 0x0000_7D00_0000_0000;
/// The default arena budget: 1 GiB (a quarter of it the brk's).
pub const MEM_VA_BUDGET: usize = 0x4000_0000;
/// The brk arena's own quarter of the budget (256 MiB).
pub const BRK_BUDGET: usize = 0x1000_0000;

/// The mapping word's rights — the kernel `Rights` row restated for
/// this module (the same bits: READ 1, WRITE 2, EXEC 4; the real
/// adapter casts them across verbatim).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemRights(pub u32);

impl MemRights {
    /// `READ` (the kernel's bit 1).
    pub const READ: MemRights = MemRights(1);
    /// `WRITE` (the kernel's bit 2).
    pub const WRITE: MemRights = MemRights(1 << 1);
    /// `EXEC` (the kernel's bit 4).
    pub const EXEC: MemRights = MemRights(1 << 2);
    /// The union.
    pub const fn union(self, other: MemRights) -> MemRights {
        MemRights(self.0 | other.0)
    }
    /// Whether `self` carries `other`'s every bit.
    pub const fn contains(self, other: MemRights) -> bool {
        self.0 & other.0 == other.0
    }
    /// The bits as the syscall word.
    pub const fn bits(self) -> usize {
        self.0 as usize
    }
}

/// The `PROT_*` row onto the rights word (`PROT_NONE`'s guard carries
/// no rights at all — the unmapped word).
pub fn rights_of_prot(prot: i32) -> MemRights {
    let mut r = MemRights(0);
    if prot & PROT_READ != 0 {
        r = r.union(MemRights::READ);
    }
    if prot & PROT_WRITE != 0 {
        r = r.union(MemRights::WRITE);
    }
    if prot & PROT_EXEC != 0 {
        r = r.union(MemRights::EXEC);
    }
    r
}

/// The kernel's `MEM_*`/`POOL_*` error row onto the errno row — the
/// same translation discipline [`Errno::from_fs`] rides for srv-fs's
/// own vocabulary: every word the memory verbs can refuse, named in
/// POSIX's terms where the words name the same refusal, `EIO` where
/// they do not.
pub fn errno_from_kernel(code: u32) -> Errno {
    match code {
        // The exhaustion family: the pool drawn dry, the space's own
        // budget, the cap-table quota, the frame for the page tables.
        201 | 501 | 701 | 702 | 800 | 106 | 103 | 6 => Errno::NoMem,
        // W^X: the kernel's own refusal word surfaces as EACCES.
        207 => Errno::Acces,
        // The geometry family: an unaligned/oversized/invalid span.
        202 | 203 | 204 | 205 | 2 => Errno::InVal,
        // A VA the ledger never armed — the client's desync word.
        206 => Errno::NoMem,
        // Everything else (bad handles, protocol damage) is EIO.
        _ => Errno::Io,
    }
}

/// The kernel page seam — one method per verb the memory plane rides
/// (the same discipline the [`crate::planes::Planes`] bundle's every
/// member rides): the frame-range verbs keyed by cap id, the VA verbs
/// keyed by address, and the fill word (`write_page`) — the
/// file-backed fill's own window through the mapping.
pub trait MemPlane {
    /// `MEM_ANON(pool, as, va, len, rights)`: `len / PAGE` fresh zeroed
    /// pages mapped at `va` with `rights` — any count, no cap; all or
    /// nothing (a refusal leaves no trace).
    fn anon(&mut self, va: usize, len: usize, rights: MemRights) -> Result<(), Errno>;

    /// `MEM_UNMAP(as, va, len)`: the VA range's removal (page-granular;
    /// the kernel splits its unmap registry's own entries).
    fn unmap(&mut self, va: usize, len: usize) -> Result<(), Errno>;

    /// `MEM_PROTECT(as, va, len, rights)` (№35): the on-the-fly rights
    /// word — no window, no CoW races, W^X enforced kernel-side.
    fn protect(&mut self, va: usize, len: usize, rights: MemRights) -> Result<(), Errno>;

    /// The fill word: `data` lands at `va` INSIDE a mapped, writable
    /// page (the fill window's own discipline). The real plane writes
    /// through the live mapping (a plain `memcpy` on the target —
    /// the pages are the process's own); the fake writes its backing
    /// page (the host tests' world — the VA is a key, not an
    /// address). Never a refusal: the window was mapped for exactly
    /// this word.
    fn write_page(&mut self, va: usize, data: &[u8]);

    /// `MEM_RESERVE(pool, as, va, len, rights)` (PLAN 5.4): the span
    /// reserved, nothing drawn — a page commits on its first touch.
    fn reserve(&mut self, _va: usize, _len: usize, _rights: MemRights) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }

    /// `MEM_UNRESERVE(as, va, len)`: the reserves in the span dropped,
    /// their committed pages home.
    fn unreserve(&mut self, _va: usize, _len: usize) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }
}

// -- the fake plane ---------------------------------------------------------

/// The fake memory plane — the batteries' own twin: a
/// capacity-limited page table that enforces the same words the kernel
/// does (overlap → `EADDRINUSE`, W^X → `EACCES`, unmap/protect of
/// unmapped spans → the refusal row) and keeps the ledgers the tests
/// assert on (mapped spans, pages drawn, pages returned).
pub struct FakeMem {
    /// The pool's page budget (the exhaustion word's own knob).
    pub capacity_pages: usize,
    /// The live VA fragments, page-granular: `va -> (pages, rights)`.
    spans: BTreeMap<usize, (usize, MemRights)>,
    /// The host backing pages — the battery's window THROUGH the
    /// mapping (lazily born, never reclaimed: the tests' own world,
    /// where the VA is a key, not an address).
    pages: BTreeMap<usize, [u8; PAGE]>,
    pages_drawn: usize,
    /// Pages back in the pool (unmapped — anonymous memory returns on
    /// unmap).
    pages_released: usize,
    /// `MEM_ANON` calls (one per span — the batteries' cost word).
    pub anon_calls: usize,
    /// The reserves (`MEM_RESERVE`): `va -> (pages, rights)`.
    reserves: BTreeMap<usize, (usize, MemRights)>,
}

impl FakeMem {
    /// The birth with a page budget.
    pub fn new(capacity_pages: usize) -> Self {
        FakeMem {
            capacity_pages,
            spans: BTreeMap::new(),
            pages: BTreeMap::new(),
            pages_drawn: 0,
            pages_released: 0,
            anon_calls: 0,
            reserves: BTreeMap::new(),
        }
    }

    /// The host window: the backing page of `va`'s own page — the
    /// battery's read/write word THROUGH the mapping (lazily born;
    /// the fake's own discipline: on the target this address IS the
    /// mapping, here the backing page plays it).
    pub fn host_page(&mut self, va: usize) -> *mut u8 {
        let base = va & !(PAGE - 1);
        self.pages.entry(base).or_insert([0u8; PAGE]).as_mut_ptr()
    }

    /// The mapped fragments, in VA order — `(va, pages, rights)`.
    pub fn mapped_spans(&self) -> Vec<(usize, usize, MemRights)> {
        self.spans
            .iter()
            .map(|(va, (pages, rights))| (*va, *pages, *rights))
            .collect()
    }

    /// The whole pages drawn from the pool.
    pub fn pages_drawn(&self) -> usize {
        self.pages_drawn
    }

    /// The pages that went home (unmapped).
    pub fn pages_released(&self) -> usize {
        self.pages_released
    }

    /// Whether every drawn page went home (the full-release word).
    pub fn fully_released(&self) -> bool {
        self.pages_drawn == self.pages_released
    }

    /// Whether a live fragment covers the page at `va`.
    pub fn covers(&self, va: usize) -> bool {
        self.spans.iter().any(|(base, (pages, _))| {
            va >= *base && va < base + pages * PAGE
        })
    }

    /// The rights word of the live fragment covering `va`.
    pub fn rights_at(&self, va: usize) -> Option<MemRights> {
        self.spans.iter().find_map(|(base, (pages, rights))| {
            (va >= *base && va < base + pages * PAGE).then_some(*rights)
        })
    }

    /// The kernel's first-touch commit (PLAN 5.4), played: a page of a
    /// reserve not yet live commits (one page drawn) — `true`; off every
    /// reserve, already live, or the pool empty — `false` (the fault).
    pub fn touch(&mut self, va: usize) -> bool {
        let page = va & !(PAGE - 1);
        if self.covers(page) {
            return true;
        }
        let Some(rights) = self
            .reserves
            .iter()
            .find_map(|(b, (p, r))| (page >= *b && page < b + p * PAGE).then_some(*r))
        else {
            return false;
        };
        if self.pages_drawn - self.pages_released + 1 > self.capacity_pages {
            return false;
        }
        self.pages_drawn += 1;
        self.spans.insert(page, (1, rights));
        true
    }

    /// The live reserves, in VA order — `(va, pages)`.
    pub fn reserved_spans(&self) -> Vec<(usize, usize)> {
        self.reserves.iter().map(|(b, (p, _))| (*b, *p)).collect()
    }

    /// Whether any reserve intersects `[va, va+len)`.
    fn reserve_clashes(&self, va: usize, len: usize) -> bool {
        self.reserves.iter().any(|(b, (p, _))| *b < va + len && b + p * PAGE > va)
    }

    /// Whether any live fragment intersects `[va, va+len)`.
    fn clashes(&self, va: usize, len: usize) -> bool {
        self.spans.iter().any(|(base, (pages, _))| {
            *base < va + len && base + pages * PAGE > va
        })
    }

    /// Carves `[va, va+len)` out of the live fragments — the answer
    /// is how many pages were carved.
    fn carve(&mut self, va: usize, len: usize) -> usize {
        let mut carved = 0;
        let mut reinsert: Vec<(usize, usize, MemRights)> = Vec::new();
        for (base, (pages, rights)) in self.spans.clone() {
            let end = base + pages * PAGE;
            let s = base.max(va);
            let e = end.min(va + len);
            if s >= e {
                continue;
            }
            carved += (e - s) / PAGE;
            self.spans.remove(&base);
            if base < s {
                reinsert.push((base, (s - base) / PAGE, rights));
            }
            if e < end {
                reinsert.push((e, (end - e) / PAGE, rights));
            }
        }
        for (b, p, r) in reinsert {
            self.spans.insert(b, (p, r));
        }
        carved
    }

    /// Rewrites the rights over `[va, va+len)` — the fragments inside
    /// take the new word, the outside shoulders keep theirs.
    fn rewrite(&mut self, va: usize, len: usize, rights: MemRights) {
        let mut reinsert: Vec<(usize, usize, MemRights)> = Vec::new();
        for (base, (pages, old)) in self.spans.clone() {
            let end = base + pages * PAGE;
            let s = base.max(va);
            let e = end.min(va + len);
            if s >= e {
                continue;
            }
            self.spans.remove(&base);
            if base < s {
                reinsert.push((base, (s - base) / PAGE, old));
            }
            reinsert.push((s, (e - s) / PAGE, rights));
            if e < end {
                reinsert.push((e, (end - e) / PAGE, old));
            }
        }
        for (b, p, r) in reinsert {
            self.spans.insert(b, (p, r));
        }
    }
}

impl MemPlane for FakeMem {
    fn anon(&mut self, va: usize, len: usize, rights: MemRights) -> Result<(), Errno> {
        if va % PAGE != 0 || len == 0 || len % PAGE != 0 {
            return Err(Errno::InVal);
        }
        if rights.contains(MemRights::WRITE) && rights.contains(MemRights::EXEC) {
            // The W^X word — the kernel's own discipline, the fake's too.
            return Err(Errno::Acces);
        }
        if self.clashes(va, len) || self.reserve_clashes(va, len) {
            // The overlap word: a second mapping over a live span (or
            // into a reserve) refuses (the kernel's MAP_ALREADY_MAPPED).
            return Err(Errno::AddrInUse);
        }
        let pages = len / PAGE;
        if self.pages_drawn - self.pages_released + pages > self.capacity_pages {
            return Err(Errno::NoMem);
        }
        self.anon_calls += 1;
        self.pages_drawn += pages;
        self.spans.insert(va, (pages, rights));
        Ok(())
    }

    fn unmap(&mut self, va: usize, len: usize) -> Result<(), Errno> {
        if len == 0 || va % PAGE != 0 {
            return Err(Errno::InVal);
        }
        if self.clashes(va, len) {
            self.pages_released += self.carve(va, len);
            return Ok(());
        }
        // Nothing of the span was mapped — the strict word (the real
        // kernel's MAP_NOT_MAPPED row; the client ledger never asks).
        Err(Errno::NoMem)
    }

    fn protect(&mut self, va: usize, len: usize, rights: MemRights) -> Result<(), Errno> {
        if rights.contains(MemRights::WRITE) && rights.contains(MemRights::EXEC) {
            return Err(Errno::Acces);
        }
        if self.reserve_clashes(va, len) {
            // The kernel's word: MEM_PROTECT over a reserve refuses.
            return Err(Errno::Acces);
        }
        // Every page of the span must be live (the kernel's own word:
        // no hole protection).
        let mut page = va;
        while page < va + len {
            if !self.covers(page) {
                return Err(Errno::NoMem);
            }
            page += PAGE;
        }
        self.rewrite(va, len, rights);
        Ok(())
    }

    fn write_page(&mut self, va: usize, data: &[u8]) {
        let base = va & !(PAGE - 1);
        let off = va - base;
        let page = self.host_page(base);
        // SAFETY: the backing page's own window, `data.len` bytes of
        // it at the fill word's offset.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), page.add(off), data.len());
        }
    }

    fn reserve(&mut self, va: usize, len: usize, rights: MemRights) -> Result<(), Errno> {
        if va % PAGE != 0 || len == 0 || len % PAGE != 0 {
            return Err(Errno::InVal);
        }
        if rights.contains(MemRights::WRITE) && rights.contains(MemRights::EXEC) {
            return Err(Errno::Acces);
        }
        if self.clashes(va, len) || self.reserve_clashes(va, len) {
            return Err(Errno::AddrInUse);
        }
        self.reserves.insert(va, (len / PAGE, rights));
        Ok(())
    }

    fn unreserve(&mut self, va: usize, len: usize) -> Result<(), Errno> {
        if va % PAGE != 0 || len == 0 || len % PAGE != 0 {
            return Err(Errno::InVal);
        }
        let end = va + len;
        let hit: Vec<(usize, usize, MemRights)> = self
            .reserves
            .iter()
            .filter(|(b, (p, _))| **b < end && *b + p * PAGE > va)
            .map(|(b, (p, r))| (*b, *p, *r))
            .collect();
        for (b, p, r) in hit {
            self.reserves.remove(&b);
            let (lo, hi) = (b.max(va), (b + p * PAGE).min(end));
            if self.clashes(lo, hi - lo) {
                self.pages_released += self.carve(lo, hi - lo);
            }
            if b < va {
                self.reserves.insert(b, ((va - b) / PAGE, r));
            }
            if b + p * PAGE > end {
                self.reserves.insert(end, ((b + p * PAGE - end) / PAGE, r));
            }
        }
        Ok(())
    }
}

// -- the ledger -------------------------------------------------------------

/// A set of live pages kept as runs: `start -> pages`, runs never touch
/// (adjacent runs merge). A 1 GiB span is one entry, not 262 144.
#[derive(Clone, Debug, Default)]
pub struct PageRuns {
    runs: BTreeMap<usize, usize>,
}

impl PageRuns {
    /// The empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// One run `[va, va + pages * PAGE)`.
    pub fn span(va: usize, pages: usize) -> Self {
        let mut r = Self::new();
        r.insert(va, pages);
        r
    }

    /// Adds `[va, va + pages * PAGE)` (merging with neighbours).
    pub fn insert(&mut self, va: usize, pages: usize) {
        if pages == 0 {
            return;
        }
        self.remove(va, pages);
        let (mut start, mut end) = (va, va + pages * PAGE);
        if let Some((&s, &p)) = self.runs.range(..start).next_back()
            && s + p * PAGE == start
        {
            self.runs.remove(&s);
            start = s;
        }
        if let Some(p) = self.runs.remove(&end) {
            end += p * PAGE;
        }
        self.runs.insert(start, (end - start) / PAGE);
    }

    /// Removes `[va, va + pages * PAGE)`; the answer is the removed runs.
    pub fn remove(&mut self, va: usize, pages: usize) -> Vec<(usize, usize)> {
        let end = va + pages * PAGE;
        let mut out = Vec::new();
        let first = self.runs.range(..=va).next_back().map_or(va, |(&s, _)| s);
        let hit: Vec<(usize, usize)> = self
            .runs
            .range(first..end)
            .filter(|&(&s, &p)| s + p * PAGE > va)
            .map(|(&s, &p)| (s, p))
            .collect();
        for (s, p) in hit {
            self.runs.remove(&s);
            let e = s + p * PAGE;
            let (lo, hi) = (s.max(va), e.min(end));
            out.push((lo, (hi - lo) / PAGE));
            if s < lo {
                self.runs.insert(s, (lo - s) / PAGE);
            }
            if hi < e {
                self.runs.insert(hi, (e - hi) / PAGE);
            }
        }
        out
    }

    /// Whether the page at `va` is in the set.
    pub fn contains(&self, va: usize) -> bool {
        self.runs
            .range(..=va)
            .next_back()
            .is_some_and(|(&s, &p)| va < s + p * PAGE)
    }

    /// The runs intersecting `[va, end)`, clipped to it.
    pub fn within(&self, va: usize, end: usize) -> Vec<(usize, usize)> {
        let first = self.runs.range(..=va).next_back().map_or(va, |(&s, _)| s);
        self.runs
            .range(first..end)
            .filter_map(|(&s, &p)| {
                let (lo, hi) = (s.max(va), (s + p * PAGE).min(end));
                (lo < hi).then_some((lo, (hi - lo) / PAGE))
            })
            .collect()
    }

    /// The runs, in VA order — `(va, pages)`.
    pub fn spans(&self) -> Vec<(usize, usize)> {
        self.runs.iter().map(|(&s, &p)| (s, p)).collect()
    }

    /// Whether no page is live.
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// The live page count.
    pub fn len(&self) -> usize {
        self.runs.values().sum()
    }
}

/// One mapping region — the ledger row `mmap` births, `munmap` carves,
/// `mprotect` rewrites: the whole page-rounded span, the asked `prot`
/// (advisory after partial rewrites — the page table is the truth),
/// and the live pages (a partial `munmap` or a `PROT_NONE` guard leaves
/// holes in them).
#[derive(Clone, Debug)]
pub struct Region {
    /// The whole span's pages.
    pub pages: usize,
    /// The prot word (advisory for whole-region rewrites).
    pub prot: i32,
    /// Whether the region was born anonymous.
    pub anonymous: bool,
    /// The live pages.
    pub live: PageRuns,
    /// PLAN 5.4: the span is a kernel reserve (`MAP_NORESERVE`) — its
    /// pages commit on first touch, the kernel's ledger, not `live`.
    pub reserved: bool,
    /// PM v14: a shared mapping of object `id`, its page `first` at
    /// the region's base (srv-exec mapped the pages; a fork child maps
    /// them again, [`MemCore::shared_spans`]).
    pub shm: Option<(u64, u64)>,
}

impl Region {
    /// The live spans, in VA order — `(va, pages)`.
    pub fn live_spans(&self) -> Vec<(usize, usize)> {
        self.live.spans()
    }

    /// Whether the page at `va` is live.
    pub fn covers(&self, va: usize) -> bool {
        self.live.contains(va)
    }
}

/// The client-side VA ledger: the brk arena (grows up), the mmap
/// arena (grows down from the ceiling) and the region table. THIS is
/// the POSIX shape the kernel's verbs wear.
pub struct MemCore {
    /// The brk arena's floor (`sbrk(0)` at birth).
    pub brk_base: usize,
    /// The brk cursor (page-granular, always).
    pub brk_cur: usize,
    /// The brk arena's ceiling (the mmap floor).
    pub brk_ceiling: usize,
    /// The mmap arena's ceiling — the top-down cursor's birth.
    pub mmap_ceiling: usize,
    /// The top-down cursor (the next wordless `mmap` lands at
    /// `mmap_top - len`).
    pub mmap_top: usize,
    /// The mmap arena's floor.
    pub mmap_floor: usize,
    /// The mapping regions, keyed by their base VA.
    regions: BTreeMap<usize, Region>,
}

impl MemCore {
    /// The birth over a named arena: a big arena gives the brk its
    /// [`BRK_BUDGET`] quarter; a small one splits half-and-half (the
    /// mmap arena never rides empty — malloc's DIRECT word needs it).
    pub fn new(base: usize, ceiling: usize) -> Self {
        let total = ceiling.saturating_sub(base);
        let brk_span = if total > BRK_BUDGET {
            BRK_BUDGET
        } else {
            (total / 2) & !(PAGE - 1)
        };
        let brk_ceiling = base + brk_span;
        MemCore {
            brk_base: base,
            brk_cur: base,
            brk_ceiling,
            mmap_ceiling: ceiling,
            mmap_top: ceiling,
            mmap_floor: brk_ceiling,
            regions: BTreeMap::new(),
        }
    }

    /// The default arena (the `0x7D00…` word, 1 GiB).
    pub fn default_arena() -> Self {
        Self::new(MEM_VA_BASE, MEM_VA_BASE + MEM_VA_BUDGET)
    }

    // -- the queries ---------------------------------------------------

    /// The brk word (`sbrk(0)`'s own answer).
    pub fn brk_current(&self) -> usize {
        self.brk_cur
    }

    /// The region at a base (the diagnostics word).
    pub fn region(&self, va: usize) -> Option<&Region> {
        self.regions.get(&va)
    }

    /// Whether the SPAN `[addr, addr+len)` is covered by live mapping
    /// pages (`msync`'s own word — the C+ round: a shared-anon span
    /// syncs the plain success, an unmapped span answers `ENOMEM`).
    /// A span touching any live page of any region is covered here
    /// (the coarse word — `msync`'s own honesty: the page table is
    /// the truth, the ledger is the client's own map of it).
    pub fn covers_span(&self, addr: usize, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let first = addr & !(PAGE - 1);
        let Some(last) = addr.checked_add(len - 1) else {
            return false;
        };
        let Some(end) = (last & !(PAGE - 1)).checked_add(PAGE) else {
            return false;
        };
        self.overlapping(first, end)
            .iter()
            .any(|b| self.regions[b].reserved || !self.regions[b].live.within(first, end).is_empty())
    }

    /// How many regions the ledger holds (the tests' own word).
    pub fn region_count(&self) -> usize {
        self.regions.len()
    }

    /// Whether the brk span and `[va, va+len)` share a page.
    fn hits_brk(&self, va: usize, len: usize) -> bool {
        let Some(end) = va.checked_add(len) else {
            return true;
        };
        va < self.brk_cur && end > self.brk_base
    }

    /// Whether `[va, va+len)` lands wholly inside the mmap arena and
    /// touches no registered region.
    fn mmap_slot_free(&self, va: usize, len: usize) -> bool {
        let Some(end) = va.checked_add(len) else {
            return false;
        };
        va >= self.mmap_floor
            && end <= self.mmap_ceiling
            && self.overlapping(va, end).is_empty()
    }

    /// The regions whose span intersects `[va, va+len)` — base order
    /// (every region keyed below `end`, filtered by its own tail).
    fn overlapping(&self, va: usize, end: usize) -> Vec<usize> {
        self.regions
            .range(..end)
            .filter(|(b, r)| *b + r.pages * PAGE > va)
            .map(|(b, _)| *b)
            .collect()
    }

    /// Unmaps the live runs of `region` inside `[from, to)` (one
    /// `MEM_UNMAP` per run — the pages go back to the pool there).
    fn unmap_live(
        plane: &mut dyn MemPlane,
        region: &mut Region,
        from: usize,
        to: usize,
    ) -> Result<(), Errno> {
        for (s, p) in region.live.within(from, to) {
            plane.unmap(s, p * PAGE)?;
            region.live.remove(s, p);
        }
        Ok(())
    }

    /// Carves `[va, va+len)` out of the regions: every live page in
    /// the span unmaps (contiguous runs batched — the pages go home),
    /// an emptied region leaves the ledger. Holes in the span
    /// (never-mapped or already-unmapped pages) are POSIX's own silent
    /// word — `munmap` over a hole stays a success.
    pub fn unmap_span(
        &mut self,
        plane: &mut dyn MemPlane,
        va: usize,
        len: usize,
    ) -> Result<(), Errno> {
        if va % PAGE != 0 || len == 0 || len % PAGE != 0 {
            return Err(Errno::InVal);
        }
        let end = va.checked_add(len).ok_or(Errno::InVal)?;
        if self.hits_brk(va, len) {
            // The allocator's world: the brk span refuses the carve.
            return Err(Errno::InVal);
        }
        self.unreserve_span(plane, va, end)?;
        for base in self.overlapping(va, end) {
            let Some(region) = self.regions.get_mut(&base) else {
                continue;
            };
            let r_end = base + region.pages * PAGE;
            Self::unmap_live(plane, region, base.max(va), r_end.min(end))?;
        }
        let mut emptied: Vec<usize> = Vec::new();
        let mut split: Vec<(usize, Region)> = Vec::new();
        for base in self.overlapping(va, end) {
            if let Some(r) = self.regions.get(&base) {
                if r.live.is_empty() {
                    emptied.push(base);
                } else if va > base || end < base + r.pages * PAGE {
                    // The 2026-12-06 MAP_FIXED fix: a PARTIAL carve
                    // leaves the region straddling the carved span —
                    // a later map over the carved piece refused
                    // AddrInUse (the region's registration still
                    // covers it). Split the remainder: every live
                    // run re-registers as its own region, the
                    // straddling original retires.
                    for (s, p) in r.live_spans() {
                        split.push((
                            s,
                            Region {
                                pages: p,
                                prot: r.prot,
                                anonymous: r.anonymous,
                                live: PageRuns::span(s, p),
                                reserved: false,
                                shm: r.shm.map(|(id, first)| (id, first + ((s - base) / PAGE) as u64)),
                            },
                        ));
                    }
                    emptied.push(base);
                }
            }
        }
        for base in emptied {
            self.regions.remove(&base);
        }
        for (base, region) in split {
            self.regions.insert(base, region);
        }
        Ok(())
    }

    /// The mmap placement word: the `MAP_FIXED` span replaces
    /// overlapping regions (unmap-then-map, the Linux word) but
    /// refuses the brk arena (`ENOMEM` — the allocator's world is
    /// protected); the advisory hint rides when it names a free slot
    /// inside the mmap arena; the wordless request takes the top-down
    /// cursor. The answer is the chosen VA (nothing mapped yet — the
    /// caller's `map_region` word follows).
    pub fn choose_va(&mut self, addr: usize, flags: i32, pages: usize) -> Result<usize, Errno> {
        let len = pages.checked_mul(PAGE).ok_or(Errno::InVal)?;
        if flags & MAP_FIXED != 0 {
            if addr % PAGE != 0 {
                return Err(Errno::InVal);
            }
            let end = addr.checked_add(len).ok_or(Errno::InVal)?;
            if addr < self.brk_ceiling && end > self.brk_base {
                return Err(Errno::NoMem);
            }
            return Ok(addr);
        }
        if addr != 0 && addr % PAGE == 0 && self.mmap_slot_free(addr, len) {
            return Ok(addr);
        }
        // Scan top-down from `mmap_top` (then wrap to `mmap_ceiling` so
        // unmapped VA ranges are reclaimed and MAP_FIXED/hint regions are skipped).
        for start_hi in [self.mmap_top, self.mmap_ceiling] {
            let mut hi = start_hi;
            while hi >= self.mmap_floor.saturating_add(len) {
                let cand = hi - len;
                let overlaps = self.overlapping(cand, hi);
                if overlaps.is_empty() {
                    self.mmap_top = cand;
                    return Ok(cand);
                }
                // Step below the lowest overlapping region base.
                let min_base = overlaps[0];
                if min_base <= self.mmap_floor {
                    break;
                }
                hi = min_base;
            }
        }
        Err(Errno::NoMem)
    }

    /// PM v14: registers `[va, va+pages)` as a shared mapping of object
    /// `id` from its page `first`; the pages are already mapped (by
    /// srv-exec).
    pub fn register_shared(&mut self, va: usize, pages: usize, live: usize, prot: i32, id: u64, first: u64) -> Result<(), Errno> {
        let len = pages.checked_mul(PAGE).ok_or(Errno::InVal)?;
        let end = va.checked_add(len).ok_or(Errno::InVal)?;
        if va % PAGE != 0 || pages == 0 || self.hits_brk(va, len) || !self.overlapping(va, end).is_empty() {
            return Err(Errno::AddrInUse);
        }
        self.regions.insert(
            va,
            Region {
                pages,
                prot,
                anonymous: false,
                live: if live == 0 { PageRuns::new() } else { PageRuns::span(va, live) },
                reserved: false,
                shm: Some((id, first)),
            },
        );
        Ok(())
    }

    /// The objects this process maps (each once).
    pub fn shm_ids(&self) -> alloc::collections::BTreeSet<u64> {
        self.regions.values().filter_map(|r| r.shm.map(|s| s.0)).collect()
    }

    /// Every live span of a shared mapping: `(id, first page, va, pages,
    /// prot)` — what a fork child maps again.
    pub fn shared_spans(&self) -> Vec<(u64, u64, usize, usize, i32)> {
        let mut out = Vec::new();
        for (&base, r) in &self.regions {
            let Some((id, first)) = r.shm else { continue };
            for (s, p) in r.live_spans() {
                out.push((id, first + ((s - base) / PAGE) as u64, s, p, r.prot));
            }
        }
        out
    }

    /// The mapping word: one `MEM_ANON` over `[va, va+pages)`, the
    /// region registered with its `prot` word. `PROT_NONE`'s guard
    /// registers the region with no live pages at all (the pages stay
    /// unmapped — a touch faults, which IS the guard's word). The
    /// rights word rides the asked `prot` — a fill window asks for
    /// `PROT_READ|PROT_WRITE` and `mprotect`s down afterwards (the
    /// loader's dual-install discipline).
    pub fn map_region(
        &mut self,
        plane: &mut dyn MemPlane,
        va: usize,
        pages: usize,
        prot: i32,
        anonymous: bool,
    ) -> Result<(), Errno> {
        if va % PAGE != 0 || pages == 0 {
            return Err(Errno::InVal);
        }
        let len = pages.checked_mul(PAGE).ok_or(Errno::InVal)?;
        let end = va.checked_add(len).ok_or(Errno::InVal)?;
        if self.hits_brk(va, len) || !self.overlapping(va, end).is_empty() {
            return Err(Errno::AddrInUse);
        }
        let rights = rights_of_prot(prot);
        let live = if rights == MemRights(0) {
            PageRuns::new() // the guard word: nothing maps
        } else {
            plane.anon(va, len, rights)?;
            PageRuns::span(va, pages)
        };
        self.regions.insert(va, Region { pages, prot, anonymous, live, reserved: false, shm: None });
        Ok(())
    }

    /// `MAP_NORESERVE`'s word (PLAN 5.4): one `MEM_RESERVE` over
    /// `[va, va+pages)`, nothing drawn. `PROT_NONE` needs no reserve (no
    /// touch may commit) — the plain guard of [`Self::map_region`].
    pub fn reserve_region(
        &mut self,
        plane: &mut dyn MemPlane,
        va: usize,
        pages: usize,
        prot: i32,
    ) -> Result<(), Errno> {
        let rights = rights_of_prot(prot);
        if rights == MemRights(0) {
            return self.map_region(plane, va, pages, prot, true);
        }
        if va % PAGE != 0 || pages == 0 {
            return Err(Errno::InVal);
        }
        let len = pages.checked_mul(PAGE).ok_or(Errno::InVal)?;
        let end = va.checked_add(len).ok_or(Errno::InVal)?;
        if self.hits_brk(va, len) || !self.overlapping(va, end).is_empty() {
            return Err(Errno::AddrInUse);
        }
        plane.reserve(va, len, rights)?;
        self.regions.insert(
            va,
            Region { pages, prot, anonymous: true, live: PageRuns::new(), reserved: true, shm: None },
        );
        Ok(())
    }

    /// The reserved regions' carve: `MEM_UNRESERVE` over the span's
    /// piece of each, the uncut remainders re-registered as reserves of
    /// their own.
    fn unreserve_span(&mut self, plane: &mut dyn MemPlane, va: usize, end: usize) -> Result<(), Errno> {
        for base in self.overlapping(va, end) {
            let Some(r) = self.regions.get(&base) else { continue };
            if !r.reserved {
                continue;
            }
            let (prot, r_end) = (r.prot, base + r.pages * PAGE);
            let (from, to) = (base.max(va), r_end.min(end));
            plane.unreserve(from, to - from)?;
            self.regions.remove(&base);
            for (s, e) in [(base, from), (to, r_end)] {
                if s < e {
                    self.regions.insert(
                        s,
                        Region {
                            pages: (e - s) / PAGE,
                            prot,
                            anonymous: true,
                            live: PageRuns::new(),
                            reserved: true,
                            shm: None,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    /// The mprotect word over `[va, va+len)`: every covered region's
    /// live pages re-right (`MEM_PROTECT`, contiguous runs batched);
    /// the guard word (`PROT_NONE`) unmaps the live pages instead (they
    /// go back to the pool); off a guard, an anonymous span refills
    /// with fresh zero pages (a file-backed guard's refill refuses
    /// `ENOSYS` — the honest edge, the module doc's own). The region's
    /// `prot` word rewrites only when the span covers the whole region
    /// (the advisory word).
    pub fn protect_span(
        &mut self,
        plane: &mut dyn MemPlane,
        va: usize,
        len: usize,
        prot: i32,
    ) -> Result<(), Errno> {
        if va % PAGE != 0 || len == 0 || len % PAGE != 0 {
            return Err(Errno::InVal);
        }
        let end = va.checked_add(len).ok_or(Errno::InVal)?;
        if self.hits_brk(va, len) {
            return Err(Errno::InVal);
        }
        let bases = self.overlapping(va, end);
        if bases.is_empty() {
            // POSIX's own word: protecting an unmapped span.
            return Err(Errno::NoMem);
        }
        // PLAN 5.4: a reserve keeps its rights in the kernel (MEM_PROTECT
        // over one refuses) — the same prot is the no-op, another is the
        // honest ENOSYS (re-righting committed pages is not this round's).
        for base in &bases {
            let r = &self.regions[base];
            if r.reserved && r.prot != prot {
                return Err(Errno::NoSys);
            }
        }
        let rights = rights_of_prot(prot);
        for base in bases {
            let Some(region) = self.regions.get_mut(&base) else {
                continue;
            };
            if region.reserved {
                continue;
            }
            let r_end = base + region.pages * PAGE;
            let from = base.max(va);
            let to = r_end.min(end);
            if prot == PROT_NONE {
                // The guard word: the live pages unmap and go home.
                Self::unmap_live(plane, region, from, to)?;
            } else {
                let live_here = region.live.within(from, to);
                // Protect every live run and refill every unmapped gap in [from, to).
                let mut cursor = from;
                for (s, p) in live_here {
                    if s > cursor {
                        if !region.anonymous {
                            return Err(Errno::NoSys);
                        }
                        plane.anon(cursor, s - cursor, rights)?;
                        region.live.insert(cursor, (s - cursor) / PAGE);
                    }
                    plane.protect(s, p * PAGE, rights)?;
                    cursor = s + p * PAGE;
                }
                if cursor < to {
                    if !region.anonymous {
                        return Err(Errno::NoSys);
                    }
                    plane.anon(cursor, to - cursor, rights)?;
                    region.live.insert(cursor, (to - cursor) / PAGE);
                }
                if from == base && to == r_end {
                    region.prot = prot;
                }
            }
        }
        // NOTE: the guard word (`PROT_NONE`) KEEPS its region in the
        // ledger — the pages are gone, the ROW stays (the refill
        // word needs it; only `munmap` retires a region).
        Ok(())
    }

    // -- the brk words -------------------------------------------------

    /// `sbrk`'s grow word: the extension pages (`RW`, one `MEM_ANON`)
    /// mapped onto the brk span; the answer is the OLD break (the
    /// extension's start — the sbrk contract's own answer).
    pub fn brk_extend(
        &mut self,
        plane: &mut dyn MemPlane,
        bytes: usize,
    ) -> Result<usize, Errno> {
        let extra = bytes
            .checked_add(PAGE - 1)
            .ok_or(Errno::NoMem)?
            & !(PAGE - 1);
        let old = self.brk_cur;
        let target = self.brk_cur.checked_add(extra).ok_or(Errno::NoMem)?;
        if target > self.brk_ceiling {
            return Err(Errno::NoMem);
        }
        if extra == 0 {
            return Ok(old);
        }
        plane.anon(old, extra, MemRights::READ.union(MemRights::WRITE))?;
        self.brk_cur = target;
        Ok(old)
    }

    /// The shrink word (brk's own): the pages above the page-rounded
    /// cut unmap and go home; the answer is the new break (page
    /// granular — the brk's own word).
    pub fn brk_release(&mut self, plane: &mut dyn MemPlane, target: usize) -> Result<usize, Errno> {
        if target < self.brk_base || target > self.brk_cur {
            return Err(Errno::InVal);
        }
        let cut = target.next_multiple_of(PAGE);
        if cut < self.brk_cur {
            plane.unmap(cut, self.brk_cur - cut)?;
            self.brk_cur = cut;
        }
        Ok(self.brk_cur)
    }

    /// `brk(2)`'s whole word: grow to `addr` (page-rounded up — the
    /// brk granularity's own word) or shrink to it.
    pub fn brk_set(&mut self, plane: &mut dyn MemPlane, addr: usize) -> Result<usize, Errno> {
        if addr > self.brk_ceiling {
            return Err(Errno::NoMem);
        }
        if addr <= self.brk_cur {
            return self.brk_release(plane, addr);
        }
        self.brk_extend(plane, addr - self.brk_cur)?;
        Ok(self.brk_cur)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    /// One span, one kernel call — any page count, no chunk ladder.
    #[test]
    fn one_span_is_one_anon_call() {
        let mut m = FakeMem::new(1 << 20);
        let mut core = MemCore::default_arena();
        let base = core.choose_va(0, MAP_ANONYMOUS | MAP_PRIVATE, 7).unwrap();
        core.map_region(&mut m, base, 7, PROT_READ | PROT_WRITE, true).unwrap();
        let big = core.choose_va(0, MAP_ANONYMOUS | MAP_PRIVATE, 1 << 16).unwrap();
        core.map_region(&mut m, big, 1 << 16, PROT_READ | PROT_WRITE, true).unwrap();
        assert_eq!(m.anon_calls, 2);
        assert_eq!(m.pages_drawn(), 7 + (1 << 16));
        assert_eq!(core.region(big).unwrap().live.spans().len(), 1, "one run, not 65 536 pages");
    }

    /// The arena words: brk up, mmap down.
    #[test]
    fn the_arena_words() {
        let mut m = FakeMem::new(4096);
        let mut core = MemCore::new(0x1000_0000, 0x1000_0000 + 0x40_0000);
        let plane = &mut m as &mut dyn MemPlane;
        // The brk grows; sbrk(0) rides it. The 2026-12-06 fix: the
        // old expectation (one page for 0x1234 bytes) understated
        // the page round-up — 0x1234 needs TWO pages, and the buddy
        // map is eager (no lazy faults here), so the brk lands on
        // the page ceiling of the ask.
        assert_eq!(core.brk_current(), 0x1000_0000);
        let old = core.brk_extend(plane, 0x1234).unwrap();
        assert_eq!(old, 0x1000_0000);
        assert_eq!(core.brk_current(), 0x1000_2000);
        // The guard region: nothing mapped.
        let g = core.choose_va(0, MAP_ANONYMOUS | MAP_PRIVATE, 1).unwrap();
        core.map_region(plane, g, 1, PROT_NONE, true).unwrap();
        assert!(core.region(g).unwrap().live.is_empty());
        // The shrink returns whole pages above the cut.
        assert_eq!(core.brk_set(plane, 0x1000_0001).unwrap(), 0x1000_1000);
    }

    /// The partial-unmap word: holes stay successes, every unmapped
    /// page goes home at once (no straddling chunk keeps it).
    #[test]
    fn the_partial_unmap_returns_pages_at_once() {
        let mut m = FakeMem::new(64);
        let mut core = MemCore::default_arena();
        // The plane rides `&mut m` at each call: a standing reborrow
        // would outlive the asserts on the fake's own words.
        let base = core.choose_va(0, MAP_ANONYMOUS | MAP_PRIVATE, 2).unwrap();
        core.map_region(&mut m, base, 2, PROT_READ | PROT_WRITE, true).unwrap();
        core.unmap_span(&mut m, base + PAGE, PAGE).unwrap();
        assert_eq!(m.pages_released(), 1, "the page went home with its unmap");
        assert!(!m.covers(base + PAGE));
        assert!(m.covers(base));
        core.unmap_span(&mut m, base, PAGE).unwrap();
        assert_eq!(core.region_count(), 0);
        assert!(m.fully_released());
    }

    /// The mprotect row: R→RW rides the kernel word; W|X refuses
    /// EACCES; the guard word unmaps; the guard refill (anonymous)
    /// takes fresh zero frames.
    #[test]
    fn the_protect_row_and_the_guard() {
        let mut m = FakeMem::new(64);
        let mut core = MemCore::default_arena();
        // As the partial-unmap twin's: the plane rides `&mut m` per
        // call, the asserts between the words read the fake directly.
        let base = core.choose_va(0, MAP_ANONYMOUS | MAP_PRIVATE, 2).unwrap();
        core.map_region(&mut m, base, 2, PROT_READ, true).unwrap();
        assert_eq!(m.rights_at(base), Some(MemRights::READ));
        core.protect_span(&mut m, base, 2 * PAGE, PROT_READ | PROT_WRITE).unwrap();
        assert_eq!(m.rights_at(base), Some(MemRights::READ.union(MemRights::WRITE)));
        // The guard word: live pages unmap and go home.
        core.protect_span(&mut m, base, 2 * PAGE, PROT_NONE).unwrap();
        assert_eq!(core.region(base).unwrap().live.len(), 0);
        // The refill: fresh zero pages at the asked rights.
        core.protect_span(&mut m, base, 2 * PAGE, PROT_READ).unwrap();
        assert_eq!(core.region(base).unwrap().live.len(), 2);
        assert_eq!(m.rights_at(base), Some(MemRights::READ));
        // The kernel's W^X word surfaces as EACCES.
        assert_eq!(
            core.protect_span(&mut m, base, 2 * PAGE, PROT_READ | PROT_WRITE | PROT_EXEC),
            Err(Errno::Acces)
        );
    }

    /// The kernel error row onto the errno row.
    #[test]
    fn the_kernel_error_row() {
        assert_eq!(errno_from_kernel(201), Errno::NoMem);
        assert_eq!(errno_from_kernel(702), Errno::NoMem);
        assert_eq!(errno_from_kernel(207), Errno::Acces);
        assert_eq!(errno_from_kernel(202), Errno::InVal);
        assert_eq!(errno_from_kernel(1), Errno::Io);
    }
}
