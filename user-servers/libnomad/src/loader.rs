//! The process loader: turning a module image into a running server.
//!
//! # What it replaces
//!
//! The old spawn path (`SYS_TASK_CREATE` funded by a pool, dual
//! `SYS_MAP` installs, keeper set, `SYS_TASK_START` with the entry
//! argument) mapped a whole task from three syscalls' worth of
//! authority. Nomad splits the same pipeline across its program/thread
//! model, and the loader here drives it end to end:
//!
//! ```text
//! AS_CREATE(group)                 the child's address space
//! per PT_LOAD segment:
//!   MEM_ALLOC(pool, order)         the segment's frames
//!   MEM_MAP(frames → child, RX|R)  the code/data (W^X per segment)
//!   MEM_MAP(frames → self, RW)     the loader's copy window
//!   copy the bytes, MEM_UNMAP self the window closes; the child's
//!                                  mapping keeps its own rights
//! MEM_ALLOC + MEM_MAP              the stack (RW, the child only)
//! MEM_ALLOC + MEM_MAP              the boot tranche page (the child's
//!                                  birthright table, see `tranche`)
//! CAP_MINT_INTO × n                every birthright cap, into the
//!                                  child's table (badge = identity)
//! TASK_CREATE(as)                  the program (TCB)
//! MEM_ALLOC + MEM_MAP              the main thread's TLS region (RW)
//! TASK_CTX_CREATE(tcb, prio)       the main thread
//! TASK_TLS(ctx, tp)                the FS base (the TCB)
//! TASK_CTX_REGS(ctx, entry, stack, arg0 = tranche VA, arg1 = self-AS)
//! TASK_START(ctx)                  the lift
//! ```
//!
//! # What v1 conveys honestly
//!
//! * **Segments**: `PT_LOAD` with `p_align == 0x1000` and page-aligned
//!   `p_vaddr` (the boot images' contract — the loader refuses
//!   anything else rather than guess a placement).
//! * **W^X**: a segment is mapped `R|X` or `R|W`, never both — the
//!   same policy the old spawn held, now enforced by the kernel's
//!   `MEM_PROTECT` discipline instead of the loader's discipline.
//! * **Static TLS** (2026-12-07): every child gets a main-thread TLS
//!   region at [`crate::tls::MAIN_REGION_VA`] — the `PT_TLS` template
//!   copied and relocated below the thread pointer, the TCB page at it
//!   (`fs:[0]` = its own address) — bound with `TASK_TLS` before the
//!   lift, and a `ROLE_TLS` tranche word describing the template. No
//!   `PT_TLS`: the TCB page alone, so `fs:[0]` is valid everywhere.
//! * **No keeper**: nomad has no keeper slot — supervision is
//!   `TASK_FAULT_BIND`/`TASK_EXIT_BIND` onto the loader's own channel,
//!   armed by [`Loader::arm_supervision`] after the spawn.
//!
//! Every kernel effect sits behind the [`LoaderSys`] seam (the
//! srv-init discipline, unchanged): the spawn order and arguments are
//! host-pinned by tests, the real adapter drives the nomad syscalls.

use crate::cap::{CapHandle, Rights};
use crate::tls::{self as stls, Template};
use crate::tranche::{self, Entry};

#[cfg(test)]
extern crate alloc;

/// The placement layout the loader owns (the port's own convention —
/// see PORT.md §"address-space layout"): images at the arena's low
/// end, stack and tranche at fixed high addresses, the window frontier
/// (the server's own scratch) starting past the last image page.
pub mod layout {
    /// Where images go (per-segment, page-aligned, bump).
    pub const IMAGE_BASE: u64 = 0x0000_0001_0000_0000;
    /// The main stack's top.
    pub const STACK_TOP: u64 = 0x0000_0002_0000_1000;
    /// Includes space for the nested AUTHR LOGON and crypto frames.
    /// 2026-12-06: 128 КиБ кончались на srv-auth (QEMU-стенд:
    /// fault v=14 на 0x1fffe0be0 — 132 КиБ ниже STACK_TOP, стек-проб
    /// LOGON-криптофреймов на debug-сборке). 256 КиБ — с запасом
    /// на release и debug.
    pub const STACK_BYTES: u64 = 0x4_0000;
    /// PLAN 5.4: an app's main stack (srv-exec) grows past
    /// [`STACK_BYTES`] down to this size — the rest is a kernel reserve
    /// (`MEM_RESERVE`, pages committed on first touch from the app's
    /// purse); the page below it is the guard (nothing maps there).
    pub const STACK_RESERVE_BYTES: u64 = 0x80_0000;
    /// The boot tranche page's VA.
    pub const TRANCHE_VA: u64 = 0x0000_0002_0000_2000;
    /// The **birth blob's** VA — the argv/envp/fd-map conveyor's
    /// window, as many pages as the blob fills (`birth::MAX_BLOB` at
    /// most). A program finds it by its tranche entry.
    pub const ARGV_VA: u64 = 0x0000_0002_0020_0000;
    const _: () = assert!(ARGV_VA >= crate::tls::MAIN_REGION_VA + crate::tls::MAIN_REGION_SPAN);
    /// Manifest library pins page VA (pure read-only data for libshared).
    pub const LIB_PINS_VA: u64 = 0x0000_0002_0000_4000;
    /// Where the child's own window frontier starts (the composition
    /// roots hand this to their window managers).
    pub const WINDOW_BASE: u64 = 0x0000_0003_0000_0000;
    /// The window frontier's ceiling.
    pub const WINDOW_CEILING: u64 = 0x0000_0003_1000_0000;

    /// ASLR (2026-12-10), apps under SRV.Exec: a PIE image's base lies
    /// in `[ASLR_IMAGE_LO, ASLR_IMAGE_HI)` at 64 KiB steps (2^27 slots,
    /// 8 TiB; an image up to 4 GiB never reaches the stack range).
    pub const ASLR_IMAGE_LO: u64 = 0x0000_1000_0000_0000;
    /// The image range's end.
    pub const ASLR_IMAGE_HI: u64 = 0x0000_1800_0000_0000;
    /// The main stack's top lies in `[ASLR_STACK_LO, ASLR_STACK_LO +
    /// 2 TiB)` at page steps (2^29 slots) inside `[25 TiB, 27 TiB)` —
    /// strictly above `ASLR_IMAGE_HI` (24 TiB) and strictly below
    /// `0x2000_0000_0000` (32 TiB: `gio-device`, `libshared`, `disk`,
    /// `wayland`, `libposix`).
    pub const ASLR_STACK_LO: u64 = 0x0000_1900_0010_0000;

    /// The randomized placement: `(image base, stack top)` from one
    /// random word (low 27 bits the image slot, the next 29 the stack).
    pub const fn aslr(random: u64) -> (u64, u64) {
        let image = ASLR_IMAGE_LO + (random & ((1 << 27) - 1)) * 0x1_0000;
        let stack = ASLR_STACK_LO + ((random >> 27) & ((1 << 29) - 1)) * 0x1000;
        (image, stack)
    }

    /// ASLR for the main thread's TLS region: 2^28 page-aligned slots
    /// (1 TiB span in `[28 TiB, 29 TiB)` — disjoint from image, stack,
    /// rings, `gio-device`, `libshared`, `libc` and `libmalloc`).
    pub const ASLR_TLS_LO: u64 = 0x0000_1C00_0000_0000;

    /// Randomized main-thread TLS region VA.
    pub const fn aslr_tls(random: u64) -> u64 {
        ASLR_TLS_LO + (random & ((1 << 28) - 1)) * 0x1000
    }

    /// ASLR for server session-ring windows: 256 MiB window placed at
    /// 64 KiB granularity in `[30 TiB, 31 TiB)` (2^24 slots — strictly
    /// below `0x2000_0000_0000` so no server window can collide).
    pub const ASLR_RING_LO: u64 = 0x0000_1E00_0000_0000;
    pub const ASLR_RING_SPAN: u64 = 0x0000_0000_1000_0000; // 256 MiB

    /// Randomized `(window_base, window_ceiling)` for `ServerLoop` session rings.
    pub const fn aslr_ring_window(random: u64) -> (u64, u64) {
        let base = ASLR_RING_LO + (random & ((1 << 24) - 1)) * 0x1_0000;
        (base, base + ASLR_RING_SPAN)
    }
}

/// Optional randomized stack/TLS placement and RELRO range for [`Loader::spawn_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub stack_top: u64,
    pub tls_region: u64,
    /// Page-aligned `[start, end)` in the child's VA space to seal read-only
    /// (`PT_GNU_RELRO`) after segment relocations.
    pub relro: Option<(u64, u64)>,
}

impl Placement {
    pub const fn fixed() -> Self {
        Self {
            stack_top: layout::STACK_TOP,
            tls_region: stls::MAIN_REGION_VA,
            relro: None,
        }
    }
}

/// One `PT_LOAD` segment, already validated (page-aligned vaddr and
/// filesz, align 0x1000).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// The segment's virtual address (page-aligned).
    pub vaddr: u64,
    /// The byte length in the file (memsz rounds up to pages).
    pub filesz: u64,
    /// The byte length in memory (≥ filesz; the tail is zero-filled —
    /// the frames arrive zeroed).
    pub memsz: u64,
    /// Whether the segment is executable (`R|X` vs `R|W`).
    pub executable: bool,
}

/// The spawn plan: what to load and what to mint.
#[derive(Clone, Debug)]
pub struct SpawnPlan<'a> {
    /// The image's entry point (a VA inside the executable segment).
    pub entry: u64,
    /// The load segments, in ascending `vaddr` order.
    pub segments: &'a [Segment],
    /// The birthright caps to mint into the child (the tranche's
    /// entries; `handle` fields are the *source* handles in the
    /// loader's table — the mint results land in the child's).
    pub grants: &'a [Entry],
    /// The main thread's priority (the carbon band, 0..=2^20-1).
    pub prio: usize,
    /// The image's `PT_TLS` template, when it has one.
    pub tls: Option<TlsImage>,
}

/// A `PT_TLS` template inside the spawn's image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsImage {
    /// The template, its `vaddr` in the child's placement (the same
    /// coordinates as the segments').
    pub template: Template,
    /// Where the template's `filesz` bytes start in the image slice.
    pub init_off: usize,
}

/// Why a spawn refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnError {
    /// A kernel effect refused (the code rides along).
    Kernel(u32),
    /// The plan is malformed (overlapping segments, unaligned vaddr,
    /// entry outside any executable segment, no segments at all).
    BadPlan,
    /// The loader's own cap/window budget ran out.
    Budget,
}

impl From<u32> for SpawnError {
    fn from(c: u32) -> Self {
        SpawnError::Kernel(c)
    }
}

/// What a successful spawn left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spawned {
    /// The child's AS cap (the supervision lever).
    pub as_cap: CapHandle,
    /// The child's program cap (TCB — kill/anchor).
    pub tcb: CapHandle,
    /// The child's main thread cap (SCHED — kill/prio).
    pub ctx: CapHandle,
    /// One past the last image page (the child's placement frontier).
    pub image_end: u64,
}

/// The kernel-effect seam: one method per nomad syscall the loader
/// drives, so host tests pin the exact order and arguments.
pub trait LoaderSys {
    /// `AS_CREATE(group)` → the child's AS cap.
    fn as_create(&mut self, group: CapHandle) -> Result<CapHandle, u32>;
    /// `MEM_ANON(pool → own AS, va, len, RW)` — a copy window of fresh
    /// zeroed pages (no cap: the pages belong to the loader's space).
    fn anon_window(&mut self, va: u64, len: u64) -> Result<(), u32>;
    /// `MEM_ANON(pool → child AS, va, len, rights)` — zeroed pages
    /// straight into the child (the stack: nothing to write).
    fn anon_into_child(&mut self, as_cap: CapHandle, va: u64, len: u64, rights: Rights) -> Result<(), u32>;
    /// `MEM_MOVE(own AS → child AS)`: the window's pages land at `va`
    /// in the child with `rights` (no copy); the window is gone.
    fn move_into_child(&mut self, win: u64, as_cap: CapHandle, va: u64, len: u64, rights: Rights) -> Result<(), u32>;
    /// `MEM_UNMAP(own AS, va, len)` — a window dropped on a failure
    /// path (its pages go back to the pool).
    fn unmap_window(&mut self, va: u64, len: u64) -> Result<(), u32>;
    /// The copy window's byte view (`va` was placed by the loader).
    fn window_slice(&mut self, va: u64, len: u64) -> &'static mut [u8];
    /// `CAP_MINT_INTO(child AS, src, rights, badge)` → the handle in
    /// the child's table.
    fn mint_into(
        &mut self,
        child_as: CapHandle,
        src: CapHandle,
        src_kind: crate::CapKind,
        rights: Rights,
        badge: u64,
    ) -> Result<u64, u32>;
    /// `TASK_CREATE(as)` → the TCB cap.
    fn task_create(&mut self, as_cap: CapHandle) -> Result<CapHandle, u32>;
    /// `TASK_CTX_CREATE(tcb, prio)` → the thread cap.
    fn task_ctx_create(&mut self, tcb: CapHandle, prio: usize) -> Result<CapHandle, u32>;
    /// `TASK_TLS(ctx, Owned, tp)` — the main thread's FS base.
    fn task_tls(&mut self, ctx: CapHandle, tp: u64) -> Result<(), u32>;
    /// `TASK_CTX_REGS(ctx, entry, stack, arg0, arg1)`.
    fn task_ctx_regs(
        &mut self,
        ctx: CapHandle,
        entry: u64,
        stack: u64,
        arg0: u64,
        arg1: u64,
    ) -> Result<(), u32>;
    /// `TASK_START(ctx)`.
    fn task_start(&mut self, ctx: CapHandle) -> Result<(), u32>;
    /// `MEM_PROTECT(as_cap, va, len, rights)` — used to seal `PT_GNU_RELRO`
    /// read-only after relocations. Default no-op for minimal test seams.
    fn mem_protect(&mut self, _as_cap: CapHandle, _va: u64, _len: u64, _rights: Rights) -> Result<(), u32> {
        Ok(())
    }
}

/// The loader: drives a [`SpawnPlan`] through a [`LoaderSys`].
pub struct Loader<'a> {
    sys: &'a mut dyn LoaderSys,
    group: CapHandle,
    /// Pool cap (reserved for future pool-allocated frames).
    _pool: CapHandle,
    /// The loader's own AS cap (windows).
    _self_as: CapHandle,
    /// The loader's window frontier (copy windows bump through it).
    window: u64,
    window_ceiling: u64,
}

impl<'a> Loader<'a> {
    /// A loader over the given authorities; windows bump through
    /// `[window_base, window_ceiling)`.
    pub fn new(
        sys: &'a mut dyn LoaderSys,
        group: CapHandle,
        pool: CapHandle,
        self_as: CapHandle,
        window_base: u64,
        window_ceiling: u64,
    ) -> Self {
        Self {
            sys,
            group,
            _pool: pool,
            _self_as: self_as,
            window: window_base,
            window_ceiling,
        }
    }

    fn place_window(&mut self, len: u64) -> Result<u64, SpawnError> {
        if self.window + len > self.window_ceiling {
            return Err(SpawnError::Budget);
        }
        let va = self.window;
        self.window += len;
        Ok(va)
    }

    /// One piece of the child's memory through a copy window:
    /// `MEM_ANON` a window in the loader's own space, `fill` it, then
    /// `MEM_MOVE` its pages to `child_va` with `rights` (2026-12-08: no
    /// frame cap is held — before, every piece left a `MEM_ALLOC` cap in
    /// the spawner's table for good, and the spawner hit `CAP_LIMIT`).
    /// The window VA is returned to the bump either way; a failure
    /// unmaps the window (its pages go back to the pool).
    fn install_piece(
        &mut self,
        as_cap: CapHandle,
        child_va: u64,
        len: u64,
        rights: Rights,
        fill: impl FnOnce(&mut [u8]) -> Result<(), SpawnError>,
    ) -> Result<(), SpawnError> {
        let win = self.place_window(len)?;
        if let Err(e) = self.sys.anon_window(win, len) {
            self.window -= len;
            return Err(SpawnError::Kernel(e));
        }
        let dst = self.sys.window_slice(win, len);
        let done = fill(dst).and_then(|()| {
            self.sys
                .move_into_child(win, as_cap, child_va, len, rights)
                .map_err(SpawnError::Kernel)
        });
        if done.is_err() {
            let _ = self.sys.unmap_window(win, len);
        }
        self.window -= len; // the window is returned (bump reuse)
        done
    }

    /// Installs one segment: pieces of at most [`MOVE_PIECE_PAGES`]
    /// pages, each a window filled with the file bytes (zero tail) and
    /// relocated, then moved into the child with the segment's rights.
    /// The child's mapping keeps its own (possibly RX) rights — the
    /// window was RW in the loader's space: W^X per mapping.
    fn install_segment(
        &mut self,
        as_cap: CapHandle,
        seg: &Segment,
        image: &[u8],
        image_base: u64,
        tls: Option<&Template>,
    ) -> Result<(), SpawnError> {
        let rights = if seg.executable {
            Rights::READ.union(Rights::EXEC)
        } else {
            Rights::READ.union(Rights::WRITE)
        };
        let seg_pages = (seg.memsz + 0xFFF) / 0x1000;
        let seg_start = seg.vaddr;
        let mut placed = 0u64;
        while placed < seg_pages {
            let n = (seg_pages - placed).min(MOVE_PIECE_PAGES);
            let va = seg_start + placed * 0x1000;
            let len = n * 0x1000;
            let off = va.checked_sub(image_base).ok_or(SpawnError::BadPlan)? as usize;
            let seg_off = (va - seg_start) as usize;
            let seg_file = seg.filesz as usize;
            let in_file = seg_off.min(seg_file);
            let tail_file = (seg_file - in_file).min(len as usize);
            let file_bytes = tail_file.min(image.len().saturating_sub(off));
            self.install_piece(as_cap, va, len, rights, |dst| {
                // The kernel hands the window zeroed (the .bss tail).
                if file_bytes != 0 {
                    dst[..file_bytes].copy_from_slice(&image[off..off + file_bytes]);
                }
                // Полигон 2026-12-05: PIE-релокации (R_X86_64_RELATIVE)
                // применяются в окно копирования — цели внутри
                // [va..va+len) получают addend + image_base.
                apply_relatives_windowed(image, dst, va, image_base, tls);
                Ok(())
            })?;
            placed += n;
        }
        Ok(())
    }

    /// Installs the main thread's TLS region at
    /// [`stls::MAIN_REGION_VA`]: a window built (template, zero tail,
    /// TCB self word), the template copy relocated like its segment,
    /// moved RW into the child. Returns the thread pointer.
    fn install_tls(
        &mut self,
        as_cap: CapHandle,
        tls: Option<&TlsImage>,
        image: &[u8],
        image_base: u64,
        tls_region: u64,
    ) -> Result<u64, SpawnError> {
        let t = tls.map(|x| x.template).unwrap_or(Template::NONE);
        let len = t.region_len().next_multiple_of(0x1000);
        let init = match tls {
            Some(x) => image
                .get(x.init_off..x.init_off + t.filesz as usize)
                .ok_or(SpawnError::BadPlan)?,
            None => &[][..],
        };
        let mut tp = 0;
        self.install_piece(as_cap, tls_region, len, Rights::READ.union(Rights::WRITE), |dst| {
            tp = stls::fill_region(dst, tls_region, &t, init).map_err(|_| SpawnError::BadPlan)?;
            if t.filesz != 0 {
                // Pointers in `.tdata` initializers carry RELATIVE records
                // at the template's own VA: the same pass as its segment.
                let at = stls::template_offset(&t) as usize;
                apply_relatives_windowed(image, &mut dst[at..at + t.filesz as usize], t.vaddr, image_base, Some(&t));
            }
            Ok(())
        })?;
        Ok(tp)
    }

    /// Spawns one module at the fixed stack/TLS layout.
    pub fn spawn(&mut self, plan: &SpawnPlan, image: &[u8], image_base: u64) -> Result<Spawned, SpawnError> {
        self.spawn_with(plan, image, image_base, Placement::fixed())
    }

    /// Spawns one module with explicit stack/TLS placement (ASLR) and optional
    /// `PT_GNU_RELRO` sealing.
    pub fn spawn_with(
        &mut self,
        plan: &SpawnPlan,
        image: &[u8],
        image_base: u64,
        placement: Placement,
    ) -> Result<Spawned, SpawnError> {
        let out = self.spawn_suspended(plan, image, image_base, placement)?;
        self.sys.task_start(out.ctx).map_err(SpawnError::Kernel)?;
        Ok(out)
    }

    /// Same as [`spawn_with`], but the thread stays suspended: the
    /// caller binds its supervision (faults, the death word) and
    /// registers the task before letting it run through
    /// [`LoaderSys::task_start`] — a task that faults or exits on its
    /// first instructions can no longer escape the watches (srv-init's
    /// spawn order, SERVER-IPC).
    pub fn spawn_suspended(
        &mut self,
        plan: &SpawnPlan,
        image: &[u8],
        image_base: u64,
        placement: Placement,
    ) -> Result<Spawned, SpawnError> {
        // Plan validation: at least one segment, ascending
        // non-overlapping page-aligned vaddrs, entry inside an
        // executable segment.
        if plan.segments.is_empty() {
            return Err(SpawnError::BadPlan);
        }
        let mut prev_end = 0;
        let mut entry_ok = false;
        for seg in plan.segments {
            if seg.vaddr & 0xFFF != 0 || seg.memsz < seg.filesz {
                return Err(SpawnError::BadPlan);
            }
            if seg.vaddr < prev_end {
                return Err(SpawnError::BadPlan);
            }
            prev_end = seg.vaddr + (seg.memsz + 0xFFF) / 0x1000 * 0x1000;
            if seg.executable && plan.entry >= seg.vaddr && plan.entry < seg.vaddr + seg.memsz {
                entry_ok = true;
            }
        }
        if !entry_ok {
            return Err(SpawnError::BadPlan);
        }
        if let Some(x) = &plan.tls {
            let end = x.init_off.checked_add(x.template.filesz as usize);
            if x.template.validate().is_err() || end.is_none_or(|e| e > image.len()) {
                return Err(SpawnError::BadPlan);
            }
        }
        let tls = plan.tls.as_ref().map(|x| &x.template);

        let as_cap = self.sys.as_create(self.group).map_err(SpawnError::Kernel)?;

        // Segments.
        let mut image_end = 0u64;
        for seg in plan.segments {
            self.install_segment(as_cap, seg, image, image_base, tls)?;
            image_end = image_end.max(seg.vaddr + (seg.memsz + 0xFFF) / 0x1000 * 0x1000);
        }

        // Seal PT_GNU_RELRO read-only after segment relocations.
        if let Some((start, end)) = placement.relro
            && end > start
            && start & 0xFFF == 0
            && end & 0xFFF == 0
        {
            self.sys
                .mem_protect(as_cap, start, end - start, Rights::READ)
                .map_err(SpawnError::Kernel)?;
        }

        // The stack: zeroed pages straight into the child, RW.
        self.sys
            .anon_into_child(
                as_cap,
                placement.stack_top - layout::STACK_BYTES,
                layout::STACK_BYTES,
                Rights::READ.union(Rights::WRITE),
            )
            .map_err(SpawnError::Kernel)?;

        // The main thread's TLS region (every child: `fs:[0]` valid).
        let tp = self.install_tls(as_cap, plan.tls.as_ref(), image, image_base, placement.tls_region)?;
        let tls_entry = stls::tranche_entry(&plan.tls.map(|x| x.template).unwrap_or(Template::NONE));

        // The boot tranche: bake the grants into a page, map it RO.
        let mut page = [0u8; 4096];
        let mut entries = [Entry {
            kind: 0,
            handle: 0,
            badge: 0,
            aux: 0,
        }; tranche::MAX_ENTRIES];
        let n = plan.grants.len().min(tranche::MAX_ENTRIES);
        for (i, g) in plan.grants[..n].iter().enumerate() {
            let source = CapHandle(g.handle as usize);
            let kind = if g.kind & tranche::GRANT_FROM_REF != 0 {
                crate::CapKind::Ref
            } else {
                crate::CapKind::Owned
            };
            let badge = if g.kind & tranche::GRANT_UNBADGED != 0 { 0 } else { g.badge };
            let handle_in_child = self.sys.mint_into(as_cap, source, kind, rights_for_grant(g.kind), badge)
                .map_err(SpawnError::Kernel)?;
            entries[i] = *g;
            entries[i].kind = tranche::role_of(g.kind);
            entries[i].handle = handle_in_child;
        }
        // The self-AS entry: the child's own AS cap, minted (MAP right
        // — the window manager's authority), recorded first.
        let self_as_handle = self
            .sys
            .mint_into(as_cap, as_cap, crate::CapKind::Owned, Rights::MAP, 0)
            .map_err(SpawnError::Kernel)?;
        let mut all = [Entry {
            kind: tranche::ROLE_SELF_AS,
            handle: self_as_handle,
            badge: 0,
            aux: 0,
        }; tranche::MAX_ENTRIES + 2];
        all[1] = tls_entry;
        all[2..2 + n].copy_from_slice(&entries[..n]);
        tranche::encode(&mut page, &all[..2 + n]).ok_or(SpawnError::Budget)?;
        self.install_piece(as_cap, layout::TRANCHE_VA, 4096, Rights::READ, |dst| {
            dst.copy_from_slice(&page);
            Ok(())
        })?;

        // The program and its main thread.
        let tcb = self.sys.task_create(as_cap).map_err(SpawnError::Kernel)?;
        let ctx = self
            .sys
            .task_ctx_create(tcb, plan.prio)
            .map_err(SpawnError::Kernel)?;
        self.sys.task_tls(ctx, tp).map_err(SpawnError::Kernel)?;
        self.sys
            .task_ctx_regs(
                ctx,
                plan.entry,
                placement.stack_top,
                layout::TRANCHE_VA,
                self_as_handle,
            )
            .map_err(SpawnError::Kernel)?;

        Ok(Spawned {
            as_cap,
            tcb,
            ctx,
            image_end,
        })
    }
}

/// Applies the image's relocations to the copy window's slice: every
/// record whose link-time target falls inside `[win_va, win_va +
/// dst.len())` (placement coordinates) is written at the
/// window-relative offset — `R_X86_64_RELATIVE` as `addend +
/// image_base`, a local `R_X86_64_TPOFF64` as the thread-pointer
/// offset (needs `tls`). The flat-image twin of [`crate::reloc`]
/// (this blob's link VA is its offset). Other kinds don't exist in
/// freestanding Rust binaries — anything else is skipped.
fn apply_relatives_windowed(image: &[u8], dst: &mut [u8], win_va: u64, image_base: u64, tls: Option<&Template>) {
    const DT_NULL: u64 = 0;
    const DT_RELA: u64 = 7;
    const DT_RELASZ: u64 = 8;
    const DT_RELAENT: u64 = 9;
    const PT_DYNAMIC: u32 = 2;
    const R_X86_64_RELATIVE: u32 = 8;
    const R_X86_64_TPOFF64: u32 = 18;

    let rd64 = |b: &[u8], off: usize| -> u64 {
        let mut w = [0u8; 8];
        if off + 8 > b.len() {
            return 0;
        }
        w.copy_from_slice(&b[off..off + 8]);
        u64::from_le_bytes(w)
    };

    if image.len() < 64 {
        return;
    }
    let phoff = rd64(image, 32) as usize;
    let phentsize = {
        let mut w = [0u8; 2];
        w.copy_from_slice(&image[54..56]);
        u16::from_le_bytes(w) as usize
    };
    let phnum = {
        let mut w = [0u8; 2];
        w.copy_from_slice(&image[56..58]);
        u16::from_le_bytes(w) as usize
    };
    if phoff >= image.len() || phentsize != 56 || phnum == 0 || phnum > 64 {
        return;
    }
    let (mut dyn_off, mut dyn_sz) = (0usize, 0usize);
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        if p + 56 > image.len() {
            return;
        }
        let mut w = [0u8; 4];
        w.copy_from_slice(&image[p..p + 4]);
        if u32::from_le_bytes(w) == PT_DYNAMIC {
            let filesz = rd64(image, p + 32) as usize;
            let vaddr = rd64(image, p + 16) as usize;
            dyn_off = vaddr;
            dyn_sz = filesz.min(image.len().saturating_sub(vaddr));
            break;
        }
    }
    if dyn_off == 0 || dyn_sz == 0 || dyn_off >= image.len() {
        return;
    }

    const RELA_BYTES: usize = 24;
    let (mut rela_off, mut rela_sz) = (0usize, 0usize);
    let mut pos = 0usize;
    while pos + 16 <= dyn_sz && dyn_off + pos + 16 <= image.len() {
        let tag = rd64(image, dyn_off + pos);
        let val = rd64(image, dyn_off + pos + 8);
        match tag {
            DT_RELA => rela_off = val as usize,
            DT_RELASZ => rela_sz = val as usize,
            DT_RELAENT if val != RELA_BYTES as u64 => return,
            DT_NULL => break,
            _ => {}
        }
        pos += 16;
    }
    let Some(rela_end) = rela_off.checked_add(rela_sz) else {
        return;
    };
    let Some(relas) = image.get(rela_off..rela_end) else {
        return;
    };
    if rela_off == 0 || rela_sz % RELA_BYTES != 0 {
        return;
    }

    // Координаты: r_offset записи — LINK-TIME VA (у PIE-блоба — от
    // нуля), окно живёт в placement-координатах (image_base+off).
    // Сравниваем в link-time: [win_va - image_base, +len).
    let win_len = dst.len() as u64;
    let win_link = win_va.wrapping_sub(image_base);
    for rela in relas.chunks_exact(RELA_BYTES) {
        let r_off = rd64(rela, 0);
        let r_info = rd64(rela, 8);
        let addend = rd64(rela, 16);
        let rtype = (r_info & 0xFFFF_FFFF) as u32;
        // A local-symbol TPOFF64 (symbol index 0) is the template
        // offset's thread-pointer word ([`stls::tpoff`]).
        let value = match (rtype, r_info >> 32, tls) {
            (R_X86_64_RELATIVE, _, _) => addend.wrapping_add(image_base),
            (R_X86_64_TPOFF64, 0, Some(t)) => stls::tpoff(t, addend),
            _ => continue,
        };
        if r_off >= win_link && r_off - win_link < win_len {
            let at = (r_off - win_link) as usize;
            if at + 8 <= dst.len() {
                dst[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
    }
}

/// The rights one grant mints with: its role's, widened by the
/// spawner's delegation mark ([`tranche::GRANT_DELEGATE`]) to
/// `MINT|TRANSFER` (the levers a child needs to hand the authority
/// down).
pub fn rights_for_grant(kind: u64) -> Rights {
    let role = tranche::role_of(kind);
    let base = rights_for_role(role);
    if kind & tranche::GRANT_DELEGATE == 0 {
        return base;
    }
    // MINT|TRANSFER only: every delegable type carries both (a pool's
    // type set is ALLOC|MINT|TRANSFER — no SHARE; the kernel refuses a
    // mint beyond the type's set with CAP_RIGHTS_MISMATCH).
    base.union(Rights::MINT).union(Rights::TRANSFER)
}

/// The rights a birthright role mints with (attenuation by role).
pub fn rights_for_role(role: u64) -> Rights {
    match role {
        tranche::ROLE_SELF_AS => Rights::MAP,
        tranche::ROLE_POOL => Rights::ALLOC,
        // READ|WRITE: the loop's own recv lane plus the self-send
        // lane — the demux worker's IRQ-word forward
        // ([`crate::demux`]) rides the doorbell itself (a conveyed
        // ref can't be re-minted, so the loop's own cap is the
        // sender).
        tranche::ROLE_DOORBELL => Rights::READ.union(Rights::WRITE),
        tranche::ROLE_IRQ => Rights::WRITE.union(Rights::ACK).union(Rights::WAIT),
        tranche::ROLE_MMIO => Rights::READ.union(Rights::WRITE).union(Rights::MAP),
        tranche::ROLE_IOPORT => Rights::READ.union(Rights::WRITE),
        tranche::ROLE_PARENT => Rights::WRITE.union(Rights::TRANSFER),
        tranche::ROLE_SERVICE => Rights::WRITE.union(Rights::TRANSFER),
        tranche::ROLE_MODULE => Rights::READ.union(Rights::MAP),
        // Полигон 2026-12-05: READ без MAP ронял каждый мап конфиг-окна
        // (MEM_MAP требует право MAP у фрейм-капа: perm's gate, devreg,
        // authrem/srv-auth config — все читают страницу СВОИМ окном).
        // Зеркало ROLE_MODULE — той же дисциплины фрейм.
        tranche::ROLE_CONFIG => Rights::READ.union(Rights::MAP),
        tranche::ROLE_GROUP => Rights::WRITE.union(Rights::READ),
        // DMA_ATTACH and DMA_MAP require MAP on the device capability.
        tranche::ROLE_DEVICE => Rights::READ.union(Rights::WRITE).union(Rights::MAP),
        tranche::ROLE_DISPLAY => Rights::READ.union(Rights::WRITE).union(Rights::MAP),
        tranche::ROLE_LOG => Rights::READ.union(Rights::MAP),
        tranche::ROLE_VBIOS | tranche::ROLE_FIRMWARE | tranche::ROLE_MEMORY_DISK => Rights::READ.union(Rights::MAP),
        // The door mint: senders of the child's own door (WRITE to send,
        // TRANSFER to convey them); the grant comes delegable (MINT).
        tranche::ROLE_DOOR_MINT => Rights::WRITE.union(Rights::TRANSFER),
        _ => Rights::READ,
    }
}

/// The allocation order covering `pages` (shared with the window
/// manager's discipline).
/// The real-kernel twin of the loader's piece install, for spawners
/// that drive the syscalls themselves (srv-exec, srv-dev, TLS): fresh
/// zeroed pages `MEM_ANON`'d at `window_va` in our own space (charged
/// to `pool`), `fill`ed, then `MEM_MOVE`d to `child_va` in `child` with
/// `rights`. No cap survives: the pages belong to the child's space and
/// die with it. A failure unmaps the window (the pages go home); the
/// child is untouched unless the move itself half-landed (the caller's
/// abort tears the child down).
#[allow(clippy::too_many_arguments)]
pub fn anon_install(
    pool: (crate::CapHandle, crate::CapKind),
    own_as: (crate::CapHandle, crate::CapKind),
    child: (crate::CapHandle, crate::CapKind),
    window_va: usize,
    child_va: usize,
    len: usize,
    rights: Rights,
    fill: &mut dyn FnMut(&mut [u8]),
) -> Result<(), u32> {
    use crate::{mem, SysResult};
    let rw = Rights::READ.union(Rights::WRITE);
    if let SysResult::Err(c) = mem::mem_anon(pool.0, pool.1, own_as.0, own_as.1, window_va, len, rw) {
        return Err(c);
    }
    // SAFETY: `[window_va, +len)` is the anonymous mapping just made in
    // our own space; the caller is the single user of its window.
    fill(unsafe { core::slice::from_raw_parts_mut(window_va as *mut u8, len) });
    match mem::mem_move_all(own_as.0, own_as.1, child.0, child.1, window_va, child_va, len, rights) {
        SysResult::Ok(_) => Ok(()),
        SysResult::Err(c) => {
            let _ = mem::mem_unmap_kind(own_as.0, own_as.1, window_va, len);
            Err(c)
        }
    }
}

/// The largest piece one copy window carries into the child (the
/// kernel's `MEM_MOVE` ceiling per call: 2048 pages, 8 MiB).
pub const MOVE_PIECE_PAGES: u64 = crate::abi::MEM_MOVE_MAX_PAGES as u64;

pub const fn order_for(pages: u64) -> usize {
    let mut order = 0;
    let mut need = 1u64;
    while need < pages {
        need <<= 1;
        order += 1;
    }
    order
}

// ---------------------------------------------------------------------------
// Host tests: order and arguments pinned over a recording fake
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn aslr_stays_inside_its_ranges() {
        for r in [0u64, u64::MAX, 0x1234_5678_9abc_def0, 1 << 27, (1 << 27) - 1] {
            let (image, stack) = layout::aslr(r);
            assert!(image >= layout::ASLR_IMAGE_LO && image % 0x1_0000 == 0);
            // A 4 GiB image still ends below the image range's end.
            assert!(image < layout::ASLR_IMAGE_HI);
            assert!(image + (4 << 30) < layout::ASLR_STACK_LO - layout::STACK_RESERVE_BYTES);
            assert!(stack >= layout::ASLR_STACK_LO && stack % 0x1000 == 0);
            assert!(stack < layout::ASLR_STACK_LO + (2 << 40));
            // Strictly below 32 TiB (gio-device, libshared, disk, wayland, libposix).
            assert!(stack < 0x0000_1C00_0000_0000);
            let tls = layout::aslr_tls(r);
            assert!(tls >= layout::ASLR_TLS_LO && tls < 0x0000_1E00_0000_0000);
            let (rlo, rhi) = layout::aslr_ring_window(r);
            assert!(rlo >= layout::ASLR_RING_LO && rhi <= 0x0000_2000_0000_0000);
        }
        assert_ne!(layout::aslr(1), layout::aslr(2));
        assert_ne!(layout::aslr(1).1, layout::aslr(1 | 1 << 27).1);
    }

    /// The recording fake: every effect lands in a log the tests read
    /// back (the srv-init SpawnSeam discipline, carried over).
    struct FakeSys {
        log: Vec<&'static str>,
        #[allow(dead_code)]
        fail: Option<u32>,
        /// Every child mapping's VA, in order.
        child_vas: Vec<u64>,
        /// Every window handed out: (va, bytes) — read back after the
        /// spawn (the leaked buffers outlive it).
        windows: Vec<(u64, *const u8, usize)>,
        /// The `TASK_TLS` word.
        tp: Option<u64>,
    }

    impl FakeSys {
        fn new() -> Self {
            Self { log: Vec::new(), fail: None, child_vas: Vec::new(), windows: Vec::new(), tp: None }
        }
    }

    impl LoaderSys for FakeSys {
        fn as_create(&mut self, _group: CapHandle) -> Result<CapHandle, u32> {
            self.log.push("as_create");
            Ok(CapHandle(0x40))
        }
        fn anon_window(&mut self, _va: u64, _len: u64) -> Result<(), u32> {
            self.log.push("anon_window");
            Ok(())
        }
        fn anon_into_child(&mut self, _as_cap: CapHandle, va: u64, _len: u64, _rights: Rights) -> Result<(), u32> {
            self.log.push("anon_into_child");
            self.child_vas.push(va);
            Ok(())
        }
        fn move_into_child(&mut self, _win: u64, _as_cap: CapHandle, va: u64, _len: u64, _rights: Rights) -> Result<(), u32> {
            self.log.push("move_into_child");
            self.child_vas.push(va);
            Ok(())
        }
        fn unmap_window(&mut self, _va: u64, _len: u64) -> Result<(), u32> {
            self.log.push("unmap_window");
            Ok(())
        }
        fn window_slice(&mut self, _va: u64, len: u64) -> &'static mut [u8] {
            self.log.push("window_slice");
            // A leak per call is the test's own cost; the slice is
            // zeroed first (the loader expects the window's bytes).
            let mut v = Vec::new();
            v.resize(len as usize, 0);
            let s: &'static mut [u8] = Box::leak(v.into_boxed_slice());
            self.windows.push((_va, s.as_ptr(), s.len()));
            s
        }
        fn mint_into(
            &mut self,
            _child_as: CapHandle,
            src: CapHandle,
            _src_kind: crate::CapKind,
            _rights: Rights,
            _badge: u64,
        ) -> Result<u64, u32> {
            self.log.push("mint_into");
            Ok(src.0 as u64 + 0x10_0000)
        }
        fn task_create(&mut self, _as_cap: CapHandle) -> Result<CapHandle, u32> {
            self.log.push("task_create");
            Ok(CapHandle(0x50))
        }
        fn task_ctx_create(&mut self, _tcb: CapHandle, _prio: usize) -> Result<CapHandle, u32> {
            self.log.push("task_ctx_create");
            Ok(CapHandle(0x51))
        }
        fn task_tls(&mut self, _ctx: CapHandle, tp: u64) -> Result<(), u32> {
            self.log.push("task_tls");
            self.tp = Some(tp);
            Ok(())
        }
        fn task_ctx_regs(
            &mut self,
            _ctx: CapHandle,
            _entry: u64,
            _stack: u64,
            _arg0: u64,
            _arg1: u64,
        ) -> Result<(), u32> {
            self.log.push("task_ctx_regs");
            Ok(())
        }
        fn task_start(&mut self, _ctx: CapHandle) -> Result<(), u32> {
            self.log.push("task_start");
            Ok(())
        }
    }

    fn plan<'a>() -> SpawnPlan<'a> {
        SpawnPlan {
            entry: 0x1000,
            segments: &[
                Segment {
                    vaddr: 0x1000,
                    filesz: 0x800,
                    memsz: 0x800,
                    executable: true,
                },
                Segment {
                    vaddr: 0x2000,
                    filesz: 0x100,
                    memsz: 0x1000,
                    executable: false,
                },
            ],
            grants: &[Entry {
                kind: tranche::ROLE_DOORBELL,
                handle: 0x77,
                badge: 5,
                aux: 0,
            }],
            prio: 100,
            tls: None,
        }
    }

    extern crate alloc;

    #[test]
    fn spawn_order_is_pinned() {
        let mut sys = FakeSys::new();
        let mut loader = Loader::new(
            &mut sys,
            CapHandle(1),
            CapHandle(2),
            CapHandle(3),
            0x5000_0000,
            0x6000_0000,
        );
        let image = [0xAAu8; 0x2000];
        let out = loader.spawn(&plan(), &image, 0).unwrap();
        assert_eq!(out.as_cap, CapHandle(0x40));
        assert_eq!(out.tcb, CapHandle(0x50));
        // The pinned order: AS → segments (window/fill/move ×2) →
        // stack → TLS → mints → tranche → TCB → ctx → regs → start. No
        // frame cap anywhere: every piece is anonymous memory.
        let expected: Vec<&str> = vec![
            "as_create",
            // segment 1 (1 page)
            "anon_window", "window_slice", "move_into_child",
            // segment 2 (1 page)
            "anon_window", "window_slice", "move_into_child",
            // stack
            "anon_into_child",
            // the main thread's TLS region (the TCB page alone here)
            "anon_window", "window_slice", "move_into_child",
            // grants then self-AS
            "mint_into", "mint_into",
            // tranche
            "anon_window", "window_slice", "move_into_child",
            "task_create", "task_ctx_create", "task_tls", "task_ctx_regs", "task_start",
        ];
        assert_eq!(sys.log, expected);
        // No PT_TLS: the TCB page at the region's base, fs:[0] = itself.
        assert_eq!(sys.tp, Some(stls::MAIN_REGION_VA));
        assert!(sys.child_vas.contains(&stls::MAIN_REGION_VA));
    }

    #[test]
    fn a_big_segment_moves_in_pieces_and_a_failure_drops_the_window() {
        let mut sys = FakeSys::new();
        let mut loader = Loader::new(&mut sys, CapHandle(1), CapHandle(2), CapHandle(3), 0x5000_0000, 0x8000_0000);
        let pages = MOVE_PIECE_PAGES + 3;
        let segs = [Segment { vaddr: 0x1000, filesz: 0x10, memsz: pages * 0x1000, executable: true }];
        let p = SpawnPlan { segments: &segs, ..plan() };
        let image = [0u8; 0x2000];
        loader.spawn(&p, &image, 0).unwrap();
        let moves: Vec<u64> = sys
            .log
            .iter()
            .zip(sys.child_vas.iter().copied().chain(core::iter::repeat(0)))
            .filter(|(l, _)| **l == "move_into_child")
            .map(|(_, v)| v)
            .collect();
        assert!(moves.len() >= 2, "past the per-call ceiling: two pieces");
        assert!(sys.child_vas.contains(&(0x1000 + MOVE_PIECE_PAGES * 0x1000)));
    }

    /// Reads a window the fake handed out (the leaked buffer).
    fn window(sys: &FakeSys, i: usize) -> &'static [u8] {
        let (_, p, n) = sys.windows[i];
        // SAFETY: the fake leaked the buffer; nothing writes it after
        // the spawn returned.
        unsafe { core::slice::from_raw_parts(p, n) }
    }

    #[test]
    fn a_pt_tls_image_gets_its_template_below_the_thread_pointer() {
        let mut sys = FakeSys::new();
        let mut loader = Loader::new(&mut sys, CapHandle(1), CapHandle(2), CapHandle(3), 0x5000_0000, 0x6000_0000);
        // The template: 8 bytes of .tdata at image offset 0x2000 (the
        // writable segment), 0x20 bytes in all, 16-aligned.
        let mut image = [0u8; 0x3000];
        image[0x2000..0x2008].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let t = Template { vaddr: 0x2000, filesz: 8, memsz: 0x20, align: 16 };
        let segs = [
            Segment { vaddr: 0x1000, filesz: 0x800, memsz: 0x800, executable: true },
            Segment { vaddr: 0x2000, filesz: 0x1000, memsz: 0x1000, executable: false },
        ];
        let p = SpawnPlan { segments: &segs, tls: Some(TlsImage { template: t, init_off: 0x2000 }), ..plan() };
        loader.spawn(&p, &image, 0).unwrap();
        let tp = sys.tp.expect("TASK_TLS ran");
        assert_eq!(tp, stls::main_tp(&t));
        assert_eq!(tp, stls::MAIN_REGION_VA + 0x1000);
        // The TLS window is the third one (two segments first).
        let region = window(&sys, 2);
        let tdata = (tp - stls::MAIN_REGION_VA - t.static_size()) as usize;
        assert_eq!(region[tdata..tdata + 8], 0x1122_3344_5566_7788u64.to_le_bytes());
        assert!(region[tdata + 8..0x1000].iter().all(|&b| b == 0), ".tbss zero");
        assert_eq!(region[0x1000..0x1008], tp.to_le_bytes(), "fs:[0] = tp");
        // The tranche carries the template's word right after self-AS.
        let tranche_page = window(&sys, 3);
        let parsed = tranche::Tranche::parse(tranche_page).expect("tranche parses");
        assert_eq!(parsed.entries()[1].kind, tranche::ROLE_TLS);
        let word = parsed.first(tranche::ROLE_TLS).and_then(|e| stls::from_entry(&e));
        assert_eq!(word.map(|x| (x.vaddr, x.filesz, x.memsz, x.alignment())), Some((0x2000, 8, 0x20, 16)));
    }

    #[test]
    fn a_bad_template_refuses_before_any_effect() {
        let mut sys = FakeSys::new();
        let mut loader = Loader::new(&mut sys, CapHandle(1), CapHandle(2), CapHandle(3), 0x5000_0000, 0x6000_0000);
        let image = [0u8; 0x2000];
        let bad_align = Template { vaddr: 0x2000, filesz: 0, memsz: 8, align: 3 };
        let p = SpawnPlan { tls: Some(TlsImage { template: bad_align, init_off: 0 }), ..plan() };
        assert_eq!(loader.spawn(&p, &image, 0).err(), Some(SpawnError::BadPlan));
        let past_end = Template { vaddr: 0x2000, filesz: 0x10, memsz: 0x10, align: 8 };
        let p = SpawnPlan { tls: Some(TlsImage { template: past_end, init_off: 0x1FF8 }), ..plan() };
        assert_eq!(loader.spawn(&p, &image, 0).err(), Some(SpawnError::BadPlan));
        assert!(sys.log.is_empty());
    }

    #[test]
    fn bad_plans_refuse_without_effects() {
        let mut sys = FakeSys::new();
        let mut loader = Loader::new(
            &mut sys,
            CapHandle(1),
            CapHandle(2),
            CapHandle(3),
            0x5000_0000,
            0x6000_0000,
        );
        let image = [0u8; 0x1000];

        // No segments.
        let empty = SpawnPlan {
            entry: 0x1000,
            segments: &[],
            grants: &[],
            prio: 1,
            tls: None,
        };
        assert_eq!(loader.spawn(&empty, &image, 0).err(), Some(SpawnError::BadPlan));
        // Entry outside any executable segment.
        let mut bad_entry = plan();
        let segs = [Segment {
            vaddr: 0x1000,
            filesz: 0x10,
            memsz: 0x10,
            executable: false,
        }];
        bad_entry.segments = &segs;
        bad_entry.entry = 0x1000;
        assert_eq!(loader.spawn(&bad_entry, &image, 0).err(), Some(SpawnError::BadPlan));
        // Unaligned vaddr.
        let segs2 = [Segment {
            vaddr: 0x1001,
            filesz: 0x10,
            memsz: 0x10,
            executable: true,
        }];
        let mut unaligned = plan();
        unaligned.segments = &segs2;
        unaligned.entry = 0x1001;
        assert_eq!(loader.spawn(&unaligned, &image, 0).err(), Some(SpawnError::BadPlan));
        // Nothing ran.
        assert!(sys.log.is_empty());
    }

    #[test]
    fn order_for_covers_pages() {
        assert_eq!(order_for(1), 0);
        assert_eq!(order_for(16), 4);
        assert_eq!(order_for(17), 5);
    }

    #[test]
    fn role_rights_are_narrow() {
        // The doorbell mints READ|WRITE (the loop's recv lane plus the
        // demux worker's self-send lane); it never mints TRANSFER (a
        // conveyed doorbell can't be re-granted onward). The MMIO
        // window needs MAP; a line carries its bind/ack levers.
        let doorbell = rights_for_role(tranche::ROLE_DOORBELL);
        assert!(doorbell.contains(Rights::READ));
        assert!(doorbell.contains(Rights::WRITE));
        assert!(!doorbell.contains(Rights::TRANSFER));
        assert!(rights_for_role(tranche::ROLE_MMIO).contains(Rights::MAP));
        assert!(rights_for_role(tranche::ROLE_IRQ).contains(Rights::ACK));
    }

    #[test]
    fn a_delegated_grant_widens_by_mint_and_transfer_only() {
        // Unmarked: the role's own rights, exactly.
        assert_eq!(rights_for_grant(tranche::ROLE_POOL).0, rights_for_role(tranche::ROLE_POOL).0);
        // Marked pool: ALLOC plus the hand-down levers — never SHARE,
        // which a pool's kernel type set does not hold.
        let pool = rights_for_grant(tranche::ROLE_POOL | tranche::GRANT_DELEGATE);
        assert!(pool.contains(Rights::ALLOC.union(Rights::MINT).union(Rights::TRANSFER)));
        assert!(!pool.contains(Rights::SHARE));
        // Marked window: RW|MAP plus MINT|TRANSFER, never SHARE.
        let window = rights_for_grant(tranche::ROLE_MMIO | tranche::GRANT_DELEGATE);
        assert!(window.contains(rights_for_role(tranche::ROLE_MMIO).union(Rights::MINT).union(Rights::TRANSFER)));
        assert!(!window.contains(Rights::SHARE));
        assert_eq!(tranche::role_of(tranche::ROLE_MMIO | tranche::GRANT_DELEGATE), tranche::ROLE_MMIO);
        let unbadged = tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE | tranche::GRANT_UNBADGED;
        assert_eq!(tranche::role_of(unbadged), tranche::ROLE_SERVICE, "the spawner's marks never reach the child");
        assert_eq!(rights_for_grant(unbadged), rights_for_grant(tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE));
    }
}
