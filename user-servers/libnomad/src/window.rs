//! The frame-window manager: every mapping a server makes, in one place.
//!
//! The old kernel's `SYS_MAP`/`SYS_UNMAP` were keyed by physical frame
//! and the pool handed out frame caps one at a time; nomad maps whole
//! `FrameRangeKObj` ranges (`MEM_MAP`) and unmaps by virtual span
//! (`MEM_UNMAP`). The servers' transport seams need exactly three
//! operations — map a conveyed frame into a scratch window, unmap it,
//! draw a fresh frame from the pool — so this manager owns:
//!
//! * a **bump frontier** for scratch windows (transient mappings of
//!   client-conveyed frames: GIO buffers, name/stat frames), with
//!   immediate reuse through a free list — the old disk server's
//!   window discipline, generalized;
//! * a **stable span registry** for permanent mappings (the boot
//!   module windows, MMIO register files, DMA rings) that are never
//!   bumped;
//! * the **pool draw** (`MEM_ALLOC` + map) the fs server's
//!   READ_WINDOW materialization needs.
//!
//! All kernel effects sit behind the [`WindowSys`] seam so the whole
//! manager is host-testable (the fake records maps/unmaps as events).

use crate::abi::CapKind;
use crate::cap::{CapHandle, Rights};
use crate::mem;
use crate::SysResult;

/// One managed mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The window's virtual base.
    pub va: u64,
    /// The byte length (the frame range's whole coverage).
    pub len: u64,
    /// The frame range's cap handle (the mapping's authority).
    pub frame: CapHandle,
    /// Whether the mapping is pinned (it survives the frame owner's
    /// revoke) or scratch.
    pub pinned: bool,
}

/// Why a window operation refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowError {
    /// The kernel refused; the code rides along.
    Kernel(u32),
    /// The scratch frontier is exhausted (too many live windows).
    Exhausted,
    /// The address is not a managed window.
    NotFound,
}

/// The kernel-effect seam (the house rule: two implementations, the
/// core logic knows neither).
pub trait WindowSys {
    /// `MEM_MAP(frame, as, va, rights)` — map a whole range.
    fn map(&mut self, frame: CapHandle, va: u64, rights: Rights) -> Result<(), u32>;
    /// `MEM_MAP_RANGE(frame, as, va, rights, 0, pages)` — map only the
    /// first `pages` pages of the frame's range (a client's frame may be
    /// larger than the transfer it asked for). The default maps the
    /// whole range (host fakes).
    fn map_range(&mut self, frame: CapHandle, va: u64, rights: Rights, pages: u64) -> Result<(), u32> {
        let _ = pages;
        self.map(frame, va, rights)
    }
    /// [`map_range`](Self::map_range) with the kernel's `MAP_PIN`: the
    /// mapping outlives the frame owner's revoke, so a client that takes
    /// its frame back never faults the server reading it.
    fn map_range_pinned(&mut self, frame: CapHandle, va: u64, rights: Rights, pages: u64) -> Result<(), u32> {
        self.map_range(frame, va, rights, pages)
    }
    /// `MEM_UNMAP(as, va, len)`.
    fn unmap(&mut self, va: u64, len: u64) -> Result<(), u32>;
    /// `MEM_ALLOC(pool, order)` — draw `2^order` contiguous frames.
    fn alloc(&mut self, order: usize) -> Result<CapHandle, u32>;
    /// The own AS cap (a ref) the manager's growable tables map into.
    fn as_cap(&self) -> CapHandle {
        CapHandle(0)
    }
}

/// The real adapter: nomad syscalls against this process's own AS cap.
///
/// The AS cap is the **conveyed** one (the boot tranche's
/// `ROLE_SELF_AS`): the loader minted it with `CAP_MINT_INTO`, and a
/// mint lands a *reference* — ownership never crosses processes — so
/// every kernel resolve below runs against the **ref** table
/// (`CAP_KIND_REF`). A process that holds its own AS cap as an owned
/// handle (init, module 0) must drive `MEM_MAP` itself.
pub struct RealWindowSys {
    /// The process's own address-space cap (a tranche-conveyed ref).
    pub as_cap: CapHandle,
}

impl WindowSys for RealWindowSys {
    fn as_cap(&self) -> CapHandle {
        self.as_cap
    }

    fn map(&mut self, frame: CapHandle, va: u64, rights: Rights) -> Result<(), u32> {
        match mem::mem_map(frame, CapKind::Ref, self.as_cap, CapKind::Ref, va as usize, rights) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c),
        }
    }

    fn map_range(&mut self, frame: CapHandle, va: u64, rights: Rights, pages: u64) -> Result<(), u32> {
        match mem::mem_map_range(
            frame,
            CapKind::Ref,
            self.as_cap,
            CapKind::Ref,
            va as usize,
            rights,
            0,
            pages as usize,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c),
        }
    }

    fn map_range_pinned(&mut self, frame: CapHandle, va: u64, rights: Rights, pages: u64) -> Result<(), u32> {
        match mem::mem_map_range_pinned(
            frame,
            CapKind::Ref,
            self.as_cap,
            CapKind::Ref,
            va as usize,
            rights,
            0,
            pages as usize,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c),
        }
    }

    fn unmap(&mut self, va: u64, len: u64) -> Result<(), u32> {
        // The kind-taking variant: the AS cap is a ref here (see the
        // struct's docs — the kernel's no-fallback rule).
        match mem::mem_unmap_kind(self.as_cap, CapKind::Ref, va as usize, len as usize) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c),
        }
    }

    fn alloc(&mut self, order: usize) -> Result<CapHandle, u32> {
        match mem::mem_alloc(self_pool(), order) {
            SysResult::Ok(h) => Ok(CapHandle(h)),
            SysResult::Err(c) => Err(c),
        }
    }
}

// The real adapter's pool: set once at composition (the birthright
// scan finds the pool cap; composition roots install it here).
use core::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
static POOL: AtomicUsize = AtomicUsize::new(0);

/// Installs the process's pool cap (composition root, once).
pub fn set_pool(pool: CapHandle) {
    POOL.store(pool.0, AtomicOrdering::Release);
}

/// Reads the installed pool cap.
pub fn pool() -> CapHandle {
    CapHandle(POOL.load(AtomicOrdering::Acquire))
}

fn self_pool() -> CapHandle {
    pool()
}

/// The span of the kernel's large leaf (x86: 2 MiB); windows this big
/// or bigger start on it.
const LARGE_SPAN: u64 = 2 << 20;

/// The window manager itself: a bump frontier plus a free list, over
/// the [`WindowSys`] seam.
///
/// The frontier starts at `base` (the composition root's choice — the
/// loader reserves the low half of the placement arena for images and
/// hands the server the rest) and grows toward `ceiling`. An unmapped
/// window's span returns to the free list.
pub struct WindowManager<S: WindowSys> {
    sys: S,
    frontier: u64,
    ceiling: u64,
    free: crate::grow::GrowTable<(u64, u64)>,
    free_len: usize,
    mappings: crate::grow::GrowTable<Option<Mapping>>,
}

// No MAX_WINDOWS (2026-12-08; it was 16, so a server held at most 16
// session rings): the tables grow a page at a time from the pool
// (`crate::grow`), no allocator on this path.

impl<S: WindowSys> WindowManager<S> {
    /// A manager over `[base, ceiling)` with an empty free list.
    pub fn new(sys: S, base: u64, ceiling: u64) -> Self {
        let as_cap = sys.as_cap();
        Self {
            sys,
            frontier: base,
            ceiling,
            free: crate::grow::GrowTable::new(as_cap, (0, 0)),
            free_len: 0,
            mappings: crate::grow::GrowTable::new(as_cap, None),
        }
    }

    /// A span of `len` bytes. One of 2 MiB or more starts on a 2 MiB
    /// boundary, so the kernel can map an aligned frame with 2 MiB leaves
    /// (a framebuffer, a big buffer: one entry per 2 MiB instead of a
    /// page table); the pieces cut off by the alignment go to the free
    /// list for small windows.
    fn place(&mut self, len: u64) -> Result<u64, WindowError> {
        let align = if len >= LARGE_SPAN { LARGE_SPAN } else { 4096 };
        let up = |va: u64| (va + align - 1) & !(align - 1);
        // Best fit from the free list (exact match preferred; the list
        // is short, linear scan is the honest cost).
        let mut best: Option<usize> = None;
        let free = self.free.slots_mut();
        for (i, &(fva, flen)) in free[..self.free_len].iter().enumerate() {
            if up(fva).checked_add(len).is_some_and(|end| end <= fva + flen) && best.map(|b| free[b].1 > flen).unwrap_or(true) {
                best = Some(i);
            }
        }
        if let Some(i) = best {
            let (fva, flen) = free[i];
            let va = up(fva);
            let tail = (va + len, fva + flen - (va + len));
            if va > fva {
                free[i].1 = va - fva;
            } else {
                free[i] = free[self.free_len - 1];
                self.free_len -= 1;
            }
            if tail.1 > 0 {
                self.release(tail.0, tail.1);
            }
            return Ok(va);
        }
        let va = up(self.frontier);
        if va.checked_add(len).is_none_or(|end| end > self.ceiling) {
            return Err(WindowError::Exhausted);
        }
        if va > self.frontier {
            self.release(self.frontier, va - self.frontier);
        }
        self.frontier = va + len;
        Ok(va)
    }

    fn release(&mut self, va: u64, len: u64) {
        if self.free_len < self.free.capacity() || self.free.grow() {
            self.free.slots_mut()[self.free_len] = (va, len);
            self.free_len += 1;
        }
        // A full free list simply forgets the span (the frontier
        // keeps growing; the ceiling is the budget).
    }

    fn record(&mut self, m: Mapping) -> Result<(), WindowError> {
        loop {
            if let Some(slot) = self.mappings.slots_mut().iter_mut().find(|s| s.is_none()) {
                *slot = Some(m);
                return Ok(());
            }
            // Every row taken: a page more from the pool, or the
            // budget is spent.
            if !self.mappings.grow() {
                return Err(WindowError::Exhausted);
            }
        }
    }

    /// Maps a conveyed frame as a scratch window (read-write unless
    /// `rights` narrows): the transient mappings the dispatchers'
    /// frame plumbing needs. Returns the window.
    pub fn map_scratch(
        &mut self,
        frame: CapHandle,
        pages: u64,
        rights: Rights,
    ) -> Result<Mapping, WindowError> {
        self.map_window(frame, pages, rights, false)
    }

    /// Maps the first `pages` pages of a frame for as long as the server
    /// wants them (a client's session ring): the mapping survives the
    /// frame owner's revoke. Unmapped only by address.
    pub fn map_pinned(
        &mut self,
        frame: CapHandle,
        pages: u64,
        rights: Rights,
    ) -> Result<Mapping, WindowError> {
        self.map_window(frame, pages, rights, true)
    }

    /// Place, map, record; a refusal at any step gives the span back.
    fn map_window(
        &mut self,
        frame: CapHandle,
        pages: u64,
        rights: Rights,
        pinned: bool,
    ) -> Result<Mapping, WindowError> {
        let len = pages.checked_mul(4096).ok_or(WindowError::Exhausted)?;
        let va = self.place(len)?;
        // Exactly `pages`: the reservation is `len` bytes, and a frame
        // larger than the ask (a GIO client's 64 KiB frame under a 4 KiB
        // READ) mapped whole ran past it into the neighbors (2026-12-09).
        // A frame smaller than the ask is the kernel's refusal.
        let mapped = if pinned {
            self.sys.map_range_pinned(frame, va, rights, pages)
        } else {
            self.sys.map_range(frame, va, rights, pages)
        };
        if let Err(c) = mapped {
            self.release(va, len);
            return Err(WindowError::Kernel(c));
        }
        let m = Mapping { va, len, frame, pinned };
        if let Err(e) = self.record(m) {
            if self.sys.unmap(va, len).is_ok() {
                self.release(va, len);
            }
            return Err(e);
        }
        Ok(m)
    }

    /// Unmaps the window at `va` (either kind); its span returns to the
    /// free list.
    pub fn unmap(&mut self, va: u64) -> Result<Mapping, WindowError> {
        let idx = self
            .mappings
            .slots()
            .iter()
            .position(|m| m.map(|m| m.va == va).unwrap_or(false))
            .ok_or(WindowError::NotFound)?;
        let m = self.mappings.slots_mut()[idx].take().expect("position checked");
        self.sys.unmap(m.va, m.len).map_err(WindowError::Kernel)?;
        self.release(m.va, m.len);
        Ok(m)
    }

    /// Looks a window up by address (the share-ledger queries).
    pub fn find(&self, va: u64) -> Option<Mapping> {
        self.mappings
            .slots()
            .iter()
            .find_map(|m| m.filter(|m| m.va <= va && va < m.va + m.len))
    }

    /// Draws a fresh frame from the pool and maps it read-write (the
    /// READ_WINDOW materialization path). The caller holds the frame
    /// cap (the mint source for the read-only sub-window grants).
    pub fn draw_frame(&mut self, pages: u64) -> Result<(Mapping, CapHandle), WindowError> {
        let order = order_for(pages);
        let frame = self.sys.alloc(order).map_err(WindowError::Kernel)?;
        let m = self.map_scratch(frame, 1 << order, Rights::READ.union(Rights::WRITE))?;
        Ok((m, frame))
    }

    /// The frontier's current position (diagnostics).
    pub fn frontier(&self) -> u64 {
        self.frontier
    }
}

/// The allocation order covering `pages` (whole frames, order ceil).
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
// Host tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The fake: records effects; `refuse` makes every map fail.
    struct FakeSys {
        refuse: bool,
        maps: Vec<(u64, u64, u32)>,
        unmaps: Vec<(u64, u64)>,
        allocs: usize,
    }

    impl FakeSys {
        fn new() -> Self {
            Self {
                refuse: false,
                maps: Vec::new(),
                unmaps: Vec::new(),
                allocs: 0,
            }
        }
    }

    impl WindowSys for FakeSys {
        fn map(&mut self, frame: CapHandle, va: u64, rights: Rights) -> Result<(), u32> {
            if self.refuse {
                return Err(7);
            }
            self.maps.push((frame.0 as u64, va, rights.0 as u32));
            Ok(())
        }
        fn unmap(&mut self, va: u64, len: u64) -> Result<(), u32> {
            self.unmaps.push((va, len));
            Ok(())
        }
        fn alloc(&mut self, _order: usize) -> Result<CapHandle, u32> {
            self.allocs += 1;
            Ok(CapHandle(0x3000 + self.allocs))
        }
    }

    fn manager() -> WindowManager<FakeSys> {
        WindowManager::new(FakeSys::new(), 0x1000_0000, 0x1100_0000)
    }

    #[test]
    fn scratch_windows_reuse_their_spans() {
        let mut w = manager();
        let a = w.map_scratch(CapHandle(1), 2, Rights::READ.union(Rights::WRITE)).unwrap();
        let b = w.map_scratch(CapHandle(2), 1, Rights::READ).unwrap();
        assert_eq!(a.va, 0x1000_0000);
        assert_eq!(b.va, 0x1000_2000);
        // Unmap the first: its span is the best fit for the next
        // same-size window.
        let m = w.unmap(a.va).unwrap();
        assert_eq!(m.len, 8192);
        let c = w.map_scratch(CapHandle(3), 2, Rights::READ).unwrap();
        assert_eq!(c.va, a.va);
        // The free list preferred reuse over frontier growth.
        assert_eq!(w.frontier(), 0x1000_3000);
    }

    #[test]
    fn pinned_spans_return_at_unmap() {
        // A ring window per connection: a server outlives any number of
        // connections, so their address space must come back.
        let mut w = manager();
        let first = w.map_pinned(CapHandle(9), 2, Rights::READ).unwrap();
        assert!(first.pinned);
        w.unmap(first.va).unwrap();
        for _ in 0..1000 {
            let p = w.map_pinned(CapHandle(9), 2, Rights::READ).unwrap();
            assert_eq!(p.va, first.va);
            w.unmap(p.va).unwrap();
        }
        assert_eq!(w.find(first.va), None);
    }

    #[test]
    fn a_refused_map_gives_its_span_back() {
        let mut w = manager();
        w.sys.refuse = true;
        for _ in 0..1000 {
            assert_eq!(w.map_pinned(CapHandle(9), 2, Rights::READ), Err(WindowError::Kernel(7)));
            assert_eq!(w.map_scratch(CapHandle(9), 2, Rights::READ), Err(WindowError::Kernel(7)));
        }
        assert_eq!(w.map_scratch(CapHandle(9), u64::MAX, Rights::READ), Err(WindowError::Exhausted));
        w.sys.refuse = false;
        assert_eq!(w.map_pinned(CapHandle(9), 2, Rights::READ).unwrap().va, 0x1000_0000);
    }

    #[test]
    fn find_covers_the_span() {
        let mut w = manager();
        let m = w.map_pinned(CapHandle(7), 4, Rights::READ).unwrap();
        assert_eq!(w.find(m.va).map(|x| x.frame), Some(CapHandle(7)));
        assert_eq!(w.find(m.va + 4096 * 3 + 123).map(|x| x.frame), Some(CapHandle(7)));
        assert_eq!(w.find(m.va + 4096 * 4), None);
        assert_eq!(w.find(m.va - 1), None);
    }

    #[test]
    fn draw_frame_allocates_and_maps() {
        let mut w = manager();
        let (m, frame) = w.draw_frame(1).unwrap();
        assert_eq!(frame, CapHandle(0x3001));
        assert_eq!(m.frame, frame);
        assert_eq!(w.sys.allocs, 1);
        // Two pages round up to order 1.
        let (_, f2) = w.draw_frame(2).unwrap();
        assert_eq!(f2, CapHandle(0x3002));
    }

    #[test]
    fn order_for_rounds_up() {
        assert_eq!(order_for(1), 0);
        assert_eq!(order_for(2), 1);
        assert_eq!(order_for(3), 2);
        assert_eq!(order_for(5), 3);
    }

    /// Windows of 2 MiB or more start on 2 MiB (the kernel maps them
    /// with large leaves); the skipped piece serves small windows.
    #[test]
    fn big_windows_are_2m_aligned() {
        let mut w = WindowManager::new(FakeSys::new(), 0x1000_0000, 0x2000_0000);
        let a = w.map_scratch(CapHandle(1), 1, Rights::READ).unwrap();
        let big = w.map_scratch(CapHandle(2), 1024, Rights::READ).unwrap();
        assert_eq!(big.va, 0x1020_0000);
        assert_eq!(w.frontier(), 0x1060_0000);
        let small = w.map_scratch(CapHandle(3), 2, Rights::READ).unwrap();
        assert_eq!(small.va, a.va + 4096, "the gap before the big window is reused");
        // A freed big window splits around an aligned start too.
        w.unmap(big.va).unwrap();
        let s = w.map_scratch(CapHandle(4), 1, Rights::READ).unwrap();
        assert_eq!(s.va, 0x1000_3000, "best fit: the rest of the gap");
        let again = w.map_scratch(CapHandle(5), 512, Rights::READ).unwrap();
        assert_eq!(again.va % LARGE_SPAN, 0);
        assert_eq!(again.va, 0x1020_0000);
        let next = w.map_scratch(CapHandle(6), 512, Rights::READ).unwrap();
        assert_eq!(next.va, 0x1040_0000, "the tail went back to the list");
    }

    #[test]
    fn exhaustion_is_honest() {
        let mut w = WindowManager::new(FakeSys::new(), 0x1000, 0x3000);
        // Budget 0x2000 (two pages): two 1-page windows fit, the
        // third refuses.
        assert!(w.map_scratch(CapHandle(1), 1, Rights::READ).is_ok());
        assert!(w.map_scratch(CapHandle(2), 1, Rights::READ).is_ok());
        assert_eq!(
            w.map_scratch(CapHandle(3), 1, Rights::READ).err(),
            Some(WindowError::Exhausted)
        );
        // Unknown address: NotFound.
        assert_eq!(w.unmap(0xDEAD_0000).err(), Some(WindowError::NotFound));
    }
}
