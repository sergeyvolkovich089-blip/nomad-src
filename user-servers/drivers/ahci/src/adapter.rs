//! The two seams `ahci-driver` injects, Mimoza's answers.
//!
//! [`SlabSys`] is the kernel funnel shaped for the slab (the real
//! wrapper rides the kit's birthright caps; the host tests ride the
//! fake). [`DmaSlab`] is the `dma_api::DmaOp` answer — the pool's
//! frames drawn once, recycled as page-sized slots across the CPU
//! window (`SYS_MAP`) and the device's translations (`SYS_DMA_MAP`).
//! [`BarOp`] is the `mmio_api::MmioOp` answer — the BAR frames'
//! answer book, `ioremap` a lookup, `iounmap` nothing (a register
//! file outlives every borrow the crate takes of it).
//!
//! ## Why a slab, not a pool draw per request
//!
//! Mimoza frames never return to their pool — the KeyKOS space-bank
//! rule, refund only at task destroy. The `ahci-driver` core's data
//! buffers (a `CpuDmaBuffer` per request, dropped through
//! `CompletedDma`) would burn the manifest's `dma pages=` in the
//! first dozen commands. The slab draws the pool's pages **once**,
//! then recycles slots in its own books: the kernel's DMA surface
//! stays bounded and launch-time, the churn stays ours.

use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

use dma_api::{DmaAddr, DmaAllocHandle, DmaConstraints, DmaDirection, DmaError, DmaMapHandle};
use mmio_api::{MapError, MmioAddr, MmioRaw};

/// The sync door's direction bits (the old kernel's own words —
/// restated locally, the userspace's stable vocabulary: 1 = the
/// device reads, 2 = the device writes; the real plane is coherent by
/// construction, the door stays).
pub mod dma_sync_dir {
    /// The device reads what the CPU wrote.
    pub const TO_DEVICE: u64 = 1;
    /// The device wrote what the CPU is about to read.
    pub const FROM_DEVICE: u64 = 2;
}

/// The mapping granularity every slot's math assumes.
pub const PAGE: u64 = 4096;

/// The streaming-bounce ledger's bound — `DmaSlab::MAX_SLOTS` (every
/// bounce holds at least one slot).
const MAX_BOUNCES: usize = 64;

/// The CPU window of the DMA slab: above libdrv's register-file
/// windows (`MMIO_WINDOW`, 0x6000), below the timer server's clock
/// window (0x7000) — the drivers' buffer territory, one bump, never
/// rewound.
pub const DMA_WINDOW: u64 = 0x0000_6800_0000_0000;

/// The IOVA arena's base: low enough for the narrowest engine the
/// manifest could declare (a 32-bit ceiling holds it with room to
/// spare), page-aligned by construction.
pub const DMA_ARENA: u64 = 0x0000_0000_1000_0000;

// ---------------------------------------------------------------------------
// The funnel seam
// ---------------------------------------------------------------------------

/// The kernel funnel, shaped for the slab. All methods are `&self`:
/// the driver is single-threaded and the funnels hold no client state
/// — the slab's books do. (`Send + Sync` because the `dma-api` trait
/// demands both of the op it borrows — true of the stateless real
/// funnel and of the tests' fake alike.)
pub trait SlabSys: Send + Sync {
    /// `MEM_ALLOC(1 << order)`: one contiguous frame **range** — the
    /// whole arena in one cap (the old kernel's per-page draws are
    /// gone; a range keeps the run contiguous by construction).
    fn pool_alloc_order(&self, order: u64) -> Result<u64, u64>;
    /// `MEM_MAP`: the range's whole span into the driver's own space
    /// at `virt` (READ | WRITE).
    fn map(&self, virt: u64, pages: u64, frame: u64) -> Result<(), u64>;
    /// `DMA_MAP` + `DMA_ADDRESS`: the range's device translation →
    /// `(map cap, iova)` — the **kernel-issued** IOVA (the arena's
    /// device-visible base, never a client's guess).
    fn dma_map(&self, frame: u64, perms: u64) -> Result<(u64, u64), u64>;
    /// `DMA_UNMAP` by the map cap.
    fn dma_unmap(&self, map: u64) -> Result<(), u64>;
    /// The sync door (direction: the `dma_sync_dir` bits — the real
    /// plane is IOMMU-coherent by construction, the door is the
    /// ordering vocabulary).
    fn dma_sync(&self, iova: u64, bytes: u64, direction: u64) -> Result<(), u64>;
}

/// The real adapter — the nomad verbs. **Runs only on the target.**
pub struct RealSlabSys {
    /// The DMA pool (the tranche's `ROLE_POOL` — a conveyed
    /// reference).
    pub pool: u64,
    /// The driver's own AS cap (the tranche's `ROLE_SELF_AS`).
    pub as_cap: u64,
    /// The attached device handle (`DEVICE_REGISTER` + `DMA_ATTACH`'s
    /// answer — the composition root's bring-up, the disk main's
    /// pattern).
    pub device: u64,
    device_kind: nomad::cap::CapKind,
}

impl RealSlabSys {
    pub const fn new(pool: u64, as_cap: u64, device: u64) -> Self {
        Self { pool, as_cap, device, device_kind: nomad::cap::CapKind::Owned }
    }

    pub const fn new_conveyed(pool: u64, as_cap: u64, device: u64) -> Self {
        Self { pool, as_cap, device, device_kind: nomad::cap::CapKind::Ref }
    }
}

impl SlabSys for RealSlabSys {
    fn pool_alloc_order(&self, order: u64) -> Result<u64, u64> {
        match nomad::mem::mem_alloc_kind(
            nomad::cap::CapHandle(self.pool as usize),
            nomad::cap::CapKind::Ref,
            order as usize,
        ) {
            nomad::SysResult::Ok(h) => Ok(h as u64),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn map(&self, virt: u64, pages: u64, frame: u64) -> Result<(), u64> {
        let _ = pages; // MEM_MAP maps the range's whole span
        match nomad::mem::mem_map(
            nomad::cap::CapHandle(frame as usize),
            nomad::cap::CapKind::Owned,
            nomad::cap::CapHandle(self.as_cap as usize),
            nomad::cap::CapKind::Ref,
            virt as usize,
            nomad::cap::Rights::READ.union(nomad::cap::Rights::WRITE),
        ) {
            nomad::SysResult::Ok(_) => Ok(()),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn dma_map(&self, frame: u64, perms: u64) -> Result<(u64, u64), u64> {
        let map = match nomad::dma::dma_map_kind(
            nomad::cap::CapHandle(self.device as usize),
            self.device_kind,
            nomad::cap::CapHandle(frame as usize),
            nomad::cap::CapKind::Owned,
            perms as usize,
        ) {
            nomad::SysResult::Ok(h) => h as u64,
            nomad::SysResult::Err(c) => return Err(c as u64),
        };
        match nomad::dma::dma_address(nomad::cap::CapHandle(map as usize)) {
            nomad::SysResult::Ok(iova) => Ok((map, iova as u64)),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn dma_unmap(&self, map: u64) -> Result<(), u64> {
        match nomad::dma::dma_unmap(nomad::cap::CapHandle(map as usize)) {
            nomad::SysResult::Ok(_) => Ok(()),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn dma_sync(&self, _iova: u64, _bytes: u64, _direction: u64) -> Result<(), u64> {
        // The nomad DMA plane is coherent by construction (the
        // IOMMU's own guarantee): the door is the slab's ordering
        // vocabulary, the real answer is vacuous *and says so here*
        // (not a kernel gap — the verb does not exist because the
        // plane needs none).
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The DMA slab
// ---------------------------------------------------------------------------

/// The DMA slab: the pool's frames recycled into page-sized slots.
///
/// Slot `k` lives at `window_va + k*PAGE` on the CPU (mapped at
/// bring-up through [`SlabSys::map`]) and
/// `arena_base + k*PAGE` on the device (the translation
/// [`SlabSys::dma_map`] installed at bring-up). Allocation is a
/// first-fit free-run search over a one-word bitmask — the
/// single-threaded driver's books need no CAS.
pub struct DmaSlab<S: SlabSys> {
    sys: S,
    /// One bit per slot: 1 = allocated.
    free: AtomicU64,
    /// The slot count (≤ [`DmaSlab::MAX_SLOTS`]: the mask is a word).
    slots: usize,
    /// The device-visible address of slot 0.
    arena_base: u64,
    /// The CPU window of slot 0.
    window_va: u64,
    /// The streaming bounces' ledger — one entry per live bounce map:
    /// the caller's address, the length, and the direction. The
    /// unmap's copy-back needs both and the handle carries neither
    /// (the 2026-11-14 audit). The single-threaded driver's books
    /// (no CAS discipline).
    bounces: UnsafeCell<[Option<Bounce>; MAX_BOUNCES]>,
}

// SAFETY: the driver is single-threaded (the books' own CAS discipline
// is the atomic `free` word; the bounce ledger is reached only under
// the mount's one-thread promise — the same shape `SlabMount` pins).
unsafe impl<S: SlabSys> Sync for DmaSlab<S> {}
unsafe impl<S: SlabSys> Send for DmaSlab<S> {}

/// One live streaming bounce's record: the slot's CPU address (the
/// ledger key), the caller's buffer, the byte length, and whether the
/// device writes it (the unmap's copy-back condition).
struct Bounce {
    slot_cpu: NonNull<u8>,
    caller: NonNull<u8>,
    size: usize,
    from_device: bool,
}

impl<S: SlabSys> DmaSlab<S> {
    /// The mask is one word.
    pub const MAX_SLOTS: usize = 64;

    /// Draws **one contiguous range** (`1 << order` frames, the
    /// order rounded up from `pages` — a power of two by the pool's
    /// own geometry) and wires both planes once: one `MEM_MAP` for
    /// the CPU window, one `DMA_MAP` for the device — the kernel
    /// issues the arena's IOVA (the `arena_base` word the callers
    /// pass is advisory bookkeeping, the seam's answer rules).
    /// **Runs only on the target** — the host tests drive the fake.
    pub fn new(sys: S, pages: usize, _arena_base: u64, window_va: u64) -> Result<Self, u64> {
        assert!(pages <= Self::MAX_SLOTS, "the slab is one bitmask word");
        assert!(pages.is_power_of_two(), "the one-range discipline draws a power of two");
        let order = pages.trailing_zeros() as u64;
        let frame = sys.pool_alloc_order(order)?;
        sys.map(window_va, pages as u64, frame)?;
        let (_map, iova) = sys.dma_map(frame, 1 | 1 << 1)?;
        Ok(Self {
            sys,
            free: AtomicU64::new(0),
            slots: pages,
            arena_base: iova,
            window_va,
            bounces: UnsafeCell::new([const { None }; MAX_BOUNCES]),
        })
    }

    /// The first-fit run: `pages` consecutive free slots starting at
    /// a `align_pages` boundary (the device-visible alignment is the
    /// placement authority — the CPU side is page-aligned anyway).
    fn take_run(&self, pages: usize, align_pages: usize) -> Option<usize> {
        let need = run_mask(pages);
        let mask = self.free.load(Ordering::Relaxed);
        let mut start = 0;
        while start + pages <= self.slots {
            if start % align_pages == 0 && mask & (need << start) == 0 {
                self.free.store(mask | (need << start), Ordering::Relaxed);
                return Some(start);
            }
            start += 1;
        }
        None
    }

    /// Returns a run to the books (the kernel translations and the
    /// CPU windows stay mapped — only the books recycle).
    fn release_run(&self, start: usize, pages: usize) {
        let need = run_mask(pages);
        self.free.fetch_and(!(need << start), Ordering::Relaxed);
    }

    /// Allocates a slot run for `layout`: the handle's dma address is
    /// the run's first slot's translation (page-aligned — any merged
    /// alignment ≤ PAGE holds; wider alignments skip slots).
    fn alloc_run(&self, layout: Layout) -> Option<DmaAllocHandle> {
        let pages = layout.size().div_ceil(PAGE as usize).max(1);
        let align_pages = (layout.align() as u64).div_ceil(PAGE).max(1) as usize;
        let start = self.take_run(pages, align_pages)?;
        let cpu = self.window_va + start as u64 * PAGE;
        let iova = self.arena_base + start as u64 * PAGE;
        // SAFETY: the slot run is the driver's own live mapping
        // (SYS_MAP at bring-up) and `iova` its device translation
        // (SYS_DMA_MAP at bring-up); the handle lives until the
        // paired dealloc.
        Some(unsafe {
            DmaAllocHandle::new(
                NonNull::new_unchecked(cpu as *mut u8),
                NonNull::new_unchecked(cpu as *mut u8),
                DmaAddr::from(iova),
                layout,
            )
        })
    }

    /// Releases by CPU pointer — the `alloc` side's slot run.
    fn release_by_cpu(&self, cpu: NonNull<u8>, size: usize) {
        let pages = size.div_ceil(PAGE as usize).max(1);
        let off = cpu.as_ptr() as u64;
        if off < self.window_va || off >= self.window_va + self.slots as u64 * PAGE {
            return; // not our memory: nothing to return
        }
        let start = ((off - self.window_va) / PAGE) as usize;
        self.release_run(start, pages);
    }

    /// The doorbell for a slab address (`flush`/`invalidate`'s
    /// translation: CPU pointer → slot → IOVA). Not our memory —
    /// nothing to doorbell.
    fn sync_ptr(&self, addr: NonNull<u8>, size: usize, direction: u64) {
        let off = addr.as_ptr() as u64;
        if off < self.window_va || off >= self.window_va + self.slots as u64 * PAGE {
            return;
        }
        let _ = self
            .sys
            .dma_sync(self.arena_base + (off - self.window_va), size as u64, direction);
    }
}

/// The bitmask of a `pages`-sized run (the 64-slot edge — a full-word
/// run is the full mask).
const fn run_mask(pages: usize) -> u64 {
    if pages >= 64 {
        u64::MAX
    } else {
        (1u64 << pages) - 1
    }
}

impl<S: SlabSys + 'static> dma_api::DmaOp for DmaSlab<S> {
    fn page_size(&self) -> usize {
        PAGE as usize
    }

    /// A slot run: the requested layout exactly (the caller zeroes
    /// and reads `handle.size()` bytes; the slot's tail padding is
    /// the slab's).
    unsafe fn alloc_contiguous(
        &self,
        _constraints: DmaConstraints,
        layout: Layout,
    ) -> Option<DmaAllocHandle> {
        self.alloc_run(layout)
    }

    /// SAFETY: paired with the allocation the handle names.
    unsafe fn dealloc_contiguous(&self, handle: DmaAllocHandle) {
        self.release_by_cpu(handle.as_ptr(), handle.size());
    }

    /// The slot mapping *is* the coherent policy on x86 — the ARM
    /// turn (non-coherent world) revisits with `SYS_DMA_SYNC` around
    /// ownership edges, which the overrides below already speak.
    unsafe fn alloc_coherent(
        &self,
        _constraints: DmaConstraints,
        layout: Layout,
    ) -> Option<DmaAllocHandle> {
        self.alloc_run(layout)
    }

    /// SAFETY: paired with the coherent allocation the handle names.
    unsafe fn dealloc_coherent(&self, handle: DmaAllocHandle) -> Result<(), DmaError> {
        self.release_by_cpu(handle.as_ptr(), handle.size());
        Ok(())
    }

    /// A bounce mapping: the caller's bytes ride a slab slot (the
    /// copy happens here, so ToDevice data is present even before
    /// the first sync — the crate's syncs re-copy, a harmless
    /// repetition).
    unsafe fn map_streaming(
        &self,
        constraints: DmaConstraints,
        addr: NonNull<u8>,
        size: NonZeroUsize,
        direction: DmaDirection,
    ) -> Result<DmaMapHandle, DmaError> {
        let layout = Layout::from_size_align(size.get(), constraints.align.max(1))
            .map_err(DmaError::LayoutError)?;
        let alloc = self.alloc_run(layout).ok_or(DmaError::NoMemory)?;
        // SAFETY: both spans are `size` bytes of live memory the
        // caller owns / the slot run owns.
        unsafe {
            alloc
                .as_ptr()
                .as_ptr()
                .copy_from_nonoverlapping(addr.as_ptr(), size.get());
        }
        // The ledger entry: the unmap's copy-back needs the caller's
        // address and the direction — the handle carries neither (the
        // 2026-11-14 audit: a FromDevice streaming DMA's bytes stayed
        // in the bounce and the caller read stale memory — latent).
        // A free entry always exists: every bounce holds a slot, the
        // slab has MAX_SLOTS. Anything the device does not write
        // (`ToDevice`) needs no copy-back; everything else does.
        // SAFETY: the single-threaded books.
        unsafe {
            let books = &mut *self.bounces.get();
            let entry = books
                .iter_mut()
                .find(|b| b.is_none())
                .expect("the bounce ledger bounds the live bounce maps");
            *entry = Some(Bounce {
                slot_cpu: alloc.as_ptr(),
                caller: addr,
                size: size.get(),
                from_device: !matches!(direction, DmaDirection::ToDevice),
            });
        }
        // SAFETY: the caller's buffer stays live until
        // `unmap_streaming` (the trait's contract), the bounce slot
        // until the same unmap.
        Ok(unsafe {
            DmaMapHandle::new(addr, alloc.dma_addr(), layout, Some(alloc.as_ptr()))
        })
    }

    /// SAFETY: paired with the bounce mapping the handle names.
    unsafe fn unmap_streaming(&self, handle: DmaMapHandle) {
        let Some(bounce) = handle.bounce_ptr() else {
            return;
        };
        // The ledger entry out, then the copy-back: a device-written
        // bounce's final state belongs to the caller's buffer — the
        // pre-fix unmap released the slot and the caller read stale
        // memory (the 2026-11-14 audit, latent).
        // SAFETY: the books are the driver's own; the caller's
        // buffer stays live until this unmap (the trait's contract).
        let record = unsafe {
            let books = &mut *self.bounces.get();
            books
                .iter_mut()
                .find(|b| matches!(b, Some(x) if x.slot_cpu == bounce))
                .and_then(|b| b.take())
        };
        if let Some(record) = record {
            if record.from_device {
                // SAFETY: both spans are `record.size` bytes of live
                // memory — the slot run (still allocated) and the
                // caller's buffer (live until this unmap).
                unsafe {
                    record
                        .caller
                        .as_ptr()
                        .copy_from_nonoverlapping(bounce.as_ptr(), record.size);
                }
            }
        }
        self.release_by_cpu(bounce, handle.size());
    }

    /// `TO_DEVICE` — the engine is about to read what the CPU wrote.
    fn flush(&self, addr: NonNull<u8>, size: usize) {
        self.sync_ptr(addr, size, dma_sync_dir::TO_DEVICE);
    }

    /// `FROM_DEVICE` — the CPU is about to read what the engine wrote.
    fn invalidate(&self, addr: NonNull<u8>, size: usize) {
        self.sync_ptr(addr, size, dma_sync_dir::FROM_DEVICE);
    }

    /// Both directions: one doorbell each, kernel-fenced.
    fn flush_invalidate(&self, addr: NonNull<u8>, size: usize) {
        self.sync_ptr(addr, size, dma_sync_dir::TO_DEVICE);
        self.sync_ptr(addr, size, dma_sync_dir::FROM_DEVICE);
    }
}

// ---------------------------------------------------------------------------
// The static mounts
// ---------------------------------------------------------------------------

/// The static mount for the slab: `dma-api` needs a `&'static dyn
/// DmaOp`, the composition needs runtime construction. Written once
/// at bring-up, read forever after — the single-threaded driver's
/// lock-free contract.
pub struct SlabMount<S: SlabSys>(UnsafeCell<MaybeUninit<DmaSlab<S>>>);

// SAFETY: the slab is written once (`mount`, before any crate call)
// and read-only after; the driver task is single-threaded.
unsafe impl<S: SlabSys> Sync for SlabMount<S> {}
unsafe impl<S: SlabSys> Send for SlabMount<S> {}

impl<S: SlabSys> SlabMount<S> {
    pub const fn unmounted() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }

    /// Mounts the slab.
    ///
    /// # Safety
    ///
    /// Once, before any `DmaOp` call reaches this mount.
    pub unsafe fn mount(&self, slab: DmaSlab<S>) {
        // SAFETY: the mount's contract — one write, no readers yet.
        unsafe { (*self.0.get()).write(slab) };
    }

    fn slab(&self) -> &DmaSlab<S> {
        // SAFETY: mounted before use (the mount's contract).
        unsafe { (*self.0.get()).assume_init_ref() }
    }
}

impl<S: SlabSys + 'static> dma_api::DmaOp for SlabMount<S> {
    fn page_size(&self) -> usize {
        self.slab().page_size()
    }

    unsafe fn alloc_contiguous(
        &self,
        constraints: DmaConstraints,
        layout: Layout,
    ) -> Option<DmaAllocHandle> {
        // SAFETY: forwarded to the mounted slab's own contract.
        unsafe { self.slab().alloc_contiguous(constraints, layout) }
    }

    unsafe fn dealloc_contiguous(&self, handle: DmaAllocHandle) {
        // SAFETY: forwarded to the mounted slab's own contract.
        unsafe { self.slab().dealloc_contiguous(handle) }
    }

    unsafe fn alloc_coherent(
        &self,
        constraints: DmaConstraints,
        layout: Layout,
    ) -> Option<DmaAllocHandle> {
        // SAFETY: forwarded to the mounted slab's own contract.
        unsafe { self.slab().alloc_coherent(constraints, layout) }
    }

    unsafe fn dealloc_coherent(&self, handle: DmaAllocHandle) -> Result<(), DmaError> {
        // SAFETY: forwarded to the mounted slab's own contract.
        unsafe { self.slab().dealloc_coherent(handle) }
    }

    unsafe fn map_streaming(
        &self,
        constraints: DmaConstraints,
        addr: NonNull<u8>,
        size: NonZeroUsize,
        direction: DmaDirection,
    ) -> Result<DmaMapHandle, DmaError> {
        // SAFETY: forwarded to the mounted slab's own contract.
        unsafe { self.slab().map_streaming(constraints, addr, size, direction) }
    }

    unsafe fn unmap_streaming(&self, handle: DmaMapHandle) {
        // SAFETY: forwarded to the mounted slab's own contract.
        unsafe { self.slab().unmap_streaming(handle) }
    }

    fn flush(&self, addr: NonNull<u8>, size: usize) {
        self.slab().flush(addr, size);
    }

    fn invalidate(&self, addr: NonNull<u8>, size: usize) {
        self.slab().invalidate(addr, size);
    }

    fn flush_invalidate(&self, addr: NonNull<u8>, size: usize) {
        self.slab().flush_invalidate(addr, size);
    }
}

// ---------------------------------------------------------------------------
// The MMIO answer book
// ---------------------------------------------------------------------------

/// The BAR answer book's capacity: an AHCI card's register file is
/// BAR5; the config slice is separate authority — 4 is generous.
const MAX_BAR_WINDOWS: usize = 4;

struct BarWindow {
    /// The BAR's physical base (the frame grant's base).
    base: u64,
    /// The window's length in bytes.
    len: u64,
    /// The mapped window VA (the mapper's bump).
    virt: u64,
}

/// The `mmio_api::MmioOp` answer: the BAR frames the kit discovered,
/// mapped by libdrv's mapper into the window space. `ioremap` finds
/// the covering entry and hands back the crate's raw window;
/// `iounmap` is nothing — a register file outlives every borrow the
/// crate takes of it. Windows are added once at bring-up, before the
/// first `ioremap` can reach them.
pub struct BarOp {
    windows: UnsafeCell<[Option<BarWindow>; MAX_BAR_WINDOWS]>,
}

// SAFETY: the book is written once (bring-up, before the crate's
// first ioremap) and read-only after; the driver task is
// single-threaded.
unsafe impl Sync for BarOp {}

impl BarOp {
    pub const fn new() -> Self {
        Self {
            windows: UnsafeCell::new([const { None }; MAX_BAR_WINDOWS]),
        }
    }

    /// Records a mapped window.
    ///
    /// # Safety
    ///
    /// `[base, base+len)` must be mapped at `virt` for the driver's
    /// lifetime before any crate call can `ioremap` into it; called
    /// once per window, before the first `ioremap`.
    pub unsafe fn add(&self, base: u64, len: u64, virt: u64) -> bool {
        // SAFETY: the one-writer contract.
        let windows = unsafe { &mut *self.windows.get() };
        let Some(slot) = windows.iter_mut().find(|w| w.is_none()) else {
            return false;
        };
        *slot = Some(BarWindow { base, len, virt });
        true
    }
}

impl mmio_api::MmioOp for BarOp {
    fn ioremap(&self, addr: MmioAddr, size: usize) -> Result<MmioRaw, MapError> {
        let (a, s) = (addr.as_usize() as u64, size as u64);
        let windows = unsafe { &*self.windows.get() }; // SAFETY: read-only after bring-up
        for w in windows.iter().flatten() {
            let end = w.base + w.len;
            if a >= w.base && a + s <= end {
                let virt = w.virt + (a - w.base);
                // SAFETY: the window's SYS_MAP mapping covers
                // `[a, a+s)` for the driver's lifetime.
                return Ok(unsafe {
                    MmioRaw::new(addr, NonNull::new_unchecked(virt as *mut u8), size)
                });
            }
        }
        Err(MapError::Invalid)
    }

    fn iounmap(&self, _mmio: &MmioRaw) {
        // The windows live for the driver's lifetime — unmapping a
        // register file the crate still borrows would be the bug;
        // there is nothing to return.
    }
}

// ---------------------------------------------------------------------------
// The host tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use dma_api::DmaOp;
    use mmio_api::MmioOp;

    struct Grid {
        pool_allocs: Vec<u64>, // the orders asked
        maps: Vec<(u64, u64, u64)>,
        #[allow(dead_code)]
        unmaps: Vec<u64>,
        /// (map cap, iova) — the kernel's own assignment per map.
        dma_maps: Vec<(u64, u64)>,
        dma_unmaps: Vec<u64>,
        syncs: Vec<(u64, u64, u64)>,
    }

    /// The fake funnel: pages on a grid, every effect recorded. The
    /// records mutate through the trait's `&self` — the tests'
    /// single-threaded discipline (the unsafe Sync is the same
    /// written-once story the real funnel's statelessness is).
    struct FakeSlabSys {
        grid: UnsafeCell<Grid>,
    }

    unsafe impl Sync for FakeSlabSys {}

    impl FakeSlabSys {
        fn new(_pages: usize) -> Self {
            Self {
                grid: UnsafeCell::new(Grid {
                    pool_allocs: Vec::new(),
                    maps: Vec::new(),
                    unmaps: Vec::new(),
                    dma_maps: Vec::new(),
                    dma_unmaps: Vec::new(),
                    syncs: Vec::new(),
                }),
            }
        }
        #[allow(dead_code)]
        fn _pages_kept(pages: usize) -> usize {
            pages
        }

        fn grid(&self) -> &mut Grid {
            // SAFETY: the tests' single-threaded discipline.
            unsafe { &mut *self.grid.get() }
        }
    }

    impl SlabSys for FakeSlabSys {
        fn pool_alloc_order(&self, order: u64) -> Result<u64, u64> {
            let g = self.grid();
            g.pool_allocs.push(order);
            Ok(0x31)
        }

        fn map(&self, virt: u64, pages: u64, frame: u64) -> Result<(), u64> {
            self.grid().maps.push((virt, pages, frame));
            Ok(())
        }

        fn dma_map(&self, _frame: u64, perms: u64) -> Result<(u64, u64), u64> {
            assert_eq!(perms, 3, "READ | WRITE");
            let g = self.grid();
            // The kernel's own assignment: the arena base the tests'
            // arithmetic expects.
            let map = 0x9000 + g.dma_maps.len() as u64;
            g.dma_maps.push((map, DMA_ARENA));
            Ok((map, DMA_ARENA))
        }

        fn dma_unmap(&self, map: u64) -> Result<(), u64> {
            self.grid().dma_unmaps.push(map);
            Ok(())
        }

        fn dma_sync(&self, iova: u64, bytes: u64, direction: u64) -> Result<(), u64> {
            self.grid().syncs.push((iova, bytes, direction));
            Ok(())
        }
    }

    /// A page-aligned host arena of `pages` pages: the slot window
    /// really exists, so the bounce copies in the tests read and
    /// write real memory. Returns `(window_va, window_offset, buf)`
    /// — the window starts at `buf[offset]`, and `buf` keeps the
    /// memory alive for the test's duration.
    fn aligned_window(pages: usize) -> (u64, usize, Vec<u8>) {
        let buf = vec![0u8; pages * (PAGE as usize) + PAGE as usize];
        let base = buf.as_ptr() as u64;
        let aligned = (base + PAGE - 1) & !(PAGE - 1);
        assert!(aligned + pages as u64 * PAGE <= base + buf.len() as u64);
        (aligned, (aligned - base) as usize, buf)
    }

    /// The bring-up shape: 4 slots over a real host window.
    fn slab4() -> (DmaSlab<FakeSlabSys>, u64, usize, Vec<u8>) {
        let (window, off, arena) = aligned_window(4);
        let sys = FakeSlabSys::new(4);
        let slab = DmaSlab::new(sys, 4, DMA_ARENA, window).expect("4 pages draw");
        (slab, window, off, arena)
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn the_slab_wires_both_planes_once_at_bring_up() {
        let sys = FakeSlabSys::new(4);
        let slab = DmaSlab::new(sys, 4, 0, DMA_WINDOW).expect("4 pages draw");
        let g = slab.sys.grid();
        // ONE draw of one contiguous range (order 2 = 4 pages), ONE
        // CPU map of the whole span, ONE device map — the kernel's
        // own IOVA answer (the advisory arena word the callers pass
        // never rules).
        assert_eq!(g.pool_allocs.as_slice(), &[2]);
        assert_eq!(g.maps.as_slice(), &[(DMA_WINDOW, 4, 0x31)]);
        assert_eq!(g.dma_maps.as_slice(), &[(0x9000, DMA_ARENA)]);
    }

    #[test]
    fn alloc_yields_page_aligned_contiguous_handles() {
        let (slab, window, _off, _arena) = slab4();
        let two = unsafe {
            DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(8192, 4096))
                .expect("two free slots")
        };
        assert_eq!(two.dma_addr().as_u64(), DMA_ARENA);
        assert_eq!(two.as_ptr().as_ptr() as u64, window);
        assert_eq!(two.size(), 8192);
        let one = unsafe {
            DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(4096, 1))
                .expect("one free slot left")
        };
        assert_eq!(one.dma_addr().as_u64(), DMA_ARENA + 2 * PAGE, "the bump runs on");
        assert_eq!(one.as_ptr().as_ptr() as u64, window + 2 * PAGE);

        // The bring-up effects were the only kernel effects (one
        // range, one translation).
        assert_eq!(slab.sys.grid().dma_maps.len(), 1);
        assert!(slab.sys.grid().syncs.is_empty());
    }

    #[test]
    fn coherent_is_the_slot_mapping() {
        let (slab, _window, _off, _arena) = slab4();
        let h = unsafe {
            DmaSlab::alloc_coherent(&slab, DmaConstraints::new(u64::MAX), layout(1024, 1024))
                .expect("coherent is contiguous here")
        };
        assert_eq!(h.dma_addr().as_u64(), DMA_ARENA);
        assert_eq!(
            unsafe { DmaSlab::dealloc_coherent(&slab, h) },
            Ok(()),
            "the coherent release is the slot's"
        );
    }

    #[test]
    fn dealloc_recycles_first_fit() {
        let (slab, _window, _off, _arena) = slab4();
        let a = unsafe {
            DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(4096, 1))
                .expect("slot 0")
        };
        unsafe { DmaSlab::dealloc_contiguous(&slab, a) };
        let b = unsafe {
            DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(4096, 1))
                .expect("the slot came back")
        };
        assert_eq!(
            b.dma_addr().as_u64(),
            DMA_ARENA,
            "first fit reuses the freed run"
        );
    }

    #[test]
    fn exhaustion_returns_none_then_the_books_recover() {
        let (slab, _window, _off, _arena) = slab4();
        let mut handles: Vec<DmaAllocHandle> = Vec::new();
        while let Some(h) = unsafe {
            DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(4096, 1))
        } {
            handles.push(h);
        }
        assert_eq!(handles.len(), 4, "every slot drew once");
        let last = handles.pop().expect("one to give back");
        unsafe { DmaSlab::dealloc_contiguous(&slab, last) };
        assert!(
            unsafe {
                DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(4096, 1))
            }
            .is_some(),
            "the books recover after a release"
        );
    }

    #[test]
    fn wide_alignment_skips_to_the_boundary() {
        let (slab, _window, _off, _arena) = slab4();
        let half = unsafe {
            DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(4096, 1))
                .expect("slot 0")
        };
        let wide = unsafe {
            DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(8192, 8192))
                .expect("a run at the 8 KiB boundary")
        };
        assert_eq!(
            wide.dma_addr().as_u64() % 8192,
            0,
            "the placement honors the merged alignment"
        );
        unsafe { DmaSlab::dealloc_contiguous(&slab, half) };
        unsafe { DmaSlab::dealloc_contiguous(&slab, wide) };
    }

    #[test]
    fn map_streaming_bounces_and_copies() {
        let (slab, window, off, arena) = slab4();
        let mut caller = [0x5Au8; 512];
        let map = unsafe {
            DmaSlab::map_streaming(
                &slab,
                DmaConstraints::new(u64::MAX),
                NonNull::new(caller.as_mut_ptr()).unwrap(),
                NonZeroUsize::new(512).unwrap(),
                DmaDirection::ToDevice,
            )
            .expect("a bounce slot")
        };
        assert_eq!(map.dma_addr().as_u64(), DMA_ARENA, "the bounce is a slot");
        let bounce = map.bounce_ptr().expect("the bounce lives").as_ptr() as u64;
        assert_eq!(bounce, window, "the first slot is the bounce");
        // The ToDevice copy happened at map time: the bounce (real
        // host memory) holds the caller's bytes, every one of them.
        assert!(arena[off..off + 512].iter().all(|&b| b == 0x5A));
        unsafe { DmaSlab::unmap_streaming(&slab, map) };

        // The FromDevice twin: the device's bytes ride home at unmap
        // (the 2026-11-14 audit — the pre-fix unmap dropped them in
        // the bounce and the caller read stale memory).
        let mut from = [0u8; 512];
        let map = unsafe {
            DmaSlab::map_streaming(
                &slab,
                DmaConstraints::new(u64::MAX),
                NonNull::new(from.as_mut_ptr()).unwrap(),
                NonZeroUsize::new(512).unwrap(),
                DmaDirection::FromDevice,
            )
            .expect("a bounce slot")
        };
        let bounce = map.bounce_ptr().expect("the bounce lives");
        // The "device" writes its block into the bounce.
        unsafe {
            bounce
                .as_ptr()
                .copy_from_nonoverlapping([0xC7u8; 512].as_ptr(), 512);
        }
        unsafe { DmaSlab::unmap_streaming(&slab, map) };
        assert!(from.iter().all(|&b| b == 0xC7), "the bytes rode home");

        // The slot came back: the next allocation gets it.
        let again = unsafe {
            DmaSlab::alloc_contiguous(&slab, DmaConstraints::new(u64::MAX), layout(4096, 1))
                .expect("the bounce slot was returned")
        };
        assert_eq!(again.dma_addr().as_u64(), DMA_ARENA);
    }

    #[test]
    fn sync_doorbells_ride_the_iova() {
        let (slab, window, _off, _arena) = slab4();
        // flush on slot 1's base: TO_DEVICE at arena + PAGE.
        let ptr = NonNull::new((window + PAGE) as *mut u8).unwrap();
        slab.flush(ptr, 512);
        assert_eq!(
            slab.sys.grid().syncs.as_slice(),
            &[(DMA_ARENA + PAGE, 512, dma_sync_dir::TO_DEVICE)]
        );
        // Both directions: two doorbells, kernel-fenced.
        slab.flush_invalidate(ptr, 128);
        assert_eq!(
            slab.sys.grid().syncs.as_slice(),
            &[
                (DMA_ARENA + PAGE, 512, dma_sync_dir::TO_DEVICE),
                (DMA_ARENA + PAGE, 128, dma_sync_dir::TO_DEVICE),
                (DMA_ARENA + PAGE, 128, dma_sync_dir::FROM_DEVICE),
            ]
        );
        // A foreign pointer: nothing to doorbell.
        let mut local = 0u8;
        let foreign = NonNull::new(&mut local as *mut u8).unwrap();
        slab.flush(foreign, 64);
        assert_eq!(slab.sys.grid().syncs.len(), 3);
    }

    #[test]
    fn the_mount_delegates_every_method() {
        let (window, off, arena) = aligned_window(2);
        let mount = SlabMount::unmounted();
        let sys = FakeSlabSys::new(2);
        let slab = DmaSlab::new(sys, 2, DMA_ARENA, window).expect("2 pages draw");
        // SAFETY: the test's own single write, before any read.
        unsafe { mount.mount(slab) };

        let h = unsafe {
            SlabMount::alloc_contiguous(&mount, DmaConstraints::new(u64::MAX), layout(4096, 1))
                .expect("the mount reaches the slab")
        };
        assert_eq!(h.as_ptr().as_ptr() as u64, window);
        unsafe { SlabMount::dealloc_contiguous(&mount, h) };
        assert_eq!(arena[off], 0, "nothing crashed along the way");
    }

    #[test]
    fn barop_looks_up_the_covering_window() {
        let mut backing = vec![0u8; 4096];
        let virt = backing.as_mut_ptr() as u64;
        let op = BarOp::new();
        // SAFETY: the vec backs the window for the test's lifetime.
        assert!(unsafe { op.add(0xF000_1000, 4096, virt) });

        // The whole aperture.
        let raw = op
            .ioremap(MmioAddr::from(0xF000_1000u64), 4096)
            .expect("the window covers itself");
        assert_eq!(raw.as_ptr() as u64, virt);
        // A sub-page span: the offset rides along.
        let raw = op
            .ioremap(MmioAddr::from(0xF000_1800u64), 16)
            .expect("inside");
        assert_eq!(raw.as_ptr() as u64, virt + 0x800);
        // The raw window really reads the backing.
        op.ioremap(MmioAddr::from(0xF000_1000u64), 4)
            .expect("four bytes in")
            .write::<u32>(0, 0xA5A5_5A5Au32);
        assert_eq!(&backing[0..4], &0xA5A5_5A5Au32.to_le_bytes());
        // Outside / oversized: the book refuses.
        assert!(matches!(
            op.ioremap(MmioAddr::from(0xF000_0000u64), 16),
            Err(MapError::Invalid)
        ));
        assert!(matches!(
            op.ioremap(MmioAddr::from(0xF000_1000u64), 8192),
            Err(MapError::Invalid)
        ));
        // A second window, a full book: the add refuses.
        let op2 = BarOp::new();
        for _ in 0..MAX_BAR_WINDOWS {
            // SAFETY: the book-filling contract.
            unsafe { op2.add(0x1000, 4096, virt) };
        }
        assert!(!unsafe { op2.add(0x2000, 4096, virt) }, "the book is full");
    }
}
