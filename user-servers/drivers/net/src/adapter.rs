//! The two seams the `virtio-drivers` core injects, Mimoza's shape:
//!
//! * **[`ContigSlab`]** — the queues' DMA memory. `virtio-drivers`
//!   allocates each queue as one physically *contiguous* run
//!   (`Dma::new(pages)` demands zeroed, page-contiguous memory), and
//!   the pool draws exactly that: one `SYS_POOL_ALLOC` of order `n`
//!   is `1 << n` contiguous frames. The slab draws **one run at
//!   birth** and sub-allocates it first-fit from the books; the run
//!   is permanent (no `SYS_POOL_FREE` — the pool refunds at task
//!   destroy) and its translation is one `SYS_MAP` + one
//!   `SYS_DMA_MAP`, identity: the run's IOVA range *is* its physical
//!   range. Through a real IOMMU that single 1:1 translation is
//!   still enforcement — the device can reach exactly these pages
//!   and nothing else. A machine whose IOMMU was not located at
//!   boot hard-blocks DMA instead (the kernel refuses every
//!   translation, this map fails, the driver dies with exit code 4).
//!   Smoke fact (2026-11-09): since the loader's DMAR walk the
//!   q35 machine with `-device intel-iommu` names its whole-segment
//!   unit and the kernel brings VT-d up (`iommu: intel vt-d is up`);
//!   without an IOMMU the boot stays honest — no record, DMA
//!   hard-blocked. What still keeps this driver from its live run in
//!   the smoke is the *config* half of `docs/drivers.md` §9.1: the
//!   `devices` grant and `irq_control` for srv-dev.
//! * **[`Bars`]** — the aperture answer book: the transport asks
//!   `Hal::mmio_phys_to_virt` for the physical BAR region it read
//!   from config space; the book returns the mapped pointer of the
//!   window whose grant covers it.
//!
//! [`NicConfig`] is the transport's `ConfigurationAccess` over the
//! ECAM slice grant — a [`pci::FunctionWindow`] that only answers its
//! own function, fail-closed to the grant's boundary.
//!
//! The bounce path in the Hal's `share` exists for buffers the
//! driver does not own (virtio's own stack-living headers): a slab
//! slot is allocated, the bytes are copied out (`DriverToDevice`) or
//! left for the device (`DeviceToDriver` — copied back in
//! `unshare`). With every queue buffer slab-resident the direct
//! path fires and the bounce never does — the tests pin both.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

use pci::access::ConfigWindow as _;
use virtio_drivers::BufferDirection;
use virtio_drivers::transport::pci::bus::ConfigurationAccess;
use virtio_drivers::transport::pci::bus::DeviceFunction;

/// The page size (the kernel's — `KERNEL_PAGE_SIZE`).
pub const PAGE: u64 = 4096;

// ---------------------------------------------------------------------------
// The kernel funnel (the fake's mirror of the AHCI slab's `SlabSys`)
// ---------------------------------------------------------------------------

/// The kernel effects the slab needs: one pool draw of `1 << order`
/// pages, the CPU window (`MEM_MAP`), and the device translation
/// (`DMA_MAP` + `DMA_ADDRESS` — the nomad plane: the **kernel
/// assigns** the IOVA, the old identity translation is gone).
pub trait ContigSys {
    /// `MEM_ALLOC` of `1 << order` contiguous frames: the frame range
    /// cap (the whole run — one range, one cap).
    fn pool_alloc_order(&self, order: u64) -> Result<u64, u64>;
    /// `MEM_MAP`: the frame's whole range into the driver's own space
    /// at `virt` (READ | WRITE).
    fn map(&self, virt: u64, pages: u64, frame: u64) -> Result<(), u64>;
    /// `DMA_MAP` + `DMA_ADDRESS` over the frame's whole range → the
    /// **kernel-issued** IOVA (the descriptor-visible base of the run —
    /// never a client's guess; the disk server's virtio Hal drives the
    /// same pair, see its `virtio.rs`).
    fn dma_map(&self, frame: u64, perms: u64) -> Result<u64, u64>;
}

/// The real adapter — the nomad verbs. **Runs only on the target.**
pub struct RealContigSys {
    /// The DMA pool (the tranche's `ROLE_POOL` — a conveyed
    /// reference).
    pub pool: u64,
    /// The driver's own AS cap (the tranche's `ROLE_SELF_AS`).
    pub as_cap: u64,
    /// The attached device handle (`DEVICE_REGISTER` + `DMA_ATTACH`'s
    /// answer — the composition root's bring-up, the disk main's
    /// pattern).
    pub device: u64,
    /// The device cap's kind: `Owned` after the driver's own
    /// `DEVICE_REGISTER`, `Ref` when the device manager conveyed it
    /// (`ROLE_DEVICE`).
    pub device_kind: nomad::cap::CapKind,
}

impl RealContigSys {
    pub const fn new(pool: u64, as_cap: u64, device: u64, device_kind: nomad::cap::CapKind) -> Self {
        Self { pool, as_cap, device, device_kind }
    }
}

impl ContigSys for RealContigSys {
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

    fn map(&self, virt: u64, _pages: u64, frame: u64) -> Result<(), u64> {
        // The `MEM_MAP` verb maps the frame's WHOLE range — the
        // caller's `pages` word is the vouch (the seam's vocabulary
        // keeps it for the books' discipline).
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

    fn dma_map(&self, frame: u64, perms: u64) -> Result<u64, u64> {
        // READ | WRITE — the libdrv DMA session's perms discipline.
        let map = match nomad::dma::dma_map_kind(
            nomad::cap::CapHandle(self.device as usize),
            self.device_kind,
            nomad::cap::CapHandle(frame as usize),
            nomad::cap::CapKind::Owned,
            perms as usize,
        ) {
            nomad::SysResult::Ok(h) => h,
            nomad::SysResult::Err(c) => return Err(c as u64),
        };
        // The kernel's own answer — the descriptor-visible truth.
        match nomad::dma::dma_address(nomad::cap::CapHandle(map)) {
            nomad::SysResult::Ok(iova) => Ok(iova as u64),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }
}

// ---------------------------------------------------------------------------
// The contiguous slab
// ---------------------------------------------------------------------------

/// The queues' DMA memory: **one contiguous run** drawn at birth.
///
/// The run lives at `window_va` on the CPU (one `MEM_MAP`) and at
/// `run_iova` on the device (one `DMA_MAP`, the kernel's own
/// assignment — the old kernel's identity translation is gone; the
/// IOMMU plane answers whatever address it answers). Sub-allocations
/// are first-fit runs over a one-word bitmask; the device-visible
/// address of any slab byte is `run_iova + (cpu - window_va)` — the
/// share path's whole trick.
pub struct ContigSlab<S: ContigSys> {
    /// The seam (kept for the record: the run's draw authority —
    /// the books need no further kernel effects).
    #[allow(dead_code)]
    sys: S,
    /// One bit per page: 1 = allocated.
    free: AtomicU64,
    /// The run's page count (≤ [`ContigSlab::MAX_PAGES`]: one word).
    pages: usize,
    /// The device-visible base of the run (the kernel-issued IOVA).
    run_iova: u64,
    /// The CPU window of the run's first page.
    window_va: u64,
}

impl<S: ContigSys> ContigSlab<S> {
    /// The mask is one word.
    pub const MAX_PAGES: usize = 64;

    /// Draws the run (`1 << order` frames) and wires both planes
    /// once. **Runs only on the target** — the host tests drive
    /// the fake.
    pub fn new(sys: S, order: u64, window_va: u64) -> Result<Self, u64> {
        let pages = 1usize << order;
        if pages > Self::MAX_PAGES {
            return Err(u64::MAX - 1); // the books' own word — a spawn bug
        }
        let frame = sys.pool_alloc_order(order)?;
        sys.map(window_va, pages as u64, frame)?;
        // The device translation: the kernel assigns the IOVA (the
        // IOMMU plane owes no identity mapping — the descriptor-
        // visible base is the kernel's answer, never a guess).
        let iova = sys.dma_map(frame, 1 | 1 << 1)?;
        Ok(Self {
            sys,
            free: AtomicU64::new(0),
            pages,
            run_iova: iova,
            window_va,
        })
    }

    /// The first-fit run of `pages` free pages.
    pub fn take_run(&self, pages: usize) -> Option<usize> {
        let need = run_mask(pages);
        let mask = self.free.load(Ordering::Relaxed);
        let mut start = 0;
        while start + pages <= self.pages {
            if mask & (need << start) == 0 {
                self.free.store(mask | (need << start), Ordering::Relaxed);
                return Some(start);
            }
            start += 1;
        }
        None
    }

    /// Returns a run to the books (the translation and the CPU
    /// window stay mapped — only the books recycle).
    pub fn release_run(&self, start: usize, pages: usize) {
        let need = run_mask(pages);
        self.free.fetch_and(!(need << start), Ordering::Relaxed);
    }

    /// Allocates `size` bytes (a page-granular run, zeroed — the
    /// core's `Dma::new` contract) — answers `(cpu, iova)`.
    pub fn alloc_zeroed(&self, size: usize) -> Option<(*mut u8, u64)> {
        let pages = size.div_ceil(PAGE as usize).max(1);
        let start = self.take_run(pages)?;
        let cpu = (self.window_va + start as u64 * PAGE) as *mut u8;
        // Полигон 2026-12-06: разводка паники write_bytes — слот и
        // оба адреса видны в serial до зануления (hex-слова, без fmt).
        {
            let hex64 = |v: u64| -> [u8; 16] {
                const H: &[u8; 16] = b"0123456789abcdef";
                let mut out = [0u8; 16];
                for (i, slot) in out.iter_mut().rev().enumerate() {
                    *slot = H[((v >> (i * 4)) & 0xF) as usize];
                }
                out
            };
            let s = hex64(start as u64);
            let c = hex64(cpu as u64);
            let i = hex64(self.run_iova + start as u64 * PAGE);
            let mut l1: [u8; 32] = [b' '; 32];
            let mut l2: [u8; 32] = [b' '; 32];
            l1[0] = b'z'; l1[1] = b'a'; l1[2] = b's';
            l1[3..19].copy_from_slice(&s);
            l1[19] = b'c';
            l1[20..32].copy_from_slice(&c[..12]);
            l2[0] = b'z'; l2[1] = b'b'; l2[2] = b'i';
            l2[3..19].copy_from_slice(&i);
            nomad::log::log(&l1);
            nomad::log::log(&l2);
        }
        // SAFETY: the run is the driver's own live mapping.
        unsafe { core::ptr::write_bytes(cpu, 0, pages * PAGE as usize) };
        Some((cpu, self.run_iova + start as u64 * PAGE))
    }

    /// The device-visible address of a CPU pointer, when the pointer
    /// names slab memory.
    pub fn phys_of_cpu(&self, cpu: *const u8) -> Option<u64> {
        let off = cpu as u64;
        if off < self.window_va || off >= self.window_va + self.pages as u64 * PAGE {
            return None;
        }
        Some(self.run_iova + (off - self.window_va))
    }

    /// The CPU pointer of a device-visible address, when the address
    /// is the slab's own.
    pub fn cpu_of_phys(&self, phys: u64) -> Option<*mut u8> {
        if phys < self.run_iova || phys >= self.run_iova + self.pages as u64 * PAGE {
            return None;
        }
        Some((self.window_va + (phys - self.run_iova)) as *mut u8)
    }

    /// Whether a CPU pointer names slab memory.
    pub fn holds(&self, cpu: *const u8) -> bool {
        self.phys_of_cpu(cpu).is_some()
    }

    /// The CPU window's base (the release bookkeeping's denominator —
    /// a helper so the macro-expanded call sites never touch the
    /// private fields).
    pub fn window_va_pub(&self) -> u64 {
        self.window_va
    }
}

/// The bitmask of a `pages`-sized run (the 64-page edge — a full-word
/// run is the full mask).
const fn run_mask(pages: usize) -> u64 {
    if pages >= 64 {
        u64::MAX
    } else {
        (1u64 << pages) - 1
    }
}

// ---------------------------------------------------------------------------
// The BAR answer book
// ---------------------------------------------------------------------------

/// One mapped window: the grant's physical span and its CPU image.
#[derive(Clone, Copy)]
struct BarWindow {
    phys: u64,
    len: u64,
    virt: u64,
}

/// The aperture answer book: `phys + len → mapped pointer`.
pub struct Bars {
    windows: UnsafeCell<[Option<BarWindow>; Self::MAX_BAR_WINDOWS]>,
}

// SAFETY: the book is written once at bring-up (single-threaded),
// then read-only for the composition's life.
unsafe impl Sync for Bars {}

impl Bars {
    pub const MAX_BAR_WINDOWS: usize = 4;

    pub const fn new() -> Self {
        Self {
            windows: UnsafeCell::new([const { None }; Self::MAX_BAR_WINDOWS]),
        }
    }

    /// Registers a mapped window. **Bring-up only.** Returns `false`
    /// when the book is full.
    ///
    /// # Safety
    /// The caller promises each window is added exactly once.
    pub unsafe fn add(&self, phys: u64, len: u64, virt: u64) -> bool {
        // SAFETY: the caller's exclusive promise.
        let windows = unsafe { &mut *self.windows.get() };
        for slot in windows.iter_mut() {
            if slot.is_none() {
                *slot = Some(BarWindow { phys, len, virt });
                return true;
            }
        }
        false
    }

    /// The mapped pointer of the window covering `[paddr, paddr+len)`,
    /// or `None` (the caller refuses — the grant boundary).
    pub fn lookup(&self, paddr: u64, len: u64) -> Option<NonNull<u8>> {
        // SAFETY: read-only after bring-up.
        let windows = unsafe { &*self.windows.get() };
        let mut answer = None;
        for w in windows.iter().flatten() {
            let end = w.phys.checked_add(w.len)?;
            let want = paddr.checked_add(len)?;
            if paddr >= w.phys && want <= end {
                answer = Some((w.virt + (paddr - w.phys)) as *mut u8);
            }
        }
        answer.map(|p| NonNull::new(p).unwrap())
    }
}

// ---------------------------------------------------------------------------
// The mounted Hal state
// ---------------------------------------------------------------------------

/// The mounted state: the slab and the bars. The trait's methods are
/// static — the state is the world's one mount, reached through
/// [`HalMount::net_ref`]; every state access lives in these methods
/// (a macro-expanded body resolves paths at the call site — the
/// private fields must never leak there).
pub struct HalNet<S: ContigSys> {
    pub slab: ContigSlab<S>,
    pub bars: Bars,
}

impl<S: ContigSys> HalNet<S> {
    /// The mounted BAR book (read-only after bring-up) — the MSI-X
    /// wiring's register-file lookup.
    pub fn bars(&self) -> &Bars {
        &self.bars
    }

    /// The core's `dma_alloc`: a zeroed contiguous run.
    pub fn dma_alloc_core(&self, pages: usize) -> (u64, NonNull<u8>) {
        let (cpu, phys) = self
            .slab
            .alloc_zeroed(pages * PAGE as usize)
            .expect("the slab drew empty — the spawn's promise is the pool");
        (phys, NonNull::new(cpu).unwrap())
    }

    /// The core's `mmio_phys_to_virt`: the covering BAR window.
    pub fn mmio_lookup(&self, paddr: u64, len: u64) -> *mut u8 {
        self.bars
            .lookup(paddr, len)
            .expect("a BAR region outside the grants — the transport lied")
            .as_ptr()
    }

    /// The core's `share`: the direct path for slab memory, the
    /// bounce (a copied-out slot) otherwise.
    pub fn share_core(&self, buffer: NonNull<[u8]>, direction: BufferDirection) -> u64 {
        let ptr = buffer.as_ptr() as *mut u8;
        let len = buffer.len();
        if let Some(phys) = self.slab.phys_of_cpu(ptr) {
            return phys; // the direct path: slab-resident
        }
        // The bounce path: a slab slot, the bytes copied out for the
        // device (or left clean — the device writes).
        let (bounce, phys) = self
            .slab
            .alloc_zeroed(len.div_ceil(PAGE as usize) * PAGE as usize)
            .expect("the bounce drew empty");
        if direction == BufferDirection::DriverToDevice {
            // SAFETY: live caller memory into the driver's own
            // mapping.
            unsafe { core::ptr::copy_nonoverlapping(ptr, bounce, len) };
        }
        phys
    }

    /// The core's `unshare`: the direct pair is a no-op, the bounce
    /// pair copies back (`DeviceToDriver`) and recycles the slot.
    pub fn unshare_core(&self, paddr: u64, buffer: NonNull<[u8]>, direction: BufferDirection) {
        let ptr = buffer.as_ptr() as *mut u8;
        let len = buffer.len();
        // The direct pair: the slab's own memory shared unchanged —
        // nothing to copy, nothing to release.
        if let Some(direct) = self.slab.phys_of_cpu(ptr) {
            if direct == paddr {
                return;
            }
        }
        // The bounce pair: copy the device's answer back (or drop
        // the caller's copy-out), return the slot.
        if let Some(bounce) = self.slab.cpu_of_phys(paddr) {
            if direction == BufferDirection::DeviceToDriver {
                // SAFETY: the driver's own mapping into live caller
                // memory.
                unsafe { core::ptr::copy_nonoverlapping(bounce, ptr, len) };
            }
            self.slab.release_run(
                ((bounce as u64 - self.slab.window_va_pub()) / PAGE) as usize,
                len.div_ceil(PAGE as usize),
            );
        }
    }
}

/// The mount: written once at bring-up, read-only after.
pub struct HalMount<S: ContigSys>(UnsafeCell<MaybeUninit<HalNet<S>>>);

// SAFETY: the mount is written once at bring-up (before any core
// call) and read-only after; the trait's static surface is the
// world's single-threaded discipline.
unsafe impl<S: ContigSys> Sync for HalMount<S> {}

impl<S: ContigSys> HalMount<S> {
    pub const fn unmounted() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }

    /// The one mount, before any core call can reach the slab.
    ///
    /// # Safety
    /// The caller promises this is called exactly once, before any
    /// trait access, and never re-mounted.
    pub unsafe fn mount(&self, net: HalNet<S>) {
        // SAFETY: the caller's once-before-any-use promise.
        unsafe { (*self.0.get()).write(net) };
    }

    /// The instance for the trait's static surface.
    ///
    /// # Safety
    /// Only after [`Self::mount`].
    pub unsafe fn net_ref(&self) -> &HalNet<S> {
        unsafe { (*self.0.get()).assume_init_ref() }
    }
}

/// Builds the concrete world type the trait's static surface needs:
/// the `virtio-drivers::Hal` methods receive no state, so the
/// composition routes them through its one mount.
///
/// ```ignore
/// static HAL: HalMount<RealContigSys> = HalMount::unmounted();
/// define_hal!(RealHal, HAL, RealContigSys);
/// ```
#[macro_export]
macro_rules! define_hal {
    ($name:ident, $mount:ident, $sys:ty) => {
        pub struct $name;
        unsafe impl virtio_drivers::Hal for $name {
            fn dma_alloc(
                pages: usize,
                _dir: virtio_drivers::BufferDirection,
            ) -> (virtio_drivers::PhysAddr, core::ptr::NonNull<u8>) {
                // SAFETY: the mount precedes every core call.
                let net = unsafe { $mount.net_ref() };
                net.dma_alloc_core(pages)
            }

            unsafe fn dma_dealloc(
                _p: virtio_drivers::PhysAddr,
                _v: core::ptr::NonNull<u8>,
                _pages: usize,
            ) -> i32 {
                // The run is permanent: the pool has no free, the
                // queues live for the driver's life.
                0
            }

            unsafe fn mmio_phys_to_virt(
                paddr: virtio_drivers::PhysAddr,
                size: usize,
            ) -> core::ptr::NonNull<u8> {
                // SAFETY: the mount precedes every core call.
                let net = unsafe { $mount.net_ref() };
                // SAFETY: the book's pointer is non-null by
                // construction.
                core::ptr::NonNull::new(net.mmio_lookup(paddr, size as u64)).unwrap()
            }

            unsafe fn share(
                buffer: core::ptr::NonNull<[u8]>,
                direction: virtio_drivers::BufferDirection,
            ) -> virtio_drivers::PhysAddr {
                // SAFETY: the mount precedes every core call.
                let net = unsafe { $mount.net_ref() };
                net.share_core(buffer, direction)
            }

            unsafe fn unshare(
                paddr: virtio_drivers::PhysAddr,
                buffer: core::ptr::NonNull<[u8]>,
                direction: virtio_drivers::BufferDirection,
            ) {
                // SAFETY: the mount precedes every core call.
                let net = unsafe { $mount.net_ref() };
                net.unshare_core(paddr, buffer, direction)
            }
        }
    };
}

// ---------------------------------------------------------------------------
// The transport's configuration access
// ---------------------------------------------------------------------------

/// The transport's `ConfigurationAccess` over the ECAM slice grant —
/// the function's own 4 KiB window, fail-closed to its boundary
/// (every foreign function answers the architectural no-device value).
pub struct NicConfig {
    pub window: pci::FunctionWindow,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl NicConfig {
    pub const fn new(window: pci::FunctionWindow, bus: u8, device: u8, function: u8) -> Self {
        Self {
            window,
            bus,
            device,
            function,
        }
    }
}

impl ConfigurationAccess for NicConfig {
    fn read_word(&self, _device_function: DeviceFunction, register_offset: u8) -> u32 {
        // The grant's window answers only its own function; the
        // offset is a byte offset, dword-aligned.
        self.window
            .read32(self.bus, self.device, self.function, register_offset)
    }

    fn write_word(
        &mut self,
        _device_function: DeviceFunction,
        register_offset: u8,
        data: u32,
    ) {
        self.window
            .write32(self.bus, self.device, self.function, register_offset, data)
    }

    // SAFETY: the window is `Copy` (a plain register base) — the
    // clone shares the same authority.
    unsafe fn unsafe_clone(&self) -> Self {
        Self {
            window: self.window,
            bus: self.bus,
            device: self.device,
            function: self.function,
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::cell::RefCell;
    use core::ptr::NonNull;
    use alloc::rc::Rc;
    use virtio_drivers::{BufferDirection, Hal};
    use alloc::vec;
    use alloc::vec::Vec;
    use std::sync::{Mutex, MutexGuard};

    /// The funnel's records (shared — the sys is consumed by the
    /// slab's construction).
    #[derive(Default)]
    struct Records {
        events: Vec<&'static str>,
        /// The run's geometry the draw must match.
        run_phys: u64,
        run_pages: usize,
        /// The real host bytes behind the window (`map`'s claim).
        backing: *mut u8,
        /// (virt, pages) of the CPU map.
        mapped: Option<(u64, u64)>,
        /// The kernel-issued IOVA of the run (deliberately NOT the
        /// phys — the pin that the assignment is the kernel's own).
        issued_iova: u64,
        /// (iova, frame) of the DMA map.
        dma: Option<(u64, u64)>,
    }

    struct FakeContigSys(Rc<RefCell<Records>>);

    impl FakeContigSys {
        fn new(rec: Rc<RefCell<Records>>) -> Self {
            Self(rec)
        }
    }

    impl ContigSys for FakeContigSys {
        fn pool_alloc_order(&self, order: u64) -> Result<u64, u64> {
            let mut rec = self.0.borrow_mut();
            assert_eq!(1usize << order, rec.run_pages, "the draw matches the order");
            rec.events.push("pool_alloc");
            Ok(1)
        }
        fn map(&self, virt: u64, pages: u64, _frame: u64) -> Result<(), u64> {
            let mut rec = self.0.borrow_mut();
            rec.events.push("map");
            assert_eq!(pages as usize, rec.run_pages);
            // The window is real host memory — the slab's CPU window
            // must land at the region's base.
            assert_eq!(virt, rec.backing as u64);
            rec.mapped = Some((virt, pages));
            Ok(())
        }
        fn dma_map(&self, _frame: u64, perms: u64) -> Result<u64, u64> {
            let mut rec = self.0.borrow_mut();
            rec.events.push("dma_map");
            // The kernel assigns: a translated base deliberately
            // distinct from the phys (the IOMMU plane owes no
            // identity mapping — the discipline the slab must keep).
            assert_eq!(perms, 3, "READ | WRITE");
            let iova = rec.issued_iova;
            rec.dma = Some((iova, _frame));
            Ok(iova)
        }
    }

    /// The test's Hal world: a static mount over the fake funnel.
    static TEST_MOUNT: HalMount<FakeContigSys> = HalMount::unmounted();
    crate::define_hal!(TestHal, TEST_MOUNT, FakeContigSys);

    /// The mount is one static world shared by every test in this
    /// module — the test harness runs `#[test]`s on parallel threads,
    /// so the fixture hands each test a lock guard and the world is
    /// strictly one test at a time (the mount's own contract: written
    /// once, read-only after).
    static TEST_WORLD: Mutex<()> = Mutex::new(());

    /// The fixture: a leaked 64-page region is the run — `window_va`
    /// is the region's real address (the slab's CPU pointers land in
    /// real memory). The guard serializes the mount.
    fn fixture()
    -> (
        MutexGuard<'static, ()>,
        Rc<RefCell<Records>>,
        &'static mut [u8],
    ) {
        let guard = TEST_WORLD.lock().unwrap_or_else(|poisoned| {
            poisoned.into_inner()
        });
        let region: &'static mut [u8] =
            std::boxed::Box::leak(vec![0xFF; 64 * PAGE as usize].into_boxed_slice());
        let rec = Rc::new(RefCell::new(Records::default()));
        rec.borrow_mut().run_phys = 0x0000_0000_1000_0000;
        rec.borrow_mut().run_pages = 64;
        rec.borrow_mut().backing = region.as_mut_ptr();
        // The "kernel's" own assignment — deliberately distinct from
        // the run's phys base.
        rec.borrow_mut().issued_iova = 0x0000_0040_0000_0000;
        let sys = FakeContigSys::new(Rc::clone(&rec));
        // SAFETY: the one mount of this fixture (the guard above
        // holds the world for this test's whole body).
        unsafe {
            let slab = ContigSlab::new(sys, 6, region.as_ptr() as u64).unwrap();
            TEST_MOUNT.mount(HalNet {
                slab,
                bars: Bars::new(),
            });
        }
        (guard, rec, region)
    }

    #[test]
    fn the_run_is_wired_across_both_planes() {
        let (_guard, rec, _region) = fixture();
        let rec = rec.borrow();
        assert_eq!(rec.events, vec!["pool_alloc", "map", "dma_map"]);
        let (iova, _frame) = rec.dma.unwrap();
        assert_eq!(iova, rec.issued_iova, "the kernel's own assignment");
        assert_ne!(iova, rec.run_phys, "the IOMMU plane owes no identity mapping");
    }

    #[test]
    fn dma_alloc_is_contiguous_zeroed_and_translated() {
        let (_guard, _rec, _region) = fixture();
        let (phys_a, cpu_a) = TestHal::dma_alloc(2, BufferDirection::Both);
        let (phys_b, cpu_b) = TestHal::dma_alloc(1, BufferDirection::Both);
        // Non-overlapping runs, page-aligned, in the slab.
        assert_ne!(phys_a, phys_b);
        assert!(phys_a + 2 * PAGE <= phys_b || phys_b + PAGE <= phys_a);
        // Zeroed (the core's Dma contract).
        // SAFETY: the runs are the mounted slab's own memory.
        unsafe {
            assert_eq!(*cpu_a.as_ptr(), 0);
            assert_eq!(*cpu_a.as_ptr().add(2 * PAGE as usize - 1), 0);
            assert_eq!(*cpu_b.as_ptr(), 0);
        }
        // The translation round-trips.
        let slab = &unsafe { TEST_MOUNT.net_ref() }.slab;
        assert_eq!(slab.phys_of_cpu(cpu_a.as_ptr()), Some(phys_a));
        assert_eq!(slab.cpu_of_phys(phys_a), Some(cpu_a.as_ptr()));
    }

    #[test]
    fn share_of_slab_memory_is_direct() {
        let (_guard, _rec, _region) = fixture();
        let (phys, cpu) = TestHal::dma_alloc(1, BufferDirection::Both);
        let buffer: NonNull<[u8]> = NonNull::slice_from_raw_parts(cpu, 16);
        // The direct path: the shared address IS the run's translation.
        // SAFETY: the buffer is the slab's own memory.
        let shared = unsafe { TestHal::share(buffer, BufferDirection::DriverToDevice) };
        assert_eq!(shared, phys);
        // The direct pair unshares as a no-op — the next allocation
        // does not reuse the slot (the direct share owns nothing).
        // SAFETY: the direct pair.
        unsafe { TestHal::unshare(shared, buffer, BufferDirection::DriverToDevice) };
        let (phys2, cpu2) = TestHal::dma_alloc(1, BufferDirection::Both);
        assert_ne!(phys2, phys, "the direct pair released nothing");
        let _ = cpu2;
    }

    #[test]
    fn bounce_shares_copy_out_and_unshare_copies_back() {
        let (_guard, _rec, _region) = fixture();
        // A foreign (non-slab) buffer.
        let mut host = vec![0u8; 32];
        host[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let ptr = std::boxed::Box::leak(host.into_boxed_slice()).as_mut_ptr();
        let buffer: NonNull<[u8]> = NonNull::slice_from_raw_parts(
            NonNull::new(ptr).unwrap(),
            32,
        );
        // SAFETY: the buffer is the test's own allocation.
        let shared = unsafe { TestHal::share(buffer, BufferDirection::DriverToDevice) };
        // The bounce landed in the slab.
        let slab = &unsafe { TEST_MOUNT.net_ref() }.slab;
        assert!(shared != 0 && slab.holds(unsafe { TEST_MOUNT.net_ref() }.slab.cpu_of_phys(shared).unwrap()));
        // The bytes were copied out.
        // SAFETY: the bounce is the slab's own mapping.
        let bounce = unsafe { TEST_MOUNT.net_ref().slab.cpu_of_phys(shared).unwrap() };
        unsafe { assert_eq!(*bounce, 1) };
        // The device writes its answer into the bounce; the unshare
        // copies it back to the caller.
        // SAFETY: the bounce is the slab's own mapping.
        unsafe { *bounce.add(3) = 0x42 };
        // SAFETY: the buffer is the test's own allocation.
        unsafe { TestHal::unshare(shared, buffer, BufferDirection::DeviceToDriver) };
        // SAFETY: the buffer is the test's own allocation.
        unsafe { assert_eq!(*ptr.add(3), 0x42) };
        // The slot was recycled: the next bounce takes it again.
        let host2 = vec![0u8; 32];
        let ptr2 = std::boxed::Box::leak(host2.into_boxed_slice()).as_mut_ptr();
        let buffer2: NonNull<[u8]> = NonNull::slice_from_raw_parts(
            NonNull::new(ptr2).unwrap(),
            32,
        );
        // SAFETY: the buffer is the test's own allocation.
        let shared2 = unsafe { TestHal::share(buffer2, BufferDirection::DeviceToDriver) };
        assert_eq!(shared2, shared, "the bounce slot was recycled");
    }

    #[test]
    fn bars_lookup_covers_and_misses() {
        let bars = Bars::new();
        // SAFETY: one add per window.
        unsafe { assert!(bars.add(0x1000, 0x2000, 0x8000)) };
        // SAFETY: one add per window.
        unsafe { assert!(bars.add(0x5000, 0x1000, 0x9000)) };
        // The window's base answers translated.
        let hit = bars.lookup(0x1000, 0x10).unwrap();
        assert_eq!(hit.as_ptr() as u64, 0x8000);
        // An offset inside the window translates by the delta.
        let hit = bars.lookup(0x1080, 0x8).unwrap();
        assert_eq!(hit.as_ptr() as u64, 0x8080);
        // The second window.
        let hit = bars.lookup(0x5000, 0x1000).unwrap();
        assert_eq!(hit.as_ptr() as u64, 0x9000);
        // A span past the window's end misses.
        assert!(bars.lookup(0x3000, 0x2000).is_none());
        assert!(bars.lookup(0x6000, 0x100).is_none());
        assert!(bars.lookup(0x0, 0x10).is_none());
    }

    #[test]
    fn take_run_first_fits_and_recycles() {
        let (_guard, _rec, region) = fixture();
        let rec = Rc::new(RefCell::new(Records::default()));
        rec.borrow_mut().run_pages = 64;
        rec.borrow_mut().run_phys = 0x0000_0000_1000_0000;
        rec.borrow_mut().issued_iova = 0x0000_0040_0000_0000;
        rec.borrow_mut().backing = region.as_mut_ptr();
        let slab = ContigSlab::new(FakeContigSys::new(rec), 6, region.as_ptr() as u64).unwrap();
        // The books are empty: three runs land back to back.
        let a = slab.take_run(2).unwrap();
        let b = slab.take_run(1).unwrap();
        assert_eq!(b, a + 2);
        let c = slab.take_run(1).unwrap();
        assert_eq!(c, a + 3);
        // The run returns to the books; the next take reuses it.
        slab.release_run(a, 2);
        let d = slab.take_run(2).unwrap();
        assert_eq!(d, a);
        // A run too big for the tail refuses (the books' edge).
        assert!(slab.take_run(63).is_none());
    }
}
