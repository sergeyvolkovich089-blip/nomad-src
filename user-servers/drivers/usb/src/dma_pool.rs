//! DMA memory for CrabUSB: a growing set of `DmaSlab`s. One slab is a
//! single 64-page range (its free map is one bitmask word). The xHC's
//! scratchpad, every device context and every endpoint ring come out of
//! this pool, so one slab is not enough once several devices are attached.
//! The pool adds slabs on demand, and each slab gets the next window.

use alloc::boxed::Box;
use core::{alloc::Layout, cell::UnsafeCell, num::NonZeroUsize, ptr::NonNull};

use dma_api::{DmaAllocHandle, DmaConstraints, DmaDirection, DmaError, DmaMapHandle, DmaOp};
use drv_usb::dma_slab::{DMA_ARENA, DMA_WINDOW, DmaSlab, RealSlabSys};

const PAGE: usize = 4096;
const SLAB_PAGES: usize = 64;
const SLAB_BYTES: usize = SLAB_PAGES * PAGE;
/// 4 MiB of DMA memory at most.
const MAX_SLABS: usize = 16;

type Slab = DmaSlab<RealSlabSys>;

pub struct DmaPool {
    pool: u64,
    as_cap: u64,
    device: u64,
    slabs: UnsafeCell<[Option<&'static Slab>; MAX_SLABS]>,
}

// SAFETY: the driver is single-threaded, like the slabs it holds.
unsafe impl Sync for DmaPool {}
unsafe impl Send for DmaPool {}

impl DmaPool {
    /// Draws the first slab now, so a pool without memory fails at start.
    pub fn new(pool: u64, as_cap: u64, device: u64) -> Result<Self, u64> {
        let dma = Self { pool, as_cap, device, slabs: UnsafeCell::new([None; MAX_SLABS]) };
        dma.grow()?;
        Ok(dma)
    }

    fn slabs(&self) -> impl Iterator<Item = &'static Slab> + '_ {
        // SAFETY: single-threaded; `grow` only fills empty entries and
        // never runs while this iterator is alive (callers finish first).
        unsafe { (*self.slabs.get()).iter().map_while(|slab| *slab) }
    }

    fn grow(&self) -> Result<&'static Slab, u64> {
        // SAFETY: single-threaded, and no iterator from `slabs` is live.
        let slabs = unsafe { &mut *self.slabs.get() };
        let index = slabs.iter().position(Option::is_none).ok_or(0u64)?;
        let sys = RealSlabSys::new_conveyed(self.pool, self.as_cap, self.device);
        let window = DMA_WINDOW + (index * SLAB_BYTES) as u64;
        let slab = Box::leak(Box::new(DmaSlab::new(sys, SLAB_PAGES, DMA_ARENA, window)?));
        slabs[index] = Some(slab);
        Ok(slab)
    }

    /// The slab whose CPU window holds `address`.
    fn owner(&self, address: NonNull<u8>) -> Option<&'static Slab> {
        let offset = (address.as_ptr() as u64).checked_sub(DMA_WINDOW)? as usize;
        // SAFETY: as in `slabs`.
        unsafe { (*self.slabs.get()).get(offset / SLAB_BYTES).copied().flatten() }
    }

    /// The first slab that can satisfy `attempt`, growing the pool once
    /// every present slab is full.
    fn first<R>(&self, mut attempt: impl FnMut(&'static Slab) -> Option<R>) -> Option<R> {
        if let Some(result) = self.slabs().find_map(&mut attempt) {
            return Some(result);
        }
        // Larger requests than one slab never fit; do not grow for them.
        attempt(self.grow().ok()?)
    }
}

impl DmaOp for DmaPool {
    fn page_size(&self) -> usize {
        PAGE
    }

    unsafe fn alloc_contiguous(&self, constraints: DmaConstraints, layout: Layout) -> Option<DmaAllocHandle> {
        if layout.size() > SLAB_BYTES {
            return None;
        }
        // SAFETY: forwarded to a slab with the caller's contract.
        self.first(|slab| unsafe { slab.alloc_contiguous(constraints, layout) })
    }

    unsafe fn dealloc_contiguous(&self, handle: DmaAllocHandle) {
        if let Some(slab) = self.owner(handle.as_ptr()) {
            // SAFETY: the handle came from this slab.
            unsafe { slab.dealloc_contiguous(handle) }
        }
    }

    unsafe fn alloc_coherent(&self, constraints: DmaConstraints, layout: Layout) -> Option<DmaAllocHandle> {
        if layout.size() > SLAB_BYTES {
            return None;
        }
        // SAFETY: forwarded to a slab with the caller's contract.
        self.first(|slab| unsafe { slab.alloc_coherent(constraints, layout) })
    }

    unsafe fn dealloc_coherent(&self, handle: DmaAllocHandle) -> Result<(), DmaError> {
        match self.owner(handle.as_ptr()) {
            // SAFETY: the handle came from this slab.
            Some(slab) => unsafe { slab.dealloc_coherent(handle) },
            None => Ok(()),
        }
    }

    unsafe fn map_streaming(
        &self,
        constraints: DmaConstraints,
        addr: NonNull<u8>,
        size: NonZeroUsize,
        direction: DmaDirection,
    ) -> Result<DmaMapHandle, DmaError> {
        if size.get() > SLAB_BYTES {
            return Err(DmaError::NoMemory);
        }
        let mut failure = DmaError::NoMemory;
        // SAFETY: forwarded to a slab with the caller's contract.
        self.first(|slab| match unsafe { slab.map_streaming(constraints, addr, size, direction) } {
            Ok(handle) => Some(handle),
            Err(error) => {
                failure = error;
                None
            }
        })
        .ok_or(failure)
    }

    unsafe fn unmap_streaming(&self, handle: DmaMapHandle) {
        let Some(bounce) = handle.bounce_ptr() else { return };
        if let Some(slab) = self.owner(bounce) {
            // SAFETY: the bounce came from this slab.
            unsafe { slab.unmap_streaming(handle) }
        }
    }

    fn flush(&self, addr: NonNull<u8>, size: usize) {
        if let Some(slab) = self.owner(addr) {
            slab.flush(addr, size);
        }
    }

    fn invalidate(&self, addr: NonNull<u8>, size: usize) {
        if let Some(slab) = self.owner(addr) {
            slab.invalidate(addr, size);
        }
    }

    fn flush_invalidate(&self, addr: NonNull<u8>, size: usize) {
        if let Some(slab) = self.owner(addr) {
            slab.flush_invalidate(addr, size);
        }
    }
}
