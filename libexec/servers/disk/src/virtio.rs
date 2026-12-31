//! The virtio-blk backend: `virtio-drivers` over the nomad kernel.
//!
//! The crate's [`Hal`] is IOMMU-native by design — `share`/`unshare` are
//! documented as "may involve mapping the buffer into an IOMMU", which is
//! exactly the nomad `DMA_ATTACH`/`DMA_MAP`/`DMA_ADDRESS`/`DMA_UNMAP`
//! plane. Two buffer classes arrive at `share`:
//!
//! * **frame windows** — the client's transferred frame mapped by the
//!   frame resolver (the zero-copy data path): the window ledger yields
//!   the frame cap, and the translation is installed per request with
//!   permissions narrowed by the buffer direction (a read-only frame
//!   paired with `DeviceToDriver` is refused upstream by the GIO layer
//!   already);
//! * **driver-internal small buffers** (request headers, status bytes —
//!   stack temporaries of the crate): no frame cap exists for stack
//!   memory, so they ride a small pre-mapped **arena** owned by the
//!   server, copied in and (for `DeviceToDriver`) back out (a
//!   512-byte slot per ride) — the zero-copy data path is untouched.
//!
//! The [`Hal`] trait's methods are associated functions (no `self`), so
//! the state lives in one global slot ([`HAL_STATE`]) — the server is a
//! single-threaded UDI region, which is precisely the serialization the
//! trait's safety contract needs. The real path is QEMU-tested (the
//! house rule for adapters); the geometry it relies on — window ledger,
//! identity-mapped DMA, direction-narrowed permissions — is host-tested
//! through the fake resolver.

use core::ptr::NonNull;

use alloc::vec::Vec;
use spin::Mutex;
use virtio_drivers::{BufferDirection, Hal, PhysAddr};
use virtio_drivers::transport::pci::bus::{ConfigurationAccess, DeviceFunction};

use nomad::cap::{CapHandle, CapKind};
use nomad::dma;
use nomad::SysResult;

use crate::device::{BlockDevice, DeviceError};
use crate::frame::PAGE;

/// The DMA window in the server's own space (disjoint from the frame
/// resolver's [`FRAME_WINDOW`](crate::frame::FRAME_WINDOW) and the link
/// server's scratch).
pub const DMA_WINDOW: u64 = 0x0000_3100_0000_0000;

/// One synchronous request shares a header, up to one page of cached
/// data and a status byte at the same time.
const ARENA_PAGES: usize = 4;
const ARENA_SLOT: usize = PAGE as usize;
const SECTOR_BYTES: usize = 512;

/// One `dma_alloc`'ed region: mapped into the server's own space (the
/// `MEM_MAP` window) **and** translated into the device's IOMMU domain
/// (`DMA_MAP` → the mapping cap; `DMA_ADDRESS` → the iova the virtio
/// descriptors carry — nomad's IOMMU owes no identity mapping, so the
/// iova is the truth, not the phys).
struct DmaRegion {
    virt: u64,
    /// The region's iova (the descriptor-visible address).
    iova: u64,
    pages: u64,
    /// The frame range cap (the allocation's own handle).
    frame: CapHandle,
    /// The DMA mapping cap (the translation's handle).
    map: CapHandle,
}

/// One live per-request translation (`share` class 1): the conveyed
/// frame, its mapping cap and the iova `share` answered — `unshare`
/// finds it by the answered address.
struct LiveDma {
    base: u64,
    map: CapHandle,
}

/// The share state: frame-window ledger (zero-copy class) + the bounce
/// arena (driver-internal class).
pub struct HalState {
    /// The pool the DMA regions draw their frames from (`MEM_ALLOC`).
    pool_cap: CapHandle,
    pool_kind: CapKind,
    /// The registered device (the `DMA_ATTACH`ed handle the
    /// translations steer).
    dev: CapHandle,
    dev_kind: CapKind,
    /// The server's own address-space cap (the `MEM_MAP` window target).
    as_cap: CapHandle,
    next_dma_virt: u64,
    regions: Vec<DmaRegion>,
    /// The live per-request translations (`share` class 1).
    live: Vec<LiveDma>,
    arena_virt: u64,
    /// The arena's iova base.
    arena_iova: u64,
    /// Free arena slots (offsets in bytes).
    arena_free: Vec<u64>,
}

impl HalState {
    /// Brings the share state up: `DMA_ATTACH`es the registered device,
    /// draws the arena from the pool, maps it (own window + IOMMU
    /// translation) and seeds the free list. The frame-window ledger
    /// ([`WINDOWS`]) starts empty — the entry shim publishes live windows
    /// as requests arrive (`track_window`).
    fn new(
        pool_cap: CapHandle,
        pool_kind: CapKind,
        dev: CapHandle,
        dev_kind: CapKind,
        as_cap: CapHandle,
    ) -> Result<Self, ()> {
        // The IOMMU domain exists only after the attach — `DMA_MAP` on
        // an unattached device refuses (the kernel's lazy-domain rule).
        if let SysResult::Err(_) = dma::dma_attach_kind(dev, dev_kind) {
            return Err(());
        }
        let mut state = Self {
            pool_cap,
            pool_kind,
            dev,
            dev_kind,
            as_cap,
            next_dma_virt: DMA_WINDOW,
            regions: Vec::new(),
            live: Vec::new(),
            arena_virt: 0,
            arena_iova: 0,
            arena_free: Vec::new(),
        };
        let (virt, iova) = state.dma_map_new(ARENA_PAGES)?;
        state.arena_virt = virt;
        state.arena_iova = iova;
        state.arena_free = (0..ARENA_PAGES * PAGE as usize)
            .step_by(ARENA_SLOT)
            .map(|off| off as u64)
            .collect();
        Ok(state)
    }

    /// Draws `pages` contiguous frames (`MEM_ALLOC`), maps them for own
    /// access (`MEM_MAP`) and translates them into the device's domain
    /// (`DMA_MAP` + `DMA_ADDRESS` — the iova is whatever the IOMMU
    /// assigned, no identity assumption).
    fn dma_map_new(&mut self, pages: usize) -> Result<(u64, u64), ()> {
        let order = pages.checked_ilog2().ok_or(())?;
        if 1usize << order != pages {
            return Err(());
        }
        let frame = match nomad::mem::mem_alloc_kind(self.pool_cap, self.pool_kind, order as usize) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return Err(()),
        };
        let virt = self.next_dma_virt;
        // The frame is this process's own allocation (Owned); the AS
        // cap is the conveyed birthright (Ref — the kernel's
        // no-fallback rule wants each kind presented as it is).
        if let SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Owned,
            self.as_cap,
            CapKind::Ref,
            virt as usize,
            nomad::cap::Rights::READ.union(nomad::cap::Rights::WRITE),
        ) {
            return Err(());
        }
        let map = match dma::dma_map_kind(
            self.dev,
            self.dev_kind,
            frame,
            CapKind::Owned,
            dma::DMA_READ | dma::DMA_WRITE,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return Err(()),
        };
        let iova = match dma::dma_address(map) {
            SysResult::Ok(a) => a as u64,
            SysResult::Err(_) => return Err(()),
        };
        self.next_dma_virt = virt + (pages as u64) * PAGE;
        self.regions.push(DmaRegion {
            virt,
            iova,
            pages: pages as u64,
            frame,
            map,
        });
        // Zero the region through the own-space window (the Hal contract).
        // SAFETY: the window is freshly mapped and private to the server.
        unsafe {
            core::ptr::write_bytes(virt as *mut u8, 0, (pages as u64 * PAGE) as usize)
        };
        Ok((virt, iova))
    }
}

/// One live frame window: `(virt, len, frame_cap, phys, pages)`.
pub type LiveWindow = (u64, u64, u64, u64, u64);

/// The resolver's live frame windows — the zero-copy share class's
/// ledger. Its own lock, not [`HAL_STATE`]'s: the entry shim publishes
/// and unpublishes around every device call without touching the Hal's
/// bring-up state, and the host tests assert the publication (the Hal
/// itself only comes up through real syscalls — QEMU territory).
static WINDOWS: Mutex<Vec<LiveWindow>> = Mutex::new(Vec::new());

/// The window containing `vaddr`, if a live one covers it.
fn window_of(vaddr: usize) -> Option<LiveWindow> {
    WINDOWS
        .lock()
        .iter()
        .find(|(virt, len, _, _, _)| vaddr >= *virt as usize && vaddr < (virt + *len) as usize)
        .copied()
}

/// The live-window ledger (diagnostics and the host tests' assertion
/// hook).
pub fn windows_ledger() -> alloc::vec::Vec<LiveWindow> {
    WINDOWS.lock().clone()
}

/// The global slot the associated-function [`Hal`] reads.
static HAL_STATE: Mutex<Option<HalState>> = Mutex::new(None);

/// Mapped PCI BAR spans `(phys, len, va)` for `VirtioHal::mmio_phys_to_virt`.
static BAR_MAP: Mutex<Vec<(u64, u64, u64)>> = Mutex::new(Vec::new());

/// Registers a mapped BAR window so `mmio_phys_to_virt` resolves it.
pub fn register_bar(phys: u64, len: u64, va: u64) {
    BAR_MAP.lock().push((phys, len, va));
}

/// Resolves `[paddr, paddr + size)` inside registered BAR windows.
pub fn lookup_bar(paddr: u64, size: usize) -> Option<u64> {
    let end = paddr.checked_add(size as u64)?;
    BAR_MAP.lock().iter().find_map(|&(phys, len, va)| {
        let bar_end = phys.checked_add(len)?;
        if paddr >= phys && end <= bar_end {
            Some(va + (paddr - phys))
        } else {
            None
        }
    })
}

/// Registers the share state (the bring-up path calls this once, before
/// any virtio device is constructed): `pool` draws the DMA regions, `dev`
/// (the registered, `DMA_ATTACH`ed device) steers the translations,
/// `as_cap` maps them into the server's own space.
pub fn init_hal_kinds(
    pool: CapHandle,
    pool_kind: CapKind,
    dev: CapHandle,
    dev_kind: CapKind,
    as_cap: CapHandle,
) -> Result<(), ()> {
    let state = HalState::new(pool, pool_kind, dev, dev_kind, as_cap)?;
    *HAL_STATE.lock() = Some(state);
    Ok(())
}

/// Registers the share state using `Owned` capability kinds.
pub fn init_hal(pool: CapHandle, dev: CapHandle, as_cap: CapHandle) -> Result<(), ()> {
    init_hal_kinds(pool, CapKind::Owned, dev, CapKind::Owned, as_cap)
}

/// Publishes a live frame window to the share ledger — the entry shim's
/// call, right after the resolver mapped it; the device's DMA (the
/// Hal's `share`) finds the window here by vaddr.
pub fn track_window(virt: u64, len: u64, cap: u64, phys: u64, pages: u64) {
    WINDOWS.lock().push((virt, len, cap, phys, pages));
}

/// Unpublishes the window at `virt` (the entry shim's call, before the
/// resolver releases the mapping).
pub fn untrack_window(virt: u64) {
    WINDOWS.lock().retain(|(v, _, _, _, _)| *v != virt);
}

/// `virtio_drivers::Hal` over the funnel. Errors are `i32 != 0` (the
/// crate's convention); the specifics surface in server logs, not the ABI.
unsafe impl Hal for crate::virtio::VirtioHal {
    fn dma_alloc(pages: usize, _direction: BufferDirection) -> (PhysAddr, NonNull<u8>) {
        let mut state = HAL_STATE.lock();
        let Some(state) = state.as_mut() else {
            return (0, NonNull::dangling());
        };
        match state.dma_map_new(pages) {
            // The "PhysAddr" the crate's descriptors carry is the IOVA —
            // the device-visible address (nomad's IOMMU translation).
            Ok((virt, iova)) => (
                iova,
                // SAFETY: the window is freshly mapped, page-aligned, and
                // private to the server until dealloc.
                NonNull::new(virt as *mut u8).expect("nonzero window base"),
            ),
            Err(()) => (0, NonNull::dangling()),
        }
    }

    unsafe fn dma_dealloc(paddr: PhysAddr, vaddr: NonNull<u8>, pages: usize) -> i32 {
        let mut state = HAL_STATE.lock();
        let Some(state) = state.as_mut() else {
            return 1;
        };
        let Some(index) = state.regions.iter().position(|r| r.iova == paddr) else {
            return 1;
        };
        let region = state.regions.remove(index);
        if region.pages != pages as u64 || vaddr.as_ptr() as u64 != region.virt {
            // The books must close with the numbers they opened with —
            // both the page count and the mapping the caller hands back.
            state.regions.push(region);
            return 1;
        }
        // The translation first, then the own-space window, then the
        // frames back to the pool (the kernel's teardown order).
        if let SysResult::Err(_) = dma::dma_unmap(region.map) {
            return 1;
        }
        // The unmap presents the AS cap as its Ref kind (the conveyed
        // birthright — the kernel's no-fallback rule).
        if let SysResult::Err(_) = nomad::mem::mem_unmap_kind(
            state.as_cap,
            CapKind::Ref,
            region.virt as usize,
            (region.pages * PAGE) as usize,
        ) {
            return 1;
        }
        if let SysResult::Err(_) = nomad::cap::cap_destroy_owned(region.frame) {
            return 1;
        }
        0
    }

    unsafe fn mmio_phys_to_virt(paddr: PhysAddr, size: usize) -> NonNull<u8> {
        let va = lookup_bar(paddr as u64, size).expect("disk: unmapped MMIO BAR");
        // SAFETY: `lookup_bar` verified `[paddr, paddr + size)` lies inside
        // a mapped BAR window established at bring-up.
        unsafe { NonNull::new_unchecked(va as *mut u8) }
    }

    unsafe fn share(buffer: NonNull<[u8]>, direction: BufferDirection) -> PhysAddr {
        let vaddr = buffer.as_ptr() as *mut u8 as usize;
        let len = buffer.len();
        let mut state = HAL_STATE.lock();
        let Some(state) = state.as_mut() else {
            return 0;
        };

        // Class 1: a live frame window — the zero-copy path. The nomad
        // `DMA_MAP` translates the **whole frame range** (no sub-window
        // verb — the old kernel's page-span mapping has no counterpart;
        // PORT.md's gap table carries "DMA sub-window"), so the grant is
        // the frame the caller conveyed — exactly the GIO wire's
        // "range sized to the transfer" contract. Permissions narrow by
        // the buffer direction.
        if let Some((virt, _, cap, _phys, _pages)) = window_of(vaddr) {
            if len == 0 {
                return 0;
            }
            let offset = (vaddr - virt as usize) as u64;
            let perms = match direction {
                BufferDirection::DriverToDevice => dma::DMA_READ,
                BufferDirection::DeviceToDriver => dma::DMA_WRITE,
                BufferDirection::Both => dma::DMA_READ | dma::DMA_WRITE,
            };
            let frame = CapHandle(cap as usize);
            let map = match dma::dma_map_kind(state.dev, state.dev_kind, frame, CapKind::Ref, perms) {
                SysResult::Ok(h) => CapHandle(h),
                SysResult::Err(_) => return 0,
            };
            let iova = match dma::dma_address(map) {
                SysResult::Ok(a) => a as u64,
                SysResult::Err(_) => return 0,
            };
            state.live.push(LiveDma { base: iova + offset, map });
            return iova + offset;
        }

        // Class 2: driver-internal small buffer — the bounce arena.
        if len > ARENA_SLOT {
            return 0;
        }
        let Some(slot) = state.arena_free.pop() else {
            return 0;
        };
        // SAFETY: the slot is inside the arena window, private to the
        // server; `buffer` points at `len` readable bytes per the trait
        // contract.
        unsafe {
            core::ptr::copy_nonoverlapping(
                buffer.as_ptr() as *const u8,
                (state.arena_virt + slot) as *mut u8,
                len,
            );
        }
        state.arena_iova + slot
    }

    unsafe fn unshare(paddr: PhysAddr, buffer: NonNull<[u8]>, direction: BufferDirection) {
        let mut state = HAL_STATE.lock();
        let Some(state) = state.as_mut() else {
            return;
        };
        // Arena slots: copy the device's answer back, then free the slot.
        if paddr >= state.arena_iova
            && paddr < state.arena_iova + (ARENA_PAGES * PAGE as usize) as u64
        {
            let slot = paddr - state.arena_iova;
            if matches!(direction, BufferDirection::DeviceToDriver | BufferDirection::Both) {
                let len = buffer.len();
                // SAFETY: the buffer points at `len` writable bytes; the
                // arena window is private to the server.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (state.arena_virt + slot) as *const u8,
                        buffer.as_ptr() as *mut u8,
                        len,
                    );
                }
            }
            state.arena_free.push(slot);
            return;
        }
        // Frame windows: drop the per-request translation `share`
        // installed — found by the answered address (the base it
        // returned), torn down by the mapping cap.
        if let Some(index) = state.live.iter().position(|l| l.base == paddr) {
            let live = state.live.remove(index);
            let _ = dma::dma_unmap(live.map);
        }
    }
}

/// Marker type for the [`Hal`] impl above (the trait is static; the state
/// lives in [`HAL_STATE`]).
pub struct VirtioHal;

/// The ECAM configuration-space access: reads and writes 4-byte words
/// through the server's ECAM window grant (the window is identity-mapped
/// at bring-up; the offset math is the PCIe ECAM layout).
#[derive(Clone, Copy)]
pub struct EcamConfigAccess {
    /// The ECAM window's mapped VA base.
    pub base: u64,
    /// The bus range the window covers (ignored when `slice` is true).
    pub bus_range: u8,
    /// True when `base` maps a single function's 4 KiB ECAM slice.
    pub slice: bool,
}

impl EcamConfigAccess {
    fn reg_offset(&self, device_function: DeviceFunction, register_offset: u8) -> Option<u64> {
        if self.slice {
            return Some(register_offset as u64);
        }
        if device_function.bus > self.bus_range {
            return None;
        }
        Some(
            ((device_function.bus as u64) << 20)
                | ((device_function.device as u64) << 15)
                | ((device_function.function as u64) << 12)
                | register_offset as u64,
        )
    }

    /// Enables the device: the command register gains `MEMORY |
    /// BUS_MASTER` (the crate demands pre-allocated, **enabled** BARs —
    /// QEMU's firmware assigns the BAR addresses, the enable is ours;
    /// BAR *reassignment* policy belongs to the pci-enum bus bridge
    /// module later, not to a device server).
    pub fn enable_device(&mut self, device_function: DeviceFunction) {
        const PCI_COMMAND: u8 = 0x04;
        const COMMAND_MEMORY: u32 = 1 << 1;
        const COMMAND_BUS_MASTER: u32 = 1 << 2;
        let cmd = self.read_word(device_function, PCI_COMMAND);
        self.write_word(device_function, PCI_COMMAND, cmd | COMMAND_MEMORY | COMMAND_BUS_MASTER);
    }

    /// Reads BAR0's firmware-assigned base (the common-config BAR for
    /// modern virtio-pci; the crate reads the capability list itself —
    /// this is for diagnostics and for the future BAR-frame grants).
    pub fn bar0_base(&self, device_function: DeviceFunction) -> u64 {
        const PCI_BAR0: u8 = 0x10;
        (self.read_word(device_function, PCI_BAR0) & !0xF) as u64
    }
}

impl ConfigurationAccess for EcamConfigAccess {
    fn read_word(&self, device_function: DeviceFunction, register_offset: u8) -> u32 {
        let Some(offset) = self.reg_offset(device_function, register_offset) else {
            return u32::MAX;
        };
        // SAFETY: the ECAM window is device memory mapped at bring-up; a
        // 4-byte aligned config read is architecturally safe.
        unsafe { ((self.base + offset) as *const u32).read_volatile() }
    }

    fn write_word(&mut self, device_function: DeviceFunction, register_offset: u8, data: u32) {
        let Some(offset) = self.reg_offset(device_function, register_offset) else {
            return;
        };
        // SAFETY: see `read_word`; config-space writes are part of the
        // device authority the server holds.
        unsafe { ((self.base + offset) as *mut u32).write_volatile(data) }
    }

    unsafe fn unsafe_clone(&self) -> Self {
        // SAFETY: the instance only reads read-only fields in the crate's
        // enumeration paths; our access is volatile on either copy.
        *self
    }
}

/// The virtio-blk device behind the [`BlockDevice`](crate::device::BlockDevice)
/// seam. Construction runs the full virtio negotiation (the PCI device's
/// BARs must already be allocated — the bring-up path's job).
pub struct VirtioBlkDevice {
    inner: virtio_drivers::device::blk::VirtIOBlk<
        VirtioHal,
        crate::platform::PlatformTransport<virtio_drivers::transport::pci::PciTransport>,
    >,
    read_buffer: Vec<u8>,
}

impl VirtioBlkDevice {
    /// Brings the device up: `device_function` names the virtio-blk PCI
    /// function, `ecam` the configuration window. The device is enabled
    /// here (MEMORY | BUS_MASTER through the config space).
    pub fn bring_up(
        device_function: DeviceFunction,
        ecam: EcamConfigAccess,
    ) -> Result<Self, ()> {
        let mut ecam = ecam;
        ecam.enable_device(device_function);
        let mut root =
            virtio_drivers::transport::pci::bus::PciRoot::new(ecam);
        let transport = virtio_drivers::transport::pci::PciTransport::new::<VirtioHal, EcamConfigAccess>(
            &mut root,
            device_function,
        )
        .map_err(|_| ())?;
        let inner = virtio_drivers::device::blk::VirtIOBlk::new(
            crate::platform::PlatformTransport::new(transport),
        )
        .map_err(|_| ())?;
        Ok(Self { inner, read_buffer: Vec::new() })
    }

    fn first_sector(&self, lba: u64, len: usize) -> Result<usize, DeviceError> {
        let blocks = (len / SECTOR_BYTES) as u64;
        if !len.is_multiple_of(SECTOR_BYTES)
            || !lba.checked_add(blocks).is_some_and(|end| end <= self.inner.capacity())
        {
            return Err(DeviceError::Io);
        }
        usize::try_from(lba).map_err(|_| DeviceError::Io)
    }
}

fn read_chunks(
    sector: usize,
    out: &mut [u8],
    mut read: impl FnMut(usize, &mut [u8]) -> Result<(), DeviceError>,
) -> Result<(), DeviceError> {
    for (index, chunk) in out.chunks_mut(ARENA_SLOT).enumerate() {
        read(sector + index * (ARENA_SLOT / SECTOR_BYTES), chunk)?;
    }
    Ok(())
}

fn read_staged(
    out: &mut [u8],
    scratch: &mut Vec<u8>,
    read: impl FnOnce(&mut [u8]) -> Result<(), DeviceError>,
) -> Result<(), DeviceError> {
    scratch.try_reserve_exact(out.len().saturating_sub(scratch.len()))
        .map_err(|_| DeviceError::Io)?;
    scratch.resize(out.len(), 0);
    read(scratch)?;
    out.copy_from_slice(scratch);
    Ok(())
}

fn write_chunks(
    sector: usize,
    bytes: &[u8],
    mut write: impl FnMut(usize, &[u8]) -> Result<(), DeviceError>,
) -> Result<(), DeviceError> {
    for (index, chunk) in bytes.chunks(ARENA_SLOT).enumerate() {
        let written = index * (ARENA_SLOT / SECTOR_BYTES);
        if write(sector + written, chunk).is_err() {
            return Err(DeviceError::IncompleteWrite {
                written: written as u64,
                uncertain: (chunk.len() / SECTOR_BYTES) as u64,
            });
        }
    }
    Ok(())
}

impl BlockDevice for VirtioBlkDevice {
    fn info(&self) -> gio::DeviceInfo {
        gio::DeviceInfo {
            // `capacity` counts 512-byte sectors (the virtio-blk unit).
            lba_count: self.inner.capacity(),
            block_size: SECTOR_BYTES as u64,
            media_ro: self.inner.readonly(),
        }
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        let mut scratch = core::mem::take(&mut self.read_buffer);
        let result = read_staged(buf, &mut scratch, |scratch| self.read_into_scratch(lba, scratch));
        self.read_buffer = scratch;
        result
    }

    fn read_into_scratch(&mut self, lba: u64, scratch: &mut [u8]) -> Result<(), DeviceError> {
        let sector = self.first_sector(lba, scratch.len())?;
        read_chunks(sector, scratch, |sector, chunk| {
            self.inner.read_blocks(sector, chunk).map_err(|_| DeviceError::Io)
        })
    }

    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        if self.inner.readonly() {
            return Err(DeviceError::Io);
        }
        let sector = self.first_sector(lba, buf.len())?;
        write_chunks(sector, buf, |sector, chunk| {
            self.inner.write_blocks(sector, chunk).map_err(|_| DeviceError::Io)
        })
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        self.inner
            .flush()
            .map_err(|_| DeviceError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::BlockCache;
    use crate::device::MemDevice;
    use crate::server::{ClientBuffer, Volume};

    const FRAGMENT: usize = ARENA_SLOT / SECTOR_BYTES;

    struct ChunkedDevice {
        media: MemDevice,
        read_buffer: Vec<u8>,
        fail_read_at: Option<usize>,
        fail_write_at: Option<usize>,
        fail_flush: bool,
        flushes: usize,
        reads: Vec<(usize, usize)>,
    }

    impl ChunkedDevice {
        fn new() -> Self {
            Self::with_blocks(64)
        }

        fn with_blocks(blocks: u64) -> Self {
            let mut media = MemDevice::new(blocks, SECTOR_BYTES as u64, false);
            media.fill(0x10);
            Self {
                media,
                read_buffer: Vec::new(),
                fail_read_at: None,
                fail_write_at: None,
                fail_flush: false,
                flushes: 0,
                reads: Vec::new(),
            }
        }
    }

    impl BlockDevice for ChunkedDevice {
        fn info(&self) -> gio::DeviceInfo {
            self.media.info()
        }

        fn read(&mut self, lba: u64, out: &mut [u8]) -> Result<(), DeviceError> {
            let mut scratch = core::mem::take(&mut self.read_buffer);
            let result = read_staged(out, &mut scratch, |scratch| self.read_into_scratch(lba, scratch));
            self.read_buffer = scratch;
            result
        }

        fn read_into_scratch(&mut self, lba: u64, scratch: &mut [u8]) -> Result<(), DeviceError> {
            read_chunks(lba as usize, scratch, |sector, chunk| {
                self.reads.push((sector, chunk.len() / SECTOR_BYTES));
                self.media.read(sector as u64, chunk)?;
                if self.fail_read_at == Some(sector) {
                    return Err(DeviceError::Io);
                }
                Ok(())
            })
        }

        fn write(&mut self, lba: u64, bytes: &[u8]) -> Result<(), DeviceError> {
            write_chunks(lba as usize, bytes, |sector, chunk| {
                if self.fail_write_at == Some(sector) {
                    // An errored command may have changed some sectors.
                    self.media.write(sector as u64, &chunk[..SECTOR_BYTES])?;
                    return Err(DeviceError::Io);
                }
                self.media.write(sector as u64, chunk)
            })
        }

        fn flush(&mut self) -> Result<(), DeviceError> {
            self.flushes += 1;
            if self.fail_flush { Err(DeviceError::Io) } else { self.media.flush() }
        }
    }

    #[test]
    fn read_failure_in_second_fragment_keeps_the_client_frame_intact() {
        let mut device = ChunkedDevice::new();
        let mut direct = [0xaa; ARENA_SLOT + SECTOR_BYTES];
        device.fail_read_at = Some(FRAGMENT);
        assert_eq!(device.read(0, &mut direct), Err(DeviceError::Io));
        assert_eq!(direct, [0xaa; ARENA_SLOT + SECTOR_BYTES]);
        device.reads.clear();
        device.fail_read_at = Some(FRAGMENT + 1);
        let mut volume = Volume::new(BlockCache::without_readahead(device, 32)).unwrap();
        // One hit before the remaining miss run. The backing device
        // fills both fragments before reporting an error on the second.
        volume.device_mut().write(0, &[0x22; SECTOR_BYTES]).unwrap();
        let mut frame = [0xaa; (FRAGMENT + 2) * SECTOR_BYTES];
        let req = gio::Request {
            opcode: gio::GIO_OP_READ,
            tag: 7,
            lba: 0,
            count: (FRAGMENT + 2) as u64,
            frame_cap: gio::VOID_CAP,
        };
        let reply = volume.serve(req, Some(ClientBuffer { bytes: &mut frame, read_only: false }));
        assert_eq!(reply, gio::Reply::err(7, gio::GIO_E_IO));
        assert_eq!(frame, [0xaa; (FRAGMENT + 2) * SECTOR_BYTES]);
        assert_eq!(volume.device_mut().device_mut().reads, [(1, FRAGMENT), (FRAGMENT + 1, 1)]);

        volume.device_mut().device_mut().fail_read_at = None;
        let reply = volume.serve(req, Some(ClientBuffer { bytes: &mut frame, read_only: false }));
        assert_eq!(reply, gio::Reply::transferred(7, req.count));
        assert_eq!(&frame[..SECTOR_BYTES], &[0x22; SECTOR_BYTES]);
        assert!(frame[SECTOR_BYTES..].iter().all(|&byte| byte == 0x10));
    }

    #[test]
    fn large_cached_read_does_not_allocate_a_virtio_staging_buffer() {
        const BYTES: usize = 256 * 1024;
        const BLOCKS: u64 = (BYTES / SECTOR_BYTES) as u64;
        let mut volume = Volume::new(BlockCache::new(ChunkedDevice::with_blocks(BLOCKS), 256)).unwrap();
        let mut frame = alloc::vec![0xaa; BYTES];
        let req = gio::Request {
            opcode: gio::GIO_OP_READ,
            tag: 8,
            lba: 0,
            count: BLOCKS,
            frame_cap: gio::VOID_CAP,
        };
        let reply = volume.serve(req, Some(ClientBuffer { bytes: &mut frame, read_only: false }));
        assert_eq!(reply, gio::Reply::transferred(8, BLOCKS));
        assert!(frame.iter().all(|&byte| byte == 0x10));
        let device = volume.device_mut().device_mut();
        assert_eq!(device.reads.len(), BYTES / ARENA_SLOT);
        assert_eq!(device.read_buffer.capacity(), 0);
    }

    #[test]
    fn partial_fua_reconciles_confirmed_uncertain_and_untouched_blocks() {
        let mut cache = BlockCache::without_readahead(ChunkedDevice::new(), 32);
        let first = 4;
        let failed = first + FRAGMENT as u64;
        let suffix = failed + FRAGMENT as u64;
        let mut out = [0; 2 * ARENA_SLOT + SECTOR_BYTES];
        let data = [0x55; 2 * ARENA_SLOT + SECTOR_BYTES];
        cache.read(first, &mut out).unwrap();
        cache.write(failed + 1, &[0x33; SECTOR_BYTES]).unwrap();
        cache.write(1, &[0x44; SECTOR_BYTES]).unwrap();
        cache.device_mut().fail_write_at = Some(failed as usize);
        assert_eq!(
            cache.write_fua(first, &data),
            Err(DeviceError::IncompleteWrite { written: FRAGMENT as u64, uncertain: FRAGMENT as u64 })
        );
        assert_eq!(cache.device_mut().flushes, 0);

        cache.device_mut().reads.clear();
        cache.read(first, &mut out).unwrap();
        assert_eq!(cache.device_mut().reads, [(failed as usize, FRAGMENT)]);
        let mut on_disk = [0; 2 * ARENA_SLOT + SECTOR_BYTES];
        cache.device_mut().media.read(first, &mut on_disk).unwrap();
        assert_eq!(out, on_disk);
        assert!(out[..ARENA_SLOT + SECTOR_BYTES].iter().all(|&byte| byte == 0x55));
        assert_eq!(&out[ARENA_SLOT + SECTOR_BYTES..ARENA_SLOT + 2 * SECTOR_BYTES], &[0x33; SECTOR_BYTES]);
        let mut block = [0; SECTOR_BYTES];
        cache.device_mut().media.read(suffix, &mut block).unwrap();
        assert_eq!(block, [0x10; SECTOR_BYTES]);

        cache.device_mut().fail_write_at = None;
        cache.device_mut().fail_flush = true;
        assert_eq!(
            cache.write_fua(first, &data),
            Err(DeviceError::IncompleteWrite { written: (2 * FRAGMENT + 1) as u64, uncertain: 0 })
        );
        cache.read(first, &mut out).unwrap();
        assert_eq!(out, data);
        cache.device_mut().fail_flush = false;
        cache.write_fua(first, &data).unwrap();
        assert_eq!(cache.device_mut().flushes, 2);
        cache.device_mut().media.read(first, &mut on_disk).unwrap();
        assert_eq!(on_disk, data);
        cache.device_mut().media.read(1, &mut block).unwrap();
        assert_eq!(block, [0x10; SECTOR_BYTES]);
    }

    #[test]
    fn bar_lookup_resolves_mapped_offsets_and_rejects_unmapped() {
        register_bar(0xFE00_0000, 0x4000, 0x2000_0000);
        assert_eq!(lookup_bar(0xFE00_0000, 4), Some(0x2000_0000));
        assert_eq!(lookup_bar(0xFE00_3FFC, 4), Some(0x2000_3FFC));
        assert_eq!(lookup_bar(0xFE00_4000, 4), None);
        assert_eq!(lookup_bar(0xFDFF_FFFC, 8), None);
    }
}
