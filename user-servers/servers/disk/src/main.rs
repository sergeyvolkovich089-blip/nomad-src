//! The IOServer.Disk composition root — the runnable server binary
//! (`--features boot`, target `x86_64-unknown-none`).
//!
//! Everything here is composition: the layers (GIO dispatcher, device
//! seam, virtio backend, frame resolver, run loop) live in the library;
//! this file only wires the birthright authority to them and runs the
//! loop. The binary follows the workspace convention — thin composition
//! over a tested library (the mirror of `arch/x86-boot` over the kernel).
//!
//! ## The birthright tranche (the port's boot protocol)
//!
//! The loader bakes the server's authority into one page (the boot
//! tranche, `nomad::tranche`) and passes its VA as `arg0` (the
//! `TASK_CTX_REGS` start arguments; `arg1` carries the self-AS handle):
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (windows, mappings) |
//! | `ROLE_DOORBELL` | the GIO service channel (the loop parks here) |
//! | `ROLE_POOL` | the DMA/heap pool (`MEM_ALLOC`) |
//! | `ROLE_MMIO[0]` | the function's ECAM config slice (loader order) |
//! | `ROLE_MMIO[1..]` | the device's BAR frames (badge = phys base) |
//!
//! The tranche's `ROLE_MMIO` order **is** the manifest's truth (config
//! window first, then BARs) — the old `pick_ecam` heuristics (positional
//! scans, span guessing) are gone: the loader says what each frame is,
//! the server believes it.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};
use ioserver_disk::cache::BlockCache;
use ioserver_disk::frame::FrameResolverReal;
use ioserver_disk::server::Volume;
use ioserver_disk::virtio::{EcamConfigAccess, VirtioBlkDevice};
use ioserver_disk::shim::run;
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::SysResult;

/// The smoke's heap: a static bump arena (the pool-backed GlobalAlloc
/// seam is the follow-up; 256 KiB covers the server's own tables).
const HEAP_SIZE: usize = 256 * 1024;

struct Bump {
    offset: AtomicUsize,
    arena: UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: the arena is accessed only through the atomic-offset bump.
unsafe impl Sync for Bump {}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the arena raw pointer is dereferenced only here, under
        // the atomic-offset bump: single-owner mutation, no aliasing.
        unsafe {
            let arena = &mut *self.arena.get();
            let align = layout.align().max(1);
            let mut old = self.offset.load(Ordering::Relaxed);
            loop {
                let aligned = (old + align - 1) & !(align - 1);
                let next = match aligned.checked_add(layout.size()) {
                    Some(next) if next <= arena.len() => next,
                    _ => return core::ptr::null_mut(),
                };
                match self.offset.compare_exchange_weak(
                    old,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return arena.as_mut_ptr().add(aligned),
                    Err(seen) => old = seen,
                }
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Bump: freed memory is reclaimed wholesale by the pool-backed
        // allocator (the seam above). The steady state is one-time
        // allocations only — the write-back cache reuses its own
        // block-sized allocations across rewrites and evictions.
    }
}

#[global_allocator]
static HEAP_ALLOC: Bump = Bump {
    offset: AtomicUsize::new(0),
    arena: UnsafeCell::new([0; HEAP_SIZE]),
};

/// Fail-fast: a capability server has nothing to unwind into.
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

/// One mapped device span (the ECAM slice or a BAR): the tranche's
/// `ROLE_MMIO` entry materialized.
struct MmioSpan {
    va: u64,
    /// The span's physical base (the tranche's badge word).
    phys: u64,
    pages: u64,
    frame: CapHandle,
}

/// The tranche's device authority, parsed and mapped.
struct DeviceAuthority {
    pool: CapHandle,
    as_cap: CapHandle,
    doorbell: CapHandle,
    /// `ROLE_MMIO` in loader order: [0] = the ECAM config slice.
    mmio: Vec<MmioSpan>,
}

/// Parses the birthright tranche (`arg0`'s page) and maps every device
/// span. Fail-closed: a missing role or a refused mapping is a boot
/// refusal, never a guess.
fn bring_up_tranche(tranche_va: usize) -> Option<DeviceAuthority> {
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let tranche = nomad::tranche::Tranche::parse(page)?;
    let as_cap = CapHandle(tranche.first(nomad::tranche::ROLE_SELF_AS)?.handle as usize);
    let pool = CapHandle(tranche.first(nomad::tranche::ROLE_POOL)?.handle as usize);
    let doorbell = CapHandle(tranche.first(nomad::tranche::ROLE_DOORBELL)?.handle as usize);
    let mut mmio = Vec::new();
    let mut next_va = nomad::loader::layout::WINDOW_BASE;
    for entry in tranche.all(nomad::tranche::ROLE_MMIO) {
        let frame = CapHandle(entry.handle as usize);
        let pages = entry.aux.max(1);
        if let SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Ref,
            as_cap,
            CapKind::Owned,
            next_va as usize,
            Rights::READ.union(Rights::WRITE),
        ) {
            return None;
        }
        mmio.push(MmioSpan {
            va: next_va,
            phys: entry.badge,
            pages,
            frame,
        });
        next_va += pages * 0x1000;
    }
    Some(DeviceAuthority {
        pool,
        as_cap,
        doorbell,
        mmio,
    })
}

/// The smoke's device slot: QEMU's first virtio-blk-pci function on the
/// default bus (the manifest's device grant lands with the loader's
/// manifest work — PORT.md's gap table).
// Полигон 2026-12-05: слот 2 занят встроенной e1000e (q35) —
// smoke-стенд вешает virtio-blk на слот 5.
const SMOKE_DEVICE_FUNCTION: (u8, u8, u8) = (0, 5, 0);

/// The block cache's capacity, in whole blocks (512 B here): 256
/// blocks = 128 KiB of write-back cache — sized to leave the virtio
/// Hal's ledger and the frame resolver their room in the bump heap.
const CACHE_BLOCKS: u64 = 256;

/// The BAR-mapping window's VA for the Hal's `mmio_phys_to_virt` book:
/// `(phys, pages) -> va` (the composition root publishes each mapped
/// span; the Hal answers through it). The disk server maps the BARs at
/// bring-up and leaves them pinned — the virtio transport's aperture.
pub static BAR_MAP: spin::Mutex<Vec<(u64, u64, u64)>> = spin::Mutex::new(Vec::new());

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    let Some(auth) = bring_up_tranche(arg0) else {
        boot_fail("disk: tranche incomplete", 2);
    };
    let Some(config) = auth.mmio.first() else {
        boot_fail("disk: no config window in tranche", 2);
    };

    // Register the device in the kernel's registry (the ECAM slice is
    // the identity gate; the BDF is the smoke slot — see the const's
    // note) and attach its IOMMU domain.
    let (bus, device, function) = SMOKE_DEVICE_FUNCTION;
    let bdf = nomad::dma::bdf(bus.into(), device.into(), function.into());
    let dev = match nomad::dma::device_register(config.frame, CapKind::Ref, bdf) {
        SysResult::Ok(h) => CapHandle(h),
        SysResult::Err(c) => {
            let mut tag = *b"disk: device_register refused 000";
            let code_offset = tag.len() - 3;
            hex_tag(&mut tag[code_offset..], c as u64);
            boot_fail_core(&tag, 3);
        }
    };

    // The share state: pool draws, device steers, own AS maps.
    if ioserver_disk::virtio::init_hal(auth.pool, dev, auth.as_cap).is_err() {
        boot_fail("disk: init_hal failed (alloc/map/attach)", 3);
    }

    // Publish the BAR spans for the Hal's phys→virt cast (every
    // ROLE_MMIO after the config window, by the tranche's order).
    {
        let mut bars = BAR_MAP.lock();
        for span in auth.mmio.iter().skip(1) {
            bars.push((span.phys, span.pages * 0x1000, span.va));
        }
    }

    let ecam = EcamConfigAccess {
        base: config.va,
        bus_range: bus,
    };
    let device_function = virtio_drivers::transport::pci::bus::DeviceFunction {
        bus,
        device,
        function,
    };
    // The cache wraps the backend once — the dispatcher and every
    // device path behind the [`BlockDevice`] seam stay untouched.
    let mut volume = match VirtioBlkDevice::bring_up(device_function, ecam) {
        Ok(blk) => match Volume::new(BlockCache::new(blk, CACHE_BLOCKS)) {
            Ok(volume) => volume,
            Err(_) => boot_fail("disk: cache volume failed", 3),
        },
        Err(_) => boot_fail("disk: virtio-blk bring-up failed", 3),
    };
    let mut resolver = FrameResolverReal::new(auth.as_cap);

    // The loop: one park point, GIO in, replies home. An error return
    // (doorbell dead, kernel refusal) exits — with its voice: the run
    // loop's error rides the boot log first.
    let code = run(&mut volume, &mut resolver, auth.doorbell, auth.as_cap);
    nomad::log::log(b"disk: run returned an error");
    exit(code);
}

/// Three hex digits into `out` (the refusal-code tail of a boot tag).
fn hex_tag(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (i, slot) in out.iter_mut().rev().enumerate() {
        *slot = DIGITS[((v >> (i * 4)) & 0xF) as usize];
    }
}

/// The boot failure's voice: the tag rides the log ring (the honest
/// nomad v1 — PORT.md's gap table lists the missing `SYS_LOG`), then
/// the exit with its code.
fn boot_fail(tag: &str, code: u32) -> ! {
    nomad::log::log(tag.as_bytes());
    exit(code);
}

/// The tagged core (a pre-built line — no formatting at boot-fail time).
fn boot_fail_core(tag: &[u8], code: u32) -> ! {
    nomad::log::log(tag);
    exit(code);
}

/// Task exit: `TASK_EXIT` (the nomad kill-path — the supervisor's
/// `TASK_EXIT_BIND` watch fires, the process tears down).
fn exit(code: u32) -> ! {
    nomad::task::task_exit(code as usize);
}
