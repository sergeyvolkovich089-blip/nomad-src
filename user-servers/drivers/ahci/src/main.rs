//! drv-ahci — the SATA/AHCI HBA driver composition root (docs/servers.md
//! §6a, the driver track's AHCI milestone): the crates.io **`ahci-driver`**
//! core driven by the two seams [`drv_ahci::adapter`] answers — MMIO from
//! the BAR frames the kernel granted at spawn, DMA from the pool through
//! the slab — plus the IRQ line under the libdrv loop's convention.
//!
//! ## The bring-up chain
//!
//! ```text
//! Kit::discover           the birthright (proc, endpoint "drvs", device,
//!                         irq lines, pool, the windows: config + BARs)
//! the BAR frame           the window that is not the config slice —
//!                         the register file's authority
//! Mapper::map             the BAR frame → a device-memory window
//! BarOp::add / init       the aperture becomes mmio-api's answer
//! DmaSlab::new            the pool's pages wired across both planes —
//!                         SYS_MAP (the CPU window) + SYS_DMA_MAP (the
//!                         device's translations) — once, at launch
//! AhciHost::new           the crate reads CAP/PI/GHCI through the
//!                         aperture, narrows the DMA capability
//! advance(Start /         the group state machine: reset → enable →
//!   RegisterRetry …)      ports → Ready (the 1 ms retry delay is a
//!                         bounded spin — no timer birthright, and the
//!                         SMART scheduler preempts the heat)
//! bring_member            the port's queue, the identify read, the
//!                         rearm (PxIE + GHC.IE) — Ready
//! bind_irqs + run         the GIO-volume dispatcher: CALLs stage
//!                         batches, the IRQ branch drains completions,
//!                         one FIFO answer per wake
//! ```
//!
//! The block runtime lives in [`drv_ahci::dispatch`] — the GIO-volume
//! surface over the crate's state machines.
//!
//! ## Exit codes (the supervisor's ledger)
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the birthright was incomplete (a spawn bug — Dev counts it) |
//! | 2 | no BAR-frame authority for the register file (a v2 boot — the kernel granted no frames) |
//! | 3 | the probe refused: the aperture never mapped, or the crate's own bring-up error (no usable port — the manifest lied about this card) |
//! | 4 | a kernel effect refused (the pool drew empty, a map came back) |
//! | 5 | bring-up stuck (the machine's retry budget ran out) |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use alloc::boxed::Box;

use ahci_driver::{AhciConfig, AhciHost};
use dma_api::{DmaCoherency, DmaConstraints, DmaDeviceInfo, DmaDomainId, DeviceDma};
use drv::frame::FrameResolverReal;
use drv::kit::Kit;
use drv::mmio::Mapper;
use drv::serve;
use rdif_block::{BlockControllerGroup, ControllerState, GroupControllerEvent};

use drv_ahci::adapter::{self, BarOp, RealSlabSys, SlabMount};
use drv_ahci::dispatch;

/// The smoke's heap (the disk server's convention — the driver's
/// bookkeeping; the DMA memory is the slab's, not the heap's).
const HEAP_SIZE: usize = 64 * 1024;

struct Bump {
    offset: AtomicUsize,
    arena: UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: the arena is accessed only through the atomic-offset bump.
unsafe impl Sync for Bump {}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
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
        // allocator (the seam the other binaries document too).
    }
}

#[global_allocator]
static HEAP_ALLOC: Bump = Bump {
    offset: AtomicUsize::new(0),
    arena: UnsafeCell::new([0; HEAP_SIZE]),
};

/// Fail-fast: a capability driver has nothing to unwind into.
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

/// The documented, non-returning exit (the serial/timer convention).
///
/// | code | why |
/// |---|---|
/// | 1 | the birthright contract was violated |
/// | 2 | no BAR-frame authority for the register file |
/// | 3 | the probe refused (the crate's own bring-up error) |
/// | 4 | a kernel effect refused (the pool drew empty, a map came back) |
/// | 5 | bring-up stuck (the retry budget ran out) |
fn exit(code: u64) -> ! {
    // SAFETY: bare-metal exit convention.
    unsafe {
        core::arch::asm!(
            "ud2",
            inlateout("rax") code => _,
            options(nomem, nostack)
        )
    };
    unreachable!()
}

/// The slab's size: the manifest promises 64 pool pages — the slab
/// draws 48 of them (headroom for a future DMA session's arena), 48
/// slots of 4 KiB, recycled for the driver's life.
const SLAB_PAGES: usize = 48;

/// The group machine's retry budget: the crate asks for 1 ms rounds
/// (reset, then link settle — the hardware's clocks, not ours); the
/// budget is generous hundreds of times over what QEMU's q35 HBA
/// needs and small enough that a wedged controller exits instead of
/// spinning forever.
const RETRY_BUDGET: usize = 100_000;

static SLAB: SlabMount<RealSlabSys> = SlabMount::unmounted();
static BAR_TABLE: BarOp = BarOp::new();

/// The crate's retry interval, ours to keep: a bounded spin (no
/// timer birthright — the SMART scheduler preempts the heat).
fn spin_delay() {
    for _ in 0..200_000 {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: u64, _arg1: u64) -> ! {
    // Birthrights by discovery (the entry argument is only a
    // diagnostic — the first granted cap id).
    let Some(page) = (|| {
        if arg0 == 0 || arg0 & 0xFFF != 0 {
            return None;
        }
        // SAFETY: the loader mapped the tranche page at `arg0` before
        // TASK_START; the page is the process's own boot protocol.
        Some(unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) })
    })() else {
        exit(1);
    };
    let Some(kit) = Kit::discover_page(page) else {
        exit(1);
    };

    // The register file's authority: the BAR frame that is not the
    // config slice (a class-matched driver needs no BAR decode —
    // SRV.Dev matched 0106_00 by the config space it read itself).
    let bar = match kit.config {
        Some(cfg) => kit.windows.iter().find(|w| w.cap != cfg.cap).copied(),
        None => kit.windows.first().copied(),
    };
    let Some(bar) = bar else {
        // No BAR window granted (a v2 boot, or the match lied): the
        // register file has no authority — the documented refusal.
        exit(2);
    };

    let mut mapper = Mapper::new(kit.as_cap);
    let bar_pages = bar.len.div_ceil(drv::mmio::PAGE);
    let Ok(regs) = mapper.map(bar.cap, bar_pages) else {
        exit(3);
    };
    // The aperture becomes mmio-api's answer book before anything can
    // ioremap into it (the crate's first read is AhciHost::new's).
    let added = unsafe { BAR_TABLE.add(bar.base, bar.len, regs.base()) };
    if !added {
        exit(3);
    }
    mmio_api::init(&BAR_TABLE);

    // The device's DMA plane: the BAR frame names the BDF (the
    // registry's identity gate — the config slice would do as well;
    // the BAR is the frame this driver already holds), the IOMMU
    // domain attaches, and the slab's one range rides it. The only
    // kernel DMA effects this task ever issues.
    let bdf = nomad::dma::bdf(
        (kit.device.ecam_id >> 8) & 0xFF,
        (kit.device.ecam_id >> 3) & 0x1F,
        kit.device.ecam_id & 0x7,
    );
    let device = match nomad::dma::device_register(
        nomad::cap::CapHandle(bar.cap as usize),
        nomad::cap::CapKind::Ref,
        bdf,
    ) {
        nomad::SysResult::Ok(h) => nomad::cap::CapHandle(h),
        nomad::SysResult::Err(_) => exit(4),
    };
    if let nomad::SysResult::Err(_) = nomad::dma::dma_attach(device) {
        exit(4);
    }
    let sys = RealSlabSys::new(kit.pool, kit.as_cap, device.0 as u64);
    let slab = match adapter::DmaSlab::new(sys, SLAB_PAGES, adapter::DMA_ARENA, adapter::DMA_WINDOW)
    {
        Ok(slab) => slab,
        Err(_) => exit(4),
    };
    // SAFETY: the one mount, before any crate call can reach the slab.
    unsafe { SLAB.mount(slab) };

    let dma = DeviceDma::new(
        DmaDeviceInfo::new(
            DmaDomainId::Direct,
            // x86: the CPU and the HBA share the coherent view; the
            // slab's sync doorbells (SYS_DMA_SYNC through the slab)
            // are the non-coherent platform's answer, next turn.
            DmaCoherency::Coherent,
            DmaConstraints::new(u64::MAX),
        ),
        &SLAB,
    );

    // The crate's own read of the HBA: CAP, PI, GHCI, the dma_mask.
    let aperture = match mmio_api::ioremap(bar.base.into(), bar.len as usize) {
        Ok(aperture) => aperture,
        Err(_) => exit(3),
    };
    let mut host = match AhciHost::new(
        alloc::string::String::from("ahci"),
        aperture,
        dma.clone(),
        AhciConfig::generic(),
    ) {
        Ok(host) => host,
        Err(_) => exit(3),
    };

    // The lifecycle: Start (reset), then RegisterRetry rounds until
    // the HBA reports its ports — Ready, or the crate's own refusal.
    let mut update = match host.advance(GroupControllerEvent::Start) {
        Ok(update) => update,
        Err(_) => exit(3),
    };
    for _ in 0..RETRY_BUDGET {
        match update.controller_state() {
            ControllerState::Ready => break,
            ControllerState::Shutdown => exit(3),
            _ => spin_delay(),
        }
        update = match host.advance(GroupControllerEvent::RegisterRetry) {
            Ok(update) => update,
            Err(_) => exit(3),
        };
    }
    if update.controller_state() != ControllerState::Ready {
        exit(5);
    }

    // The runtime's resources: the group machine and the group
    // update's members/IRQ endpoints become the GIO-volume
    // dispatcher's (the crate's handler acks the HBA in the top
    // half; the dispatcher drives the machines and the queue).
    let volume = dispatch::Volume::new(
        Box::new(host),
        update.take_members(),
        update.take_irq_endpoints(),
        dma,
    );
    let mut volume = volume;
    // The member's own bring-up: the port's queue, the identify read,
    // rearm — Ready.
    if volume.bring_member(RETRY_BUDGET).is_err() {
        exit(5);
    }

    // The line fires into the service endpoint; the dispatcher's run
    // loop owns both branches from here (GIO volume + IRQ notifications).
    // The lines stay held (nomad binds lines to sleep handles, not
    // channels — PORT.md's IRQ-plane gap; the demux worker is v2);
    // the run loop polls on request boundaries (the v1 discipline).
    let bind = serve::bind_irqs(&kit);
    if bind != 0 {
        exit(4);
    }
    let mut resolver = FrameResolverReal::new(kit.as_cap);
    let code = dispatch::run(&mut volume, &mut resolver, &kit);
    exit(code as u64);
}
