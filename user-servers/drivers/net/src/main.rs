//! drv-net — the VirtIO network-card driver composition root
//! (docs/servers.md §8, the IOServer.Net NIC role): the crates.io
//! **`virtio-drivers`** core driven by the `Hal` seam the slab and
//! the BAR book answer, the ECAM slice grant as the transport's
//! `ConfigurationAccess`, and the NIC_ABI surface over it.
//!
//! ## The bring-up chain (BRIEF-6: the tranche discipline)
//!
//! The old libdrv `Kit` (the v2 4 KiB-slice birthright) is gone from
//! this composition: nomad mints no sub-windows (`CAP_MINT` narrows
//! rights, not spans — PORT.md's window-narrowing gap), so the slice
//! a Kit would have discovered cannot exist as its own frame. The
//! driver parses the boot tranche directly instead — srv-serial's
//! precedent — and does its own slot math inside the whole-span
//! grant:
//!
//! ```text
//! the tranche            arg0's page parsed directly: the own AS,
//!                        doorbell, pool, the ROLE_MMIO spans in
//!                        loader order ([0] = the whole ECAM span,
//!                        [1..] = the NIC's BAR frames), the GSI line
//! FunctionWindow         the ECAM span mapped whole; the function's
//!                        4 KiB slice = the mapped base + the slot
//!                        offset (`EcamWindow::function_offset`) — the
//!                        fail-closed triple stays the window's own
//! command_enable          MEMORY + BUS_MASTER — the DMA's gate (the
//!                        transport reads BARs, never writes the
//!                        command register)
//! Bars::add               every BAR frame mapped whole and booked by
//!                        its physical span — the transport's aperture
//! DEVICE_REGISTER +      the ECAM span cap names the device (the BDF
//!   DMA_ATTACH               gate), the IOMMU domain attaches — the
//!                        DMA and MSI-X planes' one authority
//! ContigSlab::new        ONE contiguous pool run (order 6) wired
//!                        across both planes — the queues' DMA
//!                        memory, the kernel-issued IOVA
//! PciRoot +              the transport walks the virtio caps
//!   PciTransport::new      (common/notify/ISR/device cfg), maps
//!                        them through the Hal
//! VirtIONetRaw::new      features negotiated, the MAC read
//! bring_rx               every RX slot pre-submitted — the device
//!                        has its whole receive surface at once
//! dispatch::run          the NIC_ABI loop: CALL in, one answer out;
//!                        the conveyed line caps stay on the
//!                        authority's books (the v1 poll), the demux
//!                        worker the v2 wake lane
//! ```
//!
//! **The ISR tranche** — the demux worker (spawned inside `run`; a
//! refused spawn degrades to the request-boundary poll, never a death)
//! forwards the bound line's wake
//! ([`drv_net::dispatch::Volume::on_irq`]: the TX drain, the RX edge),
//! acks the line and parks again.
//!
//! ## Exit codes (the supervisor's ledger)
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the birthright was incomplete (a missing role, or no MMIO span rode the tranche) |
//! | 2 | the config span does not reach the function (a spawn bug — the loader granted the wrong span) |
//! | 3 | the probe refused: the transport walked nothing, or the core's own bring-up error (no net device — the wiring lied) |
//! | 4 | a kernel effect refused (the pool drew empty, a map came back, the device refused registration) |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use virtio_drivers::device::net::VirtIONetRaw;
use virtio_drivers::transport::pci::bus::{DeviceFunction, PciRoot};
use virtio_drivers::transport::pci::PciTransport;

use drv::frame::FrameResolverReal;
use drv::mmio::Mapper;
use pci::access::FunctionWindow;
use pci::bar::command_enable;

use drv_net::platform::PlatformTransport;
use drv_net::adapter::{
    Bars, ContigSlab, HalMount, HalNet, NicConfig, RealContigSys, PAGE,
};
use drv_net::dispatch::{
    Authority, IrqLine, NicDevice, RealNotifyRoute, Slots, Volume, QUEUE_SIZE, RX_SLOTS, TX_SLOTS,
};

use alloc::vec::Vec;

/// The smoke's heap. Полигон 2026-12-06: 64 КиБ исчерпались при bring-up
/// (транш-дампы + BAR-книги + Volume-вектора + zerocopy-списки), Bump
/// отвечал NULL — и первый же write_bytes по такому указателю паниковал
/// «non-null» (диагноз по паре zas/zbi: оба slab-alloc'а валидны, паника
/// — в третьем write_bytes, уже кучевом).
const HEAP_SIZE: usize = 512 * 1024;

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
                    _ => {
                        // Полигон 2026-12-06: отказ кучи — ГРОМКО (до него
                        // любой write_bytes по NULL отвечал молчаливой UB-
                        // паникой без места; теперь вина кучи видна сразу).
                        let mut l: [u8; 32] = [b' '; 32];
                        l[0] = b'B'; l[1] = b'N'; l[2] = b'u';
                        l[3] = b'l'; l[4] = b'l';
                        const H: &[u8; 16] = b"0123456789abcdef";
                        for i in 0..16 {
                            l[6 + i] = H[((old >> ((15 - i) * 4)) & 0xF) as usize];
                        }
                        for i in 0..8 {
                            l[23 + i] = H[((layout.size() as u64 >> ((7 - i) * 4)) & 0xF) as usize];
                        }
                        nomad::log::log(&l);
                        return core::ptr::null_mut();
                    }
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

/// Fail-fast: a capability driver has nothing to unwind into. The panic
/// names itself first: the message rides SYS_LOG (registers — ring-3
/// legal; a port-I/O panic path would #GP), 32 bytes a call, then the
/// fail-fast ud2.
#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    struct LogWriter<'a> {
        buf: &'a mut [u8; 512],
        len: &'a mut usize,
    }
    impl core::fmt::Write for LogWriter<'_> {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            let start = (*self.len).min(self.buf.len());
            let n = (self.buf.len() - start).min(text.len());
            self.buf[start..start + n].copy_from_slice(&text.as_bytes()[..n]);
            *self.len = start + n;
            Ok(())
        }
    }
    let mut text = [0u8; 512];
    let mut len = 0usize;
    {
        let mut w = LogWriter { buf: &mut text, len: &mut len };
        let _ = core::fmt::Write::write_fmt(&mut w, format_args!("drv-net panic: "));
        if let Some(loc) = info.location() {
            let _ = core::fmt::Write::write_fmt(
                &mut w,
                format_args!("{}:{} ", loc.file(), loc.line()),
            );
        }
        let _ = core::fmt::Write::write_fmt(&mut w, format_args!("{}", info.message()));
    }
    // The in-process log ring (the honest nomad v1 — no SYS_LOG, the
    // PORT.md gap table owns the ask), then the fail-fast exit.
    for chunk in text[..len].chunks(32) {
        nomad::log::log(chunk);
    }
    exit(8)
}

/// The documented, non-returning exit (the serial/timer convention).
///
/// | code | why |
/// |---|---|
/// | 1 | the birthright contract was violated |
/// | 2 | no config-space authority |
/// | 3 | the probe refused (the transport or the core) |
/// | 4 | a kernel effect refused (the pool drew empty, a map came back) |
fn exit(code: u64) -> ! {
    // `TASK_EXIT`: the nomad kill path (the supervisor's
    // `TASK_EXIT_BIND` watch fires, the process tears down).
    nomad::task::task_exit(code as usize)
}

/// The slab: **one contiguous pool run** — order 6 = 64 pages =
/// 256 KiB. The RX slots (8), the TX slots (4) and the queue regions
/// (the core's own `dma_alloc`) all live in it; the run is the
/// driver's life-long DMA surface.
const SLAB_ORDER: u64 = 6;
/// The slab's CPU window (the driver's own high half; the run's
/// physical base is the device's view — identity).
const SLAB_VA: u64 = 0x0000_6900_0000_0000;

/// One conveyed device span (the tranche's `ROLE_MMIO` entry
/// materialized, loader order): the frame's cap, its physical base
/// (the entry's badge) and its page count (the entry's aux).
struct MmioSpan {
    cap: u64,
    phys: u64,
    pages: u64,
}

/// One mapped device span: the `MmioSpan` after the whole-range map —
/// the window's VA beside its physical coordinates (the BAR book's
/// keys).
struct MappedSpan {
    phys: u64,
    pages: u64,
    va: u64,
}

/// The mounted Hal (the trait's static surface reaches through it).
static HAL: HalMount<RealContigSys> = HalMount::unmounted();
drv_net::define_hal!(RealHal, HAL, RealContigSys);

/// The real device seam over the core.
/// The core's transport: PCI with `ACCESS_PLATFORM` accepted (the
/// queues carry kernel-issued IOVAs — `platform.rs`).
type NicTransport = PlatformTransport<PciTransport>;

struct RealNic(VirtIONetRaw<RealHal, NicTransport, QUEUE_SIZE>);

impl NicDevice for RealNic {
    fn mac(&self) -> [u8; 6] {
        self.0.mac_address()
    }

    fn can_send(&self) -> bool {
        self.0.can_send()
    }

    fn fill_header(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        self.0.fill_buffer_header(buf).map_err(|_| ())
    }

    fn tx_submit(&mut self, buf: &[u8]) -> Result<u16, bool> {
        // SAFETY: the buffer is the slab's slot — not touched until
        // `tx_complete` pops it (the books' discipline).
        unsafe { self.0.transmit_begin(buf) }
            .map_err(|e| e == virtio_drivers::Error::QueueFull)
    }

    fn tx_poll(&mut self) -> Option<u16> {
        self.0.poll_transmit()
    }

    fn tx_complete(&mut self, token: u16, buf: &[u8]) -> Result<usize, ()> {
        // SAFETY: the same buffer as the `tx_submit` that booked the
        // token (the books' pairing).
        unsafe { self.0.transmit_complete(token, buf) }.map_err(|_| ())
    }

    fn rx_submit(&mut self, buf: &mut [u8]) -> Result<u16, bool> {
        // SAFETY: the buffer is the slab's slot — not touched until
        // `rx_complete` pops it.
        unsafe { self.0.receive_begin(buf) }.map_err(|e| e == virtio_drivers::Error::QueueFull)
    }

    fn rx_poll(&mut self) -> Option<u16> {
        self.0.poll_receive()
    }

    fn rx_complete(&mut self, token: u16, buf: &mut [u8]) -> Result<(usize, usize), ()> {
        // SAFETY: the same buffer as the `rx_submit` that booked the
        // token.
        unsafe { self.0.receive_complete(token, buf) }.map_err(|_| ())
    }
}

/// The core's bring-up: features negotiated, the MAC read.
fn bring_core(
    transport: PciTransport,
) -> Result<VirtIONetRaw<RealHal, NicTransport, QUEUE_SIZE>, virtio_drivers::Error> {
    VirtIONetRaw::new(PlatformTransport::new(transport))
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: u64, _arg1: u64) -> ! {
    // The birthright tranche: the loader baked the page at `arg0`
    // (arg1 carries the own AS handle — the tranche cross-checks it).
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
    // The birthright, parsed directly (BRIEF-6's tranche discipline:
    // srv-serial's precedent — the old libdrv Kit is gone): the own
    // AS, the doorbell, the pool, the device spans in loader order
    // ([0] = the whole ECAM span, [1..] = the NIC's BAR frames), and
    // the conveyed GSI lines.
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        exit(1);
    };
    let Some(as_entry) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
        exit(1);
    };
    let as_cap = as_entry.handle;
    let Some(door_entry) = tranche.first(nomad::tranche::ROLE_DOORBELL) else {
        exit(1);
    };
    let Some(pool_entry) = tranche.first(nomad::tranche::ROLE_POOL) else {
        exit(1);
    };
    let Some(ecam_entry) = tranche.first(nomad::tranche::ROLE_MMIO) else {
        exit(1);
    };
    let function_id = ecam_entry.ecam_function_id();
    let bus_lo = ecam_entry.ecam_bus_lo();
    let mut spans = Vec::new();
    for (index, entry) in tranche.all(nomad::tranche::ROLE_MMIO).enumerate() {
        let pages = if index == 0 { entry.ecam_pages() } else { entry.span() };
        if pages == 0 { exit(1); }
        spans.push(MmioSpan {
            cap: entry.handle,
            phys: entry.badge,
            pages,
        });
    }
    if spans.is_empty() {
        // No device-memory authority at all: the transport has no
        // world to walk (a wiring bug — the loader granted none).
        exit(1);
    }
    let irqs: Vec<IrqLine> = tranche
        .all(nomad::tranche::ROLE_IRQ)
        .map(|e| IrqLine { cap: e.handle, line: e.badge })
        .collect();

    // The device spans mapped whole (the mapper's bump through the
    // driver's MMIO territory): [0] = the ECAM grant, [1..] = the BAR
    // frames — each its whole frame range (`MEM_MAP` maps the range's
    // own span; nomad conveys no sub-windows).
    let mut mapper = Mapper::new(as_cap);
    let mut mapped = Vec::new();
    for span in &spans {
        let Ok(window) = mapper.map(span.cap, span.pages) else {
            exit(4);
        };
        mapped.push(MappedSpan {
            phys: span.phys,
            pages: span.pages,
            va: window.base(),
        });
    }

    // The transport's configuration world: the function's own 4 KiB
    // slice inside the mapped ECAM grant — the slot math the old
    // spawner-sliced birthright did, done here (PORT.md's
    // window-narrowing gap: nomad mints no sub-windows; the
    // fail-closed triple stays the window's own). The discovered ID
    // and first bus travel with the ECAM grant.
    let bus = (function_id >> 8) as u8;
    let device = ((function_id >> 3) & 31) as u8;
    let function = (function_id & 7) as u8;
    if bus < bus_lo { exit(1); }
    let dev_fn = DeviceFunction { bus, device, function };
    if !dev_fn.valid() {
        exit(1);
    }
    let cfg = &mapped[0];
    let span_bytes = cfg.pages * drv::mmio::PAGE;
    let offset = if ecam_entry.ecam_is_slice() { 0 }
        else { pci::EcamWindow::function_offset(bus - bus_lo, device, function) };
    if offset + devabi::ECAM_FUNCTION_LEN > span_bytes {
        // The grant does not reach the function — the loader granted
        // the wrong span (a spawn bug, never a guess).
        exit(2);
    }
    let mut fw = FunctionWindow::new(cfg.va + offset, bus, device, function);
    // The transport reads BARs (memory space) and the device masters
    // transfers (bus master) — the command register's two gates. It
    // never writes the register itself: the core assumes the boot
    // environment did it (or the driver — here, ours).
    command_enable(
        &mut fw,
        bus,
        device,
        function,
        pci::COMMAND_MEMORY | pci::COMMAND_BUS_MASTER,
    );

    // The BAR answer book: every BAR frame mapped whole and booked by
    // its physical span — the transport's aperture answers through
    // the Hal.
    let bars = Bars::new();
    for span in &mapped[1..] {
        let len = span.pages * drv::mmio::PAGE;
        // SAFETY: one add per span (the loop visits each once).
        if !unsafe { bars.add(span.phys, len, span.va) } {
            exit(4);
        }
    }

    // The queues' DMA memory: ONE contiguous pool run, wired across
    // both planes once — then the fixed slot regions are the first
    // allocations the books record. The device first: the ECAM span's
    // own cap names the BDF (DEVICE_REGISTER's gate — the kind-badged
    // span is the registration authority), then the IOMMU domain
    // attaches — the DMA plane's one authority (the disk server's
    // main spelled the same pair first).
    let bdf = nomad::dma::bdf(
        bus as u64,
        device as u64,
        function as u64,
    );
    // Under the device manager the function is already registered: Dev
    // conveys its DeviceKObj as `ROLE_DEVICE` (a reference) and the
    // ECAM grant is the function's own page — not a registration
    // authority. A tranche without the role is the boot root's whole-
    // window grant: the driver registers the function itself.
    let (device_cap, device_kind) = match tranche.first(nomad::tranche::ROLE_DEVICE) {
        Some(entry) => (nomad::cap::CapHandle(entry.handle as usize), nomad::cap::CapKind::Ref),
        None => match nomad::dma::device_register(
            nomad::cap::CapHandle(spans[0].cap as usize),
            nomad::cap::CapKind::Ref,
            bdf,
        ) {
            nomad::SysResult::Ok(h) => (nomad::cap::CapHandle(h), nomad::cap::CapKind::Owned),
            nomad::SysResult::Err(_) => exit(4),
        },
    };
    if let nomad::SysResult::Err(_) = nomad::dma::dma_attach_kind(device_cap, device_kind) {
        exit(4);
    }
    let sys = RealContigSys::new(pool_entry.handle, as_cap, device_cap.0 as u64, device_kind);
    let slab = match ContigSlab::new(sys, SLAB_ORDER, SLAB_VA) {
        Ok(slab) => slab,
        Err(_) => exit(4),
    };
    // The slot runs: the spawn's slab owes them, but a refusal is the
    // pool's word, not the driver's promise to itself — the exit
    // table's row 4 (the pool drew empty), not an anonymous ud2 the
    // kernel cannot tell from any other fault.
    let Some(rx_slot) = slab.take_run(RX_SLOTS) else {
        exit(4);
    };
    let Some(tx_slot) = slab.take_run(TX_SLOTS) else {
        exit(4);
    };
    let rx = Slots {
        base: (SLAB_VA + rx_slot as u64 * PAGE) as *mut u8,
        count: RX_SLOTS,
        stride: PAGE as usize,
    };
    let tx = Slots {
        base: (SLAB_VA + tx_slot as u64 * PAGE) as *mut u8,
        count: TX_SLOTS,
        stride: PAGE as usize,
    };

    // SAFETY: the one mount, before any core call can reach the slab.
    unsafe {
        HAL.mount(HalNet {
            slab,
            bars,
        })
    };

    // The transport: the virtio caps walk over the config grant, the
    // BAR regions through the Hal's aperture book.
    let mut root = PciRoot::new(NicConfig::new(fw, bus, device, function));
    let transport = match PciTransport::new::<RealHal, _>(&mut root, dev_fn) {
        Ok(t) => t,
        Err(_) => exit(3),
    };
    let raw = match bring_core(transport) {
        Ok(raw) => raw,
        Err(_) => exit(3),
    };

    // The runtime: the device seam, the slot books, the notify route.
    let mut volume = Volume::new(RealNic(raw), rx, tx, QUEUE_SIZE, RealNotifyRoute);
    // SAFETY: the slot regions are the mounted slab's own pages.
    if unsafe { volume.bring_rx() }.is_err() {
        exit(3);
    }

    // The conveyed lines' caps stay held on the authority's books:
    // nomad binds lines to sleep handles, not channels (PORT.md's
    // IRQ-plane gap — the demux worker is the v2 lane, spawned inside
    // `run`; a refused spawn degrades to the request-boundary poll),
    // so the v1 discipline polls on every boundary and the caps ride
    // the ack lever's book.
    let auth = Authority {
        service_ep: door_entry.handle,
        as_cap,
        irqs,
    };

    // The MSI-X tranche — the REAL nomad verbs (kernel step 25; this
    // port's own audit finding: the old "MSI-X kernel gap" is
    // closed): `MSI_ALLOC` claims each queue's vector (the claim's
    // own handle rides the demux round's books, the message lands in
    // the device's own MSI-X table entry, the unmask is the driver's
    // step), then the common config's vector fields name the entries.
    // The wiring runs AFTER the core's bring-up (the device's reset
    // clears the vector fields — the spec's own reset semantics),
    // through the mounted BAR book. Every refusal (no common cfg, no
    // MSI-X cap, an unmapped BAR, a dry vector pool) degrades to the
    // held line + the request-boundary poll — nothing dies.
    // SAFETY: the one mount happened above; the book is read-only
    // after bring-up.
    let msix = unsafe {
        let bars = HAL.net_ref().bars();
        drv_net::msix::wire(
            &mut fw,
            bus,
            device,
            function,
            bars,
            &mut drv_net::msix::RealMsix::new(device_cap.0 as u64, device_kind),
        )
    };

    // The loop: NIC_ABI CALLs in, one answer per wake out; the
    // bound line's notification the other wake (the demux worker
    // inside run forwards it — a refused spawn degrades to the
    // request-boundary poll).
    let mut resolver = FrameResolverReal::new(as_cap);
    let msi_lines: Vec<u64> = match msix {
        Ok(armed) => alloc::vec![armed.rx_cap, armed.tx_cap],
        Err(_) => Vec::new(),
    };
    let code = drv_net::dispatch::run(&mut volume, &mut resolver, &auth, &msi_lines);
    exit(code);
}
