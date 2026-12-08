//! The SRV.Serial composition root — the runnable driver binary
//! (`--features boot`, target `x86_64-unknown-none`).
//!
//! Everything here is composition: the register model, the probe, the
//! stream surface and the loop live in the library, host-tested over
//! the scripted UART; this file only wires the birthright tranche to
//! them and runs the loop — the same convention the disk binary
//! follows (the thin composition over a tested library).
//!
//! ## The birthright tranche (the port's boot protocol)
//!
//! The loader bakes the driver's authority into one page (the boot
//! tranche, `nomad::tranche`) and passes its VA as `arg0` (the
//! `TASK_CTX_REGS` start arguments; `arg1` carries the self-AS
//! handle):
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (windows, mappings) |
//! | `ROLE_DOORBELL` | the GIO-stream service channel (the loop parks here) |
//! | `ROLE_MMIO[0]` | the machine's ECAM config slice (loader order) |
//! | `ROLE_MMIO[1..]` | the function's BAR frames (badge = phys base) |
//! | `ROLE_POOL` | the memory pool (v1: the frame scratch draws nothing — the smoke heap below) |
//! | `ROLE_IRQ` | the line (badge = GSI) — v1's boot set conveys none for the serial; the poll carries it |
//!
//! The tranche's `ROLE_MMIO` order **is** the manifest's truth (config
//! window first, then BARs) — the old `Kit::discover` birthright scan
//! is gone: the loader says what each frame is, the driver believes
//! it.
//!
//! ## The bring-up chain (docs/servers.md §6a)
//!
//! ```text
//! bring_up_tranche         the tranche parsed, every MMIO span mapped
//! pci::FunctionWindow      the selected config slice
//! register_bar_of          the first live memory BAR → the register
//!                           file's [base, base + size)
//! the covering span        the BAR's frame grant (page-rounded); a
//!                           sub-page BAR maps its whole page
//! probe / bring_up         the 16550's own witnesses and its line
//! run                      the loop: GIO-stream + the poll-on-boundary
//! ```
//!
//! ## Exit codes (the supervisor's ledger)
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the birthright was incomplete (the tranche is missing a role, or the config slice does not cover the function) |
//! | 2 | no register-file authority: no `ROLE_MMIO` span after the config window covers the decoded BAR |
//! | 3 | no memory BAR decodes, or the probe refused (not a 16550A at this address — the manifest lied) |
//! | 4+ | the loop's error word (0x100 + a kernel code, 0x2xx a transport code) |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use srv_serial::frame::FrameResolverReal;
use srv_serial::server::SerialDev;
use srv_serial::uart::{MmioUart, Uart16550, UartIo};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::SysResult;

/// The smoke's heap: a static bump arena (the disk binary's twin —
/// the ECAM walk and the span vector are all the allocation the
/// driver does; 16 KiB is generous).
const HEAP_SIZE: usize = 16 * 1024;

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
        // allocator (the seam the other binaries document too).
    }
}

#[global_allocator]
static HEAP_ALLOC: Bump = Bump {
    offset: AtomicUsize::new(0),
    arena: UnsafeCell::new([0; HEAP_SIZE]),
};

/// Fail-fast: a capability server has nothing to unwind into.
#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    // The ring keeps the words (the honest nomad v1 — PORT.md's
    // missing `SYS_LOG`), then the loud fault.
    nomad::log::log(b"ser: panic");
    if let Some(loc) = info.location() {
        let mut tag: [u8; 32] = *b"ser: panic at line=XXXX.........";
        hex_into(&mut tag[19..23], loc.line() as u64);
        nomad::log::log(&tag);
    }
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

/// Writes `v` as lowercase hex into `out`, right-aligned (the renderer
/// every server's boot tags share).
fn hex_into(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = DIGITS[((v >> ((n - 1 - i) * 4)) & 0xF) as usize];
    }
}

/// One boot-log line from a fixed 32-byte template (no formatting at
/// boot; the ring's budget is the discipline).
fn say(tag: &[u8]) {
    let mut line = [0u8; 32];
    let n = tag.len().min(32);
    line[..n].copy_from_slice(&tag[..n]);
    nomad::log::log(&line);
}

/// Task exit: `TASK_EXIT` (the nomad kill path — the supervisor's
/// `TASK_EXIT_BIND` watch fires, the process tears down).
fn exit(code: u32) -> ! {
    nomad::task::task_exit(code as usize);
}

/// The boot failure's voice: the tag rides the log ring, then the exit
/// with its code.
fn boot_fail(tag: &[u8], code: u32) -> ! {
    say(tag);
    exit(code);
}

/// Where the device spans map: the device-window territory between
/// the loader's fixed area (the tranche page ends at
/// `0x2_0000_3000`) and the server's own window arena
/// (`loader::layout::WINDOW_BASE..` belongs to
/// [`nomad::server::ServerLoop`]'s session rings and the frame
/// scratch) — pinned device register files live below the arena,
/// never inside it. The gap is ~4 GiB; even a full 256 MiB ECAM span
/// (the machine's whole config space) fits with 2 GiB to spare.
const DEVICE_WINDOWS: u64 = 0x0000_0002_1000_0000;

/// The house baud: 115200 over a 1.8432 MHz-capable card (a PCI card
/// with a faster input clock divides deeper — the divisor is the
/// card's datasheet's, and v1 takes the conservative house line; a
/// `baud =` sidecar line is the obvious extension when a card needs
/// its own).
const HOUSE_CLOCK_HZ: u32 = 1_843_200;
const HOUSE_BAUD: u32 = 115_200;

/// The register stride (the adapter's own quirk slot — the house MMIO
/// card is stride 1; PCI cards ship 1 and 4 alike).
const STRIDE: u8 = 1;

/// One mapped device span (the ECAM slice or a BAR): the tranche's
/// `ROLE_MMIO` entry materialized. The frame handle is spent at map
/// time (the 16550 has no DMA — the register window is the device's
/// whole interface), so only the geometry survives the bring-up.
struct MmioSpan {
    va: u64,
    /// The span's physical base (the tranche's badge word).
    phys: u64,
    pages: u64,
}

/// The tranche's device authority, parsed and mapped.
struct DeviceAuthority {
    doorbell: CapHandle,
    as_cap: CapHandle,
    /// `ROLE_MMIO` in loader order: [0] = the ECAM config slice.
    spans: Vec<MmioSpan>,
    ecam_function: Option<(u16, u8, bool)>,
    /// Byte registers in a boot-provided I/O-port range.
    io_port: Option<CapHandle>,
    /// The line (badge = GSI) and its cap, when the tranche conveys
    /// one (`ROLE_IRQ`).
    line: u64,
    irq: Option<CapHandle>,
}

/// Parses the birthright tranche (`arg0`'s page) and maps every device
/// span. Fail-closed: a missing role or a refused mapping is a boot
/// refusal, never a guess.
fn bring_up_tranche(tranche_va: usize) -> Option<DeviceAuthority> {
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        say(b"ser: tranche: parse refused");
        return None;
    };
    let Some(self_as) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
        say(b"ser: tranche: no self-AS");
        return None;
    };
    let as_cap = CapHandle(self_as.handle as usize);
    let Some(door) = tranche.first(nomad::tranche::ROLE_DOORBELL) else {
        say(b"ser: tranche: no doorbell");
        return None;
    };
    let doorbell = CapHandle(door.handle as usize);
    let mut spans = Vec::new();
    let mut next_va = DEVICE_WINDOWS;
    let ecam_function = tranche.first(nomad::tranche::ROLE_MMIO)
        .map(|entry| (entry.ecam_function_id(), entry.ecam_bus_lo(), entry.ecam_is_slice()));
    for (index, entry) in tranche.all(nomad::tranche::ROLE_MMIO).enumerate() {
        let frame = CapHandle(entry.handle as usize);
        let pages = if index == 0 { entry.ecam_pages() } else { entry.span() };
        if pages == 0 {
            say(b"ser: tranche: empty MMIO span");
            return None;
        }
        if let SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Ref,
            as_cap,
            CapKind::Ref,
            next_va as usize,
            Rights::READ.union(Rights::WRITE),
        ) {
            say(b"ser: tranche: MMIO map refused");
            return None;
        }
        spans.push(MmioSpan {
            va: next_va,
            phys: entry.badge,
            pages,
        });
        next_va += pages * 0x1000;
    }
    let io_port = tranche
        .first(nomad::tranche::ROLE_IOPORT)
        .filter(|entry| entry.aux > u64::from(srv_serial::uart::REG_SCR))
        .map(|entry| CapHandle(entry.handle as usize));
    // For MMIO the config window comes before the BAR.
    if spans.is_empty() && io_port.is_none() {
        say(b"ser: tranche: no MMIO, no ports");
        return None;
    }
    // The line: the tranche's ROLE_IRQ when the loader baked one;
    // v1's boot set conveys none for the serial (the sidecar's word
    // stands in for the poll — the manifest round replaces it).
    let (line, irq) = match tranche.first(nomad::tranche::ROLE_IRQ) {
        Some(e) => (e.badge, Some(CapHandle(e.handle as usize))),
        None => (0, None),
    };
    Some(DeviceAuthority {
        doorbell,
        as_cap,
        spans,
        ecam_function,
        io_port,
        line,
        irq,
    })
}

/// The span covering `[base, base + len)` (the BAR's page-rounded
/// authority — a sub-page BAR is covered by its whole page's frame,
/// the old `window_covering` rule restated over the tranche).
fn span_covering<'a>(spans: &'a [MmioSpan], base: u64, len: u64) -> Option<&'a MmioSpan> {
    spans.iter().find(|s| {
        s.phys <= base && base + len <= s.phys.saturating_add(s.pages * 0x1000)
    })
}

struct PortUart {
    range: CapHandle,
}

impl UartIo for PortUart {
    fn r8(&mut self, reg: u8) -> u8 {
        match nomad::ioport::read8(self.range, CapKind::Ref, u16::from(reg)) {
            SysResult::Ok(value) => value as u8,
            SysResult::Err(_) => boot_fail(b"ser: I/O-port read refused", 3),
        }
    }

    fn w8(&mut self, reg: u8, value: u8) {
        if let SysResult::Err(_) =
            nomad::ioport::write8(self.range, CapKind::Ref, u16::from(reg), value)
        {
            boot_fail(b"ser: I/O-port write refused", 3);
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // The loader's start arguments: arg0 = the tranche page's VA,
    // arg1 = the self-AS handle (the same word the tranche's
    // `ROLE_SELF_AS` entry records — the tranche is the authority).
    say(b"ser: up (nomad tranche)");

    let Some(auth) = bring_up_tranche(arg0) else {
        boot_fail(b"ser: tranche incomplete......", 1);
    };
    if let Some(range) = auth.io_port {
        run_uart(PortUart { range }, &auth);
    }

    // The discovered function is conveyed with the ECAM grant.
    let Some((id, bus_lo, sliced)) = auth.ecam_function else {
        boot_fail(b"ser: no function identity.....", 1);
    };
    let bus = (id >> 8) as u8;
    let device = ((id >> 3) & 31) as u8;
    let function = (id & 7) as u8;
    if bus < bus_lo { boot_fail(b"ser: function bus outside....", 1); }
    let config = &auth.spans[0];
    let span_bytes = config.pages * 0x1000;
    let offset = if sliced { 0 }
        else { pci::EcamWindow::function_offset(bus - bus_lo, device, function) };
    if offset + 0x1000 > span_bytes {
        // The slice does not reach the function — a spawn bug (the
        // loader granted the wrong span).
        boot_fail(b"ser: config slice short......", 1);
    }
    let mut window = pci::FunctionWindow::new(config.va + offset, bus, device, function);
    let Some(bar) = srv_serial::server::register_bar_of(&mut window, bus, device, function)
    else {
        boot_fail(b"ser: no memory BAR decodes....", 3);
    };

    // The register file's frame grant: the `ROLE_MMIO` span covering
    // the decoded BAR, page-aligned down and page-rounded up (the
    // frame's authority is the page-rounded span; a sub-page register
    // file maps its whole page, never a straddle).
    let page_base = bar.base & !(srv_serial::mmio::PAGE - 1);
    let regs_pages = (bar.base + bar.size - page_base).div_ceil(srv_serial::mmio::PAGE);
    let Some(span) = span_covering(&auth.spans[1..], page_base, regs_pages * srv_serial::mmio::PAGE)
    else {
        // No granted span covers the decoded BAR: the register file
        // has no authority — the documented refusal.
        boot_fail(b"ser: no span covers the BAR....", 2);
    };
    // SAFETY: the span's frame is mapped (bring_up_tranche) over the
    // whole page-rounded range; the register file sits at the BAR's
    // page offset inside it.
    let regs_mmio = unsafe {
        srv_serial::mmio::Mmio::from_raw_parts(
            span.va + (page_base - span.phys),
            regs_pages * srv_serial::mmio::PAGE,
        )
    };

    run_uart(MmioUart { mmio: regs_mmio, stride: STRIDE }, &auth);
}

fn run_uart(io: impl UartIo, auth: &DeviceAuthority) -> ! {
    let mut uart = Uart16550::new(io);
    if !uart.probe() {
        boot_fail(b"ser: probe refused............", 3);
    }
    let Some(div) = srv_serial::uart::divisor(HOUSE_CLOCK_HZ, HOUSE_BAUD) else {
        boot_fail(b"ser: divisor refused..........", 3);
    };
    uart.bring_up(div);
    let mut dev = SerialDev::new(uart);

    // The loop: one park point, GIO-stream in, replies home. The
    // frame scratch draws the window arena's upper half (the loop's
    // session rings own the base — see `frame::FRAMES_BASE`). An
    // error return (doorbell dead, kernel refusal) exits — with its
    // voice: the run loop's error rides the boot log first.
    let mut resolver = FrameResolverReal::new(auth.as_cap);
    let code = srv_serial::shim::run(
        &mut dev,
        &mut resolver,
        auth.line,
        auth.irq,
        auth.doorbell,
        auth.as_cap,
    );
    say(b"ser: run returned an error");
    exit(code);
}
