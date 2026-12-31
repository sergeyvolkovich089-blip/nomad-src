//! drv-rng — VirtIO entropy device driver (virtio-rng).
//!
//! Brings up a VirtIO RNG PCI device (`1af4:1044` modern / `1af4:1005`
//! transitional) through `virtio-drivers`' `VirtIORng` and feeds entropy
//! into the kernel CSPRNG via `SYS_RANDOM_ADD` (`nomad::random::random_add`),
//! reseeding periodically.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use alloc::vec::Vec;
use virtio_drivers::device::rng::VirtIORng;
use virtio_drivers::transport::pci::bus::{DeviceFunction, PciRoot};
use virtio_drivers::transport::pci::PciTransport;

use drv::mmio::Mapper;
use pci::access::FunctionWindow;
use pci::bar::command_enable;

use drv_net::adapter::{Bars, ContigSlab, HalMount, HalNet, NicConfig, RealContigSys};
use drv_net::platform::PlatformTransport;

const HEAP_BYTES: usize = 128 * 1024;
const SLAB_ORDER: u64 = 3; // 8 pages = 32 KiB
const SLAB_VA: u64 = 0x0000_6900_0000_0000;

struct BumpHeap {
    buf: UnsafeCell<[u8; HEAP_BYTES]>,
    next: AtomicUsize,
}
unsafe impl Sync for BumpHeap {}

#[global_allocator]
static HEAP: BumpHeap = BumpHeap {
    buf: UnsafeCell::new([0; HEAP_BYTES]),
    next: AtomicUsize::new(0),
};

unsafe impl GlobalAlloc for BumpHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(1);
        let size = layout.size();
        loop {
            let cur = self.next.load(Ordering::Relaxed);
            let aligned = (cur + align - 1) & !(align - 1);
            let Some(end) = aligned.checked_add(size) else {
                return core::ptr::null_mut();
            };
            if end > HEAP_BYTES {
                return core::ptr::null_mut();
            }
            if self
                .next
                .compare_exchange_weak(cur, end, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                // SAFETY: disjoint slice inside static buffer.
                return unsafe { (self.buf.get() as *mut u8).add(aligned) };
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(0xFF)
}

fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize)
}

struct MmioSpan {
    cap: u64,
    phys: u64,
    pages: u64,
}

struct MappedSpan {
    phys: u64,
    pages: u64,
    va: u64,
}

static HAL: HalMount<RealContigSys> = HalMount::unmounted();
drv_net::define_hal!(RealHal, HAL, RealContigSys);

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: u64, _arg1: u64) -> ! {
    let Some(page) = (|| {
        if arg0 == 0 || arg0 & 0xFFF != 0 {
            return None;
        }
        // SAFETY: loader mapped the tranche page at `arg0`.
        Some(unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) })
    })() else {
        exit(1);
    };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else { exit(1) };
    let Some(as_entry) = tranche.first(nomad::tranche::ROLE_SELF_AS) else { exit(1) };
    let as_cap = as_entry.handle;
    let Some(pool_entry) = tranche.first(nomad::tranche::ROLE_POOL) else { exit(1) };
    let Some(ecam_entry) = tranche.first(nomad::tranche::ROLE_MMIO) else { exit(1) };

    let function_id = ecam_entry.ecam_function_id();
    let bus_lo = ecam_entry.ecam_bus_lo();
    let mut spans = Vec::new();
    for (index, entry) in tranche.all(nomad::tranche::ROLE_MMIO).enumerate() {
        let pages = if index == 0 { entry.ecam_pages() } else { entry.span() };
        if pages == 0 {
            exit(1);
        }
        spans.push(MmioSpan { cap: entry.handle, phys: entry.badge, pages });
    }
    if spans.is_empty() {
        exit(1);
    }

    let mut mapper = Mapper::new(as_cap);
    let mut mapped = Vec::new();
    for span in &spans {
        let Ok(window) = mapper.map(span.cap, span.pages) else {
            exit(4);
        };
        mapped.push(MappedSpan { phys: span.phys, pages: span.pages, va: window.base() });
    }

    let bus = (function_id >> 8) as u8;
    let device = ((function_id >> 3) & 31) as u8;
    let function = (function_id & 7) as u8;
    if bus < bus_lo {
        exit(1);
    }
    let dev_fn = DeviceFunction { bus, device, function };
    if !dev_fn.valid() {
        exit(1);
    }
    let cfg = &mapped[0];
    let span_bytes = cfg.pages * drv::mmio::PAGE;
    let offset = if ecam_entry.ecam_is_slice() {
        0
    } else {
        pci::EcamWindow::function_offset(bus - bus_lo, device, function)
    };
    if offset + devabi::ECAM_FUNCTION_LEN > span_bytes {
        exit(2);
    }
    let mut fw = FunctionWindow::new(cfg.va + offset, bus, device, function);
    command_enable(&mut fw, bus, device, function, pci::COMMAND_MEMORY | pci::COMMAND_BUS_MASTER);

    let bars = Bars::new();
    for span in &mapped[1..] {
        let len = span.pages * drv::mmio::PAGE;
        // SAFETY: one add per span.
        if !unsafe { bars.add(span.phys, len, span.va) } {
            exit(4);
        }
    }

    let bdf = nomad::dma::bdf(bus as u64, device as u64, function as u64);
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
    let dma_bits = tranche.first(nomad::tranche::ROLE_DEVICE).map_or(0, |e| e.aux as u8);
    if let nomad::SysResult::Err(_) = nomad::dma::dma_attach_bits(device_cap, device_kind, dma_bits) {
        exit(4);
    }
    let sys = RealContigSys::new(pool_entry.handle, as_cap, device_cap.0 as u64, device_kind);
    let slab = match ContigSlab::new(sys, SLAB_ORDER, SLAB_VA) {
        Ok(s) => s,
        Err(_) => exit(4),
    };
    // SAFETY: installed once before PciTransport/VirtIORng uses RealHal.
    unsafe { HAL.mount(HalNet { slab, bars }) };

    let mut pci_root = PciRoot::new(NicConfig::new(fw, bus, device, function));
    let transport = match PciTransport::new::<RealHal, _>(&mut pci_root, dev_fn) {
        Ok(t) => t,
        Err(_) => exit(3),
    };
    let mut rng: VirtIORng<RealHal, PlatformTransport<PciTransport>> =
        match VirtIORng::new(PlatformTransport::new(transport)) {
            Ok(r) => r,
            Err(_) => exit(3),
        };

    // Initial seed: 64 bytes -> 256 bits of kernel entropy credit.
    let mut buf = [0u8; 64];
    if let Ok(n) = rng.request_entropy(&mut buf)
        && n > 0
    {
        let _ = nomad::random::random_add(device_cap, device_kind, &buf[..n]);
        nomad::log::log(b"drv-rng: seeded kernel CSPRNG");
    }

    // Periodic reseed loop (every ~30s).
    let freq = match nomad::time::time_freq() {
        nomad::SysResult::Ok(f) if f > 0 => f as u64,
        _ => 1_000_000,
    };
    let period = freq.saturating_mul(30);
    let mut next_reseed = match nomad::time::time_now() {
        nomad::SysResult::Ok(t) => (t as u64).saturating_add(period),
        nomad::SysResult::Err(_) => period,
    };
    loop {
        let _ = nomad::task::task_yield();
        let now = match nomad::time::time_now() {
            nomad::SysResult::Ok(t) => t as u64,
            nomad::SysResult::Err(_) => continue,
        };
        if now >= next_reseed {
            if let Ok(n) = rng.request_entropy(&mut buf)
                && n > 0
            {
                let _ = nomad::random::random_add(device_cap, device_kind, &buf[..n]);
            }
            next_reseed = now.saturating_add(period);
        }
    }
}
