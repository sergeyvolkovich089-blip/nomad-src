//! drv-nic — the ring-NIC driver: Intel e1000/e1000e and Realtek
//! RTL8111/8168 behind one NIC_ABI surface. The chip is picked by the
//! function's vendor:device word; everything else (tranche, windows,
//! IOMMU, the vector, the serve loop) is shared with drv-net through
//! `pcinic` and `dispatch`.
//!
//! ## Exit codes
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the birthright was incomplete |
//! | 2 | the config grant does not reach the function |
//! | 3 | the chip refused bring-up (unknown id, reset stuck, no MAC) |
//! | 4 | a kernel effect refused (map, pool, IOMMU) |
//! | 5 | the register BAR was not granted |
//! | 8 | panic |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use alloc::vec::Vec;

use drv::frame::FrameResolverReal;
use drv_net::adapter::{ContigSlab, RealContigSys, PAGE};
use drv_net::dispatch::{NicDevice, RealNotifyRoute, Slots, Volume, RX_SLOTS, TX_SLOTS};
use drv_net::pcinic::{log, DescRing, MmioRegs, PciNic};
use drv_net::{e1000, rtl8168};

const HEAP_SIZE: usize = 256 * 1024;

struct Bump {
    offset: AtomicUsize,
    arena: UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: the arena is handed out only through the atomic bump.
unsafe impl Sync for Bump {}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(1);
        let mut old = self.offset.load(Ordering::Relaxed);
        loop {
            let at = (old + align - 1) & !(align - 1);
            let Some(end) = at.checked_add(layout.size()).filter(|&e| e <= HEAP_SIZE) else {
                nomad::log::log(b"drv-nic: heap exhausted");
                return core::ptr::null_mut();
            };
            match self.offset.compare_exchange_weak(old, end, Ordering::Relaxed, Ordering::Relaxed) {
                // SAFETY: `at..end` lies inside the arena.
                Ok(_) => return unsafe { (*self.arena.get()).as_mut_ptr().add(at) },
                Err(seen) => old = seen,
            }
        }
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static HEAP: Bump = Bump { offset: AtomicUsize::new(0), arena: UnsafeCell::new([0; HEAP_SIZE]) };

#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let text = match info.location() {
        Some(l) => alloc::format!("drv-nic panic: {}:{} {}", l.file(), l.line(), info.message()),
        None => alloc::format!("drv-nic panic: {}", info.message()),
    };
    log(&text);
    exit(8)
}

fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize)
}

/// The DMA run: order 5 = 32 pages. Two descriptor rings (one page
/// each), 14 RX + 8 TX slot pages; the rest is headroom.
const SLAB_ORDER: u64 = 5;
const SLAB_VA: u64 = 0x0000_6900_0000_0000;

enum Chip {
    Intel(e1000::Eerd),
    Realtek,
}

fn chip_of(id: (u16, u16)) -> Option<Chip> {
    if e1000::IDS.contains(&id) {
        Some(Chip::Intel(e1000::Eerd::of(id.1)))
    } else if rtl8168::IDS.contains(&id) {
        Some(Chip::Realtek)
    } else {
        None
    }
}

fn ring(slab: &ContigSlab<RealContigSys>, count: usize, stride: usize) -> DescRing {
    let Some((cpu, iova)) = slab.alloc_zeroed(count * stride) else { exit(4) };
    DescRing { cpu, iova, count, stride }
}

fn slots(slab: &ContigSlab<RealContigSys>, count: usize) -> Slots {
    let Some(first) = slab.take_run(count) else { exit(4) };
    Slots { base: (slab.window_va_pub() + first as u64 * PAGE) as *mut u8, count, stride: PAGE as usize }
}

/// The shared tail: the slots, the RX surface, the vector, the loop.
fn serve<D: NicDevice>(
    nic: &mut PciNic,
    dev: D,
    slab: &'static ContigSlab<RealContigSys>,
    tokens: usize,
    enable: impl FnOnce(&mut D),
) -> ! {
    let rx = slots(slab, RX_SLOTS);
    let tx = slots(slab, TX_SLOTS);
    let mut volume = Volume::new(dev, rx, tx, tokens, RealNotifyRoute { as_cap: nic.auth.as_cap });
    // SAFETY: the slot regions are the slab's own pages.
    if unsafe { volume.bring_rx() }.is_err() {
        exit(3);
    }
    let msi: Vec<u64> = nic.wire_vector().map(|c| alloc::vec![c.line]).unwrap_or_default();
    log(if msi.is_empty() { "drv-nic: INTx line" } else { "drv-nic: message vector" });
    enable(&mut volume.dev);
    let mut resolver = FrameResolverReal::new(nic.auth.as_cap);
    let code = drv_net::dispatch::run(&mut volume, &mut resolver, &nic.auth, &msi);
    exit(code)
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: u64, _arg1: u64) -> ! {
    let mut nic = match PciNic::bring_up(arg0) {
        Ok(n) => n,
        Err(code) => exit(code),
    };
    let id = nic.id();
    let Some(chip) = chip_of(id) else {
        log(&alloc::format!("drv-nic: {:04x}:{:04x} is not mine", id.0, id.1));
        exit(3)
    };
    let slab = match nic.slab(SLAB_ORDER, SLAB_VA) {
        Ok(s) => s,
        Err(code) => exit(code),
    };
    match chip {
        Chip::Intel(eerd) => {
            let Some(base) = nic.bar_window(0, 0x20000) else { exit(5) };
            // SAFETY: BAR0's 128 KiB register file, mapped for life.
            let regs = unsafe { MmioRegs::new(base, 0x20000) };
            let rx = ring(slab, e1000::RING, e1000::DESC);
            let tx = ring(slab, e1000::RING, e1000::DESC);
            let dev = match e1000::E1000::new(regs, slab, rx, tx, eerd) {
                Ok(d) => d,
                Err(why) => {
                    log(&alloc::format!("drv-nic: e1000: {why}"));
                    exit(3)
                }
            };
            log(&alloc::format!("drv-nic: e1000 {:04x} link {}", id.1, dev.link_up()));
            serve(&mut nic, dev, slab, e1000::RING, |d| d.enable_irqs())
        }
        Chip::Realtek => {
            // The MMIO register file is BAR2 (BAR0 is I/O ports); some
            // boards put it at BAR1. 256 bytes are all we touch.
            let Some(base) = nic.bar_window(2, 0x100).or_else(|| nic.bar_window(1, 0x100)) else { exit(5) };
            // SAFETY: the register file, mapped for life.
            let regs = unsafe { MmioRegs::new(base, 0x100) };
            let rx = ring(slab, rtl8168::RING, rtl8168::DESC);
            let tx = ring(slab, rtl8168::RING, rtl8168::DESC);
            let dev = match rtl8168::Rtl8168::new(regs, slab, rx, tx) {
                Ok(d) => d,
                Err(why) => {
                    log(&alloc::format!("drv-nic: rtl8168: {why}"));
                    exit(3)
                }
            };
            log(&alloc::format!("drv-nic: rtl8168 xid {:03x} link {}", dev.xid, dev.link_up()));
            serve(&mut nic, dev, slab, rtl8168::RING, |d| d.enable_irqs())
        }
    }
}
