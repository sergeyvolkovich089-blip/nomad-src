//! drv-virtio-gpu on the target: the tranche, the virtio transport and
//! the control queue under [`drv_gpu::card::Card`].
//!
//! | exit code | why |
//! |---|---|
//! | 1 | the tranche is missing a role, or the heap could not be armed |
//! | 2 | the config span does not reach the function |
//! | 3 | the transport or the device refused the bring-up |
//! | 4 | a kernel effect refused (a map, the DMA domain, the pool) |
//! | 5 | the card did not answer its first command |
//! | 0x100+ | the server loop's error word |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec::Vec;
use drv::mmio::Mapper;
use drv_gpu::card::{Card, Control, Dead, Dma};
use displayabi::backend::DISPLAY_BACKEND_WAKE_LINE;
use displayabi::VOID_CAP;
use drv_gpu::serve::{CardHandler, Waker};
use drv_net::adapter::{Bars, ContigSlab, HalMount, HalNet, NicConfig, RealContigSys, PAGE};
use drv_net::msix::{wire_sources, RealMsix, Source};
use drv_net::platform::PlatformTransport;
use nomad::cap::{CapHandle, CapKind};
use nomad::server::{LoopError, ServerLoop};
use nomad::SysResult;
use pci::access::FunctionWindow;
use pci::bar::command_enable;
use virtio_drivers::device::common::Feature;
use virtio_drivers::queue::VirtQueue;
use virtio_drivers::transport::pci::bus::{DeviceFunction, PciRoot};
use virtio_drivers::transport::pci::PciTransport;
use virtio_drivers::transport::Transport;

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"drv-virtio-gpu: panic");
    exit(8)
}

fn exit(code: usize) -> ! {
    nomad::task::task_exit(code)
}

/// One pool run: the queue, the command and the response.
const SLAB_ORDER: u64 = 6;
const SLAB_VA: u64 = 0x0000_6900_0000_0000;
/// Room for ATTACH_BACKING of the longest piece list: 128 MiB in 64 KiB
/// pieces is 2048 entries of 16 bytes.
const COMMAND_BYTES: usize = 9 * PAGE as usize;
const QUEUE_SIZE: usize = 8;
const CONTROL_QUEUE: u16 = 0;
/// A command the host has not answered by then never will be.
const DEADLINE_SECONDS: usize = 3;

// The device's configuration (virtio 1.3 §5.7.4).
const CFG_EVENTS_READ: usize = 0;
const CFG_EVENTS_CLEAR: usize = 4;
const CFG_SCANOUTS: usize = 8;
const EVENT_DISPLAY: u32 = 1;

static HAL: HalMount<RealContigSys> = HalMount::unmounted();
drv_net::define_hal!(RealHal, HAL, RealContigSys);

type GpuTransport = PlatformTransport<PciTransport>;

/// The control queue, one command at a time.
struct Queue {
    transport: GpuTransport,
    queue: VirtQueue<RealHal, QUEUE_SIZE>,
    /// The command and response memory, inside the DMA slab.
    command: &'static mut [u8],
    response: &'static mut [u8],
    dead: bool,
}

impl Control for Queue {
    fn run(&mut self, command: &[u8], response: &mut [u8]) -> Result<(), Dead> {
        // After a timeout the device may still write into the buffers:
        // the queue is never used again.
        if self.dead || command.len() > self.command.len() || response.len() > self.response.len() {
            return Err(Dead);
        }
        self.command[..command.len()].copy_from_slice(command);
        let answer = &mut self.response[..response.len()];
        answer.fill(0);
        let done = round_trip(&mut self.queue, &mut self.transport, &self.command[..command.len()], answer);
        if done.is_none() {
            self.dead = true;
            nomad::log::log(b"drv-virtio-gpu: the card is silent");
            return Err(Dead);
        }
        response.copy_from_slice(answer);
        Ok(())
    }

    fn display_event(&mut self) -> bool {
        let Ok(events) = self.transport.read_config_space::<u32>(CFG_EVENTS_READ) else {
            return false;
        };
        if events & EVENT_DISPLAY == 0 {
            return false;
        }
        self.transport.write_config_space::<u32>(CFG_EVENTS_CLEAR, EVENT_DISPLAY).is_ok()
    }

    fn command_max(&self) -> usize {
        self.command.len()
    }
}

/// Puts the pair on the queue and waits for the device, yielding the
/// CPU. `None` past the deadline or on a broken queue.
fn round_trip(
    queue: &mut VirtQueue<RealHal, QUEUE_SIZE>,
    transport: &mut GpuTransport,
    command: &[u8],
    answer: &mut [u8],
) -> Option<u32> {
    // SAFETY: both buffers live in the slab for the driver's life, and
    // nobody touches them before `pop_used` returns the same token.
    let token = unsafe { queue.add(&[command], &mut [&mut *answer]) }.ok()?;
    if queue.should_notify() {
        transport.notify(CONTROL_QUEUE);
    }
    let end = deadline();
    while !queue.can_pop() {
        if nomad::time::time_now().ok().is_none_or(|now| now >= end) {
            return None;
        }
        let _ = nomad::task::task_yield();
    }
    // SAFETY: the buffers `add` took under this token.
    unsafe { queue.pop_used(token, &[command], &mut [answer]) }.ok()
}

fn deadline() -> usize {
    match (nomad::time::time_now(), nomad::time::time_freq()) {
        (SysResult::Ok(now), SysResult::Ok(freq)) => now.saturating_add(freq.saturating_mul(DEADLINE_SECONDS)),
        _ => 0,
    }
}

/// The card's IOMMU domain.
struct Domain {
    device: CapHandle,
    kind: CapKind,
}

impl Dma for Domain {
    fn map(&mut self, frame: u64) -> Result<(u64, u64), u64> {
        const READ: usize = 1;
        let (handle, kind) = (nomad::caps::handle_of(frame), nomad::caps::kind_of(frame));
        let map = match nomad::dma::dma_map_kind(self.device, self.kind, handle, kind, READ) {
            SysResult::Ok(map) => map,
            SysResult::Err(code) => return Err(code as u64),
        };
        match nomad::dma::dma_address(CapHandle(map)) {
            SysResult::Ok(addr) => Ok((addr as u64, map as u64)),
            SysResult::Err(code) => {
                let _ = nomad::dma::dma_unmap(CapHandle(map));
                Err(code as u64)
            }
        }
    }

    fn unmap(&mut self, map: u64) -> bool {
        matches!(nomad::dma::dma_unmap(CapHandle(map as usize)), SysResult::Ok(_))
    }

    fn drop_cap(&mut self, frame: u64) {
        let _ = nomad::cap::cap_destroy(nomad::caps::handle_of(frame));
    }
}

/// The server's wake lane and the card's one interrupt line.
struct Lane {
    wake: u64,
}

impl Waker for Lane {
    fn set(&mut self, lane: u64) {
        let old = core::mem::replace(&mut self.wake, lane);
        if old != VOID_CAP {
            let _ = nomad::cap::cap_destroy(nomad::caps::handle_of(old));
        }
    }

    fn wake(&mut self) {
        if self.wake != VOID_CAP {
            // A full doorbell belongs to a busy server: it looks at the
            // card before its next topology answer anyway.
            let _ = nomad::server::irq_notify(nomad::caps::handle_of(self.wake), DISPLAY_BACKEND_WAKE_LINE);
        }
    }

    fn ack(&mut self, line: u64) {
        // The demux worker forwards the vector's own handle as its line.
        let _ = nomad::sleep::irq_ack(CapHandle(line as usize), CapKind::Owned);
    }
}

/// Negotiates the device and brings its control queue up.
fn bring_up(mut transport: GpuTransport) -> Option<(Queue, u32)> {
    transport.begin_init(Feature::VERSION_1);
    let scanouts = transport.read_config_space::<u32>(CFG_SCANOUTS).ok()?;
    let queue = VirtQueue::new(&mut transport, CONTROL_QUEUE, false, false).ok()?;
    transport.finish_init();
    // SAFETY: HAL was mounted before the transport was made.
    let slab = unsafe { &HAL.net_ref().slab };
    let (command, _) = slab.alloc_zeroed(COMMAND_BYTES)?;
    let (response, _) = slab.alloc_zeroed(PAGE as usize)?;
    // SAFETY: two fresh runs of the slab's permanent mapping, owned by
    // nobody else.
    let (command, response) = unsafe {
        (
            core::slice::from_raw_parts_mut(command, COMMAND_BYTES),
            core::slice::from_raw_parts_mut(response, PAGE as usize),
        )
    };
    Some((Queue { transport, queue, command, response, dead: false }, scanouts))
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: u64, _arg1: u64) -> ! {
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0 as usize) } {
        exit(1);
    }
    // SAFETY: the same page, read-only boot protocol.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else { exit(1) };
    let role = |r| match tranche.first(r) {
        Some(entry) => entry,
        None => exit(1),
    };
    let as_cap = role(nomad::tranche::ROLE_SELF_AS).handle;
    let door = role(nomad::tranche::ROLE_DOORBELL).handle;
    let pool = role(nomad::tranche::ROLE_POOL).handle;
    let device = role(nomad::tranche::ROLE_DEVICE);
    let ecam = role(nomad::tranche::ROLE_MMIO);

    let id = ecam.ecam_function_id();
    let (bus, dev, func) = ((id >> 8) as u8, (id >> 3 & 31) as u8, (id & 7) as u8);
    let mut mapper = Mapper::new(as_cap);
    let Ok(cfg) = mapper.map(ecam.handle, ecam.ecam_pages()) else { exit(4) };
    let offset = if ecam.ecam_is_slice() {
        0
    } else if bus >= ecam.ecam_bus_lo() {
        pci::EcamWindow::function_offset(bus - ecam.ecam_bus_lo(), dev, func)
    } else {
        exit(1)
    };
    if offset + devabi::ECAM_FUNCTION_LEN > ecam.ecam_pages() * PAGE {
        exit(2);
    }
    let mut window = FunctionWindow::new(cfg.base() + offset, bus, dev, func);
    command_enable(&mut window, bus, dev, func, pci::COMMAND_MEMORY | pci::COMMAND_BUS_MASTER);

    // Only the BARs virtio's registers live in. virtio-vga's BAR 0 is
    // the VGA framebuffer, which srv-display has mapped write-combined;
    // a second mapping here would give it another memory type.
    let wanted = virtio_bars(&window, bus, dev, func);
    let bars = Bars::new();
    for span in tranche.all(nomad::tranche::ROLE_MMIO).skip(1) {
        let bytes = span.span() * PAGE;
        if !wanted.iter().any(|&base| base >= span.badge && base < span.badge + bytes) {
            continue;
        }
        let Ok(view) = mapper.map(span.handle, span.span()) else { exit(4) };
        // SAFETY: one add per span.
        if !unsafe { bars.add(span.badge, bytes, view.base()) } {
            exit(4);
        }
    }

    let (device_cap, kind) = (CapHandle(device.handle as usize), CapKind::Ref);
    if let SysResult::Err(_) = nomad::dma::dma_attach_bits(device_cap, kind, device.aux as u8) {
        exit(4);
    }
    let sys = RealContigSys::new(pool, as_cap, device.handle, kind);
    let Ok(slab) = ContigSlab::new(sys, SLAB_ORDER, SLAB_VA) else { exit(4) };
    // SAFETY: once, before any use of RealHal.
    unsafe { HAL.mount(HalNet { slab, bars }) };

    let function = DeviceFunction { bus, device: dev, function: func };
    let mut root = PciRoot::new(NicConfig::new(window, bus, dev, func));
    let Ok(transport) = PciTransport::new::<RealHal, _>(&mut root, function) else { exit(3) };
    let Some((queue, scanouts)) = bring_up(PlatformTransport::new(transport)) else { exit(3) };
    let Ok(mut card) = Card::new(queue, Domain { device: device_cap, kind }, scanouts) else { exit(5) };
    // SAFETY: mounted above; the book is read-only after the bring-up.
    let bars = unsafe { HAL.net_ref().bars() };
    let vector = wire_sources(
        &mut window,
        bus,
        dev,
        func,
        bars,
        &mut RealMsix::new(device.handle, kind),
        [Source::Config],
    );
    let armed = vector.is_ok_and(|[line]| {
        let line = nomad::demux::DemuxLine { cap: CapHandle(line as usize), kind: CapKind::Owned, line };
        drv::serve::spawn_demux_lines(as_cap, door, &[line])
    });
    // Without the interrupt the server still sees a changed monitor
    // whenever it asks.
    nomad::log::log(if armed { b"drv-virtio-gpu: up" } else { b"drv-virtio-gpu: up, no irq" });

    let (door, as_cap) = (CapHandle(door as usize), CapHandle(as_cap as usize));
    let end = match ServerLoop::bind_conveyed(door, as_cap) {
        Ok(mut server) => server.run(&mut CardHandler { card: &mut card, waker: Lane { wake: VOID_CAP } }),
        Err(e) => e,
    };
    exit(match end {
        LoopError::Kernel(c) => 0x100 + c as usize,
        LoopError::Window(_) => 0x200,
        LoopError::Protocol => 0x201,
        LoopError::Closed => 0x202,
    })
}

/// The physical bases of the BARs the virtio and MSI-X capabilities name.
fn virtio_bars(window: &FunctionWindow, bus: u8, dev: u8, func: u8) -> Vec<u64> {
    use pci::access::ConfigWindow as _;
    let read = |offset: u16| window.read32(bus, dev, func, offset);
    let mut bases = Vec::new();
    let mut at = (read(0x34) & 0xFC) as u16;
    // 48 capabilities fill the 192 bytes they can live in.
    for _ in 0..48 {
        if at < 0x40 {
            break;
        }
        let head = read(at);
        // Virtio names its BAR in a byte, MSI-X in the table word's low bits.
        let bar = match head & 0xFF {
            0x09 => (read(at + 4) & 0xFF) as u16,
            0x11 => (read(at + 4) & 0x7) as u16,
            _ => 6,
        };
        if bar < 6 {
            let low = read(0x10 + bar * 4);
            let wide = low & 0b110 == 0b100 && bar < 5;
            let high = if wide { read(0x14 + bar * 4) } else { 0 };
            let base = (low & !0xF) as u64 | (high as u64) << 32;
            if low & 1 == 0 && !bases.contains(&base) {
                bases.push(base);
            }
        }
        at = (head >> 8 & 0xFC) as u16;
    }
    bases
}
