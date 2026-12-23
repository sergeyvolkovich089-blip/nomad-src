//! drv-virtio-gpu on the target: the tranche, the virtio transport and
//! the two queues under [`drv_gpu::card::Card`].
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
use drv_gpu::card::{Card, Control, Dead, Dma, CHAIN_MAX};
use displayabi::backend::DISPLAY_BACKEND_OUTPUTS_MAX;
use displayabi::VOID_CAP;
use drv_gpu::serve::{CardHandler, Waker};
use drv_gpu::wire;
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

/// One pool run: the queues, the commands and the responses.
const SLAB_ORDER: u64 = 6;
const SLAB_VA: u64 = 0x0000_6900_0000_0000;
/// Room for ATTACH_BACKING of the longest piece list: 128 MiB in 64 KiB
/// pieces is 2048 entries of 16 bytes.
const COMMAND_BYTES: usize = 9 * PAGE as usize;
/// A command is two descriptors. Every output may have a chain queued,
/// and one command more is waited for: 50, and the size is a power of two.
const QUEUE_SIZE: usize = 64;
const CONTROL_QUEUE: u16 = 0;
const CURSOR_QUEUE_SIZE: usize = 16;
const CURSOR_QUEUE: u16 = 1;
const CHAINS: usize = DISPLAY_BACKEND_OUTPUTS_MAX as usize;
/// The memory of one queued command: the command, then the response.
const CELL: usize = 128;
const CELL_RESPONSE: usize = CELL - wire::HEADER;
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

/// A present's commands on the control queue.
#[derive(Clone, Copy, Default)]
struct Chain {
    /// The commands the device has not answered: token and length.
    open: [Option<(u16, usize)>; CHAIN_MAX],
    /// The device refused one of them.
    refused: bool,
    /// When the device is given up.
    end: usize,
}

/// The device's queues: on the control queue one command that is waited
/// for, and a chain per output that is not.
struct Queue {
    transport: GpuTransport,
    queue: VirtQueue<RealHal, QUEUE_SIZE>,
    /// The command and response memory, inside the DMA slab.
    command: &'static mut [u8],
    response: &'static mut [u8],
    chains: [Chain; CHAINS],
    /// `CHAINS * CHAIN_MAX` cells, in the slab too.
    cells: &'static mut [u8],
    cursors: Option<CursorQueue>,
    dead: bool,
}

/// The cursor queue. The device answers with an empty used entry.
struct CursorQueue {
    queue: VirtQueue<RealHal, CURSOR_QUEUE_SIZE>,
    /// Cell → the token of the command in it.
    open: [Option<u16>; CURSOR_QUEUE_SIZE],
    cells: &'static mut [u8],
}

impl CursorQueue {
    /// Frees the cells the device has read.
    fn reap(&mut self) -> Result<(), Dead> {
        while let Some(token) = self.queue.peek_used() {
            let cell = self.open.iter().position(|t| *t == Some(token)).ok_or(Dead)?;
            let command = &self.cells[cell * wire::CURSOR..][..wire::CURSOR];
            // SAFETY: the buffer `add` took under this token.
            unsafe { self.queue.pop_used(token, &[command], &mut []) }.map_err(|_| Dead)?;
            self.open[cell] = None;
        }
        Ok(())
    }

    fn run(&mut self, transport: &mut GpuTransport, command: &[u8], wait: bool) -> Result<(), Dead> {
        let end = deadline();
        let cell = loop {
            self.reap()?;
            match self.open.iter().position(Option::is_none) {
                Some(cell) => break cell,
                None => rest_until(end)?,
            }
        };
        let memory = &mut self.cells[cell * wire::CURSOR..][..wire::CURSOR];
        memory.copy_from_slice(command);
        // SAFETY: the cell lives in the slab, and stays untouched until
        // the token comes back.
        let token = unsafe { self.queue.add(&[memory], &mut []) }.map_err(|_| Dead)?;
        self.open[cell] = Some(token);
        if self.queue.should_notify() {
            transport.notify(CURSOR_QUEUE);
        }
        while wait && self.open[cell].is_some() {
            rest_until(end)?;
            self.reap()?;
        }
        Ok(())
    }
}

impl Queue {
    /// Nothing the device holds can be trusted from now on: it may still
    /// write into the buffers, so no queue is used again.
    fn die(&mut self) -> Dead {
        if !self.dead {
            self.dead = true;
            nomad::log::log(b"drv-virtio-gpu: the card is silent");
        }
        Dead
    }

    /// Books the answers the device has given, up to the command `own`,
    /// which is its caller's to pop. `true`: `own` is next.
    fn reap(&mut self, own: Option<u16>) -> Result<bool, Dead> {
        while let Some(token) = self.queue.peek_used() {
            if own == Some(token) {
                return Ok(true);
            }
            let found = self.chains.iter().enumerate().find_map(|(slot, chain)| {
                let n = chain.open.iter().position(|c| c.is_some_and(|(t, _)| t == token))?;
                Some((slot, n, chain.open[n]?.1))
            });
            let Some((slot, n, length)) = found else { return Err(self.die()) };
            let cell = &mut self.cells[(slot * CHAIN_MAX + n) * CELL..][..CELL];
            let (command, answer) = cell.split_at_mut(CELL_RESPONSE);
            // SAFETY: the buffers `start` gave to `add` under this token.
            let popped = unsafe { self.queue.pop_used(token, &[&command[..length]], &mut [&mut *answer]) };
            let refused = wire::response(answer) != Some(wire::RESP_OK_NODATA);
            if popped.is_err() {
                return Err(self.die());
            }
            self.chains[slot].refused |= refused;
            self.chains[slot].open[n] = None;
        }
        Ok(false)
    }

    /// Whether any chain still waits for the device.
    fn is_busy(&self) -> bool {
        self.chains.iter().flat_map(|c| &c.open).any(Option::is_some)
    }

    fn kick(&mut self) {
        if self.queue.should_notify() {
            self.transport.notify(CONTROL_QUEUE);
        }
    }

    /// Puts the pair on the queue and waits for the device, yielding the
    /// CPU. An error is a broken queue or a silent device.
    fn round_trip(&mut self, length: usize, answer: usize) -> Result<(), Dead> {
        // SAFETY: both buffers live in the slab for the driver's life, and
        // nobody touches them before `pop_used` returns the same token.
        let added = unsafe { self.queue.add(&[&self.command[..length]], &mut [&mut self.response[..answer]]) };
        let token = added.map_err(|_| Dead)?;
        self.kick();
        let end = deadline();
        while !self.reap(Some(token))? {
            rest_until(end)?;
        }
        // SAFETY: the buffers `add` took under this token.
        unsafe { self.queue.pop_used(token, &[&self.command[..length]], &mut [&mut self.response[..answer]]) }
            .map(|_| ())
            .map_err(|_| Dead)
    }
}

impl Control for Queue {
    fn run(&mut self, command: &[u8], response: &mut [u8]) -> Result<(), Dead> {
        if self.dead || command.len() > self.command.len() || response.len() > self.response.len() {
            return Err(Dead);
        }
        self.command[..command.len()].copy_from_slice(command);
        self.response[..response.len()].fill(0);
        if self.round_trip(command.len(), response.len()).is_err() {
            return Err(self.die());
        }
        response.copy_from_slice(&self.response[..response.len()]);
        Ok(())
    }

    fn start(&mut self, slot: usize, chain: &[Vec<u8>]) -> Result<(), Dead> {
        if self.dead {
            return Err(Dead);
        }
        // Only chains need the interrupt: whoever runs a command waits
        // for it.
        self.queue.set_dev_notify(true);
        self.chains[slot] = Chain { end: deadline(), ..Chain::default() };
        for (n, command) in chain.iter().enumerate() {
            let cell = &mut self.cells[(slot * CHAIN_MAX + n) * CELL..][..CELL];
            let (memory, answer) = cell.split_at_mut(CELL_RESPONSE);
            memory[..command.len()].copy_from_slice(command);
            answer.fill(0);
            // SAFETY: the cell lives in the slab, and stays untouched
            // until `reap` pops the token.
            let added = unsafe { self.queue.add(&[&memory[..command.len()]], &mut [answer]) };
            let Ok(token) = added else { return Err(self.die()) };
            self.chains[slot].open[n] = Some((token, command.len()));
        }
        self.kick();
        Ok(())
    }

    fn chain(&mut self, slot: usize, wait: bool) -> Result<Option<bool>, Dead> {
        if self.dead {
            return Err(Dead);
        }
        loop {
            self.reap(None)?;
            let chain = self.chains[slot];
            if chain.open.iter().all(Option::is_none) {
                if !self.is_busy() {
                    self.queue.set_dev_notify(false);
                }
                return Ok(Some(!chain.refused));
            }
            if is_past(chain.end) {
                return Err(self.die());
            }
            if !wait {
                return Ok(None);
            }
            let _ = nomad::task::task_yield();
        }
    }

    fn cursor(&mut self, command: &[u8], wait: bool) -> Result<(), Dead> {
        let done = match &mut self.cursors {
            Some(cursors) if !self.dead => cursors.run(&mut self.transport, command, wait),
            _ => return Err(Dead),
        };
        done.map_err(|_| self.die())
    }

    fn has_cursor(&self) -> bool {
        self.cursors.is_some()
    }

    fn now(&mut self) -> u64 {
        nomad::time::time_now().unwrap_or(0) as u64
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

fn is_past(end: usize) -> bool {
    nomad::time::time_now().ok().is_none_or(|now| now >= end)
}

/// Gives the CPU away once, unless the time is up.
fn rest_until(end: usize) -> Result<(), Dead> {
    if is_past(end) {
        return Err(Dead);
    }
    let _ = nomad::task::task_yield();
    Ok(())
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

/// The server's wake lane and the card's interrupt lines.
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

    fn wake(&mut self, word: u64) {
        if self.wake != VOID_CAP {
            // A full doorbell belongs to a busy server: it looks at the
            // card before its next topology answer anyway, and asks
            // about a pending present by itself.
            let _ = nomad::server::irq_notify(nomad::caps::handle_of(self.wake), word);
        }
    }

    fn ack(&mut self, line: u64) {
        // The demux worker forwards the vector's own handle as its line.
        let _ = nomad::sleep::irq_ack(CapHandle(line as usize), CapKind::Owned);
    }
}

/// Negotiates the device and brings its queues up.
fn bring_up(mut transport: GpuTransport) -> Option<(Queue, u32)> {
    transport.begin_init(Feature::VERSION_1);
    let scanouts = transport.read_config_space::<u32>(CFG_SCANOUTS).ok()?;
    let mut queue = VirtQueue::new(&mut transport, CONTROL_QUEUE, false, false).ok()?;
    queue.set_dev_notify(false);
    // A card without it only has no cursor.
    let cursor_queue = VirtQueue::new(&mut transport, CURSOR_QUEUE, false, false).ok();
    transport.finish_init();
    // SAFETY: HAL was mounted before the transport was made.
    let slab = unsafe { &HAL.net_ref().slab };
    let run = |bytes: usize| {
        let (at, _) = slab.alloc_zeroed(bytes)?;
        // SAFETY: a fresh run of the slab's permanent mapping, owned by
        // nobody else.
        Some(unsafe { core::slice::from_raw_parts_mut(at, bytes) })
    };
    let (command, response) = (run(COMMAND_BYTES)?, run(PAGE as usize)?);
    let cells = run(CHAINS * CHAIN_MAX * CELL)?;
    let cursors = match cursor_queue {
        Some(mut queue) => {
            queue.set_dev_notify(false);
            let cells = run(CURSOR_QUEUE_SIZE * wire::CURSOR)?;
            Some(CursorQueue { queue, open: [None; CURSOR_QUEUE_SIZE], cells })
        }
        None => None,
    };
    let chains = [Chain::default(); CHAINS];
    Some((Queue { transport, queue, command, response, chains, cells, cursors, dead: false }, scanouts))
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
    let vectors = wire_sources(
        &mut window,
        bus,
        dev,
        func,
        bars,
        &mut RealMsix::new(device.handle, kind),
        [Source::Config, Source::Queue(CONTROL_QUEUE)],
    );
    let armed = vectors.ok().filter(|lines| {
        let lines =
            lines.map(|line| nomad::demux::DemuxLine { cap: CapHandle(line as usize), kind: CapKind::Owned, line });
        drv::serve::spawn_demux_lines(as_cap, door, &lines)
    });
    // Without the interrupts the server still sees a changed monitor
    // whenever it asks, and a present answers when it is over.
    card.interrupts = armed.is_some();
    nomad::log::log(if card.interrupts { b"drv-virtio-gpu: up" } else { b"drv-virtio-gpu: up, no irq" });

    let (door, as_cap) = (CapHandle(door as usize), CapHandle(as_cap as usize));
    let end = match ServerLoop::bind_conveyed(door, as_cap) {
        Ok(mut server) => server.run(&mut CardHandler {
            card: &mut card,
            waker: Lane { wake: VOID_CAP },
            queue_line: armed.map(|[_, queue]| queue),
        }),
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
