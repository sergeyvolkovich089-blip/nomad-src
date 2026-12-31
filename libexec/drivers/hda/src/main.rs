//! drv-hda on the target: the tranche, the registers and the interrupt
//! under [`drv_hda::serve::Card`].
//!
//! | exit code | why |
//! |---|---|
//! | 1 | the tranche is missing a role, or the heap could not be armed |
//! | 2 | the config span does not reach the function |
//! | 3 | the controller does not answer |
//! | 4 | a kernel effect refused (a map, the DMA domain, the pool) |
//! | 5 | no codec has an analog output that is connected |
//! | 6 | the interrupt could not be wired: the stream would never stop |
//! | 0x100+ | the server loop's error word |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use audioabi::backend::VOID_CAP;
use drv_hda::codec::{Codec, Route};
use drv_hda::controller::{Bus, Controller, FORMAT, MEMORY, TAG};
use drv_hda::serve::{Card, Host};
use drv_net::pcinic::{log, MmioRegs, PciNic, Regs};
use nomad::cap::{CapHandle, CapKind};
use nomad::server::{LoopError, ServerLoop};
use nomad::SysResult;
use pci::access::ConfigWindow;

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    log(&format!("drv-hda: {info}"));
    exit(8)
}

fn exit(code: usize) -> ! {
    nomad::task::task_exit(code)
}

const MEMORY_ORDER: u64 = 1;
const MEMORY_VA: u64 = 0x0000_6900_0000_0000;
/// Every register of a controller with the most streams there can be.
const REGISTERS: u64 = 0x80 + 30 * 0x20;

const INTEL: u16 = 0x8086;
const AMD: u16 = 0x1022;
const ATI: u16 = 0x1002;

struct Hardware {
    regs: MmioRegs,
    memory: *mut u32,
    address: u64,
    /// TIME_NOW ticks in a second.
    freq: usize,
}

impl Bus for Hardware {
    fn r8(&self, at: usize) -> u8 {
        self.regs.r8(at)
    }
    fn r16(&self, at: usize) -> u16 {
        self.regs.r16(at)
    }
    fn r32(&self, at: usize) -> u32 {
        self.regs.r32(at)
    }
    fn w8(&mut self, at: usize, value: u8) {
        self.regs.w8(at, value);
    }
    fn w16(&mut self, at: usize, value: u16) {
        self.regs.w16(at, value);
    }
    fn w32(&mut self, at: usize, value: u32) {
        self.regs.w32(at, value);
    }

    fn load(&self, at: usize) -> u32 {
        assert!(at < MEMORY && at % 4 == 0);
        // SAFETY: inside the run mapped for the driver's life; the device
        // writes it too, so the access is volatile.
        unsafe { core::ptr::read_volatile(self.memory.add(at / 4)) }
    }

    fn store(&mut self, at: usize, value: u32) {
        assert!(at < MEMORY && at % 4 == 0);
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile(self.memory.add(at / 4), value) }
    }

    fn address(&self) -> u64 {
        self.address
    }

    fn rest(&mut self, micros: u32) {
        let now = || nomad::time::time_now().unwrap_or(usize::MAX);
        let end = now().saturating_add(self.freq / 1000 * micros as usize / 1000 + 1);
        while now() < end {
            let _ = nomad::task::task_yield();
        }
    }
}

/// The buffer's DMA mapping, the server's wake lane, the interrupt line.
struct Kernel {
    device: CapHandle,
    kind: CapKind,
    buffer: Option<Buffer>,
    wake: u64,
}

struct Buffer {
    frame: u64,
    map: CapHandle,
}

fn destroy(cap: u64) {
    let _ = nomad::cap::cap_destroy(nomad::caps::handle_of(cap));
}

impl Host for Kernel {
    fn map(&mut self, frame: u64) -> Option<u64> {
        const READ: usize = 1;
        let (handle, kind) = (nomad::caps::handle_of(frame), nomad::caps::kind_of(frame));
        let SysResult::Ok(map) = nomad::dma::dma_map_kind(self.device, self.kind, handle, kind, READ) else {
            destroy(frame);
            return None;
        };
        self.buffer = Some(Buffer { frame, map: CapHandle(map) });
        match nomad::dma::dma_address(CapHandle(map)) {
            SysResult::Ok(address) => Some(address as u64),
            SysResult::Err(_) => {
                self.unmap();
                None
            }
        }
    }

    fn unmap(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            let _ = nomad::dma::dma_unmap(buffer.map);
            destroy(buffer.frame);
        }
    }

    fn drop_cap(&mut self, cap: u64) {
        destroy(cap);
    }

    fn set_wake(&mut self, lane: u64) {
        let old = core::mem::replace(&mut self.wake, lane);
        if old != VOID_CAP {
            destroy(old);
        }
    }

    fn wake(&mut self, word: u64) {
        if self.wake != VOID_CAP {
            // A full doorbell belongs to a busy server: the next period
            // sends another word.
            let _ = nomad::server::irq_notify(nomad::caps::handle_of(self.wake), word);
        }
    }

    fn ack(&mut self, line: u64) {
        // The demux worker forwards the vector's own handle as its line.
        let _ = nomad::sleep::irq_ack(CapHandle(line as usize), CapKind::Owned);
    }
}

/// The card must read memory through the processor's caches: the mixer
/// writes the buffer with ordinary stores.
fn keep_coherent(nic: &mut PciNic, vendor: u16) {
    let (bus, dev, func) = (nic.bus, nic.device, nic.function);
    let mut change = |at: u16, clear: u32, set: u32| {
        let word = nic.window.read32(bus, dev, func, at);
        nic.window.write32(bus, dev, func, at, word & !clear | set);
    };
    match vendor {
        // Byte 0x42, bits 2:0: snooping on.
        AMD | ATI => change(0x40, 0x07 << 16, 0x02 << 16),
        // TCSEL, byte 0x44: traffic class 0, the one that is snooped.
        INTEL => change(0x44, 0x07, 0),
        _ => {}
    }
}

/// The first codec with a connected analog output, its ways open.
fn open_codec(controller: &mut Controller<Hardware>) -> Option<(Codec, alloc::vec::Vec<Route>)> {
    (0..15u8).filter(|n| controller.codecs >> n & 1 != 0).collect::<alloc::vec::Vec<_>>().into_iter().find_map(|address| {
        let codec = Codec::read(controller, address).ok()??;
        let routes = codec.route();
        if routes.is_empty() || codec.open(controller, &routes, TAG, FORMAT).is_err() {
            return None;
        }
        Some((codec, routes))
    })
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: u64, _arg1: u64) -> ! {
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0 as usize) } {
        exit(1);
    }
    let mut nic = match PciNic::bring_up(arg0) {
        Ok(nic) => nic,
        Err(code) => exit(code as usize),
    };
    let (vendor, _) = nic.id();
    keep_coherent(&mut nic, vendor);
    let Some(registers) = nic.bar_window(0, REGISTERS) else { exit(4) };
    let memory = nic.slab(MEMORY_ORDER, MEMORY_VA).ok().and_then(|slab| slab.alloc_zeroed(MEMORY));
    let (Some((memory, address)), SysResult::Ok(freq)) = (memory, nomad::time::time_freq()) else { exit(4) };
    let hardware = Hardware {
        // SAFETY: the BAR stays mapped for the driver's life.
        regs: unsafe { MmioRegs::new(registers, REGISTERS as usize) },
        memory: memory.cast(),
        address,
        freq,
    };
    let Ok(mut controller) = Controller::start(hardware) else { exit(3) };
    let Some((codec, routes)) = open_codec(&mut controller) else {
        log("drv-hda: no analog output is connected");
        controller.stop();
        exit(5)
    };

    let (door, as_cap) = (nic.auth.service_ep, nic.auth.as_cap);
    let armed = nic.wire_vector().is_some_and(|claim| {
        let cap = CapHandle(claim.line as usize);
        let line = nomad::demux::DemuxLine { cap, kind: CapKind::Owned, line: claim.line };
        drv::serve::spawn_demux_lines(as_cap, door, &[line])
    });
    if !armed {
        log("drv-hda: no interrupt");
        controller.stop();
        exit(6);
    }
    log(&format!("drv-hda: codec {:08x}, {} outputs", codec.id, routes.len()));

    let kernel = Kernel {
        device: CapHandle(nic.device_cap as usize),
        kind: nic.device_kind,
        buffer: None,
        wake: VOID_CAP,
    };
    let mut card = Card::new(controller, kernel, &routes, codec.id);
    let end = match ServerLoop::bind_conveyed(CapHandle(door as usize), CapHandle(as_cap as usize)) {
        Ok(mut server) => server.run(&mut card),
        Err(e) => e,
    };
    exit(match end {
        LoopError::Kernel(c) => 0x100 + c as usize,
        LoopError::Window(_) => 0x200,
        LoopError::Protocol => 0x201,
        LoopError::Closed => 0x202,
    })
}
