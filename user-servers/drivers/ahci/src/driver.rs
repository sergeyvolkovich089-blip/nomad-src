//! What both binaries are: the birthright, the mappings, the server loop.
//!
//! Every disk found is handed to SRV.FS. Without `FS_MEDIA_WHOLE`: a machine's
//! built-in disk is not the system's to rearrange, only the root volume's
//! partition on it is written to. Each disk answers to its own random badge,
//! which only SRV.FS gets: the driver's plain service door, which SRV.Dev hands
//! to whoever claims the controller, serves no sectors.

use alloc::{format, rc::Rc, vec::Vec};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;

use drv::{kit::Kit, mmio::Mapper};
use drv_ahci::{Area, Controller, Disk, Hba, reaches_64_bits};
use ioserver_disk::{device::BlockDevice, frame::{FRAME_WINDOW, FrameResolverReal}, media::{Lane, Medium}, server::Volume, shim};
use nomad::cap::{CapHandle, CapKind, Rights, cap_destroy};
use nomad::server::{Handler, Reply, ServerLoop};
use nomad::tranche::Tranche;
use nomad::{SysResult, dma, mem, sleep, task, time};

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    say(&format!("{info}"));
    task::task_exit(EXIT_FAILED)
}

/// SRV.Dev starts the driver again, up to its limit.
const EXIT_FAILED: usize = 1;

const AREA_VA: usize = 0x0000_6800_0000_0000;
const FS_RING_VA: usize = AREA_VA + 0x1_0000_0000;
const FRAMES_BYTES: u64 = 0x1000_0000;
/// PCI configuration space.
const COMMAND: u64 = 4;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_MASTER: u16 = 1 << 2;
const COMMAND_NO_INTX: u16 = 1 << 10;
const BAR5: u64 = 0x24;

/// A log record holds `LINE - 1` bytes; a longer text goes on in more.
fn say(text: &str) {
    for part in text.as_bytes().chunks(nomad::log::LINE - 1 - 6) {
        nomad::log::log(&[b"ahci: ", part].concat());
    }
}

fn fail(what: &str) -> ! {
    say(what);
    task::task_exit(EXIT_FAILED)
}

fn checked(result: SysResult, what: &str) -> usize {
    match result {
        SysResult::Ok(value) => value,
        SysResult::Err(code) => fail(&format!("{what}: {code}")),
    }
}

/// The mapped register file and the kernel's clock.
struct Registers {
    base: *mut u8,
    ticks_per_second: u64,
    /// What this task sleeps on; nobody wakes it.
    nap: CapHandle,
}

/// A wait this young only spins: most commands end sooner than a sleep.
const SPIN: Duration = Duration::from_micros(30);

impl Hba for Registers {
    fn read(&self, reg: u32) -> u32 {
        // SAFETY: the core stays inside the register file it was given the
        // length of, which is mapped at `base`, uncached.
        unsafe { self.base.add(reg as usize).cast::<u32>().read_volatile() }
    }

    fn write(&self, reg: u32, value: u32) {
        // SAFETY: as in `read`.
        unsafe { self.base.add(reg as usize).cast::<u32>().write_volatile(value) };
    }

    fn now(&self) -> Duration {
        let ticks = time::time_now().ok().unwrap_or(0) as u64;
        let (seconds, rest) = (ticks / self.ticks_per_second, ticks % self.ticks_per_second);
        Duration::new(seconds, (rest * 1_000_000_000 / self.ticks_per_second) as u32)
    }

    fn rest(&self, waited: Duration) {
        if waited < SPIN {
            return core::hint::spin_loop();
        }
        // An eighth of the wait so far: a wait is overslept by that at most.
        let nap = (waited / 8).clamp(Duration::from_micros(20), Duration::from_millis(1));
        let ticks = nap.as_nanos() as u64 * (self.ticks_per_second / 1000) / 1_000_000;
        let until = time::time_now().ok().unwrap_or(0) + ticks as usize;
        let _ = sleep::sleep_wait_until(self.nap, CapKind::Owned, until);
    }
}

struct Served {
    badge: u64,
    port: u32,
    volume: Volume<Disk<Registers>>,
}

struct Disks {
    controller: Rc<Controller<Registers>>,
    disks: Vec<Served>,
    resolver: FrameResolverReal,
}

/// Failures told of: a dying disk must not fill the log.
const FAULTS_TOLD: usize = 32;
static FAULTS: AtomicUsize = AtomicUsize::new(0);

fn drop_caps(caps: [u64; 4]) {
    for cap in caps {
        if cap != gio::VOID_CAP && cap != 0 {
            let _ = cap_destroy(CapHandle(cap as usize));
        }
    }
}

impl Handler for Disks {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        let invocation = shim::Invocation { brand: badge, resume_cap: 0, data, caps };
        let words = match self.disks.iter_mut().find(|disk| disk.badge == badge) {
            Some(disk) => {
                let words = shim::handle(&mut disk.volume, &mut self.resolver, &invocation);
                if let Some(fault) = disk.volume.device_mut().take_fault()
                    && FAULTS.fetch_add(1, Ordering::Relaxed) < FAULTS_TOLD
                {
                    say(&format!("port {}: op {} at {}: {fault:x?}", disk.port, data[0], data[2]));
                }
                words
            }
            None => {
                let mut words = [0; 4];
                gio::Reply::err(invocation.request().tag, gio::GIO_E_REFUSED).encode(&mut words);
                words
            }
        };
        drop_caps(caps);
        if self.controller.broken() {
            fail("the controller does not stop, starting over");
        }
        Reply::ok(words)
    }

    fn notify(&mut self, _badge: u64, _data: [u64; 4], caps: [u64; 4]) {
        drop_caps(caps);
    }
}

/// The disk's name in SRV.FS: the controller's place and the port's letter.
fn name(bdf: u64, port: u32) -> alloc::string::String {
    let letter = b"abcdefghijklmnopqrstuvwxyz012345"[port as usize & 31];
    format!("sd{bdf:04x}{}", char::from(letter))
}

/// `arg0`: the boot tranche. `read_only`: no write command exists.
pub fn run(arg0: usize, read_only: bool) -> ! {
    // SAFETY: the loader mapped the tranche page before the task's start.
    if !unsafe { libmalloc::global::init_from_tranche(arg0) } {
        task::task_exit(EXIT_FAILED);
    }
    // SAFETY: as above; the page stays mapped.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let tranche = Tranche::parse(page).unwrap_or_else(|| fail("no boot tranche"));
    let kit = Kit::discover(&tranche).unwrap_or_else(|| fail("incomplete boot tranche"));
    let (fs_door, door_mint) = Lane::caps(&tranche).unwrap_or_else(|| fail("no way to SRV.FS"));
    let (pool, as_cap) = (CapHandle(kit.pool as usize), CapHandle(kit.as_cap as usize));
    let device = CapHandle(kit.device.cap as usize);
    let bdf = tranche.first(nomad::tranche::ROLE_MMIO).map_or(0, |config| u64::from(config.ecam_function_id()));

    let mut mapper = Mapper::new(kit.as_cap);
    let config = kit.config.unwrap_or_else(|| fail("no configuration page"));
    let mut config = mapper.map(config.cap, 1).unwrap_or_else(|code| fail(&format!("configuration page: {code}")));
    let bar = u64::from(config.r32(BAR5) & !0xf);
    let window = kit.window_covering(bar, 0x180).copied().unwrap_or_else(|| fail("no register file"));
    let mapped = mapper.map(window.cap, window.len.div_ceil(4096))
        .unwrap_or_else(|code| fail(&format!("register file: {code}")));
    let command = config.r16(COMMAND) & !COMMAND_MASTER;
    config.w16(COMMAND, command | COMMAND_MEMORY | COMMAND_NO_INTX);
    let registers = Registers {
        base: (mapped.base() + (bar - window.base)) as *mut u8,
        ticks_per_second: checked(time::time_freq(), "clock") as u64,
        nap: CapHandle(checked(sleep::sleep_handle_create(), "sleep handle")),
    };

    // 0: the manager set no limit.
    let bits = match kit.device.dma_bits {
        bits if reaches_64_bits(&registers) => bits,
        0 => 32,
        bits => bits.min(32),
    };
    checked(dma::dma_attach_bits(device, CapKind::Ref, bits), "attach DMA");
    let order = Area::BYTES.div_ceil(4096).next_power_of_two().trailing_zeros() as usize;
    let frame = CapHandle(checked(mem::mem_alloc_kind(pool, CapKind::Ref, order), "shared memory"));
    checked(mem::mem_map(frame, CapKind::Owned, as_cap, CapKind::Ref, AREA_VA, Rights::READ.union(Rights::WRITE)), "map shared memory");
    let map = checked(dma::dma_map_kind(device, CapKind::Ref, frame, CapKind::Owned, 3), "map shared memory for the controller");
    let address = checked(dma::dma_address(CapHandle(map)), "the controller's address") as u64;
    // SAFETY: freshly allocated frames, in one run, mapped at `AREA_VA` for
    // us and at `address` for the controller, and used for nothing else.
    let area = unsafe {
        core::ptr::write_bytes(AREA_VA as *mut u8, 0, Area::BYTES);
        Area::new(NonNull::new_unchecked(AREA_VA as *mut u8), address)
    };
    config.w16(COMMAND, config.r16(COMMAND) | COMMAND_MASTER);

    let controller = Controller::start(registers, area, window.base + window.len - bar)
        .unwrap_or_else(|error| fail(&format!("start: {error:?}")));
    let start = nomad::random::u64().unwrap_or_else(|_| checked(time::time_now(), "clock") as u64);
    let (mut disks, mut places) = (Vec::new(), Vec::new());
    for (port, found) in controller.disks(read_only) {
        let disk = match found {
            Ok(disk) => disk,
            Err(why) => {
                say(&format!("port {port}: no disk: {why:x?}"));
                continue;
            }
        };
        let info = disk.info();
        let access = if info.media_ro { ", read-only" } else { "" };
        say(&format!("port {port}: {} ({} x {}{access})", disk.model(), info.lba_count, info.block_size));
        let model = disk.model();
        let volume = Volume::new(disk).unwrap_or_else(|_| fail("an impossible disk"));
        // Never 0, and below the badges the server loop gives connections.
        let badge = (start & (u64::MAX >> 3) | 1 << 60) ^ u64::from(port) << 8;
        disks.push(Served { badge, port, volume });
        places.push((port, badge, model));
    }
    if disks.is_empty() {
        say("no disks");
        task::task_exit(devabi::DRV_EXIT_PROBE_DECLINED as usize);
    }

    let mut server = ServerLoop::bind_conveyed(CapHandle(kit.service_ep as usize), as_cap)
        .unwrap_or_else(|_| fail("bind the service door"));
    let lane = Lane { fs_door, door_mint, pool, as_cap, ring_va: FS_RING_VA };
    let mut session = lane.connect().unwrap_or_else(|| fail("connect to SRV.FS"));
    let resolver = FrameResolverReal::with_window(as_cap, FRAME_WINDOW, FRAME_WINDOW + FRAMES_BYTES);
    let mut handler = Disks { controller, disks, resolver };
    for (port, badge, model) in places {
        let name = name(bdf, port);
        let medium = Medium { id: fs::FS_SATA_MEDIA_PREFIX | u64::from(port) << 16 | bdf, name: &name, model: &model, flags: 0, badge };
        say(&match lane.arrive(&mut session, &medium, &mut server, &mut handler) {
            Some(true) => format!("{name} mounted"),
            Some(false) => format!("{name} registered"),
            None => format!("{name} refused by SRV.FS"),
        });
    }
    let error = server.run(&mut handler);
    fail(&format!("server loop: {error:?}"))
}
