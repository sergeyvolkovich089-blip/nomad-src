//! The SRV.Dev composition root — the runnable server binary
//! (`--features boot`, target `x86_64-unknown-none`).
//!
//! Everything here is composition: the layers (the ECAM walk, the
//! manifest grammar, the registry, the spawn pipeline, the DEV_ABI
//! dispatcher, the run loop) live in the library, host-tested above
//! the fakes; this file only wires the birthright authority to them
//! and runs the loop. The binary follows the workspace convention —
//! thin composition over a tested library.
//!
//! ## The birthright tranche (the port's boot protocol)
//!
//! The loader bakes the server's authority into one page (the boot
//! tranche, `nomad::tranche`) and passes its VA as `arg0` (`arg1`
//! carries the self-AS handle — cross-checked, never trusted twice):
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (windows, mappings) |
//! | `ROLE_POOL` | the memory pool (`MEM_ALLOC` — the heap and every page draw) |
//! | `ROLE_DOORBELL` | the DEV_ABI service channel (the loop parks here) |
//! | `ROLE_GROUP`, badge 0 | the root task group (`RESOURCE_CLAIM`) |
//! | `ROLE_GROUP`, badge `GROUP_BADGE_CHILDREN` | the drivers' group (their `AS_CREATE`) |
//! | `ROLE_CONFIG` | the config VarTable window (the loader's v5 table) |
//! | `ROLE_SERVICE`, badge `DEV_BRAND_FS` | the FS server's sender cap |
//! | `ROLE_SERVICE`, brand `TIMER_SERVICE_BRAND` | the timer server's sender cap |
//! | `ROLE_MMIO[0]` | ECAM (badge = phys base, aux = pages + first bus) |
//! | `ROLE_DEVICE` (legacy) | pre-registered function caps |
//! | `ROLE_MMIO[1..]` (legacy) | pre-claimed BAR frames |
//! | `ROLE_IRQ` (legacy) | pre-claimed IRQ lines |
//!
//! With no legacy function caps, Dev registers endpoint DeviceKObj
//! through the ECAM gate and claims BAR/IRQ resources through the
//! delegated root-group authority. Pre-claimed tranches remain readable
//! while the boot composition switches over.
//!
//! ## The boot topology pass
//!
//! The ECAM window is mapped into Dev's own window space (the walkers
//! see that mapping's base — the library is virtual-base-agnostic);
//! the walk tables the topology; then one **BAR pass** decodes every
//! claimable function's memory BARs through the same window (the
//! invert-and-restore probe, safe while devices are quiescent) and
//! caches the spans in the registry. The manager's claimed BAR frames
//! cover those spans. A re-probe never touches a live device.
//!
//! ## The open items this binary does not close
//!
//! The QEMU run. The supervision planes (the death watch, the keeper)
//! and the scheduled re-walk's tick delivery are PORT.md kernel gaps
//! — the spawn path refuses the watch by name (the ledger's
//! `WATCH_FAILED` event is the documented degradation) and the
//! composition arms no keeper; see `shim`'s honesty notes.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use devabi::DEV_BRAND_FS;
use srv_dev::manifest::RouteFact;
use srv_dev::pci::{enumerate, ConfigWindow, EcamWindow, FunctionInfo};
use srv_dev::registry::Registry;
use srv_dev::serve::{Authority, Dev, ScanSource};
use srv_dev::spawn::BarWindow;
use srv_dev::transport::{io_ports, irq_lines, RealCalls, RealKernel};
use srv_dev::fsread::FsClient;
use timerabi::TIMER_SERVICE_BRAND;

/// The server's heap: libmalloc (dlmalloc over `MEM_ANON`, 2026-12-08)
/// — frees and reuses memory (the growing bump before it never freed:
/// a long-lived manager leaked every request's allocations) and is
/// thread-safe (the spawn worker allocates beside the loop). Armed in
/// `_start`'s first breath, before the first allocation.
#[global_allocator]
static HEAP_ALLOC: libmalloc::global::System = libmalloc::global::System;

/// Fail-fast: a capability server has nothing to unwind into.
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

/// The config window in Dev's own address space (below the FS read
/// window and the table window; mapped for the boot reads, unmapped
/// after — the tranche's `ROLE_CONFIG` frame).
const CONFIG_WINDOW: u64 = 0x0000_4200_0000_0000;

/// Temporary window for reading the platform resource metadata page (`ROLE_MODULE`).
const PLAT_MAP_WINDOW: u64 = 0x0000_4210_0000_0000;

/// The ECAM window's mapping in Dev's own address space: above the
/// config window, same bump-never-rewind rule. Read-write — the BAR
/// pass probes (invert-and-restore) through it; the kernel forces the
/// frame's device memtype, so the mappings are uncacheable however
/// the rights read.
const ECAM_MAP_WINDOW: u64 = 0x0000_4300_0000_0000;

/// The parsed birthright.
struct Birthrights {
    as_cap: u64,
    pool_cap: u64,
    doorbell: u64,
    /// The root task group (the authority of `RESOURCE_CLAIM`); `0` =
    /// not granted — every claim refuses.
    group: u64,
    /// The drivers' group (their `AS_CREATE`); `0` = not granted — the
    /// spawn pipeline's load stage refuses by name.
    drivers: u64,
    /// The "devf"-branded FS sender — optional until the loader's
    /// wiring grant exists (manifests load lazily; the registry just
    /// starts empty then).
    fs_cap: Option<u64>,
    /// The timer sender (the loader's `tsrv` grant — the failure
    /// budget's decay clock).
    timer_cap: Option<u64>,
    /// The platform providers Init conveyed: `(class, client badge,
    /// service endpoint cap)`.
    platform: Vec<(u32, u16, u64, u64)>,
    /// `(ecam id, device cap)` — the delegated functions.
    devices: Vec<(u64, u64)>,
    /// `ROLE_MMIO` in loader order: [0] = the ECAM window, [1..] =
    /// the BAR frames — `(cap, phys base, pages)`.
    mmio: Vec<(u64, u64, u64)>,
    ecam_bus_lo: u8,
    /// The config VarTable's frame: `(cap, pages)`.
    config: Option<(u64, u64)>,
    /// Platform device descriptor page (`ROLE_MODULE` with `"PLAT"` magic).
    plat_module: Option<u64>,
    /// Delegated platform `ROLE_IOPORT` caps `(cap, phys, aux)`.
    plat_ioports: Vec<(u64, u64, u64)>,
    /// Delegated platform `ROLE_IRQ` caps `(cap, gsi, aux)`.
    plat_irqs: Vec<(u64, u64, u64)>,
    /// Mint authority over the own doorbell (`ROLE_DOOR_MINT`): the
    /// spawn worker's wake-the-loop sender is minted from it; `0` — no
    /// worker, spawns run on the loop.
    door_mint: u64,
}

/// Parses the birthright tranche (`arg0`'s page). Fail-closed: a
/// missing mandatory role is a boot refusal, never a guess.
fn bring_up_tranche(tranche_va: usize) -> Option<Birthrights> {
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let tranche = nomad::tranche::Tranche::parse(page)?;
    let as_cap = tranche.first(nomad::tranche::ROLE_SELF_AS)?.handle;
    let pool_cap = tranche.first(nomad::tranche::ROLE_POOL)?.handle;
    let doorbell = tranche.first(nomad::tranche::ROLE_DOORBELL)?.handle;
    let group_of = |badge| {
        tranche.all(nomad::tranche::ROLE_GROUP).find(|e| e.badge == badge).map_or(0, |e| e.handle)
    };
    let (group, drivers) = (group_of(0), group_of(nomad::tranche::GROUP_BADGE_CHILDREN));
    if drivers == 0 {
        nomad::log::log(b"dev: no group (spawns refuse)");
    }
    let mut fs_cap = None;
    let mut timer_cap = None;
    // The service senders: the loader mints each with the consumer
    // brand as its badge — the old discovery vocabulary, now baked by
    // the cashier instead of scanned from the table.
    let mut platform = Vec::new();
    for entry in tranche.all(nomad::tranche::ROLE_SERVICE) {
        // A platform provider Init spawned (the RTC, the power button):
        // the aux flag, the class key in aux's low 48 bits, the
        // clients' badge as the entry's own.
        if entry.aux & devabi::DEV_GRANT_PROVIDER != 0 {
            let key = entry.aux & ((1 << 48) - 1);
            let (class, version) = devabi::dev_class_key_split(key).unwrap_or((0, 0));
            let version = if version == 0 { devabi::DEV_VERSION_DEFAULT } else { version };
            platform.push((class, version, entry.badge, entry.handle));
            continue;
        }
        match entry.badge {
            DEV_BRAND_FS => fs_cap = fs_cap.or(Some(entry.handle)),
            fs::FS_MEDIA_BRAND => srv_dev::transport::MEDIA_SENDER
                .store(entry.handle, core::sync::atomic::Ordering::Relaxed),
            TIMER_SERVICE_BRAND => {
                timer_cap = timer_cap.or(Some(entry.handle));
                // Init grants it delegable: also the drivers' `timer` source.
                srv_dev::transport::TIMER_SENDER.store(entry.handle, core::sync::atomic::Ordering::Relaxed);
            }
            _ => {}
        }
    }
    let devices = tranche
        .all(nomad::tranche::ROLE_DEVICE)
        .map(|e| (e.badge, e.handle))
        .collect();
    let ecam_bus_lo = tranche.first(nomad::tranche::ROLE_MMIO)
        .map_or(0, |e| e.ecam_bus_lo());
    let mmio = tranche
        .all(nomad::tranche::ROLE_MMIO)
        .map(|e| (e.handle, e.badge, e.ecam_pages()))
        .collect();
    // The seeded IRQ lines (badge = line): the spawn's `irq_create`
    // mints the matching one into the driver.
    let mut plat_irqs = Vec::new();
    for entry in tranche.all(nomad::tranche::ROLE_IRQ) {
        irq_lines::install(entry.badge, entry.handle);
        plat_irqs.push((entry.handle, entry.badge, entry.aux));
    }
    let plat_ioports = tranche
        .all(nomad::tranche::ROLE_IOPORT)
        .map(|e| (e.handle, e.badge, e.aux))
        .collect();
    let plat_module = tranche.first(nomad::tranche::ROLE_MODULE).map(|e| e.handle);
    let config = tranche
        .first(nomad::tranche::ROLE_CONFIG)
        .map(|e| (e.handle, e.aux));
    let door_mint = tranche.first(nomad::tranche::ROLE_DOOR_MINT).map_or(0, |e| e.handle);
    srv_dev::transport::DOOR_MINT.store(door_mint, core::sync::atomic::Ordering::Relaxed);
    Some(Birthrights {
        door_mint,
        as_cap,
        pool_cap,
        doorbell,
        group,
        drivers,
        fs_cap,
        timer_cap,
        platform,
        devices,
        mmio,
        ecam_bus_lo,
        config,
        plat_module,
        plat_ioports,
        plat_irqs,
    })
}

struct RuntimePci {
    found: Vec<FunctionInfo>,
    devices: Vec<(u64, u64)>,
    frames: Vec<BarWindow>,
    routes: Vec<RouteFact>,
    /// The I/O BARs.
    ports: Vec<srv_dev::platform::Taken>,
}

/// The manager's own PCI authority path. No loader-built per-function
/// caps or BAR list are needed: ECAM gates DEVICE_REGISTER, and the
/// delegated root-group WRITE right gates RESOURCE_CLAIM.
fn claim_pci_resources(
    group: u64,
    ecam_cap: u64,
    base: usize,
    bus_lo: u8,
    bus_hi: u8,
) -> Result<RuntimePci, &'static [u8]> {
    if group == 0 { return Err(b"dev: no resource authority"); }
    let mut window = srv_dev::bootstrap::EcamMapping { base, bus_lo, bus_hi };
    let mut found = Vec::new();
    let mut frames = Vec::new();
    let mut ports = Vec::new();
    srv_dev::bootstrap::probe(&mut window, bus_lo, bus_hi,
        |info| { found.push(info); Ok::<_, ()>(()) },
        |resource| {
            let handle = match nomad::resources::claim(
                nomad::caps::handle_of(group as u64),
                nomad::caps::kind_of(group as u64),
                resource.kind, resource.phys, resource.len, resource.flags,
            ) {
                // Claimed here: an owned cap (the kind rides the word).
                nomad::SysResult::Ok(handle) => nomad::caps::owned_word(handle),
                nomad::SysResult::Err(_) => return Err(()),
            };
            if resource.kind == nomad::boot::RES_MMIO {
                frames.push(BarWindow { cap: handle, base: resource.phys, len: resource.len });
            } else if resource.kind == nomad::boot::RES_IRQ {
                irq_lines::install(resource.phys, handle);
            } else if resource.kind == nomad::boot::RES_IOPORT {
                // The function's I/O BAR: conveyed to its driver as a
                // `ROLE_IOPORT` grant at spawn (devid = ECAM id << 12).
                io_ports::install(resource.devid >> 12, handle, resource.phys, resource.len);
                ports.push((resource.kind, resource.phys, resource.len));
            }
            Ok(())
        }).map_err(|_| b"dev: PCI resource claim failed" as &'static [u8])?;

    let mut devices = Vec::new();
    let mut routes = Vec::new();
    for info in &found {
        if !info.is_endpoint() { continue; }
        let handle = match nomad::dma::device_register(
            nomad::caps::handle_of(ecam_cap as u64),
            nomad::caps::kind_of(ecam_cap as u64),
            info.ecam_id() as usize,
        ) {
            // Registered here: an owned device cap.
            nomad::SysResult::Ok(handle) => nomad::caps::owned_word(handle),
            nomad::SysResult::Err(_) => return Err(b"dev: DEVICE_REGISTER failed"),
        };
        devices.push((info.ecam_id(), handle));
        let irq = window.read32(info.bus, info.device, info.function, 0x3c);
        let line = (irq & 255) as u32;
        let pin = ((irq >> 8) & 255) as u8;
        if (1..=4).contains(&pin) && (1..255).contains(&line) {
            routes.push(RouteFact { ecam: info.ecam_id(), pin: pin - 1, gsi: line });
        }
    }
    Ok(RuntimePci { found, devices, frames, routes, ports })
}

/// The scratch windows of the video BIOS capture: the ROM (claimed
/// device memory, read-only) and the RAM frame it is copied into. Both
/// are mapped and unmapped inside one capture, never concurrently live
/// with another.
const VBIOS_ROM_WINDOW: usize = 0x0000_4500_0000_0000;
const VBIOS_RAM_WINDOW: usize = 0x0000_4501_0000_0000;

/// Copies a display function's video BIOS into a RAM frame Dev owns
/// (`srv_dev::vbios` — the sequence and the image check). `None`: not
/// a display adapter, no assigned ROM, no authority, or an image that
/// failed its check — never fatal, the driver has other sources.
/// Returns `(frame cap word, byte length)`.
fn capture_vbios(
    br: &Birthrights,
    window: &mut srv_dev::bootstrap::EcamMapping,
    info: &FunctionInfo,
) -> Option<(u64, u64)> {
    use nomad::cap::{CapHandle, CapKind, Rights};
    if br.group == 0 || !srv_dev::vbios::wants_vbios(info) {
        return None;
    }
    let as_handle = nomad::caps::handle_of(br.as_cap as u64);
    let as_kind = nomad::caps::kind_of(br.as_cap as u64);
    srv_dev::vbios::with_rom_decoded(window, info, |rom| {
        // Claim only what can be an image: the ROM's first VBIOS_MAX bytes.
        let span = rom.size.min(srv_dev::vbios::VBIOS_MAX as u64).max(4096);
        let span = (span + 4095) & !4095;
        let claim = match nomad::resources::claim(
            nomad::caps::handle_of(br.group as u64),
            nomad::caps::kind_of(br.group as u64),
            nomad::boot::RES_MMIO,
            rom.base,
            span,
            nomad::boot::RES_R | nomad::boot::RES_W | nomad::boot::RES_CACHE_UC,
        ) {
            nomad::SysResult::Ok(h) => CapHandle(h),
            nomad::SysResult::Err(_) => return None,
        };
        let result = (|| {
            if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
                claim, CapKind::Owned, as_handle, as_kind, VBIOS_ROM_WINDOW, Rights::READ,
            ) {
                return None;
            }
            let rom_at = VBIOS_ROM_WINDOW as *const u32;
            let mut header = [0u8; srv_dev::vbios::HEADER_BYTES];
            for (i, word) in header.chunks_exact_mut(4).enumerate() {
                // SAFETY: the window maps `span` (>= 4096) bytes of ROM.
                let v = unsafe { core::ptr::read_volatile(rom_at.add(i)) };
                word.copy_from_slice(&v.to_le_bytes());
            }
            let len = srv_dev::vbios::image_len(&header, info, rom.size)?;
            let pages = len.div_ceil(4096);
            let order = pages.next_power_of_two().trailing_zeros() as usize;
            let frame = match nomad::mem::mem_alloc_kind(
                nomad::caps::handle_of(br.pool_cap as u64),
                nomad::caps::kind_of(br.pool_cap as u64),
                order,
            ) {
                nomad::SysResult::Ok(h) => CapHandle(h),
                nomad::SysResult::Err(_) => return None,
            };
            let copied = (|| {
                if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
                    frame, CapKind::Owned, as_handle, as_kind, VBIOS_RAM_WINDOW,
                    Rights::READ.union(Rights::WRITE),
                ) {
                    return false;
                }
                let ram = VBIOS_RAM_WINDOW as *mut u32;
                for i in 0..len.div_ceil(4) {
                    // SAFETY: both windows cover `len` rounded up to
                    // pages (the ROM span >= len, the frame >= pages).
                    unsafe { core::ptr::write_volatile(ram.add(i), core::ptr::read_volatile(rom_at.add(i))) };
                }
                let _ = nomad::mem::mem_unmap_kind(as_handle, as_kind, VBIOS_RAM_WINDOW, (1usize << order) * 4096);
                true
            })();
            if !copied {
                let _ = nomad::cap::cap_destroy(frame);
                return None;
            }
            Some((nomad::caps::owned_word(frame.0), len as u64))
        })();
        let _ = nomad::mem::mem_unmap_kind(as_handle, as_kind, VBIOS_ROM_WINDOW, span as usize);
        let _ = nomad::cap::cap_destroy(claim);
        result
    })
}

/// `DEV_OP_RESET`'s executor: Dev's own mapping of the whole ECAM
/// window (config space of every function, parents included) and the
/// kernel clock. The waits block the manager's loop — a reset is a
/// rare recovery path, and 100 ms..1 s of a stalled catalog is cheaper
/// than a second thread touching the same window.
struct EcamReset {
    window: srv_dev::bootstrap::EcamMapping,
    sleeper: nomad::cap::CapHandle,
    ticks_per_ms: usize,
}

impl EcamReset {
    fn new(window: srv_dev::bootstrap::EcamMapping) -> Option<Self> {
        let sleeper = match nomad::sleep::sleep_handle_create() {
            nomad::SysResult::Ok(h) => nomad::cap::CapHandle(h),
            nomad::SysResult::Err(_) => return None,
        };
        let freq = match nomad::time::time_freq() {
            nomad::SysResult::Ok(f) if f > 0 => f,
            _ => return None,
        };
        Some(Self { window, sleeper, ticks_per_ms: (freq / 1000).max(1) })
    }
}

impl srv_dev::reset::ResetPort for EcamReset {
    fn reset(
        &mut self,
        info: &FunctionInfo,
        mode: srv_dev::reset::ResetMode,
    ) -> Result<(), srv_dev::reset::ResetError> {
        let parent = srv_dev::reset::find_parent(
            &self.window,
            self.window.bus_lo..=self.window.bus_hi,
            info.bus,
        );
        let target = srv_dev::reset::Target {
            bus: info.bus,
            device: info.device,
            function: info.function,
            parent,
        };
        let (sleeper, per_ms) = (self.sleeper, self.ticks_per_ms);
        let mut sleep = |ms: u32| {
            let now = match nomad::time::time_now() {
                nomad::SysResult::Ok(t) => t,
                nomad::SysResult::Err(_) => return,
            };
            let deadline = now.saturating_add(per_ms.saturating_mul(ms as usize));
            let _ = nomad::sleep::sleep_wait_until(sleeper, nomad::cap::CapKind::Owned, deadline);
        };
        srv_dev::reset::reset_function(&mut self.window, target, mode, &mut sleep)
    }
}

/// Reads the config window's channel: the loader's v5 `VarTable` (the
/// shared reader — the window view *is* the table).
fn read_config(dev: &mut Dev<RealCalls, RealKernel>, config: (u64, u64)) {
    let (frame_cap, pages) = config;
    if pages == 0 || pages > 16 {
        return;
    }
    // SAFETY: the map is the kernel's to validate; the read below
    // stays inside the granted window.
    if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
        nomad::caps::handle_of(frame_cap as u64),
        nomad::caps::kind_of(frame_cap as u64),
        nomad::caps::handle_of(dev.auth.proc_cap as u64),
        nomad::caps::kind_of(dev.auth.proc_cap as u64),
        CONFIG_WINDOW as usize,
        nomad::cap::Rights::READ,
    ) {
        return;
    }
    // SAFETY: the window covers exactly the granted pages; the table
    // is the loader's bytes (the grant starts at the table — the
    // reader validates the header at offset 0).
    let bytes =
        unsafe { core::slice::from_raw_parts(CONFIG_WINDOW as *const u8, (pages * 4096) as usize) };
    if let Ok(window) = boot_protocol::vars::VarWindow::open(bytes) {
        // The machine's IRQ routing facts — the portable `<irq
        // route="inta"/>` claims resolve against these at spawn time
        // (the config states the smoke's map; the loader owns the
        // ACPI/MADT knowledge on real hardware).
        for fact in srv_dev::config::route_facts::<32>(&window) {
            dev.routes.push(fact);
        }
        // The doors' brand tables — the CLAIM door's claimer brands and
        // the RELEASE door's supervisor half. An absent table is the
        // shut (resp. claimers-only) door: the policy lands with the
        // config, never with a caller's word.
        for brand in srv_dev::config::claim_brands::<32>(&window) {
            dev.claim_brands.push(brand);
        }
        // The configured names (`console` = stream 0, …): the catalog's
        // alias table.
        for alias in srv_dev::config::aliases::<16>(&window) {
            dev.registry.aliases.push(alias);
        }
        for brand in srv_dev::config::release_brands::<32>(&window) {
            dev.release_brands.push(brand);
        }
        // The DEV_LOAD door's brand gate — absent is the shut door
        // (the smoke installs nothing at runtime; the policy lands
        // with Init's own connect brand).
        dev.load_brand = srv_dev::config::load_brand(&window);
        dev.driver_key = srv_dev::config::driver_key(&window);
        // The drain handshake's deadline (C2): 0/absent — off (the kill
        // path alone); a stated word turns RELEASE's best-effort
        // quiesce on, bounded by the timer.
        dev.set_drain_deadline(srv_dev::config::drain_deadline_ms(&window));
        // How often the buses are looked over (0 — never).
        dev.set_rewalk_ms(srv_dev::config::rewalk_ms(&window));
    }
    let _ = nomad::mem::mem_unmap_kind(
        nomad::caps::handle_of(dev.auth.proc_cap as u64),
        nomad::caps::kind_of(dev.auth.proc_cap as u64),
        CONFIG_WINDOW as usize,
        (pages * 4096) as usize,
    );
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, arg1: usize) -> ! {
    // The heap first, by a no-alloc read of the tranche: the growing
    // bump over the birthright pool, the Real kernel seam beside it
    // (the mapping-kind oracle). The full parse below collects Vecs —
    // it must find the heap armed.
    let (as_cap, _pool_cap) = {
        // SAFETY: the loader mapped the tranche page at `arg0` before
        // TASK_START; the page is the process's own boot protocol.
        let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
        let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
            boot_fail(b"dev: tranche unreadable.......");
        };
        match (
            tranche.first(nomad::tranche::ROLE_SELF_AS),
            tranche.first(nomad::tranche::ROLE_POOL),
        ) {
            (Some(own), Some(pool)) => (own.handle, pool.handle),
            _ => boot_fail(b"dev: tranche incomplete......."),
        }
    };
    if as_cap != arg1 as u64 {
        boot_fail(b"dev: tranche self-as mismatch");
    }
    // SAFETY: the loader's tranche page at arg0; armed once, before
    // the first allocation below.
    if !unsafe { libmalloc::global::init_from_tranche(arg0) } {
        boot_fail(b"dev: heap unarmed.............");
    }
    // Birthrights by the boot tranche (arg0's page).
    let Some(br) = bring_up_tranche(arg0) else {
        boot_fail(b"dev: tranche incomplete.......");
    };
    // The pool global (the window managers' and the tranche bake's
    // draw source) and the loader's environment (the two groups and
    // the self-AS handle — the spawn pipeline's load stage).
    nomad::window::set_pool(nomad::caps::handle_of(br.pool_cap as u64));
    srv_dev::spawn::loader_env::arm(br.group, br.drivers, br.as_cap);
    nomad::log::log(b"dev: birthrights ok");

    // The endowment's device frames, in loader order: [0] = the ECAM
    // window (the walk's authority), [1..] = the BAR frames (the
    // spawn path's register-file mints). An absent window means an
    // empty topology — the manager still serves DEV_LOAD against the
    // device caps it holds.
    let ecam = br.mmio.first().copied();
    let mut bar_frames: Vec<BarWindow> = if br.plat_module.is_some() {
        Vec::new()
    } else {
        br.mmio
            .iter()
            .skip(1)
            .map(|&(cap, base, pages)| BarWindow { cap, base, len: pages * 4096 })
            .collect()
    };

    let mut registry = Registry::new();
    let mut discovered_routes = Vec::new();
    // What a device of srv-acpi's table may not name (srv_dev::platform).
    let mut taken = Vec::new();
    // C3: the scan window for the periodic re-walk — the same window
    // as the boot walk (no window — no periodic scan).
    let mut scan_range: Option<u8> = None;
    let mut reset_window: Option<srv_dev::bootstrap::EcamMapping> = None;
    if let Some((ecam_cap, _ecam_phys, ecam_pages)) = ecam {
        // The whole window maps into Dev's space — one `MEM_MAP` of
        // the tranche's frame range (the loader granted it as one
        // span; `aux` is its page count).
        let pages = ecam_pages.max(1);
        // 1 MiB of window per bus; a short window still serves bus 0
        // (the disk smoke's convention).
        let bus_count = (pages * 4096 >> 20).clamp(1, 256);
        let Some(bus_hi) = (br.ecam_bus_lo as u64).checked_add(bus_count - 1)
            .filter(|hi| *hi <= u8::MAX as u64).map(|hi| hi as u8)
        else { boot_fail(b"dev: ECAM bus range invalid"); };
        let bus_range = (bus_count - 1) as u8;
        if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
            nomad::caps::handle_of(ecam_cap as u64),
            nomad::caps::kind_of(ecam_cap as u64),
            nomad::caps::handle_of(br.as_cap as u64),
            nomad::caps::kind_of(br.as_cap as u64),
            ECAM_MAP_WINDOW as usize,
            nomad::cap::Rights::READ.union(nomad::cap::Rights::WRITE),
        ) {
            // A granted window the kernel refuses to map is a broken
            // endowment — fail fast, not empty (the supervisor's cue).
            boot_fail(b"dev: ecam map refused........");
        }
        let (found, caps) = if br.devices.is_empty() {
            let owned = claim_pci_resources(br.group, ecam_cap, ECAM_MAP_WINDOW as usize,
                br.ecam_bus_lo, bus_hi).unwrap_or_else(|tag| boot_fail(tag));
            bar_frames.extend(owned.frames);
            discovered_routes = owned.routes;
            taken = owned.ports;
            (owned.found, owned.devices)
        } else {
            // Older boot tranches already carry the function caps and
            // BARs. Keep their path until init switches to the manager.
            let found = enumerate(&EcamWindow { base: ECAM_MAP_WINDOW, bus_range });
            (found, br.devices.clone())
        };
        if br.ecam_bus_lo == 0 { scan_range = Some(bus_range); }
        reset_window = Some(srv_dev::bootstrap::EcamMapping {
            base: ECAM_MAP_WINDOW as usize, bus_lo: br.ecam_bus_lo, bus_hi,
        });
        registry = Registry::from_enumeration(found, |id| {
            caps.iter().find(|(ecam, _)| *ecam == id).map(|&(_, cap)| cap)
        }, 3);

        // The BAR pass: every claimable function's memory BARs decoded
        // once, while the devices are quiescent, and cached — the spawn
        // path matches these spans against the frames Dev owns, so a
        // re-probe never touches a device that may be live. The
        // sanity filter mirrors the kernel's (a size that is not a sane
        // power of two is a refused probe, not a window).
        let mut window = srv_dev::bootstrap::EcamMapping {
            base: ECAM_MAP_WINDOW as usize, bus_lo: br.ecam_bus_lo, bus_hi,
        };
        registry.find_signers(&window);
        for record in registry.devices.clone() {
            if record.dev_cap == 0 || !record.info.is_endpoint() {
                continue;
            }
            let spans = srv_dev::hotplug::memory_bars(&mut window, &record.info);
            registry.install_bars(record.info.ecam_id(), spans);
            // A display adapter's video BIOS, copied while it is still
            // quiescent (no driver has run); granted at every spawn.
            if let Some((cap, len)) = capture_vbios(&br, &mut window, &record.info) {
                srv_dev::transport::vbios_book::install(record.info.ecam_id(), cap, len);
                srv_dev::fsread::hex_stage(b"dev: vbios bytes=XXXXXXXX.......", len, 17);
            }
        }
    }
    nomad::log::log(b"dev: ecam walked");
    if let Some(plat_mod) = br.plat_module {
        register_platform_devices(&br, &mut registry, plat_mod);
    }
    // The table's shape on the log: functions found, and how many hold
    // a device cap (the claimable ones) — both hex.
    let claimable = registry.devices.iter().filter(|d| d.dev_cap != 0).count() as u64;
    srv_dev::fsread::hex_stage(b"dev: functions=XXXXXXXX.........", registry.devices.len() as u64, 15);
    srv_dev::fsread::hex_stage(b"dev: claimable=XXXXXXXX.........", claimable, 15);

    let auth = Authority {
        proc_cap: br.as_cap,
        pool_cap: br.pool_cap,
        // The old interrupt-controller cap has no nomad counterpart —
        // the IRQ lines ride the tranche's seeded `ROLE_IRQ` caps (the
        // spawn's `irq_create` looks them up by line).
        irqc_cap: 0,
        fs_cap: br.fs_cap,
        // The death watches' landing channel: the same doorbell the
        // loop parks on (a notification arriving between requests
        // queues on it; one parked wait serves both kinds).
        service_ep: br.doorbell,
        // The failure budget's decay clock — the timeless budget when
        // the loader granted no timer sender.
        timer_cap: br.timer_cap,
        // The ECAM window authority: the mint source of every spawned
        // driver's config-space grant (devabi v3) — the frame's own
        // (physical) coordinates, wherever Dev mapped it for itself.
        ecam_cap: ecam.map(|(cap, _, _)| cap).unwrap_or(0),
        ecam_base: ecam.map(|(_, phys, _)| phys).unwrap_or(0),
        ecam_pages: ecam.map(|(_, _, pages)| pages).unwrap_or(0),
        ecam_bus_lo: br.ecam_bus_lo,
        // The keeper conveyance: the fault plane's nomad delivery is a
        // PORT.md gap — the composition arms no keeper, the spawn path
        // never asks, and a faulting child is the kernel's own kill.
        self_keeper: 0,
    };
    let fs = FsClient::new(
        RealCalls::new(br.pool_cap, br.as_cap),
        RealKernel::new(br.as_cap),
        auth.proc_cap,
        auth.pool_cap,
    );
    let mut dev = Dev::new(fs, auth);
    dev.registry = registry;
    if let Some(ecam_window) = reset_window {
        dev.reset_port = EcamReset::new(ecam_window).map(|p| Box::new(p) as Box<dyn srv_dev::reset::ResetPort>);
    }
    // The platform providers: instances of their classes next to the
    // PCI functions (the catalog's `rtc0`, `power0`).
    for &(class, version, badge, ep) in &br.platform {
        dev.registry.add_provider(srv_dev::registry::ProviderRecord {
            class,
            version,
            service_ep: ep,
            badge,
            source: srv_dev::registry::ProviderSource::Platform,
            owner: 0,
            claims: 0,
        });
    }
    for (i, &(_, base, pages)) in br.mmio.iter().enumerate() {
        // The ECAM's page count, then the platform devices' windows.
        let pages = if i == 0 { pages.max(1) } else { pages & 0xFFFF_FFFF };
        taken.push((nomad::boot::RES_MMIO, base, pages * 4096));
    }
    taken.extend(bar_frames.iter().map(|w| (nomad::boot::RES_MMIO, w.base, w.len)));
    taken.extend(br.plat_irqs.iter().map(|&(_, line, _)| (nomad::boot::RES_IRQ, line, 1)));
    taken.extend(br.plat_ioports.iter().map(|&(_, base, aux)| {
        (nomad::boot::RES_IOPORT, base, aux & ((1 << nomad::tranche::PLAT_AUX_SHIFT) - 1))
    }));
    dev.set_bar_frames(bar_frames);
    dev.routes.extend(discovered_routes);
    // C3: the periodic scan's source — the window exists, so arm it
    // always (the period is the config's word alone; without it the
    // ticks never arm).
    if let Some(bus_range) = scan_range {
        dev.set_scan_source(ScanSource::Ecam { base: ECAM_MAP_WINDOW, bus_range });
    }

    // A manager with no doorbell of its own cannot arm death watches
    // — a composition fact said once at boot (not a per-driver ledger
    // event), so the watchless world is visible in the log ring
    // instead of discovered by the silence.
    if br.doorbell == 0 {
        nomad::log::log(b"dev: no service ep - watch off");
    }

    if let Some(config) = br.config {
        read_config(&mut dev, config);
    }
    // The drivers, before the first device asks for one.
    dev.install_drivers();
    // INTx lines: the PCI functions' own.
    taken.extend(dev.routes.iter().map(|r| (nomad::boot::RES_IRQ, r.gsi as u64, 1)));
    dev.taken = taken;
    // The storage controllers start now: the root volume is behind them.
    let media = dev.start_media();
    srv_dev::fsread::hex_stage(b"dev: media drivers=XXXXXXXX.....", media as u64, 19);
    // Autostart drivers (such as drv-rng) start without waiting for a CLAIM.
    let auto = dev.start_autostart();
    srv_dev::fsread::hex_stage(b"dev: auto drivers=XXXXXXXX......", auto as u64, 18);

    // The spawn worker: CLAIMs that need a driver spawned run there,
    // the loop keeps serving (no worker → spawns stay on the loop).
    match spawn_worker::start(&br, &dev) {
        Ok(worker) => {
            dev.set_worker(worker);
            nomad::log::log(b"dev: spawn worker up");
        }
        Err(code) => srv_dev::fsread::hex_stage(b"dev: no spawn worker XXXXXXXX...", code as u64, 21),
    }

    // The loop: park on the doorbell, serve DEV_ABI, reply, repeat.
    // An error return (doorbell dead, kernel refusal) exits — the
    // supervisor's restart policy is the call.
    nomad::log::log(b"dev: run");
    let code = dev.run(br.doorbell, br.as_cap);
    exit(code);
}

fn register_platform_devices(br: &Birthrights, registry: &mut Registry, mod_cap: u64) {
    if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
        nomad::caps::handle_of(mod_cap),
        nomad::caps::kind_of(mod_cap),
        nomad::caps::handle_of(br.as_cap),
        nomad::caps::kind_of(br.as_cap),
        PLAT_MAP_WINDOW as usize,
        nomad::cap::Rights::READ,
    ) {
        return;
    }
    // SAFETY: `PLAT_MAP_WINDOW` maps one 4 KiB RO page backed by `mod_cap`.
    let page = unsafe { core::slice::from_raw_parts(PLAT_MAP_WINDOW as *const u8, 4096) };
    if &page[0..4] == b"PLAT" {
        let count = u32::from_le_bytes(page[4..8].try_into().unwrap()) as usize;
        let max_records = (page.len() - 16) / 32;
        let mut io_pos = 0usize;
        let mut mmio_pos = 1usize; // [0] is ECAM
        let mut irq_pos = 0usize;
        for i in 0..count.min(max_records) {
            let off = 16 + i * 32;
            let eisa = u32::from_le_bytes(page[off..off + 4].try_into().unwrap());
            let uid = u16::from_le_bytes(page[off + 4..off + 6].try_into().unwrap());
            let kind = page[off + 6] as u64;
            let aux = u16::from_le_bytes(page[off + 8..off + 10].try_into().unwrap());
            let phys = u64::from_le_bytes(page[off + 16..off + 24].try_into().unwrap());
            let len = u64::from_le_bytes(page[off + 24..off + 32].try_into().unwrap());
            let cap = match kind {
                nomad::boot::RES_IOPORT => {
                    let c = br.plat_ioports.get(io_pos).map(|e| e.0);
                    io_pos += 1;
                    c
                }
                nomad::boot::RES_MMIO => {
                    let c = br.mmio.get(mmio_pos).map(|e| e.0);
                    mmio_pos += 1;
                    c
                }
                nomad::boot::RES_IRQ => {
                    let c = br.plat_irqs.get(irq_pos).map(|e| e.0);
                    irq_pos += 1;
                    c
                }
                _ => None,
            };
            if let Some(cap) = cap {
                registry.add_platform_device(
                    eisa,
                    uid,
                    alloc::vec![srv_dev::registry::PlatResource {
                        kind,
                        phys,
                        len,
                        aux,
                        cap,
                    }],
                );
            }
        }
    }
    let _ = nomad::mem::mem_unmap_kind(
        nomad::caps::handle_of(br.as_cap),
        nomad::caps::kind_of(br.as_cap),
        PLAT_MAP_WINDOW as usize,
        4096,
    );
}

/// The boot failure's voice: the tag rides the log ring (the honest
/// nomad v1 — PORT.md's gap table lists the missing `SYS_LOG`), then
/// the exit with its code.
fn boot_fail(tag: &[u8]) -> ! {
    nomad::log::log(tag);
    exit(3);
}

/// Task exit: `TASK_EXIT` (the nomad kill-path — the supervisor's
/// watch fires, the process tears down).
fn exit(code: u32) -> ! {
    nomad::task::task_exit(code as usize);
}

/// The spawn worker thread (2026-12-08): one more context in Dev's own
/// space, on its own stack — the transport's lane 1 (its own session
/// rings, load span and copy windows; `transport::lanes`). Jobs come in
/// through `JOBS` with a `SLEEP_WAKE` on `WAKE`; results go out through
/// `DONE` with an `IRQ` word on Dev's own doorbell, so the loop wakes
/// and sends the deferred replies.
mod spawn_worker {
    use alloc::boxed::Box;
    use alloc::collections::VecDeque;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use nomad::cap::{CapHandle, CapKind, Rights};
    use nomad::SysResult;
    use spin::Mutex;
    use srv_dev::fsread::FsClient;
    use srv_dev::serve::{SpawnDone, SpawnEngine, SpawnJob, SpawnWorker};
    use srv_dev::spawn::RealLoad;
    use srv_dev::transport::{lanes, RealCalls, RealKernel};

    /// Jobs queued past this run inline (backpressure, not a failure).
    const QUEUE_MAX: usize = 16;
    /// The worker's stack (the spawn pipeline: FS dialogue, ELF load,
    /// SHA-256 — comfortably inside).
    const STACK_BYTES: usize = 256 * 1024;
    /// The IRQ line word the worker's wake rides (Dev's `irq` ignores
    /// it; the loop drains completions after every word).
    const WORKER_LINE: u64 = 0xD0E;

    #[repr(C, align(16))]
    struct Stack([u8; STACK_BYTES]);
    static mut STACK: Stack = Stack([0; STACK_BYTES]);

    static JOBS: Mutex<VecDeque<SpawnJob>> = Mutex::new(VecDeque::new());
    static DONE: Mutex<VecDeque<SpawnDone>> = Mutex::new(VecDeque::new());
    static WAKE: AtomicUsize = AtomicUsize::new(0);
    static LOOP_SENDER: AtomicUsize = AtomicUsize::new(0);
    /// The re-walk's period in clock ticks; 0 — off.
    static REWALK_TICKS: AtomicUsize = AtomicUsize::new(0);

    type Engine = SpawnEngine<RealCalls, RealKernel>;

    struct RealWorker;

    impl SpawnWorker for RealWorker {
        fn submit(&mut self, job: SpawnJob) -> bool {
            {
                let mut jobs = JOBS.lock();
                if jobs.len() >= QUEUE_MAX {
                    return false;
                }
                jobs.push_back(job);
            }
            // The wake latches: a worker not yet parked finds it on its
            // next wait.
            let _ = nomad::sleep::sleep_wake(CapHandle(WAKE.load(Ordering::Relaxed)), CapKind::Owned, 1);
            true
        }

        fn take(&mut self) -> Option<SpawnDone> {
            DONE.lock().pop_front()
        }
    }

    extern "C" fn worker_main(arg: u64) -> ! {
        // SAFETY: `start` leaked the engine for this thread alone.
        let engine = unsafe { &mut *(arg as *mut Engine) };
        let wake = CapHandle(WAKE.load(Ordering::Acquire));
        let sender = CapHandle(LOOP_SENDER.load(Ordering::Acquire));
        let period = REWALK_TICKS.load(Ordering::Acquire);
        let mut due = now().saturating_add(period);
        loop {
            if period != 0 && now() >= due {
                let _ = nomad::server::irq_notify(sender, srv_dev::serve::REWALK_LINE);
                due = now().saturating_add(period);
            }
            let job = JOBS.lock().pop_front();
            match job {
                Some(job) => {
                    let done = engine.run(&job);
                    drop(job);
                    DONE.lock().push_back(done);
                    // A full doorbell is fine: the loop drains every
                    // completion after any word it serves.
                    let _ = nomad::server::irq_notify(sender, WORKER_LINE);
                }
                None if period != 0 => {
                    let _ = nomad::sleep::sleep_wait_until(wake, CapKind::Owned, due);
                }
                None => {
                    let _ = nomad::sleep::sleep_wait(wake, CapKind::Owned);
                }
            }
        }
    }

    fn now() -> usize {
        match nomad::time::time_now() {
            SysResult::Ok(t) => t,
            SysResult::Err(_) => 0,
        }
    }

    /// Builds the worker's half and starts the thread. `Err` — the code
    /// of the refusal (no door mint, a kernel refusal).
    pub(super) fn start<C: srv_dev::transport::CallTransport, K: srv_dev::transport::KernelSeam>(
        br: &super::Birthrights,
        dev: &srv_dev::serve::Dev<C, K>,
    ) -> Result<Box<dyn SpawnWorker>, u32> {
        if br.door_mint == 0 {
            return Err(0xD00);
        }
        let sender = match nomad::cap::cap_mint(
            nomad::caps::handle_of(br.door_mint),
            nomad::caps::kind_of(br.door_mint),
            Rights::WRITE,
            0,
        ) {
            SysResult::Ok(h) => h,
            SysResult::Err(c) => return Err(c),
        };
        let wake = match nomad::sleep::sleep_handle_create() {
            SysResult::Ok(h) => h,
            SysResult::Err(c) => {
                let _ = nomad::cap::cap_destroy(CapHandle(sender));
                return Err(c);
            }
        };
        LOOP_SENDER.store(sender, Ordering::Release);
        WAKE.store(wake, Ordering::Release);
        if let SysResult::Ok(freq) = nomad::time::time_freq() {
            let ticks = (freq as u64 / 1000).saturating_mul(dev.rewalk_ms());
            REWALK_TICKS.store(ticks as usize, Ordering::Release);
        }

        let (auth, routes) = dev.engine_facts();
        let mut fs = FsClient::new(
            RealCalls::new(br.pool_cap, br.as_cap),
            RealKernel::new(br.as_cap),
            auth.proc_cap,
            auth.pool_cap,
        );
        fs.set_window(srv_dev::fsread::FS_WINDOW + lanes::LANE_VA_STRIDE as u64);
        let engine: &'static mut Engine = Box::leak(Box::new(SpawnEngine {
            fs,
            load: Box::new(RealLoad),
            auth,
            routes,
            pool_cache: srv_dev::spawn::PoolCache::new(),
        }));

        let lo = core::ptr::addr_of_mut!(STACK) as usize;
        let hi = lo + STACK_BYTES;
        lanes::set_worker_stack(lo, hi);
        nomad::thread::spawn(
            nomad::caps::handle_of(br.as_cap),
            nomad::caps::kind_of(br.as_cap),
            nomad::demux::DEFAULT_PRIO,
            worker_main,
            engine as *mut Engine as u64,
            hi,
        )
        .map_err(|c| {
            lanes::set_worker_stack(0, 0);
            c
        })?;
        Ok(Box::new(RealWorker))
    }
}
