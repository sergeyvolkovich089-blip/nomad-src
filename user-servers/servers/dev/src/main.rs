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
//! | `ROLE_GROUP` | the task group (the driver spawns' `AS_CREATE`) |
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

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::vec::Vec;
use core::cell::UnsafeCell;

use devabi::DEV_BRAND_FS;
use srv_dev::manifest::{Manifest, RouteFact};
use srv_dev::pci::{bar, enumerate, BarSpace, ConfigWindow, EcamWindow, FunctionInfo};
use srv_dev::registry::{BarSpan, Registry};
use srv_dev::serve::{Authority, Dev, ScanSource};
use srv_dev::spawn::BarWindow;
use srv_dev::transport::{io_ports, irq_lines, RealCalls, RealKernel};
use srv_dev::fsread::FsClient;
use timerabi::TIMER_SERVICE_BRAND;

/// The server's heap: the **growing bump** (`srv_dev::heap`) — pages
/// drawn from the birthright pool and mapped on demand, the VA
/// frontier walking forward, the pool's own quota the ceiling (the
/// 256 KiB static arena was a silent one: a registry that outgrew it
/// died mid-boot with no word). Armed in `_start`'s first breath —
/// the tranche's pool and self-AS handles, before the first
/// allocation can happen.
struct HeapAlloc {
    heap: UnsafeCell<Option<srv_dev::heap::MappingBump>>,
    /// The Real kernel seam, constructed once (it carries the self-AS
    /// handle — the mapping-kind oracle).
    kernel: UnsafeCell<Option<RealKernel>>,
}

// SAFETY: the run loop is single-threaded (the server's documented
// world) and the heap is armed once, before the first allocation.
unsafe impl Sync for HeapAlloc {}

unsafe impl GlobalAlloc for HeapAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: single-threaded (above); an unarmed heap answers
        // null — the caller's failure is the supervisor's cue.
        unsafe {
            let heap = &mut *self.heap.get();
            let kernel = &mut *self.kernel.get();
            match (heap, kernel) {
                (Some(heap), Some(kernel)) => heap.alloc(kernel, layout) as *mut u8,
                _ => core::ptr::null_mut(),
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // The pool has no free: the pages are the server's life-long
        // arena, reclaimed with the task (the pool's own rule).
    }
}

#[global_allocator]
static HEAP_ALLOC: HeapAlloc = HeapAlloc {
    heap: UnsafeCell::new(None),
    kernel: UnsafeCell::new(None),
};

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

/// The ECAM window's mapping in Dev's own address space: above the
/// config window, same bump-never-rewind rule. Read-write — the BAR
/// pass probes (invert-and-restore) through it; the kernel forces the
/// frame's device memtype, so the mappings are uncacheable however
/// the rights read.
const ECAM_MAP_WINDOW: u64 = 0x0000_4300_0000_0000;

/// The largest BAR span worth caching (1 TiB — the kernel's own
/// `BAR_SPAN_MAX`, mirrored: the two decodes must agree on what a
/// refused probe looks like).
const BAR_SPAN_MAX: u64 = 1 << 40;

/// The parsed birthright.
struct Birthrights {
    as_cap: u64,
    pool_cap: u64,
    doorbell: u64,
    /// The task group (the driver spawns' `AS_CREATE` authority);
    /// `0` = not granted — the spawn pipeline's load stage refuses
    /// by name until the loader conveys one.
    group: u64,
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
    let group = tranche.first(nomad::tranche::ROLE_GROUP).map_or(0, |e| e.handle);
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
            TIMER_SERVICE_BRAND => timer_cap = timer_cap.or(Some(entry.handle)),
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
    for entry in tranche.all(nomad::tranche::ROLE_IRQ) {
        irq_lines::install(entry.badge, entry.handle);
    }
    let config = tranche
        .first(nomad::tranche::ROLE_CONFIG)
        .map(|e| (e.handle, e.aux));
    Some(Birthrights {
        as_cap,
        pool_cap,
        doorbell,
        group,
        fs_cap,
        timer_cap,
        platform,
        devices,
        mmio,
        ecam_bus_lo,
        config,
    })
}

struct RuntimePci {
    found: Vec<FunctionInfo>,
    devices: Vec<(u64, u64)>,
    frames: Vec<BarWindow>,
    routes: Vec<RouteFact>,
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
    Ok(RuntimePci { found, devices, frames, routes })
}

/// Reads the config window's channel: the loader's v5 `VarTable` (the
/// shared reader — the window view *is* the table), the manifest
/// paths as `dev.manifest.N` — dense from 0. Each path resolves
/// through Dev's own FS client; a manifest the FS cannot serve (or
/// one that fails to parse) is skipped — the channel names, the FS
/// resolves, and a bad line must not brick the manager.
fn install_config_manifests(dev: &mut Dev<RealCalls, RealKernel>, config: (u64, u64)) {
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
        // The drain handshake's deadline (C2): 0/absent — off (the kill
        // path alone); a stated word turns RELEASE's best-effort
        // quiesce on, bounded by the timer.
        dev.set_drain_deadline(srv_dev::config::drain_deadline_ms(&window));
        // The scheduled re-walk's period (C3): 0/absent — off (the
        // boot-only enumeration); a stated word arms the periodic
        // scan — arrivals table Present (never claimable), departures
        // leave with a ledger event.
        dev.set_rewalk_ms(srv_dev::config::rewalk_ms(&window));
        if let Some(fs_cap) = dev.auth.fs_cap {
            for (index, path) in srv_dev::config::manifest_paths::<8>(&window).iter().enumerate() {
                // Each sidecar's fate on the log: a skipped manifest is
                // a driver the machine silently lacks otherwise.
                let mut line: [u8; 32] = *b"dev: manifest N ................";
                line[14] = b'0' + (index as u8 % 10);
                let word: &[u8] = match dev.fs.read_file(fs_cap, path) {
                    Ok(bytes) => match Manifest::parse(&bytes) {
                        Ok(manifest) => {
                            dev.registry.install(manifest);
                            b"installed"
                        }
                        Err(_) => b"parse refused",
                    },
                    Err(srv_dev::fsread::FsError::NotFound) => b"fs: not found",
                    Err(_) => b"fs: read failed",
                };
                line[16..16 + word.len()].copy_from_slice(word);
                nomad::log::log(&line);
            }
        } else {
            nomad::log::log(b"dev: no fs door - no manifests");
        }
    }
    // The window goes away; the manifests stay.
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
    let (as_cap, pool_cap) = {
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
    // SAFETY: single-threaded (the run loop's world); armed once,
    // before the first allocation below.
    unsafe {
        *HEAP_ALLOC.heap.get() = Some(srv_dev::heap::MappingBump::new(as_cap, pool_cap));
        *HEAP_ALLOC.kernel.get() = Some(RealKernel::new(as_cap));
    }
    // Birthrights by the boot tranche (arg0's page).
    let Some(br) = bring_up_tranche(arg0) else {
        boot_fail(b"dev: tranche incomplete.......");
    };
    // The pool global (the window managers' and the tranche bake's
    // draw source) and the loader's environment (the task group and
    // the self-AS handle — the spawn pipeline's load stage).
    nomad::window::set_pool(nomad::caps::handle_of(br.pool_cap as u64));
    srv_dev::spawn::loader_env::arm(br.group, br.as_cap);
    nomad::log::log(b"dev: birthrights ok");

    // The endowment's device frames, in loader order: [0] = the ECAM
    // window (the walk's authority), [1..] = the BAR frames (the
    // spawn path's register-file mints). An absent window means an
    // empty topology — the manager still serves DEV_LOAD against the
    // device caps it holds.
    let ecam = br.mmio.first().copied();
    let mut bar_frames: Vec<BarWindow> = br
        .mmio
        .iter()
        .skip(1)
        .map(|&(cap, base, pages)| BarWindow { cap, base, len: pages * 4096 })
        .collect();

    let mut registry = Registry::new();
    let mut discovered_routes = Vec::new();
    // C3: the scan window for the periodic re-walk — the same window
    // as the boot walk (no window — no periodic scan).
    let mut scan_range: Option<u8> = None;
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
            (owned.found, owned.devices)
        } else {
            // Older boot tranches already carry the function caps and
            // BARs. Keep their path until init switches to the manager.
            let found = enumerate(&EcamWindow { base: ECAM_MAP_WINDOW, bus_range });
            (found, br.devices.clone())
        };
        if br.ecam_bus_lo == 0 { scan_range = Some(bus_range); }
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
        for record in registry.devices.clone() {
            if record.dev_cap == 0 || !record.info.is_endpoint() {
                continue;
            }
            let command = window.read32(record.info.bus, record.info.device,
                record.info.function, 4) & 0xffff;
            window.write32(record.info.bus, record.info.device,
                record.info.function, 4, command & !7);
            let spans: Vec<BarSpan> = bar::bars(
                &mut window,
                record.info.bus,
                record.info.device,
                record.info.function,
            )
            .iter()
            .flatten()
            .filter(|b| {
                b.space == BarSpace::Memory
                    && b.live()
                    && b.size.is_power_of_two()
                    && b.size >= 16
                    && b.size <= BAR_SPAN_MAX
            })
            .map(|b| BarSpan { base: b.base, size: b.size })
            .collect();
            window.write32(record.info.bus, record.info.device,
                record.info.function, 4, command);
            registry.install_bars(record.info.ecam_id(), spans);
        }
    }
    nomad::log::log(b"dev: ecam walked");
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

    // The boot driver set: the config channel's manifest paths,
    // installed before the first request.
    if let Some(config) = br.config {
        install_config_manifests(&mut dev, config);
    }
    // The storage controllers start now: the root volume is behind them.
    let media = dev.start_media();
    srv_dev::fsread::hex_stage(b"dev: media drivers=XXXXXXXX.....", media as u64, 19);

    // The loop: park on the doorbell, serve DEV_ABI, reply, repeat.
    // An error return (doorbell dead, kernel refusal) exits — the
    // supervisor's restart policy is the call.
    nomad::log::log(b"dev: run");
    let code = dev.run(br.doorbell, br.as_cap);
    exit(code);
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
