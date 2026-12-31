//! The DEV_ABI dispatcher (docs/servers.md §6): one decoded request →
//! one encoded reply, over the seams. The entry shim owns the endpoint
//! loop and the register-file plumbing; everything decidable — the
//! word validation, the claim gate, the table page, the spawn
//! orchestration, the error mapping — happens here, host-tested.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::fsread::{FsClient, FsError};
use crate::ledger::EventLog;
use crate::manifest::{Manifest, RouteFact};
use crate::quiesce;
use crate::registry::{
    platform_id, BarSpan, ClaimRefusal, DeathOutcome, DevState, Instance, PlatResource,
    ProviderRecord, ProviderSource, Registry,
};
use crate::spawn::{spawn_driver, spawn_platform_driver, BarWindow, LoadSeam, RealLoad, SpawnError};
use crate::transport::{map_flags, rights, CallTransport, KernelSeam};
use devabi::{
    Reply, Request, DevEnumHeader, DevEventRecord, DevEventsHeader, DevInfoRecord,
    DEV_BRAND_DEATH, DEV_E_BAD_DEVICE, DEV_E_BAD_HANDLE, DEV_E_BAD_MANIFEST, DEV_E_BAD_OPCODE,
    DEV_E_CLASS, DEV_E_IO, DEV_E_LIMIT, DEV_E_NO_DRIVER, DEV_E_NO_MEMORY, DEV_E_REFUSED, DEV_E_SPAWN,
    DEV_ENUM_MAGIC, DEV_ENUM_MAX, DEV_ENUM_VERSION, DEV_EVENTS_MAGIC, DEV_EVENTS_VERSION,
    DEV_EVT_ARRIVED, DEV_EVT_DEATH, DEV_EVT_DEPARTED, DEV_EVT_DIED_DECLINED, DEV_EVT_DIED_RESTARTABLE,
    DEV_EVT_DIED_WENT_DEAD, DEV_EVT_RELEASE, DEV_EVT_RESPAWN, DEV_EVT_WATCH_FAILED,
    DEV_EVT_WATCH_REFUSED, DEV_OK, DEV_OP_CLAIM, DEV_OP_CLAIM_CLASS, DEV_OP_ENUM, DEV_OP_EVENTS,
    DEV_OP_LOAD, DEV_OP_RELEASE, DEV_OP_SUBSCRIBE, DEV_STATE_DEAD, DEV_STATE_PRESENT,
    DEV_STATE_RUNNING, DEV_SUB_MAX, PCI_STOP_NA, VOID_CAP, DEV_CLASS_NONE, DEV_E_NO_INSTANCE,
    DEV_OP_PLATFORM, DEV_OP_PROVIDE, DEV_OP_RESET, DEV_PROVIDER_BIT, DEV_E_UNSUPPORTED,
};
use sha2::{Digest, Sha256};

/// Where `srv-acpi`'s table is mapped while it is copied.
const PLATFORM_WINDOW: u64 = 0x0000_4220_0000_0000;

/// The enum table page's window in Dev's own address space: below the
/// FS read window (`0x0000_4000_…`), same bump-never-rewind rule.
pub const TABLE_WINDOW: u64 = 0x0000_4100_0000_0000;

/// The quiesce executor's scratch slot: one page, mapped and unmapped
/// per program step (never bump — the executor unmaps what it maps). The
/// spawn worker takes its own ([`crate::transport::lanes::va`]).
pub const QUIESCE_WINDOW: u64 = 0x0000_4200_0000_0000;

/// The supervision ledger page's window in Dev's own address space:
/// above every bumping window (the table's walk and the FS reads —
/// both never rewind), the ledger page is drawn once and **stays
/// mapped** (rewritten per poll — the minted cap is a window onto the
/// current ring, not a snapshot; a caller wanting stability copies).
pub const EVENTS_WINDOW: u64 = 0x0000_4400_0000_0000;

/// The `TREE` page's window (drawn once, kept mapped, rewritten per
/// call — the table page's discipline).
pub const TREE_WINDOW: u64 = 0x0000_4500_0000_0000;

/// The mapping granularity every window math assumes.
pub const PAGE: u64 = 4096;

/// Dev's own authorities — the birthright set the entry binary
/// discovers and the tests fake (see `shim` for the discovery
/// vocabulary).
#[derive(Clone, Copy, Debug, Default)]
pub struct Authority {
    /// Dev's own proc cap (self-`SYS_MAP`, the self-mint receiver).
    pub proc_cap: u64,
    /// Dev's purse (the drivers' funds are cut from it).
    pub pool_cap: u64,
    /// The interrupt-controller cap (the manifest lines are claimed
    /// through it).
    pub irqc_cap: u64,
    /// Dev's FS client cap (the driver images open in this session).
    pub fs_cap: Option<u64>,
    /// Dev's own service endpoint cap — the receive point the run
    /// loop parks on **and** the landing endpoint of every driver's
    /// death watch (`SYS_WATCH` under `DEV_BRAND_DEATH`). `0` = not
    /// armed (the composition root fills it; a Dev that cannot watch
    /// still serves — it just never learns of a driver's death).
    pub service_ep: u64,
    /// The ECAM window's frame cap — the mint source of every driver's
    /// config-space grant (v2). `0` = no window was granted.
    pub ecam_cap: u64,
    /// The ECAM window's physical (identity) base.
    pub ecam_base: u64,
    /// Number of pages and first bus in the ECAM grant. Drivers use
    /// these with their function ID to locate config space.
    pub ecam_pages: u64,
    pub ecam_bus_lo: u8,
    /// The timer connect's client cap (the loader's `tsrv` grant — the
    /// same brand the stack servers use). The failure budget's decay
    /// clock: `None` — no timer on this machine, and supervision runs
    /// the timeless budget (strikes never decay, documented).
    pub timer_cap: Option<u64>,
    /// The self-keeper conveyance — the old kernel's Start-cap
    /// designation `spawn_driver` stamps onto every child before the
    /// lift. `0` = not granted (the nomad shape: the fault plane is a
    /// PORT.md gap, the composition root arms no keeper): the children
    /// spawn keeperless and their first fault is the kernel's own
    /// kill path — the death watch's ledger event is the observable.
    pub self_keeper: u64,
}

impl Authority {
    /// Whether every authority is armed.
    pub const fn armed(&self) -> bool {
        self.proc_cap != 0 && self.pool_cap != 0 && self.irqc_cap != 0 && self.fs_cap.is_some()
    }

    /// The ECAM window authority, when one was granted.
    pub const fn ecam(&self) -> Option<crate::spawn::EcamAuthority> {
        if self.ecam_cap == 0 {
            return None;
        }
        Some(crate::spawn::EcamAuthority {
            frame_cap: self.ecam_cap, base: self.ecam_base,
            pages: self.ecam_pages, bus_lo: self.ecam_bus_lo,
        })
    }
}

/// Picks the ECAM window among the endowment's device-memory frames —
/// the v3 world grants several (the window plus the kernel's BAR
/// frames), and discovery must tell them apart by shape and span,
/// never by scan order:
///
/// * the candidates are the **256 MiB-rooted** frames (the MCFG
///   firmware convention — the same assumption
///   [`devabi::ecam_function_slot`] bakes in);
/// * among them, the window is the one containing the most granted
///   functions' config slices — the device caps' own ECAM ids name
///   their slots, so the real window is self-evident; ties go to the
///   larger window, then the earlier cap;
/// * no rooted candidate and exactly one frame: that one, on faith —
///   the v2 shape (a short or oddly-rooted window, no BAR frames
///   around to confuse it);
/// * no rooted candidate and several frames: `None` — nothing honest
///   to take (the enumeration answers empty, the table stays honest).
pub fn pick_ecam_window(
    frames: &[(u64, u64, u64)],
    devices: &[(u64, u64)],
) -> Option<usize> {
    let rooted: Vec<usize> = (0..frames.len())
        .filter(|&i| frames[i].1 & 0x0FFF_FFFF == 0)
        .collect();
    if rooted.is_empty() {
        return (frames.len() == 1).then_some(0);
    }
    rooted
        .into_iter()
        .max_by_key(|&i| {
            let (_, base, len) = frames[i];
            let slices = devices
                .iter()
                .filter(|(id, _)| {
                    let offset = ecam_slot_of(*id);
                    offset < len && base.checked_add(offset).is_some_and(|at| at < base + len)
                })
                .count();
            // More slices first, then the larger window; the reversed
            // index makes the *earlier* cap win ties (`max_by_key`
            // keeps the last maximum).
            (slices, len, usize::MAX - i)
        })
}

/// The ECAM window's slice offset of an ECAM id inside its 256 MiB
/// root (the same packing [`devabi::ecam_function_slot`] decodes with).
fn ecam_slot_of(id: u64) -> u64 {
    (((id >> 8) & 0xFF) << 20) | (((id >> 3) & 0x1F) << 15) | ((id & 7) << 12)
}

/// The BAR-window buffer cap: the PCI spec's six BAR registers bound
/// the span list, eight covers any decoded remainder — the covering
/// pass runs on the caller's stack, never the heap (the spawn and kill
/// paths allocate nothing; the composition root's heap is a bump
/// arena, and a flapping machine must not eat it).
const MAX_BAR_WINDOWS: usize = 8;

/// The endowment frames covering the spans: one window per span, in
/// span order — the register files the spawned driver will map. A span
/// no endowment frame covers is skipped (a v2 kernel granted none —
/// the driver's own probe refuses, the documented exit). The
/// stack-buffer form of the old `windows_of` Vec: the answer rides the
/// caller's frame, `(buffer, live count)`.
fn covering_windows(
    bar_frames: &[BarWindow],
    spans: &[BarSpan],
) -> ([BarWindow; MAX_BAR_WINDOWS], usize) {
    let mut out = [BarWindow { cap: 0, base: 0, len: 0 }; MAX_BAR_WINDOWS];
    let mut n = 0;
    for span in spans {
        let Some(end) = span.base.checked_add(span.size) else {
            continue;
        };
        if n == MAX_BAR_WINDOWS {
            break;
        }
        if let Some(w) = bar_frames.iter().find(|w| {
            w.base <= span.base
                && w.base
                    .checked_add(w.len)
                    .is_some_and(|wend| end <= wend)
        }) {
            out[n] = *w;
            n += 1;
        }
    }
    (out, n)
}

/// The shared spawn pipeline over borrowed parts — the free-function
/// form the claim, LOAD and respawn paths share. Every argument is a
/// borrow (the registry's manifest, the registry's BAR spans), the
/// covering windows ride the stack: a spawn — and the supervision
/// respawn that rides the death branch — allocates nothing.
/// Stages the package's firmware (`<firmware name pin/>`): each file
/// the signed manifest pins is read from the driver's package
/// directory into a RAM frame Dev keeps, and kept only when its
/// SHA-256 is the pin — the content address is the whole trust, the
/// directory needs no signatures. A file already staged under the same
/// pin (a respawn, or another driver's identical blob) costs nothing.
///
/// A missing file is skipped and logged (the driver finds its entry
/// absent and declines its probe — a package may ship every ASIC's
/// files and a machine hold only some); a file whose bytes are not its
/// pin refuses the spawn (`REFUSED`: the package was tampered with), as
/// does any I/O failure.
fn stage_firmware<C: CallTransport, K: KernelSeam>(
    fs: &mut FsClient<C, K>,
    fs_cap: u64,
    manifest: &Manifest,
) -> Result<(), u64> {
    if manifest.firmware.is_empty() {
        return Ok(());
    }
    let dir = crate::manifest::firmware_dir(&manifest.name);
    for file in &manifest.firmware {
        if crate::transport::firmware_book::get(&file.pin).is_some() {
            continue;
        }
        let path = alloc::format!("{dir}/{}", file.name);
        match fs.load_into_frame(fs_cap, &path, crate::manifest::FIRMWARE_FILE_MAX) {
            Ok((frame, len, digest)) if digest == file.pin => {
                if !crate::transport::firmware_book::install(file.pin, frame, len) {
                    fs.kernel.cap_drop(frame);
                    spawn_stage_line(b"dev: firmware book full.........");
                }
            }
            Ok((frame, _, _)) => {
                fs.kernel.cap_drop(frame);
                spawn_stage_line(b"dev: firmware pin mismatch......");
                return Err(DEV_E_REFUSED);
            }
            Err(FsError::NotFound) => spawn_stage_line(b"dev: firmware file absent......."),
            Err(_) => {
                spawn_stage_line(b"dev: firmware read failed.......");
                return Err(DEV_E_IO);
            }
        }
    }
    Ok(())
}

fn open_verified_image<C: CallTransport, K: KernelSeam>(
    fs: &mut FsClient<C, K>,
    fs_cap: u64,
    manifest: &Manifest,
) -> Result<(u64, u64), u64> {
    if manifest.shape == crate::manifest::Shape::Library {
        spawn_stage_line(b"dev: refuse library shape.......");
        return Err(DEV_E_REFUSED);
    }
    let (handle, image_bytes) = match fs.open(fs_cap, &manifest.exec_path()) {
        Ok(pair) => pair,
        Err(FsError::NotFound) => return Err(DEV_E_NO_DRIVER),
        Err(FsError::BadHandle) => {
            spawn_stage_line(b"dev: io stg=open badhandle......");
            return Err(DEV_E_IO);
        }
        Err(FsError::NameTooLong) => return Err(DEV_E_BAD_MANIFEST),
        Err(FsError::Io) => {
            spawn_stage_line(b"dev: io stg=open io.............");
            return Err(DEV_E_IO);
        }
        Err(FsError::NoMemory) => {
            spawn_stage_line(b"dev: io stg=open nomem..........");
            return Err(DEV_E_IO);
        }
    };
    if let Some(expected) = manifest.sha256.as_ref() {
        let mut hasher = Sha256::new();
        let streamed = fs.hash_file(fs_cap, handle, &mut |chunk| {
            hasher.update(chunk);
        });
        if streamed.is_err() {
            let _ = fs.close(fs_cap, handle);
            spawn_stage_line(b"dev: io stg=hash read...........");
            return Err(DEV_E_IO);
        }
        let digest: [u8; 32] = hasher.finalize().into();
        if hex64(&digest) != expected.as_str() {
            let _ = fs.close(fs_cap, handle);
            return Err(DEV_E_BAD_MANIFEST);
        }
    }
    Ok((handle, image_bytes))
}

fn finish_spawn_result(
    spawned: Result<crate::spawn::SpawnedDriver, SpawnError>,
) -> Result<crate::spawn::SpawnedDriver, u64> {
    if let Err(e) = &spawned {
        let word = match e {
            SpawnError::Link(code) => (1 << 24) | (code & 0xff_ffff),
            SpawnError::Transport => 2 << 24,
            SpawnError::Grant(k) => (3 << 24) | (k.0 & 0xff_ffff),
            SpawnError::NoDeviceCap => 4 << 24,
        };
        crate::fsread::hex_stage(b"dev: spawn err=XXXXXXXX.........", word, 15);
    }
    match spawned {
        Ok(s) => Ok(s),
        Err(SpawnError::Link(code)) => Err(link_code_to_dev(code)),
        Err(SpawnError::Transport) => Err(DEV_E_IO),
        Err(SpawnError::Grant(_)) => Err(DEV_E_SPAWN),
        Err(SpawnError::NoDeviceCap) => Err(DEV_E_REFUSED),
    }
}

fn spawn_driver_via<C: CallTransport, K: KernelSeam>(
    fs: &mut FsClient<C, K>,
    load: &mut dyn LoadSeam,
    auth: &Authority,
    config_window: u64,
    bar_frames: &[BarWindow],
    routes: &[RouteFact],
    manifest: &Manifest,
    dev_cap: u64,
    function: &crate::pci::FunctionInfo,
    bars: &[BarSpan],
    pool_cache: &mut crate::spawn::PoolCache,
) -> Result<crate::spawn::SpawnedDriver, u64> {
    let fs_cap = auth.fs_cap.unwrap_or(0);
    let (handle, image_bytes) = open_verified_image(fs, fs_cap, manifest)?;
    if let Err(code) = stage_firmware(fs, fs_cap, manifest) {
        let _ = fs.close(fs_cap, handle);
        return Err(code);
    }
    // An adapter with no ROM image of its own may have one in the VFCT.
    crate::vbios::stage_from_vfct(
        &mut fs.kernel,
        auth.proc_cap,
        auth.pool_cap,
        crate::vbios::VBIOS_STAGE_WINDOW,
        function,
    );
    let (irqs, irq_live) = match crate::manifest::resolved_lines(
        manifest,
        function.ecam_id(),
        routes,
    ) {
        Some(pair) => pair,
        None => {
            let _ = fs.close(fs_cap, handle);
            return Err(DEV_E_BAD_MANIFEST);
        }
    };
    if irq_live > 0 {
        quiesce::line_on(&mut fs.kernel, auth.proc_cap, config_window, auth.ecam(), function);
    }
    let (windows, live) = covering_windows(bar_frames, bars);
    if let Some(op) = &manifest.handback {
        // Before the driver runs: it may take the screen at once.
        quiesce::hand_back_on_panic(&mut fs.kernel, bar_frames, bars, op);
    }
    let spawned = spawn_driver(
        &mut fs.kernel,
        load,
        auth.proc_cap,
        auth.self_keeper,
        auth.pool_cap,
        auth.irqc_cap,
        manifest,
        &irqs[..irq_live],
        fs_cap,
        handle,
        image_bytes,
        dev_cap,
        function,
        auth.ecam(),
        &windows[..live],
        pool_cache,
    );
    if irq_live > 0 && spawned.is_err() {
        // Nobody serves the line after all.
        quiesce::pci_stop(&mut fs.kernel, auth.proc_cap, config_window, auth.ecam(), function);
    }
    let _ = fs.close(fs_cap, handle);
    finish_spawn_result(spawned)
}

fn spawn_platform_driver_via<C: CallTransport, K: KernelSeam>(
    fs: &mut FsClient<C, K>,
    load: &mut dyn LoadSeam,
    auth: &Authority,
    manifest: &Manifest,
    resources: &[PlatResource],
    pool_cache: &mut crate::spawn::PoolCache,
) -> Result<crate::spawn::SpawnedDriver, u64> {
    let fs_cap = auth.fs_cap.unwrap_or(0);
    let (handle, image_bytes) = open_verified_image(fs, fs_cap, manifest)?;
    let spawned = spawn_platform_driver(
        &mut fs.kernel,
        load,
        auth.proc_cap,
        auth.self_keeper,
        auth.pool_cap,
        manifest,
        fs_cap,
        handle,
        image_bytes,
        resources,
        pool_cache,
    );
    let _ = fs.close(fs_cap, handle);
    finish_spawn_result(spawned)
}

/// Writes `v` as the lowest `out.len()` hex digits into `out`
/// (re-exported from the FS client — one definition per crate).
use crate::fsread::hex_into;

/// The spawn refusal's code word for the boot log (already a DEV_E_*).
fn spawn_error_word(code: &u64) -> u64 {
    *code
}

/// One 32-byte stage line on the log ring — the spawn pipeline's
/// every dead end names itself (the only channel Dev has; the honest
/// nomad v1 — `SYS_LOG` is a PORT.md gap, [`nomad::log`] the
/// in-process voice).
fn spawn_stage_line(text: &[u8; 32]) {
    nomad::log::log(text);
}

/// A digest's lowercase-hex form — the image pin's comparison shape
/// (the parse enforced the same vocabulary: 64 lowercase digits).
fn hex64(bytes: &[u8; 32]) -> heapless::String<64> {
    let mut out = heapless::String::new();
    for b in bytes {
        // SAFETY: none — two ASCII digits per byte, 64 total.
        let _ = core::write!(out, "{b:02x}");
    }
    out
}

/// One kill path's full stop report — the supervision ledger event's
/// payload: both halves of the stop, the generic PCI-level one and the
/// manifest's own program, their outcomes word-for-word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StopReport {
    /// The generic function stop (config space: bus-master off, INTx
    /// disabled) — runs *before* the manifest's program, so the device
    /// stops mastering the bus even when its own stop sequence skips
    /// every record (and on an IOMMU-less machine, where the dead
    /// driver's revoked DMA translations stop nothing at all).
    pub pci: quiesce::PciStop,
    /// The manifest program's report. `None` — the driver had no
    /// program (the generic stop is still a stop).
    pub quiesce: Option<quiesce::QuiesceReport>,
}

// ---------------------------------------------------------------------------
// The spawn worker (2026-12-08): a driver spawn is a long FS + loader
// dialogue; on the loop it stalled every other client (ENUM, EVENTS, a
// second CLAIM) for its whole length. The loop now hands the spawn to a
// worker thread and answers the claimer when the result comes back.
// ---------------------------------------------------------------------------

/// One spawn for the worker: everything the pipeline reads, owned (the
/// worker never touches the registry).
pub struct SpawnJob {
    pub id: u64,
    pub manifest: Manifest,
    pub dev_cap: u64,
    pub info: crate::pci::FunctionInfo,
    pub bars: Vec<BarSpan>,
    /// Dev's windows over `bars` (a device that came later than the
    /// worker has windows the worker never saw).
    pub windows: Vec<BarWindow>,
}

/// A finished spawn.
pub struct SpawnDone {
    pub id: u64,
    pub result: Result<crate::spawn::SpawnedDriver, u64>,
}

/// The loop's side of the worker: hand a job over, collect results.
pub trait SpawnWorker {
    /// `false` — the queue is full (the loop spawns inline instead).
    fn submit(&mut self, job: SpawnJob) -> bool;
    /// One finished spawn, if any.
    fn take(&mut self) -> Option<SpawnDone>;
}

/// The worker's own half of the pipeline: its own FS client (its own
/// window and sessions — `transport::lanes`), load seam and pool cache;
/// the boot-fixed facts (authority, routes) copied once.
pub struct SpawnEngine<C: CallTransport, K: KernelSeam> {
    pub fs: FsClient<C, K>,
    pub load: Box<dyn LoadSeam>,
    pub auth: Authority,
    pub routes: Vec<RouteFact>,
    pub pool_cache: crate::spawn::PoolCache,
}

impl<C: CallTransport, K: KernelSeam> SpawnEngine<C, K> {
    /// Runs one job through the claim's own pipeline.
    pub fn run(&mut self, job: &SpawnJob) -> SpawnDone {
        let result = spawn_driver_via(
            &mut self.fs,
            &mut *self.load,
            &self.auth,
            crate::transport::lanes::va(QUIESCE_WINDOW as usize) as u64,
            &job.windows,
            &self.routes,
            &job.manifest,
            job.dev_cap,
            &job.info,
            &job.bars,
            &mut self.pool_cache,
        );
        SpawnDone { id: job.id, result }
    }
}

/// A claimer parked on an in-flight spawn.
struct Waiter {
    token: nomad::server::ReplyToken,
    tag: u64,
    brand: u64,
}

/// A spawn the worker is running.
struct InFlight {
    id: u64,
    /// The device's ECAM id (a re-walk moves the table's indices).
    device: u64,
    driver: usize,
    /// The claimers to answer (the first one owns the device); empty
    /// for a respawn.
    waiters: Vec<Waiter>,
    /// A respawn after a death (the device id, for the ledger).
    respawn: Option<u64>,
}

/// One served device manager: the registry, the FS client (which owns
/// the two transports — every kernel effect and every CALL goes
/// through its seams) and the authority. The generic parameters are
/// the host-test seam: the entry binary instantiates it once over the
/// real adapters, the tests over the fakes.
pub struct Dev<C: CallTransport, K: KernelSeam> {
    pub registry: Registry,
    pub fs: FsClient<C, K>,
    /// The load stage's seam — the in-process linker pipeline behind
    /// one handback (the suspended task's coordinates). The real one
    /// runs over Dev's own authority (the QEMU path); the tests script
    /// the outcome.
    pub load: Box<dyn LoadSeam>,
    pub auth: Authority,
    /// The kernel-granted BAR frames Dev holds (the `GRANT_DEVICE`
    /// appendix, v3) — one per page-rounded span, the mint source of
    /// every spawned driver's register-file grants.
    pub bar_frames: Vec<BarWindow>,
    /// The supervision ledger: deaths, verdicts, respawns, releases —
    /// the stop reports riding along — drained by `DEV_OP_EVENTS`.
    pub events: EventLog,
    /// The ledger's hot lane: the endpoints `DEV_OP_SUBSCRIBE`
    /// registered (a catalog client parks on its own doorbell instead
    /// of polling — one `wire::door::IRQ` word per pushed event, its
    /// aux `DEV_SUB_LINE`). A refused word reaps the slot: the
    /// subscriber re-subscribes when it comes back.
    pub subscribers: Vec<u64>,
    /// The DEV_LOAD door's brand gate (`dev.load.brand`, the config
    /// channel): `Some(brand)` — only that brand may install
    /// manifests; `None` — the **shut** door (a machine whose policy
    /// has not been stated installs nothing at runtime — the driver
    /// directory's own images are not this door's).
    pub load_brand: Option<u64>,
    /// The key driver manifests are signed with (`dev.key.w0..w3`);
    /// `None` — no image of the driver directory is admitted.
    pub driver_key: Option<[u8; 32]>,
    /// The CLAIM door's brand gate (`dev.claim.brand.N`, the config
    /// channel): the brands that may claim a device — the loader's
    /// connect grants mint them, this table honors them. Empty — the
    /// shut door (no runtime policy stated, no claims served).
    pub claim_brands: Vec<u64>,
    /// The RELEASE door's supervisor half (`dev.release.brand.N`, the
    /// config channel): brands that may release **any** device
    /// (Init's). The other half is the device's own claimer — a brand
    /// that claimed the device may release it; nobody else. Empty —
    /// the claimers-only door.
    pub release_brands: Vec<u64>,
    /// The `DEV_OP_RESET` executor (the config window and clock); none —
    /// the op answers `UNSUPPORTED`.
    pub reset_port: Option<Box<dyn crate::reset::ResetPort>>,
    /// The machine's baked IRQ routing facts (`dev.route.N`, the
    /// loader's config data): the function's INTx pin → GSI. The
    /// manifest's portable `<irq route="inta"/>` claims resolve against
    /// this table at spawn time; a `line=` claim never touches it.
    pub routes: Vec<RouteFact>,
    table_window: u64,
    /// The enum table page's frame cap — drawn from the pool on the
    /// first non-empty `ENUM` and kept for the server's life: **one
    /// page for the whole table** (the old page-per-call shape drew a
    /// fresh frame every poll, and `SYS_POOL_ALLOC` has no free — a
    /// client polling `ENUM` in a loop drained the manager's fund).
    table_frame: Option<u64>,
    /// The quiesce executor's scratch mapping slot (tests re-seat it
    /// on host memory).
    quiesce_window: u64,
    /// The ledger page's mapping slot (tests re-seat it on host
    /// memory).
    events_window: u64,
    /// The ledger page itself: the frame cap — drawn from Dev's pool
    /// on the first `EVENTS` poll, kept for the server's life (one
    /// page for the whole ledger: polling cannot drain the fund the
    /// way a page-per-call shape would).
    events_page: Option<u64>,
    /// The `TREE` page's mapping slot (tests re-seat it on host memory).
    tree_window: u64,
    /// The `TREE` page's frame cap (drawn on the first call, kept).
    tree_frame: Option<u64>,
    /// The resources a device of `srv-acpi`'s table may not name (the
    /// entry binary fills in the machine's own).
    pub taken: Vec<crate::platform::Taken>,
    /// [`PLATFORM_WINDOW`] (tests: host memory).
    pub platform_window: u64,
    /// The supervisor's CALL correlation tag (the timer dialogue's).
    timer_tag: u64,
    /// Кеш вырезов пула спавна (план C1): нетронутые пары
    /// «кошелёк+фонд» с отказов обслуживают следующие спавны.
    pool_cache: crate::spawn::PoolCache,
    /// Drain-дедлайн RELEASE (C2, мс): 0 — выключено (kill без
    /// рукопожатия, сегодняшнее поведение); слово конфига
    /// `dev.drain.deadline_ms` включает.
    drain_deadline_ms: u64,
    /// Drain-эндпоинт (C2): ленивый, один на сервер — дорога домой
    /// для done-слова драйвера и слова истечения таймера.
    drain_ep: Option<u64>,
    /// The re-walk's period in ms (`dev.rewalk.ms`), 0 — off. The spawn
    /// worker keeps the time and wakes the loop with [`REWALK_LINE`].
    rewalk_ms: u64,
    /// C3: источник скана — продакшн обходит ECAM-окно, тесты
    /// подставляют сценарные миры.
    scan: Option<ScanSource>,
    /// Device caps of departed functions: one registers only once, so the
    /// next card in the slot takes the cap over.
    held: Vec<(u64, u64)>,
    /// The spawn worker (`None`: spawns run inline on the loop — boot,
    /// host tests).
    worker: Option<Box<dyn SpawnWorker>>,
    inflight: Vec<InFlight>,
    next_job: u64,
    /// Finished deferred replies for the loop to send.
    finished: alloc::collections::VecDeque<(nomad::server::ReplyToken, Reply)>,
    /// The request being served, while the loop can defer its reply.
    token: Option<nomad::server::ReplyToken>,
    /// The request just served chose to answer later.
    deferred: bool,
}

/// The `irq` line word that asks the loop for a re-walk
/// ([`Dev::on_tick`]).
pub const REWALK_LINE: u64 = 0xD0F;

/// C3: источник периодического скана шины.
pub enum ScanSource {
    /// Продакшн: обход ECAM-окна (тот же, что бутовый).
    Ecam { base: u64, bus_range: u8 },
    /// Тесты: сценарный мир.
    Scripted(Box<crate::pci::EcamImage>),
}

impl<C: CallTransport, K: KernelSeam> Dev<C, K> {
    /// Composes with an empty registry (the boot path fills it from
    /// the ECAM walk) and the default supervision budget.
    pub fn new(fs: FsClient<C, K>, auth: Authority) -> Self {
        Self {
            registry: Registry::new(),
            fs,
            load: Box::new(RealLoad),
            auth,
            bar_frames: Vec::new(),
            events: EventLog::new(),
            subscribers: Vec::new(),
            routes: Vec::new(),
            load_brand: None,
            driver_key: None,
            claim_brands: Vec::new(),
            release_brands: Vec::new(),
            reset_port: None,
            table_window: TABLE_WINDOW,
            table_frame: None,
            quiesce_window: QUIESCE_WINDOW,
            events_window: EVENTS_WINDOW,
            events_page: None,
            tree_window: TREE_WINDOW,
            tree_frame: None,
            taken: Vec::new(),
            platform_window: PLATFORM_WINDOW,
            timer_tag: 0,
            pool_cache: crate::spawn::PoolCache::new(),
            drain_deadline_ms: 0,
            drain_ep: None,
            rewalk_ms: 0,
            scan: None,
            held: Vec::new(),
            worker: None,
            inflight: Vec::new(),
            next_job: 1,
            finished: alloc::collections::VecDeque::new(),
            token: None,
            deferred: false,
        }
    }

    /// Drops a cap Dev holds (see [`KernelSeam::cap_drop`]).
    pub fn drop_cap(&mut self, cap: u64) {
        self.fs.kernel.cap_drop(cap);
    }

    /// Hands spawns to `worker` from now on.
    pub fn set_worker(&mut self, worker: Box<dyn SpawnWorker>) {
        self.worker = Some(worker);
    }

    /// The worker's copy of the boot-fixed spawn facts.
    pub fn engine_facts(&self) -> (Authority, Vec<RouteFact>) {
        (self.auth, self.routes.clone())
    }

    /// Serves one request whose reply may be deferred: `None` — the
    /// answer comes later through [`Self::take_finished`].
    pub fn serve_deferrable(
        &mut self,
        token: nomad::server::ReplyToken,
        request: Request,
        brand: u64,
    ) -> Option<Reply> {
        self.token = Some(token);
        self.deferred = false;
        let reply = self.serve(request, brand);
        self.token = None;
        if core::mem::take(&mut self.deferred) {
            None
        } else {
            Some(reply)
        }
    }

    /// One finished deferred reply (the worker's results are folded in
    /// first).
    pub fn take_finished(&mut self) -> Option<(nomad::server::ReplyToken, Reply)> {
        while let Some(done) = self.worker.as_mut().and_then(|w| w.take()) {
            self.finish(done);
        }
        self.finished.pop_front()
    }

    /// Defers a claim of `idx` with `driver` to the worker: `Some` — the
    /// claim is answered later (or refused now); `None` — spawn inline.
    /// A claim of a device already being spawned joins that spawn, a
    /// respawn after a death too: the claimer of a crashed driver comes
    /// for the next one at once.
    fn defer_claim(&mut self, idx: usize, driver: usize, tag: u64, brand: u64) -> Option<Reply> {
        let token = self.token?;
        self.worker.as_ref()?;
        let device = self.registry.devices[idx].info.ecam_id();
        if let Some(job) = self.inflight.iter_mut().find(|j| j.device == device) {
            if job.driver != driver {
                return Some(Reply::err(tag, DEV_E_REFUSED));
            }
            job.waiters.push(Waiter { token, tag, brand });
            self.deferred = true;
            return Some(Reply::err(tag, DEV_OK));
        }
        let id = self.submit_spawn(idx, driver)?;
        self.inflight.push(InFlight { id, device, driver, waiters: alloc::vec![Waiter { token, tag, brand }], respawn: None });
        self.deferred = true;
        Some(Reply::err(tag, DEV_OK))
    }

    /// Queues the spawn job of `idx` with `driver`; `None` — no worker
    /// or a full queue.
    fn submit_spawn(&mut self, idx: usize, driver: usize) -> Option<u64> {
        let id = self.next_job;
        let job = SpawnJob {
            id,
            manifest: self.registry.drivers[driver].manifest.clone(),
            dev_cap: self.registry.devices[idx].dev_cap,
            info: self.registry.devices[idx].info,
            bars: self.registry.devices[idx].bars.clone(),
            windows: {
                let (windows, live) = covering_windows(&self.bar_frames, &self.registry.devices[idx].bars);
                windows[..live].to_vec()
            },
        };
        if !self.worker.as_mut()?.submit(job) {
            return None;
        }
        self.next_job += 1;
        Some(id)
    }

    /// Whether `idx` has a spawn in flight (other paths leave it be).
    fn spawning(&self, idx: usize) -> bool {
        self.inflight.iter().any(|j| j.device == self.registry.devices[idx].info.ecam_id())
    }

    /// Folds one worker result into the books and answers its waiters.
    fn finish(&mut self, done: SpawnDone) {
        let pos = self.inflight.iter().position(|j| j.id == done.id);
        let idx = pos.and_then(|p| self.registry.device_index(self.inflight[p].device));
        let (Some(pos), Some(idx)) = (pos, idx) else {
            // The device is gone: so is the job of its driver.
            if let Ok(spawned) = done.result {
                let _ = self.fs.kernel.task_destroy(spawned.proc_cap);
            }
            return;
        };
        let job = self.inflight.remove(pos);
        let device_id = job.device;
        match done.result {
            Ok(spawned) if matches!(self.registry.devices[idx].state, DevState::Present) => {
                self.registry.mark_running(idx, job.driver, spawned.task_id, spawned.proc_cap, spawned.service_ep);
                // A respawn keeps its owner: the ones who wait for it
                // only join.
                if let Some(first) = job.waiters.first().filter(|_| job.respawn.is_none()) {
                    self.registry.devices[idx].claimer = first.brand;
                }
                self.arm_death_watch(idx, spawned.task_id, spawned.proc_cap);
                if job.respawn.is_some() {
                    self.log_event(DEV_EVT_RESPAWN, DEV_OK as u32, device_id, spawned.task_id, StopReport::default());
                }
                for w in job.waiters {
                    let reply = self.mint_service(w.tag, idx, w.brand);
                    self.finished.push_back((w.token, reply));
                }
            }
            Ok(spawned) => {
                // The device left Present while the worker ran (a
                // re-walk saw it go): the fresh driver has nothing to
                // drive.
                let _ = self.fs.kernel.task_destroy(spawned.proc_cap);
                for w in job.waiters {
                    self.finished.push_back((w.token, Reply::err(w.tag, DEV_E_REFUSED)));
                }
            }
            Err(code) => {
                let mut line: [u8; 32] = *b"dev: spawn fail code=XXXXXXXX...";
                hex_into(&mut line[20..28], spawn_error_word(&code));
                nomad::log::log(&line);
                if job.respawn.is_some() {
                    self.log_event(DEV_EVT_RESPAWN, code as u32, device_id, 0, StopReport::default());
                }
                for w in job.waiters {
                    self.finished.push_back((w.token, Reply::err(w.tag, code)));
                }
            }
        }
    }

    /// Re-seats the table window (tests: host memory).
    pub fn set_table_window(&mut self, base: u64) {
        self.table_window = base;
    }

    /// Re-seats the quiesce scratch slot (tests: host memory — the
    /// executor's stores land there, exactly what the assertions read).
    pub fn set_quiesce_window(&mut self, base: u64) {
        self.quiesce_window = base;
    }

    /// Re-seats the `TREE` page's slot (tests: host memory).
    pub fn set_tree_window(&mut self, base: u64) {
        self.tree_window = base;
    }

    /// Re-seats the ledger page's mapping slot (tests: host memory —
    /// the page-writer's stores land there).
    pub fn set_events_window(&mut self, base: u64) {
        self.events_window = base;
    }

    /// Drain-дедлайн RELEASE (C2): 0 — выключено. Слово конфига
    /// (`dev.drain.deadline_ms`) — composition root's business.
    pub fn set_drain_deadline(&mut self, ms: u64) {
        self.drain_deadline_ms = ms;
    }

    /// C3: период re-walk'а (мс), 0 — выключено. Слово конфига
    /// (`dev.rewalk.ms`).
    pub fn set_rewalk_ms(&mut self, ms: u64) {
        self.rewalk_ms = ms;
    }

    /// The re-walk's period; 0 — off, or nothing to walk.
    pub fn rewalk_ms(&self) -> u64 {
        if self.scan.is_some() { self.rewalk_ms } else { 0 }
    }

    /// C3: источник периодического скана — продакшн ставит ECAM-окно
    /// (тот же, что бутовый обход), тесты — сценарные миры.
    pub fn set_scan_source(&mut self, scan: ScanSource) {
        self.scan = Some(scan);
    }

    /// Looks the buses over: a card that left has its driver stopped, a
    /// card that came gets its resources and, when its manifest says so,
    /// its driver.
    pub fn on_tick(&mut self) {
        match self.scan.take() {
            Some(ScanSource::Ecam { base, bus_range }) => {
                let mut window = crate::pci::EcamWindow { base, bus_range };
                self.rescan(&mut window, bus_range);
                self.scan = Some(ScanSource::Ecam { base, bus_range });
            }
            Some(ScanSource::Scripted(mut world)) => {
                let last = world.bus_range;
                self.rescan(&mut *world, last);
                self.scan = Some(ScanSource::Scripted(world));
            }
            None => {}
        }
    }

    fn rescan<W: crate::pci::ConfigWindow>(&mut self, window: &mut W, last: u8) {
        let buses: Vec<u8> = self.registry.devices.iter().map(|d| d.info.bus).chain([0]).collect();
        let found = crate::hotplug::walk(window, buses.into_iter(), last);
        if found.is_empty() {
            return; // no bus is that bare: the window did not answer
        }
        let (arrived, departed) = self.registry.rewalk(found);
        if !arrived.is_empty() || !departed.is_empty() {
            self.registry.find_signers(window);
        }
        let mut freed: Vec<u64> = Vec::new();
        for device in departed {
            let id = device.info.ecam_id();
            if device.driver != crate::registry::NO_DRIVER || self.inflight.iter().any(|j| j.device == id) {
                freed.extend(device.signer);
            }
            self.part_with(device);
        }
        let all = self.registry.devices.iter().enumerate();
        let behind = all.filter(|(_, d)| d.signer.is_some_and(|s| freed.contains(&s))).map(|(idx, _)| idx);
        let behind = behind.collect();
        self.start_waiting(behind);
        for id in arrived {
            self.log_event(DEV_EVT_ARRIVED, DEV_OK as u32, id, 0, StopReport::default());
            let Some(idx) = self.registry.device_index(id) else { continue };
            if !self.registry.devices[idx].info.is_endpoint() {
                continue;
            }
            if self.adopt(window, idx) {
                crate::fsread::hex_stage(b"dev: device came XXXXXXXX.......", id, 17);
                self.autoload(idx);
            } else {
                crate::fsread::hex_stage(b"dev: no room for XXXXXXXX.......", id, 17);
            }
        }
    }

    /// A card left: its driver goes, whoever waited for one hears so.
    fn part_with(&mut self, device: crate::registry::DeviceRecord) {
        let id = device.info.ecam_id();
        crate::fsread::hex_stage(b"dev: device left XXXXXXXX.......", id, 17);
        let mut task_id = 0;
        if device.driver != crate::registry::NO_DRIVER {
            let driver = &self.registry.drivers[device.driver];
            task_id = driver.task_id;
            let _ = self.fs.kernel.task_destroy(driver.proc_cap);
            self.registry.clear_driver_slot(device.driver);
        }
        // Another card may get the place: a panic must not write there.
        let (windows, live) = covering_windows(&self.bar_frames, &device.bars);
        for window in &windows[..live] {
            let _ = self.fs.kernel.panic_write(window.cap, 0, 0, 0);
        }
        if let Some(pos) = self.inflight.iter().position(|j| j.device == id) {
            for w in self.inflight.remove(pos).waiters {
                self.finished.push_back((w.token, Reply::err(w.tag, DEV_E_REFUSED)));
            }
        }
        if device.dev_cap != 0 {
            self.held.push((id, device.dev_cap));
        }
        self.log_event(DEV_EVT_DEPARTED, DEV_OK as u32, id, task_id, StopReport::default());
    }

    /// Takes the resources of the arrived function `idx`: its registers
    /// (placed, if the firmware did not), then its device cap — the last,
    /// for with it the device is claimable.
    fn adopt<W: crate::pci::ConfigWindow>(&mut self, window: &mut W, idx: usize) -> bool {
        let info = self.registry.devices[idx].info;
        let known: Vec<_> = self.registry.devices.iter().map(|d| d.info).collect();
        let used: Vec<BarSpan> = self.registry.devices.iter().flat_map(|d| d.bars.iter().copied()).collect();
        if !crate::hotplug::place_bars(window, &info, &known, &used) {
            return false;
        }
        let bars = crate::hotplug::memory_bars(window, &info);
        for bar in &bars {
            if covering_windows(&self.bar_frames, &[*bar]).1 != 0 {
                continue; // a card before it had the place
            }
            let base = bar.base & !(PAGE - 1);
            let len = (bar.base + bar.size).next_multiple_of(PAGE) - base;
            match self.fs.kernel.resource_claim(nomad::boot::RES_MMIO, base, len) {
                Ok(cap) => self.bar_frames.push(BarWindow { cap, base, len }),
                Err(_) => return false,
            }
        }
        let id = info.ecam_id();
        let cap = match self.held.iter().position(|&(held, _)| held == id) {
            Some(pos) => self.held.swap_remove(pos).1,
            None => match self.fs.kernel.device_register(self.auth.ecam_cap, id) {
                Ok(cap) => cap,
                Err(_) => return false,
            },
        };
        self.registry.devices[idx].bars = bars;
        self.registry.devices[idx].dev_cap = cap;
        true
    }

    /// C2: drain-рукопожатие до kill — best-effort quiesce драйвера,
    /// дедлайн-ограничено. Порядок: ленивый drain-эндпоинт →
    /// таймерный SLEEP на нём (абсолютный дедлайн, передача капы) →
    /// DRAIN-посылка драйверу (передача капы drain-эндпоинта) →
    /// приём до слова истечения. Done драйвера раньше дедлайна всё
    /// равно ждёт истечения — таймер не должен запарковаться на
    /// нашем эндпоинте (правило рандеву); дедлайн ограничивает всю
    /// сделку. Любой отказ на любом шаге — kill сразу (kill —
    /// власть, drain — любезность). Зовётся только для драйверов с
    /// `<drain/>` в манифесте (2026-12-12): прочим ответа не будет, ждать
    /// дедлайн незачем. Сам дедлайн — слово конфига, 0 — выключено.
    fn drain_before_kill(&mut self, service_ep: u64, device_id: u64) {
        if self.drain_deadline_ms == 0 {
            return; // выключено — kill без рукопожатия
        }
        let Some(timer) = self.auth.timer_cap else {
            return; // нет часов — нет дедлайна — нет drain
        };
        // 1. Drain-эндпоинт: лениво, один на сервер.
        if self.drain_ep.is_none() {
            self.drain_ep = self.fs.kernel.endpoint_create().ok();
        }
        let Some(drain_ep) = self.drain_ep else {
            return;
        };
        // 2. Абсолютный дедлайн (часы уже есть — таймер).
        let Some(now) = self.now_ns() else {
            return;
        };
        let deadline = now.saturating_add(self.drain_deadline_ms * 1_000_000);
        // 3. SLEEP на drain-эндпоинте: капа с брендом таймера,
        //    передача в CALL'е (принят — не исполнен: исполнение
        //    придёт SEND'ом на тот же эндпоинт).
        let Ok(sleep_cap) = self
            .fs
            .kernel
            .endpoint_grant(self.auth.proc_cap, drain_ep, timerabi::TIMER_EP_BRAND)
        else {
            return;
        };
        let tag = self.timer_tag;
        self.timer_tag = self.timer_tag.wrapping_add(1);
        let (raw, data, _caps) = self.fs.calls.call(
            timer,
            [timerabi::TIMER_OP_SLEEP, tag, deadline, 0],
            [sleep_cap, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        if raw != 0 || data[1] != timerabi::TIMER_OK {
            return; // сон не принят — kill сразу
        }
        // 4. DRAIN драйверу: капа drain-эндпоинта с drain-брендом.
        let Ok(drain_cap) = self
            .fs
            .kernel
            .endpoint_grant(self.auth.proc_cap, drain_ep, devabi::DEV_BRAND_DRAIN)
        else {
            return;
        };
        let _ = self.fs.kernel.send(
            service_ep,
            &[devabi::DEV_DRAIN_OP, tag, device_id, 0],
            &[drain_cap, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        // 5. Приём до слова истечения (data[0] == tag). Иные слова —
        //    done драйвера (или мусор) — приняты и пропущены.
        loop {
            let Ok((_r0, data, _caps)) = self.fs.kernel.wait(drain_ep) else {
                return;
            };
            if data[0] == tag {
                return; // дедлайн пришёл — kill
            }
        }
    }

    /// Installs the BAR-frame endowment (the entry binary's discovery;
    /// the tests' scripted worlds).
    pub fn set_bar_frames(&mut self, frames: Vec<BarWindow>) {
        self.bar_frames = frames;
    }

    /// Serves one request. The caller's brand rides along: a `CLAIM`
    /// mints the driver-service client cap **with it** — the driver
    /// sees one brand per consumer, the claimer's identity the whole
    /// way down. Every failure echoes the request's tag.
    pub fn serve(&mut self, req: Request, brand: u64) -> Reply {
        let tag = req.tag;
        if let Err(status) = req.validate() {
            return Reply::err(tag, status);
        }
        // A catalog viewer (an app's `devices` grant) reads, never acts.
        if devabi::dev_is_viewer(brand) && !devabi::dev_viewer_may(req.opcode) {
            return self.log_refuse(tag, "door", DEV_E_REFUSED);
        }
        match req.opcode {
            DEV_OP_ENUM => self.enum_devices(tag, req.key),
            DEV_OP_CLAIM => self.claim(tag, req.key, brand),
            DEV_OP_CLAIM_CLASS => self.claim_class(tag, req.key, req.aux, brand),
            DEV_OP_PROVIDE => self.provide(tag, req.key, req.aux, req.fs_cap, brand),
            devabi::DEV_OP_DESCRIBE => self.describe(tag, req.key, req.aux, brand),
            DEV_OP_RELEASE => self.release(tag, req.key, brand),
            DEV_OP_RESET => self.reset(tag, req.key, req.aux, brand),
            DEV_OP_LOAD => self.load_manifest(tag, req.fs_cap, req.key, req.aux, brand),
            DEV_OP_EVENTS => self.events(tag, req.key),
            devabi::DEV_OP_TREE => self.tree(tag),
            DEV_OP_SUBSCRIBE => self.subscribe(tag, req.fs_cap, brand),
            DEV_OP_PLATFORM => {
                // key 0: the device table; key 1: the firmware's VFCT
                // (`aux` = its byte length, the frame holds the pages).
                let reply = if req.key == 1 {
                    self.vfct_table(tag, req.fs_cap, req.aux, brand)
                } else {
                    self.platform_table(tag, req.fs_cap, brand)
                };
                self.drop_cap(req.fs_cap);
                reply
            }
            // `validate` rejected unknown opcodes (and a class word
            // that is not one) already.
            _ => Reply::err(tag, DEV_E_BAD_OPCODE),
        }
    }

    // -----------------------------------------------------------------
    // ENUM: the table page
    // -----------------------------------------------------------------

    /// Answers the device table: one page, one read-only frame cap in
    /// the reply (the cold management plane — `repr(C)` in a frame
    /// grant, the servers.md §0 rule). `class_filter` `0` = everything,
    /// else the exact 24-bit class-code triple.
    ///
    /// The page is drawn and mapped **once**, then rewritten per poll
    /// — one page for the table's whole life (the ledger page's
    /// discipline): `SYS_POOL_ALLOC` has no free, so the old
    /// draw-per-call shape was a client-controllable drain of the
    /// manager's fund. The records are written straight into the page
    /// — an `ENUM` allocates nothing.
    fn enum_devices(&mut self, tag: u64, class_filter: u64) -> Reply {
        // The count first — an empty world (or a filter nothing
        // matches) costs no frame at all, exactly the old contract.
        let mut count = 0usize;
        for dev in &self.registry.devices {
            if class_filter != 0 && dev.info.class_code != class_filter as u32 {
                continue;
            }
            count += 1;
            if count == DEV_ENUM_MAX {
                break;
            }
        }
        // Platform devices and providers (no PCI class code: listed only unfiltered).
        if class_filter == 0 {
            count = (count + self.registry.platform_devices.len() + self.registry.providers.len())
                .min(DEV_ENUM_MAX);
        }
        if count == 0 {
            return Reply::enumerated(tag, 0, VOID_CAP);
        }
        // The page: drawn and mapped on the first non-empty table,
        // kept for the server's life.
        let frame = match self.table_frame {
            Some(frame) => frame,
            None => {
                let frame = match self.fs.kernel.pool_alloc(self.auth.pool_cap, 0) {
                    Ok(frame) => frame,
                    Err(_) => return Reply::err(tag, DEV_E_NO_MEMORY),
                };
                if self
                    .fs
                    .kernel
                    .map(self.auth.proc_cap, self.table_window, 1,
                        map_flags::READ | map_flags::WRITE, frame)
                    .is_err()
                {
                    return Reply::err(tag, DEV_E_NO_MEMORY);
                }
                self.table_frame = Some(frame);
                frame
            }
        };
        // The records land directly in the page — no staging Vec, no
        // allocation; `DEV_ENUM_MAX` is the page's pinned capacity and
        // the loop's bound.
        // SAFETY: the mapping covers exactly the drawn page, the
        // records are `repr(C)` without padding, and the header plus
        // `DEV_ENUM_MAX` records fit the page by construction
        // (`DEV_ENUM_MAX` is pinned against it in devabi).
        let mut count = 0usize;
        unsafe {
            let body = (self.table_window
                + core::mem::size_of::<DevEnumHeader>() as u64) as *mut DevInfoRecord;
            for (idx, dev) in self.registry.devices.iter().enumerate() {
                if class_filter != 0 && dev.info.class_code != class_filter as u32 {
                    continue;
                }
                if count == DEV_ENUM_MAX {
                    break;
                }
                core::ptr::write(
                    body.add(count),
                    DevInfoRecord {
                        device_id: dev.info.ecam_id(),
                        vendor: dev.info.vendor,
                        device: dev.info.device_id,
                        class_code: dev.info.class_code,
                        state: match dev.state {
                            DevState::Present => DEV_STATE_PRESENT,
                            DevState::Running => DEV_STATE_RUNNING,
                            DevState::Dead => DEV_STATE_DEAD,
                        },
                        // The role column (v2): what a CLAIM_CLASS would
                        // get here — the running driver's class or the
                        // best typed manifest's, never a lie.
                        serving_class: self.registry.serving_of(idx).0,
                        revision: dev.info.revision,
                        header_type: dev.info.header_type,
                        iface_version: self.registry.serving_of(idx).1,
                        driver: if dev.driver == crate::registry::NO_DRIVER {
                            0
                        } else {
                            dev.driver as u64 + 1
                        },
                    },
                );
                count += 1;
            }
            // Platform devices and providers (no PCI identity).
            if class_filter == 0 {
                for (idx, p) in self.registry.platform_devices.iter().enumerate() {
                    if count == DEV_ENUM_MAX {
                        break;
                    }
                    let (srv_class, srv_ver) = self.registry.serving_of_platform(idx);
                    core::ptr::write(
                        body.add(count),
                        DevInfoRecord {
                            device_id: platform_id(p.hid, p.uid),
                            vendor: 0,
                            device: 0,
                            class_code: 0,
                            state: match p.state {
                                DevState::Present => DEV_STATE_PRESENT,
                                DevState::Running => DEV_STATE_RUNNING,
                                DevState::Dead => DEV_STATE_DEAD,
                            },
                            serving_class: srv_class,
                            revision: 0,
                            header_type: 0,
                            iface_version: srv_ver,
                            driver: if p.driver == crate::registry::NO_DRIVER {
                                0
                            } else {
                                p.driver as u64 + 1
                            },
                        },
                    );
                    count += 1;
                }
                for (idx, p) in self.registry.providers.iter().enumerate() {
                    if count == DEV_ENUM_MAX {
                        break;
                    }
                    core::ptr::write(
                        body.add(count),
                        DevInfoRecord {
                            device_id: DEV_PROVIDER_BIT | idx as u64,
                            vendor: 0,
                            device: 0,
                            class_code: 0,
                            state: DEV_STATE_RUNNING,
                            serving_class: p.class,
                            revision: 0,
                            header_type: 0,
                            iface_version: p.version,
                            driver: 0,
                        },
                    );
                    count += 1;
                }
            }
        }
        if count == 0 {
            // No frame for an empty world — the count is the answer.
            return Reply::enumerated(tag, 0, VOID_CAP);
        }
        // SAFETY: the page is mapped (above) and covers the header.
        unsafe {
            core::ptr::write(
                self.table_window as *mut DevEnumHeader,
                DevEnumHeader {
                    magic: DEV_ENUM_MAGIC,
                    version: DEV_ENUM_VERSION,
                    count: count as u64,
                    reserved: 0,
                },
            );
        }
        let table_cap = match self.fs.kernel.cap_mint(
            self.auth.proc_cap,
            frame,
            rights::READ_ONLY,
            0,
            0,
        ) {
            Ok(cap) => cap,
            Err(_) => return Reply::err(tag, DEV_E_NO_MEMORY),
        };
        Reply::enumerated(tag, count as u64, table_cap)
    }

    // -----------------------------------------------------------------
    // TREE: the catalog for people
    // -----------------------------------------------------------------

    /// The bridges' secondary buses, read through the scan source's
    /// window (no window — no edges: everything hangs off the root).
    fn bridge_buses(&self) -> Vec<(u64, u8)> {
        let known: Vec<_> = self.registry.devices.iter().map(|d| d.info).collect();
        match &self.scan {
            Some(ScanSource::Ecam { base, bus_range }) => {
                let window = crate::pci::EcamWindow { base: *base, bus_range: *bus_range };
                crate::hotplug::secondaries(&window, &known)
            }
            Some(ScanSource::Scripted(world)) => crate::hotplug::secondaries(&**world, &known),
            None => Vec::new(),
        }
    }

    /// An instance's catalog name (`net0`) into a fixed field; empty
    /// when it serves no class.
    fn instance_name(&self, inst: crate::registry::Instance) -> [u8; devabi::DEV_NAME_LEN] {
        let mut out = [0u8; devabi::DEV_NAME_LEN];
        let class = self.registry.class_of(inst);
        if class == DEV_CLASS_NONE {
            return out;
        }
        let Some(index) = self.registry.index_of(inst) else { return out };
        let mut stem = [0u8; 16];
        let n = self.registry.stem_of(class, &mut stem);
        let mut name = [0u8; 40];
        let len = devabi::dev_auto_name_with(&stem[..n], index as u64, &mut name);
        let len = len.min(devabi::DEV_NAME_LEN);
        out[..len].copy_from_slice(&name[..len]);
        out
    }

    /// A driver record's `(name, task)` (`NO_DRIVER` — empty, 0).
    fn driver_card(&self, driver: usize) -> ([u8; devabi::DEV_NAME_LEN], u64) {
        let mut out = [0u8; devabi::DEV_NAME_LEN];
        let Some(rec) = self.registry.drivers.get(driver) else { return (out, 0) };
        let name = rec.manifest.name.as_bytes();
        let len = name.len().min(devabi::DEV_NAME_LEN);
        out[..len].copy_from_slice(&name[..len]);
        (out, rec.task_id)
    }

    /// Answers the catalog tree: one page (drawn once, rewritten per
    /// call), a read-only frame cap in the reply.
    fn tree(&mut self, tag: u64) -> Reply {
        use crate::registry::{Instance, NO_DRIVER};
        use devabi::{DevTreeHeader, DevTreeRecord, DEV_TREE_MAX, DEV_TREE_ROOT};
        let state_word = |s: DevState| match s {
            DevState::Present => DEV_STATE_PRESENT,
            DevState::Running => DEV_STATE_RUNNING,
            DevState::Dead => DEV_STATE_DEAD,
        } as u8;
        let bridges = self.bridge_buses();
        let mut rows: Vec<DevTreeRecord> = Vec::new();
        for (idx, dev) in self.registry.devices.iter().enumerate() {
            let info = dev.info;
            let parent = bridges
                .iter()
                .find(|&&(_, bus)| bus == info.bus)
                .map_or(DEV_TREE_ROOT, |&(id, _)| id);
            let secondary_bus = bridges
                .iter()
                .find(|&&(id, _)| id == info.ecam_id())
                .map_or(0, |&(_, bus)| bus);
            let (driver, driver_task) =
                if dev.driver == NO_DRIVER { ([0; devabi::DEV_NAME_LEN], 0) } else { self.driver_card(dev.driver) };
            let (serving_class, iface_version) = self.registry.serving_of(idx);
            rows.push(DevTreeRecord {
                id: info.ecam_id(),
                parent,
                driver_task,
                class_code: info.class_code,
                serving_class,
                vendor: info.vendor,
                device: info.device_id,
                iface_version,
                state: state_word(dev.state),
                source: devabi::DEV_SOURCE_PCI,
                secondary_bus,
                header_type: info.header_type & 0x7F,
                _reserved: [0; 6],
                driver,
                name: self.instance_name(Instance::Pci(idx)),
            });
        }
        for (idx, p) in self.registry.platform_devices.iter().enumerate() {
            let (driver, driver_task) =
                if p.driver == NO_DRIVER { ([0; devabi::DEV_NAME_LEN], 0) } else { self.driver_card(p.driver) };
            let (serving_class, iface_version) = self.registry.serving_of_platform(idx);
            rows.push(DevTreeRecord {
                id: platform_id(p.hid, p.uid),
                parent: DEV_TREE_ROOT,
                driver_task,
                class_code: 0,
                serving_class,
                vendor: 0,
                device: 0,
                iface_version,
                state: state_word(p.state),
                source: devabi::DEV_SOURCE_PLATFORM,
                secondary_bus: 0,
                header_type: 0,
                _reserved: [0; 6],
                driver,
                name: self.instance_name(Instance::Platform(idx)),
            });
        }
        for (idx, p) in self.registry.providers.iter().enumerate() {
            rows.push(DevTreeRecord {
                id: DEV_PROVIDER_BIT | idx as u64,
                parent: DEV_TREE_ROOT,
                driver_task: 0,
                class_code: 0,
                serving_class: p.class,
                vendor: 0,
                device: 0,
                iface_version: p.version,
                state: DEV_STATE_RUNNING as u8,
                source: devabi::DEV_SOURCE_VIRTUAL,
                secondary_bus: 0,
                header_type: 0,
                _reserved: [0; 6],
                driver: [0; devabi::DEV_NAME_LEN],
                name: self.instance_name(Instance::Provider(idx)),
            });
        }
        let total = rows.len();
        let count = total.min(DEV_TREE_MAX);
        if count == 0 {
            return Reply::tree(tag, 0, 0, VOID_CAP);
        }
        let frame = match self.tree_frame {
            Some(frame) => frame,
            None => {
                let Ok(frame) = self.fs.kernel.pool_alloc(self.auth.pool_cap, 0) else {
                    return Reply::err(tag, DEV_E_NO_MEMORY);
                };
                if self
                    .fs
                    .kernel
                    .map(self.auth.proc_cap, self.tree_window, 1, map_flags::READ | map_flags::WRITE, frame)
                    .is_err()
                {
                    return Reply::err(tag, DEV_E_NO_MEMORY);
                }
                self.tree_frame = Some(frame);
                frame
            }
        };
        // SAFETY: the page is mapped at `tree_window`; header plus
        // `DEV_TREE_MAX` records fit it (pinned in devabi); the records
        // are `repr(C)` with explicit padding.
        unsafe {
            core::ptr::write(
                self.tree_window as *mut DevTreeHeader,
                DevTreeHeader {
                    magic: devabi::DEV_TREE_MAGIC,
                    version: devabi::DEV_TREE_VERSION,
                    count: count as u64,
                    total: total as u64,
                },
            );
            let body = (self.tree_window + core::mem::size_of::<DevTreeHeader>() as u64) as *mut DevTreeRecord;
            for (i, row) in rows.iter().take(count).enumerate() {
                core::ptr::write(body.add(i), *row);
            }
        }
        let Ok(cap) = self.fs.kernel.cap_mint(self.auth.proc_cap, frame, rights::READ_ONLY, 0, 0) else {
            return Reply::err(tag, DEV_E_NO_MEMORY);
        };
        Reply::tree(tag, count as u64, total as u64, cap)
    }

    // -----------------------------------------------------------------
    // CLAIM: the gate, the spawn, the service mint
    // -----------------------------------------------------------------

    /// Claims a device: present → the best driver spawns (the full
    /// pipeline) and the claimer takes a minted client cap of its
    /// service endpoint; running → just the cap. The mint's brand is
    /// the claimer's own (`r0` of its invocation) — the driver's
    /// session vocabulary, not Dev's.
    ///
    /// The door first: only a brand the config named
    /// (`dev.claim.brand.N`) may claim — an unstated policy serves
    /// no one, exactly like the LOAD door.
    fn claim(&mut self, tag: u64, device_id: u64, brand: u64) -> Reply {
        if !self.claims_at_all(brand) {
            return self.log_refuse(tag, "door", DEV_E_REFUSED);
        }
        // The gate's verdict, voiced (the claim's refusal path is the
        // log ring's only channel — an unexplained DEV_E_* cost hours).
        {
            let mut line: [u8; 32] = *b"dev: claim dev=XXXX tag=XXXX....";
            hex_into(&mut line[15..19], device_id);
            hex_into(&mut line[25..29], tag);
            nomad::log::log(&line);
        }
        let gate = self.registry.claimable(device_id);
        let idx = match gate {
            Ok(idx) => idx,
            Err(ClaimRefusal::BadDevice) => return Reply::err(tag, DEV_E_BAD_DEVICE),
            Err(ClaimRefusal::Dead) => return self.log_refuse(tag, "dead", DEV_E_REFUSED),
            Err(ClaimRefusal::NoAuthority(_)) => {
                return self.log_refuse(tag, "noauth", DEV_E_REFUSED)
            }
            Err(ClaimRefusal::Running(idx)) => {
                let driver = self.registry.devices[idx].driver;
                if !self.may_claim(brand, self.registry.drivers[driver].manifest.serving_class) {
                    return self.log_refuse(tag, "class", DEV_E_REFUSED);
                }
                return self.mint_service(tag, idx, brand);
            }
        };

        // The best driver for the device — the rank ladder.
        let Some((driver, _rank)) = self.registry.best_match(idx) else {
            return self.log_refuse(tag, "nodrv", DEV_E_NO_DRIVER);
        };
        if !self.may_claim(brand, self.registry.drivers[driver].manifest.serving_class) {
            return self.log_refuse(tag, "class", DEV_E_REFUSED);
        }
        if self.signer_taken(idx) {
            return self.log_refuse(tag, "bridge", devabi::DEV_E_BUSY);
        }
        if let Some(reply) = self.defer_claim(idx, driver, tag, brand) {
            return reply;
        }
        let dev_cap = self.registry.devices[idx].dev_cap;
        match spawn_driver_via(
            &mut self.fs,
            &mut *self.load,
            &self.auth,
            self.quiesce_window,
            &self.bar_frames,
            &self.routes,
            &self.registry.drivers[driver].manifest,
            dev_cap,
            &self.registry.devices[idx].info,
            &self.registry.devices[idx].bars,
            &mut self.pool_cache,
        ) {
            Ok(spawned) => {
                self.registry.mark_running(
                    idx,
                    driver,
                    spawned.task_id,
                    spawned.proc_cap,
                    spawned.service_ep,
                );
                // The claimer's ownership lands with the spawn — the
                // release door's owner half (a re-claim of an
                // already-running device is a service mint, not an
                // ownership change).
                self.registry.devices[idx].claimer = brand;
                self.arm_death_watch(idx, spawned.task_id, spawned.proc_cap);
                self.mint_service(tag, idx, brand)
            }
            Err(code) => {
                // The spawn's failure code, voiced: which stage, what
                // status (a Link refusal names its own LINK_E_*).
                let mut line: [u8; 32] = *b"dev: spawn fail code=XXXXXXXX...";
                hex_into(&mut line[20..28], spawn_error_word(&code));
                nomad::log::log(&line);
                Reply::err(tag, code)
            }
        }
    }

    /// One refusal line + the reply (the claim's every dead end talks).
    fn log_refuse(&mut self, tag: u64, why: &str, code: u64) -> Reply {
        let mut line: [u8; 32] = *b"dev: refuse ....... code=XXXXXX.";
        let take = why.len().min(7);
        line[12..12 + take].copy_from_slice(&why.as_bytes()[..take]);
        hex_into(&mut line[25..31], code);
        nomad::log::log(&line);
        Reply::err(tag, code)
    }

    // -----------------------------------------------------------------
    // CLAIM_CLASS: the role claim — devfs done the capability way (the
    // type lives in the protocol, the name is the endpoint+brand)
    // -----------------------------------------------------------------

    /// Claims **by role, not slot**: the first device (table order —
    /// deterministic, the loader's own walk ordering) whose serving
    /// class is the request's word. A Running one is **joined** (its
    /// service cap minted; the ownership stays with the first claimer
    /// — the release lever is not a join's to take); a Present one
    /// gets its best class-matching driver spawned through the claim's
    /// own pipeline. The door is the CLAIM door's own (the same brand
    /// table); the reply is the CLAIM reply's own. Nothing serving the
    /// role — or everything serving it past its budget (`Dead`) —
    /// answers `DEV_E_CLASS`: the caller asked for a role this machine
    /// does not offer.
    ///
    /// `validate` refused a class word that is not one before this ran
    /// (the word-decidable half); the table walk is the world-decided
    /// half.
    fn claim_class(&mut self, tag: u64, key: u64, selector: u64, brand: u64) -> Reply {
        // The door first — the role claim is a claim (the same brands,
        // the same refusal).
        if !self.claims_at_all(brand) {
            return self.log_refuse(tag, "door", DEV_E_REFUSED);
        }
        let (class, min_version) = devabi::dev_class_key_split(key).unwrap_or((0, 0));
        let (kind, _) = devabi::dev_selector_split(selector);
        if kind == devabi::DEV_SEL_ANY {
            if !self.may_claim(brand, class) {
                return self.log_refuse(tag, "class", DEV_E_REFUSED);
            }
            // Any instance: the first that can serve at the version
            // asked, catalog order.
            let all = self.registry.instances_of(class);
            for &inst in &all {
                if self.registry.version_of(inst) < min_version {
                    continue;
                }
                if let Some(reply) = self.claim_instance(tag, inst, class, brand) {
                    return reply;
                }
            }
            if all.iter().any(|&i| self.registry.version_of(i) < min_version) {
                return self.log_refuse(tag, "version", devabi::DEV_E_VERSION);
            }
            return self.log_refuse(tag, "noclass", DEV_E_CLASS);
        }
        // A named instance: exactly that one, or a refusal.
        let (found_class, inst) = match self.select_named(class, min_version, selector) {
            Ok(found) => found,
            Err(code) => return self.log_refuse(tag, "select", code),
        };
        // The found class: a name alone does not say it in the key.
        if !self.may_claim(brand, found_class) {
            return self.log_refuse(tag, "class", DEV_E_REFUSED);
        }
        match self.claim_instance(tag, inst, found_class, brand) {
            Some(reply) => reply,
            None if matches!(inst, Instance::Pci(idx) if self.signer_taken(idx)) => {
                self.log_refuse(tag, "bridge", devabi::DEV_E_BUSY)
            }
            None => self.log_refuse(tag, "unserved", DEV_E_REFUSED),
        }
    }

    /// Whether the brand may claim anything.
    fn claims_at_all(&self, brand: u64) -> bool {
        devabi::dev_claims_one_class(brand) || self.claim_brands.contains(&brand)
    }

    /// Whether the brand may claim a driver of `class`. The video cards
    /// are srv-display's alone and the sound cards srv-audio's, and
    /// neither gets anything else.
    fn may_claim(&self, brand: u64, class: u32) -> bool {
        match devabi::dev_sole_claimer(class) {
            Some(sole) => brand == sole,
            None => self.claim_brands.contains(&brand),
        }
    }

    /// The instance a non-`ANY` selector names, checked against the
    /// key's class (`0` = the selector's own) and minimum version.
    fn select_named(&self, class: u32, min_version: u16, selector: u64) -> Result<(u32, Instance), u64> {
        let (kind, value) = devabi::dev_selector_split(selector);
        let target = match kind {
            devabi::DEV_SEL_INDEX => self
                .registry
                .instances_of(class)
                .get(value as usize)
                .map(|i| (class, *i)),
            devabi::DEV_SEL_DEVICE => self
                .registry
                .by_catalog_id(value)
                .map(|i| (self.registry.class_of(i), i)),
            devabi::DEV_SEL_NAME => self.registry.resolve_name(value),
            _ => None,
        };
        let (found_class, inst) = target.ok_or(DEV_E_NO_INSTANCE)?;
        if class != 0 && found_class != class || found_class == DEV_CLASS_NONE {
            return Err(DEV_E_CLASS);
        }
        if self.registry.version_of(inst) < min_version {
            return Err(devabi::DEV_E_VERSION);
        }
        Ok((found_class, inst))
    }

    // -----------------------------------------------------------------
    // DESCRIBE: the catalog card, no claim
    // -----------------------------------------------------------------

    /// An instance's card: the same addressing as `CLAIM_CLASS`, the
    /// same door, but nothing spawned and nothing minted (`ANY` = the
    /// first instance at the version asked).
    /// srv-display and srv-audio see the cards of their own class:
    /// RELEASE names a device by the id it learns here.
    fn describe(&mut self, tag: u64, key: u64, selector: u64, brand: u64) -> Reply {
        if !self.claims_at_all(brand) && !devabi::dev_is_viewer(brand) {
            return self.log_refuse(tag, "door", DEV_E_REFUSED);
        }
        let (class, min_version) = devabi::dev_class_key_split(key).unwrap_or((0, 0));
        let (kind, _) = devabi::dev_selector_split(selector);
        let found = if kind == devabi::DEV_SEL_ANY {
            let all = self.registry.instances_of(class);
            match all.iter().find(|&&i| self.registry.version_of(i) >= min_version) {
                Some(&inst) => Ok((class, inst)),
                None if all.is_empty() => Err(DEV_E_CLASS),
                None => Err(devabi::DEV_E_VERSION),
            }
        } else {
            self.select_named(class, min_version, selector)
        };
        let (class, inst) = match found {
            Ok(f) => f,
            Err(code) => return Reply::err(tag, code),
        };
        if devabi::dev_claims_one_class(brand) && !self.may_claim(brand, class) {
            return self.log_refuse(tag, "class", DEV_E_REFUSED);
        }
        let (state, source) = match inst {
            Instance::Pci(idx) => (
                match self.registry.devices[idx].state {
                    DevState::Present => DEV_STATE_PRESENT,
                    DevState::Running => DEV_STATE_RUNNING,
                    DevState::Dead => DEV_STATE_DEAD,
                },
                devabi::DEV_SOURCE_PCI,
            ),
            Instance::Platform(idx) => (
                match self.registry.platform_devices[idx].state {
                    DevState::Present => DEV_STATE_PRESENT,
                    DevState::Running => DEV_STATE_RUNNING,
                    DevState::Dead => DEV_STATE_DEAD,
                },
                devabi::DEV_SOURCE_PLATFORM,
            ),
            Instance::Provider(p) => (
                DEV_STATE_RUNNING,
                match self.registry.providers[p].source {
                    ProviderSource::Platform => devabi::DEV_SOURCE_PLATFORM,
                    ProviderSource::Virtual => devabi::DEV_SOURCE_VIRTUAL,
                },
            ),
        };
        let card = devabi::DevDescriptor {
            class,
            version: self.registry.version_of(inst),
            index: self.registry.index_of(inst).unwrap_or(0) as u16,
            state: state as u8,
            source,
        };
        Reply {
            tag,
            status: DEV_OK,
            result0: self.registry.catalog_id(inst),
            result1: card.pack(),
            out_cap: VOID_CAP,
        }
    }

    /// Claims one instance for `class`: a provider mints its client cap,
    /// a running function joins its driver, a present one gets its best
    /// class-matching driver spawned. `None` — this instance cannot
    /// serve (dead, unclaimable, no driver of the class, a neighbour
    /// behind its bridge has a driver).
    fn claim_instance(&mut self, tag: u64, inst: Instance, class: u32, brand: u64) -> Option<Reply> {
        let idx = match inst {
            Instance::Provider(p) => return Some(self.mint_provider(tag, p, brand)),
            Instance::Platform(idx) => return self.claim_platform_instance(tag, idx, class, brand),
            Instance::Pci(idx) => idx,
        };
        // Running and serving the role: join it.
        if matches!(self.registry.devices[idx].state, DevState::Running) {
            let driver = self.registry.devices[idx].driver;
            if self.registry.drivers[driver].manifest.serving_class == class {
                return Some(self.mint_service(tag, idx, brand));
            }
            return None;
        }
        // Dead never serves; the unclaimable never did.
        if !matches!(self.registry.devices[idx].state, DevState::Present) {
            return None;
        }
        let dev_cap = self.registry.devices[idx].dev_cap;
        if dev_cap == 0 || !self.registry.devices[idx].info.is_endpoint() {
            return None;
        }
        let (driver, _rank) = self.registry.best_match_of_class(idx, class)?;
        if self.signer_taken(idx) {
            return None;
        }
        if let Some(reply) = self.defer_claim(idx, driver, tag, brand) {
            return Some(reply);
        }
        Some(match spawn_driver_via(
            &mut self.fs,
            &mut *self.load,
            &self.auth,
            self.quiesce_window,
            &self.bar_frames,
            &self.routes,
            &self.registry.drivers[driver].manifest,
            dev_cap,
            &self.registry.devices[idx].info,
            &self.registry.devices[idx].bars,
            &mut self.pool_cache,
        ) {
            Ok(spawned) => {
                self.registry.mark_running(
                    idx,
                    driver,
                    spawned.task_id,
                    spawned.proc_cap,
                    spawned.service_ep,
                );
                // The role claimer owns what it spawned — the release
                // door's owner half, exactly a slot claim's.
                self.registry.devices[idx].claimer = brand;
                self.arm_death_watch(idx, spawned.task_id, spawned.proc_cap);
                self.mint_service(tag, idx, brand)
            }
            Err(code) => Reply::err(tag, code),
        })
    }

    /// Claims one platform device instance for `class`: running joins
    /// its service endpoint; present spawns its best matching driver.
    fn claim_platform_instance(
        &mut self,
        tag: u64,
        idx: usize,
        class: u32,
        brand: u64,
    ) -> Option<Reply> {
        if matches!(self.registry.platform_devices[idx].state, DevState::Running) {
            let driver = self.registry.platform_devices[idx].driver;
            if self.registry.drivers[driver].manifest.serving_class == class {
                return Some(self.mint_platform_service(tag, idx, brand));
            }
            return None;
        }
        if !matches!(self.registry.platform_devices[idx].state, DevState::Present) {
            return None;
        }
        let (driver, _rank) = self.registry.best_platform_match_of_class(idx, class)?;
        let manifest = self.registry.drivers[driver].manifest.clone();
        let resources = match self.platform_resources(idx) {
            Ok(resources) => resources,
            Err(code) => return Some(Reply::err(tag, code)),
        };
        Some(match spawn_platform_driver_via(
            &mut self.fs,
            &mut *self.load,
            &self.auth,
            &manifest,
            &resources,
            &mut self.pool_cache,
        ) {
            Ok(spawned) => {
                self.registry.mark_platform_running(
                    idx,
                    driver,
                    spawned.task_id,
                    spawned.proc_cap,
                    spawned.service_ep,
                );
                self.registry.platform_devices[idx].claimer = brand;
                let pid = platform_id(
                    self.registry.platform_devices[idx].hid,
                    self.registry.platform_devices[idx].uid,
                );
                self.arm_death_watch_id(pid, spawned.task_id, spawned.proc_cap);
                self.mint_platform_service(tag, idx, brand)
            }
            Err(code) => Reply::err(tag, code),
        })
    }

    fn mint_platform_service(&mut self, tag: u64, idx: usize, brand: u64) -> Reply {
        let driver = self.registry.platform_devices[idx].driver;
        let service_ep = self.registry.drivers[driver].service_ep;
        match self.fs.kernel.endpoint_grant(self.auth.proc_cap, service_ep, brand) {
            Ok(client_cap) => {
                self.registry.note_platform_claim(idx);
                Reply::claimed(tag, service_ep, client_cap)
            }
            Err(_) => Reply::err(tag, DEV_E_IO),
        }
    }

    /// Spawns a driver for `Present` device `idx` without a client
    /// claimer (used by `start_media` and `start_autostart`).
    fn spawn_unclaimed(&mut self, idx: usize, driver: usize) -> Result<(), u64> {
        if self.signer_taken(idx) {
            return Err(devabi::DEV_E_BUSY);
        }
        let dev_cap = self.registry.devices[idx].dev_cap;
        let spawned = spawn_driver_via(
            &mut self.fs,
            &mut *self.load,
            &self.auth,
            self.quiesce_window,
            &self.bar_frames,
            &self.routes,
            &self.registry.drivers[driver].manifest,
            dev_cap,
            &self.registry.devices[idx].info,
            &self.registry.devices[idx].bars,
            &mut self.pool_cache,
        )?;
        self.registry
            .mark_running(idx, driver, spawned.task_id, spawned.proc_cap, spawned.service_ep);
        self.arm_death_watch(idx, spawned.task_id, spawned.proc_cap);
        Ok(())
    }

    /// Installs the drivers of [`DRIVER_DIR`](crate::manifest::DRIVER_DIR):
    /// every image there whose manifest fork is signed with the system's
    /// key — write access to the directory alone makes no driver.
    /// Returns how many.
    pub fn install_drivers(&mut self) -> usize {
        let dir = crate::manifest::DRIVER_DIR;
        let Some(fs_cap) = self.auth.fs_cap else {
            nomad::log::log(b"dev: no fs door - no manifests");
            return 0;
        };
        let Some(key) = self.driver_key else {
            nomad::log::log(b"dev: no driver key - no drivers..");
            return 0;
        };
        let Ok(mut names) = self.fs.list(fs_cap, dir) else {
            nomad::log::log(b"dev: driver directory unread....");
            return 0;
        };
        names.sort_unstable();
        let mut installed = 0;
        for name in names {
            let path = alloc::format!("{dir}/{name}");
            let word: &[u8] = match self.fs.read_manifest(fs_cap, &path) {
                Ok(bytes) => match self.image_digest(fs_cap, &path) {
                    Ok(digest) => match crate::manifest::admit_signed(&bytes, &digest, &key) {
                        // The manifest travels with its image: one that
                        // names another has been put on the wrong file.
                        Ok(manifest) if manifest.exec == name => {
                            self.registry.install(manifest);
                            installed += 1;
                            b" ok"
                        }
                        Ok(_) => b" foreign",
                        Err(crate::manifest::ParseError("unsigned")) => b" unsigned",
                        Err(crate::manifest::ParseError("bad signature")) => b" bad sign",
                        Err(_) => b" bad",
                    },
                    Err(_) => b" unread",
                },
                Err(FsError::NotFound) => continue,
                Err(_) => b" unread",
            };
            let mut line: [u8; 32] = *b"dev: driver ....................";
            let shown = name.len().min(12);
            line[12..12 + shown].copy_from_slice(&name.as_bytes()[..shown]);
            line[12 + shown..12 + shown + word.len()].copy_from_slice(word);
            nomad::log::log(&line);
        }
        installed
    }

    /// SHA-256 of the file at `path`.
    fn image_digest(&mut self, fs_cap: u64, path: &str) -> Result<[u8; 32], FsError> {
        let (handle, _) = self.fs.open(fs_cap, path)?;
        let mut hasher = Sha256::new();
        let streamed = self.fs.hash_file(fs_cap, handle, &mut |chunk| hasher.update(chunk));
        let _ = self.fs.close(fs_cap, handle);
        streamed.map(|()| hasher.finalize().into())
    }

    /// Whether `idx` waits for a driver and may be given one unasked.
    fn idle(&self, idx: usize) -> bool {
        let device = &self.registry.devices[idx];
        matches!(device.state, DevState::Present)
            && device.dev_cap != 0
            && device.info.is_endpoint()
            && !self.spawning(idx)
    }

    /// The `<media/>` driver of idle device `idx`.
    fn media_driver(&self, idx: usize) -> Option<usize> {
        if !self.idle(idx) {
            return None;
        }
        let classes = self.registry.drivers.iter().filter(|d| d.manifest.media).map(|d| d.manifest.serving_class);
        classes
            .filter_map(|class| self.registry.best_match_of_class(idx, class))
            .map(|(driver, _)| driver)
            .find(|&driver| self.registry.drivers[driver].manifest.media)
    }

    /// The `<autostart/>` driver of idle device `idx`.
    fn autostart_driver(&self, idx: usize) -> Option<usize> {
        if !self.idle(idx) {
            return None;
        }
        let (driver, _) = self.registry.best_match(idx)?;
        self.registry.drivers[driver].manifest.autostart.then_some(driver)
    }

    /// Starts every `<media/>` driver's functions with no claimer: a
    /// storage controller serves SRV.FS through the media lane, and
    /// nothing else would ever claim it (the root volume sits behind
    /// it). Dev itself owns these (claimer 0: only a supervisor brand
    /// may release them). Returns how many started.
    pub fn start_media(&mut self) -> usize {
        let mut started = 0;
        for idx in 0..self.registry.devices.len() {
            let Some(driver) = self.media_driver(idx) else { continue };
            match self.spawn_unclaimed(idx, driver) {
                Ok(()) => started += 1,
                Err(code) => {
                    crate::fsread::hex_stage(b"dev: media refused XXXXXXXX.....", code, 19);
                }
            }
        }
        started
    }

    /// Starts every `<autostart/>` driver's matching `Present`
    /// functions without waiting for a client `CLAIM` (e.g. `drv-rng`).
    /// Returns how many started.
    pub fn start_autostart(&mut self) -> usize {
        let mut started = 0;
        for idx in 0..self.registry.devices.len() {
            let Some(driver) = self.autostart_driver(idx) else { continue };
            match self.spawn_unclaimed(idx, driver) {
                Ok(()) => started += 1,
                Err(code) => {
                    crate::fsread::hex_stage(b"dev: auto refused XXXXXXXX......", code, 18);
                }
            }
        }
        started + self.start_platform_autostart()
    }

    /// Whether another device of the same signer ([`Registry::same_signer`])
    /// has a driver or is getting one. Two such devices reach memory through
    /// one IOMMU domain. The kernel gives the second driver neither DMA nor
    /// interrupts, but with its card's registers in hand the driver would
    /// not need them: the card would do DMA in the first driver's domain.
    /// So the second one is not started at all.
    ///
    /// [`Registry::same_signer`]: crate::registry::Registry::same_signer
    fn signer_taken(&self, idx: usize) -> bool {
        self.registry
            .same_signer(idx)
            .any(|i| matches!(self.registry.devices[i].state, DevState::Running) || self.spawning(i))
    }

    /// A driver is gone and will not be back: the devices it kept from
    /// having one ([`Self::signer_taken`]) get those that load unasked.
    /// Not after a `RELEASE`: whoever asked for it may want the device
    /// again.
    fn start_waiting(&mut self, devices: Vec<usize>) {
        for idx in devices {
            if !self.signer_taken(idx) {
                self.autoload(idx);
            }
        }
    }

    /// Gives device `idx` the driver its manifest loads unasked, if there
    /// is one: through the worker, while the loop serves on.
    fn autoload(&mut self, idx: usize) {
        let Some(driver) = self.media_driver(idx).or_else(|| self.autostart_driver(idx)) else {
            return;
        };
        if self.signer_taken(idx) {
            crate::fsread::hex_stage(b"dev: bridge taken XXXXXXXX......", self.registry.devices[idx].info.ecam_id(), 18);
            return;
        }
        if let Some(id) = self.submit_spawn(idx, driver) {
            let device = self.registry.devices[idx].info.ecam_id();
            self.inflight.push(InFlight { id, device, driver, waiters: Vec::new(), respawn: None });
        } else if let Err(code) = self.spawn_unclaimed(idx, driver) {
            crate::fsread::hex_stage(b"dev: auto refused XXXXXXXX......", code, 18);
        }
    }

    /// [`Self::start_autostart`]'s platform half.
    fn start_platform_autostart(&mut self) -> usize {
        let mut started = 0;
        for idx in 0..self.registry.platform_devices.len() {
            if !matches!(self.registry.platform_devices[idx].state, DevState::Present) {
                continue;
            }
            let Some((driver, _)) = self.registry.best_platform_match(idx) else {
                continue;
            };
            if !self.registry.drivers[driver].manifest.autostart {
                continue;
            }
            let manifest = self.registry.drivers[driver].manifest.clone();
            let resources = match self.platform_resources(idx) {
                Ok(resources) => resources,
                Err(code) => {
                    crate::fsread::hex_stage(b"dev: auto refused XXXXXXXX......", code, 18);
                    continue;
                }
            };
            match spawn_platform_driver_via(
                &mut self.fs,
                &mut *self.load,
                &self.auth,
                &manifest,
                &resources,
                &mut self.pool_cache,
            ) {
                Ok(spawned) => {
                    self.registry.mark_platform_running(
                        idx,
                        driver,
                        spawned.task_id,
                        spawned.proc_cap,
                        spawned.service_ep,
                    );
                    let pid = platform_id(
                        self.registry.platform_devices[idx].hid,
                        self.registry.platform_devices[idx].uid,
                    );
                    self.arm_death_watch_id(pid, spawned.task_id, spawned.proc_cap);
                    started += 1;
                }
                Err(code) => {
                    crate::fsread::hex_stage(b"dev: auto refused XXXXXXXX......", code, 18);
                }
            }
        }
        started
    }

    // -----------------------------------------------------------------
    // PLATFORM: srv-acpi's device table
    // -----------------------------------------------------------------

    /// Takes in the devices of the page behind `frame` (crate::platform
    /// says which) and starts their autostart drivers.
    fn platform_table(&mut self, tag: u64, frame: u64, brand: u64) -> Reply {
        use devabi::pltb;

        if brand != devabi::DEV_BRAND_PLATFORM {
            return self.log_refuse(tag, "door", DEV_E_REFUSED);
        }
        // A private copy: the sender still has the page.
        let mut page: Box<[u8; pltb::PLTB_BYTES]> = Box::new([0; pltb::PLTB_BYTES]);
        let (proc, window) = (self.auth.proc_cap, self.platform_window);
        if self.fs.kernel.map(proc, window, 1, map_flags::READ, frame).is_err() {
            return Reply::err(tag, DEV_E_IO);
        }
        // SAFETY: the frame, at least a page, is mapped at the window; the
        // reads are volatile because the sender may be writing.
        for (i, byte) in page.iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile((window as *const u8).add(i)) };
        }
        let _ = self.fs.kernel.unmap(proc, window, 1);
        let Some(table) = pltb::Table::parse(&page) else {
            return Reply::err(tag, DEV_E_IO);
        };
        let mut new = 0;
        for found in crate::platform::admit(&table, &mut self.taken) {
            let id = platform_id(found.hid, found.uid);
            if self.registry.platform_index(id).is_some() {
                continue; // the boot table had it
            }
            let idx = self.registry.add_platform_device(found.hid, found.uid, found.resources);
            self.registry.platform_devices[idx].cid = found.cid;
            crate::fsread::hex_stage(b"dev: platform device XXXXXXXX...", found.hid as u64, 21);
            self.log_event(DEV_EVT_ARRIVED, DEV_OK as u32, id, 0, StopReport::default());
            new += 1;
        }
        self.start_platform_autostart();
        Reply { tag, status: DEV_OK, result0: new, result1: 0, out_cap: VOID_CAP }
    }

    /// Keeps a private copy of the firmware's VFCT table (the source of
    /// video BIOS images for adapters with no ROM). Same door as the
    /// device table; the frame is srv-acpi's, read here once.
    fn vfct_table(&mut self, tag: u64, frame: u64, len: u64, brand: u64) -> Reply {
        if brand != devabi::DEV_BRAND_PLATFORM {
            return self.log_refuse(tag, "door", DEV_E_REFUSED);
        }
        let len = len as usize;
        if len < 64 || len > crate::vbios::VFCT_MAX {
            return Reply::err(tag, DEV_E_BAD_MANIFEST);
        }
        let pages = len.div_ceil(4096) as u64;
        let (proc, window) = (self.auth.proc_cap, self.platform_window);
        if self.fs.kernel.map(proc, window, pages, map_flags::READ, frame).is_err() {
            return Reply::err(tag, DEV_E_IO);
        }
        let mut table = alloc::vec![0u8; len];
        for (i, byte) in table.iter_mut().enumerate() {
            // SAFETY: the frame maps `pages` pages >= len; volatile as
            // the sender may be writing.
            *byte = unsafe { core::ptr::read_volatile((window as *const u8).add(i)) };
        }
        let _ = self.fs.kernel.unmap(proc, window, pages);
        crate::vbios::vfct_book::set(table);
        Reply { tag, status: DEV_OK, result0: len as u64, result1: 0, out_cap: VOID_CAP }
    }

    /// Platform device `idx`'s resources, claimed by now.
    fn platform_resources(&mut self, idx: usize) -> Result<Vec<PlatResource>, u64> {
        for r in &mut self.registry.platform_devices[idx].resources {
            if r.cap == 0 {
                r.cap = self.fs.kernel.resource_claim(r.kind, r.phys, r.len).map_err(|_| DEV_E_REFUSED)?;
            }
        }
        Ok(self.registry.platform_devices[idx].resources.clone())
    }

    /// Mints one client cap of a provider's service endpoint: badged
    /// with the provider's own client badge when it declared one (the
    /// platform protocols check their brand), else the claimer's.
    fn mint_provider(&mut self, tag: u64, provider: usize, brand: u64) -> Reply {
        let rec = self.registry.providers[provider];
        let badge = if rec.badge != 0 { rec.badge } else { brand };
        match self.fs.kernel.endpoint_grant(self.auth.proc_cap, rec.service_ep, badge) {
            Ok(client_cap) => {
                self.registry.providers[provider].claims += 1;
                Reply::claimed(tag, DEV_PROVIDER_BIT | provider as u64, client_cap)
            }
            Err(_) => Reply::err(tag, DEV_E_IO),
        }
    }

    // -----------------------------------------------------------------
    // PROVIDE: a non-PCI provider joins the catalog
    // -----------------------------------------------------------------

    /// Registers the caller's service endpoint as an instance of
    /// `class`. The door is `CLAIM`'s (a provider is a trusted peer of
    /// the claimers). The reply names the provider's catalog id and its
    /// index within the class (the `<stem><index>` automatic name).
    fn provide(&mut self, tag: u64, key: u64, badge: u64, ep: u64, brand: u64) -> Reply {
        if !self.claim_brands.contains(&brand) {
            return self.log_refuse(tag, "door", DEV_E_REFUSED);
        }
        let (class, version) = devabi::dev_class_key_split(key).unwrap_or((0, 0));
        let version = if version == 0 { devabi::DEV_VERSION_DEFAULT } else { version };
        let p = self.registry.add_provider(ProviderRecord {
            class,
            version,
            service_ep: ep,
            badge,
            source: ProviderSource::Virtual,
            owner: brand,
            claims: 0,
        });
        let index = self.registry.index_of(Instance::Provider(p)).unwrap_or(0) as u64;
        // The class's clients (srv-input) claim by the ledger's word: a
        // provider that arrives after their boot round must wake them.
        self.log_event(devabi::DEV_EVT_PROVIDE, DEV_OK as u32, DEV_PROVIDER_BIT | p as u64, 0, StopReport::default());
        Reply { tag, status: DEV_OK, result0: DEV_PROVIDER_BIT | p as u64, result1: index, out_cap: VOID_CAP }
    }

    /// Mints one client cap of the device's driver-service endpoint,
    /// with the claimer's brand, into Dev's own space (the reply's cap
    /// transfer grants the claimer its view — the kernel's rule, not
    /// Dev's).
    fn mint_service(&mut self, tag: u64, device: usize, brand: u64) -> Reply {
        let ep = self.registry.devices[device].driver;
        let service_ep = self.registry.drivers[ep].service_ep;
        match self
            .fs
            .kernel
            .endpoint_grant(self.auth.proc_cap, service_ep, brand)
        {
            Ok(client_cap) => {
                self.registry.note_claim(device);
                Reply::claimed(tag, service_ep, client_cap)
            }
            Err(_) => Reply::err(tag, DEV_E_IO),
        }
    }

    // -----------------------------------------------------------------
    // RELEASE: the supervisor lever
    // -----------------------------------------------------------------

    /// Retires the device's driver: the task is destroyed (the kernel
    /// revokes every capability it was granted — the minted service
    /// caps included — and refunds its fund), the device returns to
    /// `Present` with its strike history **kept** (the failure window
    /// is the decay, not the release lever). The door: the device's
    /// own claimer, or a supervisor brand the config named
    /// (`dev.release.brand.N`) — nobody else may kill a driver.
    ///
    /// The supervisor's release is idempotent on a present device; a
    /// dead device is Init's to clear. The claimer's authority ends
    /// with the release itself — a second release by the former
    /// owner hears the door, not the idempotent answer.
    /// `DEV_OP_RESET`: the door is the reset brand — its low bits name
    /// the one function the holder drives, and only that one may be
    /// named. Only a running device is reset (an idle one has no
    /// driver to ask for it), and the reply waits for the reset.
    fn reset(&mut self, tag: u64, device_id: u64, mode_word: u64, brand: u64) -> Reply {
        if devabi::dev_reset_target(brand) != Some(device_id) {
            return self.log_refuse(tag, "reset", DEV_E_REFUSED);
        }
        let Some(idx) = self.registry.device_index(device_id) else {
            return Reply::err(tag, DEV_E_BAD_DEVICE);
        };
        if self.registry.devices[idx].state != DevState::Running {
            return self.log_refuse(tag, "reset", DEV_E_REFUSED);
        }
        let Some(mode) = crate::reset::ResetMode::from_word(mode_word) else {
            return Reply::err(tag, DEV_E_UNSUPPORTED);
        };
        let info = self.registry.devices[idx].info;
        let Some(port) = self.reset_port.as_mut() else {
            return Reply::err(tag, DEV_E_UNSUPPORTED);
        };
        match port.reset(&info, mode) {
            Ok(()) => Reply::released(tag),
            Err(crate::reset::ResetError::Unsupported) => Reply::err(tag, DEV_E_UNSUPPORTED),
            Err(crate::reset::ResetError::NoReturn) => Reply::err(tag, DEV_E_IO),
        }
    }

    fn release(&mut self, tag: u64, device_id: u64, brand: u64) -> Reply {
        if device_id & nomad::boot::DEVID_PLATFORM != 0 {
            let Some(idx) = self.registry.platform_index(device_id) else {
                return Reply::err(tag, DEV_E_BAD_DEVICE);
            };
            if !self.release_brands.contains(&brand)
                && (self.registry.platform_devices[idx].claimer != brand || brand == 0)
            {
                return self.log_refuse(tag, "door", DEV_E_REFUSED);
            }
            match self.registry.platform_devices[idx].state {
                DevState::Present => return Reply::released(tag),
                DevState::Dead => return Reply::err(tag, DEV_E_REFUSED),
                DevState::Running => {}
            }
            let driver = self.registry.platform_devices[idx].driver;
            let task_id = self.registry.drivers[driver].task_id;
            let proc_cap = self.registry.drivers[driver].proc_cap;
            let service_ep = self.registry.drivers[driver].service_ep;
            if self.registry.drivers[driver].manifest.drain {
                self.drain_before_kill(service_ep, device_id);
            }
            if self.fs.kernel.task_destroy(proc_cap).is_err() {
                return Reply::err(tag, DEV_E_IO);
            }
            self.fs.kernel.cap_drop(service_ep);
            self.registry.mark_platform_released(idx);
            self.log_event(DEV_EVT_RELEASE, 0, device_id, task_id, StopReport::default());
            return Reply::released(tag);
        }
        // The door first — before any state is read, any task touched:
        // an unauthorized caller learns the door, never the device's
        // shape. A supervisor brand walks through; everyone else must
        // be the device's own claimer.
        if !self.release_brands.contains(&brand) {
            let Some(idx) = self.registry.device_index(device_id) else {
                return Reply::err(tag, DEV_E_BAD_DEVICE);
            };
            if self.registry.devices[idx].claimer != brand || brand == 0 {
                return self.log_refuse(tag, "door", DEV_E_REFUSED);
            }
        }
        let Some(idx) = self.registry.device_index(device_id) else {
            return Reply::err(tag, DEV_E_BAD_DEVICE);
        };
        match self.registry.devices[idx].state {
            DevState::Present => return Reply::released(tag),
            DevState::Dead => return Reply::err(tag, DEV_E_REFUSED),
            DevState::Running => {}
        }
        let driver = self.registry.devices[idx].driver;
        let task_id = self.registry.drivers[driver].task_id;
        let proc_cap = self.registry.drivers[driver].proc_cap;
        // C2: drain-рукопожатие до kill — драйверу, который умеет,
        // даётся слово закончить дела самому; дедлайн (и любой отказ
        // шага) закрывает сделку, kill остаётся властью.
        let service_ep = self.registry.drivers[driver].service_ep;
        if self.registry.drivers[driver].manifest.drain {
            self.drain_before_kill(service_ep, device_id);
        }
        if self.fs.kernel.task_destroy(proc_cap).is_err() {
            return Reply::err(tag, DEV_E_IO);
        }
        self.fs.kernel.cap_drop(service_ep);
        // A planned release is still a kill (there is no unbind
        // handshake): the dead task can no longer stop the device —
        // the manager runs the stop sequence itself, then moves the
        // books.
        let stop = self.quiesce_device(idx);
        self.registry.mark_released(idx);
        self.log_event(DEV_EVT_RELEASE, 0, device_id, task_id, stop);
        Reply::released(tag)
    }

    // -----------------------------------------------------------------
    // LOAD: the Init lever
    // -----------------------------------------------------------------

    /// Installs a manifest (the sidecar read **with the caller's FS
    /// authority** — the `fs_handle` names it in the caller's session)
    /// and tries it against the table: the first claimable device it
    /// out-ranks gets its driver. `rank_override` (`0` = keep) settles
    /// conflicts without re-baking the sidecar.
    fn load_manifest(
        &mut self,
        tag: u64,
        fs_cap: u64,
        handle: u64,
        rank_override: u64,
        brand: u64,
    ) -> Reply {
        let reply = self.load_first(tag, fs_cap, handle, rank_override, brand);
        if reply.status == DEV_OK {
            // The other devices it loads for.
            for idx in 0..self.registry.devices.len() {
                self.autoload(idx);
            }
            self.start_platform_autostart();
        }
        reply
    }

    fn load_first(
        &mut self,
        tag: u64,
        fs_cap: u64,
        handle: u64,
        rank_override: u64,
        brand: u64,
    ) -> Reply {
        // The door: the config channel's `dev.load.brand` names the one
        // brand that may install manifests — Init's. An absent gate is
        // the **shut** door: every caller, however legal its Dev cap,
        // hears the family "refused" (an unguarded LOAD let any client
        // feed the manager its own sidecars, whose `exec` Dev would
        // happily spawn with the device caps it holds — the boot
        // channel is signed; the runtime one was not). A machine that
        // wants runtime installs states the brand.
        if self.load_brand != Some(brand) {
            return Reply::err(tag, DEV_E_REFUSED);
        }
        let bytes = match self.fs.read_all(fs_cap, handle) {
            Ok(bytes) => bytes,
            Err(FsError::NotFound) | Err(FsError::BadHandle) => {
                return Reply::err(tag, DEV_E_BAD_HANDLE)
            }
            Err(FsError::NameTooLong) => return Reply::err(tag, DEV_E_BAD_MANIFEST),
            Err(FsError::Io) | Err(FsError::NoMemory) => return Reply::err(tag, DEV_E_IO),
        };
        let mut manifest = match Manifest::parse(&bytes) {
            Ok(m) => m,
            Err(_) => return Reply::err(tag, DEV_E_BAD_MANIFEST),
        };
        if rank_override != 0 {
            if rank_override > u32::MAX as u64 {
                return Reply::err(tag, DEV_E_BAD_MANIFEST);
            }
            manifest.rank = rank_override as u32;
        }
        let driver = self.registry.install(manifest);

        // The first claimable device this driver out-ranks (table
        // order — deterministic, the loader controls the walk's
        // ordering by the ECAM layout itself).
        for idx in 0..self.registry.devices.len() {
            if !matches!(self.registry.devices[idx].state, DevState::Present)
                || self.spawning(idx)
                || self.signer_taken(idx)
            {
                continue;
            }
            if let Some((best, _)) = self.registry.best_match(idx) {
                if best != driver {
                    continue;
                }
                let dev_cap = self.registry.devices[idx].dev_cap;
                return match spawn_driver_via(
                    &mut self.fs,
                    &mut *self.load,
                    &self.auth,
                    self.quiesce_window,
                    &self.bar_frames,
                    &self.routes,
                    &self.registry.drivers[driver].manifest,
                    dev_cap,
                    &self.registry.devices[idx].info,
                    &self.registry.devices[idx].bars,
                    &mut self.pool_cache,
        ) {
                    Ok(spawned) => {
                        self.registry.mark_running(
                            idx,
                            driver,
                            spawned.task_id,
                            spawned.proc_cap,
                            spawned.service_ep,
                        );
                        self.arm_death_watch(idx, spawned.task_id, spawned.proc_cap);
                        Reply::loaded(tag, self.registry.devices[idx].info.ecam_id())
                    }
                    Err(code) => Reply::err(tag, code),
                };
            }
        }
        // Loaded, nothing to drive — a legitimate answer (the manifest
        // may match devices that are absent or already served).
        Reply::loaded(tag, 0)
    }

    // -----------------------------------------------------------------
    // Supervision (the SYS_WATCH seam — §11.1, wired)
    // -----------------------------------------------------------------

    /// Arms the fresh driver's exit watch on Dev's service endpoint.
    /// The notification names the driver incarnation in the registry.
    ///
    /// Best-effort by design: a driver whose watch could not be armed
    /// still runs (the claim already succeeded — killing it now would
    /// trade a working device for bookkeeping); the device loses
    /// automatic restart, not service — and the refusal **lands in
    /// the ledger** ([`DEV_EVT_WATCH_FAILED`], the unwatched task
    /// named), so the silence of a watchless world is observable
    /// instead of discovered.
    fn arm_death_watch(&mut self, device: usize, task_id: u64, proc_cap: u64) {
        let device_id = self.registry.devices[device].info.ecam_id();
        self.arm_death_watch_id(device_id, task_id, proc_cap);
    }

    fn arm_death_watch_id(&mut self, device_id: u64, task_id: u64, proc_cap: u64) {
        if self.auth.service_ep != 0 {
            if self
                .fs
                .kernel
                .watch(proc_cap, self.auth.service_ep, DEV_BRAND_DEATH)
                .is_err()
            {
                self.log_event(
                    DEV_EVT_WATCH_FAILED,
                    DEV_EVT_WATCH_REFUSED,
                    device_id,
                    task_id,
                    StopReport::default(),
                );
            }
        }
    }

    /// A driver death was reported (the run loop's `SYS_WATCH` branch;
    /// the host tests call it directly). The stop sequence runs
    /// **before** the books move — the device stops bus-mastering
    /// first, the verdict second — and the verdict itself lands in
    /// the ledger ([`DEV_EVT_DEATH`], the stop report riding along,
    /// the dead task named). Returns the registry's verdict —
    /// restartable or past the budget.
    pub fn note_driver_death(&mut self, device_id: u64) -> DeathOutcome {
        self.note_driver_exit(device_id, false)
    }

    /// [`note_driver_death`] with the exit word's verdict: `declined`
    /// (a clean `DRV_EXIT_PROBE_DECLINED`) spends no budget and moves
    /// on to the device's next manifest.
    pub fn note_driver_exit(&mut self, device_id: u64, declined: bool) -> DeathOutcome {
        // The dead task's id — read before the verdict clears the
        // record (the ledger names what died).
        let mut task_id = 0;
        let mut dead_driver = None;
        let mut stop = StopReport::default();
        if let Some(idx) = self.registry.device_index(device_id) {
            let driver = self.registry.devices[idx].driver;
            if driver != crate::registry::NO_DRIVER {
                task_id = self.registry.drivers[driver].task_id;
                dead_driver = Some(driver);
            }
            stop = self.quiesce_device(idx);
        } else if let Some(idx) = self.registry.platform_index(device_id) {
            let driver = self.registry.platform_devices[idx].driver;
            if driver != crate::registry::NO_DRIVER {
                task_id = self.registry.drivers[driver].task_id;
                dead_driver = Some(driver);
            }
        }
        if let Some(driver) = dead_driver {
            let driver = &self.registry.drivers[driver];
            self.fs.kernel.cap_drop(driver.service_ep);
            self.fs.kernel.task_release(driver.proc_cap);
        }
        // The strike's clock word (no timer — the timeless budget,
        // the strikes never decay; the ledger still names everything).
        let now = self.now_ns().unwrap_or(0);
        let outcome = if declined {
            self.registry.note_decline(device_id, now)
        } else {
            self.registry.note_death_at(device_id, now)
        };
        let verdict = match outcome {
            DeathOutcome::Declined => DEV_EVT_DIED_DECLINED,
            DeathOutcome::Restartable => DEV_EVT_DIED_RESTARTABLE,
            DeathOutcome::WentDead => DEV_EVT_DIED_WENT_DEAD,
            DeathOutcome::Unknown => return outcome, // no device, no event
        };
        self.log_event(DEV_EVT_DEATH, verdict, device_id, task_id, stop);
        outcome
    }

    /// Executes the device's stop sequence — both halves, generic
    /// first: the PCI-level function stop (bus-master off, INTx
    /// disabled, through Dev's own ECAM window authority — the half
    /// that runs even for a driver without a manifest program, because
    /// on a machine without an IOMMU nothing else stops a mastering
    /// device), then the manifest's quiesce program through Dev's own
    /// BAR-frame authority (the parent caps of every window minted to
    /// the driver — [`spawn::BarWindow`]). A driver without a program
    /// and a record the executor's defences skip are reported, never
    /// fatal: the kill path never turns bookkeeping into a wild write.
    ///
    /// The kill path borrows everything it touches — the program, the
    /// spans and the windows are read in place, no clones: a death
    /// never allocates (the composition root's heap is a bump arena;
    /// the flapping machine the failure budget rides must not eat it).
    fn quiesce_device(&mut self, device: usize) -> StopReport {
        let dev = &self.registry.devices[device];
        // The generic function stop first — before the manifest's
        // program, before the books: the engine stops at the source.
        let pci = quiesce::pci_stop(
            &mut self.fs.kernel,
            self.auth.proc_cap,
            self.quiesce_window,
            self.auth.ecam(),
            &dev.info,
        );
        let driver = dev.driver;
        if driver == crate::registry::NO_DRIVER {
            return StopReport { pci, quiesce: None };
        }
        let ops = &self.registry.drivers[driver].manifest.quiesce;
        if ops.is_empty() {
            return StopReport { pci, quiesce: None };
        }
        let quiesce = quiesce::run(
            &mut self.fs.kernel,
            self.auth.proc_cap,
            self.quiesce_window,
            &self.bar_frames,
            &dev.bars,
            ops,
        );
        StopReport { pci, quiesce: Some(quiesce) }
    }

    /// A death notification arrived: the dead task's id (the kernel's
    /// `r2` word) mapped through the registry to its device, then the
    /// supervision verdict. A task id no device owns answers
    /// [`DeathOutcome::Unknown`] — an aborted spawn's spent watch or
    /// an older world's notification, never a crash of the manager.
    pub fn note_task_death(&mut self, task_id: u64) -> DeathOutcome {
        match self.registry.device_of_task(task_id) {
            Some(device_id) => self.note_driver_death(device_id),
            None => DeathOutcome::Unknown,
        }
    }

    /// The death notification's full verdict — the run loop's branch:
    /// the books (the stop sequence, the budget, the ledger's death
    /// event), then — when the budget had room — the **respawn**. The
    /// restartable death re-spawns the best driver right here, in the
    /// notification branch: no client needs to re-claim (the old
    /// minted service caps died with the driver — the kernel's
    /// revocation — and the next `CLAIM` takes the fresh service cap
    /// through the running gate; a claimer that polls the ledger
    /// knows which task it is talking to). A respawn that refuses
    /// (the image is gone, the fund is empty) leaves the device
    /// `Present` and claimable: the budget counts deaths, not spawn
    /// refusals — the ledger says which code refused.
    ///
    /// The restart loop is bounded by the budget itself: at most
    /// `max_failures` deaths ever restart, the strike that exhausts
    /// it answers [`DeathOutcome::WentDead`] and never re-spawns.
    pub fn on_death_notification(&mut self, task_id: u64) -> DeathOutcome {
        self.on_exit_notification(task_id, false)
    }

    /// [`on_death_notification`] knowing whether the exit was the
    /// driver's own `DRV_EXIT_PROBE_DECLINED`. A decline respawns too —
    /// the matchers now skip the decliner, so the pipeline starts the
    /// next manifest by rank, or refuses `DEV_E_NO_DRIVER` and the
    /// device stays unserved (the boot framebuffer keeps the screen).
    pub fn on_exit_notification(&mut self, task_id: u64, declined: bool) -> DeathOutcome {
        let device_id = self.registry.device_of_task(task_id);
        let outcome = match device_id {
            Some(device_id) => self.note_driver_exit(device_id, declined),
            None => DeathOutcome::Unknown,
        };
        if matches!(outcome, DeathOutcome::Restartable | DeathOutcome::Declined) {
            if let Some(device_id) = device_id {
                let _ = self.respawn(device_id);
            }
        }
        if let Some(idx) = device_id.and_then(|id| self.registry.device_index(id))
            && !matches!(self.registry.devices[idx].state, DevState::Running)
            && !self.spawning(idx)
        {
            let neighbours = self.registry.same_signer(idx).collect();
            self.start_waiting(neighbours);
        }
        outcome
    }

    /// A kept child's fault verdict — the run loop's `OPC_FAULT`
    /// branch. The faulted driver cannot be repaired in place (no
    /// pager round exists yet), so it is destroyed here; the death
    /// watch armed at its spawn then delivers `DEV_BRAND_DEATH` to
    /// this server's own endpoint, whose notify branch runs the full
    /// supervision verdict — the stop sequence, the budget, the
    /// ledger event, and the respawn a restartable death deserves
    /// (exactly a `ud2` exit's path, minus the kernel's abandon
    /// wedge: the keeperless child used to block forever and the
    /// watch never fired). A fault naming a task Dev does not keep
    /// (or whose proc cap is already gone — a mid-teardown child) is
    /// dropped: the run loop parks again either way, and the faulted
    /// task dies with its own destroy.
    pub fn on_kept_fault(&mut self, task_id: u64) {
        let proc_cap = self
            .registry
            .drivers
            .iter()
            .find(|d| d.task_id == task_id)
            .map(|d| d.proc_cap)
            .unwrap_or(0);
        if proc_cap != 0 {
            let _ = self.fs.kernel.task_destroy(proc_cap);
        }
    }

    /// Re-spawns the device's best driver — [`on_death_notification`]'s
    /// second half. The pipeline is the claim's own (same dialogue,
    /// same birthrights, same watch); its refusal is a ledger event
    /// ([`DEV_EVT_RESPAWN`] with the code), never a strike.
    fn respawn(&mut self, device_id: u64) -> Result<u64, u64> {
        if device_id & nomad::boot::DEVID_PLATFORM != 0 {
            let Some(idx) = self.registry.platform_index(device_id) else {
                return Err(DEV_E_BAD_DEVICE);
            };
            if !matches!(self.registry.platform_devices[idx].state, DevState::Present) {
                return Err(DEV_E_REFUSED);
            }
            let Some((driver, _rank)) = self.registry.best_platform_match(idx) else {
                return Err(DEV_E_NO_DRIVER);
            };
            let manifest = self.registry.drivers[driver].manifest.clone();
            let resources = self.platform_resources(idx)?;
            return match spawn_platform_driver_via(
                &mut self.fs,
                &mut *self.load,
                &self.auth,
                &manifest,
                &resources,
                &mut self.pool_cache,
            ) {
                Ok(spawned) => {
                    self.registry.mark_platform_running(
                        idx,
                        driver,
                        spawned.task_id,
                        spawned.proc_cap,
                        spawned.service_ep,
                    );
                    self.arm_death_watch_id(device_id, spawned.task_id, spawned.proc_cap);
                    self.log_event(
                        DEV_EVT_RESPAWN,
                        DEV_OK as u32,
                        device_id,
                        spawned.task_id,
                        StopReport::default(),
                    );
                    Ok(spawned.task_id)
                }
                Err(code) => {
                    self.log_event(
                        DEV_EVT_RESPAWN,
                        code as u32,
                        device_id,
                        0,
                        StopReport::default(),
                    );
                    Err(code)
                }
            };
        }
        let Some(idx) = self.registry.device_index(device_id) else {
            return Err(DEV_E_BAD_DEVICE);
        };
        if !matches!(self.registry.devices[idx].state, DevState::Present) {
            return Err(DEV_E_REFUSED);
        }
        let Some((driver, _rank)) = self.registry.best_match(idx) else {
            return Err(DEV_E_NO_DRIVER);
        };
        if self.spawning(idx) || self.signer_taken(idx) {
            return Err(DEV_E_REFUSED);
        }
        if let Some(id) = self.submit_spawn(idx, driver) {
            // The worker spawns; `finish` books it and writes the
            // ledger's RESPAWN line.
            self.inflight.push(InFlight { id, device: device_id, driver, waiters: Vec::new(), respawn: Some(device_id) });
            return Ok(0);
        }
        let dev_cap = self.registry.devices[idx].dev_cap;
        match spawn_driver_via(
            &mut self.fs,
            &mut *self.load,
            &self.auth,
            self.quiesce_window,
            &self.bar_frames,
            &self.routes,
            &self.registry.drivers[driver].manifest,
            dev_cap,
            &self.registry.devices[idx].info,
            &self.registry.devices[idx].bars,
            &mut self.pool_cache,
        ) {
            Ok(spawned) => {
                self.registry.mark_running(
                    idx,
                    driver,
                    spawned.task_id,
                    spawned.proc_cap,
                    spawned.service_ep,
                );
                self.arm_death_watch(idx, spawned.task_id, spawned.proc_cap);
                self.log_event(
                    DEV_EVT_RESPAWN,
                    DEV_OK as u32,
                    device_id,
                    spawned.task_id,
                    StopReport::default(),
                );
                Ok(spawned.task_id)
            }
            Err(code) => {
                self.log_event(
                    DEV_EVT_RESPAWN,
                    code as u32,
                    device_id,
                    0,
                    StopReport::default(),
                );
                Err(code)
            }
        }
    }

    // -----------------------------------------------------------------
    // EVENTS: the ledger page
    // -----------------------------------------------------------------

    /// Serves one `SUBSCRIBE`: the conveyed endpoint joins the
    /// ledger's hot lane. The claim door's own gate (a catalog client
    /// that may claim may be woken); the reply names the live count
    /// (this one included) and the caller's first `since` — the same
    /// frontier `EVENTS` answers, so the subscriber's first re-poll
    /// misses nothing.
    fn subscribe(&mut self, tag: u64, ep: u64, brand: u64) -> Reply {
        if !self.claims_at_all(brand) {
            return self.log_refuse(tag, "door", DEV_E_REFUSED);
        }
        if ep == VOID_CAP || ep == 0 {
            return self.log_refuse(tag, "sub", DEV_E_BAD_HANDLE);
        }
        if self.subscribers.len() >= DEV_SUB_MAX {
            return self.log_refuse(tag, "sub", DEV_E_LIMIT);
        }
        self.subscribers.push(ep);
        Reply::subscribed(tag, self.subscribers.len() as u64, self.events.next_seq())
    }

    /// Serves one `EVENTS` poll: the events newer than the caller's
    /// `since`, oldest first, written into the ledger page (drawn
    /// once, mapped once — the page is permanent state, rewritten per
    /// poll) and minted read-only. A caught-up caller (`count = 0`)
    /// answers no frame at all — the `next_seq` still rides `result1`,
    /// so polling is cheap by construction.
    ///
    /// The mint is a window onto the *current* ring, not a snapshot —
    /// a later poll rewrites the page under an older minted cap; a
    /// caller wanting stability copies the page out.
    fn events(&mut self, tag: u64, since: u64) -> Reply {
        // The page: drawn and mapped on the first poll, kept for the
        // server's life — one page for the whole ledger, so polling
        // cannot drain the fund (the `ENUM` table's page-per-call
        // shape would).
        let frame = match self.events_page {
            Some(frame) => frame,
            None => {
                let frame = match self.fs.kernel.pool_alloc(self.auth.pool_cap, 0) {
                    Ok(frame) => frame,
                    Err(_) => return Reply::err(tag, DEV_E_NO_MEMORY),
                };
                if self
                    .fs
                    .kernel
                    .map(self.auth.proc_cap, self.events_window, 1,
                        map_flags::READ | map_flags::WRITE, frame)
                    .is_err()
                {
                    return Reply::err(tag, DEV_E_IO);
                }
                self.events_page = Some(frame);
                frame
            }
        };
        // The page: header + the newer records, oldest first. The
        // ring holds at most DEV_EVENTS_MAX events — the page holds
        // exactly that many records, so one reply is always the whole
        // answer.
        // SAFETY: the mapping covers exactly the drawn page (one
        // page), the records are `repr(C)` without padding, and the
        // header + the ring's depth fit the page by construction
        // (pinned against it in devabi).
        let mut count = 0u64;
        unsafe {
            let body = (self.events_window
                + core::mem::size_of::<DevEventsHeader>() as u64)
                as *mut DevEventRecord;
            for (i, rec) in self.events.since(since).enumerate() {
                core::ptr::write(body.add(i), *rec);
                count += 1;
            }
            core::ptr::write(
                self.events_window as *mut DevEventsHeader,
                DevEventsHeader {
                    magic: DEV_EVENTS_MAGIC,
                    version: DEV_EVENTS_VERSION,
                    count,
                    next_seq: self.events.next_seq(),
                },
            );
        }
        if count == 0 {
            // Caught up: the next seq still rides along, no frame.
            return Reply::events(tag, 0, self.events.next_seq(), VOID_CAP);
        }
        let page_cap = match self.fs.kernel.cap_mint(
            self.auth.proc_cap,
            frame,
            rights::READ_ONLY,
            0,
            0,
        ) {
            Ok(cap) => cap,
            Err(_) => return Reply::err(tag, DEV_E_IO),
        };
        Reply::events(tag, count, self.events.next_seq(), page_cap)
    }

    /// The supervisor's clock word: `TIME_NOW` over the timer connect.
    /// `None` — no timer granted or the dialogue refused: the failure
    /// budget falls back to the timeless form (strikes never decay), a
    /// documented degradation, not a failure — the quiesce and the
    /// respawn never needed a clock to be correct.
    fn now_ns(&mut self) -> Option<u64> {
        let cap = self.auth.timer_cap?;
        let tag = self.timer_tag;
        self.timer_tag = self.timer_tag.wrapping_add(1);
        let (raw, data, _caps) = self.fs.calls.call(
            cap,
            [timerabi::TIMER_OP_TIME_NOW, tag, 0, 0],
            [VOID_CAP; 4],
        );
        if raw != 0 {
            return None; // a stolen invocation's re-check is not ours to invent
        }
        let reply = timerabi::Reply::decode(&data);
        (reply.tag == tag && reply.status == timerabi::TIMER_OK).then_some(reply.now)
    }

    /// Lands one event in the ledger — both halves of the stop, word
    /// for word. The non-kill events (a respawn) carry the void stop
    /// words ([`PCI_STOP_NA`] and zeroed program counters).
    fn log_event(
        &mut self,
        kind: u32,
        verdict: u32,
        device_id: u64,
        task_id: u64,
        stop: StopReport,
    ) {
        let (q_executed, q_skipped, q_map_failures) = match stop.quiesce {
            Some(q) => (q.executed, q.skipped, q.map_failures),
            None => (0, 0, 0),
        };
        self.events.push(DevEventRecord {
            seq: 0, // the ledger stamps it
            kind,
            verdict,
            device_id,
            task_id,
            pci_stop: if matches!(kind, DEV_EVT_DEATH | DEV_EVT_RELEASE) {
                stop.pci.status
            } else {
                PCI_STOP_NA
            },
            cmd_after: stop.pci.cmd_after,
            q_executed,
            q_skipped,
            q_map_failures,
            _reserved: 0,
        });
        // The hot lane: one word per pushed event, every subscriber
        // at once (the re-poll is the receiver's — the word carries no
        // payload by design, the ledger stays the one truth).
        self.fire_subs();
    }

    /// Rings every subscriber's endpoint once. A dead lane reaps its
    /// slot (devabi's own rule); the loop never dies of a subscriber.
    fn fire_subs(&mut self) {
        if self.subscribers.is_empty() {
            return;
        }
        let mut keep = Vec::with_capacity(self.subscribers.len());
        for &ep in &self.subscribers {
            // A seam error is the lane's word too (the reaping rule
            // does not split hairs the kernel does not).
            if matches!(self.fs.kernel.sub_notify(ep), Ok(true)) {
                keep.push(ep);
            }
        }
        self.subscribers = keep;
    }
}

/// The LINK protocol's failure code → the DEV reply's (the stable
/// vocabularies never mix: the mapping is total and explicit).
fn link_code_to_dev(code: u64) -> u64 {
    match code {
        linkabi::LINK_E_NOT_FOUND => DEV_E_NO_DRIVER,
        linkabi::LINK_E_BAD_HANDLE => DEV_E_BAD_HANDLE,
        linkabi::LINK_E_NO_AUTHORITY => DEV_E_REFUSED,
        linkabi::LINK_E_VERIFY => DEV_E_BAD_MANIFEST,
        linkabi::LINK_E_FORMAT => DEV_E_BAD_MANIFEST,
        _ => DEV_E_IO,
    }
}

// The table page fits (pinned in devabi; restated where the math
// lives).
const _: () = assert!(TABLE_WINDOW > crate::fsread::FS_WINDOW);
const _: () = {
    assert!(core::mem::size_of::<DevEnumHeader>()
        + DEV_ENUM_MAX * core::mem::size_of::<DevInfoRecord>()
        <= 4096);
};

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::manifest::Manifest;
    use crate::pci::{enumerate, EcamImage};
    use crate::registry::NO_DRIVER;
    use crate::transport::fake::{Call as KCall, FakeCalls, FakeKernel, FakeLoad};
    use alloc::vec;
    use devabi::{DEV_OK, PCI_STOP_NO_WINDOW};

    const FS: u64 = 11;
    const OWN_POOL: u64 = 0x888;
    const IRQC: u64 = 0xAAA;
    const PROC: u64 = 0x777;
    const DEV: u64 = 0x40;
    /// The service endpoint cap the tests arm the death watch with
    /// (a plausible id — the fake kernel only records the call).
    const SERVICE_EP: u64 = 0xE000;

    fn authority() -> Authority {
        Authority {
            proc_cap: PROC,
            pool_cap: OWN_POOL,
            irqc_cap: IRQC,
            fs_cap: Some(FS),
            service_ep: 0,
            ecam_cap: 0,
            ecam_base: 0,
            ecam_pages: 0,
            ecam_bus_lo: 0,
            timer_cap: None,
            self_keeper: 0,
        }
    }

    /// The house world: one virtio-blk function behind one bridge, the
    /// device cap held, one installed manifest, host memory behind the
    /// windows.
    struct World {
        table: Vec<u8>,
        window: Vec<u8>,
    }

    fn dev_server() -> (World, Dev<FakeCalls, FakeKernel>) {
        let mut img = EcamImage::new();
        img.add_function(0, 1, 0, 0x1B36, 0x0008, 0x0604_00);
        img.set_bridge(0, 1, 1, 1);
        img.add_function(1, 2, 0, 0x1AF4, 0x1001, 0x0100_02);
        let found = enumerate(&img);
        let registry =
            Registry::from_enumeration(found, |id| (id == devabi::ecam_id(1, 2, 0)).then_some(DEV), 3);

        let fs = FsClient::new(FakeCalls::new(), FakeKernel::new(), PROC, OWN_POOL);
        let mut dev = Dev::new(fs, authority());
        dev.registry = registry;
        dev.registry.install(Manifest::parse(
            b"<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\" rank=\"100\"><match bus=\"pci\" id=\"1af4:1001\"/><irq line=\"32\"/><dma pages=\"64\"/></driver>",
        )
        .unwrap());
        // The house policy names the brands the tests speak (the door
        // tests below refuse everything else); the RELEASE door stays
        // claimers-only, exactly the composition root's default.
        dev.claim_brands = vec![1, 0xC0FFEE, 0xD00D, 0xBEEF];
        // The FS window: 32 KiB — every spawn's image open rides the
        // long-path frame through a fresh window page (the bump never
        // rewinds), and the supervision tests claim, respawn and
        // re-claim in one world.
        let table = vec![0u8; 4096];
        let window = vec![0u8; 32 * 1024];
        dev.set_table_window(table.as_ptr() as u64);
        dev.fs.set_window(window.as_ptr() as u64);
        (World { table, window }, dev)
    }

    /// Scripts the exec-open + load + close dialogue for a successful
    /// spawn of `task` (proc cap `proc`) — the claim tests' task 7 and
    /// the respawn tests' successors share the shape.
    fn script_spawn_with(dev: &mut Dev<FakeCalls, FakeKernel>, task: u64, proc: u64) {
        // The exec open (in Dev's own session): handle 5.
        dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP);
        // The suspended load's handback (the in-process linker's seam;
        // the real one runs over Dev's own authority).
        dev.load = Box::new(FakeLoad::new().ok(task, 0x1000, proc, 0x11000));
        // The exec close (best-effort).
        dev.fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP);
    }

    fn script_spawn(dev: &mut Dev<FakeCalls, FakeKernel>) {
        script_spawn_with(dev, 7, 0xA001);
    }

    const VBLK: u64 = devabi::ecam_id(1, 2, 0);

    #[test]
    fn a_death_respawns_the_driver_without_a_claim() {
        let (_world, mut dev) = dev_server();
        dev.auth.service_ep = SERVICE_EP;
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        // The respawn dialogue the notification branch will consume:
        // task 8, proc 0xA002.
        script_spawn_with(&mut dev, 8, 0xA002);

        let outcome = dev.on_death_notification(7);
        assert_eq!(outcome, DeathOutcome::Restartable);

        // The device is Running again — no client ever re-claimed:
        // the notification branch itself re-ran the spawn pipeline.
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Running);
        assert_eq!(dev.registry.drivers[0].task_id, 8, "the fresh task");
        assert_eq!(dev.registry.device_of_task(8), Some(VBLK));
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k, KCall::TaskStart { proc: 0xA002, .. }
        )));
        // The fresh task is watched too (the respawn armed its own).
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k, KCall::Watch { proc: 0xA002, ep: SERVICE_EP, .. }
        )));
        // One strike — the death, not the respawn.
        assert_eq!(dev.registry.devices[idx].failures, 1);
        // The ledger: death (restartable, the dead task named), then
        // the respawn (ok, the fresh task named).
        let ring: alloc::vec::Vec<(u32, u32, u64, u64)> = dev
            .events
            .since(0)
            .map(|r| (r.kind, r.verdict, r.task_id, r.seq))
            .collect();
        assert_eq!(
            ring,
            alloc::vec![
                (DEV_EVT_DEATH, DEV_EVT_DIED_RESTARTABLE, 7, 1),
                (DEV_EVT_RESPAWN, DEV_OK as u32, 8, 2),
            ]
        );
    }

    #[test]
    fn a_respawn_failure_leaves_the_device_claimable() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        // The respawn's dialogue: the exec opens, the load refuses —
        // the image is gone from the FS (the documented NO_DRIVER shape).
        dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP);
        dev.load = Box::new(FakeLoad::new().fail(linkabi::LINK_E_NOT_FOUND));
        dev.fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP);

        assert_eq!(dev.on_death_notification(7), DeathOutcome::Restartable);
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(
            dev.registry.devices[idx].state,
            DevState::Present,
            "claimable again — the manager did not die with the refusal"
        );
        assert_eq!(
            dev.registry.devices[idx].failures,
            1,
            "a spawn refusal is not a strike — the budget counts deaths"
        );
        // The ledger names the refusal's code, task 0 = never spawned.
        let respawn = dev.events.since(0).nth(1).unwrap();
        assert_eq!(respawn.kind, DEV_EVT_RESPAWN);
        assert_eq!(respawn.verdict, DEV_E_NO_DRIVER as u32);
        assert_eq!(respawn.task_id, 0);
        // And a claim still works whenever a client wants service.
        script_spawn_with(&mut dev, 8, 0xA002);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
    }

    #[test]
    fn a_declined_probe_spends_no_budget_and_never_loops() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        // The only manifest declines: no strike, the device stays
        // Present (behind the boot framebuffer, in the GPU's case), and
        // nothing is respawned — the decliner is excluded, not retried.
        assert_eq!(dev.on_exit_notification(7, true), DeathOutcome::Declined);
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].failures, 0);
        assert_eq!(dev.registry.devices[idx].state, DevState::Present);
        assert_eq!(dev.registry.best_match(idx), None, "the decliner is skipped");
        let lifts = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::TaskStart { .. }))
            .count();
        assert_eq!(lifts, 1, "no respawn of a driver that said no");
        let death = dev.events.since(0).next().unwrap();
        assert_eq!((death.kind, death.verdict), (DEV_EVT_DEATH, DEV_EVT_DIED_DECLINED));
        // A plain death of the same driver would have been a strike.
        assert_eq!(dev.on_exit_notification(99, true), DeathOutcome::Unknown);
    }

    #[test]
    fn the_strike_that_exhausts_the_budget_never_respawns() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        // Two restartable deaths, each with its respawn scripted...
        script_spawn_with(&mut dev, 8, 0xA002);
        assert_eq!(dev.on_death_notification(7), DeathOutcome::Restartable);
        script_spawn_with(&mut dev, 9, 0xA003);
        assert_eq!(dev.on_death_notification(8), DeathOutcome::Restartable);
        // ...and the third strike: the budget (3) runs out — Dead, and
        // the notification branch never reaches for the (unscripted)
        // spawn pipeline.
        assert_eq!(dev.on_death_notification(9), DeathOutcome::WentDead);
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Dead);
        let lifts = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::TaskStart { .. }))
            .count();
        assert_eq!(lifts, 3, "the claim and two respawns, never a third");
        // The last event is the WentDead verdict — Init's cue.
        let last = dev.events.since(0).last().unwrap();
        assert_eq!(last.kind, DEV_EVT_DEATH);
        assert_eq!(last.verdict, DEV_EVT_DIED_WENT_DEAD);
        assert_eq!(last.task_id, 9);
    }

    #[test]
    fn the_timer_connect_clocks_the_strikes() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        // The timer connect armed (the tsrv grant): every death costs
        // one TIME_NOW round trip — the strike's clock word.
        dev.auth.timer_cap = Some(0x777);

        // t = 1s: the first strike.
        dev.fs.calls.reply(timerabi::TIMER_OK, 1_000_000_000, 0, VOID_CAP);
        assert_eq!(dev.note_driver_death(VBLK), DeathOutcome::Restartable);
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].failures, 1);
        assert_eq!(dev.registry.devices[idx].last_strike, 1_000_000_000);
        // The dialogue was TIME_NOW on the timer cap.
        assert!(dev.fs.calls.calls.iter().any(|(ep, data, _)| {
            *ep == 0x777 && data[0] == timerabi::TIMER_OP_TIME_NOW
        }));

        // t = 1h: the window decayed the first strike — still one.
        dev.registry.mark_running(idx, 0, 8, 0xA2, 0xB3);
        dev.fs.calls.reply(timerabi::TIMER_OK, 3_600_000_000_000, 0, VOID_CAP);
        assert_eq!(dev.note_driver_death(VBLK), DeathOutcome::Restartable);
        assert_eq!(dev.registry.devices[idx].failures, 1, "the hour healed it");

        // A dead timer mid-flight: the timeless strike — nothing
        // decays, nothing crashes (the degraded-documented budget).
        dev.registry.mark_running(idx, 0, 9, 0xA3, 0xB4);
        dev.fs.calls.raw(0x100, [0; 4], [0; 4]);
        assert_eq!(dev.note_driver_death(VBLK), DeathOutcome::Restartable);
        assert_eq!(dev.registry.devices[idx].failures, 2);
        assert_eq!(dev.registry.devices[idx].last_strike, 0, "no clock word for a refused clock");
    }

    #[test]
    fn events_serve_the_ledger_page() {
        let (_world, mut dev) = dev_server();
        dev.auth.service_ep = SERVICE_EP;
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        script_spawn_with(&mut dev, 8, 0xA002);
        assert_eq!(dev.on_death_notification(7), DeathOutcome::Restartable);

        // The ledger page: host memory behind the window.
        #[repr(align(4096))]
        struct EventsPage([u8; 4096]);
        let page = std::boxed::Box::leak(std::boxed::Box::new(EventsPage([0u8; 4096])));
        dev.set_events_window(page as *mut EventsPage as u64);
        // The draws so far: the claim's and the respawn's OPEN_BUF path
        // rides (one frame each, the long-path shape) — the ledger's
        // own page must be exactly one more, drawn once, never again.
        let draws_pre = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::PoolAlloc { .. }))
            .count();

        let reply = dev.serve(
            Request { opcode: DEV_OP_EVENTS, tag: 5, key: 0, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_OK);
        assert_eq!(reply.result0, 2, "death + respawn");
        assert_eq!(reply.result1, 3, "the caller's next since");
        assert_ne!(reply.out_cap, VOID_CAP, "the page frame rides the reply");
        unsafe {
            let bytes = &page.0;
            let head = &*(bytes.as_ptr() as *const DevEventsHeader);
            assert_eq!(head.magic, DEV_EVENTS_MAGIC);
            assert_eq!(head.version, DEV_EVENTS_VERSION);
            assert_eq!(head.count, 2);
            assert_eq!(head.next_seq, 3);
            let recs = core::slice::from_raw_parts(
                bytes.as_ptr().add(core::mem::size_of::<DevEventsHeader>())
                    as *const DevEventRecord,
                2,
            );
            assert_eq!(recs[0].seq, 1);
            assert_eq!(recs[0].kind, DEV_EVT_DEATH);
            assert_eq!(recs[0].verdict, DEV_EVT_DIED_RESTARTABLE);
            assert_eq!(recs[0].device_id, VBLK);
            assert_eq!(recs[0].task_id, 7);
            assert_eq!(
                recs[0].pci_stop,
                PCI_STOP_NO_WINDOW,
                "this world holds no ECAM window authority"
            );
            assert_eq!(recs[1].seq, 2);
            assert_eq!(recs[1].kind, DEV_EVT_RESPAWN);
            assert_eq!(recs[1].verdict, DEV_OK as u32);
            assert_eq!(recs[1].task_id, 8);
            assert_eq!(recs[1].pci_stop, PCI_STOP_NA, "no stop was attempted");
        }
        // The mint was read-only.
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k, KCall::CapMint { rights, .. } if *rights == rights::READ_ONLY
        )));

        // A caught-up poll (since = the frontier): no frame, the next
        // seq still rides along — polling is cheap by construction.
        let reply = dev.serve(
            Request { opcode: DEV_OP_EVENTS, tag: 6, key: 2, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_OK);
        assert_eq!(reply.result0, 0);
        assert_eq!(reply.result1, 3);
        assert_eq!(reply.out_cap, VOID_CAP);
        let draws_after = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::PoolAlloc { .. }))
            .count();
        // The first poll drew the ledger's page exactly once; the
        // caught-up poll drew nothing more — the ledger can never
        // drain the fund the way a page-per-call shape would.
        assert_eq!(draws_after, draws_pre + 1);
    }

    #[test]
    fn subscribe_wakes_on_every_ledger_push_and_reaps_dead_lanes() {
        let (_world, mut dev) = dev_server();
        // The door: a stranger brand is refused, exactly the claim
        // gate's own rule.
        let reply = dev.serve(
            Request { opcode: DEV_OP_SUBSCRIBE, tag: 1, key: 0, aux: 0, fs_cap: 0x777 },
            0x1234,
        );
        assert_eq!((reply.tag, reply.status), (1, DEV_E_REFUSED));
        // A void cap is not an endpoint (`validate`'s own refusal,
        // before the door).
        let reply = dev.serve(
            Request { opcode: DEV_OP_SUBSCRIBE, tag: 2, key: 0, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_E_REFUSED);
        // Two live subscribers join the hot lane; the reply names the
        // count and the first `since` (the empty ledger's frontier).
        let a = dev.serve(
            Request { opcode: DEV_OP_SUBSCRIBE, tag: 3, key: 0, aux: 0, fs_cap: 0x9001 },
            0xBEEF,
        );
        assert_eq!(a.status, DEV_OK);
        assert_eq!(a.result0, 1, "one live subscriber");
        assert_eq!(a.result1, 1, "the next event is number 1");
        let b = dev.serve(
            Request { opcode: DEV_OP_SUBSCRIBE, tag: 4, key: 0, aux: 0, fs_cap: 0x9002 },
            0xC0FFEE,
        );
        assert_eq!(b.result0, 2);
        // The budget: a full table refuses E_LIMIT (two slots of
        // DEV_SUB_MAX filled by hand for the check).
        for ep in 3..=DEV_SUB_MAX as u64 {
            let full = dev.serve(
                Request { opcode: DEV_OP_SUBSCRIBE, tag: 0, key: 0, aux: 0, fs_cap: 0x9000 + ep },
                0xBEEF,
            );
            assert_eq!(full.status, DEV_OK);
        }
        let reply = dev.serve(
            Request { opcode: DEV_OP_SUBSCRIBE, tag: 5, key: 0, aux: 0, fs_cap: 0x9000 + 9 },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_E_LIMIT);
        // The lane 0x9002 goes dead (the fake's refuse table); one
        // ledger push rings everyone, the dead lane is reaped.
        dev.fs.kernel.sub_refuse.push(0x9002);
        let sub_calls = |dev: &Dev<FakeCalls, FakeKernel>| {
            dev.fs
                .kernel
                .calls
                .iter()
                .filter(|k| matches!(k, KCall::SubNotify { .. }))
                .count()
        };
        let before = sub_calls(&dev);
        dev.log_event(DEV_EVT_ARRIVED, DEV_OK as u32, 5, 0, StopReport::default());
        assert_eq!(sub_calls(&dev), before + DEV_SUB_MAX as usize,
            "every live subscriber rang once");
        assert!(!dev.subscribers.contains(&0x9002), "the dead lane reaped");
        // The live ones stay rang on the next push too.
        dev.log_event(DEV_EVT_DEPARTED, DEV_OK as u32, 5, 0, StopReport::default());
        assert_eq!(sub_calls(&dev), before + DEV_SUB_MAX as usize + (DEV_SUB_MAX - 1) as usize);
    }

    #[test]
    fn enum_answers_the_table_page() {
        let (world, mut dev) = dev_server();
        let reply = dev.serve(
            Request { opcode: DEV_OP_ENUM, tag: 5, key: 0, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.tag, 5);
        assert_eq!(reply.status, DEV_OK);
        assert_eq!(reply.result0, 2, "the bridge and the endpoint");
        assert_ne!(reply.out_cap, VOID_CAP, "the table frame rides the reply");

        // The page: header + records, readable through the host window.
        let head = unsafe { &*(world.table.as_ptr() as *const DevEnumHeader) };
        assert_eq!(head.magic, DEV_ENUM_MAGIC);
        assert_eq!(head.version, DEV_ENUM_VERSION);
        assert_eq!(head.count, 2);
        let recs = unsafe {
            core::slice::from_raw_parts(
                world.table.as_ptr().add(core::mem::size_of::<DevEnumHeader>())
                    as *const DevInfoRecord,
                2,
            )
        };
        assert_eq!(recs[0].header_type, 1, "the bridge first (bus order)");
        assert_eq!(recs[1].device_id, VBLK);
        assert_eq!(recs[1].vendor, 0x1AF4);
        assert_eq!(recs[1].state, DEV_STATE_PRESENT);
        assert_eq!(recs[1].driver, 0, "nothing drives it yet");
        assert_eq!(recs[1].serving_class, devabi::DEV_CLASS_NONE, "the house manifest is untyped");

        // The frame was minted read-only for the reply.
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k,
            KCall::CapMint { rights, .. } if *rights == rights::READ_ONLY
        )));
    }

    #[test]
    fn enum_filters_by_the_class_triple() {
        let (world, mut dev) = dev_server();
        let reply = dev.serve(
            Request { opcode: DEV_OP_ENUM, tag: 1, key: 0x0100_02, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_OK);
        assert_eq!(reply.result0, 1, "only the block device matches");
        let head = unsafe { &*(world.table.as_ptr() as *const DevEnumHeader) };
        assert_eq!(head.count, 1);

        // A class nothing carries: the empty table answers without a
        // frame.
        let reply = dev.serve(
            Request { opcode: DEV_OP_ENUM, tag: 2, key: 0x09_9999, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_OK);
        assert_eq!(reply.result0, 0);
        assert_eq!(reply.out_cap, VOID_CAP);
    }

    /// The test worker: jobs wait in a shared queue; the test answers
    /// them by hand (the real worker is a thread).
    #[derive(Default)]
    struct Queue {
        jobs: Vec<SpawnJob>,
        done: Vec<SpawnDone>,
    }
    struct TestWorker(std::rc::Rc<core::cell::RefCell<Queue>>);
    impl SpawnWorker for TestWorker {
        fn submit(&mut self, job: SpawnJob) -> bool {
            self.0.borrow_mut().jobs.push(job);
            true
        }
        fn take(&mut self) -> Option<SpawnDone> {
            self.0.borrow_mut().done.pop()
        }
    }

    fn with_worker(dev: &mut Dev<FakeCalls, FakeKernel>) -> std::rc::Rc<core::cell::RefCell<Queue>> {
        let q = std::rc::Rc::new(core::cell::RefCell::new(Queue::default()));
        dev.set_worker(Box::new(TestWorker(q.clone())));
        q
    }

    fn claim(tag: u64) -> Request {
        Request { opcode: DEV_OP_CLAIM, tag, key: VBLK, aux: 0, fs_cap: VOID_CAP }
    }

    #[test]
    fn a_claim_defers_to_the_worker_and_a_second_claim_joins_it() {
        let (_world, mut dev) = dev_server();
        let q = with_worker(&mut dev);
        let t1 = nomad::server::ReplyToken::for_test(0x101, 1);
        let t2 = nomad::server::ReplyToken::for_test(0x102, 2);
        assert!(dev.serve_deferrable(t1, claim(9), 0xC0FFEE).is_none(), "the claim waits for the spawn");
        assert!(dev.serve_deferrable(t2, claim(10), 0xD00D).is_none(), "a second claim joins it");
        assert_eq!(q.borrow().jobs.len(), 1, "one spawn for both claimers");
        // The loop keeps serving meanwhile.
        let enum_reply = dev
            .serve_deferrable(t1, Request { opcode: DEV_OP_ENUM, tag: 11, key: 0, aux: 0, fs_cap: VOID_CAP }, 0xBEEF)
            .expect("ENUM answers at once");
        assert_eq!(enum_reply.status, DEV_OK);
        assert!(dev.take_finished().is_none(), "nothing is done yet");

        let id = q.borrow().jobs[0].id;
        q.borrow_mut().done.push(SpawnDone {
            id,
            result: Ok(crate::spawn::SpawnedDriver { task_id: 7, proc_cap: 0xA001, service_ep: 0xE001 }),
        });
        let (a, ra) = dev.take_finished().expect("the first claimer's answer");
        let (b, rb) = dev.take_finished().expect("the joiner's answer");
        assert!(dev.take_finished().is_none());
        assert_eq!((a.conn(), ra.tag, ra.status), (0x101, 9, DEV_OK));
        assert_eq!((b.conn(), rb.tag, rb.status), (0x102, 10, DEV_OK));
        assert_ne!(ra.out_cap, VOID_CAP);
        assert_ne!(rb.out_cap, VOID_CAP);
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Running);
        assert_eq!(dev.registry.devices[idx].claimer, 0xC0FFEE, "the first claimer owns it");
        assert_eq!(dev.registry.drivers[0].claims, 2);
    }

    #[test]
    fn a_claim_joins_the_respawn_of_a_crashed_driver() {
        let (_world, mut dev) = dev_server();
        let q = with_worker(&mut dev);
        let token = |n| nomad::server::ReplyToken::for_test(0x100 + n, n);
        let spawned = |id, task_id| SpawnDone {
            id,
            result: Ok(crate::spawn::SpawnedDriver { task_id, proc_cap: 0xA000 + task_id, service_ep: 0xE000 + task_id }),
        };
        assert!(dev.serve_deferrable(token(1), claim(9), 0xC0FFEE).is_none());
        let id = q.borrow().jobs[0].id;
        q.borrow_mut().done.push(spawned(id, 7));
        assert_eq!(dev.take_finished().map(|(_, r)| r.status), Some(DEV_OK));
        assert_eq!(dev.on_death_notification(7), DeathOutcome::Restartable);
        assert_eq!(q.borrow().jobs.len(), 2, "the respawn is on its way");
        assert!(dev.serve_deferrable(token(2), claim(10), 0xD00D).is_none(), "the claim waits for it");
        assert_eq!(q.borrow().jobs.len(), 2, "and starts nothing of its own");
        let id = q.borrow().jobs[1].id;
        q.borrow_mut().done.push(spawned(id, 8));
        let (t, r) = dev.take_finished().expect("the joiner's answer");
        assert_eq!((t.conn(), r.tag, r.status), (0x102, 10, DEV_OK));
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].claimer, 0xC0FFEE, "the owner outlives the driver");
    }

    #[test]
    fn a_failed_deferred_spawn_answers_every_waiter_with_its_code() {
        let (_world, mut dev) = dev_server();
        let q = with_worker(&mut dev);
        let t1 = nomad::server::ReplyToken::for_test(0x101, 1);
        assert!(dev.serve_deferrable(t1, claim(9), 0xC0FFEE).is_none());
        let id = q.borrow().jobs[0].id;
        q.borrow_mut().done.push(SpawnDone { id, result: Err(DEV_E_SPAWN) });
        let (_, r) = dev.take_finished().unwrap();
        assert_eq!((r.tag, r.status), (9, DEV_E_SPAWN));
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Present, "still claimable");
        // The next claim spawns again.
        assert!(dev.serve_deferrable(t1, claim(12), 0xC0FFEE).is_none());
        assert_eq!(q.borrow().jobs.len(), 2);
    }

    #[test]
    fn the_engine_runs_the_claims_own_pipeline() {
        let (_world, mut dev) = dev_server();
        // The worker's half: its own fakes, scripted like a claim's.
        script_spawn(&mut dev);
        let (auth, routes) = dev.engine_facts();
        let fs = core::mem::replace(&mut dev.fs, FsClient::new(FakeCalls::new(), FakeKernel::new(), PROC, OWN_POOL));
        let load = core::mem::replace(&mut dev.load, Box::new(FakeLoad::new()));
        let mut engine = SpawnEngine { fs, load, auth, routes, pool_cache: crate::spawn::PoolCache::new() };
        let idx = dev.registry.device_index(VBLK).unwrap();
        let job = SpawnJob {
            id: 3,
            manifest: dev.registry.drivers[0].manifest.clone(),
            dev_cap: dev.registry.devices[idx].dev_cap,
            info: dev.registry.devices[idx].info,
            bars: dev.registry.devices[idx].bars.clone(),
            windows: Vec::new(),
        };
        let done = engine.run(&job);
        assert_eq!(done.id, 3);
        assert_eq!(done.result.map(|s| s.task_id), Ok(7));
    }

    #[test]
    fn a_claim_spawns_the_driver_and_mints_the_service() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        let reply = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 9, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xC0FFEE, // the claimer's brand
        );
        assert_eq!(reply.status, DEV_OK, "the claim drives the device");
        assert_ne!(reply.out_cap, VOID_CAP, "the service client cap rides");
        assert_eq!(reply.result0, 0xE001, "the service endpoint id (diagnostic)");

        // The registry: running, driven, the claim counted.
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Running);
        assert_eq!(dev.registry.drivers[0].task_id, 7);
        assert_eq!(dev.registry.drivers[0].claims, 1);

        // The mint carried the claimer's brand.
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k,
            KCall::EndpointGrant { brand: 0xC0FFEE, .. }
        )));

        // A second claim: no spawn (the gate says running), just the
        // mint.
        let spawns_before = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::TaskStart { .. }))
            .count();
        let reply = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 10, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xD00D,
        );
        assert_eq!(reply.status, DEV_OK);
        assert_ne!(reply.out_cap, VOID_CAP);
        let spawns_after = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::TaskStart { .. }))
            .count();
        assert_eq!(spawns_after, spawns_before, "running means no re-spawn");
        assert_eq!(dev.registry.drivers[0].claims, 2);
    }

    #[test]
    fn the_table_page_is_drawn_once_for_every_poll() {
        let (_world, mut dev) = dev_server();
        for tag in 1..=3u64 {
            let reply = dev.serve(
                Request { opcode: DEV_OP_ENUM, tag, key: 0, aux: 0, fs_cap: VOID_CAP },
                0xBEEF,
            );
            assert_eq!(reply.status, DEV_OK);
            assert_eq!(reply.result0, 2);
        }
        // Three polls, one draw: `SYS_POOL_ALLOC` has no free, so the
        // table page is the server's permanent single page — a client
        // polling `ENUM` in a loop can no longer drain the fund (the
        // old shape drew a fresh frame every call).
        let draws = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::PoolAlloc { .. }))
            .count();
        assert_eq!(draws, 1, "one page for the whole table's life");
        // And one mapping — the page stays put, rewritten per poll.
        let maps = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::Map { .. }))
            .count();
        assert_eq!(maps, 1);
    }

    #[test]
    fn a_route_claim_resolves_the_baked_fact_at_spawn() {
        // The portable form: the manifest claims 00:03.0's INTA, the
        // machine's baked fact says GSI 19 — the spawn claims 19, and
        // the ledger of the IRQ birthright carries the resolved line.
        let mut img = EcamImage::new();
        img.add_function(0, 1, 0, 0x1B36, 0x0008, 0x0604_00);
        img.set_bridge(0, 1, 1, 1);
        img.add_function(1, 2, 0, 0x1AF4, 0x1041, 0x0200_00);
        let found = enumerate(&img);
        let registry = Registry::from_enumeration(
            found,
            |id| (id == devabi::ecam_id(1, 2, 0)).then_some(DEV),
            3,
        );
        let fs = FsClient::new(FakeCalls::new(), FakeKernel::new(), PROC, OWN_POOL);
        let mut dev = Dev::new(fs, authority());
        dev.registry = registry;
        dev.claim_brands = vec![1];
        dev.registry.install(Manifest::parse(
            b"<driver name=\"net\" exec=\"net.elf\" rank=\"100\"><match bus=\"pci\" id=\"1af4:1041\"/><irq route=\"inta\"/></driver>",
        )
        .unwrap());
        dev.routes.push(RouteFact {
            ecam: devabi::ecam_id(1, 2, 0),
            pin: 0,
            gsi: 19,
        });
        let table = vec![0u8; 4096];
        let window = vec![0u8; 32 * 1024];
        dev.set_table_window(table.as_ptr() as u64);
        dev.fs.set_window(window.as_ptr() as u64);

        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: devabi::ecam_id(1, 2, 0), aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK, "the route claim spawned on the baked GSI");
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k, KCall::IrqCreate { line: 19, .. }
        )), "the birthright carries the resolved line, never the pin");

        // The same manifest on a machine without the fact: the spawn
        // refuses with the manifest's own error — nothing torn down
        // (the refusal happens before any kernel effect).
        let (_w2, mut dev2) = dev_server();
        dev2.registry.install(Manifest::parse(
            b"<driver name=\"net\" exec=\"net.elf\" rank=\"1\"><match bus=\"pci\" id=\"1af4:1001\"/><irq route=\"inta\"/></driver>",
        )
        .unwrap());
        script_spawn(&mut dev2);
        let r = dev2.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_BAD_MANIFEST, "no baked fact, no spawn");
        assert!(!dev2.fs.kernel.calls.iter().any(|k| matches!(k, KCall::TaskStart { .. })));
    }

    #[test]
    fn the_claim_gate_answers_every_refusal() {
        let (_world, mut dev) = dev_server();
        // Unknown device.
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: 0xFFFF, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_BAD_DEVICE);
        // The bridge: enumerated, not claimable.
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: devabi::ecam_id(0, 1, 0), aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_REFUSED);
        // Unknown opcode.
        let r = dev.serve(
            Request { opcode: 99, tag: 3, key: 0, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_BAD_OPCODE);
    }

    #[test]
    fn a_claim_without_a_matching_driver_refuses() {
        let (_world, mut dev) = dev_server();
        // A device no manifest matches: the xhci behind the bridge —
        // no cap held, so it refuses on authority first.
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: devabi::ecam_id(9, 9, 9), aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_BAD_DEVICE);

        // The no-driver answer needs a claimable device with no
        // matching manifest: install a manifest that matches nothing,
        // remove... simpler: a fresh world whose only manifest
        // matches another vendor.
        let (_w2, mut dev2) = dev_server();
        dev2.registry.drivers.clear();
        dev2.registry.install(
            Manifest::parse(b"<driver name=\"other\" exec=\"o.elf\"><match bus=\"pci\" id=\"8086:1234\"/></driver>").unwrap(),
        );
        let r = dev2.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_NO_DRIVER);
    }

    struct ScriptedReset {
        calls: alloc::rc::Rc<core::cell::RefCell<alloc::vec::Vec<crate::reset::ResetMode>>>,
        answer: Result<(), crate::reset::ResetError>,
    }
    impl crate::reset::ResetPort for ScriptedReset {
        fn reset(
            &mut self,
            _info: &crate::pci::FunctionInfo,
            mode: crate::reset::ResetMode,
        ) -> Result<(), crate::reset::ResetError> {
            self.calls.borrow_mut().push(mode);
            self.answer
        }
    }

    #[test]
    fn firmware_is_staged_once_by_pin_and_a_wrong_file_refuses_the_spawn() {
        use sha2::Digest as _;
        crate::transport::firmware_book::clear();
        // The file the fake FS "streams": four zero bytes (the host
        // window the reads land in is zeroed memory).
        let window: &'static mut [u8] = alloc::vec![0u8; 5 * 4096].leak();
        let digest: [u8; 32] = sha2::Sha256::digest([0u8; 4]).into();
        let manifest = |pin: [u8; 32]| {
            let mut m = Manifest::parse(
                b"<driver name=\"gpu\" exec=\"gpu.elf\"><match bus=\"pci\" id=\"1002:731f\"/></driver>",
            )
            .unwrap();
            m.firmware.push(crate::manifest::FirmwareRef { name: "a.bin".into(), pin });
            m
        };
        let script = |fs: &mut FsClient<FakeCalls, FakeKernel>| {
            fs.set_window(window.as_ptr() as u64);
            fs.calls.reply(fs::FS_OK, 5, 4, VOID_CAP); // OPEN: handle 5, 4 bytes
            fs.calls.reply(fs::FS_OK, 4, 0, VOID_CAP); // READ: 4 bytes
            fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP); // CLOSE
        };
        let mut client = FsClient::new(FakeCalls::new(), FakeKernel::new(), PROC, OWN_POOL);
        script(&mut client);
        assert_eq!(stage_firmware(&mut client, 11, &manifest(digest)), Ok(()));
        let staged = crate::transport::firmware_book::get(&digest).expect("staged by its pin");
        assert_eq!(staged.len, 4);
        // The second spawn finds it staged: no FS dialogue at all.
        let before = client.calls.calls.len();
        assert_eq!(stage_firmware(&mut client, 11, &manifest(digest)), Ok(()));
        assert_eq!(client.calls.calls.len(), before, "a staged pin is never re-read");
        // A file that is not its pin refuses and stages nothing.
        let wrong = [0x11u8; 32];
        script(&mut client);
        assert_eq!(stage_firmware(&mut client, 11, &manifest(wrong)), Err(DEV_E_REFUSED));
        assert!(crate::transport::firmware_book::get(&wrong).is_none());
        // A missing file is skipped, not fatal.
        let absent = [0x22u8; 32];
        client.calls.reply(fs::FS_E_NOT_FOUND, 0, 0, VOID_CAP);
        assert_eq!(stage_firmware(&mut client, 11, &manifest(absent)), Ok(()));
        assert!(crate::transport::firmware_book::get(&absent).is_none());
    }

    #[test]
    fn reset_is_a_per_device_door_for_a_running_driver() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        let calls = alloc::rc::Rc::new(core::cell::RefCell::new(alloc::vec::Vec::new()));
        dev.reset_port = Some(Box::new(ScriptedReset { calls: calls.clone(), answer: Ok(()) }));
        let req = |key, aux| Request { opcode: DEV_OP_RESET, tag: 9, key, aux, fs_cap: VOID_CAP };
        // Not running yet: refused, nothing executed.
        let mine = devabi::dev_reset_brand(VBLK);
        assert_eq!(dev.serve(req(VBLK, devabi::DEV_RESET_FLR), mine).status, DEV_E_REFUSED);
        dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        // The brand names the function: another brand, or another
        // device id under mine, never reaches the port.
        assert_eq!(dev.serve(req(VBLK, devabi::DEV_RESET_FLR), 1).status, DEV_E_REFUSED);
        assert_eq!(dev.serve(req(VBLK + 1, devabi::DEV_RESET_FLR), mine).status, DEV_E_REFUSED);
        assert!(calls.borrow().is_empty());
        // The right brand, a known mode.
        assert_eq!(dev.serve(req(VBLK, devabi::DEV_RESET_BUS), mine).status, DEV_OK);
        assert_eq!(*calls.borrow(), alloc::vec![crate::reset::ResetMode::BusReset]);
        // An unknown mode is refused before the port.
        assert_eq!(dev.serve(req(VBLK, 77), mine).status, DEV_E_UNSUPPORTED);
        assert_eq!(calls.borrow().len(), 1);
        // The port's own verdicts map onto the wire.
        dev.reset_port = Some(Box::new(ScriptedReset {
            calls: calls.clone(),
            answer: Err(crate::reset::ResetError::NoReturn),
        }));
        assert_eq!(dev.serve(req(VBLK, devabi::DEV_RESET_FLR), mine).status, DEV_E_IO);
        dev.reset_port = None;
        assert_eq!(dev.serve(req(VBLK, devabi::DEV_RESET_FLR), mine).status, DEV_E_UNSUPPORTED);
    }

    #[test]
    fn release_tears_the_driver_down_and_shuts_the_door() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK, "the claimer releases its own");
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Present);
        assert_eq!(dev.registry.devices[idx].driver, NO_DRIVER);
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k,
            KCall::TaskDestroy { proc: 0xA001 }
        )));
        // The claimer's authority ended with the release: a second
        // release by the same brand hears the door (the idempotent
        // answer belongs to the supervisor, whose ownership of
        // *every* device survives any one release).
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 3, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_REFUSED, "the ownership ended, the door stands");
        // A foreign brand never owned it.
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 4, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(r.status, DEV_E_REFUSED);
        // Unknown device (the claimer's lookup — the door's shape).
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 5, key: 0xFFFF, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_BAD_DEVICE);
    }

    #[test]
    fn the_release_door_serves_the_supervisor_brands() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        // The supervisor half: a brand the config named may release any
        // device — and its release is idempotent on a present one.
        dev.release_brands.push(0x5EED);
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0x5EED,
        );
        assert_eq!(r.status, DEV_OK, "the supervisor brand walks through");
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 3, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0x5EED,
        );
        assert_eq!(r.status, DEV_OK, "idempotent on a present device");
        // A dead device is Init's to clear — even the supervisor hears
        // the refusal.
        let idx = dev.registry.device_index(VBLK).unwrap();
        dev.registry.devices[idx].state = DevState::Dead;
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 4, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0x5EED,
        );
        assert_eq!(r.status, DEV_E_REFUSED);
    }

    #[test]
    fn the_load_door_is_shut_until_the_config_pins_a_brand() {
        let (mut world, mut dev) = dev_server();
        let sidecar = b"<driver name=\"x\" exec=\"virtio_blk.elf\" rank=\"9\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>";
        world.window[..sidecar.len()].copy_from_slice(sidecar);
        dev.fs.calls.reply(fs::FS_OK, sidecar.len() as u64, 0, VOID_CAP);
        script_spawn(&mut dev);

        // No gate armed: the shut door — every caller, however legal its
        // Dev cap, hears the family "refused" before the FS is ever
        // touched (a machine whose policy has not been stated installs
        // nothing at runtime).
        let r = dev.serve(
            Request { opcode: DEV_OP_LOAD, tag: 1, key: 7, aux: 0, fs_cap: 22 },
            0x777,
        );
        assert_eq!(r.status, DEV_E_REFUSED);
        assert!(dev.fs.calls.calls.is_empty(), "the door refused, the FS never heard");

        // The pinned brand's own rule: a foreign brand still refuses.
        dev.load_brand = Some(0x9999); // the brand word the config pinned
        let r = dev.serve(
            Request { opcode: DEV_OP_LOAD, tag: 2, key: 7, aux: 0, fs_cap: 22 },
            0xBEEF,
        );
        assert_eq!(r.status, DEV_E_REFUSED);
        assert!(dev.fs.calls.calls.is_empty());

        // The pinned brand: the sidecar reads, the manifest installs,
        // the device drives.
        let r = dev.serve(
            Request { opcode: DEV_OP_LOAD, tag: 3, key: 7, aux: 0, fs_cap: 22 },
            0x9999,
        );
        assert_eq!(r.status, DEV_OK, "the pinned brand walks through");
        assert_eq!(r.result0, VBLK);
    }

    #[test]
    fn a_claim_from_a_brand_the_policy_did_not_name_is_refused() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        // A legal Dev cap whose brand the config never named: the door,
        // before the gate, before any dialogue.
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0x777,
        );
        assert_eq!(r.status, DEV_E_REFUSED);
        assert!(dev.fs.calls.calls.is_empty(), "the door refused, the FS never heard");
        assert!(!dev.fs.kernel.calls.iter().any(|k| matches!(
            k, KCall::TaskStart { .. }
        )));
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Present);

        // An empty policy — the composition root's untouched default —
        // refuses the house brands too: no stated policy, no claims.
        let (_w2, mut dev2) = dev_server();
        dev2.claim_brands.clear();
        let r = dev2.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_REFUSED);

        // The named brand walks through (the same scripted world).
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 3, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK, "the named brand claims");
        assert_eq!(dev.registry.devices[idx].claimer, 1, "the ownership landed");
    }

    #[test]
    fn a_role_claim_spawns_the_typed_driver_and_a_join_mints_only() {
        let (_world, mut dev) = dev_server();
        // A typed block driver, deliberately worse-ranked than the
        // house untyped one: the role claim climbs the typed ladder
        // alone (the untyped manifest never answers a role question).
        dev.registry.install(
            Manifest::parse(
                b"<driver name=\"blk-typed\" exec=\"virtio_blk.elf\" rank=\"9000\" class=\"block\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
            )
            .unwrap(),
        );
        let typed = dev.registry.drivers.len() - 1;
        let idx = dev.registry.device_index(VBLK).unwrap();
        // The role column advertises exactly what a role claim gets.
        assert_eq!(dev.registry.serving_class_of(idx), devabi::DEV_CLASS_BLOCK);

        script_spawn(&mut dev);
        let r = dev.serve(
            Request {
                opcode: DEV_OP_CLAIM_CLASS,
                tag: 1,
                key: devabi::DEV_CLASS_BLOCK as u64,
                aux: 0,
                fs_cap: VOID_CAP,
            },
            1,
        );
        assert_eq!(r.status, DEV_OK, "the role claim spawns the typed driver");
        assert_eq!(
            dev.registry.devices[idx].driver,
            typed,
            "the typed record, never the untyped out-ranker"
        );
        assert_eq!(dev.registry.devices[idx].claimer, 1, "the role claimer owns it");
        assert_eq!(dev.registry.devices[idx].state, DevState::Running);

        // A second role claim of the same class joins: a mint, no
        // spawn — and the release lever stays with the first claimer.
        let spawns_before = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::TaskStart { .. }))
            .count();
        let r = dev.serve(
            Request {
                opcode: DEV_OP_CLAIM_CLASS,
                tag: 2,
                key: devabi::DEV_CLASS_BLOCK as u64,
                aux: 0,
                fs_cap: VOID_CAP,
            },
            0xBEEF,
        );
        assert_eq!(r.status, DEV_OK, "the join mints the service cap");
        assert_ne!(r.out_cap, VOID_CAP);
        assert_eq!(dev.registry.devices[idx].claimer, 1, "the join does not take the lever");
        let spawns_after = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::TaskStart { .. }))
            .count();
        assert_eq!(spawns_after, spawns_before, "a join spawns nothing");

        // A role this machine does not serve: the typed refusal.
        let r = dev.serve(
            Request {
                opcode: DEV_OP_CLAIM_CLASS,
                tag: 3,
                key: devabi::DEV_CLASS_NET as u64,
                aux: 0,
                fs_cap: VOID_CAP,
            },
            1,
        );
        assert_eq!(r.status, DEV_E_CLASS, "no net device here");

        // A word that is not a class never reaches the table (the
        // word-decidable half).
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM_CLASS, tag: 4, key: 99, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_CLASS);

        // The door is the claim door's own.
        let r = dev.serve(
            Request {
                opcode: DEV_OP_CLAIM_CLASS,
                tag: 5,
                key: devabi::DEV_CLASS_BLOCK as u64,
                aux: 0,
                fs_cap: VOID_CAP,
            },
            0x777,
        );
        assert_eq!(r.status, DEV_E_REFUSED);
    }

    #[test]
    fn extension_classes_and_versions_reach_claims_and_cards() {
        let (_world, mut dev) = dev_server();
        let npu = devabi::dev_class_ext(0x10EE, 1);
        let req = |opcode, tag, key, aux, fs_cap| Request { opcode, tag, key, aux, fs_cap };
        // A v2 provider of a vendor's accelerator role: Dev never heard
        // of the class, and needs not.
        let p = dev.serve(req(devabi::DEV_OP_PROVIDE, 1, devabi::dev_class_key(npu, 2), 0, 0xC01), 1);
        assert_eq!(p.status, DEV_OK);
        // The card, by its default (hex) name, without a claim.
        let by_name = devabi::dev_selector(devabi::DEV_SEL_NAME, devabi::dev_name_hash(b"x10ee0001_0"));
        let d = dev.serve(req(devabi::DEV_OP_DESCRIBE, 2, 0, by_name, VOID_CAP), 1);
        assert_eq!(d.status, DEV_OK);
        assert_eq!(d.result0, p.result0);
        assert_eq!(d.out_cap, VOID_CAP, "a card is not a claim");
        let card = devabi::DevDescriptor::unpack(d.result1);
        assert_eq!((card.class, card.version, card.index), (npu, 2, 0));
        assert_eq!(card.source, devabi::DEV_SOURCE_VIRTUAL);
        assert_eq!(card.state as u32, DEV_STATE_RUNNING);
        // The minimum version: 2 is served, 3 is not.
        let r = dev.serve(req(DEV_OP_CLAIM_CLASS, 3, devabi::dev_class_key(npu, 2), 0, VOID_CAP), 1);
        assert_eq!(r.status, DEV_OK);
        let r = dev.serve(req(DEV_OP_CLAIM_CLASS, 4, devabi::dev_class_key(npu, 3), 0, VOID_CAP), 1);
        assert_eq!(r.status, devabi::DEV_E_VERSION);
        let r = dev.serve(req(DEV_OP_CLAIM_CLASS, 5, devabi::dev_class_key(npu, 3), by_name, VOID_CAP), 1);
        assert_eq!(r.status, devabi::DEV_E_VERSION);
        // A class nobody serves, and an unassigned core word.
        let other = devabi::dev_class_ext(0x10DE, 9) as u64;
        assert_eq!(dev.serve(req(devabi::DEV_OP_DESCRIBE, 6, other, 0, VOID_CAP), 1).status, DEV_E_CLASS);
        assert_eq!(dev.serve(req(DEV_OP_CLAIM_CLASS, 7, 0x42, 0, VOID_CAP), 1).status, DEV_E_CLASS);
        // A manifest naming a stem renames the class's instances.
        dev.registry.install(
            Manifest::parse(
                br#"<driver name="npu" exec="npu" class="10ee:0001" stem="npu"><match bus="pci" id="10ee:9038"/></driver>"#,
            )
            .unwrap(),
        );
        let npu0 = devabi::dev_selector(devabi::DEV_SEL_NAME, devabi::dev_name_hash(b"npu0"));
        assert_eq!(dev.serve(req(devabi::DEV_OP_DESCRIBE, 8, 0, npu0, VOID_CAP), 1).result0, p.result0);
    }

    #[test]
    fn the_catalog_selects_instances_by_index_name_alias_and_id() {
        let (_world, mut dev) = dev_server();
        let stream = devabi::DEV_CLASS_STREAM as u64;
        // Two software providers of the stream class (a console mux and
        // a second port, say), registered through PROVIDE.
        let a = dev.serve(
            Request { opcode: devabi::DEV_OP_PROVIDE, tag: 1, key: stream, aux: 0, fs_cap: 0xA01 },
            1,
        );
        assert_eq!(a.status, DEV_OK);
        assert_eq!(a.result1, 0, "the first stream instance");
        let b = dev.serve(
            Request { opcode: devabi::DEV_OP_PROVIDE, tag: 2, key: stream, aux: 0x7777, fs_cap: 0xB01 },
            1,
        );
        assert_eq!(b.status, DEV_OK);
        assert_eq!(b.result1, 1, "the second stream instance");
        assert_ne!(a.result0, b.result0);
        assert_ne!(b.result0 & devabi::DEV_PROVIDER_BIT, 0, "a provider id");

        macro_rules! claim {
            ($dev:expr, $key:expr, $sel:expr $(,)?) => {
                $dev.serve(Request { opcode: DEV_OP_CLAIM_CLASS, tag: 9, key: $key, aux: $sel, fs_cap: VOID_CAP }, 1)
            };
        }
        macro_rules! minted_from {
            ($dev:expr) => {
                $dev.fs.kernel.calls.iter().rev().find_map(|k| match k {
                    KCall::EndpointGrant { ep, brand, .. } => Some((*ep, *brand)),
                    _ => None,
                })
            };
        }

        // By index: instance 1 is the second provider, minted with its
        // declared client badge (not the claimer's brand).
        let r = claim!(dev, stream, devabi::dev_selector(devabi::DEV_SEL_INDEX, 1));
        assert_eq!(r.status, DEV_OK);
        assert_eq!(r.result0, b.result0);
        assert_eq!(minted_from!(dev), Some((0xB01, 0x7777)));

        // By automatic name, class-less: "stream0" is the first one,
        // minted with the claimer's brand.
        let r = claim!(dev, 0, devabi::dev_selector(devabi::DEV_SEL_NAME, devabi::dev_name_hash(b"stream0")));
        assert_eq!(r.status, DEV_OK);
        assert_eq!(minted_from!(dev), Some((0xA01, 1)));

        // By configured alias.
        dev.registry.aliases.push(crate::registry::Alias {
            hash: devabi::dev_name_hash(b"console"),
            class: devabi::DEV_CLASS_STREAM,
            index: 1,
        });
        let r = claim!(dev, 0, devabi::dev_selector(devabi::DEV_SEL_NAME, devabi::dev_name_hash(b"console")));
        assert_eq!(r.status, DEV_OK);
        assert_eq!(r.result0, b.result0, "the alias names instance 1");

        // By catalog id.
        let r = claim!(dev, 0, devabi::dev_selector(devabi::DEV_SEL_DEVICE, a.result0));
        assert_eq!(r.status, DEV_OK);
        assert_eq!(r.result0, a.result0);

        // No such instance / a name of the wrong class.
        let r = claim!(dev, stream, devabi::dev_selector(devabi::DEV_SEL_INDEX, 2));
        assert_eq!(r.status, devabi::DEV_E_NO_INSTANCE);
        let r = claim!(dev, 0, devabi::dev_selector(devabi::DEV_SEL_NAME, devabi::dev_name_hash(b"nope")));
        assert_eq!(r.status, devabi::DEV_E_NO_INSTANCE);
        let r = claim!(
            dev,
            devabi::DEV_CLASS_NET as u64,
            devabi::dev_selector(devabi::DEV_SEL_DEVICE, a.result0),
        );
        assert_eq!(r.status, DEV_E_CLASS, "a stream instance is no net");

        // ANY still answers (the old CLAIM_CLASS), and ENUM lists the
        // providers next to the functions.
        let r = claim!(dev, stream, devabi::DEV_SEL_ANY);
        assert_eq!(r.status, DEV_OK);
        let r = dev.serve(Request { opcode: DEV_OP_ENUM, tag: 10, key: 0, aux: 0, fs_cap: VOID_CAP }, 1);
        assert_eq!(r.status, DEV_OK);
        assert_eq!(
            r.result0 as usize,
            dev.registry.devices.len() + 2,
            "every function plus both providers"
        );

        // The door is CLAIM's: a stranger cannot provide.
        let r = dev.serve(
            Request { opcode: devabi::DEV_OP_PROVIDE, tag: 11, key: stream, aux: 0, fs_cap: 0xC01 },
            0x777,
        );
        assert_eq!(r.status, DEV_E_REFUSED);
    }

    #[test]
    fn a_pinned_image_refuses_a_mismatch_and_takes_the_right_one() {
        let (mut world, mut dev) = dev_server();
        dev.load_brand = Some(0xBEEF); // the installer the config pinned
        // The manifest pins the image's exact digest. (The multi-page
        // streaming proof lives in fsread's restamping test; the
        // static fake here reads one page — the pin's dialogue.)
        let image: alloc::vec::Vec<u8> = (0..500).map(|i| (i % 251) as u8).collect();
        let image = image.as_slice();
        let mut hasher = sha2::Sha256::new();
        use sha2::Digest as _;
        hasher.update(image);
        let digest: [u8; 32] = hasher.finalize().into();
        let mut pin = alloc::string::String::from("<driver name=\"p\" exec=\"virtio_blk.elf\" rank=\"1\" sha256=\"");
        for b in digest {
            use core::fmt::Write as _;
            let _ = core::write!(pin, "{b:02x}");
        }
        pin.push_str("\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>");
        let sidecar = pin.as_bytes();
        world.window[..sidecar.len()].copy_from_slice(sidecar);
        dev.fs.calls.reply(fs::FS_OK, sidecar.len() as u64, 0, VOID_CAP);

        // The wrong image bytes behind the exec path: the pin refuses
        // — no Link dialogue consumed, no task built.
        let wrong = b"NOT WHAT THE SIDECAR PINNED";
        world.window[4096..4096 + wrong.len()].copy_from_slice(wrong);
        dev.fs.calls.reply(fs::FS_OK, 0, 0x1000, VOID_CAP); // the exec open
        dev.fs.calls.reply(fs::FS_OK, wrong.len() as u64, 0, VOID_CAP); // read 1 (short)
        let r = dev.serve(
            Request { opcode: DEV_OP_LOAD, tag: 1, key: 7, aux: 0, fs_cap: 22 },
            0xBEEF,
        );
        assert_eq!(r.status, DEV_E_BAD_MANIFEST, "the image is not what the sidecar pinned");
        assert!(!dev.fs.kernel.calls.iter().any(|k| matches!(k, KCall::TaskStart { .. })));

        // The right image, in a fresh world (a refused manifest stays
        // installed — the rank ladder keeps it; the second LOAD would
        // answer "loaded, nothing to drive" against the first's
        // record). One ride frame streams the 2.5 pages, the pin
        // passes, the spawn proceeds.
        let (mut world, mut dev) = dev_server();
        dev.load_brand = Some(0xBEEF);
        world.window[..sidecar.len()].copy_from_slice(sidecar);
        // The stream's window page: the sidecar's read_all took page
        // 0, the exec path's OPEN_BUF ride took page 1 — the image
        // streams through page 2.
        world.window[2 * 4096..2 * 4096 + image.len()].copy_from_slice(image);
        dev.fs.calls.reply(fs::FS_OK, sidecar.len() as u64, 0, VOID_CAP); // the sidecar read
        dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP); // the exec open (OPEN_BUF)
        dev.fs.calls.reply(fs::FS_OK, image.len() as u64, 0, VOID_CAP); // the image (short read)
        // The suspended load's handback (the in-process linker's seam).
        dev.load = Box::new(FakeLoad::new().ok(7, 0x1000, 0xA001, 0x11000));
        dev.fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP); // the exec close
        let r = dev.serve(
            Request { opcode: DEV_OP_LOAD, tag: 2, key: 7, aux: 0, fs_cap: 22 },
            0xBEEF,
        );
        assert_eq!(r.status, DEV_OK, "the pinned image drives the device");
        assert_eq!(r.result0, VBLK);
        // The verification: one FS_READ round trip streamed the image
        // into ONE ride frame — any size costs the same single page
        // (the multi-page, three-reads-one-frame proof is fsread's own
        // restamping test).
        let image_reads = dev
            .fs
            .calls
            .calls
            .iter()
            .filter(|(_, data, _)| data[0] == fs::FS_OP_READ && data[2] == 5)
            .count();
        assert_eq!(image_reads, 1);
        let draws = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::PoolAlloc { .. }))
            .count();
        // The sidecar's page + the exec path's OPEN_BUF ride + the
        // image's streaming frame: one frame per file, never per page.
        assert_eq!(draws, 3, "one frame per file");
    }

    #[test]
    fn load_installs_by_the_callers_authority_and_drives_one_device() {
        let (mut world, mut dev) = dev_server();
        dev.load_brand = Some(0xBEEF); // the installer the config pinned
        // The manifest read rides the CALLER's cap (22): two pages.
        // (The scripted FS never fills the window — the test stamps
        // the bytes the way a real FS would.)
        let sidecar = b"<driver name=\"blk2\" exec=\"virtio_blk.elf\" rank=\"5\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>";
        world.window[..sidecar.len()].copy_from_slice(sidecar);
        dev.fs.calls.reply(fs::FS_OK, sidecar.len() as u64, 0, VOID_CAP);
        // The exec open + LINK + close.
        script_spawn(&mut dev);

        let caller_fs = 22;
        let r = dev.serve(
            Request { opcode: DEV_OP_LOAD, tag: 3, key: 7, aux: 0, fs_cap: caller_fs },
            0xBEEF,
        );
        assert_eq!(r.status, DEV_OK, "the sidecar installs and drives");
        assert_eq!(r.result0, VBLK, "the device it took");

        // The manifest read went out with the caller's cap.
        let reads: Vec<u64> = dev
            .fs
            .calls
            .calls
            .iter()
            .filter(|(_, d, _)| d[0] == fs::FS_OP_READ)
            .map(|(cap, _, _)| *cap)
            .collect();
        assert!(!reads.is_empty());
        assert!(reads.iter().all(|&c| c == caller_fs), "the caller's authority, never Dev's own");

        // The registry: the new record (rank 5) drives the device.
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Running);
        assert_eq!(dev.registry.devices[idx].driver, 1, "the second record");
    }

    #[test]
    fn load_maps_the_sidecar_refusals() {
        let (_world, mut dev) = dev_server();
        dev.load_brand = Some(1); // the installer the config pinned
        // A bad handle in the caller's session.
        dev.fs.calls.reply(fs::FS_E_BAD_HANDLE, 0, 0, VOID_CAP);
        let r = dev.serve(
            Request { opcode: DEV_OP_LOAD, tag: 1, key: 9, aux: 0, fs_cap: 22 },
            1,
        );
        assert_eq!(r.status, DEV_E_BAD_HANDLE);

        // A sidecar that does not parse.
        let (_w2, mut dev2) = dev_server();
        dev2.load_brand = Some(1);
        dev2.fs.calls.reply(fs::FS_OK, 5, 0, VOID_CAP);
        let r = dev2.serve(
            Request { opcode: DEV_OP_LOAD, tag: 2, key: 7, aux: 0, fs_cap: 22 },
            1,
        );
        assert_eq!(r.status, DEV_E_BAD_MANIFEST);

        // A load without the caller's FS cap never reads.
        let (_w3, mut dev3) = dev_server();
        dev3.load_brand = Some(1);
        let r = dev3.serve(
            Request { opcode: DEV_OP_LOAD, tag: 3, key: 7, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_E_IO);
        assert!(dev3.fs.calls.calls.is_empty());
    }

    #[test]
    fn the_supervision_landing_zone_works_through_the_dispatcher() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        // A death: restartable (budget 3).
        assert_eq!(dev.note_driver_death(VBLK), DeathOutcome::Restartable);
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Present);
        // The claim after a death re-spawns.
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
    }

    #[test]
    fn a_spawn_arms_the_death_watch_on_the_service_endpoint() {
        let (_world, mut dev) = dev_server();
        dev.auth.service_ep = SERVICE_EP;
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);

        // The watch: the driver's proc cap, Dev's own service endpoint,
        // the death brand — the kernel's §11.1 seam, armed by the
        // spawn path (task 7's proc cap is 0xA001, the scripted spawn's).
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k,
            KCall::Watch { proc: 0xA001, ep: SERVICE_EP, brand }
                if *brand == DEV_BRAND_DEATH
        )));

        // The notification's task id maps through the registry to the
        // device and its verdict; a foreign id answers Unknown (an
        // aborted spawn's spent watch, an older world) — never a crash.
        assert_eq!(dev.note_task_death(7), DeathOutcome::Restartable);
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Present);
        assert_eq!(dev.note_task_death(99), DeathOutcome::Unknown);

        // Without a service endpoint (a bare Authority) no watch is
        // armed — the claim still succeeds, and the ledger stays
        // quiet about it (a composition fact, the boot log's line,
        // not a per-driver event).
        let (_w2, mut dev2) = dev_server();
        script_spawn(&mut dev2);
        let r = dev2.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        assert!(!dev2.fs.kernel.calls.iter().any(|k| matches!(
            k,
            KCall::Watch { .. }
        )));
        assert_eq!(dev2.events.since(0).count(), 0, "no event for a static fact");
    }

    #[test]
    fn a_failed_death_watch_lands_in_the_ledger() {
        // The kernel refuses the SYS_WATCH: the claim still succeeds
        // (the best-effort rule — a working device is worth more than
        // bookkeeping), and the refusal is *said* — one ledger event,
        // the unwatched task named, the watchless silence observable.
        let (_world, mut dev) = dev_server();
        dev.auth.service_ep = SERVICE_EP;
        dev.fs.kernel.fail_watch = true;
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK, "the driver runs, watch or no watch");
        let ring: alloc::vec::Vec<&DevEventRecord> = dev.events.since(0).collect();
        assert_eq!(ring.len(), 1, "one event, one refusal");
        assert_eq!(ring[0].kind, DEV_EVT_WATCH_FAILED);
        assert_eq!(ring[0].verdict, DEV_EVT_WATCH_REFUSED);
        assert_eq!(ring[0].device_id, VBLK);
        assert_eq!(ring[0].task_id, 7, "the unwatched fresh task");
        assert_eq!(ring[0].pci_stop, PCI_STOP_NA, "not a kill path");

        // The device is Running — the failed watch cost it the
        // automatic restart, never the service.
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Running);
    }

    #[test]
    fn two_devices_sharing_a_manifest_each_keep_their_own_driver() {
        // A world with two identical endpoints behind the bridge: one
        // manifest matches both, and the rank ladder points both claims
        // at the same record — the fork rule must give each running
        // task its own.
        let mut img = EcamImage::new();
        img.add_function(0, 1, 0, 0x1B36, 0x0008, 0x0604_00);
        img.set_bridge(0, 1, 1, 1);
        img.add_function(1, 2, 0, 0x1AF4, 0x1001, 0x0100_02);
        img.add_function(1, 3, 0, 0x1AF4, 0x1001, 0x0100_02);
        let found = enumerate(&img);
        let registry = Registry::from_enumeration(
            found,
            |id| {
                (id == devabi::ecam_id(1, 2, 0) || id == devabi::ecam_id(1, 3, 0))
                    .then_some(DEV)
            },
            3,
        );
        let fs = FsClient::new(FakeCalls::new(), FakeKernel::new(), PROC, OWN_POOL);
        let mut dev = Dev::new(fs, authority());
        dev.registry = registry;
        dev.claim_brands = vec![1];
        dev.registry.install(Manifest::parse(
            b"<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\" rank=\"100\"><match bus=\"pci\" id=\"1af4:1001\"/><irq line=\"32\"/><dma pages=\"64\"/></driver>",
        )
        .unwrap());
        let table = vec![0u8; 4096];
        let window = vec![0u8; 8192];
        dev.set_table_window(table.as_ptr() as u64);
        dev.fs.set_window(window.as_ptr() as u64);
        let (dev_a, dev_b) = (devabi::ecam_id(1, 2, 0), devabi::ecam_id(1, 3, 0));

        // The first claim: task 7 (proc 0xA001) drives device A.
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: dev_a, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);

        // The second claim: task 8 (proc 0xA002) drives device B — a
        // forked record, not an overwrite of the first task's words.
        dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP);
        script_spawn_with(&mut dev, 8, 0xA002);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: dev_b, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);

        // Two records, two tasks, each device running its own.
        assert_eq!(dev.registry.drivers.len(), 2, "the fork");
        assert_eq!(dev.registry.drivers[0].task_id, 7);
        assert_eq!(dev.registry.drivers[1].task_id, 8);
        assert_eq!(dev.registry.device_of_task(7), Some(dev_a));
        assert_eq!(dev.registry.device_of_task(8), Some(dev_b));

        // Releasing A tears at task 7 only — the sibling survives with
        // its task, its record and its mapping intact (the pre-fork
        // registry would have destroyed task 8 here).
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 3, key: dev_a, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        assert!(dev.fs.kernel.calls.iter().any(|k| matches!(
            k,
            KCall::TaskDestroy { proc: 0xA001 }
        )));
        assert!(!dev.fs.kernel.calls.iter().any(|k| matches!(
            k,
            KCall::TaskDestroy { proc: 0xA002 }
        )));
        let idx = dev.registry.device_index(dev_b).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Running);
        assert_eq!(dev.registry.device_of_task(8), Some(dev_b));
        // The death watch of the survivor still maps.
        assert_eq!(dev.note_task_death(8), DeathOutcome::Restartable);
    }

    // -----------------------------------------------------------------
    // The v3 endowment: the ECAM-window pick and the BAR-frame mints
    // -----------------------------------------------------------------

    #[test]
    fn the_ecam_pick_prefers_the_frame_covering_the_granted_functions() {
        // A v3 endowment: the ECAM window (256 MiB-rooted, 256 MiB) and
        // two BAR frames — one of them rooted too (a big BAR).
        let frames = [
            (0x30, 0xF000_0000, 0x1_0000),     // a 64 KiB BAR frame
            (0x31, 0xB000_0000, 0x1000_0000),  // the ECAM window
            (0x32, 0xE000_0000, 0x1000_0000),  // a rooted 256 MiB BAR
        ];
        // The granted devices: 00:02.0 and 01:03.0 — both live inside
        // 0xB000_0000's span, none inside 0xE000_0000's.
        let devices = [
            (devabi::ecam_id(0, 2, 0), 0x40),
            (devabi::ecam_id(1, 3, 0), 0x41),
        ];
        assert_eq!(pick_ecam_window(&frames, &devices), Some(1));
    }

    #[test]
    fn the_ecam_pick_falls_back_to_the_sole_frame_and_refuses_guesses() {
        // v2: one device frame, oddly rooted — taken on faith.
        let sole = [(0x30, 0x1234_5000, 0x1000)];
        assert_eq!(pick_ecam_window(&sole, &[]), Some(0));
        // Several unrooted frames: nothing honest to take.
        let frames = [(0x30, 0xF000_1000, 0x1000), (0x31, 0xF400_0000, 0x1_0000)];
        assert_eq!(pick_ecam_window(&frames, &[]), None);
        // No frames at all.
        assert_eq!(pick_ecam_window(&[], &[]), None);
    }

    #[test]
    fn the_ecam_pick_breaks_ties_by_size_then_scan_order() {
        // Two rooted windows, no granted functions to tell them apart:
        // the larger wins.
        let frames = [(0x30, 0xB000_0000, 0x10_0000), (0x31, 0xC000_0000, 0x20_0000)];
        assert_eq!(pick_ecam_window(&frames, &[]), Some(1));
        // Same size: the earlier cap.
        let same = [(0x30, 0xB000_0000, 0x10_0000), (0x31, 0xC000_0000, 0x10_0000)];
        assert_eq!(pick_ecam_window(&same, &[]), Some(0));
    }

    #[test]
    fn a_claim_mints_the_covering_bar_frames_full_window() {
        let (_world, mut dev) = dev_server();
        // The boot decode cached the device's BARs (a 4 KiB register
        // file and an 8 KiB one)...
        let _idx = dev.registry.device_index(VBLK).unwrap();
        dev.registry.install_bars(
            VBLK,
            vec![
                BarSpan { bar: 0, base: 0xF000_1000, size: 4096 },
                BarSpan { bar: 2, base: 0xF400_0000, size: 8192 },
            ],
        );
        // ...and the kernel granted frames covering them (plus one
        // frame for a different device — never conveyed).
        dev.set_bar_frames(vec![
            BarWindow { cap: 0xB10, base: 0xF000_0000, len: 0x2000 },
            BarWindow { cap: 0xB11, base: 0xF400_0000, len: 0x2000 },
            BarWindow { cap: 0xB12, base: 0xF800_0000, len: 0x1000 },
        ]);
        script_spawn(&mut dev);
        let reply = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 3, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_OK);

        // The two covering frames were minted full-window (rights 0,
        // the whole span), the foreign one never.
        let mints: Vec<KCall> = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::CapMint { src: 0xB10 | 0xB11 | 0xB12, .. }))
            .cloned()
            .collect();
        assert_eq!(
            mints,
            vec![
                KCall::CapMint { receiver: 0xA001, src: 0xB10, rights: 0, base: 0xF000_0000, len: 0x2000, out: 0x5006 },
                KCall::CapMint { receiver: 0xA001, src: 0xB11, rights: 0, base: 0xF400_0000, len: 0x2000, out: 0x5007 },
            ],
            "full windows, span order, nothing foreign"
        );
    }

    #[test]
    fn uncovered_bar_spans_convey_nothing_and_never_fail_the_spawn() {
        let (_world, mut dev) = dev_server();
        let idx = dev.registry.device_index(VBLK).unwrap();
        let _ = idx;
        dev.registry.install_bars(
            VBLK,
            vec![
                BarSpan { bar: 0, base: 0xF000_1000, size: 4096 },  // covered
                BarSpan { bar: 2, base: 0xFA00_0000, size: 4096 },  // uncovered
            ],
        );
        dev.set_bar_frames(vec![BarWindow { cap: 0xB10, base: 0xF000_0000, len: 0x2000 }]);
        script_spawn(&mut dev);
        let reply = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 4, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_OK, "an uncovered span is the v2 shape, not a refusal");
        let covered: Vec<&KCall> = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::CapMint { src: 0xB10, .. }))
            .collect();
        assert_eq!(covered.len(), 1, "only the covered span's frame");
    }

    // -----------------------------------------------------------------
    // The quiesce program on the kill paths (death and release)
    // -----------------------------------------------------------------

    /// A page-aligned host page the quiesce executor's scratch slot
    /// sits on (the fake kernel's `map` performs no real mapping — the
    /// stores land here).
    #[repr(align(4096))]
    struct QuiescePage([u8; 4096]);

    /// The world with a quiesce-armed manifest: the device has one
    /// 4 KiB BAR, covered by one endowment frame; the program stops
    /// the engine at offsets 0x34 (byte) and 0x38 (word).
    fn quiescing_dev() -> (World, *mut QuiescePage, Dev<FakeCalls, FakeKernel>) {
        let (world, mut dev) = dev_server();
        let buf = std::boxed::Box::leak(std::boxed::Box::new(QuiescePage([0u8; 4096])));
        dev.set_quiesce_window(buf as *mut QuiescePage as u64);
        dev.registry.install(Manifest::parse(
            b"<driver name=\"virtio-blk-q\" exec=\"virtio_blk.elf\" rank=\"50\"><match bus=\"pci\" id=\"1af4:1001\"/><quiesce bar=\"0\" offset=\"34\" size=\"1\" value=\"00\"/><quiesce bar=\"0\" offset=\"38\" size=\"4\" value=\"deadbeef\"/></driver>",
        )
        .unwrap());
        dev.registry
            .install_bars(VBLK, vec![BarSpan { bar: 0, base: 0xF000_1000, size: 4096 }]);
        dev.set_bar_frames(vec![BarWindow { cap: 0xB10, base: 0xF000_1000, len: 4096 }]);
        script_spawn(&mut dev);
        let reply = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_OK, "the quiesce-armed driver claims");
        // The world rides along — the server's table and FS windows
        // point into it; dropping it early would dangle them.
        (world, buf, dev)
    }

    #[test]
    fn a_death_runs_the_quiesce_program_before_the_verdict() {
        let (_world, buf, mut dev) = quiescing_dev();
        assert_eq!(dev.note_driver_death(VBLK), DeathOutcome::Restartable);
        // The stop sequence landed in the device's page.
        unsafe {
            assert_eq!((*buf).0[0x34], 0x00);
            assert_eq!((&(*buf).0)[0x38..0x3C], [0xEF, 0xBE, 0xAD, 0xDE]);
        }
        let _ = buf;
        // …through Dev's own authority over the covering frame, and
        // each page visit was unmapped after the store (the scratch
        // slot's VA — the port's unmap key).
        let slot = buf as *mut QuiescePage as u64;
        let visits = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|k| match k {
                KCall::MapPage { frame: 0xB10, .. } => true,
                KCall::Unmap { virt, pages: 1, .. } => *virt == slot,
                _ => false,
            })
            .count();
        assert_eq!(visits, 4, "two map/store/unmap rounds");
        // The verdict ran afterwards: the device is restartable.
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Present);
        assert_eq!(dev.registry.devices[idx].failures, 1);
    }

    #[test]
    fn a_planned_release_also_stops_the_device() {
        let (_world, buf, mut dev) = quiescing_dev();
        let reply = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(reply.status, DEV_OK);
        unsafe {
            assert_eq!((&(*buf).0)[0x38..0x3C], [0xEF, 0xBE, 0xAD, 0xDE]);
        }
        // The task was destroyed *before* the stop sequence ran (the
        // dead driver can no longer race the manager's stores).
        let destroy_at = dev
            .fs
            .kernel
            .calls
            .iter()
            .position(|k| matches!(k, KCall::TaskDestroy { .. }))
            .expect("the release destroyed the task");
        let quiesce_at = dev
            .fs
            .kernel
            .calls
            .iter()
            .position(|k| matches!(k, KCall::MapPage { frame: 0xB10, .. }))
            .expect("the quiesce program mapped the frame");
        assert!(destroy_at < quiesce_at);
        // The strike history survived the release — but none happened
        // here (the ledger said nothing about a death because none
        // occurred).
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].failures, 0);
    }

    #[test]
    fn a_driver_without_a_program_dies_without_a_map() {
        let (_world, mut dev) = dev_server();
        script_spawn(&mut dev);
        dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        // The death of a driver without a program causes no mapping
        // work at all (the claim's own FS dialogue is done by now —
        // only the kill path's effects count).
        let before = dev.fs.kernel.calls.len();
        assert_eq!(dev.note_driver_death(VBLK), DeathOutcome::Restartable);
        assert!(!dev.fs.kernel.calls[before..]
            .iter()
            .any(|k| matches!(k, KCall::Map { .. } | KCall::MapPage { .. } | KCall::Unmap { .. })));
    }

    #[test]
    fn the_generic_stop_precedes_the_manifest_program_on_the_kill_path() {
        // The quiesce-armed world with the ECAM window authority armed:
        // the kill path runs both halves, in order — the command
        // register first (the engine stops at the source), the
        // manifest's MMIO program second.
        let (_world, buf, mut dev) = quiescing_dev();
        dev.auth.ecam_cap = 0xB01;
        dev.auth.ecam_base = 0xB000_0000;
        dev.auth.ecam_pages = 0x1_0000;
        // A live function's command register: IO + MEM + bus-master.
        unsafe { (&mut (*buf).0)[4..6].copy_from_slice(&0x0007u16.to_le_bytes()); }
        assert_eq!(dev.note_driver_death(VBLK), DeathOutcome::Restartable);

        // The generic stop landed: master off, INTx masked.
        unsafe {
            assert_eq!((&(*buf).0)[4..6], 0x0403u16.to_le_bytes());
        }
        // ...and the manifest's program still ran after it.
        unsafe {
            assert_eq!((*buf).0[0x34], 0x00);
            assert_eq!((&(*buf).0)[0x38..0x3C], [0xEF, 0xBE, 0xAD, 0xDE]);
        }
        // The order: the config-page map (the ECAM window frame) comes
        // before the first BAR-frame map — the engine stops first.
        let config_at = dev
            .fs
            .kernel
            .calls
            .iter()
            .position(|k| matches!(k, KCall::MapPage { frame: 0xB01, .. }))
            .expect("the generic stop mapped the config page");
        let program_at = dev
            .fs
            .kernel
            .calls
            .iter()
            .position(|k| matches!(k, KCall::MapPage { frame: 0xB10, .. }))
            .expect("the manifest program mapped the BAR page");
        assert!(config_at < program_at, "the engine stops at the source");
    }

    #[test]
    fn a_driver_with_a_line_starts_with_the_pin_open() {
        // The last driver's stop left INTx disabled. A refused start puts
        // it back.
        for (line, starts, command) in [("<irq line=\"32\"/>", true, 0x0003u16), ("<irq line=\"32\"/>", false, 0x0403), ("", true, 0x0403)] {
            let (_world, mut dev) = dev_server();
            let buf = std::boxed::Box::leak(std::boxed::Box::new(QuiescePage([0u8; 4096])));
            buf.0[4..6].copy_from_slice(&0x0403u16.to_le_bytes());
            dev.set_quiesce_window(buf as *mut QuiescePage as u64);
            dev.auth.ecam_cap = 0xB01;
            dev.auth.ecam_base = 0xB000_0000;
            dev.auth.ecam_pages = 0x1_0000;
            dev.registry.install(Manifest::parse(std::format!(
                "<driver name=\"virtio-blk-q\" exec=\"virtio_blk.elf\" rank=\"50\"><match bus=\"pci\" id=\"1af4:1001\"/>{line}</driver>",
            ).as_bytes()).unwrap());
            if starts {
                script_spawn(&mut dev);
            } else {
                dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP);
                dev.fs.calls.raw(0, [0x4445_5350, linkabi::LINK_E_FORMAT, 0, 0], [VOID_CAP; 4]);
                dev.fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP);
            }
            let claim = Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP };
            assert_eq!(dev.serve(claim, 0xBEEF).status == DEV_OK, starts);
            assert_eq!(unsafe { core::ptr::read_volatile(&buf.0[4..6] as *const [u8] as *const [u8; 2]) }, command.to_le_bytes());
        }
    }

    #[test]
    fn the_kill_without_a_window_authority_stops_by_the_program_alone() {
        // Without the ECAM window authority the kill path still stops
        // by the manifest program alone — the command register never
        // felt it (the report's NO_WINDOW half; the ledger lands next).
        let (_world, buf, mut dev) = quiescing_dev();
        unsafe { (&mut (*buf).0)[4..6].copy_from_slice(&0x0007u16.to_le_bytes()); }
        assert_eq!(dev.note_driver_death(VBLK), DeathOutcome::Restartable);
        unsafe {
            assert_eq!((&(*buf).0)[4..6], 0x0007u16.to_le_bytes(), "no window, no write");
            assert_eq!((*buf).0[0x34], 0x00, "the manifest program still ran");
        }
    }

    #[test]
    fn a_release_lands_in_the_ledger_with_its_stop_report() {
        // A planned release is a kill for the books: the task destroyed,
        // both stop halves run, the event carries the whole report —
        // the verdict that used to vanish with the reply words.
        let (_world, _buf, mut dev) = quiescing_dev();
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 4, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            0xBEEF,
        );
        assert_eq!(r.status, DEV_OK);
        let ring: alloc::vec::Vec<&DevEventRecord> = dev.events.since(0).collect();
        assert_eq!(ring.len(), 1, "one event, one kill");
        assert_eq!(ring[0].kind, DEV_EVT_RELEASE);
        assert_eq!(ring[0].verdict, DEV_OK as u32);
        assert_eq!(ring[0].device_id, VBLK);
        assert_eq!(ring[0].task_id, 7, "the task the release destroyed");
        assert_eq!(ring[0].pci_stop, PCI_STOP_NO_WINDOW, "this world holds no window authority");
        assert_eq!(ring[0].q_executed, 2, "the manifest program's stores");
        assert_eq!(ring[0].q_skipped, 0);
        assert_eq!(ring[0].q_map_failures, 0);
        // The strike history survived the release — but none happened
        // here (the ledger said nothing about a death because none
        // occurred).
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].failures, 0);
    }

    /// Кеш вырезов пула (план C1): отказ спавна после вырезов не
    /// стоит следующему спавну двух новых пулов — нетронутая пара
    /// возвращается в кеш и обслуживает его.
    #[test]
    fn a_refused_spawn_returns_its_cuts_to_the_next_one() {
        let (_world, mut dev) = dev_server();
        let pool_creates = |dev: &Dev<FakeCalls, FakeKernel>| {
            dev.fs
                .kernel
                .calls
                .iter()
                .filter(|c| matches!(c, crate::transport::fake::Call::PoolCreate { .. }))
                .count()
        };

        // Первая попытка: exec-open проходит, LINK-диалог отказывает —
        // отказ ПОСЛЕ обоих вырезов, до какого-либо расхода кошелька.
        dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP);
        dev.fs.calls.raw(
            0,
            [0x4445_5350, linkabi::LINK_E_FORMAT, 0, 0],
            [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        dev.fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_ne!(r.status, DEV_OK, "спавн отказал");
        assert_eq!(pool_creates(&dev), 2, "кошелёк и фонд вырезаны");
        // Устройство снова Present — рестарт политика не трогала.
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert!(matches!(dev.registry.devices[idx].state, DevState::Present));

        // Вторая попытка: те же два капа — новых вырезов нет.
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK, "второй спавн прошёл на кешевых вырезах");
        assert_eq!(
            pool_creates(&dev),
            2,
            "нетронутая пара вернулась в кеш — SYS_POOL_CREATE не было"
        );
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert!(matches!(dev.registry.devices[idx].state, DevState::Running));
    }

    /// Частично истраченный кошелёк кеш не берёт: pool_query честен.
    #[test]
    fn a_partially_spent_purse_is_not_cached() {
        let (_world, mut dev) = dev_server();
        dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP);
        dev.fs.calls.raw(
            0,
            [0x4445_5350, linkabi::LINK_E_FORMAT, 0, 0],
            [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        dev.fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_ne!(r.status, DEV_OK);

        // Кошелёк (пул 0x6001 — первый вырез) «частично истрачен»:
        // кеш его не возьмёт, следующий спавн режет новый.
        let purse = dev
            .fs
            .kernel
            .calls
            .iter()
            .find_map(|c| match c {
                crate::transport::fake::Call::PoolCreate { out, .. } => Some(*out),
                _ => None,
            })
            .expect("кошелёк вырезан");
        dev.fs.kernel.pool_remaining.insert(purse, 1);

        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        let creates = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|c| matches!(c, crate::transport::fake::Call::PoolCreate { .. }))
            .count();
        assert_eq!(creates, 3, "истраченный кошелёк не кешируется — новый вырез");
    }

    /// Drain-рукопожатие RELEASE (C2): выключено по умолчанию (kill без
    /// слов); с дедлайном — SLEEP+DRAIN+приём; done драйвера не закрывает
    /// сделку раньше истечения (таймер не должен запарковаться).
    #[test]
    fn the_drain_handshake_bounded_by_the_deadline() {
        let (_world, mut dev) = dev_server();
        dev.auth.service_ep = SERVICE_EP;
        dev.auth.timer_cap = Some(0x777);
        script_spawn(&mut dev);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);

        // 1) Выключено: RELEASE — kill сразу, ни таймерных, ни дрейновых слов.
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        assert!(
            !dev.fs.kernel.calls.iter().any(|c| matches!(
                c,
                crate::transport::fake::Call::Send { .. } | crate::transport::fake::Call::Wait { .. }
            )),
            "без дедлайна — kill без рукопожатия"
        );

        // 2) Включено: снова claim (respawn-мир), затем release с
        //    рукопожатием. Часы: TIME_NOW → 1 с; дедлайн 250 мс.
        script_spawn_with(&mut dev, 9, 0xA009);
        let r = dev.serve(
            Request { opcode: DEV_OP_CLAIM, tag: 3, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        dev.set_drain_deadline(250);
        // Драйвер объявил `<drain/>` — только такому положено рукопожатие.
        let idx = dev.registry.device_index(VBLK).unwrap();
        let d = dev.registry.devices[idx].driver;
        dev.registry.drivers[d].manifest.drain = true;
        // Диалог RELEASE: TIME_NOW (дедлайн) → SLEEP (принят) → DRAIN.
        dev.fs.calls.reply(timerabi::TIMER_OK, 1_000_000_000, 0, VOID_CAP); // TIME_NOW → 1 s
        dev.fs.calls.reply(timerabi::TIMER_OK, 0, 0, VOID_CAP); // SLEEP accepted
        // Done драйвера раньше дедлайна — и всё же ждём истечения.
        let (drain_ep, _sleep_tag) = (0xE001, 0u64);
        dev.fs
            .kernel
            .inbox
            .push_back((0xBEEF, [devabi::DEV_DRAIN_DONE, 0, 0, 0], [VOID_CAP; 4]));
        // Слово истечения: [0, sleep_tag, fired, 0] — data[0] = tag.
        // Счётчик тегов: TIME_NOW взял tag 0, SLEEP — tag 1 → tag 1.
        dev.fs.kernel.inbox.push_back((0, [1, 1_250_000_000, 0, 0], [VOID_CAP; 4]));
        let r = dev.serve(
            Request { opcode: DEV_OP_RELEASE, tag: 4, key: VBLK, aux: 0, fs_cap: VOID_CAP },
            1,
        );
        assert_eq!(r.status, DEV_OK, "kill после рукопожатия");
        // Слова были: SEND драйверу и два приёма на drain-эндпоинте.
        assert!(dev.fs.kernel.calls.iter().any(|c| matches!(
            c,
            crate::transport::fake::Call::Send { data, .. } if data[0] == devabi::DEV_DRAIN_OP
        )));
        let waits = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter(|c| matches!(c, crate::transport::fake::Call::Wait { .. }))
            .count();
        assert_eq!(waits, 2, "done принят, затем — слово истечения");
        let _ = drain_ep;
    }

    /// `<drain/>` (7.8): with the deadline on, a driver that did not
    /// declare the handshake is killed at once — no timer, no word.
    #[test]
    fn an_undeclared_driver_is_released_without_the_handshake() {
        let (_world, mut dev) = dev_server();
        dev.auth.service_ep = SERVICE_EP;
        dev.auth.timer_cap = Some(0x777);
        dev.set_drain_deadline(250);
        script_spawn(&mut dev);
        let r = dev.serve(Request { opcode: DEV_OP_CLAIM, tag: 1, key: VBLK, aux: 0, fs_cap: VOID_CAP }, 1);
        assert_eq!(r.status, DEV_OK);
        let calls_before = dev.fs.calls.calls.len();
        let r = dev.serve(Request { opcode: DEV_OP_RELEASE, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP }, 1);
        assert_eq!(r.status, DEV_OK);
        assert!(!dev.fs.kernel.calls.iter().any(|c| matches!(
            c,
            crate::transport::fake::Call::Send { .. } | crate::transport::fake::Call::Wait { .. }
        )));
        assert_eq!(dev.fs.calls.calls.len(), calls_before, "no TIME_NOW, no SLEEP");
    }

    #[test]
    fn start_autostart_spawns_untyped_rng_without_claim() {
        let mut img = EcamImage::new();
        img.add_function(0, 6, 0, 0x1AF4, 0x1044, 0x00FF_00);
        let found = enumerate(&img);
        let rng_id = devabi::ecam_id(0, 6, 0);
        let registry = Registry::from_enumeration(found, |id| (id == rng_id).then_some(DEV), 3);

        let fs = FsClient::new(FakeCalls::new(), FakeKernel::new(), PROC, OWN_POOL);
        let mut dev = Dev::new(fs, authority());
        dev.registry = registry;
        dev.registry.install(
            Manifest::parse(
                b"<driver name=\"rng\" exec=\"rng.elf\" rank=\"100\"><match bus=\"pci\" id=\"1af4:1044\"/><autostart/></driver>",
            )
            .unwrap(),
        );
        let table = vec![0u8; 4096];
        let window = vec![0u8; 32 * 1024];
        dev.set_table_window(table.as_ptr() as u64);
        dev.fs.set_window(window.as_ptr() as u64);
        dev.auth.service_ep = SERVICE_EP;
        script_spawn(&mut dev);

        assert_eq!(dev.start_autostart(), 1);
        let idx = dev.registry.device_index(rng_id).unwrap();
        assert!(matches!(dev.registry.devices[idx].state, DevState::Running));
        assert_eq!(dev.registry.devices[idx].claimer, 0);
    }

    #[test]
    fn a_video_card_goes_to_the_display_server_alone() {
        a_card_goes_to_its_server_alone("display", devabi::DEV_CLASS_DISPLAY, devabi::DEV_BRAND_DISPLAY, devabi::DEV_BRAND_AUDIO);
    }

    #[test]
    fn a_sound_card_goes_to_the_audio_server_alone() {
        a_card_goes_to_its_server_alone("audio", devabi::DEV_CLASS_AUDIO, devabi::DEV_BRAND_AUDIO, devabi::DEV_BRAND_DISPLAY);
    }

    /// A video or a sound driver serves one client and cannot check who
    /// it is: Dev hands its door to the server's brand and to nobody
    /// else, however the driver is named and whether or not it already
    /// runs. `other` is the brand of the other such server.
    fn a_card_goes_to_its_server_alone(name: &str, class: u32, server: u64, other: u64) {
        let (_world, mut dev) = dev_server();
        dev.registry.install(
            Manifest::parse(
                std::format!("<driver class=\"{name}\" name=\"card\" exec=\"card.elf\" rank=\"1\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>")
                    .as_bytes(),
            )
            .unwrap(),
        );
        let own = class as u64;
        let by_index = devabi::dev_selector(devabi::DEV_SEL_INDEX, 0);
        let by_device = devabi::dev_selector(devabi::DEV_SEL_DEVICE, VBLK);
        // By class, by index, by device with and without the class, by slot.
        let ways = [
            (DEV_OP_CLAIM_CLASS, own, 0),
            (DEV_OP_CLAIM_CLASS, own, by_index),
            (DEV_OP_CLAIM_CLASS, own, by_device),
            (DEV_OP_CLAIM_CLASS, 0, by_device),
            (DEV_OP_CLAIM, VBLK, 0),
        ];
        let strangers_get_nothing = |dev: &mut Dev<FakeCalls, FakeKernel>| {
            for ((opcode, key, aux), brand) in ways.into_iter().flat_map(|w| [(w, 1), (w, other)]) {
                let r = dev.serve(Request { opcode, tag: 1, key, aux, fs_cap: VOID_CAP }, brand);
                assert_eq!((r.status, r.out_cap), (DEV_E_REFUSED, VOID_CAP), "op {opcode} key {key:#x} aux {aux:#x} brand {brand:#x}");
            }
        };
        strangers_get_nothing(&mut dev);
        let idx = dev.registry.device_index(VBLK).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Present, "nothing was started for them");

        script_spawn(&mut dev);
        let r = dev.serve(Request { opcode: DEV_OP_CLAIM_CLASS, tag: 2, key: own, aux: by_index, fs_cap: VOID_CAP }, server);
        assert_eq!(r.status, DEV_OK);
        assert_ne!(r.out_cap, VOID_CAP);
        strangers_get_nothing(&mut dev);

        // The brand opens nothing else.
        let net = devabi::DEV_CLASS_NET as u64;
        let r = dev.serve(Request { opcode: DEV_OP_CLAIM_CLASS, tag: 3, key: net, aux: 0, fs_cap: VOID_CAP }, server);
        assert_eq!(r.status, DEV_E_REFUSED);
        let describe = |key, aux| Request { opcode: devabi::DEV_OP_DESCRIBE, tag: 4, key, aux, fs_cap: VOID_CAP };
        assert_ne!(dev.serve(describe(net, 0), server).status, DEV_OK);

        // It learns its card's id, is woken by the ledger, and stops the
        // driver of a card that fell silent.
        let card = dev.serve(describe(own, by_index), server);
        assert_eq!((card.status, card.result0), (DEV_OK, VBLK));
        let r = dev.serve(Request { opcode: DEV_OP_SUBSCRIBE, tag: 5, key: 0, aux: 0, fs_cap: 0x9001 }, server);
        assert_eq!(r.status, DEV_OK);
        let release = Request { opcode: DEV_OP_RELEASE, tag: 6, key: VBLK, aux: 0, fs_cap: VOID_CAP };
        assert_eq!(dev.serve(release, 1).status, DEV_E_REFUSED);
        assert_eq!(dev.serve(release, server).status, DEV_OK);
        assert_eq!(dev.registry.devices[idx].state, DevState::Present);
    }

    #[test]
    fn claim_class_spawns_platform_driver_and_returns_client_endpoint() {
        let (_world, mut dev) = dev_server();
        dev.auth.service_ep = SERVICE_EP;
        let rtc_hid = nomad::boot::plat::RTC_CMOS;
        let pid = platform_id(rtc_hid, 0);
        dev.registry.add_platform_device(
            rtc_hid,
            0,
            alloc::vec![PlatResource {
                kind: nomad::boot::RES_IOPORT,
                phys: 0x70,
                len: 2,
                aux: 0x32,
                cap: 0x9001,
            }],
        );
        dev.registry.install(
            Manifest::parse(
                b"<driver name=\"rtc\" exec=\"rtc.elf\" class=\"rtc\"><match bus=\"platform\" hid=\"PNP0B00\"/></driver>",
            )
            .unwrap(),
        );
        script_spawn_with(&mut dev, 15, 0xA015);
        let r = dev.serve(
            Request {
                opcode: DEV_OP_CLAIM_CLASS,
                tag: 9,
                key: devabi::DEV_CLASS_RTC as u64,
                aux: devabi::DEV_SEL_ANY as u64,
                fs_cap: VOID_CAP,
            },
            1,
        );
        assert_eq!(r.status, DEV_OK);
        assert_ne!(r.out_cap, VOID_CAP);
        let idx = dev.registry.platform_index(pid).unwrap();
        assert!(matches!(dev.registry.platform_devices[idx].state, DevState::Running));
        assert_eq!(dev.registry.platform_devices[idx].claimer, 1);
    }

    #[test]
    fn the_acpi_table_brings_devices_and_claims_wait_for_a_driver() {
        let (_world, mut dev) = dev_server();
        dev.auth.service_ep = SERVICE_EP;
        let uart = nomad::boot::eisa_id(b"PNP0501").unwrap();
        let page = crate::platform::tests::page(&[
            (uart, 1, nomad::boot::RES_IOPORT, 0x2F8, 8),
            (uart, 1, nomad::boot::RES_IRQ, 3, 1),
            (0x77, 0, nomad::boot::RES_IOPORT, 0x60, 1),
        ]);
        dev.platform_window = page.as_ptr() as u64;
        dev.registry.install(
            Manifest::parse(
                b"<driver name=\"uart\" exec=\"uart.elf\" class=\"stream\"><match bus=\"platform\" hid=\"PNP0501\"/></driver>",
            )
            .unwrap(),
        );
        let table = |tag| Request { opcode: DEV_OP_PLATFORM, tag, key: 0, aux: 0, fs_cap: 0x99 };
        // Only srv-acpi may say what the machine has.
        assert_eq!(dev.serve(table(1), 1).status, DEV_E_REFUSED);
        let r = dev.serve(table(2), devabi::DEV_BRAND_PLATFORM);
        assert_eq!((r.status, r.result0), (DEV_OK, 1));
        assert!(dev.fs.kernel.claims.is_empty());
        // The same table again brings nothing.
        assert_eq!(dev.serve(table(3), devabi::DEV_BRAND_PLATFORM).result0, 0);
        assert_eq!(dev.registry.platform_devices.len(), 1);

        script_spawn_with(&mut dev, 16, 0xA016);
        let claim = Request {
            opcode: DEV_OP_CLAIM_CLASS,
            tag: 4,
            key: devabi::DEV_CLASS_STREAM as u64,
            aux: devabi::DEV_SEL_ANY as u64,
            fs_cap: VOID_CAP,
        };
        assert_eq!(dev.serve(claim, 1).status, DEV_OK);
        assert_eq!(
            dev.fs.kernel.claims,
            [(nomad::boot::RES_IOPORT, 0x2F8, 8), (nomad::boot::RES_IRQ, 3, 1)]
        );
    }

    /// C3: слияние re-walk'а с таблицей — прибытие встаёт Present без
    /// капы устройства (never claimable — грант-карта лоадера это
    /// бутовый факт), убытие уходит из таблицы, стабильные записи
    /// не тронуты.
    #[test]
    fn rewalk_merges_arrivals_and_departures() {
        let mut img = EcamImage::new();
        img.add_function(0, 1, 0, 0x1B36, 0x0008, 0x0604_00);
        img.set_bridge(0, 1, 1, 1);
        img.add_function(1, 2, 0, 0x1AF4, 0x1001, 0x0100_02);
        let found = enumerate(&img);
        let mut r = Registry::from_enumeration(found, |_| None, 3);
        assert_eq!(r.devices.len(), 2);

        // Мир изменился: мост стабилен, vblk ушёл, пришёл сетевой.
        let mut world2 = EcamImage::new();
        world2.add_function(0, 1, 0, 0x1B36, 0x0008, 0x0604_00);
        world2.set_bridge(0, 1, 1, 1);
        world2.add_function(1, 3, 0, 0x1AF4, 0x1041, 0x0200_00);
        let (arrived, departed) = r.rewalk(enumerate(&world2));
        assert_eq!(arrived, [devabi::ecam_id(1, 3, 0)], "сетевая пришла");
        assert_eq!(departed.iter().map(|d| d.info.ecam_id()).collect::<Vec<_>>(), [VBLK], "vblk ушёл");
        assert_eq!(r.devices.len(), 2, "один пришёл, один ушёл");
        let idx = r.device_index(devabi::ecam_id(1, 3, 0)).unwrap();
        assert!(matches!(r.devices[idx].state, DevState::Present));
        assert_eq!(r.devices[idx].dev_cap, 0, "прибытие без капы — never claimable");
        assert!(r.device_index(VBLK).is_none(), "ушедшего в таблице нет");
        // Стабильная запись не тронута.
        assert!(r.device_index(devabi::ecam_id(0, 1, 0)).is_some());
    }

    /// The house world with a port and a hot-pluggable virtio-rng.
    fn hotplug_dev() -> (Vec<u8>, Vec<u8>, Dev<FakeCalls, FakeKernel>) {
        let img = crate::hotplug::tests::port();
        let found = crate::hotplug::walk(&img, [0].into_iter(), 1);
        let mut dev = Dev::new(FsClient::new(FakeCalls::new(), FakeKernel::new(), PROC, OWN_POOL), authority());
        dev.registry = Registry::from_enumeration(found, |_| None, 3);
        dev.registry.install(
            Manifest::parse(b"<driver name=\"rng\" exec=\"rng.elf\"><match bus=\"pci\" id=\"1af4:1044\"/><autostart/></driver>").unwrap(),
        );
        let (table, window) = (vec![0u8; 4096], vec![0u8; 32 * 1024]);
        dev.set_table_window(table.as_ptr() as u64);
        dev.fs.set_window(window.as_ptr() as u64);
        dev.auth.service_ep = SERVICE_EP;
        (table, window, dev)
    }

    const PLUGGED: u64 = devabi::ecam_id(1, 0, 0);

    fn plug(dev: &mut Dev<FakeCalls, FakeKernel>) {
        let mut img = crate::hotplug::tests::port();
        crate::hotplug::tests::plug(&mut img);
        dev.set_scan_source(ScanSource::Scripted(Box::new(img)));
        dev.on_tick();
    }

    fn unplug(dev: &mut Dev<FakeCalls, FakeKernel>) {
        dev.set_scan_source(ScanSource::Scripted(Box::new(crate::hotplug::tests::port())));
        dev.on_tick();
    }

    #[test]
    fn the_tree_hangs_the_card_under_its_bridge_with_its_driver() {
        let (_table, _window, mut dev) = hotplug_dev();
        script_spawn(&mut dev);
        plug(&mut dev);
        let page = vec![0u8; 4096];
        dev.set_tree_window(page.as_ptr() as u64);
        let viewer = (devabi::DEV_VIEWER_TAG as u64) << 48 | 42;
        let r = dev.serve(Request { opcode: devabi::DEV_OP_TREE, tag: 9, key: 0, aux: 0, fs_cap: VOID_CAP }, viewer);
        assert_eq!((r.tag, r.status, r.result0, r.result1), (9, DEV_OK, 2, 2));
        assert_ne!(r.out_cap, VOID_CAP);
        let head = unsafe { &*(page.as_ptr() as *const devabi::DevTreeHeader) };
        assert_eq!((head.magic, head.count), (devabi::DEV_TREE_MAGIC, 2));
        let recs = unsafe {
            core::slice::from_raw_parts(
                page.as_ptr().add(core::mem::size_of::<devabi::DevTreeHeader>()) as *const devabi::DevTreeRecord,
                2,
            )
        };
        let bridge = devabi::ecam_id(0, 1, 0);
        assert_eq!((recs[0].id, recs[0].parent, recs[0].secondary_bus), (bridge, devabi::DEV_TREE_ROOT, 1));
        assert_eq!(recs[0].header_type, 1);
        assert_eq!((recs[1].id, recs[1].parent), (PLUGGED, bridge), "the card sits under its port");
        assert_eq!((recs[1].vendor, recs[1].device), (0x1AF4, 0x1044));
        assert_eq!(recs[1].state, DEV_STATE_RUNNING as u8);
        assert_eq!(&recs[1].driver[..4], b"rng\0");
        assert_eq!(recs[1].driver_task, 7);
    }

    #[test]
    fn a_viewer_reads_the_catalog_and_acts_on_nothing() {
        let (_world, mut dev) = dev_server();
        let viewer = (devabi::DEV_VIEWER_TAG as u64) << 48 | 5;
        dev.claim_brands.push(viewer); // even a configured brand: the tag decides
        let ok = dev.serve(Request { opcode: DEV_OP_ENUM, tag: 1, key: 0, aux: 0, fs_cap: VOID_CAP }, viewer);
        assert_eq!(ok.status, DEV_OK);
        for opcode in [DEV_OP_CLAIM, DEV_OP_RELEASE] {
            let r = dev.serve(Request { opcode, tag: 2, key: VBLK, aux: 0, fs_cap: VOID_CAP }, viewer);
            assert_eq!(r.status, DEV_E_REFUSED, "opcode {opcode}");
        }
        let r = dev.serve(Request { opcode: DEV_OP_LOAD, tag: 3, key: 7, aux: 0, fs_cap: 22 }, viewer);
        assert_eq!(r.status, DEV_E_REFUSED);
    }

    #[test]
    fn a_plugged_card_gets_its_driver_and_an_unplugged_one_loses_it() {
        let (_table, _window, mut dev) = hotplug_dev();
        script_spawn(&mut dev);
        plug(&mut dev);
        let idx = dev.registry.device_index(PLUGGED).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Running);
        assert_eq!(
            dev.fs.kernel.claims,
            [(nomad::boot::RES_MMIO, 0xC000_0000, 4096), (nomad::boot::RES_MMIO, 0x8_0000_0000, 16384)]
        );
        assert_eq!(dev.fs.kernel.registered, [PLUGGED]);
        assert_eq!(dev.registry.device_of_task(7), Some(PLUGGED));
        // Nothing new: nothing happens.
        let events = dev.events.since(0).count();
        dev.on_tick();
        assert_eq!(dev.events.since(0).count(), events);

        unplug(&mut dev);
        assert!(dev.registry.device_index(PLUGGED).is_none());
        assert!(dev.fs.kernel.calls.iter().any(|c| matches!(c, KCall::TaskDestroy { proc: 0xA001, .. })));
        assert_eq!(dev.on_death_notification(7), DeathOutcome::Unknown, "no strike, no respawn");

        // The card is back: the same cap and windows serve it.
        script_spawn_with(&mut dev, 8, 0xA002);
        plug(&mut dev);
        assert_eq!(dev.registry.device_of_task(8), Some(PLUGGED));
        assert_eq!((dev.fs.kernel.registered.len(), dev.fs.kernel.claims.len()), (1, 2));
    }

    #[test]
    fn the_worker_gets_a_plugged_cards_windows_and_forgets_an_unplugged_one() {
        let (_table, _window, mut dev) = hotplug_dev();
        let q = with_worker(&mut dev);
        plug(&mut dev);
        let idx = dev.registry.device_index(PLUGGED).unwrap();
        assert_eq!(dev.registry.devices[idx].state, DevState::Present, "the worker has it");
        let id = {
            let q = q.borrow();
            assert_eq!(q.jobs[0].windows.iter().map(|w| w.base).collect::<Vec<_>>(), [0xC000_0000, 0x8_0000_0000]);
            q.jobs[0].id
        };
        unplug(&mut dev);
        q.borrow_mut().done.push(SpawnDone {
            id,
            result: Ok(crate::spawn::SpawnedDriver { task_id: 7, proc_cap: 0xA001, service_ep: 0xE001 }),
        });
        assert!(dev.take_finished().is_none());
        assert!(dev.fs.kernel.calls.iter().any(|c| matches!(c, KCall::TaskDestroy { proc: 0xA001, .. })));
        assert!(dev.registry.drivers.iter().all(|d| d.task_id == 0));
    }

    #[test]
    fn a_card_without_autostart_waits_for_a_claim() {
        let (_table, _window, mut dev) = hotplug_dev();
        dev.registry.drivers[0].manifest.autostart = false;
        plug(&mut dev);
        assert!(dev.registry.claimable(PLUGGED).is_ok());
    }

    /// The world of [`crate::hotplug::tests::conventional`] and a driver
    /// for its cards: one that loads unasked, or one that waits for a claim.
    fn conventional_dev(autostart: bool) -> (Vec<u8>, Vec<u8>, Dev<FakeCalls, FakeKernel>) {
        let img = crate::hotplug::tests::conventional();
        let found = crate::hotplug::walk(&img, [0].into_iter(), 5);
        let mut dev = Dev::new(FsClient::new(FakeCalls::new(), FakeKernel::new(), PROC, OWN_POOL), authority());
        dev.registry = Registry::from_enumeration(found, |id| Some(0x100 + id), 3);
        dev.registry.find_signers(&*img);
        let manifest: &[u8] = if autostart {
            b"<driver class=\"block\" name=\"rng\" exec=\"rng.elf\"><match bus=\"pci\" id=\"1af4:1044\"/><autostart/></driver>"
        } else {
            b"<driver class=\"block\" name=\"rng\" exec=\"rng.elf\"><match bus=\"pci\" id=\"1af4:1044\"/></driver>"
        };
        dev.registry.install(Manifest::parse(manifest).unwrap());
        dev.claim_brands = vec![1];
        let (table, window) = (vec![0u8; 4096], vec![0u8; 64 * 1024]);
        dev.set_table_window(table.as_ptr() as u64);
        dev.fs.set_window(window.as_ptr() as u64);
        dev.auth.service_ep = SERVICE_EP;
        (table, window, dev)
    }

    /// Scripts one successful spawn for each task: its proc cap is
    /// `0xA000 + task`.
    fn script_spawns(dev: &mut Dev<FakeCalls, FakeKernel>, tasks: impl Iterator<Item = u64>) {
        let mut load = FakeLoad::new();
        for task in tasks {
            dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP);
            dev.fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP);
            load = load.ok(task, 0x1000, 0xA000 + task, 0x11000);
        }
        dev.load = Box::new(load);
    }

    fn running(dev: &Dev<FakeCalls, FakeKernel>) -> Vec<(u8, u8)> {
        let all = dev.registry.devices.iter();
        all.filter(|d| d.state == DevState::Running).map(|d| (d.info.bus, d.info.device)).collect()
    }

    fn claim_at(dev: &mut Dev<FakeCalls, FakeKernel>, bus: u8, device: u8) -> u64 {
        let key = devabi::ecam_id(bus, device, 0);
        dev.serve(Request { opcode: DEV_OP_CLAIM, tag: 1, key, aux: 0, fs_cap: VOID_CAP }, 1).status
    }

    #[test]
    fn one_card_behind_a_bridge_to_conventional_pci_gets_a_driver_at_boot() {
        let (_table, _window, mut dev) = conventional_dev(true);
        script_spawns(&mut dev, 1..=6);
        assert_eq!(dev.start_autostart(), 3);
        assert_eq!(running(&dev), [(1, 0), (2, 0), (4, 1)], "the ports' cards and one behind the bridge");
        // Nothing of the others' was given to anyone.
        let grants: Vec<u64> = dev
            .fs
            .kernel
            .calls
            .iter()
            .filter_map(|c| if let KCall::DeviceGrant { dev, .. } = c { Some(*dev) } else { None })
            .collect();
        assert_eq!(grants, [(1, 0), (2, 0), (4, 1)].map(|(bus, device)| 0x100 + devabi::ecam_id(bus, device, 0)));
    }

    #[test]
    fn a_claim_waits_for_the_neighbour_behind_the_bridge_to_be_released() {
        let (_table, _window, mut dev) = conventional_dev(false);
        script_spawns(&mut dev, 1..=2);
        assert_eq!(claim_at(&mut dev, 4, 2), DEV_OK);
        let calls = dev.fs.kernel.calls.len();
        assert_eq!(claim_at(&mut dev, 4, 1), devabi::DEV_E_BUSY);
        assert_eq!(claim_at(&mut dev, 5, 1), devabi::DEV_E_BUSY, "behind one more bridge");
        let named = Request {
            opcode: DEV_OP_CLAIM_CLASS,
            tag: 2,
            key: devabi::DEV_CLASS_BLOCK as u64,
            aux: devabi::dev_selector(devabi::DEV_SEL_DEVICE, devabi::ecam_id(4, 1, 0)),
            fs_cap: VOID_CAP,
        };
        assert_eq!(dev.serve(named, 1).status, devabi::DEV_E_BUSY);
        assert_eq!(dev.fs.kernel.calls.len(), calls, "refused before anything was done");
        assert_eq!(claim_at(&mut dev, 4, 2), DEV_OK, "the one that runs is joined as ever");

        let key = devabi::ecam_id(4, 2, 0);
        let r = dev.serve(Request { opcode: DEV_OP_RELEASE, tag: 3, key, aux: 0, fs_cap: VOID_CAP }, 1);
        assert_eq!(r.status, DEV_OK);
        assert_eq!(claim_at(&mut dev, 5, 1), DEV_OK);
        assert_eq!(running(&dev), [(5, 1)]);
    }

    #[test]
    fn a_claim_of_any_instance_passes_over_the_cards_whose_neighbour_runs() {
        let (_table, _window, mut dev) = conventional_dev(false);
        // The bridge's cards first in the table.
        dev.registry.devices.reverse();
        script_spawns(&mut dev, 1..=3);
        assert_eq!(claim_at(&mut dev, 4, 1), DEV_OK);
        // Its own driver now serves another brand's class: ask for a new one.
        let busy = dev.registry.devices[dev.registry.device_index(devabi::ecam_id(4, 1, 0)).unwrap()].driver;
        dev.registry.drivers[busy].manifest.serving_class = devabi::DEV_CLASS_NONE;
        let any = Request {
            opcode: DEV_OP_CLAIM_CLASS,
            tag: 2,
            key: devabi::DEV_CLASS_BLOCK as u64,
            aux: 0,
            fs_cap: VOID_CAP,
        };
        dev.registry.install(
            Manifest::parse(b"<driver class=\"block\" name=\"rng2\" exec=\"rng.elf\"><match bus=\"pci\" id=\"1af4:1044\"/></driver>")
                .unwrap(),
        );
        assert_eq!(dev.serve(any, 1).status, DEV_OK);
        assert_eq!(running(&dev), [(4, 1), (2, 0)]);
    }

    #[test]
    fn a_neighbour_whose_driver_is_being_started_counts() {
        let (_table, _window, mut dev) = conventional_dev(false);
        let q = with_worker(&mut dev);
        let token = |n| nomad::server::ReplyToken::for_test(0x100 + n, n);
        let at = |tag, bus, device| Request {
            opcode: DEV_OP_CLAIM,
            tag,
            key: devabi::ecam_id(bus, device, 0),
            aux: 0,
            fs_cap: VOID_CAP,
        };
        assert!(dev.serve_deferrable(token(1), at(1, 4, 1), 1).is_none(), "the worker has it");
        let r = dev.serve_deferrable(token(2), at(2, 4, 2), 1).expect("refused at once");
        assert_eq!(r.status, devabi::DEV_E_BUSY);
        assert!(dev.serve_deferrable(token(3), at(3, 1, 0), 1).is_none(), "another port's card is free");
        assert_eq!(q.borrow().jobs.len(), 2);
    }

    #[test]
    fn a_driver_that_is_gone_for_good_makes_room_for_the_neighbours() {
        let (_table, _window, mut dev) = conventional_dev(true);
        script_spawns(&mut dev, 1..=6);
        assert_eq!(dev.start_autostart(), 3);
        // Task 3 has the card (4, 1). It dies and is started again: the
        // neighbours stay without.
        assert_eq!(dev.on_death_notification(3), DeathOutcome::Restartable);
        assert_eq!(running(&dev), [(1, 0), (2, 0), (4, 1)]);
        assert_eq!(dev.on_death_notification(4), DeathOutcome::Restartable);
        assert_eq!(dev.on_death_notification(5), DeathOutcome::WentDead);
        assert_eq!(running(&dev), [(1, 0), (2, 0), (4, 2)], "one of them, not all");
        assert_eq!(dev.registry.device_of_task(6), Some(devabi::ecam_id(4, 2, 0)));
    }

    #[test]
    fn a_loaded_manifest_drives_no_neighbour_of_a_running_card() {
        let (_table, mut window, mut dev) = conventional_dev(false);
        dev.load_brand = Some(0xBEEF);
        script_spawns(&mut dev, 1..=3);
        for (bus, device) in [(1, 0), (2, 0), (4, 1)] {
            assert_eq!(claim_at(&mut dev, bus, device), DEV_OK);
        }
        let sidecar = b"<driver name=\"rng2\" exec=\"rng.elf\" rank=\"5\"><match bus=\"pci\" id=\"1af4:1044\"/></driver>";
        window[..sidecar.len()].copy_from_slice(sidecar);
        dev.fs.set_window(window.as_ptr() as u64);
        dev.fs.calls.reply(fs::FS_OK, sidecar.len() as u64, 0, VOID_CAP);
        let r = dev.serve(Request { opcode: DEV_OP_LOAD, tag: 3, key: 7, aux: 0, fs_cap: 22 }, 0xBEEF);
        assert_eq!((r.status, r.result0), (DEV_OK, 0), "installed, nothing to drive");
        assert_eq!(running(&dev), [(1, 0), (2, 0), (4, 1)]);
    }

    #[test]
    fn a_respawn_finds_the_neighbour_running_and_leaves_it() {
        let (_table, _window, mut dev) = conventional_dev(false);
        script_spawns(&mut dev, 1..=2);
        assert_eq!(claim_at(&mut dev, 4, 1), DEV_OK);
        let idx = dev.registry.device_index(devabi::ecam_id(4, 2, 0)).unwrap();
        assert_eq!(dev.respawn(devabi::ecam_id(4, 2, 0)), Err(DEV_E_REFUSED));
        assert_eq!((dev.registry.devices[idx].state, dev.registry.devices[idx].failures), (DevState::Present, 0));
    }

    #[test]
    fn a_card_plugged_in_behind_the_bridge_waits_for_the_one_that_leaves() {
        let (_table, _window, mut dev) = conventional_dev(true);
        script_spawns(&mut dev, 1..=5);
        assert_eq!(dev.start_autostart(), 3);
        let world = |cards: &[(u8, u8)]| {
            let mut img = crate::hotplug::tests::conventional();
            for (bus, device) in [(4, 1), (4, 2), (4, 3), (5, 1), (5, 2)] {
                let vendor = if cards.contains(&(bus, device)) { 0x1AF4 } else { 0x1234 };
                img.add_function(bus, device, 0, vendor, 0x1044, 0x00FF_00);
                for bar in 0..6 {
                    img.set_bar(bus, device, 0, bar, 0, 0, 1 << 32);
                }
            }
            ScanSource::Scripted(Box::new(img))
        };
        // The others behind the bridge are of a make with no driver.
        dev.set_scan_source(world(&[(4, 1), (4, 3)]));
        dev.on_tick();
        let plugged = dev.registry.device_index(devabi::ecam_id(4, 3, 0)).unwrap();
        assert_eq!(dev.registry.devices[plugged].signer, Some(devabi::ecam_id(3, 0, 0)));
        assert_eq!(running(&dev), [(1, 0), (2, 0), (4, 1)]);
        dev.set_scan_source(world(&[(4, 3)]));
        dev.on_tick();
        assert_eq!(running(&dev), [(1, 0), (2, 0), (4, 3)]);
    }
}
