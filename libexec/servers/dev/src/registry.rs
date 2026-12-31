//! The registry: the device/driver tables and the supervision policy
//! — the state machine every other module turns.
//!
//! **Devices** are the ECAM walk's findings joined with the device
//! capabilities Dev holds (the loader's `GRANT_DEVICE` grants, one per
//! function the machine's policy delegates to Dev — servers.md §11.2's
//! trajectory: the signed manifest is the policy source, the
//! `DeviceObject` registration is the kernel's, both settled at boot).
//! A device without a held capability is enumerated but not
//! claimable — the table says so honestly (`E_REFUSED`, not a guess).
//!
//! **Drivers** are the installed manifests plus, once spawned, the
//! task authority and the service endpoint Dev minted for them.
//!
//! **Supervision** (§6 step 5) is failure accounting: a death reported
//! through [`Registry::note_death`] either returns the device to
//! `Present` (restartable — the next `DEV_CLAIM` re-spawns) or, past
//! the failure budget, marks it `Dead` (Init's problem, visible through
//! `DEV_ENUM`). The *notification* that drives it is the kernel seam
//! `SYS_WATCH` (§11.1, open); this state machine is its landing zone.

use alloc::vec::Vec;

use crate::manifest::Manifest;
use crate::pci::{ConfigWindow, FunctionInfo};

/// No driver record attached.
pub const NO_DRIVER: usize = usize::MAX;

/// One decoded memory BAR of a function — the boot-time cache the
/// spawn path matches against the kernel-granted BAR frames (a
/// re-probe at spawn time would touch a device that may be live; the
/// cache is decoded once, while everything is quiescent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarSpan {
    /// The BAR's number in the function's header, 0..=5 (a 64-bit one
    /// has the number of its low half).
    pub bar: u8,
    /// The BAR's firmware-programmed base.
    pub base: u64,
    /// The BAR's probed size (a power of two).
    pub size: u64,
}

/// One device row.
#[derive(Clone, Debug)]
pub struct DeviceRecord {
    pub info: FunctionInfo,
    /// Dev's device capability on the function (`0` = none held —
    /// enumerated, never claimable).
    pub dev_cap: u64,
    pub state: DevState,
    /// The driving record's index (`NO_DRIVER` = none).
    pub driver: usize,
    /// The supervision failure count (decayed by time — see
    /// [`FAILURE_WINDOW_NS`]; a planned release no longer resets it:
    /// the window is the decay, not the release lever).
    pub failures: u32,
    /// The clock word (ns since boot) of the last reported death — the
    /// decay bookkeeping. `0` = no strike yet (or no clock on the
    /// machine: the timeless budget never decays).
    pub last_strike: u64,
    /// The brand that claimed the device (the release door's owner
    /// half: the claimer — and only it, or a supervisor brand — may
    /// release). `0` = nobody (an unclaimed device, or one driving by
    /// a LOAD-installed manifest: Init's to release, through the
    /// supervisor gate). Survives a death-and-respawn (the claim's
    /// ownership outlives the driver task); cleared by a release.
    pub claimer: u64,
    /// The function's live memory BARs (the boot decode; bridges and
    /// cap-less devices keep it empty — the spawn mints what it finds).
    pub bars: Vec<BarSpan>,
    /// Drivers ([`DriverRecord::base`]) that declined this device at `probe()`
    /// (`DRV_EXIT_PROBE_DECLINED`): skipped by the matchers, so the
    /// next manifest by rank gets its turn and a declined driver is
    /// never respawned in a loop. Cleared by nothing — a re-walk that
    /// rebuilds the record starts fresh.
    pub declined: Vec<usize>,
    /// The bridge that signs for the function's requests
    /// ([`Registry::find_signers`]); `None` — it signs for itself.
    pub signer: Option<u64>,
}

/// One driver record.
#[derive(Clone, Debug)]
pub struct DriverRecord {
    pub manifest: Manifest,
    /// The record this manifest was installed as. A driver that runs on
    /// several devices has a record for each, all with one `base`.
    pub base: usize,
    /// The spawned task's id (`0` = not spawned — an installed
    /// manifest waiting for a device).
    pub task_id: u64,
    /// Dev's proc cap on the driver task (`0` = not spawned).
    pub proc_cap: u64,
    /// Dev's cap on the driver's service endpoint (the mint source of
    /// every client cap; `0` = not spawned).
    pub service_ep: u64,
    /// How many client caps were minted off the service endpoint —
    /// diagnostics for the release policy.
    pub claims: u64,
}

impl DriverRecord {
    fn installed(manifest: Manifest, base: usize) -> Self {
        Self { manifest, base, task_id: 0, proc_cap: 0, service_ep: 0, claims: 0 }
    }
}

/// The device states (the DEV_ABI's stable words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevState {
    /// Enumerated, no driver running.
    Present,
    /// A driver is serving it.
    Running,
    /// Past the failure budget — Init's call.
    Dead,
}

/// The supervision verdict of a reported death.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeathOutcome {
    /// The device returned to `Present` (a restart is allowed).
    Restartable,
    /// The failure budget ran out — the device went `Dead`.
    WentDead,
    /// The driver declined the device at `probe()`: back to `Present`,
    /// no strike counted, the driver excluded for this device.
    Declined,
    /// No such device (a watch armed by an older world).
    Unknown,
}

/// The registry.
/// Where a non-PCI provider came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderSource {
    /// Conveyed by Init at Dev's birth (an Init-spawned platform
    /// driver's service endpoint: the RTC, the power button).
    Platform,
    /// Registered at run time by `DEV_OP_PROVIDE` (a software server
    /// serving a class: a multiplexer, a bond, a mirror).
    Virtual,
}

/// One non-PCI provider of a class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderRecord {
    pub class: u32,
    /// The interface version it serves the class at.
    pub version: u16,
    /// Dev's cap on the provider's service endpoint (carries MINT: the
    /// mint source of every client cap).
    pub service_ep: u64,
    /// The badge clients are minted with (`0` = the claimer's brand).
    pub badge: u64,
    pub source: ProviderSource,
    /// The brand that registered it (`0` = Init's platform grant).
    pub owner: u64,
    /// Client caps minted so far (diagnostics).
    pub claims: u64,
}

/// One resource record belonging to a platform (ACPI/non-PCI) device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatResource {
    /// `nomad::boot::RES_IOPORT`, `RES_MMIO`, or `RES_IRQ`.
    pub kind: u64,
    pub phys: u64,
    pub len: u64,
    pub aux: u16,
    /// Dev's cap handle (with kind bits) for this resource; `0` — not
    /// claimed yet (a device from `srv-acpi`'s table waits for a driver).
    pub cap: u64,
}

/// One platform (non-PCI) device enumerated from Init's boot table.
#[derive(Clone, Debug)]
pub struct PlatformDeviceRecord {
    pub hid: u32,
    pub uid: u16,
    /// The ID of what it is compatible with (`0` = none): its driver
    /// serves when nobody matches `hid`.
    pub cid: u32,
    pub resources: Vec<PlatResource>,
    pub state: DevState,
    /// The driving record's index (`NO_DRIVER` = none).
    pub driver: usize,
    pub failures: u32,
    pub last_strike: u64,
    pub claimer: u64,
}

/// Canonical catalog id for a platform device `(hid, uid)`.
pub const fn platform_id(hid: u32, uid: u16) -> u64 {
    nomad::boot::DEVID_PLATFORM | ((hid as u64) << 16) | uid as u64
}

/// One instance of a class, as the catalog numbers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instance {
    /// A PCI function (the `devices` index).
    Pci(usize),
    /// A platform (ACPI/non-PCI) device (the `platform_devices` index).
    Platform(usize),
    /// A non-PCI provider (the `providers` index).
    Provider(usize),
}

/// A configured name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alias {
    /// [`devabi::dev_name_hash`] of the name.
    pub hash: u64,
    pub class: u32,
    /// The instance index within the class the name stands for.
    pub index: u64,
}

pub struct Registry {
    pub devices: Vec<DeviceRecord>,
    pub platform_devices: Vec<PlatformDeviceRecord>,
    pub drivers: Vec<DriverRecord>,
    /// The non-PCI providers (platform services, software servers):
    /// class instances the catalog serves next to the driven functions.
    pub providers: Vec<ProviderRecord>,
    /// The configured names (`dev.alias.*`): a name hash → the
    /// instance it stands for.
    pub aliases: Vec<Alias>,
    /// How many reported deaths a device tolerates before `Dead`
    /// (§6: "N неудач → устройство помечается мёртвым").
    pub max_failures: u32,
}

impl Registry {
    /// An empty registry with the default supervision budget.
    pub fn new() -> Self {
        Self::with_budget(3)
    }

    /// An empty registry with an explicit failure budget.
    pub fn with_budget(max_failures: u32) -> Self {
        Self {
            devices: Vec::new(),
            platform_devices: Vec::new(),
            drivers: Vec::new(),
            providers: Vec::new(),
            aliases: Vec::new(),
            max_failures,
        }
    }

    /// Builds the device table from the ECAM walk: `dev_cap_of` maps an
    /// ECAM id to the device capability Dev holds (`0`/`None` — none).
    /// Bridges join the table (the topology is honest) but carry
    /// `state = Present` with no claim path — [`Registry::best_match`]
    /// refuses a non-endpoint.
    pub fn from_enumeration(
        found: Vec<FunctionInfo>,
        dev_cap_of: impl Fn(u64) -> Option<u64>,
        max_failures: u32,
    ) -> Self {
        let devices = found
            .into_iter()
            .map(|info| DeviceRecord {
                dev_cap: dev_cap_of(info.ecam_id()).unwrap_or(0),
                state: DevState::Present,
                driver: NO_DRIVER,
                failures: 0,
                last_strike: 0,
                claimer: 0,
                bars: Vec::new(),
                declined: Vec::new(),
                signer: None,
                info,
            })
            .collect();
        Self {
            devices,
            platform_devices: Vec::new(),
            drivers: Vec::new(),
            providers: Vec::new(),
            aliases: Vec::new(),
            max_failures,
        }
    }

    /// Installs the function's decoded memory BARs (the boot decode's
    /// per-device landing). A device the walk did not table is a no-op
    /// (the decode pass and the walk share the window; a divergence is
    /// a hotplug the v1 manager does not chase).
    pub fn install_bars(&mut self, ecam_id: u64, bars: Vec<BarSpan>) {
        if let Some(record) = self.devices.iter_mut().find(|d| d.info.ecam_id() == ecam_id) {
            record.bars = bars;
        }
    }

    /// Finds out which functions the IOMMU cannot tell apart. Needed
    /// after every change of the table.
    pub fn find_signers<W: ConfigWindow>(&mut self, window: &W) {
        let known: Vec<_> = self.devices.iter().map(|d| d.info).collect();
        for device in &mut self.devices {
            device.signer = crate::hotplug::signer(window, &known, &device.info);
        }
    }

    /// The other functions the IOMMU cannot tell from `idx`.
    pub fn same_signer(&self, idx: usize) -> impl Iterator<Item = usize> + '_ {
        let signer = self.devices[idx].signer;
        (0..self.devices.len()).filter(move |&i| {
            i != idx && signer.is_some() && self.devices[i].signer == signer && self.devices[i].info.is_endpoint()
        })
    }

    /// Merges a fresh walk into the table. Arrivals come in `Present`
    /// without a device cap: not claimable until the manager takes their
    /// resources. Departures leave the table (another card in the same
    /// slot is a departure and an arrival); their records go to the
    /// caller, who has the driver to stop. Returns the arrived ECAM ids
    /// and the departed records.
    pub fn rewalk(&mut self, found: Vec<FunctionInfo>) -> (Vec<u64>, Vec<DeviceRecord>) {
        let same = |a: &FunctionInfo, b: &FunctionInfo| {
            a.ecam_id() == b.ecam_id() && a.vendor == b.vendor && a.device_id == b.device_id
        };
        let departed = self.devices.extract_if(.., |d| !found.iter().any(|f| same(f, &d.info))).collect();
        let mut arrived = Vec::new();
        for info in found {
            let id = info.ecam_id();
            if self.device_index(id).is_some() {
                continue;
            }
            self.devices.push(DeviceRecord {
                dev_cap: 0,
                state: DevState::Present,
                driver: NO_DRIVER,
                failures: 0,
                last_strike: 0,
                claimer: 0,
                bars: Vec::new(),
                declined: Vec::new(),
                signer: None,
                info,
            });
            arrived.push(id);
        }
        (arrived, departed)
    }

    /// Registers a platform device (or merges `resources` onto an
    /// existing `(hid, uid)` record). Returns its index.
    pub fn add_platform_device(&mut self, hid: u32, uid: u16, resources: Vec<PlatResource>) -> usize {
        if let Some(idx) = self.platform_devices.iter().position(|d| d.hid == hid && d.uid == uid) {
            self.platform_devices[idx].resources.extend(resources);
            return idx;
        }
        self.platform_devices.push(PlatformDeviceRecord {
            hid,
            uid,
            cid: 0,
            resources,
            state: DevState::Present,
            driver: NO_DRIVER,
            failures: 0,
            last_strike: 0,
            claimer: 0,
        });
        self.platform_devices.len() - 1
    }

    /// The `platform_devices` index of a `platform_id(hid, uid)`.
    pub fn platform_index(&self, device_id: u64) -> Option<usize> {
        self.platform_devices
            .iter()
            .position(|d| platform_id(d.hid, d.uid) == device_id)
    }

    /// The rank of `manifest` for `dev`; a match by compatible ID comes
    /// after every match by its own.
    fn platform_rank(manifest: &Manifest, dev: &PlatformDeviceRecord) -> Option<u32> {
        manifest.effective_platform_rank(dev.hid).or_else(|| {
            let rank = (dev.cid != 0).then(|| manifest.effective_platform_rank(dev.cid))??;
            Some(rank.saturating_add(1 << 30))
        })
    }

    /// The best driver for platform device `idx` (any class).
    pub fn best_platform_match(&self, idx: usize) -> Option<(usize, u32)> {
        let dev = self.platform_devices.get(idx)?;
        if dev.resources.is_empty() {
            return None;
        }
        let mut best: Option<(usize, u32)> = None;
        for (d_idx, rec) in self.drivers.iter().enumerate() {
            if let Some(rank) = Self::platform_rank(&rec.manifest, dev) {
                if best.is_none() || rank < best.unwrap().1 {
                    best = Some((d_idx, rank));
                }
            }
        }
        best
    }

    /// The best driver of `class` for platform device `idx`.
    pub fn best_platform_match_of_class(&self, idx: usize, class: u32) -> Option<(usize, u32)> {
        let dev = self.platform_devices.get(idx)?;
        if dev.resources.is_empty() {
            return None;
        }
        let mut best: Option<(usize, u32)> = None;
        for (d_idx, rec) in self.drivers.iter().enumerate() {
            if rec.manifest.serving_class != class {
                continue;
            }
            if let Some(rank) = Self::platform_rank(&rec.manifest, dev) {
                if best.is_none() || rank < best.unwrap().1 {
                    best = Some((d_idx, rank));
                }
            }
        }
        best
    }

    /// The platform device's `(serving class, interface version)`.
    pub fn serving_of_platform(&self, idx: usize) -> (u32, u16) {
        let none = (devabi::DEV_CLASS_NONE, 0);
        let Some(dev) = self.platform_devices.get(idx) else {
            return none;
        };
        if dev.driver != NO_DRIVER {
            let m = &self.drivers[dev.driver].manifest;
            return (m.serving_class, m.iface_version);
        }
        if dev.resources.is_empty() {
            return none;
        }
        let mut best: Option<(u32, u32, u16)> = None;
        for rec in &self.drivers {
            if rec.manifest.serving_class == devabi::DEV_CLASS_NONE {
                continue;
            }
            if let Some(rank) = Self::platform_rank(&rec.manifest, dev) {
                if best.is_none() || rank < best.unwrap().0 {
                    best = Some((rank, rec.manifest.serving_class, rec.manifest.iface_version));
                }
            }
        }
        best.map(|(_, c, v)| (c, v)).unwrap_or(none)
    }

    fn alloc_driver_slot(
        &mut self,
        driver: usize,
        task_id: u64,
        proc_cap: u64,
        service_ep: u64,
    ) -> usize {
        let driver = if self.drivers[driver].task_id != 0 {
            // A record of the same driver whose device is gone serves again.
            let DriverRecord { base, ref manifest, .. } = self.drivers[driver];
            match self.drivers.iter().position(|d| d.base == base && d.task_id == 0) {
                Some(free) => free,
                None => {
                    let record = DriverRecord::installed(manifest.clone(), base);
                    self.drivers.push(record);
                    self.drivers.len() - 1
                }
            }
        } else {
            driver
        };
        self.drivers[driver].task_id = task_id;
        self.drivers[driver].proc_cap = proc_cap;
        self.drivers[driver].service_ep = service_ep;
        driver
    }

    pub(crate) fn clear_driver_slot(&mut self, driver: usize) {
        if driver != NO_DRIVER {
            let rec = &mut self.drivers[driver];
            rec.task_id = 0;
            rec.proc_cap = 0;
            rec.service_ep = 0;
            rec.claims = 0;
        }
    }

    /// Marks platform device `idx` driven by `driver`.
    pub fn mark_platform_running(
        &mut self,
        idx: usize,
        driver: usize,
        task_id: u64,
        proc_cap: u64,
        service_ep: u64,
    ) -> usize {
        let driver = self.alloc_driver_slot(driver, task_id, proc_cap, service_ep);
        let dev = &mut self.platform_devices[idx];
        dev.state = DevState::Running;
        dev.driver = driver;
        driver
    }

    pub fn note_platform_claim(&mut self, idx: usize) {
        let driver = self.platform_devices[idx].driver;
        if driver != NO_DRIVER {
            self.drivers[driver].claims += 1;
        }
    }

    pub fn mark_platform_released(&mut self, idx: usize) {
        let driver = self.platform_devices[idx].driver;
        self.clear_driver_slot(driver);
        let dev = &mut self.platform_devices[idx];
        dev.state = DevState::Present;
        dev.driver = NO_DRIVER;
        dev.claimer = 0;
    }

    /// Installs a parsed manifest as a driver record (its index).
    pub fn install(&mut self, manifest: Manifest) -> usize {
        let base = self.drivers.len();
        self.drivers.push(DriverRecord::installed(manifest, base));
        base
    }

    /// The device index of an ECAM id.
    pub fn device_index(&self, device_id: u64) -> Option<usize> {
        self.devices.iter().position(|d| d.info.ecam_id() == device_id)
    }

    /// The best driver for a device: the smallest effective rank among
    /// the installed manifests whose rules claim the function. Bridges
    /// and cap-less devices never match (an endpoint with no held
    /// authority cannot be served). Ties break to the earlier record —
    /// deterministic, the install order is policy.
    pub fn best_match(&self, device: usize) -> Option<(usize, u32)> {
        let dev = self.devices.get(device)?;
        if !dev.info.is_endpoint() || dev.dev_cap == 0 {
            return None;
        }
        let mut best: Option<(usize, u32)> = None;
        for (idx, rec) in self.drivers.iter().enumerate() {
            if dev.declined.contains(&rec.base) {
                continue;
            }
            if let Some(rank) = rec.manifest.effective_rank(&dev.info) {
                if best.is_none() || rank < best.unwrap().1 {
                    best = Some((idx, rank));
                }
            }
        }
        best
    }

    /// The best driver of a **serving class** for a device — the
    /// role-claiming half of the typed plane: untyped manifests never
    /// answer (a `CLAIM_CLASS` is a role question, and a driver that
    /// did not declare its role has none).
    pub fn best_match_of_class(&self, device: usize, class: u32) -> Option<(usize, u32)> {
        let dev = self.devices.get(device)?;
        if !dev.info.is_endpoint() || dev.dev_cap == 0 {
            return None;
        }
        let mut best: Option<(usize, u32)> = None;
        for (idx, rec) in self.drivers.iter().enumerate() {
            if rec.manifest.serving_class != class || dev.declined.contains(&rec.base) {
                continue;
            }
            if let Some(rank) = rec.manifest.effective_rank(&dev.info) {
                if best.is_none() || rank < best.unwrap().1 {
                    best = Some((idx, rank));
                }
            }
        }
        best
    }

    /// The device's serving class — the ENUM table's role column: the
    /// running driver's declared class when driven, else the role the
    /// best **typed** driver would serve, else [`devabi::DEV_CLASS_NONE`]
    /// (untyped or unserved — claimable by slot, never by role).
    pub fn serving_class_of(&self, device: usize) -> u32 {
        self.serving_of(device).0
    }

    /// The device's `(serving class, interface version)`: the running
    /// driver's declaration, else the best typed manifest's, else
    /// `(NONE, 0)`.
    pub fn serving_of(&self, device: usize) -> (u32, u16) {
        let none = (devabi::DEV_CLASS_NONE, 0);
        let Some(dev) = self.devices.get(device) else {
            return none;
        };
        if dev.driver != NO_DRIVER {
            let m = &self.drivers[dev.driver].manifest;
            return (m.serving_class, m.iface_version);
        }
        if !dev.info.is_endpoint() || dev.dev_cap == 0 {
            return none;
        }
        // The rank ladder over typed manifests only — the same ladder
        // a role claim climbs, so the column never advertises a role
        // a CLAIM_CLASS would refuse.
        let mut best: Option<(u32, u32, u16)> = None; // (effective rank, class, version)
        for rec in &self.drivers {
            if rec.manifest.serving_class == devabi::DEV_CLASS_NONE {
                continue;
            }
            if let Some(rank) = rec.manifest.effective_rank(&dev.info) {
                if best.is_none() || rank < best.unwrap().0 {
                    best = Some((rank, rec.manifest.serving_class, rec.manifest.iface_version));
                }
            }
        }
        best.map(|(_, c, v)| (c, v)).unwrap_or(none)
    }

    /// Marks a device driven: `driver` is the record, the spawn's task
    /// words land in the record. The caller has already succeeded —
    /// the registry does not second-guess the pipeline.
    ///
    /// Returns the **effective** driver record: when the chosen record
    /// is already serving another device (two identical devices, one
    /// manifest — the rank ladder points both claims at the same
    /// record), a fresh record is forked from the same manifest so
    /// every running task has its own. Without the fork, the second
    /// `mark_running` would overwrite the first task's words: the
    /// first device's `release`/death would tear at the second's
    /// driver, and the first task would leak — running, unreachable,
    /// unwatched.
    pub fn mark_running(
        &mut self,
        device: usize,
        driver: usize,
        task_id: u64,
        proc_cap: u64,
        service_ep: u64,
    ) -> usize {
        let driver = self.alloc_driver_slot(driver, task_id, proc_cap, service_ep);
        let dev = &mut self.devices[device];
        dev.state = DevState::Running;
        dev.driver = driver;
        driver
    }

    /// One more minted client cap off the driver's service endpoint.
    pub fn note_claim(&mut self, device: usize) {
        let driver = self.devices[device].driver;
        if driver != NO_DRIVER {
            self.drivers[driver].claims += 1;
        }
    }

    /// Retires a device's driver (the `DEV_RELEASE` lever): the driver
    /// record forgets the task, the device returns to `Present`, the
    /// claimer's ownership ends — and the **strike history stays**: the
    /// failure window (60 s) is the decay, not the release lever, so a
    /// release/claim cycle cannot launder the supervision budget. The
    /// caller performs the kernel-side teardown (task destroy) — the
    /// registry only keeps the books.
    pub fn mark_released(&mut self, device: usize) {
        let driver = self.devices[device].driver;
        self.clear_driver_slot(driver);
        let dev = &mut self.devices[device];
        dev.state = DevState::Present;
        dev.driver = NO_DRIVER;
        dev.claimer = 0;
    }

    /// The device (its ECAM id or `platform_id`) a running driver task serves.
    pub fn device_of_task(&self, task_id: u64) -> Option<u64> {
        let driver = self.drivers.iter().position(|d| d.task_id == task_id)?;
        if let Some(dev) = self.devices.iter().find(|d| d.driver == driver) {
            return Some(dev.info.ecam_id());
        }
        self.platform_devices
            .iter()
            .find(|d| d.driver == driver)
            .map(|d| platform_id(d.hid, d.uid))
    }

    /// The failure window: strikes further apart than this (ns since
    /// boot) start a fresh count — a machine that crashes three times
    /// across a year of uptime is not a flapper. 60 seconds: long
    /// enough that a boot-loop still reaches `Dead`, short enough that
    /// a stable driver's history heals.
    pub const FAILURE_WINDOW_NS: u64 = 60_000_000_000;

    /// The supervision entry point: a driver death was reported (the
    /// `SYS_WATCH` seam will call this; the host tests call it
    /// directly). Past the budget the device goes `Dead` — visible in
    /// `DEV_ENUM`, refused at `DEV_CLAIM`, Init's to clear.
    ///
    /// The timeless form (`now == 0` — no clock on the machine): the
    /// strikes never decay, the budget is lifetime.
    pub fn note_death(&mut self, device_id: u64) -> DeathOutcome {
        self.note_death_at(device_id, 0)
    }

    /// The clock-word form the supervisor drives (`TIME_NOW` over the
    /// `tsrv` connect): a strike separated from the last by more than
    /// [`FAILURE_WINDOW_NS`] decays the count to zero first — the
    /// budget counts *flapping*, not history.
    pub fn note_death_at(&mut self, device_id: u64, now: u64) -> DeathOutcome {
        if device_id & nomad::boot::DEVID_PLATFORM != 0 {
            let Some(idx) = self.platform_index(device_id) else {
                return DeathOutcome::Unknown;
            };
            let driver = self.platform_devices[idx].driver;
            self.clear_driver_slot(driver);
            let dev = &mut self.platform_devices[idx];
            return apply_strike(
                &mut dev.state,
                &mut dev.driver,
                &mut dev.failures,
                &mut dev.last_strike,
                self.max_failures,
                now,
            );
        }
        let Some(idx) = self.device_index(device_id) else {
            return DeathOutcome::Unknown;
        };
        let driver = self.devices[idx].driver;
        self.clear_driver_slot(driver);
        let dev = &mut self.devices[idx];
        apply_strike(
            &mut dev.state,
            &mut dev.driver,
            &mut dev.failures,
            &mut dev.last_strike,
            self.max_failures,
            now,
        )
    }

    /// A driver declined its PCI device at `probe()`
    /// (`DRV_EXIT_PROBE_DECLINED`): the books move like a death but no
    /// strike is counted, and the driver record is excluded for this
    /// device, so the matchers offer the next manifest by rank (or
    /// nothing — the device stays behind the boot framebuffer). A
    /// platform device or an unknown id falls back to the plain strike:
    /// the decline vocabulary is a PCI-probe one.
    pub fn note_decline(&mut self, device_id: u64, now: u64) -> DeathOutcome {
        if device_id & nomad::boot::DEVID_PLATFORM != 0 {
            return self.note_death_at(device_id, now);
        }
        let Some(idx) = self.device_index(device_id) else {
            return DeathOutcome::Unknown;
        };
        let driver = self.devices[idx].driver;
        self.clear_driver_slot(driver);
        let base = self.drivers.get(driver).map(|rec| rec.base);
        let dev = &mut self.devices[idx];
        if let Some(base) = base.filter(|base| !dev.declined.contains(base)) {
            dev.declined.push(base);
        }
        dev.state = DevState::Present;
        dev.driver = NO_DRIVER;
        DeathOutcome::Declined
    }

    /// Whether a device id may be claimed right now: present, an
    /// endpoint, cap held.
    pub fn claimable(&self, device_id: u64) -> Result<usize, ClaimRefusal> {
        let Some(idx) = self.device_index(device_id) else {
            return Err(ClaimRefusal::BadDevice);
        };
        let dev = &self.devices[idx];
        match dev.state {
            DevState::Dead => return Err(ClaimRefusal::Dead),
            DevState::Running => return Err(ClaimRefusal::Running(idx)),
            DevState::Present => {}
        }
        if !dev.info.is_endpoint() || dev.dev_cap == 0 {
            return Err(ClaimRefusal::NoAuthority(idx));
        }
        Ok(idx)
    }
}

/// Why a `DEV_CLAIM` never reached the spawn pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimRefusal {
    /// No such device id.
    BadDevice,
    /// Past the failure budget.
    Dead,
    /// Already driven — the claimer wants a service cap, not a spawn.
    Running(usize),
    /// Enumerated but not delegable (a bridge, or no device cap held).
    NoAuthority(usize),
}

impl Registry {
    /// The instances of `class`, in the catalog's stable order: the PCI
    /// functions serving (or able to serve) it in bus order — dead ones
    /// included, so an index never shifts when a sibling dies — then
    /// the providers in registration order.
    pub fn instances_of(&self, class: u32) -> Vec<Instance> {
        let mut out = Vec::new();
        if class == devabi::DEV_CLASS_NONE {
            return out;
        }
        for idx in 0..self.devices.len() {
            if self.serving_class_of(idx) == class {
                out.push(Instance::Pci(idx));
            }
        }
        for idx in 0..self.platform_devices.len() {
            if self.serving_of_platform(idx).0 == class {
                out.push(Instance::Platform(idx));
            }
        }
        for (idx, p) in self.providers.iter().enumerate() {
            if p.class == class {
                out.push(Instance::Provider(idx));
            }
        }
        out
    }

    /// The catalog id of an instance: the function's ECAM id,
    /// `platform_id(hid, uid)`, or the provider's index with
    /// [`devabi::DEV_PROVIDER_BIT`].
    pub fn catalog_id(&self, inst: Instance) -> u64 {
        match inst {
            Instance::Pci(idx) => self.devices[idx].info.ecam_id(),
            Instance::Platform(idx) => {
                let d = &self.platform_devices[idx];
                platform_id(d.hid, d.uid)
            }
            Instance::Provider(idx) => devabi::DEV_PROVIDER_BIT | idx as u64,
        }
    }

    /// The class an instance serves.
    pub fn class_of(&self, inst: Instance) -> u32 {
        match inst {
            Instance::Pci(idx) => self.serving_class_of(idx),
            Instance::Platform(idx) => self.serving_of_platform(idx).0,
            Instance::Provider(idx) => self.providers[idx].class,
        }
    }

    /// The interface version an instance serves its class at.
    pub fn version_of(&self, inst: Instance) -> u16 {
        match inst {
            Instance::Pci(idx) => self.serving_of(idx).1,
            Instance::Platform(idx) => self.serving_of_platform(idx).1,
            Instance::Provider(idx) => self.providers[idx].version,
        }
    }

    /// An instance's index within its class.
    pub fn index_of(&self, inst: Instance) -> Option<usize> {
        self.instances_of(self.class_of(inst)).iter().position(|i| *i == inst)
    }

    /// The classes the catalog holds instances of, first-seen order.
    pub fn classes(&self) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        let pci = (0..self.devices.len()).map(|i| self.serving_class_of(i));
        let plat = (0..self.platform_devices.len()).map(|i| self.serving_of_platform(i).0);
        for class in pci.chain(plat).chain(self.providers.iter().map(|p| p.class)) {
            if class != devabi::DEV_CLASS_NONE && !out.contains(&class) {
                out.push(class);
            }
        }
        out
    }

    /// The automatic-name stem of `class` into `out` (returns the
    /// length): a core class's own; an extension class's from the
    /// first installed manifest that names one (install order is
    /// policy, like ranks' ties); else devabi's hex default.
    pub fn stem_of(&self, class: u32, out: &mut [u8]) -> usize {
        if devabi::dev_class_is_ext(class) {
            for rec in &self.drivers {
                if rec.manifest.serving_class == class {
                    if let Some(stem) = &rec.manifest.stem {
                        out[..stem.len()].copy_from_slice(stem.as_bytes());
                        return stem.len();
                    }
                }
            }
        }
        devabi::dev_default_stem(class, out)
    }

    /// The instance a catalog id names (any class).
    pub fn by_catalog_id(&self, id: u64) -> Option<Instance> {
        if id & nomad::boot::DEVID_PLATFORM != 0 {
            return self.platform_index(id).map(Instance::Platform);
        }
        if id & devabi::DEV_PROVIDER_BIT != 0 {
            let idx = (id & !devabi::DEV_PROVIDER_BIT) as usize;
            return (idx < self.providers.len()).then_some(Instance::Provider(idx));
        }
        self.devices
            .iter()
            .position(|d| d.info.ecam_id() == id)
            .map(Instance::Pci)
    }

    /// The instance a name stands for: a configured alias first, then
    /// the automatic `<stem><index>` names of every known class.
    pub fn resolve_name(&self, hash: u64) -> Option<(u32, Instance)> {
        for a in &self.aliases {
            if a.hash == hash {
                let inst = *self.instances_of(a.class).get(a.index as usize)?;
                return Some((a.class, inst));
            }
        }
        let mut stem = [0u8; 16];
        let mut name = [0u8; 40];
        for class in self.classes() {
            let n = self.stem_of(class, &mut stem);
            for (i, inst) in self.instances_of(class).into_iter().enumerate() {
                let len = devabi::dev_auto_name_with(&stem[..n], i as u64, &mut name);
                if devabi::dev_name_hash(&name[..len]) == hash {
                    return Some((class, inst));
                }
            }
        }
        None
    }

    /// Registers a provider; returns its index.
    pub fn add_provider(&mut self, rec: ProviderRecord) -> usize {
        self.providers.push(rec);
        self.providers.len() - 1
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

fn apply_strike(
    state: &mut DevState,
    driver: &mut usize,
    failures: &mut u32,
    last_strike: &mut u64,
    max_failures: u32,
    now: u64,
) -> DeathOutcome {
    if now != 0
        && *last_strike != 0
        && now.saturating_sub(*last_strike) > Registry::FAILURE_WINDOW_NS
    {
        *failures = 0;
    }
    *last_strike = now;
    *failures += 1;
    if *failures >= max_failures {
        *state = DevState::Dead;
        *driver = NO_DRIVER;
        DeathOutcome::WentDead
    } else {
        *state = DevState::Present;
        *driver = NO_DRIVER;
        DeathOutcome::Restartable
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::manifest::Manifest;

    fn virtio_blk() -> FunctionInfo {
        FunctionInfo {
            bus: 0,
            device: 2,
            function: 0,
            vendor: 0x1AF4,
            device_id: 0x1001,
            class_code: 0x0100_02,
            revision: 0,
            header_type: 0,
            multi_function: false,
        }
    }

    fn xhci() -> FunctionInfo {
        FunctionInfo {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x8086,
            device_id: 0x1235,
            class_code: 0x0C03_30,
            revision: 0,
            header_type: 0,
            multi_function: false,
        }
    }

    fn bridge() -> FunctionInfo {
        FunctionInfo {
            bus: 0,
            device: 1,
            function: 0,
            vendor: 0x1B36,
            device_id: 0x0008,
            class_code: 0x0604_00,
            revision: 0,
            header_type: 1,
            multi_function: false,
        }
    }

    fn manifest(text: &str) -> Manifest {
        Manifest::parse(text.as_bytes()).expect("the test manifest parses")
    }

    fn registry() -> Registry {
        Registry::from_enumeration(
            alloc::vec![virtio_blk(), xhci(), bridge()],
            |id| (id == virtio_blk().ecam_id()).then_some(0x40),
            3,
        )
    }

    #[test]
    fn the_table_joins_the_walk_with_the_held_authority() {
        let r = registry();
        assert_eq!(r.devices.len(), 3);
        assert_eq!(r.devices[0].dev_cap, 0x40, "the virtio-blk function is delegable");
        assert_eq!(r.devices[1].dev_cap, 0, "xhci: enumerated, no cap held");
        assert_eq!(r.devices[2].state, DevState::Present);
    }

    #[test]
    fn matching_picks_the_smallest_effective_rank() {
        let mut r = registry();
        let exact = r.install(manifest(
            "<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\" rank=\"100\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));
        let _by_class = r.install(manifest(
            "<driver name=\"blk-generic\" exec=\"blk.elf\" rank=\"100\"><match bus=\"pci\" class=\"010002\"/></driver>",
        ));
        let (best, rank) = r.best_match(0).expect("both claim it");
        assert_eq!(best, exact, "the exact rule outranks the class rule");
        assert_eq!(rank, 100);

        // Swap the ranks: the class driver was declared more important.
        let mut r = registry();
        let exact = r.install(manifest(
            "<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\" rank=\"5000\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));
        let by_class = r.install(manifest(
            "<driver name=\"blk-generic\" exec=\"blk.elf\" rank=\"1\"><match bus=\"pci\" class=\"010002\"/></driver>",
        ));
        let (best, rank) = r.best_match(0).expect("both claim it");
        assert_eq!(best, by_class);
        assert_eq!(rank, 1 + crate::manifest::PENALTY_CLASS24);
        assert_ne!(best, exact);
    }

    /// Two controllers of one kind: the refusal of one must not touch the
    /// other, whichever of them got the driver's first record.
    #[test]
    fn a_driver_that_declined_one_of_two_devices_is_not_asked_again() {
        let ahci = |bus| FunctionInfo { bus, class_code: 0x0106_01, ..virtio_blk() };
        for empty in 0..2 {
            let mut r = Registry::from_enumeration(alloc::vec![ahci(1), ahci(2)], |_| Some(0x40), 3);
            r.install(manifest(
                "<driver class=\"block\" name=\"ahci\" exec=\"ahci.elf\"><match bus=\"pci\" class=\"010601\"/></driver>",
            ));
            for device in 0..2 {
                let (driver, _) = r.best_match(device).unwrap();
                r.mark_running(device, driver, 10 + device as u64, 0x50, 0x60);
            }
            let ids = [ahci(1).ecam_id(), ahci(2).ecam_id()];
            assert_eq!(r.note_decline(ids[empty], 1), DeathOutcome::Declined);
            assert_eq!(r.best_match(empty), None);
            assert_eq!(r.best_match_of_class(empty, devabi::DEV_CLASS_BLOCK), None);
            let other = 1 - empty;
            assert_eq!(r.devices[other].state, DevState::Running);
            assert_eq!(r.device_of_task(10 + other as u64), Some(ids[other]));
            // Its restarts take the records there are.
            for task in 20..30 {
                assert_eq!(r.note_death_at(ids[other], task * Registry::FAILURE_WINDOW_NS * 2), DeathOutcome::Restartable);
                let (driver, _) = r.best_match(other).unwrap();
                r.mark_running(other, driver, task, 0x50, 0x60);
                assert_eq!(r.device_of_task(task), Some(ids[other]));
            }
            assert_eq!(r.drivers.len(), 2);
        }
    }

    #[test]
    fn bridges_and_cap_less_devices_never_match() {
        let mut r = registry();
        r.install(manifest(
            "<driver name=\"anything\" exec=\"any.elf\"><match bus=\"pci\" class=\"060400\"/><match bus=\"pci\" id=\"8086:1235\"/><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));
        assert_eq!(r.best_match(2), None, "a bridge is not claimable");
        assert_eq!(r.best_match(1), None, "no held device cap — no spawn");
        // The virtio-blk matches its own rule.
        assert!(r.best_match(0).is_some());
    }

    #[test]
    fn the_typed_ladder_answers_roles_and_never_advertises_a_lie() {
        let mut r = registry();
        // A typed block driver (worse rank) and an untyped one (better
        // rank) both claim the virtio-blk function.
        let untyped = r.install(manifest(
            "<driver name=\"mystery\" exec=\"m.elf\" rank=\"1\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));
        let blk = r.install(manifest(
            "<driver name=\"blk\" exec=\"b.elf\" rank=\"500\" class=\"block\"><match bus=\"pci\" class=\"010002\"/></driver>",
        ));
        // The slot claim takes the untyped one (the plain ladder);
        // the role claim takes the typed one only.
        assert_eq!(r.best_match(0).unwrap().0, untyped);
        assert_eq!(r.best_match_of_class(0, devabi::DEV_CLASS_BLOCK).unwrap().0, blk);
        assert_eq!(r.best_match_of_class(0, devabi::DEV_CLASS_NET), None, "no net driver here");
        // The role column advertises the typed driver's class — the
        // role a CLAIM_CLASS would actually get, never a lie.
        assert_eq!(r.serving_class_of(0), devabi::DEV_CLASS_BLOCK);
        assert_eq!(r.serving_class_of(1), devabi::DEV_CLASS_NONE, "no cap held — no role");
        assert_eq!(r.serving_class_of(2), devabi::DEV_CLASS_NONE, "a bridge serves nothing");

        // Running: the column names the running driver's own class,
        // whatever else is installed.
        r.mark_running(0, blk, 7, 0xA1, 0xB2);
        assert_eq!(r.serving_class_of(0), devabi::DEV_CLASS_BLOCK);
    }

    #[test]
    fn claim_gate_answers_every_state() {
        let mut r = registry();
        r.install(manifest(
            "<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));
        assert_eq!(r.claimable(0x9999), Err(ClaimRefusal::BadDevice));
        assert_eq!(r.claimable(bridge().ecam_id()), Err(ClaimRefusal::NoAuthority(2)));
        assert_eq!(r.claimable(xhci().ecam_id()), Err(ClaimRefusal::NoAuthority(1)));
        let idx = r.claimable(virtio_blk().ecam_id()).expect("present and delegable");
        assert_eq!(idx, 0);

        // Running: the gate hands back the index (a service mint, not
        // a spawn).
        r.mark_running(0, 0, 7, 0xA1, 0xB2);
        assert_eq!(r.claimable(virtio_blk().ecam_id()), Err(ClaimRefusal::Running(0)));
    }

    #[test]
    fn the_supervision_budget_goes_dead_exactly_at_the_strike() {
        let mut r = registry();
        let id = virtio_blk().ecam_id();
        r.install(manifest(
            "<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));
        r.mark_running(0, 0, 7, 0xA1, 0xB2);
        assert_eq!(r.note_death(id), DeathOutcome::Restartable);
        assert_eq!(r.devices[0].state, DevState::Present);
        assert_eq!(r.devices[0].failures, 1);
        assert_eq!(r.drivers[0].proc_cap, 0, "the record forgot the dead task");

        // A restart, then two more strikes: the budget (3) runs out.
        r.mark_running(0, 0, 8, 0xA2, 0xB3);
        r.note_death(id);
        r.note_death(id);
        assert_eq!(r.devices[0].state, DevState::Dead);
        assert_eq!(r.claimable(id), Err(ClaimRefusal::Dead));

        // An unknown id is not a strike.
        assert_eq!(r.note_death(0xFFFF), DeathOutcome::Unknown);
    }

    #[test]
    fn window_separated_strikes_decay_and_close_ones_do_not() {
        let mut r = registry();
        let id = virtio_blk().ecam_id();
        r.install(manifest(
            "<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));

        // A strike at t = 1s (the clock word is ns since boot).
        r.mark_running(0, 0, 7, 0xA1, 0xB2);
        assert_eq!(r.note_death_at(id, 1_000_000_000), DeathOutcome::Restartable);
        assert_eq!(r.devices[0].failures, 1);
        assert_eq!(r.devices[0].last_strike, 1_000_000_000);

        // A restart, then a strike an hour later: the window (60 s)
        // decayed the old one — the count restarts at one.
        r.mark_running(0, 0, 8, 0xA2, 0xB3);
        assert_eq!(r.note_death_at(id, 3_600_000_000_000), DeathOutcome::Restartable);
        assert_eq!(r.devices[0].failures, 1, "an hour-separated strike is fresh");

        // Three close strikes still reach the budget — the decay is a
        // window, not an amnesty.
        r.mark_running(0, 0, 9, 0xA4, 0xB4);
        assert_eq!(r.note_death_at(id, 3_600_000_100_000), DeathOutcome::Restartable);
        r.mark_running(0, 0, 10, 0xA5, 0xB5);
        assert_eq!(r.note_death_at(id, 3_600_000_200_000), DeathOutcome::WentDead);
        assert_eq!(r.devices[0].state, DevState::Dead);
    }

    #[test]
    fn the_timeless_budget_never_decays() {
        let mut r = registry();
        let id = virtio_blk().ecam_id();
        r.install(manifest(
            "<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));
        // The no-clock form: the plain note_death — the strikes pile
        // for the machine's whole life, the old semantics unchanged.
        r.mark_running(0, 0, 7, 0xA1, 0xB2);
        assert_eq!(r.note_death(id), DeathOutcome::Restartable);
        r.mark_running(0, 0, 8, 0xA2, 0xB3);
        assert_eq!(r.note_death(id), DeathOutcome::Restartable);
        r.mark_running(0, 0, 9, 0xA3, 0xB4);
        assert_eq!(r.note_death(id), DeathOutcome::WentDead);
        assert_eq!(r.devices[0].last_strike, 0, "no clock word was ever recorded");
    }

    #[test]
    fn a_planned_release_keeps_the_failure_history() {
        let mut r = registry();
        let id = virtio_blk().ecam_id();
        r.install(manifest(
            "<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        ));
        r.mark_running(0, 0, 7, 0xA1, 0xB2);
        r.note_death(id); // one strike, restartable
        r.mark_running(0, 0, 8, 0xA2, 0xB3);
        r.mark_released(0);
        assert_eq!(r.devices[0].state, DevState::Present);
        assert_eq!(r.devices[0].failures, 1, "the window is the decay, not the lever");
        assert_eq!(r.devices[0].claimer, 0, "the ownership ended with the release");
        assert_eq!(r.drivers[0].claims, 0);

        // The laundering probe: release/claim cycles between strikes
        // do not reset the budget — three deaths reach Dead regardless.
        r.mark_running(0, 0, 9, 0xA3, 0xB4);
        assert_eq!(r.note_death(id), DeathOutcome::Restartable);
        r.mark_running(0, 0, 10, 0xA4, 0xB5);
        r.mark_released(0); // the launderer's lever
        r.mark_running(0, 0, 11, 0xA6, 0xB6);
        assert_eq!(r.note_death(id), DeathOutcome::WentDead, "the strikes survived the release");
        assert_eq!(r.devices[0].state, DevState::Dead);
    }

    #[test]
    fn installed_bars_land_on_their_device_and_only_there() {
        let mut r = registry();
        let id = virtio_blk().ecam_id();
        assert!(r.devices[0].bars.is_empty(), "a fresh table carries no spans");
        r.install_bars(
            id,
            alloc::vec![
                BarSpan { bar: 0, base: 0xF000_1000, size: 4096 },
                BarSpan { bar: 2, base: 0xF400_0000, size: 8192 },
            ],
        );
        assert_eq!(
            r.devices[0].bars,
            alloc::vec![
                BarSpan { bar: 0, base: 0xF000_1000, size: 4096 },
                BarSpan { bar: 2, base: 0xF400_0000, size: 8192 }
            ]
        );
        // A function the walk did not table: a no-op, not a panic.
        r.install_bars(devabi::ecam_id(5, 5, 5), alloc::vec![BarSpan { bar: 0, base: 1, size: 1 }]);
        assert_eq!(r.devices[0].bars.len(), 2);
    }

    #[test]
    fn platform_devices_match_catalog_and_supervision() {
        let mut r = Registry::with_budget(2);
        let rtc_hid = nomad::boot::plat::RTC_CMOS;
        let pid = platform_id(rtc_hid, 0);
        let idx = r.add_platform_device(
            rtc_hid,
            0,
            alloc::vec![PlatResource {
                kind: nomad::boot::RES_IOPORT,
                phys: 0x70,
                len: 2,
                aux: 0x32,
                cap: 0x99,
            }],
        );
        let d = r.install(manifest(
            r#"<driver name="rtc" exec="rtc.elf" class="rtc"><match bus="platform" hid="PNP0B00"/></driver>"#,
        ));
        assert_eq!(r.best_platform_match_of_class(idx, devabi::DEV_CLASS_RTC), Some((d, crate::manifest::RANK_DEFAULT)));
        assert_eq!(r.instances_of(devabi::DEV_CLASS_RTC), alloc::vec![Instance::Platform(idx)]);
        assert_eq!(r.by_catalog_id(pid), Some(Instance::Platform(idx)));

        r.mark_platform_running(idx, d, 42, 0xA42, 0xE42);
        assert_eq!(r.device_of_task(42), Some(pid));
        assert_eq!(r.note_death(pid), DeathOutcome::Restartable);
        assert_eq!(r.platform_devices[idx].state, DevState::Present);
        r.mark_platform_running(idx, d, 43, 0xA43, 0xE43);
        assert_eq!(r.note_death(pid), DeathOutcome::WentDead);
        assert_eq!(r.platform_devices[idx].state, DevState::Dead);
    }
}
