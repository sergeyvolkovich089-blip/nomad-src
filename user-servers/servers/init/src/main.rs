//! SRV.Sys.Init's composition root — the root task's runnable image
//! (`--features boot`, target `x86_64-unknown-none`).
//!
//! The library holds the tested core (plan, spawn, keeper, proto);
//! this file only wires the seed authority to it and runs the loop —
//! the same thin-composition convention every server binary here
//! follows.
//!
//! ## Startup capabilities
//!
//! The kernel installs module 0's seed caps before it starts. Init
//! reads the resource descriptors through BOOT_INFO_QUERY, then asks
//! BOOT_CAP_LOOKUP for the owned cap corresponding to each resource.
//! The root group, own address space and pool have named boot keys.
//!
//! ## The boot set
//!
//! init embeds no server: the kernel seeds it one cap over the boot
//! pack (`BOOT_CAP_PACK`, `/nomad/boot.pak` from the ESP). [`load_plan`]
//! maps it, reads `boot.plan` and resolves every line's files; the
//! grants per role stay here, in code.
//!
//! ## The loop (v1: the keeper)
//!
//! One park point: the **supervision channel** (the root's own
//! channel, created at boot). Every child's fault vector and death
//! word arrives here badged with the child's id — the keeper's whole
//! vocabulary. The `init.service` door (the coordinator's SPAWN/PING/
//! KILL/ENUM plane) is the application round's: serving it needs a
//! second park point (or the loop merge — PORT.md's design note); the
//! protocol itself stays host-pinned in [`proto`]. The root never
//! exits: a dead supervision channel is its own death.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use nomad::abi;
use nomad::boot::{self, ResDesc};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::ipc;
use nomad::SysResult;
use nomad::tranche::{self, Entry};

use srv_init::facts::{self, BootEntry, BootRole, PLAN_MAX};
use srv_init::keeper::{
    decode_supervision, verdict, Child, Children, CrashVerdict, FaultVerdict, Policy, Supervision,
};
use srv_init::plan::SpawnPlan;
use srv_init::spawn::{self, SpawnAuthority, SpawnError, Spawned, SupervisorSys};

use nomad::loader::LoaderSys;

// ---------------------------------------------------------------------------
// The loud failure
// ---------------------------------------------------------------------------

/// Fail-fast: the root has no keeper (a task cannot be its own), so a
/// broken assumption is a loud fault — the ring keeps the words, the
/// fault kills the root, and the machine's userspace dies with it
/// (PORT.md: the kernel has no panic relay for module 0's death).
#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"init: panic");
    if let Some(loc) = info.location() {
        // The line's numbers, hex-packed (the ring's 32-byte budget).
        let mut tag: [u8; 32] = *b"init: panic at line=XXXX........";
        hex_into(&mut tag[21..25], loc.line() as u64);
        nomad::log::log(&tag);
    }
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

/// Writes `v` as lowercase hex into `out`, right-aligned (the low
/// digits for a short slice — the renderer every server's boot tags
/// share).
fn hex_into(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = DIGITS[((v >> ((n - 1 - i) * 4)) & 0xF) as usize];
    }
}

/// One boot-log line from a fixed 32-byte template (no formatting at
/// boot; the ring's budget is the discipline).
fn say(tag: &[u8]) {
    let mut line = [0u8; 32];
    let n = tag.len().min(32);
    line[..n].copy_from_slice(&tag[..n]);
    nomad::log::log(&line);
}

// ---------------------------------------------------------------------------
// The resource table (BOOT_INFO_QUERY into a static buffer)
// ---------------------------------------------------------------------------

/// The resource-table buffer's capacity (a generous machine: the
/// table holds the chipset spans plus one entry per PCI BAR).
const RES_MAX: usize = 64;

/// The scanned table. Single-threaded by construction (the root's one
/// context); the static avoids an allocator in the boot binary.
static mut RES_TABLE: [ResDesc; RES_MAX] = [ResDesc::ZERO; RES_MAX];
static mut RES_COUNT: usize = 0;

/// Reads the whole resource table (index selectors until the selection
/// comes back empty). Returns how many descriptors landed.
fn scan_resource_table() -> usize {
    // SAFETY: the boot path is single-threaded; the buffer is the
    // process's own .bss (addr_of_mut is safe; the raw-pointer
    // arithmetic below carries the unsafe).
    let (table, count) = (
        core::ptr::addr_of_mut!(RES_TABLE) as *mut u8,
        core::ptr::addr_of_mut!(RES_COUNT),
    );
    let mut n = 0usize;
    while n < RES_MAX {
        let sel = boot::index_selector(n);
        let size = match boot::query_size(sel) {
            SysResult::Ok(bytes) => bytes,
            SysResult::Err(_) => break,
        };
        if size == 0 {
            break; // past the table's end
        }
        // SAFETY: `table` covers RES_MAX descriptors; one descriptor
        // (48 bytes) fits by the capacity check.
        let dst = unsafe { core::slice::from_raw_parts_mut(table.add(n * boot::RES_DESC_SIZE), boot::RES_DESC_SIZE) };
        match boot::query_into(sel, dst) {
            SysResult::Ok(copied) if copied >= boot::RES_DESC_SIZE => n += 1,
            _ => break,
        }
    }
    // SAFETY: the single writer (this function) just finished.
    unsafe { *count = n };
    n
}

/// The scanned table as a slice (the discovery's read-only view).
fn resource_table() -> &'static [ResDesc] {
    // SAFETY: written once by `scan_resource_table` before any read;
    // no writer exists afterwards.
    unsafe {
        let count = core::ptr::addr_of!(RES_COUNT).read();
        core::slice::from_raw_parts(core::ptr::addr_of!(RES_TABLE) as *const ResDesc, count)
    }
}

/// The root's own cap of one resource-table record (BOOT_CAP_LOOKUP by
/// the descriptor's key). PCI functions are not in the table: SRV.Dev
/// walks ECAM and claims their BARs and lines itself.
fn resource_cap(descriptor: &ResDesc) -> Option<CapHandle> {
    boot::lookup_resource(descriptor)
}

// ---------------------------------------------------------------------------
// The boot pack and its plan
// ---------------------------------------------------------------------------

/// Where init maps the boot pack (read-only, for life): far above the
/// loader's arena and the scratch windows.
const PACK_VA: u64 = 0x0000_0040_0000_0000;

static mut PACK: Option<bootpak::Pack<'static>> = None;
static mut PLAN: [BootEntry; PLAN_MAX] = [BootEntry::EMPTY; PLAN_MAX];
static mut PLAN_LEN: usize = 0;

/// The raised plan (empty before [`load_plan`]).
fn plan() -> &'static [BootEntry] {
    // SAFETY: written once by `load_plan` on the single boot thread
    // before any reader runs; never written again.
    unsafe {
        let len = core::ptr::addr_of!(PLAN_LEN).read();
        core::slice::from_raw_parts(core::ptr::addr_of!(PLAN) as *const BootEntry, len)
    }
}

/// One pack file by name.
fn pack_file(name: &str) -> Option<&'static [u8]> {
    // SAFETY: as `plan` — written once before readers.
    let pack = unsafe { core::ptr::addr_of!(PACK).read() }?;
    pack.find(name).map(|f| f.data)
}

/// A pack file as the child's own read-only window: a slice of the pack's
/// cap, not a copy (a root volume is tens of megabytes).
fn pack_slice(file: &[u8]) -> Option<Entry> {
    let cap = boot::lookup_seed(abi::BOOT_CAP_PACK)?;
    // Pack files start on a page, and the cap spans whole pages.
    let at = file.as_ptr() as usize - PACK_VA as usize;
    let span = file.len().next_multiple_of(4096);
    let SysResult::Ok(slice) = nomad::mem::mem_slice_at(cap, CapKind::Owned, at, span) else { return None };
    Some(Entry {
        kind: tranche::ROLE_MEMORY_DISK | tranche::GRANT_FROM_REF,
        handle: slice as u64,
        badge: file.len() as u64,
        aux: (span / 4096) as u64,
    })
}

/// "init: <what> <name>" in one log line (names cut to fit).
fn say_named(what: &[u8], name: &str) {
    let mut line = [b' '; 32];
    let mut n = 0;
    for &b in b"init: ".iter().chain(what).chain(b" ").chain(name.as_bytes()) {
        if n == line.len() {
            break;
        }
        line[n] = b;
        n += 1;
    }
    nomad::log::log(&line);
}

/// Maps the boot pack and resolves its plan. A missing pack or plan is
/// an empty boot set (loud), a bad line skips that line only (loud).
fn load_plan(self_as: CapHandle) -> usize {
    let Some(cap) = boot::lookup_seed(abi::BOOT_CAP_PACK) else {
        say(b"init: no boot pack (BOOT.PAK)");
        return 0;
    };
    if let SysResult::Err(_) =
        nomad::mem::mem_map(cap, CapKind::Owned, self_as, CapKind::Owned, PACK_VA as usize, Rights::READ)
    {
        say(b"init: boot pack map refused");
        return 0;
    }
    // SAFETY: the mapping covers at least the header page (the loader
    // validated the pack; its length rides the header).
    let total = unsafe {
        let header = core::slice::from_raw_parts(PACK_VA as *const u8, bootpak::HEADER_LEN);
        u64::from_le_bytes(header[16..24].try_into().unwrap()) as usize
    };
    // SAFETY: the kernel's cap spans `total` rounded up to pages — the
    // whole pack, mapped read-only for init's life.
    let bytes: &'static [u8] = unsafe { core::slice::from_raw_parts(PACK_VA as *const u8, total) };
    let pack = match bootpak::Pack::open(bytes) {
        Ok(p) => p,
        Err(_) => {
            say(b"init: boot pack corrupt");
            return 0;
        }
    };
    // SAFETY: the single boot thread, before any reader.
    unsafe { core::ptr::addr_of_mut!(PACK).write(Some(pack)) };
    let Some(text) = pack.find(bootpak::PLAN).and_then(|f| core::str::from_utf8(f.data).ok()) else {
        say(b"init: boot pack has no plan");
        return 0;
    };
    let mut n = 0usize;
    for line in text.lines() {
        let parsed = match facts::parse_plan_line(line) {
            Ok(Some(l)) => l,
            Ok(None) => continue,
            Err(_) => {
                say_named(b"plan line refused:", line);
                continue;
            }
        };
        if n == PLAN_MAX {
            say(b"init: plan past PLAN_MAX");
            break;
        }
        let Some(image) = pack.find(parsed.image).map(|f| f.data) else {
            say_named(b"no image", parsed.image);
            continue;
        };
        let facts = match parsed.facts {
            None => None,
            Some(name) => match pack.find(name) {
                Some(f) => Some(f.data),
                None => {
                    say_named(b"no facts", name);
                    continue;
                }
            },
        };
        if let Some(missing) = parsed.modules.split(',').filter(|m| !m.is_empty()).find(|m| pack.find(m).is_none()) {
            say_named(b"no module", missing);
            continue;
        }
        let disk = parsed.disk.and_then(|name| pack.find(name)).map(|f| f.data);
        if let Some(name) = parsed.disk.filter(|_| disk.is_none()) {
            say_named(b"no disk", name);
            continue;
        }
        let entry = BootEntry {
            name: parsed.name,
            role: parsed.role,
            prio: parsed.prio,
            image,
            facts,
            modules: parsed.modules,
            disk,
            install: parsed.install,
        };
        // SAFETY: the single boot thread, before any reader.
        unsafe { (*core::ptr::addr_of_mut!(PLAN))[n] = entry };
        n += 1;
    }
    // SAFETY: as above.
    unsafe { core::ptr::addr_of_mut!(PLAN_LEN).write(n) };
    n
}

// ---------------------------------------------------------------------------
// The discovered world
// ---------------------------------------------------------------------------

/// One discovered seed span (a frame range plus its geometry).
#[derive(Clone, Copy)]
struct Span {
    cap: CapHandle,
    /// The span's physical base (the tranche badge word).
    phys: u64,
    /// The span's page count (the tranche aux word).
    pages: u64,
}

/// The most important priority a program from the disk may ask for: the
/// real-time classes (below 96, kernel/NOTES.md) are for the servers init
/// raises. One thread at priority 0 would take four fifths of a CPU from
/// everything else.
const LAUNCHED_BEST_PRIO: u64 = 96;

/// The groups of what the managers start at run time, kept across their
/// restarts. The limits sit on the common parent, which nobody but init
/// holds: a manager could lift its own group's limits, not that one's.
struct Launched {
    /// SRV.Exec's: the applications.
    apps: CapHandle,
    /// SRV.Dev's: the drivers.
    drivers: CapHandle,
}

impl Launched {
    fn create(root: CapHandle) -> Result<Self, u32> {
        let child_of = |parent| checked(nomad::task_group::task_group_create(parent, CapKind::Owned)).map(CapHandle);
        let bound = child_of(root)?;
        checked(nomad::task_group::task_group_limit(bound, CapKind::Owned, abi::TG_QUOTA_PRIO, LAUNCHED_BEST_PRIO))?;
        Ok(Self { apps: child_of(bound)?, drivers: child_of(bound)? })
    }
}

/// Everything the boot and the keeper run on.
struct World {
    group: CapHandle,
    /// `None`: the kernel refused the groups, and the managers that start
    /// programs do not run (never in the root group instead).
    launched: Option<Launched>,
    self_as: CapHandle,
    pool: Option<CapHandle>,
    /// The root's supervision channel (created, owned): every child's
    /// fault vector and death word lands here.
    supervision: CapHandle,
    hpet: Option<Span>,
    ecam: Option<Span>,
    ecam_bus_lo: u8,
    timer_irq: Option<(CapHandle, u64)>,
    /// The raised children's doorbell channels, by boot-set index
    /// (the service doors' mint sources — the spawner keeps every
    /// endpoint, the composition mints the clients' sender refs). One
    /// per boot-set entry.
    doors: [Option<CapHandle>; PLAN_MAX],
    /// Each raised child's own task group, by boot-set index (a child of
    /// the root group, kept across restarts): `TASK_GROUP_KILL` on it
    /// takes every thread of the server, not just the main one the
    /// binds name — a crashed server with worker threads used to live
    /// on, holding its caps. `None`: the child runs in the root group
    /// (the subgroup could not be made).
    groups: [Option<CapHandle>; PLAN_MAX],
    /// Platform devices (devid with the platform bit): every record,
    /// matched to drivers by PnP-ID — never by address.
    platform: [Option<PlatRes>; MAX_PLATFORM],
    /// The boot framebuffer (the `RES_FB` record: the root's REF, the
    /// geometry flags word, the span's pages) — the console's grant.
    framebuffer: Option<(CapHandle, u64, u64)>,
    /// The kernel's log ring (`BOOT_CAP_LOG`) and its page count.
    log_ring: Option<(CapHandle, u64)>,
    children: Children,
    policy: Policy,
    /// srv-acpi's interrupt line (the SCI), once it has asked for it.
    acpi_line: Option<u32>,
    /// How many windows srv-acpi may still ask for this boot.
    acpi_windows_left: u32,
    /// srv-acpi's command lane (a sender it gave away), once it opened it.
    acpi_cmd: Option<CapHandle>,
    /// Who waits for the volumes to be on their media ([`ask_sync`]):
    /// srv-acpi and the power role.
    sync_asks: [Option<CapHandle>; 2],
    /// The next child's supervision badge (nonzero, never reused).
    next_badge: u64,
}

/// Resolves the root's seed caps and device resources by their boot keys.
fn discover_world() -> Option<World> {
    let group = boot::lookup_seed(abi::BOOT_CAP_ROOT_GROUP)?;
    let self_as = boot::lookup_seed(abi::BOOT_CAP_SELF_AS)?;
    let table = resource_table();
    let pool = boot::lookup_seed(abi::BOOT_CAP_ROOT_POOL);

    let span_of = |badge: u64| -> Option<Span> {
        let d = table
            .iter()
            .find(|d| d.badge == badge && d.kind == boot::RES_MMIO)?;
        Some(Span {
            cap: resource_cap(d)?,
            phys: d.phys,
            pages: d.len.div_ceil(0x1000),
        })
    };
    let hpet = span_of(boot::badge::HPET);
    let ecam = span_of(boot::badge::ECAM);
    let ecam_bus_lo = table.iter().find(|d| d.badge == boot::badge::ECAM).map_or(0, |d| (d.flags >> 48) as u8);

    // HPET's legacy replacement line follows the MADT IRQ0 override.
    let timer_irq = table.iter()
        .find(|d| d.kind == boot::RES_IRQ && d.badge == boot::badge::HPET)
        .and_then(|d| Some((resource_cap(d)?, d.phys)));

    // The supervision channel: the root's own receiver.
    let supervision = match ipc::ipc_channel_create(spawn::DOORBELL_CAPACITY) {
        SysResult::Ok(h) => CapHandle(h),
        SysResult::Err(_) => CapHandle(0), // the keeper loop's own loud death
    };

    // Platform devices: every record with the platform devid bit, its
    // own boot cap beside it. The roles' drivers find their windows by
    // PnP-ID here (`BootRole::Platform`), the addresses stay the
    // firmware's word.
    let mut platform: [Option<PlatRes>; MAX_PLATFORM] = [None; MAX_PLATFORM];
    let mut plat_n = 0usize;
    for d in table {
        let Some((eisa, uid)) = d.platform() else { continue };
        let Some(cap) = resource_cap(d) else { continue };
        if plat_n == MAX_PLATFORM {
            say(b"init: platform records past budget");
            break;
        }
        platform[plat_n] = Some(PlatRes {
            eisa,
            uid,
            kind: d.kind,
            cap,
            phys: d.phys,
            len: d.len,
            aux: d.plat_aux(),
        });
        plat_n += 1;
    }

    // The boot framebuffer: one RES_FB record when the firmware had GOP.
    let framebuffer = table
        .iter()
        .find(|d| d.kind == boot::RES_FB)
        .and_then(|d| {
            // aux: the span's pages, the height in rows above bit 32.
            let pitch = (d.flags >> boot::RES_FB_PITCH_SHIFT) & 0xFFFF;
            let rows = if pitch == 0 { 0 } else { d.len / (pitch * 4) };
            resource_cap(d).map(|cap| (cap, d.flags, d.len.div_ceil(0x1000) | rows << 32))
        });

    let launched = Launched::create(group);
    if let Err(code) = launched {
        let mut msg = *b"init: app groups refused XXXX";
        hex_into(&mut msg[25..29], u64::from(code));
        say(&msg);
    }

    Some(World {
        group,
        launched: launched.ok(),
        self_as,
        pool,
        supervision,
        hpet,
        ecam,
        ecam_bus_lo,
        timer_irq,
        doors: [const { None }; PLAN_MAX],
        groups: [const { None }; PLAN_MAX],
        platform,
        framebuffer,
        log_ring: boot::lookup_seed(abi::BOOT_CAP_LOG).map(|c| (c, 128)),
        children: Children::new(),
        policy: Policy::default(),
        acpi_line: None,
        acpi_windows_left: ACPI_WINDOWS_MAX,
        acpi_cmd: None,
        sync_asks: [None; 2],
        next_badge: 1,
    })
}

// ---------------------------------------------------------------------------
// The kernel-effect seam: the spawn path's syscalls (LoaderSys +
// SupervisorSys over the vendored nomad wrappers)
// ---------------------------------------------------------------------------

/// The real adapter: nomad syscalls against the root's own owned seed
/// caps (the one process the kernel provisions directly — every kind
/// below is `Owned`, unlike the tranche-conveyed refs a spawned server
/// holds).
struct RealSys {
    auth_group: CapHandle,
    pool: CapHandle,
    self_as: CapHandle,
}

fn checked(res: SysResult) -> Result<usize, u32> {
    match res {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(c) => Err(c),
    }
}

impl LoaderSys for RealSys {
    fn as_create(&mut self, group: CapHandle) -> Result<CapHandle, u32> {
        checked(nomad::mem::as_create(group, CapKind::Owned)).map(CapHandle)
    }

    fn anon_window(&mut self, va: u64, len: u64) -> Result<(), u32> {
        let rw = Rights::READ.union(Rights::WRITE);
        checked(nomad::mem::mem_anon(self.pool, CapKind::Owned, self.self_as, CapKind::Owned, va as usize, len as usize, rw))
            .map(|_| ())
    }

    fn anon_into_child(&mut self, as_cap: CapHandle, va: u64, len: u64, rights: Rights) -> Result<(), u32> {
        checked(nomad::mem::mem_anon(self.pool, CapKind::Owned, as_cap, CapKind::Owned, va as usize, len as usize, rights))
            .map(|_| ())
    }

    fn move_into_child(&mut self, win: u64, as_cap: CapHandle, va: u64, len: u64, rights: Rights) -> Result<(), u32> {
        checked(nomad::mem::mem_move_all(
            self.self_as,
            CapKind::Owned,
            as_cap,
            CapKind::Owned,
            win as usize,
            va as usize,
            len as usize,
            rights,
        ))
        .map(|_| ())
    }

    fn unmap_window(&mut self, va: u64, len: u64) -> Result<(), u32> {
        checked(nomad::mem::mem_unmap(self.self_as, va as usize, len as usize)).map(|_| ())
    }

    fn window_slice(&mut self, va: u64, len: u64) -> &'static mut [u8] {
        // SAFETY: the loader's contract — `va..va+len` is a live
        // window this adapter just mapped (map_window), exclusive to
        // the loader for the call's duration.
        unsafe { core::slice::from_raw_parts_mut(va as *mut u8, len as usize) }
    }

    fn mint_into(
        &mut self,
        child_as: CapHandle,
        src: CapHandle,
        src_kind: CapKind,
        rights: Rights,
        badge: u64,
    ) -> Result<u64, u32> {
        checked(nomad::cap::cap_mint_into(
            child_as,
            CapKind::Owned,
            src,
            src_kind,
            rights,
            badge as usize,
        ))
        .map(|h| h as u64)
    }

    fn task_create(&mut self, as_cap: CapHandle) -> Result<CapHandle, u32> {
        checked(nomad::task::task_create(as_cap, CapKind::Owned)).map(CapHandle)
    }

    fn task_ctx_create(&mut self, tcb: CapHandle, prio: usize) -> Result<CapHandle, u32> {
        checked(nomad::task::task_ctx_create(tcb, CapKind::Owned, prio)).map(CapHandle)
    }

    fn task_ctx_regs(
        &mut self,
        ctx: CapHandle,
        entry: u64,
        stack: u64,
        arg0: u64,
        arg1: u64,
    ) -> Result<(), u32> {
        checked(nomad::task::task_ctx_regs(
            ctx,
            CapKind::Owned,
            entry as usize,
            stack as usize,
            arg0 as usize,
            arg1 as usize,
        ))
        .map(|_| ())
    }

    fn task_tls(&mut self, ctx: CapHandle, tp: u64) -> Result<(), u32> {
        checked(nomad::task::task_tls(ctx, CapKind::Owned, tp as usize)).map(|_| ())
    }

    fn task_start(&mut self, ctx: CapHandle) -> Result<(), u32> {
        checked(nomad::task::task_start(ctx, CapKind::Owned)).map(|_| ())
    }

    fn mem_protect(&mut self, as_cap: CapHandle, va: u64, len: u64, rights: Rights) -> Result<(), u32> {
        checked(nomad::mem::mem_protect(as_cap, va as usize, len as usize, rights))
            .map(|_| ())
    }
}

impl SupervisorSys for RealSys {
    fn channel_create(&mut self, capacity: usize) -> Result<CapHandle, u32> {
        checked(ipc::ipc_channel_create(capacity)).map(CapHandle)
    }

    fn channel_destroy(&mut self, chan: CapHandle) -> Result<(), u32> {
        checked(nomad::cap::cap_destroy_owned(chan)).map(|_| ())
    }

    fn task_kill(&mut self, ctx: CapHandle) -> Result<(), u32> {
        checked(nomad::task::task_kill(ctx, CapKind::Owned)).map(|_| ())
    }

    fn fault_bind(&mut self, ctx: CapHandle, target: CapHandle, badge: u64) -> Result<(), u32> {
        checked(nomad::task::task_fault_bind(
            ctx,
            CapKind::Owned,
            target,
            CapKind::Owned,
            badge as usize,
        ))
        .map(|_| ())
    }

    fn exit_bind(&mut self, ctx: CapHandle, target: CapHandle, badge: u64) -> Result<(), u32> {
        checked(nomad::task::task_exit_bind(
            ctx,
            CapKind::Owned,
            target,
            CapKind::Owned,
            badge as usize,
        ))
        .map(|_| ())
    }
}

// ---------------------------------------------------------------------------
// The boot: raise the bundle
// ---------------------------------------------------------------------------

/// The birthright grants for one boot-set entry (source handles are
/// the root's own seed caps; the loader mints them into the child,
/// narrowed by role). `None` when the entry's span is missing from the
/// machine — a loud skip, never a guess.
fn grants_for(world: &World, badge: u64, entry: &facts::BootEntry) -> Option<alloc_less::GrantList> {
    let pool = world.pool?;
    let role = entry.role;
    let mut grants = alloc_less::GrantList::new();
    let mut n = 0;
    // Past the tranche page's capacity the list marks itself overflowed
    // and the child is refused below — never truncated, never a panic.
    let push = |grants: &mut alloc_less::GrantList, n: &mut usize, e: Entry| {
        grants.push(e);
        *n += 1;
    };
    // The parent lane: the child reports to the root through this ref
    // (its badge is the child's identity — the doorbell-badge rule).
    push(
        &mut grants,
        &mut n,
        Entry {
            kind: tranche::ROLE_PARENT,
            handle: world.supervision.0 as u64,
            badge,
            aux: 0,
        },
    );
    push(
        &mut grants,
        &mut n,
        Entry {
            // The device manager re-derives its pool for every driver
            // it spawns (the load purse, the DMA fund): a delegable
            // grant. Every other child just draws.
            kind: if matches!(role, BootRole::Dev | BootRole::Console | BootRole::Login | BootRole::SmokeAuth) {
                tranche::ROLE_POOL | tranche::GRANT_DELEGATE
            } else {
                tranche::ROLE_POOL
            },
            handle: pool.0 as u64,
            badge: 0,
            aux: 0,
        },
    );
    match role {
        BootRole::Timer => {
            if let Some(rtc) = door_of(world, BootRole::Platform { hid: boot::plat::RTC_CMOS }) {
                push(&mut grants, &mut n, service_grant(rtc, platabi::RTC_SERVICE_BRAND, 0));
            }
            let hpet = world.hpet?;
            let (irq, gsi) = world.timer_irq?;
            push(
                &mut grants,
                &mut n,
                Entry {
                    kind: tranche::ROLE_MMIO,
                    handle: hpet.cap.0 as u64,
                    badge: hpet.phys,
                    aux: hpet.pages,
                },
            );
            push(
                &mut grants,
                &mut n,
                Entry {
                    kind: tranche::ROLE_IRQ,
                    handle: irq.0 as u64,
                    badge: gsi,
                    aux: 0,
                },
            );
        }
        BootRole::Dev => {
            // The device manager's authority: the root task group
            // (RESOURCE_CLAIM of the PCI BARs and lines), the drivers'
            // own group (their AS_CREATE) and the whole ECAM window (the
            // walk, the DEVICE_REGISTER gate, the drivers' function
            // pages). No window — no PCI on this machine: a loud skip.
            push(
                &mut grants,
                &mut n,
                Entry {
                    kind: tranche::ROLE_GROUP,
                    handle: world.group.0 as u64,
                    badge: 0,
                    aux: 0,
                },
            );
            push(
                &mut grants,
                &mut n,
                Entry {
                    kind: tranche::ROLE_GROUP,
                    handle: world.launched.as_ref()?.drivers.0 as u64,
                    badge: tranche::GROUP_BADGE_CHILDREN,
                    aux: 0,
                },
            );
            let ecam = world.ecam?;
            push(
                &mut grants,
                &mut n,
                Entry {
                    // Delegable: Dev slices one function page per
                    // driver out of it (MEM_SLICE wants MINT, the mint
                    // into the child TRANSFER).
                    kind: tranche::ROLE_MMIO | tranche::GRANT_DELEGATE,
                    handle: ecam.cap.0 as u64,
                    badge: ecam.phys,
                    aux: tranche::ecam_aux(ecam.pages, world.ecam_bus_lo, 0),
                },
            );
            // The manifests and the driver images (`devf`): SRV.FS
            // rides earlier in the boot order — a missing door is a
            // wiring bug, refused loudly.
            let fs_door = door_of(world, BootRole::SrvFs)?;
            push(&mut grants, &mut n, service_grant(fs_door, devabi::DEV_BRAND_FS, 0));
            // The FS media lane Dev re-grants (WRITE only) to the
            // drivers whose manifest says `<media/>`: storage
            // controllers announce their media to SRV.FS. Delegable —
            // Dev holds it only to mint it onward.
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE,
                ..service_grant(fs_door, fs::FS_MEDIA_BRAND, 0)
            });
            // The failure budget's decay clock — optional.
            // Delegable: Dev also mints it onward to the drivers whose
            // manifest says `<grant service="timer"/>` (7.11).
            if let Some(timer_door) = door_of(world, BootRole::Timer) {
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE,
                    ..service_grant(timer_door, timerabi::TIMER_SERVICE_BRAND, 0)
                });
            }
            // The platform providers Init spawned: the catalog serves
            // them next to the PCI functions (`rtc0`, `power0`).
            // Delegable — Dev mints every client cap from the door
            // (MINT) — and badged with the clients' brand (the kernel
            // keeps it through Dev's mints); aux = the provider flag |
            // the class.
            for (hid, class, brand) in [
                (boot::plat::RTC_CMOS, devabi::DEV_CLASS_RTC, platabi::RTC_SERVICE_BRAND),
                (boot::plat::ACPI_POWER, devabi::DEV_CLASS_POWER, platabi::POWER_SERVICE_BRAND),
                (boot::plat::PS2_KBD, devabi::DEV_CLASS_INPUT, inputabi::ps2::SOURCE_BRAND),
            ] {
                if let Some(door) = door_of(world, BootRole::Platform { hid }) {
                    let mut entry = service_grant(
                        door,
                        brand,
                        devabi::DEV_GRANT_PROVIDER | class as u64,
                    );
                    entry.kind |= tranche::GRANT_DELEGATE;
                    push(&mut grants, &mut n, entry);
                }
            }
            // The config page: the manifest paths and the claim door's
            // brands — required (without it Dev knows no driver).
            let facts = facts_page(pool, world.self_as, entry.facts?)?;
            push(
                &mut grants,
                &mut n,
                Entry {
                    kind: tranche::ROLE_CONFIG,
                    handle: facts.0 as u64,
                    badge: 0,
                    aux: 1,
                },
            );
            // Delegate platform resources not already driven directly by init.
            let mut plat_buf = [0u8; 4096];
            let mut plat_count = 0usize;
            for r in world.platform.iter().flatten() {
                let init_driven = plan()
                    .iter()
                    .any(|e| matches!(e.role, BootRole::Platform { hid } if hid == r.eisa));
                if init_driven {
                    continue;
                }
                let kind = match r.kind {
                    boot::RES_IOPORT => tranche::ROLE_IOPORT,
                    boot::RES_MMIO => tranche::ROLE_MMIO,
                    boot::RES_IRQ => tranche::ROLE_IRQ,
                    _ => continue,
                };
                if n + 2 > GRANTS_MAX || 16 + (plat_count + 1) * 32 > plat_buf.len() {
                    break;
                }
                let span = if r.kind == boot::RES_MMIO { r.len.div_ceil(0x1000) } else { r.len };
                push(
                    &mut grants,
                    &mut n,
                    Entry {
                        kind: kind | tranche::GRANT_DELEGATE,
                        handle: r.cap.0 as u64,
                        badge: r.phys,
                        aux: span | (u64::from(r.aux) << tranche::PLAT_AUX_SHIFT),
                    },
                );
                let off = 16 + plat_count * 32;
                plat_buf[off..off + 4].copy_from_slice(&r.eisa.to_le_bytes());
                plat_buf[off + 4..off + 6].copy_from_slice(&r.uid.to_le_bytes());
                plat_buf[off + 6] = r.kind as u8;
                plat_buf[off + 8..off + 10].copy_from_slice(&r.aux.to_le_bytes());
                plat_buf[off + 16..off + 24].copy_from_slice(&r.phys.to_le_bytes());
                plat_buf[off + 24..off + 32].copy_from_slice(&r.len.to_le_bytes());
                plat_count += 1;
            }
            if plat_count > 0 {
                plat_buf[0..4].copy_from_slice(b"PLAT");
                plat_buf[4..8].copy_from_slice(&(plat_count as u32).to_le_bytes());
                if let Some(plat_frame) = facts_page(pool, world.self_as, &plat_buf[..16 + plat_count * 32]) {
                    push(
                        &mut grants,
                        &mut n,
                        Entry {
                            kind: tranche::ROLE_MODULE,
                            handle: plat_frame.0 as u64,
                            badge: 0,
                            aux: 1,
                        },
                    );
                }
            }
        }
        BootRole::SrvNet => {
            // The module facts page (the static address plan): a fresh
            // pool frame carrying the bundled VarTable. A plan line
            // without `facts=` leaves the stack to DHCPv4.
            if let Some(names) = entry.facts {
                let facts = facts_page(pool, world.self_as, names)?;
                push(
                    &mut grants,
                    &mut n,
                    Entry {
                        kind: tranche::ROLE_MODULE,
                        handle: facts.0 as u64,
                        badge: 0,
                        aux: 1,
                    },
                );
            }
            // SRV.Dev's door (`devs`): CLAIM_CLASS(net) spawns the
            // NIC driver. The boot order raises dev before srv-net; a
            // missing door leaves srv-net's own claim refusal as the
            // honest word.
            if let Some(dev_door) = door_of(world, BootRole::Dev) {
                push(&mut grants, &mut n, service_grant(dev_door, devabi::DEV_BRAND_SERVICE, 0));
            }
            // Where the interface's configuration is kept.
            if let Some(fs_door) = door_of(world, BootRole::SrvFs) {
                push(&mut grants, &mut n, service_grant(fs_door, fs::FS_NET_BRAND, 0));
            }
        }
        BootRole::SrvFs => {
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_FS_SESSION_MINT | tranche::GRANT_DELEGATE,
                handle: 0,
                badge: 0,
                aux: 0,
            });
            // The FS chain's own server (the attribute round's wiring):
            // the timer door — optional, the same honest degrade
            // srv-net's own timer grant carries (the synthetic tick
            // stands in). The root ConstFs carries the default mount
            // table and /tmp RamFs carries writable scratch files.
            if let Some(timer_door) = door_of(world, BootRole::Timer) {
                push(&mut grants, &mut n, service_grant(timer_door, timerabi::TIMER_SERVICE_BRAND, 0));
            }
            // The boot files (the srv-fs mode-1 world): the config page
            // names them (`fs.file.N`/`fs.len.N`), one READ|MAP module
            // window per file follows in the same order. An entry
            // without files serves the bundled mount table alone. Every
            // file adds a row, so this table takes the pages it needs.
            if let Some(names) = entry.facts {
                let (facts, pages) = module_frames(pool, world.self_as, names)?;
                push(
                    &mut grants,
                    &mut n,
                    Entry {
                        kind: tranche::ROLE_CONFIG,
                        handle: facts.0 as u64,
                        badge: 0,
                        aux: pages,
                    },
                );
                for name in entry.modules.split(',').filter(|m| !m.is_empty()) {
                    if n == GRANTS_MAX {
                        return None; // a file past the budget: refuse, never truncate
                    }
                    let bytes = pack_file(name)?;
                    let (frame, pages) = module_frames(pool, world.self_as, bytes)?;
                    push(
                        &mut grants,
                        &mut n,
                        Entry {
                            kind: tranche::ROLE_MODULE,
                            handle: frame.0 as u64,
                            badge: 0,
                            aux: pages,
                        },
                    );
                }
            }
            if let Some(image) = entry.disk {
                push(&mut grants, &mut n, pack_slice(image)?);
            }
        }
        BootRole::Usb => {
            let door = door_of(world, BootRole::SrvFs)?;
            for grant in usb_grants(world)? {
                push(&mut grants, &mut n, grant);
            }
            push(&mut grants, &mut n, service_grant(door, fs::FS_MEDIA_BRAND, 0));
        }
        BootRole::SrvPerm => {
            // The authorization server's config page — REQUIRED (the
            // gate's own reader refuses a tranche without it; an entry
            // without a facts page refuses its grant loudly, never
            // spawns a server that cannot boot).
            let facts = facts_page(pool, world.self_as, entry.facts?)?;
            push(
                &mut grants,
                &mut n,
                Entry {
                    kind: tranche::ROLE_CONFIG,
                    handle: facts.0 as u64,
                    badge: 0,
                    aux: 1,
                },
            );
        }
        BootRole::SrvKeys => {
            // The keyring server's facts page — the `perm.*` words (the
            // gate's mode and the system key). Optional here: without
            // one the server runs the documented defaults.
            if let Some(facts) = entry.facts {
                let facts = facts_page(pool, world.self_as, facts)?;
                push(
                    &mut grants,
                    &mut n,
                    Entry { kind: tranche::ROLE_CONFIG, handle: facts.0 as u64, badge: 0, aux: 1 },
                );
            }
            // The doorbell's mint: the verification workers wake the
            // loop through a sender of its own doorbell.
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_DOOR_MINT | tranche::GRANT_DELEGATE,
                handle: 0,
                badge: 0,
                aux: 0,
            });
        }
        BootRole::SrvPkg => {
            let fs_door = door_of(world, BootRole::SrvFs)?;
            push(&mut grants, &mut n, service_grant(fs_door, fs::FS_PKG_BRAND, 0));
            // Without SRV.Keys nobody could say whose a package is.
            let keys_door = door_of(world, BootRole::SrvKeys)?;
            push(&mut grants, &mut n, service_grant(keys_door, keysabi::KEYS_SERVICE_BRAND, 0));
            // The senders its worker and SRV.Keys wake it with.
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_DOOR_MINT | tranche::GRANT_DELEGATE,
                handle: 0,
                badge: 0,
                aux: 0,
            });
        }
        BootRole::SrvExec => {
            // The application loader: the applications' group (the
            // children's `AS_CREATE` authority — the loader mints the
            // child its own ref, rights by role; not the root group,
            // which claims hardware) and SRV.Perm's door under the
            // gate's `pgsv` brand (the consult's lane).
            push(
                &mut grants,
                &mut n,
                Entry {
                    kind: tranche::ROLE_GROUP,
                    handle: world.launched.as_ref()?.apps.0 as u64,
                    badge: 0,
                    aux: 0,
                },
            );
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_DOOR_MINT | tranche::GRANT_DELEGATE,
                handle: 0,
                badge: 0,
                aux: 0,
            });
            // The gate: SRV.Keys when the stand runs one (it speaks the
            // loader's AUTHORIZE dialect on this brand), else SRV.Perm.
            let gate_door = door_of(world, BootRole::SrvKeys).or_else(|| door_of(world, BootRole::SrvPerm))?;
            push(&mut grants, &mut n, service_grant(gate_door, permabi::PM_GATE_BRAND, 0));
            // The manager's doors to SRV.Auth, the file server's media
            // plane, SRV.Dev and SRV.Net come unbadged: the kernel keeps
            // a reference's first badge, so a badged door would make
            // every app the manager's own caller (SRV.Auth's System, no
            // `fm`/`dv`/`nt` app tag). The manager badges each app's grant,
            // and its own calls, itself.
            // SRV.Auth's door, delegable: the apps' `auth` grants
            // (manifest-declared). Absent on a stand without srv-auth.
            if let Some(auth_door) = door_of(world, BootRole::SrvAuth) {
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE | tranche::GRANT_UNBADGED,
                    ..service_grant(auth_door, permabi::PM_AUTH_BRAND, 0)
                });
            }
            // The file server's door, delegable: the apps' `media` grants
            // (disk utilities; the server restricts the words by badge).
            if let Some(fs_door) = door_of(world, BootRole::SrvFs) {
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE | tranche::GRANT_UNBADGED,
                    ..service_grant(fs_door, permabi::PM_MEDIA_BRAND, 0)
                });
            }
            // The same door again for the apps' `install` grants, on a
            // system that is an installer's: elsewhere no manifest gets it.
            if let Some(fs_door) = door_of(world, BootRole::SrvFs).filter(|_| entry.install) {
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE | tranche::GRANT_UNBADGED,
                    ..service_grant(fs_door, permabi::PM_INSTALL_BRAND, 0)
                });
            }
            // SRV.Dev's door, delegable: the apps' `devices` grants (the
            // catalog, read-only — Dev refuses the viewer tag every
            // acting word).
            if let Some(dev_door) = door_of(world, BootRole::Dev) {
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE | tranche::GRANT_UNBADGED,
                    ..service_grant(dev_door, permabi::PM_DEVICES_BRAND, 0)
                });
            }
            // SRV.Pkg's door, delegable: the apps' `pkg` grants.
            if let Some(pkg_door) = door_of(world, BootRole::SrvPkg) {
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE | tranche::GRANT_UNBADGED,
                    ..service_grant(pkg_door, permabi::PM_PKG_BRAND, 0)
                });
            }
            // srv-audio's door, delegable: the apps' `audio` grants.
            if let Some(audio_door) = door_of(world, BootRole::SrvAudio) {
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE | tranche::GRANT_UNBADGED,
                    ..service_grant(audio_door, permabi::PM_AUDIO_BRAND, 0)
                });
            }
            // SRV.Net's door, delegable: the apps' `net` grants. Absent on
            // a stand without srv-net. Unbadged: srv-net keys sockets by
            // badge, so the manager badges each app's grant (`nt` + pid)
            // and its own holder words (`ntpm`) itself.
            if let Some(net_door) = door_of(world, BootRole::SrvNet) {
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_SERVICE | tranche::GRANT_DELEGATE | tranche::GRANT_UNBADGED,
                    ..service_grant(net_door, permabi::PM_NET_BRAND, 0)
                });
            }
        }
        BootRole::SrvAuth | BootRole::Authrem | BootRole::Kdcref => {
            // The remote round's servers: the config facts page plus
            // the net plane's connect grant (NET_SERVICE_BRAND — the
            // brief's own wiring words) and the pool (the datagram
            // frames).
            let facts = facts_page(pool, world.self_as, entry.facts?)?;
            push(
                &mut grants,
                &mut n,
                Entry {
                    kind: tranche::ROLE_CONFIG,
                    handle: facts.0 as u64,
                    badge: 0,
                    aux: 1,
                },
            );
            // The net plane: the remote sources' road. A stand without
            // srv-net (the console guest's local store) grants none —
            // srv-auth refuses a remote source without it, loudly.
            if let Some(net_door) = door_of(world, BootRole::SrvNet) {
                push(&mut grants, &mut n, service_grant(net_door, netsockabi::NET_SERVICE_BRAND, 0));
            }
            // The user store's road (2026-12-10): SRV.Auth's own FS
            // brand, the one session holding the `auth` label.
            if entry.role == BootRole::SrvAuth {
                if let Some(fs_door) = door_of(world, BootRole::SrvFs) {
                    push(&mut grants, &mut n, service_grant(fs_door, fs::FS_AUTH_BRAND, 0));
                }
                // Mint authority over its own door: the password-hashing
                // worker's completion wake to self.
                push(&mut grants, &mut n, Entry {
                    kind: tranche::ROLE_DOOR_MINT | tranche::GRANT_DELEGATE,
                    handle: 0,
                    badge: 0,
                    aux: 0,
                });
            }
        }
        BootRole::SrvInput => {
            // Mint authority over its own door: the badged source refs
            // it hands the drivers, the catalog's SUBSCRIBE sender.
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_DOOR_MINT | tranche::GRANT_DELEGATE,
                handle: 0,
                badge: 0,
                aux: 0,
            });
            // The catalog's door: CLAIM_CLASS(input) walks the input
            // providers (the PS/2 keyboard here).
            let dev_door = door_of(world, BootRole::Dev)?;
            push(&mut grants, &mut n, service_grant(dev_door, devabi::DEV_BRAND_SERVICE, 0));
        }
        BootRole::SrvDisplay => {
            // The boot framebuffer: required (no screen, no server).
            let (fb, geometry, pages) = world.framebuffer?;
            push(
                &mut grants,
                &mut n,
                Entry { kind: tranche::ROLE_DISPLAY, handle: fb.0 as u64, badge: geometry, aux: pages },
            );
            // srv-dev's door, under the one brand that claims video
            // cards. The server also waits out the PCI walk there: it
            // switches the card's memory off for a moment.
            if let Some(dev_door) = door_of(world, BootRole::Dev) {
                push(&mut grants, &mut n, service_grant(dev_door, devabi::DEV_BRAND_DISPLAY, 0));
            }
            // A sender per connection: the compositor's reconnects and
            // its helpers never share a ring.
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_DOOR_MINT | tranche::GRANT_DELEGATE,
                handle: 0,
                badge: 0,
                aux: 0,
            });
        }
        BootRole::SrvAudio => {
            // srv-dev's door, under the one brand that claims sound cards.
            let dev_door = door_of(world, BootRole::Dev)?;
            push(&mut grants, &mut n, service_grant(dev_door, devabi::DEV_BRAND_AUDIO, 0));
            // A sender per connection, and the driver's wake lane.
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_DOOR_MINT | tranche::GRANT_DELEGATE,
                handle: 0,
                badge: 0,
                aux: 0,
            });
        }
        BootRole::Console => {
            // srv-display's master door, when the stand runs it: the
            // console draws through it. Without it (the recovery
            // stand) the console keeps the boot framebuffer to itself.
            if let Some(display) = door_of(world, BootRole::SrvDisplay) {
                let master = u64::from_le_bytes(*b"dmst\0\0\0\0");
                push(&mut grants, &mut n, service_grant(display, master, 0));
            }
            // The boot framebuffer: required (no screen, no console).
            let (fb, geometry, pages) = world.framebuffer?;
            push(
                &mut grants,
                &mut n,
                Entry { kind: tranche::ROLE_DISPLAY, handle: fb.0 as u64, badge: geometry, aux: pages },
            );
            // srv-input: the seat admin, and two owner caps (the
            // SEAT_ASSIGN conveys one away; the other opens the seat).
            let input = door_of(world, BootRole::SrvInput)?;
            push(&mut grants, &mut n, service_grant(input, inputabi::INPUT_ROLE_SEAT_ADMIN, 0));
            push(&mut grants, &mut n, service_grant(input, inputabi::INPUT_ROLE_OWNER, 0));
            push(&mut grants, &mut n, service_grant(input, inputabi::INPUT_ROLE_OWNER, 0));
            push(&mut grants, &mut n, service_grant(input, inputabi::INPUT_ROLE_SAS, 0));
            let fs = door_of(world, BootRole::SrvFs)?;
            let mut console_fs = service_grant(fs, fs::FS_SERVICE_BRAND, 0);
            console_fs.kind |= tranche::GRANT_DELEGATE;
            push(&mut grants, &mut n, console_fs);
            let exec = door_of(world, BootRole::SrvExec)?;
            push(&mut grants, &mut n, service_grant(exec, permabi::PM_SERVICE_BRAND, 0));
            let auth = door_of(world, BootRole::SrvAuth)?;
            push(&mut grants, &mut n, service_grant(auth, authabi::AUTH_SERVICE_BRAND, 0));
            if let Some(timer_door) = door_of(world, BootRole::Timer) {
                push(&mut grants, &mut n, service_grant(timer_door, timerabi::TIMER_SERVICE_BRAND, 0));
            }
            // The kernel's log ring, read-only: the recovery console shows
            // its tail, the one log a machine without serial or a
            // writable stick still has.
            if let Some((ring, pages)) = world.log_ring {
                push(
                    &mut grants,
                    &mut n,
                    Entry { kind: tranche::ROLE_LOG, handle: ring.0 as u64, badge: 0, aux: pages },
                );
            }
        }
        BootRole::SmokeAuth => {
            // The smoke's two doors: srv-auth's (`asrv` — the LOGON's
            // road) and SRV.Dev's (`devs` — CLAIM_CLASS(stream) raises
            // the serial driver, the marker's road).
            let auth_door = door_of(world, BootRole::SrvAuth)?;
            push(&mut grants, &mut n, service_grant(auth_door, authabi::AUTH_SERVICE_BRAND, 0));
            let dev_door = door_of(world, BootRole::Dev)?;
            push(&mut grants, &mut n, service_grant(dev_door, devabi::DEV_BRAND_SERVICE, 0));
            // Optional FS + Exec grants so smoke-auth can launch dyn-smoke via srv-exec.
            if let Some(fs_door) = door_of(world, BootRole::SrvFs) {
                let mut g = service_grant(fs_door, fs::FS_SERVICE_BRAND, 0);
                g.kind |= tranche::GRANT_DELEGATE;
                push(&mut grants, &mut n, g);
            }
            if let Some(exec_door) = door_of(world, BootRole::SrvExec) {
                push(&mut grants, &mut n, service_grant(exec_door, permabi::PM_SERVICE_BRAND, 0));
            }
            // The platform roles (optional — a machine without them
            // still runs the smoke): the wall clock for the verdict's
            // timestamp, the power role for the stand's clean exit.
            if let Some(rtc) = door_of(world, BootRole::Platform { hid: boot::plat::RTC_CMOS }) {
                push(&mut grants, &mut n, service_grant(rtc, platabi::RTC_SERVICE_BRAND, 0));
            }
            if let Some(power) = door_of(world, BootRole::Platform { hid: boot::plat::ACPI_POWER }) {
                push(&mut grants, &mut n, service_grant(power, platabi::POWER_SERVICE_BRAND, 0));
            }
        }
        BootRole::RustSmoke => {}
        BootRole::RustStdSmoke => {
            let fs_door = door_of(world, BootRole::SrvFs)?;
            push(&mut grants, &mut n, service_grant(fs_door, fs::FS_SERVICE_BRAND, 0));
        }
        BootRole::Acpi => {
            // Where its device table goes.
            if let Some(dev_door) = door_of(world, BootRole::Dev) {
                push(&mut grants, &mut n, service_grant(dev_door, devabi::DEV_BRAND_PLATFORM, 0));
            }
        }
        BootRole::Log => {
            // The ring (required: no ring, no server) and a plain FS
            // session to write the file with.
            let (ring, pages) = world.log_ring?;
            push(
                &mut grants,
                &mut n,
                Entry { kind: tranche::ROLE_LOG, handle: ring.0 as u64, badge: 0, aux: pages },
            );
            let fs_door = door_of(world, BootRole::SrvFs)?;
            push(&mut grants, &mut n, service_grant(fs_door, fs::FS_SERVICE_BRAND, 0));
        }
        BootRole::ZigSmoke => {
            let fs_door = door_of(world, BootRole::SrvFs)?;
            let scoped_fs = u64::from_le_bytes(*b"fseszig\0");
            push(&mut grants, &mut n, service_grant(fs_door, scoped_fs, 0));
        }
        BootRole::DisplaySmoke => {
            // The master door of srv-display (`dmst`) and nothing else.
            let display = door_of(world, BootRole::SrvDisplay)?;
            let master = u64::from_le_bytes(*b"dmst\0\0\0\0");
            push(&mut grants, &mut n, service_grant(display, master, 0));
        }
        BootRole::Compositor => {
            // The screen through srv-display (never ROLE_DISPLAY: one
            // writer of the boot framebuffer) and seat0's input. SAS and
            // SEAT_ADMIN stay out: they belong to a login screen.
            let display = door_of(world, BootRole::SrvDisplay)?;
            let master = u64::from_le_bytes(*b"dmst\0\0\0\0");
            push(&mut grants, &mut n, service_grant(display, master, 0));
            let input = door_of(world, BootRole::SrvInput)?;
            push(&mut grants, &mut n, service_grant(input, inputabi::INPUT_ROLE_OWNER, 0));
            // Fonts, themes and settings. No programs: without a user there
            // is nobody to start them for.
            let fs_door = door_of(world, BootRole::SrvFs)?;
            push(&mut grants, &mut n, service_grant(fs_door, fs::FS_SERVICE_BRAND, 0));
            if let Some(timer_door) = door_of(world, BootRole::Timer) {
                push(&mut grants, &mut n, service_grant(timer_door, timerabi::TIMER_SERVICE_BRAND, 0));
            }
        }
        BootRole::Login => {
            // It keeps the screen and seat0 and lends them: a copy of the
            // desktop's doors goes with the launch, a copy of either
            // owner's door with every SEAT_ASSIGN. No file session of the
            // system's: the desktop is read and runs in the user's.
            let lent = |mut grant: Entry| {
                grant.kind |= tranche::GRANT_DELEGATE;
                grant
            };
            let display = door_of(world, BootRole::SrvDisplay)?;
            let master = displayabi::DISPLAY_MASTER_BRAND;
            push(&mut grants, &mut n, service_grant(display, master, 0));
            push(&mut grants, &mut n, lent(service_grant(display, master | displayabi::DISPLAY_MASTER_DESKTOP << 32, 0)));
            let input = door_of(world, BootRole::SrvInput)?;
            let owner = inputabi::INPUT_ROLE_OWNER;
            push(&mut grants, &mut n, service_grant(input, inputabi::INPUT_ROLE_SEAT_ADMIN, 0));
            push(&mut grants, &mut n, lent(service_grant(input, owner, 0)));
            push(&mut grants, &mut n, lent(service_grant(input, owner | inputabi::INPUT_OWNER_DESKTOP << 32, 0)));
            push(&mut grants, &mut n, service_grant(input, inputabi::INPUT_ROLE_SAS, 0));
            let exec = door_of(world, BootRole::SrvExec)?;
            push(&mut grants, &mut n, service_grant(exec, permabi::PM_SERVICE_BRAND, 0));
            let auth = door_of(world, BootRole::SrvAuth)?;
            push(&mut grants, &mut n, service_grant(auth, authabi::AUTH_SERVICE_BRAND, 0));
            // Restarting and turning off are choices of its menu.
            if let Some(power) = door_of(world, BootRole::Platform { hid: boot::plat::ACPI_POWER }) {
                push(&mut grants, &mut n, service_grant(power, platabi::POWER_SERVICE_BRAND, 0));
            }
        }
        BootRole::CSmoke => {
            // The C runtime's one door: SRV.FS (`fses`) for stdio's
            // files.
            let fs_door = door_of(world, BootRole::SrvFs)?;
            push(&mut grants, &mut n, service_grant(fs_door, fs::FS_SERVICE_BRAND, 0));
            // The applications' group: it checks what takes a second
            // process (a lent thread) and makes one.
            push(&mut grants, &mut n, Entry {
                kind: tranche::ROLE_GROUP,
                handle: world.launched.as_ref()?.apps.0 as u64,
                badge: 0,
                aux: 0,
            });
        }
        BootRole::Platform { hid } => {
            // Every record of the device (windows, lines): the driver
            // reads the role of each from the extra word riding `aux`
            // bits 48..64 (`Entry::plat_aux`). No record — the machine
            // has no such device: a loud skip, never a guess.
            let mut any = false;
            for r in world.platform.iter().flatten().filter(|r| r.eisa == hid) {
                let kind = match r.kind {
                    boot::RES_IOPORT => tranche::ROLE_IOPORT,
                    boot::RES_MMIO => tranche::ROLE_MMIO,
                    boot::RES_IRQ => tranche::ROLE_IRQ,
                    _ => continue,
                };
                if n == GRANTS_MAX {
                    break;
                }
                let span = if r.kind == boot::RES_MMIO { r.len.div_ceil(0x1000) } else { r.len };
                push(
                    &mut grants,
                    &mut n,
                    Entry {
                        kind,
                        handle: r.cap.0 as u64,
                        badge: r.phys,
                        aux: span | (u64::from(r.aux) << tranche::PLAT_AUX_SHIFT),
                    },
                );
                any = true;
            }
            if !any {
                return None;
            }
        }
    }
    let _ = n;
    if grants.overflowed() {
        return None;
    }
    Some(grants)
}

/// The raised child's doorbell channel of one role (the service
/// doors' mint sources — the boot order guarantees the door exists
/// before its clients' entries).
fn usb_grants(world: &World) -> Option<[Entry; 3]> {
    use pci::ConfigWindow;

    const ECAM_VA: u64 = 0x0000_0002_7000_0000;

    let ecam = world.ecam?;
    let lo = world.ecam_bus_lo;
    let buses = ecam.pages / 256;
    let hi = u8::try_from(u64::from(lo) + buses.checked_sub(1)?).ok()?;
    let rw = Rights::READ.union(Rights::WRITE);
    if !matches!(
        nomad::mem::mem_map(ecam.cap, CapKind::Owned, world.self_as, CapKind::Owned,
            ECAM_VA as usize, rw),
        SysResult::Ok(_)
    ) {
        return None;
    }
    let mut window = pci::EcamWindow {
        base: ECAM_VA - (u64::from(lo) << 20),
        bus_range: hi,
    };
    let mut found = None;
    let _ = pci::visit_functions(&window, lo, hi, |info| {
        if info.is_endpoint() && info.class_code == 0x0c0330 && found.is_none() {
            found = Some(info);
        }
        Ok::<(), ()>(())
    });
    let bar = found.and_then(|info| {
        let (bus, dev, fun) = (info.bus, info.device, info.function);
        let command = window.read32(bus, dev, fun, 4) & 0xffff;
        window.write32(bus, dev, fun, 4, command & !7);
        let bar = pci::bar::bars(&mut window, bus, dev, fun)[0];
        // Leave PCI bus mastering off until drv-usb has its DMA domain.
        window.write32(bus, dev, fun, 4, command & !u32::from(pci::COMMAND_BUS_MASTER));
        bar
    });
    let _ = nomad::mem::mem_unmap(world.self_as, ECAM_VA as usize, ecam.pages as usize * 4096);
    let Some(info) = found else {
        say(b"init: xHCI function absent");
        return None;
    };
    let Some(bar) = bar else {
        say(b"init: xHCI BAR0 absent");
        return None;
    };
    if bar.space != pci::BarSpace::Memory
        || !bar.base.is_multiple_of(4096)
        || !bar.size.is_power_of_two()
        || !(4096..=16 * 1024 * 1024).contains(&bar.size)
    {
        say(b"init: invalid xHCI BAR0");
        return None;
    }

    let claim = |base, bytes| match nomad::resources::claim(world.group, CapKind::Owned,
        boot::RES_MMIO, base, bytes, boot::RES_R | boot::RES_W | boot::RES_CACHE_UC) {
        SysResult::Ok(handle) => Some(Entry {
            kind: tranche::ROLE_MMIO,
            handle: handle as u64,
            badge: base,
            aux: bytes / 4096,
        }),
        SysResult::Err(code) => {
            let mut msg = *b"init: USB claim XXXXXXXX = XXXX";
            hex_into(&mut msg[16..24], base);
            hex_into(&mut msg[27..31], code as u64);
            say(&msg);
            None
        }
    };
    let config_base = ecam.phys + pci::EcamWindow::function_offset(info.bus - lo, info.device, info.function);
    let bar = claim(bar.base, bar.size)?;
    let bdf = nomad::dma::bdf(u64::from(info.bus), u64::from(info.device), u64::from(info.function));
    let device = match nomad::dma::device_register(ecam.cap, CapKind::Owned, bdf) {
        SysResult::Ok(handle) => Entry {
            kind: tranche::ROLE_DEVICE,
            handle: handle as u64,
            badge: bdf as u64,
            aux: 0,
        },
        SysResult::Err(code) => {
            let mut msg = *b"init: USB register failed XXXX";
            hex_into(&mut msg[26..30], code as u64);
            say(&msg);
            return None;
        }
    };
    let config = match nomad::mem::mem_slice(ecam.cap, CapKind::Owned, config_base as usize, 4096) {
        SysResult::Ok(handle) => Entry {
            kind: tranche::ROLE_MMIO | tranche::GRANT_FROM_REF,
            handle: handle as u64,
            badge: config_base,
            aux: 1,
        },
        SysResult::Err(_) => {
            say(b"init: cannot slice xHCI config");
            return None;
        }
    };
    Some([bar, config, device])
}

fn door_of(world: &World, want: BootRole) -> Option<CapHandle> {
    plan()
        .iter()
        .position(|e| e.role == want)
        .and_then(|index| world.doors.get(index).copied().flatten())
}

/// One child's grant budget: the tranche page's own capacity less the
/// two entries the spawn adds (the doorbell, the door mint). Derived,
/// not tuned (2026-12-08; it was 39, raised by hand as SRV.FS's boot
/// files grew — one module window per file).
pub(crate) const GRANTS_MAX: usize = nomad::tranche::MAX_ENTRIES - 2;

/// The platform devices' records this composition hands out (all
/// windows/lines of every PnP-ID'd device the table describes).
const MAX_PLATFORM: usize = 16;

/// One platform resource: the record and the root's own cap of it.
#[derive(Clone, Copy)]
struct PlatRes {
    eisa: u32,
    uid: u16,
    kind: u64,
    cap: CapHandle,
    phys: u64,
    len: u64,
    aux: u16,
}

/// The loader mints a badged sender directly from init's owned doorbell.
fn service_grant(door: CapHandle, brand: u64, aux: u64) -> Entry {
    Entry {
        kind: tranche::ROLE_SERVICE,
        handle: door.0 as u64,
        badge: brand,
        aux,
    }
}

/// The facts-page scratch window (the draw/copy path's own VA — the
/// init's space, clear of every fixed window the spawn path keeps).
const FACTS_SCRATCH: u64 = 0x0000_0002_6000_0000;

/// One facts page: a fresh order-0 frame drawn from the pool, the
/// bundled VarTable's bytes copied in through the scratch window
/// (map → copy → unmap), the frame's cap back (the composition mints
/// it READ into the child's tranche — the srv-fs discipline: the
/// child's window is the page's own whole grant, never a slice).
fn facts_page(pool: CapHandle, self_as: CapHandle, bytes: &[u8]) -> Option<CapHandle> {
    if bytes.is_empty() || bytes.len() > 4096 {
        return None; // a facts page is exactly the page's own budget
    }
    let frame = match nomad::mem::mem_alloc_kind(pool, CapKind::Owned, 0) {
        SysResult::Ok(h) => CapHandle(h),
        SysResult::Err(_) => return None,
    };
    if let SysResult::Err(_) = nomad::mem::mem_map(
        frame,
        CapKind::Owned,
        self_as,
        CapKind::Owned,
        FACTS_SCRATCH as usize,
        Rights::READ.union(Rights::WRITE),
    ) {
        return None;
    }
    // SAFETY: the scratch window is init's own live RW mapping of the
    // drawn frame (one page); the copy below is the page's own budget.
    unsafe {
        let window = core::slice::from_raw_parts_mut(FACTS_SCRATCH as *mut u8, 4096);
        window[..bytes.len()].copy_from_slice(bytes);
    }
    let _ = nomad::mem::mem_unmap_kind(self_as, CapKind::Owned, FACTS_SCRATCH as usize, 4096);
    Some(frame)
}

/// The boot-file scratch window (above the facts page's; one file at
/// a time, unmapped after the copy).
const MODULE_SCRATCH: u64 = 0x0000_0002_7000_0000;

/// One boot file: a fresh contiguous run drawn from the pool, the
/// bundled bytes copied in through the scratch window, the run's cap
/// and page count back (the child's `ROLE_MODULE` aux word — srv-fs
/// maps the window whole and serves `fs.len.N` bytes of it).
fn module_frames(pool: CapHandle, self_as: CapHandle, bytes: &[u8]) -> Option<(CapHandle, u64)> {
    if bytes.is_empty() {
        return None;
    }
    let pages = (bytes.len() as u64).div_ceil(4096);
    let order = nomad::loader::order_for(pages);
    let frame = match nomad::mem::mem_alloc_kind(pool, CapKind::Owned, order) {
        SysResult::Ok(h) => CapHandle(h),
        SysResult::Err(_) => return None,
    };
    if let SysResult::Err(_) = nomad::mem::mem_map(
        frame,
        CapKind::Owned,
        self_as,
        CapKind::Owned,
        MODULE_SCRATCH as usize,
        Rights::READ.union(Rights::WRITE),
    ) {
        return None;
    }
    // SAFETY: the scratch window maps the whole drawn run (`1 << order`
    // pages ≥ the file's); the copy stays inside the file's length.
    unsafe {
        let window = core::slice::from_raw_parts_mut(MODULE_SCRATCH as *mut u8, bytes.len());
        window.copy_from_slice(bytes);
    }
    let _ = nomad::mem::mem_unmap_kind(
        self_as,
        CapKind::Owned,
        MODULE_SCRATCH as usize,
        (4096usize) << order,
    );
    Some((frame, 1u64 << order))
}

/// Raises one boot-set entry: plan the image, spawn through the
/// pipeline, register the child. The refusal paths are loud (the log
/// ring carries them; PORT.md's `SYS_LOG` gap).
fn raise_entry(world: &mut World, index: usize, budget: u8) -> Option<Spawned> {
    let entry = &plan()[index];
    // The USB stand registers its PCI function once. Recovery from a
    // failed driver needs to revoke that domain before relaunching it.
    let budget = if entry.role == BootRole::Usb { 0 } else { budget };
    if entry.image.is_empty() {
        let mut tag: [u8; 32] = *b"init: boot:        no image.....";
        let name = entry.name.as_bytes();
        let take = name.len().min(11);
        tag[11..11 + take].copy_from_slice(&name[..take]);
        say(&tag);
        return None;
    }
    let Some(pool) = world.pool else {
        say(b"init: no pool seed (PORT.md gap)");
        return None;
    };
    let badge = world.next_badge;
    let Some(grants) = grants_for(world, badge, entry) else {
        let mut tag: [u8; 32] = *b"init: boot:        span absent..";
        let name = entry.name.as_bytes();
        let take = name.len().min(11);
        tag[11..11 + take].copy_from_slice(&name[..take]);
        say(&tag);
        return None;
    };

    // ASLR for every system server launched by init: randomize image base,
    // stack top, and TLS region from the kernel CSPRNG (falls back to the
    // fixed layout if entropy is not yet seeded).
    let (image_base, placement) = match (nomad::random::u64(), nomad::random::u64()) {
        (Ok(r1), Ok(r2)) => {
            let (base, stack_top) = nomad::loader::layout::aslr(r1);
            let tls_region = nomad::loader::layout::aslr_tls(r2);
            (base, nomad::loader::Placement { stack_top, tls_region, relro: None })
        }
        _ => (nomad::loader::layout::IMAGE_BASE, nomad::loader::Placement::fixed()),
    };
    let plan = match SpawnPlan::from_module(
        entry.image,
        image_base,
        entry.image.len() as u64,
    ) {
        Ok(p) => p,
        Err(e) => {
            let mut tag: [u8; 32] = *b"init: plan refused code=XXXX....";
            hex_into(&mut tag[23..27], e as u64);
            say(&tag);
            return None;
        }
    };

    let auth = SpawnAuthority {
        group: module_group(world, index),
        pool,
        self_as: world.self_as,
        supervision: world.supervision,
    };
    let mut sys = RealSys {
        auth_group: world.group,
        pool,
        self_as: world.self_as,
    };
    let _ = sys.auth_group;
    // A restart receives on its predecessor's door: the clients keep
    // their senders and only connect again (SERVER-IPC P1). The first
    // raise makes the door.
    let old_door = world.doors.get(index).copied().flatten();
    let result = match old_door {
        Some(door) => spawn::respawn_on_door(
            &mut sys,
            &auth,
            &plan,
            entry.image,
            grants.as_slice(),
            badge,
            entry.prio,
            placement,
            door,
        ),
        None => spawn::spawn_with(
            &mut sys,
            &auth,
            &plan,
            entry.image,
            grants.as_slice(),
            badge,
            entry.prio,
            placement,
        ),
    };
    for grant in grants.as_slice() {
        if grant.kind & tranche::GRANT_FROM_REF != 0 {
            let _ = nomad::cap::cap_destroy(CapHandle(grant.handle as usize));
        }
    }
    match result {
        Ok(spawned) => {
            // The SERVER-IPC order: the child was assembled suspended,
            // the watches are already bound — register it in the
            // keeper's books and only then let it run, so a task that
            // exits or faults on its first instructions is reaped by
            // the watch that is already in place.
            let registered = world.children.add(Child {
                badge,
                ctx: spawned.ctx,
                module: index as u16,
                restarts_left: budget,
            });
            if registered.is_err() {
                say(b"init: registry full - unkept...");
                // The honest refusal: kill what cannot be kept, and
                // release its doorbell (the slot was never handed out) —
                // unless it is the predecessor's door the clients hold.
                let _ = nomad::task::task_kill(spawned.ctx, CapKind::Owned);
                if !spawned.door_reused {
                    let _ = nomad::cap::cap_destroy_owned(spawned.doorbell);
                }
                return None;
            }
            // The door slot is the boot-set index's own — handed out
            // only now that the child is registered and watched.
            if let Some(slot) = world.doors.get_mut(index) {
                *slot = Some(spawned.doorbell);
            }
            world.next_badge += 1;
            if checked(nomad::task::task_start(spawned.ctx, CapKind::Owned)).is_err() {
                // Registered but unstartable: take the entry back
                // before it becomes a ghost the keeper waits on.
                say(b"init: spawn: start refused");
                world.children.remove_by_badge(badge);
                let _ = nomad::task::task_kill(spawned.ctx, CapKind::Owned);
                if !spawned.door_reused {
                    let _ = nomad::cap::cap_destroy_owned(spawned.doorbell);
                    if let Some(slot) = world.doors.get_mut(index) {
                        *slot = None;
                    }
                }
                return None;
            }
            let mut tag: [u8; 32] = *b"init: spawn:        badge=XX....";
            let name = entry.name.as_bytes();
            let take = name.len().min(10);
            tag[11..11 + take].copy_from_slice(&name[..take]);
            hex_into(&mut tag[28..30], badge);
            say(&tag);
            Some(spawned)
        }
        Err(e) => {
            let code = match e {
                SpawnError::Kernel(c) => c as u64,
                SpawnError::BadPlan => 0x1000,
                SpawnError::Budget => 0x1001,
            };
            let mut tag: [u8; 32] = *b"init: spawn refused code=XXXX...";
            hex_into(&mut tag[26..30], code);
            say(&tag);
            None
        }
    }
}

/// Fixed-capacity grant packing (the boot binary runs allocation-free;
/// the tranche page's own budget is ~127 entries, a birthright is a
/// handful).
mod alloc_less {
    use nomad::tranche::Entry;

    /// A packed grants list (the `None` padding squeezed out).
    pub struct GrantList {
        buf: [Entry; super::GRANTS_MAX],
        len: usize,
        overflowed: bool,
    }

    impl GrantList {
        pub fn new() -> Self {
            Self { buf: [Entry { kind: 0, handle: 0, badge: 0, aux: 0 }; super::GRANTS_MAX], len: 0, overflowed: false }
        }

        /// Appends one grant; past capacity the list is marked overflowed.
        pub fn push(&mut self, e: Entry) {
            match self.buf.get_mut(self.len) {
                Some(slot) => {
                    *slot = e;
                    self.len += 1;
                }
                None => self.overflowed = true,
            }
        }

        pub fn overflowed(&self) -> bool {
            self.overflowed
        }

        /// The packed entries.
        pub fn as_slice(&self) -> &[Entry] {
            &self.buf[..self.len]
        }
    }
}

// ---------------------------------------------------------------------------
// The keeper branch
// ---------------------------------------------------------------------------

/// The boot-set name of a module index (the log's word for a child).
fn module_name(index: u16) -> &'static str {
    plan()
        .get(index as usize)
        .map(|e| e.name)
        .unwrap_or("child")
}

/// The x86-64 fault vector's human name (the log's why-word).
fn fault_cause(vector: u64) -> &'static str {
    match vector {
        0 => "div0",
        6 => "ill",
        13 => "gp",
        14 => "pf",
        _ => "?",
    }
}

/// Handles one supervision word: the fault branch (stop → info →
/// verdict → kill → policy) or the exit branch (retire the entry).
fn handle_supervision(world: &mut World, badge: u64, sup: Supervision) {
    match sup {
        Supervision::Fault { vector } => {
            let Some(child) = world.children.by_badge(badge) else {
                // An echo (the kill's own exit bind) or a foreign
                // bind — not ours to serve.
                return;
            };
            // The fault's voice: which child, why, where.
            let mut tag: [u8; 32] = *b"flt:        id=XX why=... ......";
            let name = module_name(child.module).as_bytes();
            let take = name.len().min(8);
            tag[5..5 + take].copy_from_slice(&name[..take]);
            hex_into(&mut tag[19..21], badge);
            let cause = fault_cause(vector).as_bytes();
            let ctake = cause.len().min(3);
            tag[26..26 + ctake].copy_from_slice(&cause[..ctake]);
            say(&tag);
            // The fault's detail (RIP and the access address) — the
            // stopped task's own record, read while it is stopped.
            let mut info = [0u8; abi::INFO_BUF_BYTES];
            if let SysResult::Ok(_) = nomad::task::task_fault_info(
                child.ctx,
                CapKind::Owned,
                info.as_mut_ptr() as usize,
                info.len(),
            ) {
                let d = nomad::task::parse_fault_info(&info);
                let mut raw: [u8; 32] = *b"flt: rip=XXXXXXXX addr=XXXXXXXX ";
                hex_into(&mut raw[9..17], d.rip);
                hex_into(&mut raw[23..31], d.addr);
                say(&raw);
            }
            // The verdict (v1: uniformly reap) — RESUME_KILL closes
            // the fault cycle; the kill path fires the child's exit
            // bind (TASK_DEATH_KILL, an echo the retire below makes
            // foreign).
            match verdict(vector) {
                FaultVerdict::Reap => {
                    let _ = nomad::task::task_resume(
                        child.ctx,
                        CapKind::Owned,
                        abi::RESUME_KILL,
                        0,
                    );
                }
                FaultVerdict::Resume => {
                    // The pager round's seam — never answered in v1.
                    let _ = nomad::task::task_resume(
                        child.ctx,
                        CapKind::Owned,
                        abi::RESUME_CONTINUE,
                        0,
                    );
                }
            }
            world.children.remove_by_badge(badge);
            // Its other threads too (a server with workers).
            kill_module(world, child.module as usize);
            sync_died(world, child.module as usize);
            // The restart half: a crash with budget left re-raises
            // the bundle entry (a fresh child, one notch lower).
            match world.policy.on_crash(&child) {
                CrashVerdict::Restart { module, budget } => {
                    let mut tag: [u8; 32] = *b"init: restart mod=X budget=X....";
                    tag[18] = b'0' + (module as u64 % 10) as u8;
                    tag[27] = b'0' + budget % 10;
                    say(&tag);
                    if raise_entry(world, module, budget).is_none() {
                        say(b"init: restart refused...........");
                        retire_door(world, module);
                    }
                }
                CrashVerdict::Dead => {
                    let mut tag: [u8; 32] = *b"init: child XX dead (budget)....";
                    hex_into(&mut tag[13..15], badge);
                    say(&tag);
                    retire_door(world, child.module as usize);
                }
            }
        }
        Supervision::Exit { word } => {
            // A deliberate exit (TASK_DEATH_EXIT | status) or the kill
            // echo: the kernel's kill path already tore the task down
            // — the keeper only retires the registry entry, never
            // restarts (the exit was the child's own decision).
            let Some(child) = world.children.by_badge(badge) else {
                return;
            };
            world.children.remove_by_badge(badge);
            // Its other threads end with it; nobody will receive on
            // the door again.
            kill_module(world, child.module as usize);
            sync_died(world, child.module as usize);
            retire_door(world, child.module as usize);
            let status = word & ((1u64 << 60) - 1);
            let mut tag: [u8; 32] = *b"init: exit task=XX code=XX......";
            hex_into(&mut tag[16..18], badge);
            hex_into(&mut tag[24..26], status);
            say(&tag);
        }
    }
}

/// The boot-set entry's own task group (made on its first raise, kept
/// for its restarts); the root group if the kernel refuses one.
fn module_group(world: &mut World, index: usize) -> CapHandle {
    if let Some(Some(g)) = world.groups.get(index) {
        return *g;
    }
    match nomad::task_group::task_group_create(world.group, CapKind::Owned) {
        SysResult::Ok(h) => {
            let g = CapHandle(h);
            if let Some(slot) = world.groups.get_mut(index) {
                *slot = Some(g);
            }
            g
        }
        SysResult::Err(_) => world.group,
    }
}

/// Every thread of a dead (or dying) server goes: the binds name its
/// main thread only, and a process lives while any of its threads does.
/// Before a restart — the successor joins the same group afterwards.
fn kill_module(world: &World, module: usize) {
    if let Some(Some(g)) = world.groups.get(module) {
        let _ = nomad::task_group::task_group_kill(*g, CapKind::Owned);
    }
}

/// A server that will not run again (exited, out of restarts, restart
/// refused): its door goes. A restart keeps the door (`raise_entry`), so
/// clients only connect again; with no successor the revoke drains the
/// door's queue, and the reply lanes riding queued CONNECTs close
/// (`IPC_CHANNEL_ORPHAN_CLOSE`) — a client waiting to connect again
/// hears `Closed` instead of waiting for good. Later sends see no cap.
fn retire_door(world: &mut World, module: usize) {
    if let Some(slot) = world.doors.get_mut(module)
        && let Some(door) = slot.take()
    {
        let _ = nomad::cap::cap_revoke(door);
    }
}

// ---------------------------------------------------------------------------
// The volumes before the machine stops (platabi::window::Request::Sync)
// ---------------------------------------------------------------------------

fn sync_slot(role: BootRole) -> Option<usize> {
    match role {
        BootRole::Acpi => Some(0),
        BootRole::Platform { hid: boot::plat::ACPI_POWER } => Some(1),
        _ => None,
    }
}

/// Passes the word to the file server and keeps the reply sender. The root
/// never waits: a stuck file server costs the asker its deadline, not the
/// machine its keeper. A dead one is answered for ([`sync_died`]).
fn ask_sync(world: &mut World, slot: usize, reply: CapHandle) {
    let Some(door) = door_of(world, BootRole::SrvFs) else {
        return answer_sync(reply, platabi::window::WINDOW_OK);
    };
    match ipc::ipc_try_send(door, CapKind::Owned, nomad::server::irq_word(fs::FS_LINE_SYNC)) {
        SysResult::Ok(_) => {
            if let Some(old) = world.sync_asks[slot].replace(reply) {
                let _ = nomad::cap::cap_destroy(old);
            }
        }
        SysResult::Err(_) => answer_sync(reply, platabi::window::WINDOW_E_DENIED),
    }
}

/// The file server died with the word in hand: the askers ask again, and
/// meet its successor, or nobody and so nothing to sync.
fn sync_died(world: &mut World, module: usize) {
    if plan()[module].role == BootRole::SrvFs {
        for ask in world.sync_asks.iter_mut().filter_map(Option::take) {
            answer_sync(ask, platabi::window::WINDOW_E_DENIED);
        }
    }
}

fn answer_sync(reply: CapHandle, word: u64) {
    let _ = ipc::ipc_try_send(reply, CapKind::Ref, word as usize);
    let _ = nomad::cap::cap_destroy(reply);
}

// ---------------------------------------------------------------------------
// srv-acpi's windows (platabi::window)
// ---------------------------------------------------------------------------

/// Each distinct window is a kernel record for good: the bound on what a
/// runaway interpreter can pile up.
const ACPI_WINDOWS_MAX: u32 = 1024;

/// Answers one window request on `reply`: the word, and the window's cap
/// when granted. Never blocks: a full reply lane is srv-acpi's loss.
fn acpi_window(world: &mut World, request: Option<platabi::window::Request>, reply: CapHandle) {
    use platabi::window::*;

    let answer = match request {
        None => Err(WINDOW_E_BAD),
        Some(what @ (Request::Rsdp | Request::Dtb)) => {
            let badge = if what == Request::Rsdp { boot::badge::ACPI } else { boot::badge::DTB };
            let at = resource_table()
                .iter()
                .find(|d| d.badge == badge)
                .map_or(0, |d| d.phys + u64::from(d.plat_aux()));
            Err(at)
        }
        Some(_) if world.acpi_windows_left == 0 => Err(WINDOW_E_BUDGET),
        Some(r) => {
            world.acpi_windows_left -= 1;
            acpi_grant(world, r).ok_or(WINDOW_E_DENIED)
        }
    };
    match answer {
        Err(word) => {
            let _ = ipc::ipc_try_send(reply, CapKind::Ref, word as usize);
        }
        Ok((word, cap)) => {
            // Moved on success; ours to drop otherwise.
            if let SysResult::Err(_) =
                ipc::ipc_try_send_cap(reply, CapKind::Ref, word as usize, cap, CapKind::Ref, false)
            {
                let _ = nomad::cap::cap_destroy(cap);
            }
        }
    }
}

/// The policy's verdict made real: the reply word and a transferable REF.
fn acpi_grant(world: &mut World, request: platabi::window::Request) -> Option<(u64, CapHandle)> {
    use platabi::window::*;

    let span = |d: &ResDesc| platabi::window::Span { phys: d.phys, len: d.len };
    let table = resource_table();
    let mut firmware = [platabi::window::Span { phys: 0, len: 0 }; RES_MAX];
    let mut firmware_at = [0usize; RES_MAX];
    let mut denied = [platabi::window::Span { phys: 0, len: 0 }; RES_MAX];
    let mut lines = [0u32; RES_MAX];
    let (mut nf, mut nd, mut nl) = (0, 0, 0);
    for (i, d) in table.iter().enumerate() {
        match (d.kind, d.badge) {
            (boot::RES_MMIO, boot::badge::ACPI | boot::badge::DTB) => {
                firmware[nf] = span(d);
                firmware_at[nf] = i;
                nf += 1;
            }
            (boot::RES_FB, _)
            | (
                boot::RES_MMIO,
                boot::badge::LAPIC | boot::badge::MSIX | boot::badge::ECAM | boot::badge::IOAPIC,
            ) => {
                denied[nd] = span(d);
                nd += 1;
            }
            (boot::RES_IRQ, _) => {
                lines[nl] = d.phys as u32;
                nl += 1;
            }
            _ => {}
        }
    }
    let hpet = world.hpet.map(|h| platabi::window::Span { phys: h.phys, len: h.pages * 0x1000 });
    let policy = platabi::window::Policy {
        firmware: &firmware[..nf],
        readable: hpet.as_slice(),
        denied: &denied[..nd],
        ecam: world
            .ecam
            .map(|e| (platabi::window::Span { phys: e.phys, len: e.pages * 0x1000 }, world.ecam_bus_lo)),
        denied_lines: &lines[..nl],
        line: world.acpi_line,
    };

    let ok = |res: SysResult| match res {
        SysResult::Ok(h) => Some(CapHandle(h)),
        SysResult::Err(_) => None,
    };
    let mem_rights = Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER);
    // Narrows a slice to `rights` (no MINT: the window goes no further by
    // copies) and drops the wide one.
    let narrow = |slice: CapHandle, rights: Rights| {
        let cap = ok(nomad::cap::cap_mint(slice, CapKind::Ref, rights, 0));
        let _ = nomad::cap::cap_destroy(slice);
        cap
    };
    match (policy.decide(request), request) {
        (Verdict::Firmware { span, offset }, Request::Mem { pages, .. }) => {
            let d = &table[firmware_at[span]];
            let cap = resource_cap(d)?;
            let slice = ok(nomad::mem::mem_slice_at(cap, CapKind::Owned, offset as usize, pages as usize * 0x1000))?;
            if d.flags & boot::RES_W != 0 {
                Some((WINDOW_OK, narrow(slice, mem_rights)?))
            } else {
                // The device tree.
                Some((WINDOW_OK_RO, narrow(slice, Rights::READ.union(Rights::MAP).union(Rights::TRANSFER))?))
            }
        }
        (Verdict::ReadOnly { offset, .. }, Request::Mem { pages, .. }) => {
            let hpet = world.hpet?;
            let slice =
                ok(nomad::mem::mem_slice_at(hpet.cap, CapKind::Owned, offset as usize, pages as usize * 0x1000))?;
            Some((WINDOW_OK_RO, narrow(slice, Rights::READ.union(Rights::MAP).union(Rights::TRANSFER))?))
        }
        (Verdict::Claim, Request::Mem { page, pages }) => {
            let cap = ok(nomad::resources::claim(
                world.group,
                CapKind::Owned,
                boot::RES_MMIO,
                page * 0x1000,
                pages * 0x1000,
                boot::RES_R | boot::RES_W | boot::RES_CACHE_UC,
            ))?;
            Some((WINDOW_OK, ok(nomad::cap::cap_mint(cap, CapKind::Owned, mem_rights, 0))?))
        }
        (Verdict::Claim, Request::Ports { base, count }) => {
            let cap = ok(nomad::resources::claim(
                world.group,
                CapKind::Owned,
                boot::RES_IOPORT,
                u64::from(base),
                u64::from(count),
                boot::RES_R | boot::RES_W,
            ))?;
            let rights = Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER);
            Some((WINDOW_OK, ok(nomad::cap::cap_mint(cap, CapKind::Owned, rights, 0))?))
        }
        (Verdict::Claim, Request::Irq { line }) => {
            let cap = ok(nomad::resources::claim(world.group, CapKind::Owned, boot::RES_IRQ, u64::from(line), 1, 0))?;
            let rights = Rights::WRITE.union(Rights::ACK).union(Rights::WAIT).union(Rights::TRANSFER);
            let granted = ok(nomad::cap::cap_mint(cap, CapKind::Owned, rights, 0))?;
            world.acpi_line = Some(line);
            Some((WINDOW_OK, granted))
        }
        (Verdict::Config { offset }, Request::Config { .. }) => {
            let ecam = world.ecam?;
            let writable = config_writable(ecam_class(world, &ecam, offset)?);
            let slice = ok(nomad::mem::mem_slice_at(ecam.cap, CapKind::Owned, offset as usize, 0x1000))?;
            let rights = if writable { mem_rights } else { Rights::READ.union(Rights::MAP).union(Rights::TRANSFER) };
            Some((if writable { WINDOW_OK } else { WINDOW_OK_RO }, narrow(slice, rights)?))
        }
        _ => None,
    }
}

/// A function's class register, read through a passing one-page mapping.
fn ecam_class(world: &World, ecam: &Span, offset: u64) -> Option<u32> {
    const VA: usize = 0x0000_0002_7000_0000; // usb_grants' window, long unmapped
    let first = (offset / 0x1000) as usize;
    if let SysResult::Err(_) = nomad::mem::mem_map_range(
        ecam.cap,
        CapKind::Owned,
        world.self_as,
        CapKind::Owned,
        VA,
        Rights::READ,
        first,
        1,
    ) {
        return None;
    }
    // SAFETY: the page was just mapped readable; register 8 is inside it.
    let class = unsafe { ((VA + 8) as *const u32).read_volatile() };
    let _ = nomad::mem::mem_unmap(world.self_as, VA, 0x1000);
    Some(class)
}

// ---------------------------------------------------------------------------
// The loop
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
extern "C" fn _start(_arg0: usize, _arg1: usize) -> ! {
    // Module 0 starts bare: no tranche (arg0 = 0), no self-AS handle
    // (arg1 = 0) — the seed caps are the whole birthright, discovered
    // below. Documented at PORT.md: the manifest ask.
    say(b"init: root up (nomad module 0)");

    // ---- the birthright ----
    let scanned = scan_resource_table();
    if scanned == 0 {
        say(b"init: empty resource table");
    }
    let Some(mut world) = discover_world() else {
        say(b"init: required seed cap absent");
        nomad::task::task_exit(1);
    };
    if world.pool.is_none() {
        say(b"init: root pool cap absent");
    }
    if world.supervision.0 == 0 {
        say(b"init: supervision channel refused");
        // The keeper without a channel is a brick: die loudly.
        nomad::task::task_exit(1);
    }

    // ---- the boot set: the pack's plan ----
    let planned = load_plan(world.self_as);
    let mut tag: [u8; 32] = *b"init: plan entries=XX...........";
    hex_into(&mut tag[19..21], planned as u64);
    say(&tag);
    let fresh_budget = world.policy.fresh_budget();
    for index in 0..planned {
        let _ = raise_entry(&mut world, index, fresh_budget);
    }

    // ---- the service door (the coordinator round's, honestly) ----
    say(b"init: service door: coordinator round");

    // ---- the keeper loop: one park point ----
    loop {
        let mut caps = [0u64; 5];
        let (res, badge) = ipc::ipc_recv_buf(
            world.supervision,
            CapKind::Owned,
            caps.as_mut_ptr() as usize,
            caps.len(),
        );
        let word = match res {
            SysResult::Ok(v) => v,
            SysResult::Err(c) => {
                // The root's own receiver died: the root's death (the
                // module docs' stance).
                let mut tag: [u8; 32] = *b"init: supervision recv XXXX.....";
                hex_into(&mut tag[23..27], c as u64);
                say(&tag);
                nomad::task::task_exit(2);
            }
        };
        let cap_count = (caps[0] as usize).min(caps.len() - 1);
        let window = platabi::window::Request::decode(word as u64);
        let mut keep = 0;
        match (window, world.children.by_badge(badge)) {
            // The power role asks for the firmware's way off: srv-acpi's
            // door gets the word (srv-acpi comes up after the power role,
            // so no grant could have carried its door).
            (Some(Some(platabi::window::Request::PowerOff)), Some(child))
                if plan()[child.module as usize].role == (BootRole::Platform { hid: boot::plat::ACPI_POWER }) =>
            {
                if let Some(lane) = world.acpi_cmd {
                    let _ = ipc::ipc_try_send(lane, CapKind::Ref, platabi::ACPI_CMD_OFF as usize);
                }
            }
            (Some(Some(platabi::window::Request::Sync)), Some(child))
                if cap_count >= 1 && sync_slot(plan()[child.module as usize].role).is_some() =>
            {
                if let Some(slot) = sync_slot(plan()[child.module as usize].role) {
                    ask_sync(&mut world, slot, CapHandle(caps[1] as usize));
                    keep = 1;
                }
            }
            (Some(Some(platabi::window::Request::Synced)), Some(child))
                if plan()[child.module as usize].role == BootRole::SrvFs =>
            {
                for ask in world.sync_asks.iter_mut().filter_map(Option::take) {
                    answer_sync(ask, platabi::window::WINDOW_OK);
                }
            }
            (Some(Some(platabi::window::Request::CmdLane)), Some(child))
                if plan()[child.module as usize].role == BootRole::Acpi && cap_count >= 1 =>
            {
                // Kept: the lane lives as long as srv-acpi (a new one
                // replaces the old).
                if let Some(old) = world.acpi_cmd.replace(CapHandle(caps[1] as usize)) {
                    let _ = nomad::cap::cap_destroy(old);
                }
                keep = 1;
            }
            (Some(request), Some(child)) if plan()[child.module as usize].role == BootRole::Acpi => {
                if cap_count >= 1 {
                    acpi_window(&mut world, request, CapHandle(caps[1] as usize));
                }
            }
            // Anyone else's window request is noise, never a fault.
            (Some(_), _) => {}
            (None, _) => handle_supervision(&mut world, badge, decode_supervision(word as u64)),
        }
        for &cap in &caps[1 + keep..1 + cap_count] {
            let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
        }
    }
}
