//! The plan's executor: the nomad spawn pipeline driven against the
//! root's own authority.
//!
//! The old seam (`SYS_ENDPOINT_CREATE` → `SYS_POOL_CREATE` →
//! `SYS_TASK_CREATE` → grants → the page dance → `SYS_KEEPER_SET` →
//! `SYS_TASK_START`) mirrored the OLD kernel's ABI. The nomad pipeline
//! is [`nomad::loader`]: `AS_CREATE` → per-segment
//! `MEM_ALLOC`/`MEM_MAP` (W^X per mapping, the copy window in the
//! spawner's own space) → the stack → the **boot tranche**
//! (`CAP_MINT_INTO` of every birthright cap, one page the child reads
//! at `arg0`) → `TASK_CREATE` → `TASK_CTX_CREATE` → `TASK_CTX_REGS` →
//! `TASK_START`. That pipeline — its order and its arguments — is
//! host-pinned by `libnomad`'s own tests; this module owns what sits
//! around it:
//!
//! ```text
//! IPC_CHANNEL_CREATE          the child's doorbell (the spawner keeps
//!                             the owned channel — the mint source of
//!                             every future client sender ref, exactly
//!                             the old "the spawner keeps the endpoint"
//!                             rule)
//! build the grants            the doorbell receiver (ROLE_DOORBELL,
//!                             READ — the child parks here) plus the
//!                             caller's entries (ROLE_PARENT,
//!                             ROLE_POOL, ROLE_MMIO, ROLE_IRQ…: source
//!                             handles are the spawner's own caps)
//! Loader::spawn               the pipeline above (tranche baked from
//!                             the grants; arg0 = its VA, arg1 = the
//!                             child's self-AS handle)
//! TASK_FAULT_BIND             the child's faults stop it and land on
//!                             the spawner's supervision channel,
//!                             badged with the child's id (the old
//!                             keeper's stolen invocation, replaced)
//! TASK_EXIT_BIND              the death word likewise (the old
//!                             `SYS_WATCH` death watch, replaced)
//! ```
//!
//! ## The doorbell's rights, honestly
//!
//! `IPC_CHANNEL_CREATE` yields the owned channel (READ|WRITE|
//! TRANSFER); `CAP_MINT_INTO` conveys the child a **reference**, and
//! the loader narrows by role — `ROLE_DOORBELL` mints READ (the
//! receiver side; the child cannot send on its own front door, only
//! receive). The spawner's own lever is a minted sender ref
//! (WRITE|TRANSFER, the composition's business — see `main.rs`).
//!
//! ## What v1 does not convey (the honest edges)
//!
//! * **TLS** (2026-12-07): the plan's `PT_TLS` template travels to the
//!   loader ([`loader::TlsImage`]), which builds the main thread's
//!   block and binds it with `TASK_TLS` (`nomad::tls`).
//! * **No CPU donation** — the child runs at its plan priority; the
//!   scheduler-donation policy arrives with real clients.
//! * **The stack is the loader's** (`loader::layout::STACK_TOP`, one
//!   order-4 range) — the old baked stack extension inside the module
//!   blob becomes plain zero pages (the parser still validates the
//!   writable top; the bytes are harmless).
//! * **The image must be linked for the loader's arena**
//!   (`loader::layout::IMAGE_BASE`): the old blobs were relocated
//!   against a baked placement; the nomad child is placed by the
//!   loader, so the bundle step links the servers at `IMAGE_BASE` (the
//!   crate docs' build-time step).

use crate::plan::{PAGE, PLAN_MAX_SEGMENTS, SegmentKind, SpawnPlan};

use nomad::cap::CapHandle;
use nomad::loader::{self, Loader, LoaderSys, Segment};
use nomad::tranche::Entry;

/// The doorbell channel's ring capacity (a power of two, the kernel's
/// IPC rule; 16 covers a boot server's connect trains and request
/// batches generously).
pub const DOORBELL_CAPACITY: usize = 16;

/// The authority the spawner runs on, discovered once at composition
/// (all kernel-seeded **owned** caps — module 0 is the one process the
/// kernel provisions directly).
#[derive(Clone, Copy, Debug)]
pub struct SpawnAuthority {
    /// The root task-group cap — `AS_CREATE`'s argument (the
    /// Fuchsia job→process rule: the group is the explicit authority
    /// to add members).
    pub group: CapHandle,
    /// The memory pool — the source of every frame the pipeline draws
    /// (`MEM_ALLOC`). **PORT.md gap**: the kernel as extracted seeds
    /// no pool cap into module 0; the spawn path refuses loudly until
    /// boot mints one.
    pub pool: CapHandle,
    /// The spawner's own AS cap — the copy windows' target space.
    pub self_as: CapHandle,
    /// The supervision channel (the spawner's own receiver): every
    /// child's faults and death words land here, badged with the
    /// child's id.
    pub supervision: CapHandle,
}

/// Why a spawn refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// A kernel effect refused — the ABI error code (the half-built
    /// child's teardown is the kernel's `CAP_REVOKE`/kill path).
    Kernel(u32),
    /// The plan is malformed (the loader's own validation: unaligned
    /// or overlapping segments, the entry outside any executable
    /// segment).
    BadPlan,
    /// The loader's own cap/window budget ran out.
    Budget,
}

impl From<loader::SpawnError> for SpawnError {
    fn from(e: loader::SpawnError) -> Self {
        match e {
            loader::SpawnError::Kernel(c) => SpawnError::Kernel(c),
            loader::SpawnError::BadPlan => SpawnError::BadPlan,
            loader::SpawnError::Budget => SpawnError::Budget,
        }
    }
}

/// What a successful spawn left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spawned {
    /// The child's AS cap (owned by the spawner — the mediation lever:
    /// windows into the child's space if a pager round ever needs one).
    pub as_cap: CapHandle,
    /// The child's program cap (TCB — the anchor).
    pub tcb: CapHandle,
    /// The child's main thread cap (TaskKObj — the kill/resume lever
    /// and the bind target; the old `proc_cap`'s twin).
    pub ctx: CapHandle,
    /// One past the last image page (the child's placement frontier).
    pub image_end: u64,
    /// The child's doorbell channel, owned by the spawner: the mint
    /// source of every future client sender ref (the old rule — the
    /// spawner keeps the endpoint's mint source — carried over).
    pub doorbell: CapHandle,
    /// The doorbell is the predecessor's ([`respawn_on_door`]): never
    /// released on a rollback.
    pub door_reused: bool,
}

/// The spawn path's kernel effects **around** the loader pipeline: the
/// doorbell channel and the supervision binds. The pipeline itself
/// sits behind [`LoaderSys`] (libnomad's seam — its order is pinned by
/// libnomad's own tests); this seam is what this module adds, pinned
/// by the tests below.
pub trait SupervisorSys {
    /// `IPC_CHANNEL_CREATE(capacity)` → the owned channel.
    fn channel_create(&mut self, capacity: usize) -> Result<CapHandle, u32>;
    /// `TASK_FAULT_BIND(ctx, …, target, badge)` — the child's faults
    /// stop it and deliver the vector on the target channel.
    fn fault_bind(&mut self, ctx: CapHandle, target: CapHandle, badge: u64) -> Result<(), u32>;
    /// `TASK_EXIT_BIND(ctx, …, target, badge)` — the death word on the
    /// target channel (the old `SYS_WATCH`'s replacement).
    fn exit_bind(&mut self, ctx: CapHandle, target: CapHandle, badge: u64) -> Result<(), u32>;
    /// `TASK_KILL(ctx)` — the rollback of a bind refusal: the
    /// suspended child goes down without ever having run.
    fn task_kill(&mut self, ctx: CapHandle) -> Result<(), u32>;
    /// Releases the doorbell channel of a spawn that did not make it
    /// out (a leak would hold the kernel's channel and the mint
    /// source forever).
    fn channel_destroy(&mut self, chan: CapHandle) -> Result<(), u32>;
}

/// Converts the parsed plan's segments into the loader's [`Segment`]s:
/// whole pages at the plan's placement (the blob keeps the link
/// layout, so a segment's file content *is* its whole page range — the
/// blob is a memory image, and the frames arrive zeroed for the tail).
///
/// `plan.base` must be the loader's arena base
/// (`loader::layout::IMAGE_BASE`): the child is placed by the loader,
/// not by a baked module placement.
pub fn loader_segments(plan: &SpawnPlan) -> [Segment; PLAN_MAX_SEGMENTS] {
    let mut out = [Segment {
        vaddr: 0,
        filesz: 0,
        memsz: 0,
        executable: false,
    }; PLAN_MAX_SEGMENTS];
    for (slot, seg) in out.iter_mut().zip(plan.segments[..plan.count].iter()) {
        let pages = seg.pages;
        *slot = Segment {
            vaddr: plan.vaddr(seg.page_off),
            filesz: pages * PAGE,
            memsz: pages * PAGE,
            executable: seg.kind == SegmentKind::Rx,
        };
    }
    out
}

/// The grants list the loader bakes into the child's tranche: the
/// doorbell receiver first (the loader's own order — `ROLE_SELF_AS` is
/// prepended by the loader itself), then the caller's entries
/// verbatim. `doorbell` is the spawner's owned channel; the loader
/// mints the child a READ-narrowed reference (`ROLE_DOORBELL`) badged
/// with the child's supervision id — the boot task's **pid** (libposix's
/// `getpid` reads this badge; SRV.Exec's pids start at
/// `permabi::PM_PID_FIRST`, above every supervision id, so the two
/// spaces never meet and no task answers pid 0).
pub fn doorbell_grant(doorbell: CapHandle, badge: u64) -> Entry {
    Entry {
        kind: nomad::tranche::ROLE_DOORBELL,
        handle: doorbell.0 as u64,
        badge,
        aux: 0,
    }
}

/// The spawn staging: the tranche page's whole capacity (the doorbell,
/// the caller's grants, the door mint).
pub const SPAWN_GRANTS: usize = nomad::tranche::MAX_ENTRIES;

/// Runs the whole sequence: doorbell → grants → the loader pipeline →
/// the supervision binds. `extra_grants` are the caller's birthright
/// entries (source handles in the spawner's table — `ROLE_PARENT`,
/// `ROLE_POOL`, `ROLE_MMIO`, `ROLE_IRQ`…); `badge` is the child's
/// supervision id (nonzero, the spawner's own counter — every fault
/// and death word arrives badged with it).
///
/// The child is assembled **suspended** and stays that way: the binds
/// land before it could ever run, and the caller starts it through
/// `nomad::task::task_start` once it has registered the child (the
/// SERVER-IPC order: assemble → watch → register → run). On any
/// refusal the raw code travels back in [`SpawnError::Kernel`] and
/// the spawn leaves nothing behind — the suspended child is killed,
/// the doorbell channel released.
pub fn spawn<S: LoaderSys + SupervisorSys>(
    sys: &mut S,
    auth: &SpawnAuthority,
    plan: &SpawnPlan,
    image: &[u8],
    extra_grants: &[Entry],
    badge: u64,
    prio: usize,
) -> Result<Spawned, SpawnError> {
    spawn_with(sys, auth, plan, image, extra_grants, badge, prio, nomad::loader::Placement::fixed())
}

/// Same as [`spawn`], with explicit ASLR stack/TLS placement and RELRO range.
pub fn spawn_with<S: LoaderSys + SupervisorSys>(
    sys: &mut S,
    auth: &SpawnAuthority,
    plan: &SpawnPlan,
    image: &[u8],
    extra_grants: &[Entry],
    badge: u64,
    prio: usize,
    placement: nomad::loader::Placement,
) -> Result<Spawned, SpawnError> {
    spawn_on(sys, auth, plan, image, extra_grants, badge, prio, placement, None)
}

/// [`spawn_with`] on an existing door: a restarted server receives on the
/// channel its predecessor had, so every client keeps its sender and only
/// has to connect again (SERVER-IPC, P1 «восстановление клиентов»). The
/// door stays the spawner's: a refusal never destroys it.
pub fn respawn_on_door<S: LoaderSys + SupervisorSys>(
    sys: &mut S,
    auth: &SpawnAuthority,
    plan: &SpawnPlan,
    image: &[u8],
    extra_grants: &[Entry],
    badge: u64,
    prio: usize,
    placement: nomad::loader::Placement,
    door: CapHandle,
) -> Result<Spawned, SpawnError> {
    spawn_on(sys, auth, plan, image, extra_grants, badge, prio, placement, Some(door))
}

fn spawn_on<S: LoaderSys + SupervisorSys>(
    sys: &mut S,
    auth: &SpawnAuthority,
    plan: &SpawnPlan,
    image: &[u8],
    extra_grants: &[Entry],
    badge: u64,
    prio: usize,
    mut placement: nomad::loader::Placement,
    door: Option<CapHandle>,
) -> Result<Spawned, SpawnError> {
    if placement.relro.is_none() {
        placement.relro = plan.relro;
    }
    // 1. The child's doorbell — before anything else, so a refusal
    //    leaves no half-conveyed birthright behind. A restart takes the
    //    old one (and never releases it on a refusal: it is still the
    //    door the clients hold).
    let reused = door.is_some();
    let doorbell = match door {
        Some(d) => d,
        None => sys
            .channel_create(DOORBELL_CAPACITY)
            .map_err(SpawnError::Kernel)?,
    };

    // 2. The grants: the doorbell receiver, then the caller's entries.
    //    (Fixed-size staging: the tranche page holds ~127 entries; the
    //    birthright is a handful.)
    let mut grants = [Entry {
        kind: 0,
        handle: 0,
        badge: 0,
        aux: 0,
    }; SPAWN_GRANTS];
    grants[0] = doorbell_grant(doorbell, badge);
    let mut n = 1 + extra_grants.len().min(grants.len() - 1);
    grants[1..n].copy_from_slice(&extra_grants[..n - 1]);
    for grant in &mut grants[1..n] {
        if nomad::tranche::role_of(grant.kind) == nomad::tranche::ROLE_DOOR_MINT {
            grant.handle = doorbell.0 as u64;
        }
    }
    // Every server mints its connections' own senders (libnomad's
    // ServerLoop: one badge per connection, so connections of one
    // identity never share a ring) — the door-mint over its own door,
    // unless the composition already granted it.
    let has_mint = grants[1..n]
        .iter()
        .any(|g| nomad::tranche::role_of(g.kind) == nomad::tranche::ROLE_DOOR_MINT);
    if !has_mint && n < grants.len() {
        grants[n] = Entry {
            kind: nomad::tranche::ROLE_DOOR_MINT | nomad::tranche::GRANT_DELEGATE,
            handle: doorbell.0 as u64,
            badge: 0,
            aux: 0,
        };
        n += 1;
    }

    // 3. The loader plan and the pipeline — suspended: nothing of the
    //    child runs until the caller has bound and registered it.
    let segments = loader_segments(plan);
    let loader_plan = loader::SpawnPlan {
        entry: plan.entry,
        segments: &segments[..plan.count],
        grants: &grants[..n],
        prio,
        tls: plan.tls.map(|t| loader::TlsImage {
            template: nomad::tls::Template {
                vaddr: plan.vaddr(t.voff),
                filesz: t.filesz,
                memsz: t.memsz,
                align: t.align,
            },
            // The module window is the image slice: offset = voff.
            init_off: t.voff as usize,
        }),
    };
    let mut loader = Loader::new(
        sys,
        auth.group,
        auth.pool,
        auth.self_as,
        // The spawner's copy windows: the loader's own arena ceiling
        // carves the spawner's scratch out of the same convention
        // every server's window manager follows.
        nomad::loader::layout::WINDOW_BASE,
        nomad::loader::layout::WINDOW_CEILING,
    );
    let out = match loader.spawn_suspended(&loader_plan, image, plan.base, placement) {
        Ok(out) => out,
        Err(e) => {
            if !reused {
                let _ = sys.channel_destroy(doorbell);
            }
            return Err(e.into());
        }
    };

    // 4. The supervision binds — while the child is still suspended,
    //    so an early fault or exit can no longer escape the watches
    //    (the old order ran the task first and raced the binds). A
    //    refusal rolls the whole spawn back: the suspended child is
    //    killed, the doorbell channel released.
    if let Err(code) = sys.fault_bind(out.ctx, auth.supervision, badge) {
        let _ = sys.task_kill(out.ctx);
        if !reused {
            let _ = sys.channel_destroy(doorbell);
        }
        return Err(SpawnError::Kernel(code));
    }
    if let Err(code) = sys.exit_bind(out.ctx, auth.supervision, badge) {
        let _ = sys.task_kill(out.ctx);
        if !reused {
            let _ = sys.channel_destroy(doorbell);
        }
        return Err(SpawnError::Kernel(code));
    }

    Ok(Spawned {
        as_cap: out.as_cap,
        tcb: out.tcb,
        ctx: out.ctx,
        image_end: out.image_end,
        doorbell,
        door_reused: reused,
    })
}
