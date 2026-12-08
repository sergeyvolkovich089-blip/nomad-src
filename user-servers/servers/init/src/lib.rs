//! SRV.Sys.Init — the root task: the machine's process keeper and the
//! spawner of user-level servers, on the nomad kernel.
//!
//! The nomad kernel boots **module 0** as the only userspace task it
//! ever starts itself: a bare `TASK_START` with no argument (no
//! tranche — the boot's own design; PORT.md carries the manifest ask).
//! Its birthright is the **seed caps the kernel mints directly into
//! its cap table** (every `BootResourceTable` descriptor in table
//! order, the root task-group cap, its own AS cap, module 0's segment
//! frames) — discovered by `BOOT_INFO_QUERY` plus the seed-order
//! reconstruction (see [`facts`]).
//!
//! The library is the host-testable core; `main.rs` (`--features
//! boot`) is the composition root that wires the seed authority to it:
//!
//! * [`plan`] — the spawn **plan**: an ELF64 server image (the boot
//!   bundle's memory blob, the link layout preserved) into the segment
//!   list + entry words the loader consumes — the parsing logic and
//!   its refusals unchanged from the old tree;
//! * [`spawn`] — the plan's executor over the **nomad pipeline**
//!   (`nomad::loader`): the child's doorbell channel, the grants list
//!   (the tranche entries the loader bakes into the child's birthright
//!   page), `AS_CREATE → … → TASK_START`, and the supervision binds
//!   (`TASK_FAULT_BIND`/`TASK_EXIT_BIND`) that replace the old keeper
//!   designation and death watch;
//! * [`keeper`] — the children registry and the fault **verdict**: a
//!   bound child's fault arrives as one word on the supervision
//!   channel, badged with the child's id (the spawner's own badge);
//!   the registry is what turns the badge back into the thread cap a
//!   `TASK_RESUME(RESUME_KILL)` needs;
//! * [`proto`] — the `init.service` wire protocol: the operations a
//!   future coordinator (and, through it, the FS-integrated server
//!   loading round) asks of the root: `SPAWN`, `PING`, `KILL` (the
//!   root-raised child by supervision badge) and `ENUM` (the boot
//!   bundle's size);
//! * [`facts`] — the root's own facts: the `init.*` policy reader and
//!   the **boot set** (the bundle table — the servers the root raises
//!   at boot, their images a build-time embed away).
//!
//! ## The keeper model (v1)
//!
//! Every task this spawner raises is kept by the root: a fault stops
//! the child and lands one word on the supervision channel; the base
//! verdict is **reap** — `TASK_RESUME(RESUME_KILL)`, the kernel's kill
//! path (which also fires the child's exit bind; the echo is ignored
//! for an already-untracked child). The restart policy then decides: a
//! crash with budget left re-raises its bundle entry automatically (a
//! fresh child, the budget one notch lower); a deliberate exit
//! (`TASK_EXIT`'s death word) only retires the registry entry — the
//! kernel's kill path already tore the task down — and never
//! restarts. Resuming a faulted task (`RESUME_CONTINUE`, the
//! demand-paging half of the EROS loop) is the pager round's seam: the
//! verdict function is where that policy grows. The root itself has no
//! keeper — a task cannot be its own — so *its* fault is the kernel's
//! to answer: the machine halts loudly rather than wedging silently.
//!
//! ## The spawn source (v1 — the bundle)
//!
//! The v1 spawner raises the **boot bundle** (see [`facts`]): each
//! entry's image is embedded in the root's own data at build time,
//! linked for the loader's arena (`loader::layout::IMAGE_BASE`), so
//! the loader maps the segments at exactly the addresses the image was
//! linked for (no relocation runs at spawn time). The FS-integration
//! round swaps the source: image bytes arrive through SRV.FS windows
//! and Link's placement — the plan parser and the executor stay as
//! they are, only the image's origin moves.
#![no_std]

pub mod facts;
pub mod keeper;
pub mod plan;
pub mod proto;
pub mod spawn;

/// The service doorbell's badge-stable identity — FNV-1a 64 of
/// `"init.service"` (the same hash `var_id` freezes). The old world's
/// endpoint brand; the port's doorbell badges carry the same meaning
/// (a client's minted sender names its identity).
pub const SERVICE_BRAND: u64 = 0x113f_260b_2d3b_148a;

/// The badge a spawned task's own doorbell carries — the child's front
/// door, conveyed by the loader as `ROLE_DOORBELL` (the spawner keeps
/// the owned channel, the mint source of every future client sender
/// ref). FNV-1a 64 of `"init.spawned"`.
pub const SPAWNED_SERVICE_BRAND: u64 = 0xd43e_6321_6b72_293;

/// The FNV-1a 64 of a dotted name — the same `const fn` the boot
/// protocol freezes (`var_id`), kept here so the brands above carry
/// their derivation next to their literals.
pub const fn brand(name: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
        i += 1;
    }
    hash
}

const _: () = {
    assert!(SERVICE_BRAND == brand("init.service"));
    assert!(SPAWNED_SERVICE_BRAND == brand("init.spawned"));
};
