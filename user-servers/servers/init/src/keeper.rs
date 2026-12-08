//! The keeper half: the children registry and the fault verdict.
//!
//! The old kernel delivered a kept task's fault as a **stolen
//! invocation** on the keeper's start capability (the message's `r5`
//! naming the task); nomad replaces the whole mechanism with
//! `TASK_FAULT_BIND`/`TASK_EXIT_BIND` onto a channel: the faulted task
//! **stops**, the vector (or the death word) lands on the supervisor's
//! channel as one message, and the **badge of the binding** names the
//! child — the spawner chose the badge at bind time, so the registry
//! is what turns it back into the thread cap a `TASK_RESUME(
//! RESUME_KILL)` needs. The one piece of bookkeeping the kernel cannot
//! do for the keeper, exactly as before.
//!
//! The verdict is v1-stub policy, isolated on purpose: **everything is
//! reaped** (`TASK_RESUME(RESUME_KILL)` — the nomad kill path, which
//! also fires the child's exit bind with `TASK_DEATH_KILL`; the keeper
//! ignores that echo for an already-untracked child). The EROS loop's
//! other half — `TASK_RESUME(RESUME_CONTINUE)` after servicing the
//! fault, the demand-paging shape — arrives with the pager round; the
//! match below is where it grows.
//!
//! ## The restart half (2026-11-15, the application-plane round)
//!
//! A reaped child is not the end of the story: the root records each
//! child's **spawn source** (the boot-bundle index) and a restart
//! budget, and the fault verdict consults [`Policy`] before the
//! registry entry dies. A crash with budget left re-raises the module
//! (a fresh child, the budget one notch lower); a deliberate exit
//! never restarts (it arrives as the `TASK_DEATH_EXIT` word — the
//! kernel's kill path already tore the task down, the keeper only
//! retires the entry); a crash past the budget stays dead, loudly. The
//! budget never decays back (no timer in the root's birthright — the
//! same timeless strike clock SRV.Dev's failure budget keeps).

/// How many kept children the registry tracks: one per boot-set entry
/// — derived, not tuned (2026-12-09; it was 16). The root raises only
/// boot-set entries (`raise_entry`), a restart retires the dead entry
/// before re-raising, so the table never needs more. The root stays
/// allocation-free (a static table); an overflow is still the loud
/// `INIT_E_TABLE_FULL`, never a silent drop.
pub const CHILDREN_MAX: usize = crate::facts::BOOT_SET.len();

/// One kept child: the task the root raised (or adopted) and can reap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Child {
    /// The child's **supervision badge** — the root's own id, chosen
    /// at spawn time and baked into the fault/exit binds: every fault
    /// vector and death word arrives on the supervision channel badged
    /// with it (the old kernel task id's replacement — the badge is
    /// the *root's* naming, not the kernel's).
    pub badge: u64,
    /// The root's thread cap on the child (`TASK_CTX_CREATE`'s
    /// result) — the reap (`TASK_RESUME(RESUME_KILL)` / `TASK_KILL`)
    /// and, later, the resume/demand-page lever.
    pub ctx: nomad::cap::CapHandle,
    /// The spawn source: the boot-bundle index the child was raised
    /// (and re-raised) from — the restart's coordinate.
    pub module: u16,
    /// The restart budget left (a crash with budget left re-raises
    /// the module; past it, the child stays dead).
    pub restarts_left: u8,
}

/// The registry: a fixed-slot table keyed by supervision badge.
#[derive(Debug)]
pub struct Children {
    slots: [Option<Child>; CHILDREN_MAX],
}

impl Children {
    /// An empty registry.
    pub const fn new() -> Self {
        Self {
            slots: [None; CHILDREN_MAX],
        }
    }

    /// Registers a child. Refuses when full or when the badge is
    /// already tracked — both are coordinator bugs worth a loud word.
    pub fn add(&mut self, child: Child) -> Result<(), RegisterError> {
        if self.by_badge(child.badge).is_some() {
            return Err(RegisterError::AlreadyTracked(child.badge));
        }
        let slot = self.slots.iter().position(Option::is_none);
        match slot {
            Some(i) => {
                self.slots[i] = Some(child);
                Ok(())
            }
            None => Err(RegisterError::Full),
        }
    }

    /// The child tracked under `badge`, if any.
    pub fn by_badge(&self, badge: u64) -> Option<Child> {
        self.slots
            .iter()
            .flatten()
            .find(|c| c.badge == badge)
            .copied()
    }

    /// Forgets the child tracked under `badge` — the reap's second
    /// half, after the kill. Returns whether anything was tracked.
    pub fn remove_by_badge(&mut self, badge: u64) -> bool {
        if let Some(i) = self.slots.iter().position(|c| {
            matches!(c, Some(child) if child.badge == badge)
        }) {
            self.slots[i] = None;
            true
        } else {
            false
        }
    }

    /// How many children are tracked.
    pub fn len(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Whether nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Why a registration refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// The registry's fixed table is full.
    Full,
    /// The badge is already tracked (a duplicate spawn).
    AlreadyTracked(u64),
}

/// What the keeper does with a faulted task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultVerdict {
    /// Kill the stopped task — `TASK_RESUME(RESUME_KILL)`, the v1
    /// answer to every fault: the kernel's kill path tears the task
    /// down (its exit bind fires `TASK_DEATH_KILL` — an echo the
    /// keeper ignores for the already-untracked child), the operator
    /// re-raises it through `INIT_OP_SPAWN`.
    Reap,
    /// Resume the stopped task at its faulting rip — the demand-paging
    /// shape (`TASK_RESUME(RESUME_CONTINUE)` after servicing the
    /// fault). The pager round's seam; v1 never answers it.
    Resume,
}

/// The restart policy (the `init.*` facts' world): whether a reaped
/// crash re-raises its module, and how many times. A deliberate exit
/// never restarts regardless (the death-word branch, not the fault
/// branch, owns that death).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// `init.restart` = `on`/`off` (default `on` — a server root that
    /// gives up on its children is a brick).
    pub restart: bool,
    /// `init.restart.budget` (default 3): the per-child crash budget.
    pub budget: u8,
}

impl Default for Policy {
    fn default() -> Self {
        Self { restart: true, budget: 3 }
    }
}

impl Policy {
    /// A fresh child's starting budget under this policy.
    pub const fn fresh_budget(&self) -> u8 {
        self.budget
    }

    /// The verdict after a crash reaped `child`: re-raise the module
    /// (with the budget one notch lower), or let it stay dead.
    pub fn on_crash(&self, child: &Child) -> CrashVerdict {
        if self.restart && child.restarts_left > 0 {
            CrashVerdict::Restart { module: child.module as usize, budget: child.restarts_left - 1 }
        } else {
            CrashVerdict::Dead
        }
    }
}

/// What a crash's reap does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashVerdict {
    /// Re-raise boot-bundle module `module` with `budget` restarts left.
    Restart { module: usize, budget: u8 },
    /// The budget is spent (or the policy is off): the child stays
    /// dead, loudly — the boot log's line is the operator's cue.
    Dead,
}

/// The verdict on a fault: `vector` is the CPU fault vector the
/// kernel delivered (x86-64: 0 divide, 6 illegal instruction, 13
/// general protection, 14 page fault…). The v1 policy is uniformly
/// [`FaultVerdict::Reap`] — the match shape below is the seam the
/// pager round fills (a page fault on an address the keeper can map
/// becomes a `Resume` with the mapping installed first).
pub fn verdict(_vector: u64) -> FaultVerdict {
    FaultVerdict::Reap
}

/// What one supervision-channel word says: the kernel's own encoding —
/// death words ride bits 60..62 (`abi::TASK_DEATH_*`), fault vectors
/// are small (the CPU vector number).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supervision {
    /// A bound task faulted and stopped: the word is the CPU fault
    /// vector; the details ride behind `TASK_FAULT_INFO`.
    Fault { vector: u64 },
    /// A bound task died: the word is `TASK_DEATH_* | payload` (a
    /// deliberate `TASK_EXIT`'s status, or the kill/fault markers).
    Exit { word: u64 },
}

/// Decodes one supervision word (see [`Supervision`]).
pub fn decode_supervision(word: u64) -> Supervision {
    let death = (nomad::abi::TASK_DEATH_EXIT
        | nomad::abi::TASK_DEATH_KILL
        | nomad::abi::TASK_DEATH_FAULT) as u64;
    if word & death != 0 {
        Supervision::Exit { word }
    } else {
        Supervision::Fault { vector: word }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(badge: u64) -> Child {
        Child { badge, ctx: nomad::cap::CapHandle(0x51), module: 2, restarts_left: 3 }
    }

    #[test]
    fn add_lookup_remove_round_trip() {
        let mut kids = Children::new();
        assert!(kids.is_empty());
        kids.add(child(7)).unwrap();
        kids.add(Child { badge: 9, ctx: nomad::cap::CapHandle(0x52), module: 1, restarts_left: 1 })
            .unwrap();
        assert_eq!(kids.len(), 2);
        assert_eq!(
            kids.by_badge(9),
            Some(Child { badge: 9, ctx: nomad::cap::CapHandle(0x52), module: 1, restarts_left: 1 })
        );
        assert_eq!(kids.by_badge(8), None);

        assert!(kids.remove_by_badge(7));
        assert!(!kids.remove_by_badge(7));
        assert_eq!(kids.by_badge(7), None);
        assert_eq!(kids.len(), 1);

        // The freed slot is reusable.
        kids.add(Child { badge: 11, ctx: nomad::cap::CapHandle(0x53), module: 0, restarts_left: 0 })
            .unwrap();
        assert_eq!(kids.len(), 2);
    }

    #[test]
    fn duplicate_badges_and_overflow_refuse_loudly() {
        let mut kids = Children::new();
        for badge in 0..CHILDREN_MAX as u64 {
            kids.add(Child {
                badge,
                ctx: nomad::cap::CapHandle(badge as usize),
                module: 0,
                restarts_left: 0,
            })
            .unwrap();
        }
        assert_eq!(kids.add(child(100)), Err(RegisterError::Full));
        assert_eq!(kids.add(child(0)), Err(RegisterError::AlreadyTracked(0)));
        // A removal frees exactly one slot.
        assert!(kids.remove_by_badge(3));
        kids.add(child(100)).unwrap();
        assert_eq!(kids.len(), CHILDREN_MAX);
    }

    #[test]
    fn the_v1_verdict_is_uniformly_reap() {
        // The x86-64 vectors the keeper actually sees: 0 (#DE), 6
        // (#UD), 13 (#GP), 14 (#PF).
        for vector in [0, 6, 13, 14] {
            assert_eq!(verdict(vector), FaultVerdict::Reap);
        }
    }

    #[test]
    fn a_crash_with_budget_restarts_and_spends_one_notch() {
        let policy = Policy::default();
        let kid = Child { restarts_left: policy.fresh_budget(), ..child(7) };
        assert_eq!(
            policy.on_crash(&kid),
            CrashVerdict::Restart { module: 2, budget: 2 },
            "three restarts fresh: a crash spends one"
        );
        // The last notch: one more restart, then dead.
        let last = Child { restarts_left: 1, ..child(8) };
        assert_eq!(policy.on_crash(&last), CrashVerdict::Restart { module: 2, budget: 0 });
        let spent = Child { restarts_left: 0, ..child(9) };
        assert_eq!(policy.on_crash(&spent), CrashVerdict::Dead);
    }

    #[test]
    fn an_off_policy_and_a_zero_budget_never_restart() {
        let off = Policy { restart: false, budget: 3 };
        assert_eq!(off.on_crash(&child(7)), CrashVerdict::Dead);
        let zero = Policy { restart: true, budget: 0 };
        assert_eq!(zero.fresh_budget(), 0);
        assert_eq!(
            zero.on_crash(&Child { restarts_left: 0, ..child(7) }),
            CrashVerdict::Dead
        );
    }

    #[test]
    fn supervision_words_split_by_their_top_bits() {
        // A fault vector: small, no death markers.
        assert_eq!(decode_supervision(14), Supervision::Fault { vector: 14 });
        assert_eq!(decode_supervision(0), Supervision::Fault { vector: 0 });
        // The deliberate exit: the marker | the status payload.
        assert_eq!(
            decode_supervision(nomad::abi::TASK_DEATH_EXIT as u64 | 3),
            Supervision::Exit { word: nomad::abi::TASK_DEATH_EXIT as u64 | 3 }
        );
        // The kill echo (the RESUME_KILL reap's own word).
        assert_eq!(
            decode_supervision(nomad::abi::TASK_DEATH_KILL as u64),
            Supervision::Exit { word: nomad::abi::TASK_DEATH_KILL as u64 }
        );
        assert_eq!(
            decode_supervision(nomad::abi::TASK_DEATH_FAULT as u64 | 14),
            Supervision::Exit { word: nomad::abi::TASK_DEATH_FAULT as u64 | 14 }
        );
    }
}
