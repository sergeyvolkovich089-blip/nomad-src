//! A second context in the caller's own process (2026-12-08): the same
//! verbs the demux worker uses (`TASK_CREATE` on the self-AS cap →
//! `TASK_CTX_CREATE` → `TASK_CTX_REGS` → `TASK_START`), for any entry.
//!
//! The thread shares the address space and the cap tables with its
//! creator; everything both touch must be `Sync` for real (a lock or an
//! atomic) — the process is no longer single-threaded once this returns.
//! The stack is the caller's (a static array, 16-aligned top).

use crate::abi::CapKind;
use crate::cap::CapHandle;
use crate::task;
use crate::SysResult;

/// A started thread's caps (the creator keeps them for the thread's life).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thread {
    pub tcb: CapHandle,
    pub ctx: CapHandle,
}

fn checked(res: SysResult) -> Result<usize, u32> {
    match res {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(c) => Err(c),
    }
}

/// Starts `entry(arg)` on `stack_top` (16-aligned) at priority `prio`.
/// A refusal destroys what was built (nothing half-started survives).
pub fn spawn(
    as_cap: CapHandle,
    as_kind: CapKind,
    prio: usize,
    entry: extern "C" fn(u64) -> !,
    arg: u64,
    stack_top: usize,
) -> Result<Thread, u32> {
    if stack_top == 0 || stack_top & 0xF != 0 {
        return Err(crate::abi::code::BAD_ARGUMENT);
    }
    let tcb = CapHandle(checked(task::task_create(as_cap, as_kind))?);
    let ctx = match checked(task::task_ctx_create(tcb, CapKind::Owned, prio)) {
        Ok(c) => CapHandle(c),
        Err(e) => {
            let _ = crate::cap::cap_destroy(tcb);
            return Err(e);
        }
    };
    let started = checked(task::task_ctx_regs(ctx, CapKind::Owned, entry as usize, stack_top, arg as usize, 0))
        .and_then(|_| checked(task::task_start(ctx, CapKind::Owned)));
    if let Err(e) = started {
        let _ = crate::cap::cap_destroy(ctx);
        let _ = crate::cap::cap_destroy(tcb);
        return Err(e);
    }
    Ok(Thread { tcb, ctx })
}
