//! The IRQ-plane demux worker — the bridge between nomad's sleep
//! handles and the server loop's doorbell (PORT.md's gap №4).
//!
//! nomad binds an IRQ line to a **sleep handle** (`IRQ_BIND`), not to
//! a channel: the line accumulates its badge in the handle's
//! notification queue and `SLEEP_WAIT` hands the accumulated word to
//! one waiter. The server loop, though, parks in `IPC_RECV` on its
//! doorbell channel — a line's wake would reach nobody. This module
//! is the missing bridge: a **second context of the server's own
//! process** (`TASK_CREATE` on the self-AS cap → `TASK_CTX_CREATE` →
//! `TASK_CTX_REGS` → `TASK_START`) that sleeps on the handle and
//! forwards each pending line as one `IRQ` doorbell word into the
//! loop's own doorbell — the `wire::door::IRQ` lane the loop already
//! dispatches to [`crate::server::Handler::irq`] (device service and
//! `IRQ_ACK` live there, as ever).
//!
//! # Disciplines
//!
//! * The worker's config is **frozen before `TASK_START`** and never
//!   mutates after — the composition root is its single writer, the
//!   worker its only reader; no data races by construction.
//! * The worker's stack is a static BSS array (no guard page — v1;
//!   the worker only walks a shallow frame).
//! * Any refusal — a line that won't bind, a context that won't
//!   spawn — **rolls the binds back** (a masked line held by nobody
//!   would mute the device) and returns `Err`: the caller degrades to
//!   the v1 discipline (request-boundary polling), nothing dies.
//! * A closed doorbell is a dying server: the worker `TASK_EXIT`s
//!   (fail-closed, never a busy loop). A *full* doorbell is a busy
//!   server: the worker yields and retries the same word, so no line's
//!   wake (and no `IRQ_ACK` that hangs on it) is lost.
//! * An optional **tick** ([`Tick`]): the worker parks with a deadline
//!   (`FUTEX_WAIT` on the same handle — `SLEEP_WAIT` takes no deadline)
//!   and forwards the tick's line word on each expiry. Drivers that
//!   need periodic work (media polling, watchdogs) get it without a
//!   timer server and without a busy loop.
//!
//! **Runs only on the target** for the real syscalls; the spawn
//! dialogue and the demux step are pure and host-tested (the seam
//! discipline — [`DemuxSys`], [`WorkerLane`]).

use crate::abi::CapKind;
use crate::cap::CapHandle;
use crate::ipc;
use crate::time;
use crate::sleep;
use crate::task;
use crate::wire;
use crate::SysResult;

/// One bound line: the cap (a conveyed `ROLE_IRQ` reference or an
/// owned `MSI_ALLOC` claim) plus the word the worker forwards — the
/// value the server's `Handler::irq` expects (a GSI badge for
/// conveyed lines, the claim's own handle for MSI vectors).
#[derive(Clone, Copy)]
pub struct DemuxLine {
    /// The line cap's handle.
    pub cap: CapHandle,
    /// The handle's kind in the cap table (`Ref` for conveyed
    /// birthrights, `Owned` for own `MSI_ALLOC` claims).
    pub kind: CapKind,
    /// The word forwarded on this line's wake (the driver's own line
    /// identity — the `Handler::irq` argument).
    pub line: u64,
}

/// One word per accumulated wake: the bind badge of line *i* is
/// `1 << i` (the queue OR-accumulates the bound lines' badges).
pub const MAX_LINES: usize = 64;

/// A periodic wake: every `period` `TIME_NOW` ticks the worker forwards
/// `line`. The futex timeout bit is bit 63 of the wake word, so a plan
/// with a tick binds at most `MAX_LINES - 1` lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tick {
    /// `TIME_NOW` ticks between wakes (non-zero).
    pub period: u64,
    /// The word forwarded on each expiry.
    pub line: u64,
}

/// The futex word the ticking worker parks on. Nobody ever changes it:
/// the value check always passes and only a line or the deadline wakes.
static PARK_WORD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The carbon band's floor for a forwarding context (a real-time
/// forwarder would ride the server's own band; the band's value rides
/// the [`SpawnPlan`] for when that matters).
///
/// Полигон 2026-12-05: 0 здесь — НАИВЫСШИЙ приоритет (меньше =
/// лучше в should_preempt): воркер рождался, вытесняя ВСЁ (prio 100 →
/// 0 в трейсе) — включая только что диспетчеризованную задачу на её
/// первой инструкции (худшее окно для preempt-пути). Полоса серверов
/// стенда — 74..100; 120 — сознательно ниже: форвардер будит
/// драйвер словом дверцы, а не отбором кванта у него.
pub const DEFAULT_PRIO: usize = 120;

// ---------------------------------------------------------------------------
// The frozen config
// ---------------------------------------------------------------------------

/// The worker's frozen world: the park handle, the doorbell, and the
/// bit → line-word table. Written by [`spawn`] before `TASK_START`;
/// read-only ever after.
pub struct WorkerCfg {
    /// The sleep handle every line is bound to.
    pub sync: CapHandle,
    /// The server loop's own doorbell (the `IRQ` words land here).
    pub doorbell: CapHandle,
    /// The doorbell handle's kind in the cap table.
    pub doorbell_kind: CapKind,
    /// Line words: bit *i* of a wake word forwards `lines[i]`.
    pub lines: [u64; MAX_LINES],
    /// How many entries of `lines` are live.
    pub lines_len: usize,
    /// The periodic wake, if any.
    pub tick: Option<Tick>,
}

static mut WORKER_CFG: Option<WorkerCfg> = None;

/// The worker's stack: one page of BSS, 16-aligned so the top word
/// meets the kernel's stack contract. No guard page (v1 — the worker
/// walks one shallow frame, never recursion).
#[repr(align(16))]
struct WorkerStack(#[allow(dead_code)] [u8; STACK_BYTES]);

const STACK_BYTES: usize = 4096;

static mut WORKER_STACK: WorkerStack = WorkerStack([0; STACK_BYTES]);

// ---------------------------------------------------------------------------
// The lane (the worker's own syscalls — behind a seam)
// ---------------------------------------------------------------------------

/// The worker's syscall lane: the wait, the forward, the exit.
pub trait WorkerLane {
    /// `SLEEP_WAIT(sync, FOREVER)` — the value is the OR of every
    /// bound line's badge accumulated since the last wait.
    fn wait(&mut self, sync: CapHandle) -> SysResult;
    /// The same park with an absolute `TIME_NOW` deadline
    /// (`FUTEX_WAIT`); expiry sets [`crate::abi::FUTEX_TIMEOUT_BADGE`].
    fn wait_until(&mut self, sync: CapHandle, deadline: u64) -> SysResult;
    /// `TIME_NOW`.
    fn now(&mut self) -> u64;
    /// The doorbell is full: give the server the CPU before a retry.
    fn backoff(&mut self);
    /// `IPC_TRY_SEND(doorbell, IRQ word)` — the loop's wake.
    fn notify(&mut self, cfg: &WorkerCfg, line: u64) -> Result<(), u32>;
    /// `TASK_EXIT(status)` — the doorbell closed (fail-closed).
    fn exit(&mut self, status: usize) -> !;
}

/// The pure half of [`WorkerLane::notify`]: the doorbell word a line
/// forwards (`irq_notify`'s exact encoding).
pub const fn irq_word(line: u64) -> u64 {
    wire::doorbell(wire::door::IRQ, 0, 0, line & 0xFFFF_FFFF)
}

/// The real lane over the nomad verbs. **Runs only on the target.**
pub struct RealLane;

impl WorkerLane for RealLane {
    fn wait(&mut self, sync: CapHandle) -> SysResult {
        // The spawn created the handle in this process — Owned.
        sleep::sleep_wait(sync, CapKind::Owned)
    }

    fn wait_until(&mut self, sync: CapHandle, deadline: u64) -> SysResult {
        sleep::futex_wait(PARK_WORD.as_ptr() as usize, 0, sync, CapKind::Owned, deadline as usize)
    }

    fn now(&mut self) -> u64 {
        match time::time_now() {
            SysResult::Ok(ticks) => ticks as u64,
            SysResult::Err(_) => 0,
        }
    }

    fn backoff(&mut self) {
        let _ = task::task_yield();
    }

    fn notify(&mut self, cfg: &WorkerCfg, line: u64) -> Result<(), u32> {
        let word = irq_word(line);
        match ipc::ipc_try_send(cfg.doorbell, cfg.doorbell_kind, word as usize) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c),
        }
    }

    fn exit(&mut self, status: usize) -> ! {
        task::task_exit(status)
    }
}

/// Forwards one line word. A full doorbell is retried after a yield;
/// any other refusal (a closed doorbell) returns `false`.
fn forward(cfg: &WorkerCfg, line: u64, lane: &mut impl WorkerLane) -> bool {
    loop {
        match lane.notify(cfg, line) {
            Ok(()) => return true,
            Err(crate::abi::code::IPC_WOULD_BLOCK) => lane.backoff(),
            Err(_) => return false,
        }
    }
}

/// One demux step: the accumulated wake word forwards each set bit's
/// line word, and the futex timeout bit the tick's. Returns `false`
/// when the doorbell refused — the caller exits (a closed doorbell is
/// a dying server).
pub fn worker_step(cfg: &WorkerCfg, word: u64, lane: &mut impl WorkerLane) -> bool {
    for i in 0..cfg.lines_len {
        if word & (1u64 << i) != 0 && !forward(cfg, cfg.lines[i], lane) {
            return false;
        }
    }
    if let Some(tick) = cfg.tick {
        if word & crate::abi::FUTEX_TIMEOUT_BADGE as u64 != 0 && !forward(cfg, tick.line, lane) {
            return false;
        }
    }
    true
}

/// The next tick deadline after one expired at `deadline`. A worker
/// that fell behind (a long stall) skips the missed ticks.
pub fn next_deadline(deadline: u64, period: u64, now: u64) -> u64 {
    let next = deadline.saturating_add(period);
    if next <= now { now.saturating_add(period) } else { next }
}

/// The worker's body: park, forward, repeat (the exit path is
/// [`worker_step`]'s `false` — `RealLane::exit` never returns).
pub fn worker_loop(cfg: &WorkerCfg, lane: &mut impl WorkerLane) -> ! {
    let mut deadline = cfg.tick.map(|tick| lane.now().saturating_add(tick.period));
    loop {
        let result = match deadline {
            Some(at) => lane.wait_until(cfg.sync, at),
            None => lane.wait(cfg.sync),
        };
        let word = match result {
            SysResult::Ok(word) => word as u64,
            SysResult::Err(_) => {
                // Advance past a missed/refused deadline so we don't spin on a stale timestamp.
                if let (Some(tick), Some(at)) = (cfg.tick, deadline.as_mut()) {
                    *at = next_deadline(*at, tick.period, lane.now());
                }
                continue;
            }
        };
        if let (Some(tick), Some(at)) = (cfg.tick, deadline.as_mut()) {
            if word & crate::abi::FUTEX_TIMEOUT_BADGE as u64 != 0 {
                *at = next_deadline(*at, tick.period, lane.now());
            }
        }
        if !worker_step(cfg, word, lane) {
            lane.exit(1);
        }
    }
}

/// The worker's entry (arg0 — the config pointer). `no_mangle` keeps
/// the symbol's address the spawn pins; the trampoline contract wants
/// a 16-aligned entry, which [`spawn`] verifies before it starts.
#[unsafe(no_mangle)]
pub extern "C" fn drv_demux_entry(arg0: u64) -> ! {
    // SAFETY: arg0 is the spawn's own static below — written before
    // TASK_START, read-only after (frozen by construction).
    let opt = unsafe { &*(arg0 as *const Option<WorkerCfg>) };
    match opt.as_ref() {
        Some(cfg) => worker_loop(cfg, &mut RealLane),
        None => task::task_exit(2), // never happens: spawn freezes first
    }
}

// ---------------------------------------------------------------------------
// The spawn (the dialogue — behind a seam)
// ---------------------------------------------------------------------------

/// The worker's spawn plan: the self-AS cap (the `TASK_CREATE`
/// authority), the doorbell lane, the lines to bind, the context's
/// priority band.
pub struct SpawnPlan<'a> {
    /// The process's own AS cap (`ROLE_SELF_AS`; needs `MAP`).
    pub as_cap: CapHandle,
    /// The AS handle's kind in the cap table (`Ref` for conveyed).
    pub as_kind: CapKind,
    /// The server loop's doorbell (needs `WRITE` — the self-send lane
    /// the loader's `ROLE_DOORBELL` rights bake).
    pub doorbell: CapHandle,
    /// The doorbell handle's kind in the cap table.
    pub doorbell_kind: CapKind,
    /// The lines to bind and forward (≤ [`MAX_LINES`]).
    pub lines: &'a [DemuxLine],
    /// The context's priority band (the carbon band's floor by
    /// default — [`DEFAULT_PRIO`]).
    pub prio: usize,
    /// An optional periodic wake (see [`Tick`]).
    pub tick: Option<Tick>,
}

/// A live demux worker: the caps' handles stay in the process's own
/// table (the worker's lifetime is the server's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spawned {
    /// The park handle every line is bound to.
    pub sync: CapHandle,
    /// The worker program's TCB cap.
    pub tcb: CapHandle,
    /// The worker context's cap.
    pub ctx: CapHandle,
}

/// The spawn's honest refusals (the caller degrades to request-boundary
/// polling on every arm).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpawnError {
    /// More than [`MAX_LINES`] lines — one word is one line.
    TooManyLines,
    /// The entry/stack pair breaks the kernel's trampoline contract
    /// (16-aligned entry, non-zero aligned stack).
    Alignment,
    /// The park handle wouldn't create (the kernel's word).
    Handle(u32),
    /// Line *i* wouldn't bind — every bound prefix line was unbound
    /// back (the kernel's word).
    Bind(u32),
    /// The context pipeline refused — binds rolled back, caps
    /// destroyed (the kernel's word).
    Context(u32),
}

/// The kernel dialogue behind the spawn (the srv-init `SpawnSeam`
/// discipline): every effect lands behind the trait, so the host
/// tests pin the order and the rollback without a kernel.
pub trait DemuxSys {
    /// `SLEEP_HANDLE_CREATE()`.
    fn sleep_handle_create(&mut self) -> Result<CapHandle, u32>;
    /// `IRQ_BIND(line, sync, badge)`.
    fn irq_bind(&mut self, line: &DemuxLine, sync: CapHandle, badge: u64) -> Result<(), u32>;
    /// `IRQ_UNBIND(line)` — the rollback lever.
    fn irq_unbind(&mut self, line: &DemuxLine) -> Result<(), u32>;
    /// `TASK_CREATE(as)`.
    fn task_create(&mut self, as_cap: CapHandle, as_kind: CapKind) -> Result<CapHandle, u32>;
    /// `TASK_CTX_CREATE(tcb, prio)`.
    fn task_ctx_create(&mut self, tcb: CapHandle, prio: usize) -> Result<CapHandle, u32>;
    /// `TASK_CTX_REGS(ctx, entry, stack_top, arg0)`.
    fn task_ctx_regs(
        &mut self,
        ctx: CapHandle,
        entry: usize,
        stack_top: usize,
        arg0: usize,
    ) -> Result<(), u32>;
    /// `TASK_START(ctx)`.
    fn task_start(&mut self, ctx: CapHandle) -> Result<(), u32>;
    /// `CAP_DESTROY(handle)` — the rolled-back pipeline's caps.
    fn cap_destroy(&mut self, handle: CapHandle) -> Result<(), u32>;
    /// The worker entry's address (checked against the trampoline
    /// contract here, not by the kernel's `BadArgument`).
    fn entry_addr(&mut self) -> usize;
    /// The frozen worker stack's top word.
    fn stack_top(&mut self) -> usize;
}

/// Spawns the demux worker: park handle → binds (bit *i* is line *i*'s
/// wake word) → frozen config → TCB → context → registers → start.
/// Every refusal rolls the binds back and destroys the caps it made —
/// the caller degrades to the v1 discipline, nothing dies.
pub fn spawn(sys: &mut impl DemuxSys, plan: &SpawnPlan) -> Result<Spawned, SpawnError> {
    let max_lines = if plan.tick.is_some() { MAX_LINES - 1 } else { MAX_LINES };
    if plan.lines.len() > max_lines {
        return Err(SpawnError::TooManyLines);
    }
    if plan.tick.is_some_and(|tick| tick.period == 0) {
        return Err(SpawnError::Alignment);
    }
    // The kernel's trampoline contract (TASK_CTX_REGS's own checks) —
    // refuse before any state changes, degrade instead.
    let entry = sys.entry_addr();
    let stack_top = sys.stack_top();
    if entry == 0 || entry & 0xF != 0 || stack_top == 0 || stack_top & 0xF != 0 {
        return Err(SpawnError::Alignment);
    }
    let sync = sys
        .sleep_handle_create()
        .map_err(SpawnError::Handle)?;
    // The binds: one badge bit per line. A refusal unbinds the whole
    // bound prefix — a masked line held by nobody would mute a device.
    let mut bound = 0usize;
    let mut refused: Option<u32> = None;
    for (i, line) in plan.lines.iter().enumerate() {
        if let Err(c) = sys.irq_bind(line, sync, 1u64 << i) {
            refused = Some(c);
            break;
        }
        bound += 1;
    }
    if let Some(c) = refused {
        for line in &plan.lines[..bound] {
            let _ = sys.irq_unbind(line);
        }
        let _ = sys.cap_destroy(sync);
        return Err(SpawnError::Bind(c));
    }
    // The context pipeline: every refusal unbinds the lines and
    // destroys the caps this far (the handles' table entries die with
    // their caps — nothing leaks into a half-spawned worker).
    fn rollback<S: DemuxSys>(sys: &mut S, lines: &[DemuxLine], caps: &[CapHandle]) {
        // The lines unbind in reverse bind order; the caps arrive
        // newest-first (a context before its TCB) and die that way.
        for line in lines.iter().rev() {
            let _ = sys.irq_unbind(line);
        }
        for cap in caps.iter() {
            let _ = sys.cap_destroy(*cap);
        }
    }
    let tcb = match sys.task_create(plan.as_cap, plan.as_kind) {
        Ok(tcb) => tcb,
        Err(c) => {
            rollback(sys, plan.lines, &[sync]);
            return Err(SpawnError::Context(c));
        }
    };
    let ctx = match sys.task_ctx_create(tcb, plan.prio) {
        Ok(ctx) => ctx,
        Err(c) => {
            rollback(sys, plan.lines, &[tcb, sync]);
            return Err(SpawnError::Context(c));
        }
    };
    // SAFETY: the address of a static — stable for the worker's life.
    let cfg_ptr = core::ptr::addr_of!(WORKER_CFG) as usize;
    if let Err(c) = sys.task_ctx_regs(ctx, entry, stack_top, cfg_ptr) {
        rollback(sys, plan.lines, &[ctx, tcb, sync]);
        return Err(SpawnError::Context(c));
    }
    // Freeze the worker's world as the last state change before the
    // start: the entry reads it only after TASK_START — single writer,
    // no races. A refused start leaves a frozen world behind (benign —
    // no worker reads it; the caller degrades to the v1 discipline).
    // SAFETY: the composition root runs single-contexted — the worker
    // is the second context this process gets; the write precedes
    // TASK_START and never happens again.
    unsafe {
        WORKER_CFG = Some(WorkerCfg {
            sync,
            doorbell: plan.doorbell,
            doorbell_kind: plan.doorbell_kind,
            lines: line_words(plan.lines),
            lines_len: plan.lines.len(),
            tick: plan.tick,
        });
    }
    if let Err(c) = sys.task_start(ctx) {
        rollback(sys, plan.lines, &[ctx, tcb, sync]);
        return Err(SpawnError::Context(c));
    }
    Ok(Spawned { sync, tcb, ctx })
}

fn line_words(lines: &[DemuxLine]) -> [u64; MAX_LINES] {
    let mut words = [0u64; MAX_LINES];
    for (i, line) in lines.iter().enumerate() {
        words[i] = line.line;
    }
    words
}

// ---------------------------------------------------------------------------
// The real syscalls. **Run only on the target.**
// ---------------------------------------------------------------------------

/// The real spawn dialogue over the nomad verbs. **Runs only on the
/// target** (the host tests drive the same order through a recording
/// fake below).
pub struct RealDemuxSys;

impl DemuxSys for RealDemuxSys {
    fn sleep_handle_create(&mut self) -> Result<CapHandle, u32> {
        checked(sleep::sleep_handle_create()).map(CapHandle)
    }

    fn irq_bind(&mut self, line: &DemuxLine, sync: CapHandle, badge: u64) -> Result<(), u32> {
        // Explicit kinds: conveyed lines are table refs, the park
        // handle is this process's own (`irq_bind_kind` — the port
        // addition next to the mirror's owned-only shape).
        checked(sleep::irq_bind_kind(
            line.cap,
            line.kind,
            sync,
            CapKind::Owned,
            badge as usize,
        ))
        .map(|_| ())
    }

    fn irq_unbind(&mut self, line: &DemuxLine) -> Result<(), u32> {
        checked(sleep::irq_unbind(line.cap, line.kind)).map(|_| ())
    }

    fn task_create(&mut self, as_cap: CapHandle, as_kind: CapKind) -> Result<CapHandle, u32> {
        checked(task::task_create(as_cap, as_kind)).map(CapHandle)
    }

    fn task_ctx_create(&mut self, tcb: CapHandle, prio: usize) -> Result<CapHandle, u32> {
        checked(task::task_ctx_create(tcb, CapKind::Owned, prio)).map(CapHandle)
    }

    fn task_ctx_regs(
        &mut self,
        ctx: CapHandle,
        entry: usize,
        stack_top: usize,
        arg0: usize,
    ) -> Result<(), u32> {
        // arg1 = 0: the config rides arg0 alone (the ABI's spare
        // start argument stays unused).
        checked(task::task_ctx_regs(ctx, CapKind::Owned, entry, stack_top, arg0, 0)).map(|_| ())
    }

    fn task_start(&mut self, ctx: CapHandle) -> Result<(), u32> {
        checked(task::task_start(ctx, CapKind::Owned)).map(|_| ())
    }

    fn cap_destroy(&mut self, handle: CapHandle) -> Result<(), u32> {
        checked(crate::cap::cap_destroy_owned(handle)).map(|_| ())
    }

    fn entry_addr(&mut self) -> usize {
        drv_demux_entry as *const () as usize
    }

    fn stack_top(&mut self) -> usize {
        // The static's address is a constant; the worker gets
        // its top word (a 16-aligned array's end is 16-aligned).
        // `addr_of!` is a const operation and doesn't require unsafe in Rust 2024.
        core::ptr::addr_of!(WORKER_STACK) as usize + STACK_BYTES
    }
}

fn checked(res: SysResult) -> Result<usize, u32> {
    match res {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(c) => Err(c),
    }
}

// ---------------------------------------------------------------------------
// Host tests: the dialogue, the rollback, the demux step — the seam
// discipline (a recording fake, no kernel).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::sync::Mutex;
    use std::vec::Vec;

    /// The frozen static is one per binary and the harness runs the
    /// tests in parallel — the cfg-touching dialogues serialize here.
    static CFG_LOCK: Mutex<()> = Mutex::new(());

    /// The recording fake: every effect lands in a log the tests read
    /// back; `fail_at` scripts one refused step, `fail_bind_cap` one
    /// refused line.
    struct FakeSys {
        log: Vec<String>,
        fail_at: Option<&'static str>,
        fail_bind_cap: Option<usize>,
        next_handle: usize,
        entry: usize,
        stack: usize,
    }

    impl FakeSys {
        fn new() -> Self {
            Self {
                log: Vec::new(),
                fail_at: None,
                fail_bind_cap: None,
                next_handle: 0x10,
                entry: 0x1000,
                stack: 0x2000,
            }
        }

        fn step(&mut self, name: &'static str) -> Result<CapHandle, u32> {
            self.log.push(name.to_string());
            if self.fail_at == Some(name) {
                return Err(0xE1);
            }
            self.next_handle += 1;
            Ok(CapHandle(self.next_handle - 1))
        }

        fn step_void(&mut self, name: &'static str) -> Result<(), u32> {
            self.log.push(name.to_string());
            if self.fail_at == Some(name) {
                return Err(0xE1);
            }
            Ok(())
        }
    }

    impl DemuxSys for FakeSys {
        fn sleep_handle_create(&mut self) -> Result<CapHandle, u32> {
            self.step("sleep_handle_create")
        }
        fn irq_bind(&mut self, line: &DemuxLine, _sync: CapHandle, _badge: u64) -> Result<(), u32> {
            self.log.push(format!("bind:{:#x}", line.cap.0));
            if self.fail_bind_cap == Some(line.cap.0) {
                return Err(0xE2);
            }
            Ok(())
        }
        fn irq_unbind(&mut self, line: &DemuxLine) -> Result<(), u32> {
            self.log.push(format!("unbind:{:#x}", line.cap.0));
            Ok(())
        }
        fn task_create(&mut self, _as_cap: CapHandle, _as_kind: CapKind) -> Result<CapHandle, u32> {
            self.step("task_create")
        }
        fn task_ctx_create(&mut self, _tcb: CapHandle, _prio: usize) -> Result<CapHandle, u32> {
            self.step("task_ctx_create")
        }
        fn task_ctx_regs(
            &mut self,
            _ctx: CapHandle,
            _entry: usize,
            _stack_top: usize,
            _arg0: usize,
        ) -> Result<(), u32> {
            self.step_void("task_ctx_regs")
        }
        fn task_start(&mut self, _ctx: CapHandle) -> Result<(), u32> {
            self.step_void("task_start")
        }
        fn cap_destroy(&mut self, handle: CapHandle) -> Result<(), u32> {
            self.log.push(format!("destroy:{:#x}", handle.0));
            Ok(())
        }
        fn entry_addr(&mut self) -> usize {
            self.entry
        }
        fn stack_top(&mut self) -> usize {
            self.stack
        }
    }

    /// A plan over two conveyed lines and one owned claim.
    fn plan<'a>(lines: &'a [DemuxLine]) -> SpawnPlan<'a> {
        SpawnPlan {
            as_cap: CapHandle(0x5000),
            as_kind: CapKind::Ref,
            doorbell: CapHandle(0x6000),
            doorbell_kind: CapKind::Ref,
            lines,
            prio: DEFAULT_PRIO,
            tick: None,
        }
    }

    fn lines() -> [DemuxLine; 2] {
        [
            DemuxLine { cap: CapHandle(0x11), kind: CapKind::Ref, line: 19 },
            DemuxLine { cap: CapHandle(0x3000_0000_0022), kind: CapKind::Owned, line: 0x3000_0000_0022 },
        ]
    }

    fn reset_cfg() {
        // SAFETY: host tests are single-threaded; the reset keeps the
        // frozen static between tests honest.
        unsafe {
            *(core::ptr::addr_of_mut!(WORKER_CFG)) = None;
        }
    }

    /// The frozen config, read back for the tests.
    fn frozen() -> Option<&'static WorkerCfg> {
        // SAFETY: host tests are single-threaded.
        unsafe { (&*core::ptr::addr_of!(WORKER_CFG)).as_ref() }
    }

    #[test]
    fn spawn_dialogue_binds_then_freezes_then_starts() {
        let _cfg = CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_cfg();
        let lines = lines();
        let mut sys = FakeSys::new();
        let spawned = spawn(&mut sys, &plan(&lines)).expect("spawn");
        assert_eq!(
            sys.log,
            vec![
                "sleep_handle_create",
                "bind:0x11",
                "bind:0x300000000022",
                "task_create",
                "task_ctx_create",
                "task_ctx_regs",
                "task_start",
            ]
        );
        assert_eq!(spawned.sync.0, 0x10);
        assert_eq!(spawned.tcb.0, 0x11);
        assert_eq!(spawned.ctx.0, 0x12);
        // The frozen world: the doorbell lane and the line words in
        // bit order.
        let cfg = frozen().expect("frozen");
        assert_eq!(cfg.doorbell.0, 0x6000);
        assert_eq!(cfg.lines_len, 2);
        assert_eq!(cfg.lines[0], 19);
        assert_eq!(cfg.lines[1], 0x3000_0000_0022);
        reset_cfg();
    }

    #[test]
    fn bind_refusal_unbinds_the_bound_prefix() {
        let _cfg = CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_cfg();
        let lines = lines();
        let mut sys = FakeSys::new();
        // The second line's bind refuses: the first line's bind must
        // be unbound — and nothing else may run.
        sys.fail_bind_cap = Some(0x3000_0000_0022);
        assert_eq!(spawn(&mut sys, &plan(&lines)), Err(SpawnError::Bind(0xE2)));
        assert_eq!(
            sys.log,
            vec![
                "sleep_handle_create",
                "bind:0x11",
                "bind:0x300000000022",
                "unbind:0x11",
                "destroy:0x10",
            ]
        );
        assert!(frozen().is_none());
        reset_cfg();
    }

    #[test]
    fn context_refusals_unbind_and_destroy() {
        let _cfg = CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for step in ["task_create", "task_ctx_create", "task_ctx_regs", "task_start"] {
            reset_cfg();
            let lines = lines();
            let mut sys = FakeSys::new();
            sys.fail_at = Some(step);
            assert_eq!(
                spawn(&mut sys, &plan(&lines)),
                Err(SpawnError::Context(0xE1))
            );
            // The binds rolled back in reverse; the caps made so far
            // died newest-first (a task_create refusal made none).
            let unbinds: Vec<&String> =
                sys.log.iter().filter(|s| s.starts_with("unbind")).collect();
            assert_eq!(unbinds.first().map(|s| s.as_str()), Some("unbind:0x300000000022"));
            assert_eq!(unbinds.get(1).map(|s| s.as_str()), Some("unbind:0x11"));
            let destroys: Vec<&String> =
                sys.log.iter().filter(|s| s.starts_with("destroy")).collect();
            match step {
                "task_create" => {
                    assert_eq!(destroys.len(), 1);
                    assert!(destroys[0].contains("0x10")); // sync
                    assert!(frozen().is_none()); // froze nothing yet
                }
                "task_ctx_create" => {
                    assert_eq!(destroys.len(), 2);
                    assert!(destroys[0].contains("0x11")); // the TCB
                    assert!(destroys[1].contains("0x10")); // sync
                    assert!(frozen().is_none());
                }
                "task_ctx_regs" => {
                    assert_eq!(destroys.len(), 3); // ctx, TCB, sync
                    assert!(destroys[0].contains("0x12"));
                    assert!(destroys[1].contains("0x11"));
                    assert!(destroys[2].contains("0x10"));
                    assert!(frozen().is_none());
                }
                _ => {
                    // A refused start leaves a frozen world behind —
                    // benign: no worker reads it (the documented
                    // degradation path).
                    assert_eq!(destroys.len(), 3);
                    assert!(destroys[0].contains("0x12"));
                    assert!(destroys[1].contains("0x11"));
                    assert!(destroys[2].contains("0x10"));
                    assert!(frozen().is_some());
                }
            }
            reset_cfg();
        }
    }

    #[test]
    fn too_many_lines_and_alignment_refuse_before_anything() {
        let _cfg = CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_cfg();
        let many: Vec<DemuxLine> = (0..MAX_LINES + 1)
            .map(|i| DemuxLine { cap: CapHandle(i), kind: CapKind::Ref, line: i as u64 })
            .collect();
        let mut sys = FakeSys::new();
        assert_eq!(spawn(&mut sys, &plan(&many)), Err(SpawnError::TooManyLines));
        assert!(sys.log.is_empty());

        let lines = lines();
        sys.entry = 0x1001; // misaligned entry
        assert_eq!(spawn(&mut sys, &plan(&lines)), Err(SpawnError::Alignment));
        assert!(sys.log.is_empty());
        sys.entry = 0x1000;
        sys.stack = 0x2008; // misaligned stack top
        assert_eq!(spawn(&mut sys, &plan(&lines)), Err(SpawnError::Alignment));
        assert!(sys.log.is_empty());
        reset_cfg();
    }

    /// The scripted lane: the park hands scripted words, the forward
    /// records the doorbell sends, the exit panics (never reached).
    struct FakeLane {
        waits: Vec<u64>,
        sent: Vec<u64>,
        fail_notify: bool,
        /// Refusals with IPC_WOULD_BLOCK before the next send lands.
        full: usize,
        backoffs: usize,
    }

    fn lane(fail_notify: bool) -> FakeLane {
        FakeLane { waits: Vec::new(), sent: Vec::new(), fail_notify, full: 0, backoffs: 0 }
    }

    impl WorkerLane for FakeLane {
        fn wait(&mut self, _sync: CapHandle) -> SysResult {
            if self.waits.is_empty() {
                // Park forever — the step tests never loop.
                return SysResult::Err(0);
            }
            SysResult::Ok(self.waits.remove(0) as usize)
        }
        fn wait_until(&mut self, sync: CapHandle, _deadline: u64) -> SysResult {
            self.wait(sync)
        }
        fn now(&mut self) -> u64 {
            0
        }
        fn backoff(&mut self) {
            self.backoffs += 1;
        }
        fn notify(&mut self, _cfg: &WorkerCfg, line: u64) -> Result<(), u32> {
            if self.fail_notify {
                return Err(0xEE);
            }
            if self.full > 0 {
                self.full -= 1;
                return Err(crate::abi::code::IPC_WOULD_BLOCK);
            }
            self.sent.push(line);
            Ok(())
        }
        fn exit(&mut self, _status: usize) -> ! {
            unreachable!("the step tests never exit")
        }
    }

    fn cfg() -> WorkerCfg {
        WorkerCfg {
            sync: CapHandle(1),
            doorbell: CapHandle(2),
            doorbell_kind: CapKind::Ref,
            lines: [19, 40, 77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            lines_len: 3,
            tick: None,
        }
    }

    #[test]
    fn the_step_demuxes_each_bit_to_its_line() {
        let cfg = cfg();
        let mut lane = lane(false);
        assert!(worker_step(&cfg, 0b011, &mut lane));
        assert_eq!(lane.sent, vec![19, 40]);
        assert!(worker_step(&cfg, 0b101, &mut lane));
        assert_eq!(lane.sent, vec![19, 40, 19, 77]);
        // A spurious (zero) wake forwards nothing.
        assert!(worker_step(&cfg, 0, &mut lane));
        assert_eq!(lane.sent.len(), 4);
        // Bits past lines_len are nobody's (the frozen table's tail).
        assert!(worker_step(&cfg, 1u64 << 40, &mut lane));
        assert_eq!(lane.sent.len(), 4);
    }

    #[test]
    fn a_refused_forward_stops_the_worker() {
        let cfg = cfg();
        let mut lane = lane(true);
        assert!(!worker_step(&cfg, 0b010, &mut lane));
        assert!(lane.sent.is_empty());
    }

    #[test]
    fn a_full_doorbell_is_retried_not_fatal() {
        let cfg = cfg();
        let mut lane = lane(false);
        lane.full = 3;
        assert!(worker_step(&cfg, 0b010, &mut lane));
        assert_eq!((lane.sent.clone(), lane.backoffs), (vec![40], 3));
    }

    #[test]
    fn the_timeout_bit_forwards_the_tick_line() {
        let mut cfg = cfg();
        cfg.tick = Some(Tick { period: 10, line: 99 });
        let mut lane = lane(false);
        let timeout = crate::abi::FUTEX_TIMEOUT_BADGE as u64;
        assert!(worker_step(&cfg, timeout | 0b001, &mut lane));
        assert_eq!(lane.sent, vec![19, 99]);
        // Without a tick the bit belongs to nobody.
        cfg.tick = None;
        assert!(worker_step(&cfg, timeout, &mut lane));
        assert_eq!(lane.sent.len(), 2);
    }

    #[test]
    fn a_late_worker_skips_missed_ticks() {
        assert_eq!(next_deadline(100, 10, 105), 110);
        assert_eq!(next_deadline(100, 10, 155), 165);
    }

    #[test]
    fn a_tick_takes_the_last_line_bit() {
        let mut sys = FakeSys::new();
        let many = [DemuxLine { cap: CapHandle(1), kind: CapKind::Ref, line: 1 }; MAX_LINES];
        let mut plan = plan(&many);
        plan.tick = Some(Tick { period: 1, line: 2 });
        assert_eq!(spawn(&mut sys, &plan), Err(SpawnError::TooManyLines));
        plan.lines = &many[..MAX_LINES - 1];
        plan.tick = Some(Tick { period: 0, line: 2 });
        assert_eq!(spawn(&mut sys, &plan), Err(SpawnError::Alignment));
        reset_cfg();
    }

    #[test]
    fn the_irq_word_is_the_loop_lane_encoding() {
        // `irq_notify`'s exact shape: kind IRQ, no caps, no seq, the
        // line word in aux.
        assert_eq!(irq_word(19), wire::doorbell(wire::door::IRQ, 0, 0, 19));
        let (kind, caps, seq, aux) = wire::doorbell_split(irq_word(0x3000_0000_0022));
        assert_eq!(kind, wire::door::IRQ);
        assert_eq!((caps, seq), (0, 0));
        assert_eq!(aux, 0x22); // the low half rides aux
    }
}
