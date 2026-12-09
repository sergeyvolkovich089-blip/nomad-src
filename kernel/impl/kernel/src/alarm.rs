//! Tickless-будильщик (п.8 дорожной карты): дедлайны SLEEP_WAIT.
//!
//! Per-CPU deadline maps (2026-12-09): an alarm lives in the map of the
//! CPU that armed it (the waiter's CPU), keyed by (deadline, task, wait
//! seq). Each CPU's timer IRQ fires only its own map, and
//! [`crate::boot::timer_rearm_local`] reads only its own map's earliest
//! deadline — no global lock on the sleep/fire/rearm paths.
//!
//! ## Stale alarms
//!
//! An alarm belongs to one wait: the task's `wait_seq` (bumped on every
//! park) is part of the key and is checked under the wait queue's lock
//! when it fires ([`NotificationTable::cancel_wait`]). An alarm whose
//! wait already ended — the task was signalled and parked again on the
//! same queue — does nothing. The alarm is also removed eagerly when its
//! task is dispatched again (cancel on wake, [`cancel_on_wake`]), and
//! when the same task arms its next alarm.
//!
//! ## Интеграция
//!
//! * `Syscall::sleep_wait` с `deadline != FOREVER` паркует задачу в
//!   очереди нотификаций (как раньше) И регистрирует дедлайн здесь:
//!   пробуждение — кто раньше, signal или срок.
//! * Таймер-IRQ (`TIMER_VECTOR`) зовёт [`Alarms::fire`] из
//!   IRQ-диспетчера; будильщик ставит новый one-shot.
//! * Выборка «кто пора» — под локом кучи; wake — уже без него
//!   (`try_wake` сам атомарен).
//!
//! ## Бейдж таймаута
//!
//! Пробуждение по сроку не проходит через очередь нотификаций (там
//! копится слово signal'ов) — оно ставит бейдж [`TIMEOUT_BADGE`]
//! прямо в слот реестра (как wake-путь IPI): сисколл wait вернёт его
//! как результат. Слово 0 означало бы «разбудили зря» — занято
//! зарезервированным значением.

use alloc::collections::BTreeMap;

use ksync::Mutex;

use system_types::task::{TaskId, WaitQueueId};
use system_types::traits::irq::CpuId;
use system_types::traits::time::OneShotTimer;

use task_manager::notification::NotificationTable;
use task_manager::registry::{AlarmCookie, TaskRegistry, WakeOutcome};

/// Бейдж пробуждения по таймауту (зарезервированный бит).
pub const TIMEOUT_BADGE: usize = 1 << 63;

/// CPUs with an alarm map (the tickless mask is a u64 as well).
const MAX_CPUS: usize = 64;

/// (deadline, task, wait seq) → the queue the task waits in.
type Key = (u64, TaskId, u64);

/// One CPU's deadlines, on its own cache line.
#[repr(align(64))]
struct CpuAlarms {
    map: Mutex<BTreeMap<Key, WaitQueueId>>,
}

static ALARMS: [CpuAlarms; MAX_CPUS] = [const {
    CpuAlarms {
        map: Mutex::new(BTreeMap::new()),
    }
}; MAX_CPUS];

fn map_of(cpu: u32) -> &'static Mutex<BTreeMap<Key, WaitQueueId>> {
    &ALARMS[cpu as usize % MAX_CPUS].map
}

fn remove(task: TaskId, c: AlarmCookie) {
    if c.is_set() {
        map_of(c.cpu).lock().remove(&(c.at, task, c.seq));
    }
}

/// Зарегистрировать таймаут-сон: дедлайн в АБСОЛЮТНЫХ тиках.
///
/// The alarm goes into this CPU's map, tagged with the task's current
/// wait; nothing is armed if the task is no longer parked in `queue`
/// (a signal won already). The CPU's timer is programmed in one place
/// ([`crate::boot::timer_rearm_local`]).
pub fn sleep_at(task: TaskId, queue: WaitQueueId, deadline: u64, _timer: &dyn OneShotTimer, _now: u64) {
    let Some(reg) = crate::boot::REGISTRY.get() else {
        return;
    };
    let cpu = crate::dispatcher::current_cpu().as_u32();
    let at = deadline.max(1);
    let Some((seq, prev)) = reg.arm_alarm(task, queue, cpu, at) else {
        return;
    };
    remove(task, prev);
    map_of(cpu).lock().insert((at, task, seq), queue);
    crate::boot::timer_rearm_local();
}

/// Cancel on wake: the dispatcher took the task's alarm cookie (under
/// the registry lock it already holds) — drop the alarm from its map.
/// The remote CPU's timer may still fire once for it: harmless.
pub fn cancel_on_wake(task: TaskId, cookie: AlarmCookie) {
    remove(task, cookie);
}

/// Обработка срабатывания таймера: будит просроченных ЭТОГО CPU.
///
/// Зовётся IRQ-диспетчером (TIMER_VECTOR), IF=0. One alarm at a time
/// under the map lock (no allocation in IRQ); the wake runs without it.
/// The wake goes to the task's home queue (+ wake-IPI if remote).
pub fn fire<A>(
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    _timer: &dyn OneShotTimer,
    now: u64,
    cpu: CpuId,
)
where
    A: system_types::traits::arch::Arch,
    A::Context: Send + Sync,
{
    let map = map_of(cpu.as_u32());
    loop {
        let expired = {
            let mut m = map.lock();
            match m.first_key_value() {
                Some((&(at, _, _), _)) if at <= now => m.pop_first(),
                _ => None,
            }
        };
        let Some(((_, task, seq), queue)) = expired else {
            break;
        };
        // Unlink from the wait queue under its lock — only if the task
        // still waits there IN THE SAME WAIT (seq): a signal that won,
        // or a newer wait, makes this alarm stale.
        if !nt.cancel_wait(reg, task, queue, seq) {
            continue;
        }
        if let WakeOutcome::Awoke { home } = reg.try_wake(task) {
            reg.post_badge(task, TIMEOUT_BADGE);
            let q = crate::boot::queue_of(home);
            let _ = q.lock().enqueue_task(reg, home, task);
            if home != cpu {
                // разбудить home-ядро (IPI вектора WAKE)
                let _ = arch_x86::irq::wake_ipi(&[1u64 << home.as_u32()]);
            }
        }
    }
}

/// This CPU's earliest alarm (TSC ticks), for the timer re-arm.
pub fn next_deadline_tsc(cpu: CpuId) -> Option<u64> {
    map_of(cpu.as_u32()).lock().first_key_value().map(|(k, _)| k.0)
}
