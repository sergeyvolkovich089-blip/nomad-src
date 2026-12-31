//! Tickless-будильщик (п.8 дорожной карты): дедлайны SLEEP_WAIT.
//!
//! An alarm lives in the queue of the CPU that armed it (the waiter's
//! CPU, [`task_manager::alarms`]). Each CPU's timer IRQ fires only its own
//! queue, and [`crate::boot::timer_rearm_local`] reads only its own
//! earliest deadline — no global lock and no memory allocation on the
//! sleep/fire/rearm paths.
//!
//! ## Stale alarms
//!
//! An alarm belongs to one wait: the task's `wait_seq` (bumped on every
//! park) goes with it and is checked under the wait queue's lock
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
//! * Таймер-IRQ (`TIMER_VECTOR`) зовёт [`fire`] из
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

use spin::Once;

use system_types::task::{TaskId, WaitQueueId};
use system_types::traits::irq::CpuId;
use system_types::traits::time::OneShotTimer;

use task_manager::alarms::Alarms;
use task_manager::notification::NotificationTable;
use task_manager::registry::{AlarmCookie, TaskRegistry, WakeOutcome};

/// Бейдж пробуждения по таймауту (зарезервированный бит).
pub const TIMEOUT_BADGE: usize = 1 << 63;

static ALARMS: Once<Alarms> = Once::new();

/// Boot, before the first task runs.
pub fn init(cpus: usize, tasks: usize) {
    ALARMS.call_once(|| Alarms::new(cpus, tasks));
}

fn alarms() -> &'static Alarms {
    ALARMS.get().expect("alarm::init")
}

/// Зарегистрировать таймаут-сон: дедлайн в АБСОЛЮТНЫХ тиках.
///
/// The alarm goes into this CPU's queue, tagged with the task's current
/// wait; nothing is armed if the task is no longer parked in `queue`
/// (a signal won already). The CPU's timer is programmed in one place
/// ([`crate::boot::timer_rearm_local`]).
pub fn sleep_at(task: TaskId, queue: WaitQueueId, deadline: u64, _timer: &dyn OneShotTimer, _now: u64) {
    let Some(reg) = crate::boot::REGISTRY.get() else {
        return;
    };
    let cpu = crate::dispatcher::current_cpu().as_u32();
    let at = deadline.max(1);
    let Some((seq, _)) = reg.arm_alarm(task, queue, cpu, at) else {
        return;
    };
    alarms().arm(cpu as usize, task, queue, seq, at);
    crate::boot::timer_rearm_local();
}

/// Cancel on wake: the dispatcher took the task's alarm cookie (under
/// the registry lock it already holds) — drop the alarm from its queue.
/// The remote CPU's timer may still fire once for it: harmless.
pub fn cancel_on_wake(task: TaskId, cookie: AlarmCookie) {
    alarms().cancel(task, cookie);
}

/// Обработка срабатывания таймера: будит просроченных ЭТОГО CPU.
///
/// Зовётся IRQ-диспетчером (TIMER_VECTOR), IF=0. One alarm at a time
/// under the queue's lock; the wake runs without it.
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
    while let Some((task, seq, queue)) = alarms().pop_expired(cpu.as_u32() as usize, now) {
        // Unlink from the wait queue under its lock — only if the task
        // still waits there IN THE SAME WAIT (seq): a signal that won,
        // or a newer wait, makes this alarm stale.
        if !nt.cancel_wait(reg, task, queue, seq) {
            continue;
        }
        if let WakeOutcome::Awoke { home } = reg.try_wake(task) {
            reg.post_badge(task, TIMEOUT_BADGE);
            if home == cpu {
                let _ = crate::boot::queue_of(cpu).lock().enqueue_task(reg, cpu, task);
            } else {
                nt.defer_wake(reg, task, home);
            }
        }
    }
}

/// This CPU's earliest alarm (TSC ticks), for the timer re-arm.
pub fn next_deadline_tsc(cpu: CpuId) -> Option<u64> {
    alarms().next(cpu.as_u32() as usize)
}
