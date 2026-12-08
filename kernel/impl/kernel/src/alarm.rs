//! Tickless-будильщик (п.8 дорожной карты): дедлайны SLEEP_WAIT.
//!
//! Куча абсолютных дедлайнов (TSC-тики) + перезарядка LAPIC-таймера
//! на ближайший (`OneShotTimer`). По срабатыванию будит задачи
//! `try_wake` (CAS Blocked→Ready) и перекладывает следующую границу.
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

use alloc::vec::Vec;

use ksync::Mutex;

use system_types::task::{TaskId, WaitQueueId};
use system_types::traits::irq::CpuId;
use system_types::traits::time::OneShotTimer;

use task_manager::notification::NotificationTable;
use task_manager::registry::{TaskRegistry, WakeOutcome};

/// Бейдж пробуждения по таймауту (зарезервированный бит).
pub const TIMEOUT_BADGE: usize = 1 << 63;

// ---------- Дедлайн ----------

#[derive(Clone, Copy, Debug)]
struct Deadline {
    /// Абсолютный срок (тики TimeSource).
    at: u64,
    task: TaskId,
    /// Очередь, в которой задача ждёт: будильник снимает её оттуда.
    queue: WaitQueueId,
}

// ---------- Будильщик ----------

/// Состояние кучи дедлайнов.
pub struct Alarms {
    /// Min-куча по `at` (бинарная, sift_up/sift_down руками — no_std
    /// без BinaryHeap из std; размер = числу спящих с дедлайном).
    heap: Vec<Deadline>,
    /// Точка отсчёта «времени нет» — таймер перевзводится на каждом
    /// fire; 0 = таймер свободен.
    armed_at: u64,
}

impl Alarms {
    const EMPTY: Alarms = Alarms {
        heap: Vec::new(),
        armed_at: 0,
    };

    /// Регистрация дедлайна: `deadline` — АБСОЛЮТНЫЙ тик TimeSource.
    /// Перевзвод таймера, если новый срок — ближайший.
    pub fn set(
        &mut self,
        task: TaskId,
        queue: WaitQueueId,
        deadline: u64,
        timer: &dyn OneShotTimer,
        now: u64,
    ) {
        self.heap.push(Deadline {
            at: deadline,
            task,
            queue,
        });
        // Восстановление кучи: sift-up последнего элемента.
        let mut i = self.heap.len() - 1;
        while i > 0 {
            let parent = (i - 1) / 2;
            if self.heap[i].at < self.heap[parent].at {
                self.heap.swap(i, parent);
                i = parent;
            } else {
                break;
            }
        }
        self.rearm(timer, now);
    }

    /// Снять дедлайн задачи (пробуждена signal'ом раньше срока).
    pub fn clear(&mut self, task: TaskId, timer: &dyn OneShotTimer, now: u64) {
        if let Some(pos) = self.heap.iter().position(|d| d.task == task) {
            let last = self.heap.len() - 1;
            self.heap.swap(pos, last);
            self.heap.pop();
            if pos < self.heap.len() {
                // Восстановление после замены: sift в обе стороны.
                sift_down(&mut self.heap);
                let mut i = pos;
                while i > 0 {
                    let parent = (i - 1) / 2;
                    if self.heap[i].at < self.heap[parent].at {
                        self.heap.swap(i, parent);
                        i = parent;
                    } else {
                        break;
                    }
                }
            }
            self.rearm(timer, now);
        }
    }

    /// Перезарядка one-shot на ближайший БУДУЩИЙ дедлайн (или отмена).
    ///
    /// Дедлайны в прошлом не взводятся (шторм-баг): fire будит их
    /// напрямую — rearm вызывается уже после выборки просроченных.
    fn rearm(&mut self, timer: &dyn OneShotTimer, now: u64) {
        match self.heap.iter().find(|d| d.at > now) {
            Some(d) => {
                let at = d.at;
                let _ = timer.set_deadline(at);
                self.armed_at = at;
            }
            None => {
                timer.cancel();
                self.armed_at = 0;
            }
        }
    }

}

/// Восстановление min-кучи от корня (sift-down).
fn sift_down(heap: &mut [Deadline]) {
    let mut i = 0;
    loop {
        let l = 2 * i + 1;
        let r = 2 * i + 2;
        let mut m = i;
        if l < heap.len() && heap[l].at < heap[m].at {
            m = l;
        }
        if r < heap.len() && heap[r].at < heap[m].at {
            m = r;
        }
        if m == i {
            break;
        }
        heap.swap(i, m);
        i = m;
    }
}

// ---------- Глобальное состояние ядра ----------

static ALARMS: Mutex<Alarms> = Mutex::new(Alarms::EMPTY);

/// Зарегистрировать таймаут-сон: дедлайн в АБСОЛЮТНЫХ тиках.
pub fn sleep_at(task: TaskId, queue: WaitQueueId, deadline: u64, timer: &dyn OneShotTimer, now: u64) {
    ALARMS.lock().set(task, queue, deadline, timer, now);
}

/// Снять дедлайн (ранний signal). No-op, если дедлайна не было.
pub fn cancel(task: TaskId, timer: &dyn OneShotTimer, now: u64) {
    ALARMS.lock().clear(task, timer, now);
}

/// Обработка срабатывания таймера: будит просроченных, перевзводит.
///
/// Зовётся IRQ-диспетчером (TIMER_VECTOR), IF=0. `try_wake` —
/// атомарный CAS в реестре; home-ядро подберёт задачу drain'ом
/// (single-CPU: очередь та же).
pub fn fire<A>(
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    timer: &dyn OneShotTimer,
    now: u64,
    _cpu: CpuId,
)
where
    A: system_types::traits::arch::Arch,
    A::Context: Send + Sync,
{
    let expired: Vec<(TaskId, WaitQueueId)> = {
        let mut al = ALARMS.lock();
        let mut expired = Vec::new();
        // Просроченные (at <= now): снять с кучи — будить будем вне
        // лока. Рекурсии нет: fire сам приходит только из IRQ, а
        // повторный взвод — лишь на строгие будущие сроки.
        while let Some(top) = al.heap.first().copied() {
            if top.at > now {
                break;
            }
            let last = al.heap.len() - 1;
            al.heap.swap(0, last);
            al.heap.pop();
            sift_down(&mut al.heap);
            expired.push((top.task, top.queue));
        }
        al.rearm(timer, now);
        expired
    };
    // Wake вне лока кучи. Контракт WakeOutcome::Awoke: вызвавший ОБЯЗАН
    // отдать задачу в ready-очередь home-ядра (enqueue легализует
    // Blocked→Ready). SMP: home может быть чужим — отдаём в ЕГО
    // очередь (Mutex на очередь; реестровая легализация под
    // owner-локом home) и шлём wake-IPI, чтобы home тут же увидел
    // работу (idle-hlt / пустой pick_next).
    for (task, queue) in expired {
        // Сначала снять узел с очереди ожидания (под её локом): иначе
        // следующий wait вставил бы его повторно. Не снялся — signal
        // успел первым или задача уже ждёт другого: будильник устарел.
        if !nt.cancel_wait(reg, task, queue) {
            continue;
        }
        if let WakeOutcome::Awoke { home } = reg.try_wake(task) {
            reg.post_badge(task, TIMEOUT_BADGE);
            let q = crate::boot::queue_of(home);
            let _ = q.lock().enqueue_task(reg, home, task);
            if home != _cpu {
                // разбудить home-ядро (IPI вектора WAKE): его idle
                // выйдет из hlt и выберет задачу
                let _ = arch_x86::irq::wake_ipi(&[1u64 << home.as_u32()]);
            }
        }
        // NotBlocked/Unknown: signal выиграл гонку или задача ушла —
        // дубль будильника безвреден (бейдж читается только с awake).
    }
}

/// Ближайший БУДУЩИЙ дедлайн будильников в тиках TSC (для перезаряда
/// таймера: min(граница тика, будильник)). None — будильников нет.
pub fn next_deadline_tsc() -> Option<u64> {
    let al = ALARMS.lock();
    al.heap.first().map(|d| d.at)
}
