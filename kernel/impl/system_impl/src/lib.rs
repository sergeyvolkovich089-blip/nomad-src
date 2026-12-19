//! Диспетчер сисколлов и их обработчики.
//!
//! Крейт-связка: поверх `system_types` (капы, процессы) и `task_manager`
//! (реестр задач, очереди ожидания) собирает пользовательский ABI. Состояние
//! ядра здесь не хранится — диспетчер заимствует его у точки входа, глобальных
//! статиков в крейте нет.
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod abi;
pub mod bootinfo;
pub mod cap;
pub mod dispatch;

pub use dispatch::TimerShim;
pub mod dma;
mod ioport;
pub mod random;
pub mod realtime;
pub mod stats;
pub mod resources;
pub mod retire;
pub mod ipc;
pub mod mem;
mod snapshot;
pub mod sleep;
pub mod syserr;
pub mod task;
pub mod task_group;
pub mod urpc;

/// Точка трассировки DMA-пути: ядро подменяет на boot'е (serial);
/// no-op по умолчанию, чтобы host-тесты не тянули вывод.
pub static TRACE: spin::Once<fn(&str)> = spin::Once::new();

/// Шов будильника (п.8): регистрация дедлайна задачи. Ядро (impl/kernel,
/// alarm.rs) подменяет на boot'е; host-тесты — no-op (таймаут-сны не
/// проверяются без таймера).
/// Аргументы: задача, очередь, в которой она ждёт, дедлайн, таймер, «сейчас».
pub static ALARM_HOOK: spin::Once<AlarmHook> = spin::Once::new();

pub type AlarmHook = fn(
    system_types::task::TaskId,
    system_types::task::WaitQueueId,
    u64,
    &dyn system_types::traits::time::OneShotTimer,
    u64,
);

/// Записать дедлайн задачи в будильник ядра (если подключен).
pub fn alarm_hook() -> AlarmHook {
    const NOOP: AlarmHook = |_t, _q, _at, _timer, _now| {};
    *ALARM_HOOK.get().unwrap_or(&NOOP)
}

/// Записать точку трассировки DMA-пути в serial (если подключен).
pub fn trace_point(what: &str) {
    if let Some(f) = TRACE.get() {
        f(what);
    }
}

/// Сток пользовательского лога (`SYS_LOG`): ядро ставит на boot'е вывод в
/// свой serial. Отдельный от [`TRACE`] хук — тот ставится только в ветке с
/// IOMMU и добавляет DMA-префикс, а лог обязан работать всегда.
/// По умолчанию не поставлен: host-тесты не тянут вывод (и могут поставить
/// свой, чтобы проверить строку).
pub static LOG_SINK: spin::Once<fn(&str)> = spin::Once::new();

/// Записать строку пользовательского лога в сток (если подключён).
/// Без аллокаций: диагностика обязана работать и при отказе памяти.
pub fn log_line(line: &str) {
    if let Some(f) = LOG_SINK.get() {
        f(line);
    }
}

#[cfg(test)]
pub(crate) mod mock;

#[cfg(test)]
mod tests_step24;

#[cfg(test)]
mod tests_step25;
#[cfg(test)]
mod tests_mem_audit;
#[cfg(test)]
mod tests_audit_caps;

#[cfg(test)]
mod test_alloc_hooks;

/// Шов TLB-shootdown (шаг 15; правка 2026-12-07 — подтверждение).
///
/// Ядро (impl/kernel) ставит на boot'е функции `arch_x86::tlb`; без шва
/// (host-тесты) барьер мгновенно `Done`.
///
/// * `barrier` — дождаться применения последнего широковещательного
///   запроса на всех online-ядрах; `false` — вышел по бюджету.
/// * `epoch` — последнее опубликованное поколение (до барьера: его
///   подтверждения и ждут кадры в карантине).
/// * `confirmed(n)` — все online-ядра подтвердили поколение `n` к этому
///   моменту. Без локов: зовётся под отложенным локом `FrameTable`.
pub struct ShootdownSeam {
    pub barrier: fn() -> bool,
    pub epoch: fn() -> usize,
    pub confirmed: fn(usize) -> bool,
}

/// Шов TLB-shootdown (см. [`ShootdownSeam`]).
pub static SHOOTDOWN: spin::Once<ShootdownSeam> = spin::Once::new();

/// The frame table's view of the architecture's direct map: a retype
/// returns once every CPU uses the new type, or with the generation
/// still to confirm.
pub(crate) struct ArchDirectMap<A>(core::marker::PhantomData<A>);

impl<A> ArchDirectMap<A> {
    pub(crate) const NEW: Self = Self(core::marker::PhantomData);
}

impl<A: system_types::traits::arch::Arch> system_types::frames::DirectMap for ArchDirectMap<A> {
    fn retype(
        &self,
        phys: system_types::traits::vm::PhysicalAddress,
        len: usize,
        cache: system_types::frames::CacheAttr,
    ) -> Result<system_types::frames::Fence, system_types::traits::vm::MapError> {
        let done = A::set_direct_map_type(phys, len, cache);
        // Even a failed retype may have published a flush (some pages split).
        let fence = flush_barrier();
        done.map(|()| fence)
    }

    fn clean(&self, phys: system_types::traits::vm::PhysicalAddress, len: usize) {
        A::clean_direct_map(phys, len)
    }

    fn confirmed(&self, epoch: usize) -> bool {
        fence_confirmed(epoch)
    }
}

/// Дождаться применения shootdown-запросов. `Pending(n)` — барьер вышел
/// по бюджету: кадры, зависящие от этих инвалидаций, отдаются пулу
/// только после подтверждения поколения `n` (`FrameTable::release_after`).
///
/// Вызывается ПОСЛЕ отпускания локов (держатель лока не должен
/// задерживать других на время барьера; дедлока под локом больше нет —
/// спин на `ksync`-локе обслуживает shootdown).
pub fn flush_barrier() -> system_types::frames::Fence {
    use system_types::frames::Fence;
    let Some(seam) = SHOOTDOWN.get() else {
        return Fence::Done;
    };
    // Поколение — ДО барьера: оно покрывает все запросы вызывающего.
    let epoch = (seam.epoch)();
    if (seam.barrier)() || epoch == 0 {
        Fence::Done
    } else {
        Fence::Pending(epoch)
    }
}

/// The fence of every shootdown published so far, without waiting for
/// it: frames released with it stay in quarantine until all CPUs have
/// applied those flushes. For a path that cannot know which flushes its
/// frames depend on — a process's death racing a server's unmap of its
/// ring: the server took the mapping out of the registry and published
/// the flush, but its barrier is not confirmed yet.
pub fn pending_fence() -> system_types::frames::Fence {
    use system_types::frames::Fence;
    match SHOOTDOWN.get().map(|seam| (seam.epoch)()) {
        Some(epoch) if epoch != 0 => Fence::Pending(epoch),
        _ => Fence::Done,
    }
}

/// Подтвердили ли все ядра поколение `epoch` (без шва — да).
pub fn fence_confirmed(epoch: usize) -> bool {
    SHOOTDOWN.get().is_none_or(|seam| (seam.confirmed)(epoch))
}

/// Поток выхода задачи (п.7): сисколл TASK_EXIT помечает текущую задачу
/// «умирающей»; диспетчер ядра (impl/kernel) после dispatch читает
/// запрос и делает kill (reap + teardown). Single-CPU слово.
/// Бейдж пробуждения по таймауту (п.8): зарезервированный старший бит.
pub const TIMEOUT_BADGE: usize = 1 << 63;

/// Поток казни чужих задач (шаг 24, TASK_KILL/TASK_GROUP_KILL/RESUME-KILL):
/// сисколлы помечают НЕ-исполняющиеся жертвы `kill_pending` (под локом
/// реестра) и ставят их сюда; диспетчер ядра (impl/kernel) разбирает
/// очередь сразу после dispatch и в idle-цикле (казнь = reap + teardown
/// на НЕ-исполняющейся записи — безопасно с любого ядра). Исполняющаяся
/// жертва живёт на своём CPU до безопасной точки (см. dispatcher).
///
/// Глубина очереди — жёсткая (без кучи): переполнение = слишком быстрый
/// супервизор без разбора — честный `QUEUE_EXHAUSTED`, повтор после
/// drain. Содержимое — TaskId + слово смерти (сработает EXIT_BIND).
pub mod kill_flow {
    use alloc::vec::Vec;
    use ksync::Mutex;

    /// (жертва, слово смерти — TASK_DEATH_* | причина)
    static PENDING: Mutex<Vec<(system_types::task::TaskId, usize)>> =
        Mutex::new(Vec::new());

    /// Предел очереди (защита от супервизор-шторма без разбора).
    pub const QUEUE_LIMIT: usize = 64;

    /// Поставить приговор. `false` — очередь полна (повтор после drain).
    pub fn request(tid: system_types::task::TaskId, death_word: usize) -> bool {
        let mut q = PENDING.lock();
        if q.len() >= QUEUE_LIMIT {
            return false;
        }
        q.push((tid, death_word));
        true
    }

    /// Вернуть приговор, который пока нельзя исполнить (CPU жертвы ещё
    /// на её стеке). Предел не действует: место уже было занято.
    pub fn put_back(tid: system_types::task::TaskId, death_word: usize) {
        PENDING.lock().push((tid, death_word));
    }

    /// Разобрать очередь (dispatcher ядра: после dispatch, idle, wake-IPI).
    /// Возвращает копию приговоров — исполнитель решает судьбы по одному.
    pub fn take_all() -> Vec<(system_types::task::TaskId, usize)> {
        let mut q = PENDING.lock();
        let drained = q.clone();
        q.clear();
        drained
    }
}

/// Поток добровольной сдачи кванта (шаг 24, TASK_YIELD): сисколл помечает
/// флаг СВОЕГО CPU, диспетчер ядра после dispatch возвращает текущую
/// задачу в очередь (`put_prev`, Running → Ready) и уходит в
/// `dispatch_until_switch` (выбор лучшего кандидата, включая нас же).
///
/// Полигон 2026-12-06: флаг стал PER-CPU (та же SMP-гонка, что у
/// exit_flow 2026-12-05: глобальный флаг CPU0 забирал диспетчер CPU1 и
/// сдавал квант СВОЕЙ задачи, а сдающая шла дальше без сдачи).
pub mod yield_flow {
    use core::sync::atomic::{AtomicBool, Ordering};

    /// Зеркало arch-константы (x86 percpu MAX_CPUS) — как у exit_flow.
    const MAX_CPUS: usize = 64;

    static REQUESTED: [AtomicBool; MAX_CPUS] = {
        const F: AtomicBool = AtomicBool::new(false);
        [F; MAX_CPUS]
    };

    /// Пометить: текущая задача ЭТОГО ядра отдаёт квант.
    pub fn request_on(cpu: usize) {
        if cpu < MAX_CPUS {
            REQUESTED[cpu].store(true, Ordering::Release);
        }
    }

    /// Забрать запрос СВОЕГО ядра (dispatcher ядра, после каждого
    /// dispatch — того же CPU, что исполнял сисколл).
    pub fn take_on(cpu: usize) -> bool {
        cpu < MAX_CPUS && REQUESTED[cpu].swap(false, Ordering::AcqRel)
    }
}

pub mod exit_flow {
    //! Полигон 2026-12-05: флаг стал PER-CPU. Глобальный атомарный флаг
    //! на SMP был гонкой: CPU0 (выходящая задача) ставил флаг, а CPU1
    //! (чужой диспетчер) забирал его take()-ом и убивал СВОЮ текущую
    //! задачу — на стенде это убило init (kill ProcessId(1v1), погашены
    //! чужие REF-капы, у детей отвалились конфиг-окна), а сама
    //! выходящая задача вернулась в юзер (паника-канарейка task_exit).
    //! Сисколл TASK_EXIT исполняется на своём CPU синхронно — флагу
    //! достаточно per-CPU слота (зеркало дисциплины percpu/restart_flag).
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Зеркало arch-константы (x86 percpu MAX_CPUS): за пределом
    /// per-CPU состояния в ядре нет — конфигурация невозможна.
    const MAX_CPUS: usize = 64;

    static EXIT_REQUESTED: [AtomicBool; MAX_CPUS] = {
        const F: AtomicBool = AtomicBool::new(false);
        [F; MAX_CPUS]
    };
    static EXIT_STATUS: [AtomicUsize; MAX_CPUS] = {
        const S: AtomicUsize = AtomicUsize::new(0);
        [S; MAX_CPUS]
    };

    /// Пометить: текущая задача ЭТОГО ядра выходит (status — код для
    /// диагностики).
    pub fn request_on(cpu: usize, status: usize) {
        if cpu >= MAX_CPUS {
            return; // за пределом per-CPU состояния (архитектурно невозможно)
        }
        EXIT_STATUS[cpu].store(status, Ordering::Relaxed);
        EXIT_REQUESTED[cpu].store(true, Ordering::Release);
    }

    /// Забрать запрос СВОЕГО ядра (dispatcher ядра, после каждого
    /// dispatch — того же CPU, что исполнял сисколл).
    pub fn take_on(cpu: usize) -> Option<usize> {
        if cpu >= MAX_CPUS {
            return None;
        }
        if EXIT_REQUESTED[cpu].swap(false, Ordering::AcqRel) {
            Some(EXIT_STATUS[cpu].load(Ordering::Relaxed))
        } else {
            None
        }
    }
}
