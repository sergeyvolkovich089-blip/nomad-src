//! Per-CPU ready-очередь: [`klsm::Handle`] + легализация записей через
//! глобальный реестр.
//!
//! Очередь приватна своему ядру (один Handle = один владелец, дисциплина
//! klsm): pop/push lock-free и никогда не берут глобальный лок. Реестр
//! трогается только чтобы сверить/перевести состояние записи — короткий
//! захват мьютекса на операцию, и только home-ядром.
//!
//! Разделение ответственности:
//! * теневое слово реестра — lock-free сигнал «кого будить и куда»
//!   ([`crate::registry::TaskRegistry::try_wake`] возвращает home,
//!   вызывающий зовёт [`ReadyQueue::enqueue_task`] на очереди home);
//! * очередь — порядок выбора (relaxed priority order);
//! * запись реестра — истина о состоянии: enqueue легализует
//!   Init/Blocked → Ready, pop — Ready → Running, put_prev —
//!   Running → Ready. Устаревшие записи в очереди (задача вышла, двойной
//!   wake) pop молча пропускает.

use alloc::boxed::Box;

use klsm::{Handle, Klsm};

use system_types::task::{ProcessId, TaskId, TaskState};
use system_types::traits::arch::Arch;
use system_types::traits::irq::CpuId;

use crate::registry::{RegistryError, TaskRegistry};

/// Ключ ready-очереди: виртуальный приоритет (меньше — выше).
pub type Prio = usize;
/// Payload очереди: какая задача какого процесса.
pub type Payload = (TaskId, ProcessId);

/// Результат [`ReadyQueue::pop_task`]: выбранная запись уже переведена в
/// Running, бейдж нотификаций (накопленный будильщиками до пробуждения)
/// извлечён — диспетчер отдаёт его сисколлу wait'а при возврате.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Popped {
    pub id: TaskId,
    pub proc: ProcessId,
    pub prio: Prio,
    pub badge: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EnqueueError {
    /// Отказ реестра (нет записи / чужое ядро / директория полна).
    Registry(RegistryError),
    /// Запись в состоянии, из которого в очередь не кладут
    /// (Running/Zombie) — очередь не тронута.
    BadState,
}

impl From<RegistryError> for EnqueueError {
    fn from(e: RegistryError) -> Self {
        EnqueueError::Registry(e)
    }
}

/// Ready-очередь одного CPU. Не `Sync` (как и [`Handle`]): владелец —
/// диспетчер своего ядра, все методы через `&mut`.
pub struct ReadyQueue {
    handle: Handle<'static, Payload, Prio>,
    /// Приблизительное число записей: считаются только собственные
    /// push/pop, устаревшие записи не вычитаются до фактического pop.
    approx_len: usize,
}

impl ReadyQueue {
    /// Очередь с параметром релаксации k (0 — точный порядок).
    ///
    /// [`Klsm`] намеренно утекает через [`Box::leak`]: per-CPU объекты
    /// ядра живут вечно — ровно причина, по которой [`Handle`] берёт
    /// `'static`.
    pub fn new(k: usize) -> Self {
        let klsm: &'static Klsm<Payload, Prio> = Box::leak(Box::new(Klsm::new(k)));
        Self {
            handle: Handle::new(klsm),
            approx_len: 0,
        }
    }

    /// Простой push без реестра — для вызывающих, которые уже легализовали
    /// запись сами (например, диспетчер после своего перехода).
    pub fn push(&mut self, prio: Prio, payload: Payload) {
        self.handle.insert_with(prio, payload);
        self.approx_len += 1;
    }

    /// Push с легализацией: Init/Blocked/Faulted/Ready → Ready (реестр
    /// републикует тень), затем запись уходит в klsm. Это точка, где
    /// wake-токен ([`crate::registry::TaskRegistry::try_wake`])
    /// превращается в настоящую Ready-запись, и она же — путь
    /// `TASK_RESUME` (Faulted → Ready, шаг 24). Running/Zombie —
    /// [`EnqueueError::BadState`], очередь не тронута.
    pub fn enqueue_task(
        &mut self,
        reg: &TaskRegistry<impl Arch>,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), EnqueueError> {
        let mut push: Option<(Prio, Payload)> = None;
        reg.with_task_mut(cpu, id, |rec| {
            match rec.task.state {
                TaskState::Init => rec.task.transition_init_to_ready(),
                TaskState::Blocked { .. } => rec.task.transition_to_ready(),
                TaskState::Faulted { .. } => rec.task.transition_faulted_to_ready(),
                TaskState::Ready => {}
                TaskState::Running | TaskState::Zombie { .. } => return,
            }
            push = Some((rec.prio, (id, rec.task.owner)));
        })?;
        let Some((prio, payload)) = push else {
            return Err(EnqueueError::BadState);
        };
        self.push(prio, payload);
        Ok(())
    }

    /// Выбрать следующую задачу: pop до первой живой записи в состоянии
    /// Ready; её переводим в Running (реестр републикует тень) и забираем
    /// накопленный бейдж нотификаций. Устаревшие записи (задача вышла,
    /// двойной wake, чужой home) молча выбрасываются — очередь
    /// самоочищается при выборе. None — готовых нет (простой).
    pub fn pop_task(&mut self, reg: &TaskRegistry<impl Arch>, cpu: CpuId) -> Option<Popped> {
        loop {
            let (prio, (id, proc)) = self.handle.pop_front_with()?;
            self.approx_len -= 1;
            let mut took = false;
            // Ok(..) + took: запись жива, home совпал и была Ready.
            // Шаг 24: kill_pending записи приговорены — выбор их
            // пропускает (казнь снимет запись целиком).
            let legal = reg
                .with_task_mut(cpu, id, |rec| {
                    if matches!(rec.task.state, TaskState::Ready) && !rec.task.kill_pending {
                        rec.task.transition_ready_to_running();
                        took = true;
                    }
                })
                .is_ok();
            if legal && took {
                let badge = reg.take_badge(id);
                return Some(Popped {
                    id,
                    proc,
                    prio,
                    badge,
                });
            }
        }
    }

    /// Вернуть вытесненную задачу: Running → Ready и обратно в очередь.
    pub fn put_prev(
        &mut self,
        reg: &TaskRegistry<impl Arch>,
        cpu: CpuId,
        id: TaskId,
    ) -> Result<(), EnqueueError> {
        let mut push: Option<(Prio, Payload)> = None;
        reg.with_task_mut(cpu, id, |rec| {
            if matches!(rec.task.state, TaskState::Running) {
                rec.task.transition_running_to_ready();
                push = Some((rec.prio, (id, rec.task.owner)));
            }
        })?;
        let Some((prio, payload)) = push else {
            return Err(EnqueueError::BadState);
        };
        self.push(prio, payload);
        Ok(())
    }

    /// Приоритет лучшей записи БЕЗ извлечения — для балансировщика
    /// (`LocalScheduler::best_priority`, сравнение с публикацией при
    /// пробуждении через IPI). Реализовано как pop + push-back: при k>0
    /// возвращается один из k+1 лучших ключей — ровно та точность,
    /// которая нужна решению Local/Broadcast. Может вернуть приоритет
    /// устаревшей записи: эвристика, не инвариант. Содержимое очереди
    /// сохраняется.
    pub fn best_priority(&mut self) -> Option<Prio> {
        let (prio, payload) = self.handle.pop_front_with()?;
        self.handle.insert_with(prio, payload);
        Some(prio)
    }

    /// Приблизительное число записей (устаревшие не вычтены до pop).
    pub fn approx_len(&self) -> usize {
        self.approx_len
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockArch, cpu, task};
    use crate::registry::{SH_READY, SH_RUNNING, WakeOutcome};
    use alloc::vec::Vec;
    use system_types::task::WaitQueueId;

    #[test]
    fn enqueue_pop_roundtrip() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 16);
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 5).unwrap();
        q.enqueue_task(&reg, me, id).unwrap();
        // enqueue легализовал Init → Ready (и тень).
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_READY));
        assert_eq!(q.approx_len(), 1);
        let p = q.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
        assert_eq!(p.prio, 5);
        assert_eq!(p.badge, 0);
        // pop легализовал Ready → Running.
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_RUNNING));
        assert_eq!(q.pop_task(&reg, me), None);
        assert_eq!(q.approx_len(), 0);
    }

    #[test]
    fn k0_pops_in_priority_order() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 64);
        let mut q = ReadyQueue::new(0);
        let me = cpu(1);
        let mut want = Vec::new();
        for p in [7usize, 1, 9, 3] {
            let id = reg.spawn(me, task(), p).unwrap();
            q.enqueue_task(&reg, me, id).unwrap();
            want.push((p, id));
        }
        let mut got = Vec::new();
        while let Some(p) = q.pop_task(&reg, me) {
            got.push((p.prio, p.id));
        }
        want.sort_unstable();
        assert_eq!(got, want);
    }

    #[test]
    fn wake_token_legalized_by_home_enqueue() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 16);
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 2).unwrap();
        q.enqueue_task(&reg, me, id).unwrap();
        q.pop_task(&reg, me).unwrap(); // → Running
        // Парковка и межъядерный wake: только атомарное слово, без лока.
        reg.with_task_mut(me, id, |rec| {
            rec.task.transition_running_to_blocked(WaitQueueId(4));
        })
        .unwrap();
        assert_eq!(reg.try_wake(id), WakeOutcome::Awoke { home: me });
        // Home легализует токен: запись Blocked → Ready → очередь.
        q.enqueue_task(&reg, me, id).unwrap();
        let p = q.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_RUNNING));
    }

    #[test]
    fn stale_entries_are_skipped() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 16);
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let a = reg.spawn(me, task(), 1).unwrap();
        let b = reg.spawn(me, task(), 2).unwrap();
        q.enqueue_task(&reg, me, a).unwrap();
        q.enqueue_task(&reg, me, b).unwrap();
        // Задача вышла, пока её запись лежит в очереди.
        reg.exit(me, a).unwrap();
        let p = q.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, b);
        assert_eq!(p.prio, 2);
        assert_eq!(q.pop_task(&reg, me), None);
    }

    #[test]
    fn put_prev_returns_preempted_task() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 16);
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 3).unwrap();
        q.enqueue_task(&reg, me, id).unwrap();
        q.pop_task(&reg, me).unwrap(); // Running
        q.put_prev(&reg, me, id).unwrap();
        assert_eq!(reg.shadow(id).map(|s| s.state), Some(SH_READY));
        // Ready-запись повторно не вытесняется.
        assert_eq!(q.put_prev(&reg, me, id), Err(EnqueueError::BadState));
        let p = q.pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
    }

    #[test]
    fn enqueue_running_or_foreign_is_rejected() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 16);
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        let id = reg.spawn(me, task(), 1).unwrap();
        q.enqueue_task(&reg, me, id).unwrap();
        q.pop_task(&reg, me).unwrap(); // Running
        assert_eq!(q.enqueue_task(&reg, me, id), Err(EnqueueError::BadState));
        // Чужое ядро не легализует запись.
        let other = cpu(1);
        assert!(matches!(
            q.enqueue_task(&reg, other, id),
            Err(EnqueueError::Registry(RegistryError::NotOwner { .. }))
        ));
        assert_eq!(q.approx_len(), 0);
    }

    #[test]
    fn best_priority_peeks_without_removing() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 16);
        let mut q = ReadyQueue::new(0);
        let me = cpu(0);
        for p in [8usize, 3, 6] {
            let id = reg.spawn(me, task(), p).unwrap();
            q.enqueue_task(&reg, me, id).unwrap();
        }
        // k = 0: точный минимум, очередь не пострадала.
        assert_eq!(q.best_priority(), Some(3));
        assert_eq!(q.approx_len(), 3);
        assert_eq!(q.pop_task(&reg, me).map(|p| p.prio), Some(3));
        assert_eq!(q.pop_task(&reg, me).map(|p| p.prio), Some(6));
        assert_eq!(q.pop_task(&reg, me).map(|p| p.prio), Some(8));
        assert_eq!(q.best_priority(), None);
    }
}
