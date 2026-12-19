//! HAL-клей нотификаций: настоящий [`IpiKick`] поверх [`LocalIntc`],
//! клиент wake-IPI ([`LocalSchedIo`]) и адаптер [`IrqHandler`] для
//! интеграции [`NotificationTable::signal_irq`] в IRQ-диспетчер.
//!
//! Схема сборки на ядро (диспетчер делает один раз при старте CPU):
//!
//! ```text
//! NotificationTable::new(.., Box::new(IntcKick::new(intc, cpus)))
//! let q = Mutex::new(ReadyQueue::new(k));          // per-CPU очередь
//! irq_dispatcher.register(nt.irq_handler(&reg, cpu, &q));   // линия → signal
//! ipi_dispatcher.register(nt.wake_client(&reg, cpu, &q));   // IPI → drain
//! ```
//!
//! Очередь за `Mutex` — каноническое хранилище per-CPU ReadyQueue на
//! этапе до per-CPU статиков: конкуренции нет (владелец один), замок
//! непоспеваем и дёшев, зато `on_irq`/`execute_state` (`&self`) и код
//! диспетчера safely делят очередь.
//!
//! Вектор wake-IPI — [`WAKE_IPI_VECTOR`]: значение выбрано до появленияz
//! общей раскладки векторов ядра; когда она возникнет, константа
//! переедет туда (клиент и kick обязаны использовать один вектор).

use alloc::sync::Arc;
use core::fmt;

use ksync::Mutex;

use system_types::traits::arch::Arch;
use system_types::traits::irq::{
    CpuId, IPIClient, IpiHandler, IrqHandler, IrqId, IrqResult, LocalIntc,
};
use system_types::traits::scheduler::LocalSchedIo;

use crate::notification::{IpiKick, NotificationTable, NotifyError};
use crate::ready_queue::ReadyQueue;
use crate::registry::TaskRegistry;

/// Вектор wake-IPI (reschedule-семантика: «у тебя появилась работа»).
/// Совпадает у [`IntcKick`] (отправка) и [`WakeIpi`] (приём).
pub const WAKE_IPI_VECTOR: usize = 0xFB;

// ---------- Отправка: IpiKick поверх LocalIntc ----------

/// [`IpiKick`] через локальный контроллер прерываний: маска из одного
/// бита на целевое ядро, вектор [`WAKE_IPI_VECTOR`].
///
/// Ошибка `send_ipi` не фатальна и молча проглатывается: home-ядро в
/// любом случае подберёт mailbox следующим проходом (`drain_wakes`
/// зовётся не только по IPI, но и перед pick_next) — цена деградации
/// один тик, потеря пробуждения невозможна.
pub struct IntcKick {
    intc: Arc<dyn LocalIntc>,
    /// Число слов маски (по 64 ядра на слово, формат `send_ipi`).
    words: usize,
}

impl IntcKick {
    /// Предел маски: 8 слов × 64 = 512 ядер.
    pub const MAX_CPUS: usize = 512;

    pub fn new(intc: Arc<dyn LocalIntc>, cpu_count: usize) -> Self {
        assert!(
            cpu_count > 0 && cpu_count <= Self::MAX_CPUS,
            "cpu_count {cpu_count} вне диапазона 1..={}",
            Self::MAX_CPUS
        );
        Self {
            intc,
            words: cpu_count.div_ceil(64),
        }
    }
}

impl IpiKick for IntcKick {
    fn kick(&self, cpu: CpuId) {
        let c = cpu.as_u32() as usize;

        debug_assert!(c / 64 < self.words, "kick на CPU вне конфигурации");

        let mut mask = [0u64; Self::MAX_CPUS / 64];

        mask[c / 64] |= 1u64 << (c % 64);

        let _ = self
            .intc
            .send_ipi(&mask[..self.words], IrqId::new(WAKE_IPI_VECTOR as u32));
    }
}

// ---------- Приём: клиент wake-IPI ----------

/// Per-CPU лицо wake-IPI: реакция — разобрать mailbox в локальную
/// ready-очередь ([`NotificationTable::drain_wakes`]). Регистрируется
/// в IPI-диспетчере как [`LocalSchedIo`] с вектором [`WAKE_IPI_VECTOR`].
pub struct WakeIpi<F: Fn()> {
    drain: F,
}

impl<F: Fn()> IpiHandler for WakeIpi<F> {
    fn execute_state(&self) {
        (self.drain)()
    }
}

impl<F: Fn()> IPIClient for WakeIpi<F> {
    const IPI_VECTOR: usize = WAKE_IPI_VECTOR;
}

impl<F: Fn()> LocalSchedIo for WakeIpi<F> {}

// ---------- Приём: адаптер IRQ-линии ----------

/// Адаптер [`IrqHandler`]: линия, привязанная к очереди нотификаций,
/// сигналит её через [`NotificationTable::signal_irq_from`]. EOI — за
/// IRQ-диспетчером (после возврата), как и на общих линиях.
pub struct IrqNotify<F> {
    f: F,
}

impl<F: Fn(IrqId) -> IrqResult + Send + Sync> IrqHandler for IrqNotify<F> {
    fn on_irq(&self, irq: IrqId) -> IrqResult {
        (self.f)(irq)
    }
}

impl<A: Arch> NotificationTable<A> {
    /// Собрать клиента wake-IPI для ядра `cpu` (per-CPU очередь за
    /// `Mutex` — см. документацию модуля).
    pub fn wake_client<'a>(
        &'a self,
        reg: &'a TaskRegistry<A>,
        cpu: CpuId,
        queue: &'a Mutex<ReadyQueue>,
    ) -> WakeIpi<impl Fn() + Send + Sync + 'a>
    where
        A::Context: Send + Sync,
    {
        WakeIpi {
            drain: move || {
                self.drain_wakes(reg, cpu, &mut queue.lock());
            },
        }
    }

    /// Собрать обработчик IRQ-линий для ядра `cpu`: привязанные линии
    /// сигналят свои очереди, непривязанные дают `NotMine` (линия может
    /// быть общей — диспетчер продолжит опрос других обработчиков).
    pub fn irq_handler<'a>(
        &'a self,
        reg: &'a TaskRegistry<A>,
        cpu: CpuId,
        queue: &'a Mutex<ReadyQueue>,
    ) -> IrqNotify<impl Fn(IrqId) -> IrqResult + Send + Sync + 'a>
    where
        A::Context: Send + Sync,
    {
        IrqNotify {
            f: move |irq| self.signal_irq_from(reg, irq, cpu, queue),
        }
    }

    /// Тело обработчика линии: signal_irq + отображение исходов в
    /// [`IrqResult`]. `NoBinding` → `NotMine` (не наша линия); прочее —
    /// `Handled` (диспетчер делает EOI; сбой доставки не повод
    /// удерживать линию — mailbox/очередь догонят на следующем проходе).
    pub fn signal_irq_from(
        &self,
        reg: &TaskRegistry<A>,
        irq: IrqId,
        cpu: CpuId,
        queue: &Mutex<ReadyQueue>,
    ) -> IrqResult {
        match self.signal_irq(reg, irq, cpu, &mut queue.lock()) {
            Ok(_) => IrqResult::Handled,
            Err(NotifyError::NoBinding(_)) => IrqResult::NotMine,
            Err(_) => IrqResult::Handled,
        }
    }
}

// `Arc<dyn LocalIntc>` уже Send+Sync (супертрейт LocalIntc), выводим
// автоматически; fmt — для удобства отладки пинков.
impl fmt::Debug for IntcKick {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntcKick")
            .field("words", &self.words)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockArch, cpu, task};
    use crate::notification::{NoKick, WaitOutcome};
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;
    use system_types::traits::irq::IrqError;

    /// Запоминает отправленные IPI: (маска, вектор).
    #[derive(Default)]
    struct MockIntc {
        sent: Mutex<Vec<(Vec<u64>, u32)>>,
    }

    impl LocalIntc for MockIntc {
        fn eoi(&self, _irq: IrqId) {}
        fn send_ipi(&self, cpu_mask: &[u64], vector: IrqId) -> Result<(), IrqError> {
            self.sent.lock().push((cpu_mask.to_vec(), vector.as_u32()));
            Ok(())
        }
    }

    fn running_task(
        reg: &TaskRegistry<MockArch>,
        q: &Mutex<ReadyQueue>,
        me: CpuId,
        prio: usize,
    ) -> system_types::task::TaskId {
        let id = reg.spawn(me, task(), prio).unwrap();
        q.lock().enqueue_task(reg, me, id).unwrap();
        q.lock().pop_task(reg, me).unwrap(); // → Running
        id
    }

    #[test]
    fn intc_kick_builds_single_bit_mask_and_wake_vector() {
        let intc = Arc::new(MockIntc::default());
        let kick = IntcKick::new(intc.clone(), 128);
        kick.kick(cpu(70));
        kick.kick(cpu(3));
        let sent = intc.sent.lock();
        assert_eq!(sent.len(), 2);
        // 70 = слово 1, бит 6; маска — ровно 2 слова (128 ядер).
        assert_eq!(sent[0].0, vec![0u64, 1 << 6]);
        assert_eq!(sent[0].1, WAKE_IPI_VECTOR as u32);
        // 3 = слово 0, бит 3.
        assert_eq!(sent[1].0, vec![1u64 << 3, 0]);
    }

    #[test]
    fn cross_core_signal_kicks_and_wake_client_drains() {
        let intc = Arc::new(MockIntc::default());
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(2, 8);
        let nt = NotificationTable::<MockArch>::new(
            2,
            4,
            2,
            0,
            Box::new(IntcKick::new(intc.clone(), 2)),
        );
        let qid = nt.alloc_queue().unwrap();
        let q0 = Mutex::new(ReadyQueue::new(0));
        let mut q1 = ReadyQueue::new(0);
        let home = cpu(0);
        let remote = cpu(1);
        let id = running_task(&reg, &q0, home, 1);
        assert_eq!(nt.wait(&reg, qid, home, id).unwrap(), WaitOutcome::Parked);

        // Сигнал с чужого ядра: mailbox + настоящий IPI в home.
        let rep = nt.signal(&reg, qid, 0b101, remote, &mut q1).unwrap();
        assert!(rep.cross_core);
        assert_eq!(rep.woken, Some(id));
        {
            let sent = intc.sent.lock();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, vec![1u64]); // home = cpu0 → бит 0
            assert_eq!(sent[0].1, WAKE_IPI_VECTOR as u32);
        }

        // Приём: диспетчер home-ядра вызывает клиента wake-IPI.
        let client = nt.wake_client(&reg, home, &q0);
        assert_eq!(WakeIpi::<fn()>::IPI_VECTOR, WAKE_IPI_VECTOR);
        client.execute_state();
        let p = q0.lock().pop_task(&reg, home).unwrap();
        assert_eq!(p.id, id);
        assert_eq!(p.badge, 0b101);
        // Повторный drain пуст.
        client.execute_state();
        assert_eq!(q0.lock().pop_task(&reg, home), None);
    }

    #[test]
    fn irq_handler_wakes_parked_task_and_reports_mine() {
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(1, 4, 2, 8, Box::new(NoKick));
        let qid = nt.alloc_queue().unwrap();
        let irq = IrqId::new(5);
        nt.bind_irq(irq, qid, 1 << 5, || Ok::<_, crate::notification::NotifyError>(())).unwrap();
        let q = Mutex::new(ReadyQueue::new(0));
        let me = cpu(0);
        let id = running_task(&reg, &q, me, 1);
        assert_eq!(nt.wait(&reg, qid, me, id).unwrap(), WaitOutcome::Parked);

        let handler = nt.irq_handler(&reg, me, &q);
        assert_eq!(handler.on_irq(irq), IrqResult::Handled);
        let p = q.lock().pop_task(&reg, me).unwrap();
        assert_eq!(p.id, id);
        assert_eq!(p.badge, 1 << 5);

        // Непривязанная линия — NotMine (общая линия: диспетчер опросит
        // остальных обработчиков).
        assert_eq!(handler.on_irq(IrqId::new(6)), IrqResult::NotMine);
    }

    #[test]
    fn local_signal_via_irq_path_needs_no_kick() {
        // Waiter на том же ядре, что IRQ: доставка прямо в очередь,
        // IPI не уходит.
        let intc = Arc::new(MockIntc::default());
        let reg: TaskRegistry<MockArch> = TaskRegistry::new(1, 8);
        let nt = NotificationTable::<MockArch>::new(
            1,
            4,
            2,
            8,
            Box::new(IntcKick::new(intc.clone(), 1)),
        );
        let qid = nt.alloc_queue().unwrap();
        let irq = IrqId::new(1);
        nt.bind_irq(irq, qid, 0b11, || Ok::<_, crate::notification::NotifyError>(())).unwrap();
        let q = Mutex::new(ReadyQueue::new(0));
        let me = cpu(0);
        let id = running_task(&reg, &q, me, 1);
        assert_eq!(nt.wait(&reg, qid, me, id).unwrap(), WaitOutcome::Parked);
        let handler = nt.irq_handler(&reg, me, &q);
        assert_eq!(handler.on_irq(irq), IrqResult::Handled);
        assert!(intc.sent.lock().is_empty());
        let p = q.lock().pop_task(&reg, me).unwrap();
        assert_eq!((p.id, p.badge), (id, 0b11));
    }
}
