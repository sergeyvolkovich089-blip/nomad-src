use crate::traits::arch::Arch;
// ---------- Прерывания ----------

/// Номер линии прерывания в глобальном домене контроллера
/// (GSI на x86, SPI/INTID на ARM GIC).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct IrqId(u32);

impl IrqId {
    pub const fn new(v: u32) -> Self {
        Self(v)
    }
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

/// База домена MSI-линий в пространстве `IrqId`: линии `0..MSI_IRQ_BASE`
/// остаются за внешним контроллером (GSI/IO-APIC), `MSI_IRQ_BASE..`
/// выделяются драйверам под сообщения MSI/MSI-X (`MsiController`,
/// реестр «линия → IRTE-хендл»). Ключ реестра, а не физическая линия:
/// сообщение-прерывание аппаратной линии не имеет.
///
/// x86: линия биективно отображается в вектор IDT
/// `arch_x86::irq::MSI_VECTOR_BASE + (irq - MSI_IRQ_BASE)` — вектор
/// опознаёт линию на приёме (LAPIC не показывает IRTE-хендл).
pub const MSI_IRQ_BASE: u32 = 64;
/// Число MSI-линий домена: равно пулу векторов IDT на x86 (0x50..0xAF).
pub const MSI_IRQ_COUNT: u32 = 96;

impl IrqId {
    /// Линия принадлежит домену MSI (сообщения MSI/MSI-X).
    pub const fn is_msi(self) -> bool {
        self.0 >= MSI_IRQ_BASE && self.0 < MSI_IRQ_BASE + MSI_IRQ_COUNT
    }
}

/// Номер логического CPU: цель маршрутизации линии и MSI-сообщения.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct CpuId(u32);

impl CpuId {
    pub const fn new(v: u32) -> Self {
        Self(v)
    }
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

/// Режим срабатывания линии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerMode {
    /// По фронту сигнала.
    Edge,
    /// По уровню сигнала.
    Level,
}

/// Полярность активного уровня линии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Polarity {
    ActiveHigh,
    ActiveLow,
}

/// Итог вызова обработчика; определяет поведение диспетчера
/// на разделяемых линиях.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqResult {
    /// Источник прерывания — этот обработчик.
    Handled,
    /// Линия разделяемая, источник не наш.
    NotMine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqError {
    /// Линия вне диапазона контроллера.
    InvalidIrq,
    /// Линия уже занята другим обработчиком.
    InUse,
    /// Свободные векторы закончились.
    NoVector,
    /// Запрошенный режим или маршрут не поддерживается.
    Unsupported,
    /// Ядро CPU не поднято или нет текущей задачи для блокировки.
    NotRunning,
}

/// Обработчик прерывания; вызывается из контекста диспетчера прерываний.
/// EOI после возврата делает диспетчер, не обработчик.
pub trait IrqHandler: Send + Sync {
    fn on_irq(&self, irq: IrqId) -> IrqResult;
}

/// Внешний контроллер прерываний (IO APIC, дистрибьютор GIC).
///
/// Управляет линиями: срабатывание, маскирование, маршрут к CPU.
/// Связка «линия → вектор CPU» — внутреннее дело реализации.
pub trait IrqController: Send + Sync {
    /// Число линий в домене контроллера.
    fn lines(&self) -> u32;

    /// Настроить срабатывание линии. Для MSI-источников не вызывается:
    /// сообщение-прерывания всегда ведут себя как фронтовые.
    fn set_trigger(
        &self,
        irq: IrqId,
        mode: TriggerMode,
        polarity: Polarity,
    ) -> Result<(), IrqError>;

    /// Направить линию на CPU.
    fn route(&self, irq: IrqId, cpu: CpuId) -> Result<(), IrqError>;
    fn mask(&self, irq: IrqId) -> Result<(), IrqError>;
    fn unmask(&self, irq: IrqId) -> Result<(), IrqError>;
    /// The driver is done with the line (`IRQ_ACK`): open it again. A
    /// controller that knows which lines were given a mode opens only
    /// those; the default opens any.
    fn ack(&self, irq: IrqId) -> Result<(), IrqError> {
        self.unmask(irq)
    }
    /// Линия ждёт обработки?
    fn pending(&self, irq: IrqId) -> Result<bool, IrqError>;
}

/// Локальный контроллер текущего CPU (LAPIC, CPU-интерфейс GIC).
pub trait LocalIntc: Send + Sync {
    /// Подтвердить конец обработки (EOI): ARM требует INTID,
    /// x86 аргумент игнорирует.
    fn eoi(&self, irq: IrqId);

    /// Послать IPI набору CPU: маска — 64 ядра на слово, бит n — CPU n.
    /// Вектор — тот же, по которому локальный менеджер прерываний
    /// его диспетчеризует.
    fn send_ipi(&self, cpu_mask: &[u64], vector: IrqId) -> Result<(), IrqError>;
}

// ---------- Клиенты диспетчера прерываний ----------

/// Клиент линии IRQ: закреплён за линией (пока линия совпадает
/// с индексом сервиса, перевод линия→вектор появится с IrqController).
pub trait IRQClient<A: Arch> {
    const IRQ_LINE: usize;
}

/// Клиент исключения CPU: закреплён за номером исключения
/// (14 — страничный фолт на x86). Исключения не маскируются и не
/// подтверждаются контроллеру — таблица у них отдельная от IRQ.
pub trait ExceptionClient<A: Arch> {
    const EXCEPTION_VECTOR: usize;
}

/// IPI-обработчик: то, что диспетчер вызывает при приходе вектора.
/// Отделён от [`IPIClient`], чтобы хранить клиентов как `dyn IpiHandler`
/// (ассоциированные константы не дают сделать трейт dyn-совместимым).
pub trait IpiHandler {
    /// Реакция клиента на приходящий IPI: выполнить свою работу.
    fn execute_state(&self);
}

/// Типизированный IPI-клиент: закреплён за своим вектором.
pub trait IPIClient: IpiHandler {
    const IPI_VECTOR: usize;
}

// Регистрация клиента по ссылке: per-CPU объекты ядра живут вечно,
// и хэндл остаётся у владельца для наблюдения.
impl<W: IpiHandler + ?Sized> IpiHandler for &W {
    fn execute_state(&self) {
        W::execute_state(*self);
    }
}

impl<W: IPIClient + ?Sized> IPIClient for &W {
    const IPI_VECTOR: usize = W::IPI_VECTOR;
}
