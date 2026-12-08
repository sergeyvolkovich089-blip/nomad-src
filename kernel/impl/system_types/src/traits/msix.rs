// ---------- MSI / MSI-X ----------

use crate::traits::irq::{CpuId, IrqId};

/// Аппаратное MSI-сообщение: пара (адрес, данные), которую устройство
/// кладёт в свою таблицу MSI-X. Запись по этому адресу на шине порождает
/// прерывание у целевого контроллера.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiMessage {
    pub address: u64,
    pub data: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsiError {
    /// Сообщение для линии не выделено.
    NotAllocated,
    /// Аппаратура больше не выдаёт сообщения (векторы/ID закончились).
    Exhausted,
    /// Целевой CPU недопустим.
    InvalidCpu,
    /// Индекс вне таблицы MSI-X устройства.
    InvalidIndex,
    Unsupported,
}

/// Распределитель MSI-сообщений — уровень архитектуры (LAPIC на x86,
/// ITS на ARM GIC). Выдаёт сообщение для линии; программирование таблицы
/// устройства и включение MSI-X — уровень PCI (см. `MsixTable`).
pub trait MsiController: Send + Sync {
    /// Выделить сообщение для линии `irq`, по возможности направленное
    /// на `cpu` (`None` — на усмотрение реализации).
    fn alloc_message(&self, irq: IrqId, cpu: Option<CpuId>) -> Result<MsiMessage, MsiError>;

    /// Выделить сообщение с явным Requester ID источника
    /// (SVT = ValidateSid: MSI от известного устройства — только его
    /// сообщения легальны на этой линии). По умолчанию источник не
    /// валидируется (IO-APIC за remapping; бэкенды без IR игнорируют).
    fn alloc_message_for(
        &self,
        irq: IrqId,
        cpu: Option<CpuId>,
        source_id: Option<u16>,
    ) -> Result<MsiMessage, MsiError> {
        let _ = source_id;
        self.alloc_message(irq, cpu)
    }

    /// Вернуть сообщение линии.
    fn free_message(&self, irq: IrqId) -> Result<(), MsiError>;

    /// Перенаправить сообщение линии на другой CPU (IRQ affinity):
    /// перезапись записи ремаппинга с новым пунктом назначения.
    /// Сообщение (адрес/данные) НЕ меняется — ключ ремаппинга стабилен,
    /// драйверу не нужно переписывать таблицу MSI-X устройства.
    /// Бэкенд без ремаппинга (выделенных сообщений нет) отказывает
    /// `NotAllocated` — реализация по умолчанию.
    fn route_message(&self, irq: IrqId, cpu: CpuId) -> Result<(), MsiError> {
        let _ = (irq, cpu);
        Err(MsiError::NotAllocated)
    }
}

// --- Таблица MSI-X: архитектурно-независимая часть спецификации PCI ---

/// Сырая запись таблицы MSI-X — 16 байт в BAR устройства.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct MsixRawEntry {
    /// Dword 0: младшие 32 бита адреса сообщения.
    pub message_address_low: u32,
    /// Dword 1: старшие 32 бита адреса сообщения.
    pub message_address_high: u32,
    /// Dword 2: данные сообщения.
    pub message_data: u32,
    /// Dword 3: управление записью (бит 0 — маска записи).
    pub vector_control: u32,
}

impl MsixRawEntry {
    pub const MASK_BIT: u32 = 1 << 0;

    pub const fn masked(self) -> bool {
        self.vector_control & Self::MASK_BIT != 0
    }
}

impl From<MsiMessage> for MsixRawEntry {
    fn from(msg: MsiMessage) -> Self {
        Self {
            message_address_low: msg.address as u32,
            message_address_high: (msg.address >> 32) as u32,
            message_data: msg.data,
            // Запись создаётся замаскированной: устройство не должно
            // увидеть частично записанное сообщение.
            vector_control: Self::MASK_BIT,
        }
    }
}

/// Доступ к памяти BAR устройства, в которой размещена таблица MSI-X.
pub trait MsixMemory {
    fn read32(&self, offset: usize) -> u32;
    fn write32(&self, offset: usize, value: u32);
}

/// Таблица MSI-X устройства поверх её BAR.
///
/// Управление на уровне функции (Enable/Function Mask в конфигурационном
/// пространстве PCI) — вне этой структуры: нужен доступ к конфигу.
pub struct MsixTable<'a> {
    mem: &'a mut dyn MsixMemory,
    /// Смещение таблицы внутри BAR (Table Offset + BIR из capability).
    base: usize,
    /// Число записей (Table Size + 1 из capability).
    size: usize,
}

impl<'a> MsixTable<'a> {
    /// Таблица из `size` записей, начиная со смещения `base` в BAR.
    pub fn new(mem: &'a mut dyn MsixMemory, base: usize, size: usize) -> Self {
        Self { mem, base, size }
    }

    pub fn len(&self) -> usize {
        self.size
    }

    /// Таблица Msix всегда непуста: Table Size + 1 >= 1 (спецификация
    /// PCI), но симметрия `len`/`is_empty` требуется контрактом таблиц.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    fn offset(&self, idx: usize) -> Result<usize, MsiError> {
        if idx >= self.size {
            return Err(MsiError::InvalidIndex);
        }
        let off = idx
            .checked_mul(size_of::<MsixRawEntry>())
            .and_then(|o| self.base.checked_add(o))
            .ok_or(MsiError::InvalidIndex)?;
        Ok(off)
    }

    /// Прочитать сырую запись.
    pub fn read_entry(&self, idx: usize) -> Result<MsixRawEntry, MsiError> {
        let o = self.offset(idx)?;
        Ok(MsixRawEntry {
            message_address_low: self.mem.read32(o),
            message_address_high: self.mem.read32(o + 4),
            message_data: self.mem.read32(o + 8),
            vector_control: self.mem.read32(o + 12),
        })
    }

    /// Записать сырую запись: адрес раньше данных, управление — последним.
    pub fn write_entry(&mut self, idx: usize, entry: MsixRawEntry) -> Result<(), MsiError> {
        let o = self.offset(idx)?;
        self.mem.write32(o, entry.message_address_low);
        self.mem.write32(o + 4, entry.message_address_high);
        self.mem.write32(o + 8, entry.message_data);
        self.mem.write32(o + 12, entry.vector_control);
        Ok(())
    }

    /// Записать сообщение в запись, оставив её замаскированной
    /// (см. `From<MsiMessage>`); маску снимает драйвер после настройки.
    pub fn write_message(&mut self, idx: usize, msg: MsiMessage) -> Result<(), MsiError> {
        self.write_entry(idx, MsixRawEntry::from(msg))
    }

    /// Маскирование отдельной записи, не трогая остальные поля.
    pub fn set_mask(&mut self, idx: usize, mask: bool) -> Result<(), MsiError> {
        let o = self.offset(idx)?;
        let mut vc = self.mem.read32(o + 12);
        if mask {
            vc |= MsixRawEntry::MASK_BIT;
        } else {
            vc &= !MsixRawEntry::MASK_BIT;
        }
        self.mem.write32(o + 12, vc);
        Ok(())
    }
}
