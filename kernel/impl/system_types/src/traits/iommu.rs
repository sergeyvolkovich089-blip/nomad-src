// ---------- IOMMU ----------

use alloc::boxed::Box;

use bitflags::bitflags;

use crate::traits::vm::{PageSize, PhysicalAddress};

/// Идентификатор устройства для трансляции: Requester ID на PCI
/// (шина:устройство:функция, младшие 16 бит) или Stream ID на ARM SMMU.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct DeviceId(u32);

impl DeviceId {
    pub const fn new(v: u32) -> Self {
        Self(v)
    }
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

/// Шинный адрес устройства (IOVA): то, что устройство кладёт на шину
/// вместо физического адреса, когда за ним стоит IOMMU.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct DmaAddress(usize);

impl DmaAddress {
    pub const fn new(v: usize) -> Self {
        Self(v)
    }
    pub const fn as_usize(self) -> usize {
        self.0
    }
}

bitflags! {
    /// Права устройства на доступ к отображённой памяти.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DmaFlags: u8 {
        /// Устройство читает из памяти.
        const READ  = 1 << 0;
        /// Устройство пишет в память.
        const WRITE = 1 << 1;
        /// Регион когерентен (кольца дескрипторов): обслуживание кэша
        /// вокруг передач не требуется; на некогерентных архитектурах
        /// такое отображение должно идти некэшируемым.
        const COHERENT = 1 << 2;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IommuError {
    /// Устройство не находится за этим IOMMU.
    NotBehind,
    /// Устройство уже привязано к домену.
    AlreadyAttached,
    /// Устройство не привязано к домену.
    NotAttached,
    /// Трансляция для устройства недоступна (только bypass).
    NotSupported,
    AlreadyMapped,
    NotMapped,
    OutOfMemory,
    NotAligned,
    UnsupportedSize,
    InvalidLength,
    OutOfRegion,
}

/// Домен трансляции IOMMU — аналог `VirtualMemory` для DMA: собственное
/// пространство шинных адресов, общее для всех привязанных устройств.
///
/// Выделение IOVA-диапазонов — уровень DMA-менеджера ядра, домену
/// передаются готовые адреса (как `VirtualMemory::map` — готовый `virt`).
pub trait IommuDomain {
    /// Физический адрес корня таблиц трансляции (SLPTPTR у VT-d, TTBR у
    /// SMMU): бэкенд привязывает устройство к домену, не владея самим
    /// доменом.
    fn root(&self) -> PhysicalAddress;

    /// Отобразить `[iova, iova + len)` на `[phys, phys + len)`.
    ///
    /// Реализация обязана быть атомарной: при ошибке таблицы не изменяются.
    fn map(
        &mut self,
        iova: DmaAddress,
        phys: PhysicalAddress,
        len: usize,
        page: PageSize,
        flags: DmaFlags,
    ) -> Result<(), IommuError>;

    /// Разорвать отображение `[iova, iova + len)`; возвращает физический
    /// адрес начала диапазона.
    fn unmap(&mut self, iova: DmaAddress, len: usize) -> Result<PhysicalAddress, IommuError>;

    /// Трансляция шинного адреса (диагностика, проверка прав).
    fn translate(&self, iova: DmaAddress) -> Option<(PhysicalAddress, DmaFlags)>;

    /// Инвалидировать кэш трансляции (IOTLB) для диапазона.
    ///
    /// Вызывается после `unmap` — по аналогии с `VirtualMemory::flush`.
    fn flush(&mut self, iova: DmaAddress, len: usize);
}

/// Корневой интерфейс IOMMU системы (VT-d, AMD-Vi, SMMU): создание
/// доменов и привязка устройств.
///
/// Групповая семантика (ACS, алиасы PCIe-to-PCI мостов) не выделяется:
/// считается, что привязка происходит по одному домену на группу.
pub trait IommuBackend: Send + Sync {
    /// Находится ли устройство за этим IOMMU.
    fn manages(&self, dev: DeviceId) -> bool;

    /// Создать пустой домен трансляции.
    fn new_domain(&self) -> Result<Box<dyn IommuDomain + Send>, IommuError>;

    /// Привязать устройство к домену: программирование контекста и
    /// инвалидация кэшей IOMMU. `&mut` даёт реализации право привести
    /// домен в согласованное состояние после привязки.
    fn attach(&self, dev: DeviceId, domain: &mut dyn IommuDomain) -> Result<(), IommuError>;

    /// Отвязать устройство: его DMA отвергаются, пока устройство
    /// не привяжут снова.
    fn detach(&self, dev: DeviceId) -> Result<(), IommuError>;

    /// Режим пропуска трансляции (identity mapping) — для устройств
    /// с багами DMA и на этапе приведения ядра. `false` возвращает
    /// устройство в заблокированное состояние, как после `detach`.
    fn set_bypass(&self, dev: DeviceId, bypass: bool) -> Result<(), IommuError>;

    /// Окно шинных адресов, из которого DMA-менеджер ядра выделяет
    /// IOVA для доменов этого бэкенда: (база, размер байт).
    ///
    /// По умолчанию — 47 бит над страницей 0: нулевой шинный адрес не
    /// выдаётся («пустой» маркер для драйверов, как null-указатель),
    /// младшие адреса уходят первыми — 32-битные устройства получают
    /// досягаемые диапазоны, пока арена молода.
    fn iova_window(&self) -> (DmaAddress, usize) {
        (DmaAddress::new(0x1000), 1 << 47)
    }
}
