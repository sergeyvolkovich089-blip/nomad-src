// ---------- IOMMU ----------

use alloc::boxed::Box;

use bitflags::bitflags;

use crate::requesters::Requesters;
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
    /// Трансляция для устройства недоступна.
    NotSupported,
    AlreadyMapped,
    NotMapped,
    OutOfMemory,
    NotAligned,
    UnsupportedSize,
    InvalidLength,
    OutOfRegion,
    /// The IOMMU did not confirm an invalidation in time: the device may
    /// still use the old translation, or already use the new one. The
    /// memory stays taken until the device is detached.
    NotFlushed,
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
}

/// Корневой интерфейс IOMMU системы (VT-d, AMD-Vi, SMMU): создание
/// доменов и привязка устройств.
///
/// Групповая семантика (ACS, алиасы PCIe-to-PCI мостов) не выделяется:
/// считается, что привязка происходит по одному домену на группу.
pub trait IommuBackend: Send + Sync {
    /// Находится ли устройство за этим IOMMU.
    fn manages(&self, dev: DeviceId) -> bool;

    /// Создать домен трансляции для устройства `who`: таблицы и
    /// идентификатор домена принадлежат блоку IOMMU, за которым оно
    /// стоит. В нём есть только память, которую прошивка закрепила за
    /// устройством ([`Self::reserved`]), по её же адресам.
    fn new_domain(&self, who: Requesters) -> Result<Box<dyn IommuDomain + Send>, IommuError>;

    /// Take back a domain no device is attached to and whose cached
    /// translations are gone (`detach` + a flush of the whole domain):
    /// its table pages go to their allocator, its id to later domains.
    fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>);

    /// Привязать устройство к домену — под каждым номером, которым могут
    /// быть подписаны его запросы: программирование контекста и
    /// инвалидация кэшей IOMMU. `&mut` даёт реализации право привести
    /// домен в согласованное состояние после привязки.
    fn attach(&self, who: Requesters, domain: &mut dyn IommuDomain) -> Result<(), IommuError>;

    /// Отвязать устройство: его DMA отвергаются, пока устройство
    /// не привяжут снова.
    fn detach(&self, who: Requesters) -> Result<(), IommuError>;

    /// The requester ID under which the firmware's tables say the
    /// device's requests arrive, if it is another one.
    fn alias_of(&self, _dev: DeviceId) -> Option<u16> {
        None
    }

    /// Окно шинных адресов, из которого DMA-менеджер ядра выделяет
    /// IOVA для домена устройства: (база, размер байт).
    ///
    /// По умолчанию — 47 бит без страницы 0: нулевой шинный адрес не
    /// выдаётся («пустой» маркер для драйверов, как null-указатель),
    /// младшие адреса уходят первыми — 32-битные устройства получают
    /// досягаемые диапазоны, пока арена молода.
    fn iova_window(&self, _dev: DeviceId) -> (DmaAddress, usize) {
        (DmaAddress::new(0x1000), (1 << 47) - 0x1000)
    }

    /// Bus addresses no mapping for the device may be given, `(base,
    /// length)` each: those the IOMMU does not translate (on x86 a write
    /// to `0xFEEx_xxxx` is an interrupt message) and the memory the
    /// firmware reserved for the device. They may overlap.
    fn reserved(
        &self,
        _who: Requesters,
        _each: &mut dyn FnMut(u64, u64) -> Result<(), IommuError>,
    ) -> Result<(), IommuError> {
        Ok(())
    }
}
