//! DMA-группа сисколлов: регистрация устройств и отображение кадров
//! в домены IOMMU.
//!
//! Слой не знает ни VT-d, ни AMD-Vi: физическую работу делает
//! [`DmaBridge`] — шов, который boot-цепочка заполняет реальным
//! бэкендом (в тестах — мок). Так же устроен `pages:
//! &dyn SystemPageAllocator`: диспетчер заимствует, а не владеет.
//!
//! # Сисколлы
//!
//! * `DEVICE_REGISTER(ecam_handle, kind, bdf)` — владельческий кап
//!   `DeviceKObj`. Регистрация гейтится капом видового ECAM-спана
//!   (п.12): READ на спане = право регистрировать устройства этого
//!   окна (страница конфигурации функции живёт в окне по чистой
//!   математике, владение окном — владение устройствами). Seed-путь
//!   (per-BDF `DeviceKObj` из BootResourceTable) гейт не проходит:
//!   капы чеканит ядро, не юзерспейс.
//! * `DMA_ATTACH(device_handle, kind)` — ленивый домен устройства:
//!   один домен на устройство (арена IOVA своя у каждого), при
//!   первом вызове — `bridge.new_domain()` + `attach`.
//! * `DMA_MAP(device_handle, kind, frame_handle, frame_kind,
//!   rights_bits) -> map_handle` — IOVA из арены устройства,
//!   отображение кадра в домен, кап `DmaMappingKObj`.
//! * `DMA_ADDRESS(map_handle, kind) -> iova` — READ-право мапы.
//! * `DMA_UNMAP(map_handle, kind)` — разрыв мапы: домен unmap,
//!   IOVA в арену, счётчики устройств.
//!
//! # Порядок локов
//!
//! Ячейка процесса (резолв капов, одним локом на сисколл) ->
//! [ОТПУСТИТЬ] -> арена устройства -> домен (через bridge). Локов
//! реестров ядро не держит во время MMIO-операций бэкенда.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ksync::Mutex;

use system_types::capability::{CapabilityData, Rights};
use system_types::device::{DeviceError, DeviceTable, DmaError, DmaRecord, DmaTable};
use system_types::iova::IovaArena;
use system_types::kobject::{DmaMappingKObj, DeviceKObj, IRQKObj};
use system_types::task::CapId;
use system_types::traits::arch::Arch;
use system_types::traits::iommu::{
    DeviceId, DmaAddress, DmaFlags, IommuDomain, IommuError,
};
use system_types::traits::irq::{IrqId, CpuId, MSI_IRQ_BASE, MSI_IRQ_COUNT};
use system_types::traits::msix::{MsiError, MsiMessage};
use system_types::traits::vm::PageSize;

use crate::abi::{self, CapKind};
use crate::dispatch::{HandlerOutcome, Syscall, SyscallCtx};
use crate::sleep::irq_from_object_id;
use crate::syserr::{SysError, code};

/// Гранулярность DMA-мап: страница 4К (как у MEM_MAP).
const PAGE_BYTES: usize = PageSize::Kb4.bytes();

/// Домен устройства: IOVA-арена + объект домена бэкенда.
///
/// Арена — по одной на устройство (инвариант `iova.rs`): кривой драйвер
/// не может отобрать диапазон у соседа. Домен бэкенда разделяемый не
/// бывает: attach привязывает его ровно к одному устройству.
pub struct DeviceDomain {
    pub arena: IovaArena,
    pub domain: Box<dyn IommuDomain + Send>,
}

/// Шов DMA-подсистемы к бэкенду IOMMU.
///
/// Заполняет boot-цепочка (реальный VT-d) или тест (мок). В отличие от
/// трейта `IommuBackend`, шов держит домены по устройства лениво:
/// `attach` снаружи не звать — это делает `dma_attach`.
pub trait DmaBridge {
    /// Есть ли за этим IOMMU трансляция для устройства.
    fn manages(&self, dev: DeviceId) -> bool;
    /// Создать домен и привязать устройство. Один вызов = одна
    /// атомарная операция бэкенда (контекст + инвалидации).
    fn attach_new_domain(&self, dev: DeviceId) -> Result<Box<dyn IommuDomain + Send>, IommuError>;
    /// Firmware DMA regions identity-mapped for this device. The caller
    /// removes them from the allocator before attaching the domain.
    fn reserved_ranges(&self, _dev: DeviceId) -> Vec<(u64, u64)> {
        Vec::new()
    }
    /// Отобразить кадр в домен устройства.
    fn map(
        &self,
        domain: &mut dyn IommuDomain,
        iova: DmaAddress,
        phys: system_types::traits::vm::PhysicalAddress,
        len: usize,
        flags: DmaFlags,
    ) -> Result<(), IommuError>;
    /// Разорвать отображение.
    fn unmap(
        &self,
        domain: &mut dyn IommuDomain,
        iova: DmaAddress,
        len: usize,
    ) -> Result<system_types::traits::vm::PhysicalAddress, IommuError>;
    /// Окно IOVA для арены.
    fn iova_window(&self) -> (DmaAddress, usize);

    // ---------- Шаг 25: MSI-X (линии домена MSI + IRTE бэкенда) ----------

    /// Выделить сообщение для линии MSI устройства: IRTE с SVT =
    /// ValidateSid по Requester ID (`dev`), сообщение — драйверу для
    /// записи в таблицу MSI-X. `cpu` — логический номер ядра-цели
    /// (мост переводит в APIC ID; None — цель по умолчанию).
    fn alloc_msi(
        &self,
        dev: DeviceId,
        irq: IrqId,
        cpu: Option<CpuId>,
    ) -> Result<MsiMessage, MsiError> {
        let _ = (dev, irq, cpu);
        Err(MsiError::Unsupported)
    }

    /// Погасить сообщение линии (not-present IRTE + инвалидация,
    /// хендл в пул). Невыданная линия — `NotAllocated`.
    fn free_msi(&self, irq: IrqId) -> Result<(), MsiError> {
        let _ = irq;
        Err(MsiError::NotAllocated)
    }

    /// Перенаправить линию на другой CPU (перезапись IRTE; сообщение
    /// и таблица устройства не меняются). По умолчанию — как у
    /// невыделенной линии (бэкенд без ремаппинга).
    fn route_msi(&self, irq: IrqId, cpu: CpuId) -> Result<(), MsiError> {
        let _ = (irq, cpu);
        Err(MsiError::NotAllocated)
    }
}

/// Реестр MSI-линий (шаг 25): аллокация `IrqId` домена MSI (границы —
/// `system_types::traits::irq`; на x86 биекция с пулом векторов IDT).
///
/// Политика — как у хендлов IRTE и индексов каналов: монотонный
/// счётчик, снятие — в LIFO-пул (горячий реюз), исчерпание — честный
/// `None`. Линии глобальны и переживают процессы (как GSI): кап
/// `IRQKObj` держит `object_id` с индексом линии.
pub struct MsiLines {
    /// Число выданных из домена (счётчик монотонен).
    allocated: core::sync::atomic::AtomicUsize,
    /// Снятые линии (LIFO-реюз).
    free: Mutex<Vec<u32>>,
}

impl MsiLines {
    /// Реестр на домен MSI (число линий — `MSI_IRQ_COUNT`).
    pub fn new() -> Self {
        Self {
            allocated: core::sync::atomic::AtomicUsize::new(0),
            free: Mutex::new(Vec::new()),
        }
    }

    /// Выделить линию домена MSI; `None` — домен исчерпан.
    pub fn alloc(&self) -> Option<IrqId> {
        if let Some(line) = self.free.lock().pop() {
            return Some(IrqId::new(line));
        }
        loop {
            let n = self
                .allocated
                .load(core::sync::atomic::Ordering::Relaxed);
            if n >= MSI_IRQ_COUNT as usize {
                return None;
            }
            if self
                .allocated
                .compare_exchange_weak(
                    n,
                    n + 1,
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
            {
                return Some(IrqId::new(MSI_IRQ_BASE + n as u32));
            }
        }
    }

    /// Вернуть линию в пул (после гашения IRTE).
    pub fn free(&self, irq: IrqId) {
        debug_assert!(irq.is_msi(), "в пул домена MSI — только MSI-линия");
        self.free.lock().push(irq.as_u32());
    }
}

/// Окно ECAM (видовая запись `BADGE_ECAM`): конфиг-страница функции
/// BDF живёт в окне по чистой математике
/// `base + (bus - bus_lo) << 20 | dev << 15 | fn << 12`
/// (1 МиБ на шину, 4К на функцию) — гейт [`DmaState::ecam`] в
/// `DEVICE_REGISTER` (п.12).
#[derive(Clone, Copy, Debug)]
pub struct EcamWindow {
    /// Физбаза окна (MCFG base сегмента).
    pub base: u64,
    /// Страниц 4К в окне (`шины << 8`).
    pub pages: usize,
    /// Диапазон шин сегмента `[bus_lo, bus_hi]` (MCFG start/end bus).
    pub bus_lo: u8,
    pub bus_hi: u8,
}

impl EcamWindow {
    /// BDF в сегменте окна: шина в диапазоне (dev/fn всегда укладываются
    /// в 16-битном Requester ID: 5 бит устройства, 3 функции).
    pub fn contains(&self, bdf: u32) -> bool {
        let bus = (bdf >> 8) as u8;
        (self.bus_lo..=self.bus_hi).contains(&bus)
    }

    /// Диапазон капа == спан окна: identity, не покрытие — спан окна
    /// один (дробления FrameRange нет), кап окна и есть он сам.
    pub fn is_span(&self, phys: u64, pages: usize) -> bool {
        phys == self.base && pages == self.pages
    }
}

/// Состояние DMA-подсистемы ядра: таблицы + домены по устройствам.
pub struct DmaState {
    pub devices: DeviceTable,
    pub mappings: DmaTable,
    /// Домены по object id устройства (лениво при первом attach).
    pub domains: ksync::Mutex<alloc::vec::Vec<(usize, DeviceDomain)>>,
    /// Шов к бэкенду IOMMU.
    pub bridge: Box<dyn DmaBridge + Send + Sync>,
    /// Окно ECAM: гейт динамической регистрации `DEVICE_REGISTER`.
    /// None — видовой записи `BADGE_ECAM` не было: динамическая
    /// регистрация закрыта (`DEVICE_NO_ECAM`), seed-путь работает.
    pub ecam: Option<EcamWindow>,
    /// Реестр MSI-линий (шаг 25): IrqId домена MSI для `MSI_ALLOC`.
    pub msi: MsiLines,
}

impl DmaState {
    /// Конфликта реестров нет: `alloc::vec::Vec` — ядерная куча.
    pub fn new(bridge: Box<dyn DmaBridge + Send + Sync>, ecam: Option<EcamWindow>) -> Self {
        Self {
            devices: DeviceTable::new(256),
            mappings: DmaTable::new(4096),
            domains: ksync::Mutex::new(alloc::vec::Vec::new()),
            bridge,
            ecam,
            msi: MsiLines::new(),
        }
    }
}

/// Код ABI ошибок DMA/устройств (полоса 900..=999 — новая).
pub mod dma_code {
    /// Реестр устройств исчерпан.
    pub const DEVICE_EXHAUSTED: u32 = 900;
    /// Устройства с таким id нет.
    pub const DEVICE_NOT_FOUND: u32 = 901;
    /// Устройство уже зарегистрировано.
    pub const DEVICE_DUPLICATE: u32 = 902;
    /// Requester ID вне диапазона (BDF — 16 бит; или шина вне сегмента
    /// ECAM-окна).
    pub const DEVICE_BAD_ID: u32 = 903;
    /// Окна ECAM нет (видовая запись BADGE_ECAM не найдена) — динамическая
    /// регистрация закрыта.
    pub const DEVICE_NO_ECAM: u32 = 904;
    /// Кап — не видовой ECAM-спан.
    pub const DEVICE_NOT_ECAM: u32 = 905;
    /// За устройством нет IOMMU.
    pub const DMA_NO_IOMMU: u32 = 910;
    /// Устройство уже привязано к домену.
    pub const DMA_ALREADY_ATTACHED: u32 = 911;
    /// Устройство не привязано (map без attach).
    pub const DMA_NOT_ATTACHED: u32 = 912;
    /// Пара (устройство, кадр) уже замаплена.
    pub const DMA_ALREADY_MAPPED: u32 = 913;
    /// Реестр мап исчерпан.
    pub const DMA_EXHAUSTED: u32 = 914;
    /// Мапы нет (или уже нет).
    pub const DMA_NOT_MAPPED: u32 = 915;
    /// Отказ IOMMU (общий: трансляция/память/границы).
    pub const DMA_IOMMU: u32 = 916;
    /// Линия MSI не выделена (free/route по невыделенной; шаг 25).
    pub const MSI_NOT_ALLOCATED: u32 = 917;
    /// Домен MSI-линий исчерпан (пул векторов; шаг 25).
    pub const MSI_EXHAUSTED: u32 = 918;
    /// Целевой CPU недопустим (шаг 25).
    pub const MSI_INVALID_CPU: u32 = 919;
}

/// Код ABI ошибки MSI (шаг 25).
pub(crate) fn msi_code(e: MsiError) -> u32 {
    match e {
        MsiError::NotAllocated => dma_code::MSI_NOT_ALLOCATED,
        MsiError::Exhausted => dma_code::MSI_EXHAUSTED,
        MsiError::InvalidCpu => dma_code::MSI_INVALID_CPU,
        // InvalidIndex — ошибка таблицы устройства (сторона драйвера),
        // сюда не доходит; Unsupported — бэкенд без ремаппинга.
        MsiError::InvalidIndex | MsiError::Unsupported => dma_code::MSI_NOT_ALLOCATED,
    }
}

fn device_code(e: DeviceError) -> u32 {
    match e {
        DeviceError::Exhausted => dma_code::DEVICE_EXHAUSTED,
        DeviceError::NoSuchDevice(_) => dma_code::DEVICE_NOT_FOUND,
        DeviceError::AlreadyRegistered => dma_code::DEVICE_DUPLICATE,
        DeviceError::BadDeviceId => dma_code::DEVICE_BAD_ID,
    }
}

fn dma_code_of(e: DmaError) -> u32 {
    match e {
        DmaError::Exhausted => dma_code::DMA_EXHAUSTED,
        DmaError::NoSuchMapping(_) => dma_code::DMA_NOT_MAPPED,
        DmaError::AlreadyAttached => dma_code::DMA_ALREADY_ATTACHED,
        DmaError::NotAttached => dma_code::DMA_NOT_ATTACHED,
        DmaError::NoIommu => dma_code::DMA_NO_IOMMU,
        DmaError::AlreadyMapped => dma_code::DMA_ALREADY_MAPPED,
    }
}

fn iommu_code(e: IommuError) -> u32 {
    match e {
        IommuError::OutOfMemory => dma_code::DMA_IOMMU,
        IommuError::AlreadyMapped => dma_code::DMA_ALREADY_MAPPED,
        IommuError::NotMapped => dma_code::DMA_NOT_MAPPED,
        IommuError::NotAttached => dma_code::DMA_NOT_ATTACHED,
        IommuError::AlreadyAttached => dma_code::DMA_ALREADY_ATTACHED,
        IommuError::NotBehind | IommuError::NotSupported => dma_code::DMA_NO_IOMMU,
        IommuError::NotAligned => code::MAP_NOT_ALIGNED,
        IommuError::UnsupportedSize => code::MAP_UNSUPPORTED_SIZE,
        IommuError::InvalidLength => code::MAP_INVALID_LENGTH,
        IommuError::OutOfRegion => code::MAP_OUT_OF_REGION,
    }
}

/// Ошибки DMA-группы.
#[derive(Debug)]
pub enum DmaSysError {
    Device(DeviceError),
    Dma(DmaError),
    Iommu(IommuError),
}

impl From<DmaSysError> for SysError {
    fn from(e: DmaSysError) -> Self {
        // Кодируется в dispatch-обёртке (см. syserr-интеграцию ниже).
        match e {
            DmaSysError::Device(e) => SysError::Dma(device_code(e)),
            DmaSysError::Dma(e) => SysError::Dma(dma_code_of(e)),
            DmaSysError::Iommu(e) => SysError::Dma(iommu_code(e)),
        }
    }
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// `DEVICE_REGISTER(ecam_handle, kind, bdf) -> device_handle` (п.12).
    ///
    /// BDF — 16-битный Requester ID (bus:dev:fun). Регистрация гейтится
    /// капом видового ECAM-спана с READ: владение окном = право
    /// регистрировать устройства в нём (конфиг-страница каждой функции
    /// живёт в окне: `base + (bus - bus_lo)<<20 | dev<<15 | fn<<12`).
    /// Проверки: (1) кап — `FrameRangeKObj` с READ, (2) его диапазон —
    /// видовой ECAM-спан (identity, не любой кадр), (3) шина BDF в
    /// диапазоне шин сегмента. Маппинг «процесс → устройство» держит
    /// вызывающий: коллизию DeviceKObj у двух процессов даёт seed/boot.
    pub fn device_register(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        if args[2] > 0xFFFF {
            return Err(SysError::Dma(dma_code::DEVICE_BAD_ID));
        }
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let ecam = dma
            .ecam
            .as_ref()
            .ok_or(SysError::Dma(dma_code::DEVICE_NO_ECAM))?;
        // Кап видового ECAM-спана (READ): резолв одним локом ячейки.
        let (_, phys, pages, _, _) = self.frame_range(ctx, args[0], kind, Rights::READ)?;
        if !ecam.is_span(phys.as_usize() as u64, pages) {
            return Err(SysError::Dma(dma_code::DEVICE_NOT_ECAM));
        }
        if !ecam.contains(args[2] as u32) {
            return Err(SysError::Dma(dma_code::DEVICE_BAD_ID));
        }
        let object_id = dma
            .devices
            .register(DeviceId::new(args[2] as u32))
            .map_err(|e| SysError::Dma(device_code(e)))?;
        let inserted = self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<DeviceKObj>(CapabilityData::new(object_id))
        });
        match inserted {
            Ok(Ok(id)) => Ok(id.handle()),
            Ok(Err(e)) => {
                // Откат: кап не встал — устройство снимается.
                let _ = dma.devices.remove(object_id);
                Err(e.into())
            }
            Err(e) => {
                let _ = dma.devices.remove(object_id);
                Err(e.into())
            }
        }
    }

    /// Резолв капа устройства + запись реестра (одним локом ячейки).
    fn resolve_device(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
        need: Rights,
    ) -> Result<(usize, system_types::device::DeviceRecord), SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        let obj = self
            .procs
            .with_process(ctx.proc, |p| {
                crate::cap::resolve_in_process::<A, DeviceKObj>(p, handle, kind, need)
            })
            .map_err(|e| e)??;
        let rec = dma
            .devices
            .get(obj)
            .ok_or(SysError::Dma(dma_code::DEVICE_NOT_FOUND))?;
        Ok((obj, rec))
    }

    /// `DMA_ATTACH(device_handle, kind)`.
    ///
    /// Ленивый домен: арена IOVA + домен бэкенда, привязка устройства.
    /// Повторный attach — ошибка (ревокация домена — с kill-каскадом).
    pub fn dma_attach(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        crate::trace_point("attach: резолв капа");
        let (obj, rec) = self.resolve_device(ctx, args[0], kind, Rights::MAP)?;
        crate::trace_point("attach: manages");
        if !dma.bridge.manages(rec.device_id) {
            return Err(SysError::Dma(dma_code::DMA_NO_IOMMU));
        }
        let mut domains = dma.domains.lock();
        if domains.iter().any(|(o, _)| *o == obj) {
            return Err(SysError::Dma(dma_code::DMA_ALREADY_ATTACHED));
        }
        crate::trace_point("attach: арена");
        let (base, len) = dma.bridge.iova_window();
        let mut arena = IovaArena::new(base.as_usize() as u64, len as u64);
        for (reserved_base, reserved_len) in dma.bridge.reserved_ranges(rec.device_id) {
            arena.reserve(reserved_base, reserved_len)
                .map_err(|e| SysError::Dma(iommu_code(e)))?;
        }
        crate::trace_point("attach: new_domain");
        let domain = dma
            .bridge
            .attach_new_domain(rec.device_id)
            .map_err(|e| SysError::Dma(iommu_code(e)))?;
        domains.push((obj, DeviceDomain {
            arena,
            domain,
        }));
        Ok(0)
    }

    /// `DMA_MAP(device_handle, device_kind, frame_handle, frame_kind,
    /// rights_bits) -> map_handle`.
    pub fn dma_map(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        let dev_kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let frame_kind = CapKind::from_arg(args[3]).ok_or(SysError::BadArgument)?;
        // Права мапы: READ/WRITE устройства на кадр. MAP на капе
        // устройства проверен выше (resolve_device),rights — явные.
        if args[4] == 0 || args[4] > 0b111 {
            return Err(SysError::BadArgument);
        }
        let flags = DmaFlags::from_bits(args[4] as u8).ok_or(SysError::BadArgument)?;

        // Кадр: резолв капа под локом ячейки, физадрес/длина — из реестра.
        let (frame_obj, phys, pages, _, _) = self.frame_range(ctx, args[2], frame_kind, Rights::MAP)?;

        let (dev_obj, _rec) = self.resolve_device(ctx, args[0], dev_kind, Rights::MAP)?;
        let len = pages
            .checked_mul(PAGE_BYTES)
            .ok_or(SysError::Map(system_types::traits::vm::MapError::InvalidLength))?;

        // Пара (device, frame) уникальна: живая мапа на тот же кадр
        // тому же устройству — отказ (double-map).
        if dma.mappings.has_pair(dev_obj, frame_obj) {
            return Err(SysError::Dma(dma_code::DMA_ALREADY_MAPPED));
        }

        let mut domains = dma.domains.lock();
        let (_, dd) = domains
            .iter_mut()
            .find(|(o, _)| *o == dev_obj)
            .ok_or(SysError::Dma(dma_code::DMA_NOT_ATTACHED))?;
        // IOVA: выровнена под длину (арена first-fit снизу).
        let iova = dd
            .arena
            .alloc(len as u64, len as u64)
            .map_err(|e| SysError::Dma(iommu_code(e)))?;
        // Отображение в домен: права READ/WRITE (COHERENT добавляем
        // сами: x86 DMA когерентно всегда).
        let full = flags | DmaFlags::COHERENT;
        if let Err(e) = dma.bridge.map(dd.domain.as_mut(), iova, phys, len, full) {
            // Откат арены: диапазон возвращается.
            let _ = dd.arena.free(iova);
            return Err(SysError::Dma(iommu_code(e)));
        }
        // Запись реестра + кап.
        let object_id = dma
            .mappings
            .insert(DmaRecord {
                device_obj: dev_obj,
                frame_obj,
                iova: iova.as_usize(),
                len,
            })
            .map_err(|e| {
                // Откат: домен unmap + арена free.
                let _ = dma.bridge.unmap(dd.domain.as_mut(), iova, len);
                let _ = dd.arena.free(iova);
                SysError::Dma(dma_code_of(e))
            })?;
        dma.devices.bump_mappings(dev_obj, 1);
        let inserted = self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<DmaMappingKObj>(CapabilityData::new(object_id))
        });
        match inserted {
            Ok(Ok(id)) => Ok(id.handle()),
            Ok(Err(e)) => {
                self.dma_unmap_record(dma, object_id);
                Err(e.into())
            }
            Err(e) => {
                self.dma_unmap_record(dma, object_id);
                Err(e.into())
            }
        }
    }

    /// Внутренний разрыв мапы по object id (общий путь unmap/отвката).
    fn dma_unmap_record(&self, dma: &DmaState, object_id: usize) -> Option<DmaRecord> {
        let rec = dma.mappings.remove(object_id)?;
        let mut domains = dma.domains.lock();
        if let Some((_, dd)) = domains.iter_mut().find(|(o, _)| *o == rec.device_obj) {
            let _ = dma.bridge.unmap(
                dd.domain.as_mut(),
                DmaAddress::new(rec.iova),
                rec.len,
            );
            let _ = dd.arena.free(DmaAddress::new(rec.iova));
        }
        dma.devices.bump_mappings(rec.device_obj, -1);
        Some(rec)
    }

    /// `DMA_ADDRESS(map_handle, kind) -> iova`.
    pub fn dma_address(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let obj = self
            .procs
            .with_process(ctx.proc, |p| {
                crate::cap::resolve_in_process::<A, DmaMappingKObj>(p, args[0], kind, Rights::READ)
            })
            .map_err(|e| e)??;
        let rec = dma
            .mappings
            .get(obj)
            .ok_or(SysError::Dma(dma_code::DMA_NOT_MAPPED))?;
        Ok(rec.iova)
    }

    /// `DMA_UNMAP(map_handle, kind)`.
    pub fn dma_unmap(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        // Проверка прав капа (WRITE = разрыв мапы) под локом ячейки.
        self.procs
            .with_process(ctx.proc, |p| {
                crate::cap::resolve_with_rights::<A, DmaMappingKObj>(
                    p, args[0], kind, Rights::WRITE,
                )
            })
            .map_err(|e| e)??;
        let id = CapId::<DmaMappingKObj>::new(system_types::task::cap_handle_index(args[0]));
        let removed = self
            .procs
            .with_process(ctx.proc, |p| {
                p.remove_owned_capability::<DmaMappingKObj>(id)
            })
            .map_err(|e| e)??;
        if self.dma_unmap_record(dma, removed.object_id()).is_none() {
            // Мапы уже нет (double-unmap): кап снят, это успех.
            return Ok(0);
        }
        Ok(0)
    }

    // ---------- Шаг 25: MSI-X (векторы = линии домена MSI) ----------

    /// `MSI_ALLOC(device_handle, device_kind, cpu) -> (rax = msi_address,
    /// rdx = msi_data)` — право `WRITE` на капе устройства.
    ///
    /// Конвейер: линия домена MSI (`IrqId`, биекция с вектором IDT) →
    /// IRTE бэкенда с SVT = ValidateSid по BDF устройства → сообщение
    /// драйверу (запись в таблицу MSI-X устройства — сам, по BAR) →
    /// владельческий кап `IRQKObj` линии в таблицу вызывающего
    /// (привязка — обычный `IRQ_BIND`, EOI — `IRQ_ACK`). Отказ на любом
    /// шаге откатывает предыдущие (линия — в пул, IRTE — погашен).
    ///
    /// `cpu` — логический номер ядра-цели (мост бэкенда переводит в
    /// APIC ID); `MSI_CPU_DEFAULT` — на усмотрение ядра.
    pub fn msi_alloc(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<HandlerOutcome, SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (_obj, rec) = self.resolve_device(ctx, args[0], kind, Rights::WRITE)?;
        let cpu = if args[2] == abi::MSI_CPU_DEFAULT {
            None
        } else {
            Some(CpuId::new(args[2] as u32))
        };
        let Some(line) = dma.msi.alloc() else {
            return Err(SysError::Dma(dma_code::MSI_EXHAUSTED));
        };
        // IRTE: сбой — линия назад в пул ДО каких-либо последствий
        // (капа у драйвера ещё нет).
        let msg = match dma.bridge.alloc_msi(rec.device_id, line, cpu) {
            Ok(m) => m,
            Err(e) => {
                dma.msi.free(line);
                return Err(SysError::Dma(msi_code(e)));
            }
        };
        // Кап линии в таблицу вызывающего: сбой вставки — гасим IRTE и
        // возвращаем линию (сообщения у драйвера ещё нет).
        let object_id = task_manager::notification::NotificationTable::<A>::irq_object_id(line);
        let inserted = self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<IRQKObj>(CapabilityData::new(object_id))
        });
        match inserted {
            Ok(Ok(_id)) => Ok(HandlerOutcome::ValueWithAux(
                msg.address as usize,
                msg.data as u64,
            )),
            Ok(Err(e)) => {
                let _ = dma.bridge.free_msi(line);
                dma.msi.free(line);
                Err(e.into())
            }
            Err(e) => {
                let _ = dma.bridge.free_msi(line);
                dma.msi.free(line);
                Err(e.into())
            }
        }
    }

    /// `MSI_FREE(irq_handle, irq_kind)` — право `WRITE` на капе линии.
    ///
    /// Гасит IRTE (not-present + IEC-инвалидация бэкенда), снимает
    /// привязку линии (привязка живёт у очереди нотификаций) и
    /// возвращает линию в пул домена. Кап остаётся у вызывающего —
    /// линии глобальны (как GSI): следующая MSI_ALLOC может выдать её
    /// снова. Демонтаж таблицы устройства — за драйвером.
    pub fn msi_free(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let irq_object = self.resolve_cap_object::<IRQKObj>(ctx, args[0], kind, Rights::WRITE)?;
        let irq = irq_from_object_id(irq_object).ok_or(SysError::BadCapHandle(args[0]))?;
        if !irq.is_msi() {
            // GSI-линия — не MSI-вектор: free по ней бессмысленен
            // (линия принадлежит контроллеру, а не драйверу).
            return Err(SysError::BadArgument);
        }
        // IRTE гасим первым: сбой (NotAllocated) — линия жива, ничего
        // не трогаем. Успех — привязку снять и линию вернуть.
        dma.bridge.free_msi(irq).map_err(|e| SysError::Dma(msi_code(e)))?;
        self.nt.unbind_irq(irq);
        dma.msi.free(irq);
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use system_types::kobject::FrameRangeKObj;
    use crate::abi;
    use crate::mock::{frame, TestEnv};
    use alloc::vec::Vec;
    use crate::syserr::decode_error;
    use alloc::sync::Arc;
    use ksync::Mutex;
    use system_types::capability::{CapabilityData, KernelObjectIndex};
    use system_types::frames::MAX_ORDER;
    use system_types::kobject::{DmaMappingKObj, DeviceKObj, MemoryPoolKObj};
    use system_types::task::{cap_handle_type, Process};
    use system_types::traits::iommu::DmaFlags;
    use system_types::traits::vm::{PageSize, PhysicalAddress};

    // ---------- Мок-домен и мок-бэкенд ----------

    /// Наблюдаемый мок-домен: записи map/unmap/translate.
    #[derive(Default)]
    struct MockDomainState {
        entries: Vec<(u64, u64, u64, DmaFlags)>, // (iova, len, phys, flags)
        unmaps: Vec<(u64, u64)>,
    }

    struct MockDomain {
        state: Arc<Mutex<MockDomainState>>,
    }

    impl IommuDomain for MockDomain {
        fn root(&self) -> PhysicalAddress {
            PhysicalAddress::new(0xDEAD_B000)
        }
        fn map(
            &mut self,
            iova: DmaAddress,
            phys: PhysicalAddress,
            len: usize,
            _page: PageSize,
            flags: DmaFlags,
        ) -> Result<(), IommuError> {
            let mut st = self.state.lock();
            if st.entries.iter().any(|(i, ..)| *i == iova.as_usize() as u64) {
                return Err(IommuError::AlreadyMapped);
            }
            st.entries.push((iova.as_usize() as u64, len as u64, phys.as_usize() as u64, flags));
            Ok(())
        }
        fn unmap(&mut self, iova: DmaAddress, len: usize) -> Result<PhysicalAddress, IommuError> {
            let mut st = self.state.lock();
            let idx = st
                .entries
                .iter()
                .position(|(i, ..)| *i == iova.as_usize() as u64)
                .ok_or(IommuError::NotMapped)?;
            let (_, _, phys, _) = st.entries.remove(idx);
            st.unmaps.push((iova.as_usize() as u64, len as u64));
            Ok(PhysicalAddress::new(phys as usize))
        }
        fn translate(&self, iova: DmaAddress) -> Option<(PhysicalAddress, DmaFlags)> {
            self.state
                .lock()
                .entries
                .iter()
                .find(|(i, ..)| *i == iova.as_usize() as u64)
                .map(|(_, _, p, f)| (PhysicalAddress::new(*p as usize), *f))
        }
        fn flush(&mut self, _iova: DmaAddress, _len: usize) {}
    }

    /// Мок-бэкенд: домены-счётчики + окно IOVA.
    struct MockBridge {
        domains_created: AtomicUsizeLike,
        maps: Arc<Mutex<Vec<(u64, u64, u64)>>>,
    }

    type AtomicUsizeLike = core::sync::atomic::AtomicUsize;

    impl MockBridge {
        fn new() -> (Self, Arc<Mutex<Vec<(u64, u64, u64)>>>) {
            let maps = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    domains_created: AtomicUsizeLike::new(0),
                    maps: maps.clone(),
                },
                maps,
            )
        }
    }

    impl DmaBridge for MockBridge {
        fn manages(&self, _dev: DeviceId) -> bool {
            true
        }
        fn attach_new_domain(&self, _dev: DeviceId) -> Result<Box<dyn IommuDomain + Send>, IommuError> {
            self.domains_created.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            Ok(Box::new(MockDomain {
                state: Arc::new(Mutex::new(MockDomainState::default())),
            }))
        }
        fn map(
            &self,
            domain: &mut dyn IommuDomain,
            iova: DmaAddress,
            phys: PhysicalAddress,
            len: usize,
            flags: DmaFlags,
        ) -> Result<(), IommuError> {
            self.maps.lock().push((iova.as_usize() as u64, phys.as_usize() as u64, len as u64));
            domain.map(iova, phys, len, PageSize::Kb4, flags)
        }
        fn unmap(
            &self,
            domain: &mut dyn IommuDomain,
            iova: DmaAddress,
            len: usize,
        ) -> Result<PhysicalAddress, IommuError> {
            domain.unmap(iova, len)
        }
        fn iova_window(&self) -> (DmaAddress, usize) {
            (DmaAddress::new(0x10_0000), 1 << 32) // окно 4Г от 1М
        }
    }

    /// Окружение с DMA-подсистемой на мок-бэкенде.
    struct DmaCtx {
        env: TestEnv,
        pid: system_types::task::ProcessId,
        task: system_types::task::TaskId,
        dma: DmaState,
        maps: Arc<Mutex<Vec<(u64, u64, u64)>>>,
        /// Хендл owned-капа видового ECAM-спана (гейт п.12); 0 — окна
        /// нет (dma_setup_window(None)).
        ecam_cap: usize,
    }

    /// Тестовое окно ECAM: одна шина (1 МиБ = 256 страниц), база как
    /// у q35 (0xE000_0000).
    fn ecam_1bus() -> EcamWindow {
        EcamWindow {
            base: 0xE000_0000,
            pages: 256,
            bus_lo: 0,
            bus_hi: 0,
        }
    }

    fn dma_setup() -> DmaCtx {
        dma_setup_window(Some(ecam_1bus()))
    }

    /// Окружение с заданным окном ECAM: кап видового спана сидится как
    /// boot делает (FrameTable::seed_mmio immortal + owned
    /// FrameRangeKObj) — хендл для гейта DEVICE_REGISTER.
    fn dma_setup_window(ecam: Option<EcamWindow>) -> DmaCtx {
        let env = TestEnv::new(8, 8, 4, 4);
        let pid = env.procs.create(Process::new()).unwrap();
        let task = env.spawn_running(pid, 10);
        let ecam_cap = ecam
            .as_ref()
            .map(|w| {
                let oid = env
                    .frames
                    .seed_mmio(
                        PhysicalAddress::new(w.base as usize),
                        w.pages,
                        system_types::frames::CacheAttr::from_desc(
                            system_types::boot::RES_R
                                | system_types::boot::RES_W
                                | system_types::boot::RES_CACHE_UC,
                        ),
                    )
                    .unwrap();
                env.procs
                    .with_process(pid, |p| {
                        p.insert_owned::<FrameRangeKObj>(CapabilityData::new(oid))
                            .unwrap()
                            .handle()
                    })
                    .unwrap()
            })
            .unwrap_or(0);
        let (bridge, maps) = MockBridge::new();
        let dma = DmaState::new(Box::new(bridge), ecam);
        DmaCtx {
            env,
            pid,
            task,
            dma,
            maps,
            ecam_cap,
        }
    }

    impl DmaCtx {
        fn call(&self, number: usize, args: [usize; 6]) -> usize {
            let sc = self
                .env
                .syscall()
                .with_dma(&self.dma);
            let ctx = self.env.ctx(self.task, self.pid);
            let mut f = frame(number, args);
            assert_eq!(
                sc.dispatch(&ctx, &mut f, &mut self.env.queue.lock()),
                crate::dispatch::SyscallFlow::Returned
            );
            f.result
        }
        fn ok(&self, number: usize, args: [usize; 6]) -> usize {
            let v = self.call(number, args);
            assert_eq!(
                decode_error(v),
                None,
                "ожидался успех, получен код {v:?}"
            );
            v
        }
        fn err(&self, number: usize, args: [usize; 6]) -> u32 {
            let v = self.call(number, args);
            decode_error(v).unwrap_or_else(|| panic!("ожидалась ошибка, получен успех {v}"))
        }
        fn seed_frame(&self) -> usize {
            // Пул + MEM_ALLOC + вернуть хендл кадра.
            let pool_obj = self.env.seed_pool(1024, MAX_ORDER);
            let pool = self
                .env
                .procs
                .with_process(self.pid, |p| {
                    p.insert_owned::<MemoryPoolKObj>(CapabilityData::new(pool_obj))
                        .unwrap()
                        .handle()
                })
                .unwrap();
            self.ok(
                abi::SYS_MEM_ALLOC,
                [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0],
            )
        }
    }

    const RW: usize = 0b11; // DmaFlags READ|WRITE

    #[test]
    fn device_register_mints_owned_cap() {
        let c = dma_setup();
        let h = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x001A, 0, 0, 0],
        );
        assert_eq!(cap_handle_type(h), DeviceKObj::OBJID);
        // Повторная регистрация того же BDF — отказ.
        assert_eq!(
            c.err(
                abi::SYS_DEVICE_REGISTER,
                [c.ecam_cap, abi::CAP_KIND_OWNED, 0x001A, 0, 0, 0],
            ),
            crate::syserr::code::DEVICE_DUPLICATE
        );
    }

    #[test]
    fn device_register_rejects_wide_bdf() {
        let c = dma_setup();
        assert_eq!(
            c.err(
                abi::SYS_DEVICE_REGISTER,
                [c.ecam_cap, abi::CAP_KIND_OWNED, 0x1_0000, 0, 0, 0],
            ),
            crate::syserr::code::DEVICE_BAD_ID
        );
    }

    /// Гейт п.12, identity: посторонний FrameRangeKObj (кадр из пула,
    /// не видовой ECAM-спан) не проходит — даже будучи валидным капом.
    #[test]
    fn device_register_requires_ecam_span() {
        let c = dma_setup();
        let fr = c.seed_frame();
        assert_eq!(
            c.err(
                abi::SYS_DEVICE_REGISTER,
                [fr, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
            ),
            crate::syserr::code::DEVICE_NOT_ECAM
        );
    }

    /// Гейт п.12, READ: WRITE-only ссылка на видовой спан не проходит
    /// (гейт требует READ — чтение конфиг-пространства устройств окна).
    #[test]
    fn device_register_needs_read_on_span() {
        let c = dma_setup();
        let src = CapId::<FrameRangeKObj>::new(system_types::task::cap_handle_index(
            c.ecam_cap,
        ));
        let write_ref = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_reference::<FrameRangeKObj>(src, Rights::WRITE, None)
            })
            .unwrap()
            .unwrap()
            .handle();
        assert_eq!(
            c.err(
                abi::SYS_DEVICE_REGISTER,
                [write_ref, abi::CAP_KIND_REF, 0x0010, 0, 0, 0],
            ),
            crate::syserr::code::CAP_RIGHTS_MISMATCH
        );
    }

    /// Гейт п.12, окно: видовой записи ECAM не было — динамическая
    /// регистрация закрыта (seed-путь пер-BDF работает и без окна).
    #[test]
    fn device_register_without_window() {
        let c = dma_setup_window(None);
        assert_eq!(
            c.err(
                abi::SYS_DEVICE_REGISTER,
                [0, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
            ),
            crate::syserr::code::DEVICE_NO_ECAM
        );
    }

    /// Гейт п.12, сегмент: BDF вне диапазона шин окна — отказ
    /// (fail closed: шина за сегментом MCFG ничья).
    #[test]
    fn device_register_bus_range_gate() {
        // Сегмент [8..10]: 3 шины = 3 МиБ.
        let c = dma_setup_window(Some(EcamWindow {
            base: 0xE000_0000,
            pages: 3 << 8,
            bus_lo: 8,
            bus_hi: 10,
        }));
        // Шина 9 — внутри сегмента.
        c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0900, 0, 0, 0],
        );
        // Ниже/выше сегмента и шина 0 — отказ.
        for bdf in [0x0700, 0x0B00, 0x0010] {
            assert_eq!(
                c.err(
                    abi::SYS_DEVICE_REGISTER,
                    [c.ecam_cap, abi::CAP_KIND_OWNED, bdf, 0, 0, 0],
                ),
                crate::syserr::code::DEVICE_BAD_ID
            );
        }
    }

    #[test]
    fn dma_map_requires_attach() {
        let c = dma_setup();
        let dev = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
        let fr = c.seed_frame();
        assert_eq!(
            c.err(
                abi::SYS_DMA_MAP,
                [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0],
            ),
            crate::syserr::code::DMA_NOT_ATTACHED
        );
    }

    #[test]
    fn dma_roundtrip_map_address_unmap() {
        let c = dma_setup();
        let dev = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
        let fr = c.seed_frame();
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);

        let map = c.ok(
            abi::SYS_DMA_MAP,
            [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0],
        );
        assert_eq!(cap_handle_type(map), DmaMappingKObj::OBJID);

        let iova = c.ok(abi::SYS_DMA_ADDRESS, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert!(iova >= 0x10_0000, "IOVA из окна бэкенда");
        assert!(iova & 0xFFF == 0, "IOVA выровнена на 4К");

        // Бэкенд видел map.
        assert_eq!(c.maps.lock().len(), 1);

        // Повторный map той же пары — отказ.
        assert_eq!(
            c.err(
                abi::SYS_DMA_MAP,
                [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0],
            ),
            crate::syserr::code::DMA_ALREADY_MAPPED
        );

        // Unmap: мапа умирает вместе с капом (DMA_ADDRESS больше не
        // резолвится — капа нет, CAP_NOT_FOUND).
        c.ok(abi::SYS_DMA_UNMAP, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            c.err(abi::SYS_DMA_ADDRESS, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            crate::syserr::code::CAP_NOT_FOUND,
            "кап мапы снят: резолв отказывает раньше реестра"
        );
        // Повторный unmap (double) — безопасен: капа уже нет.
        let _ = c.call(abi::SYS_DMA_UNMAP, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);

        // После unmap пара снова мапится (арена вернула диапазон).
        let map2 = c.ok(
            abi::SYS_DMA_MAP,
            [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0],
        );
        let iova2 = c.ok(abi::SYS_DMA_ADDRESS, [map2, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(iova2, iova, "арена вернула тот же диапазон (first-fit)");
    }

    #[test]
    fn dma_attach_twice_rejected() {
        let c = dma_setup();
        let dev = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            c.err(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            crate::syserr::code::DMA_ALREADY_ATTACHED
        );
    }

    #[test]
    fn dma_map_validates_rights_bits() {
        let c = dma_setup();
        let dev = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
        let fr = c.seed_frame();
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(
            c.err(
                abi::SYS_DMA_MAP,
                [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, 0b1000, 0],
            ),
            crate::syserr::code::BAD_ARGUMENT,
            "неизвестный бит прав — отказ, не молчаливое сужение"
        );
        assert_eq!(
            c.err(
                abi::SYS_DMA_MAP,
                [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, 0, 0],
            ),
            crate::syserr::code::BAD_ARGUMENT,
            "пустые права — отказ"
        );
    }

    #[test]
    fn no_iommu_platform_rejects_dma_group() {
        // Без with_dma: диспетчер отвечает DMA_NO_IOMMU.
        let env = TestEnv::new(8, 8, 4, 4);
        let pid = env.procs.create(Process::new()).unwrap();
        let task = env.spawn_running(pid, 10);
        let sc = env.syscall();
        let ctx = env.ctx(task, pid);
        let mut f = frame(abi::SYS_DEVICE_REGISTER, [0, abi::CAP_KIND_OWNED, 0x10, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut env.queue.lock()),
            crate::dispatch::SyscallFlow::Returned
        );
        assert_eq!(decode_error(f.result), Some(crate::syserr::code::DMA_NO_IOMMU));
    }
}
