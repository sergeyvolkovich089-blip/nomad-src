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
//! # Кадры под DMA
//!
//! Мапа записана и в реестре отображений
//! ([`system_types::unmap::UnmapRegistry`]) — как закреплённое
//! отображение кадра в «пространство» домена ([`DeviceDomain`]). Поэтому
//! смерть владельца кадра под чужим DMA не отдаёт память под запись
//! устройства и не теряет её: диапазон становится сиротой и уходит в
//! пул с последней мапой, DMA или обычной (2026-12-22; раньше такой
//! кадр и его квота пропадали навсегда).
//!
//! # Devices the IOMMU cannot tell apart
//!
//! A bridge to conventional PCI signs for all the cards behind it, so the
//! IOMMU knows them by one ID ([`Requesters`]). The device that attaches a
//! domain or takes an interrupt line first claims its IDs, and until it has
//! neither any more, another device with one of them is refused both
//! (`DMA_GROUP_BUSY`): two drivers never share a domain or each other's
//! interrupts. Registration is not refused: the device is there.
//!
//! # Порядок локов
//!
//! Объект кадра -> ячейка процесса (резолв капов, одним локом на
//! сисколл) -> [ОТПУСТИТЬ] -> `domains` -> домен (через bridge),
//! таблица мап, реестр отображений, `claims`. Кадры сирот возвращаются
//! пулу после отпускания `domains`.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ksync::Mutex;

use system_types::capability::{CapError, CapabilityData, KernelObjectIndex, Rights};
use system_types::device::{DeviceError, DeviceTable, DmaError, DmaRecord, DmaTable};
use system_types::iova::IovaArena;
use system_types::kobject::{DmaMappingKObj, DeviceKObj, IRQKObj};
use system_types::requesters::Requesters;
use system_types::task::{CapId, ProcessId};
use system_types::traits::arch::Arch;
use system_types::traits::iommu::{
    DeviceId, DmaAddress, DmaFlags, IommuDomain, IommuError,
};
use system_types::traits::irq::{IrqId, CpuId, MSI_IRQ_BASE, MSI_IRQ_COUNT};
use system_types::traits::msix::{MsiError, MsiMessage};
use system_types::traits::vm::{MapError, PageSize};
use system_types::unmap::{Orphan, UnmapRegistry};

use crate::abi::{self, CapKind};
use crate::cap::OBJECT_LOCKS;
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
    /// The IDs the domain is programmed for.
    who: Requesters,
    /// The process that attached the device, which may hold only a reference.
    attached_by: ProcessId,
    /// The domain's name in the registry of mappings, where its bus
    /// addresses are a "space" of their own. Never used again: a device
    /// attached anew gets another one, so the records of the old domain
    /// can go after the `domains` lock is dropped.
    space: usize,
}

/// A device got no domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachFailed {
    pub why: IommuError,
    /// The IOMMU did not confirm that the device is out of it again: its
    /// IDs stay claimed.
    pub may_be_in: bool,
}

impl From<IommuError> for AttachFailed {
    fn from(why: IommuError) -> Self {
        Self { why, may_be_in: false }
    }
}

/// Шов DMA-подсистемы к бэкенду IOMMU.
///
/// Заполняет boot-цепочка (реальный VT-d) или тест (мок). В отличие от
/// трейта `IommuBackend`, шов держит домены по устройства лениво:
/// `attach` снаружи не звать — это делает `dma_attach`.
pub trait DmaBridge {
    /// Есть ли за этим IOMMU трансляция для устройства.
    fn manages(&self, dev: DeviceId) -> bool;
    /// Under which IDs the device's requests arrive, as the bridges above
    /// it are set up now. An error — it cannot be told, and the device
    /// gets no domain and no interrupts.
    fn requesters(&self, dev: DeviceId) -> Result<Requesters, IommuError> {
        Ok(Requesters::alone(dev))
    }
    /// Создать домен и привязать устройство. Один вызов = одна
    /// атомарная операция бэкенда (контекст + инвалидации).
    fn attach_new_domain(&self, who: Requesters) -> Result<Box<dyn IommuDomain + Send>, AttachFailed>;
    /// Bus ranges `(base, length)` no mapping of this device may get:
    /// the firmware's regions identity-mapped for it and what the IOMMU
    /// never translates. The caller takes them out of the device's arena
    /// before attaching the domain; parts beyond its window are fine.
    fn reserved_ranges(
        &self,
        _who: Requesters,
        _each: &mut dyn FnMut(u64, u64) -> Result<(), IommuError>,
    ) -> Result<(), IommuError> {
        Ok(())
    }
    /// Отобразить кадр в домен устройства. При отказе устройство кадра не
    /// видит — кроме [`IommuError::NotFlushed`]: тогда оно, возможно, уже
    /// видит, и память держится занятой, пока устройство не отвязано.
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
    /// Окно IOVA для арены устройства: (база, размер).
    fn iova_window(&self, dev: DeviceId) -> (DmaAddress, usize);
    /// Detach the device from `domain` (its owner died): the device's
    /// requests are blocked from now on, and the domain's translation
    /// caches (IOTLB, paging-structure caches) are invalidated
    /// synchronously — after the call no cached translation of the
    /// domain can reach memory, so its pages may go back to a pool.
    fn detach(&self, who: Requesters, domain: &mut dyn IommuDomain) -> Result<(), IommuError>;
    /// Take back the domain of a device `detach` succeeded on: its table
    /// pages return to their allocator, its id to later domains.
    fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>) {
        drop(domain);
    }

    // ---------- Шаг 25: MSI-X (линии домена MSI + IRTE бэкенда) ----------

    /// Выделить сообщение для линии MSI устройства: IRTE с проверкой
    /// отправителя (`who`), сообщение — драйверу для
    /// записи в таблицу MSI-X. `cpu` — логический номер ядра-цели
    /// (мост переводит в APIC ID; None — цель по умолчанию).
    fn alloc_msi(
        &self,
        who: Requesters,
        irq: IrqId,
        cpu: Option<CpuId>,
    ) -> Result<MsiMessage, MsiError> {
        let _ = (who, irq, cpu);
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
/// `None`. У каждой живой линии есть владелец: смерть драйвера
/// возвращает его линии в пул (аудит 2026-12-19 — раньше они утекали).
///
/// Снимает линию тот, кто изъял запись владельца ([`Self::take`],
/// [`Self::take_owner_line`]); в пул она возвращается последним шагом
/// ([`Self::free`]) — когда IRTE погашен и капов на неё не осталось.
/// Object id линии несёт поколение, как у прочих объектов ядра
/// ([`system_types::gen_slots`]): ссылка, ждущая в канале с прошлой
/// выдачи, не станет ссылкой на линию следующего драйвера.
pub struct MsiLines {
    /// Число выданных из домена (счётчик монотонен).
    allocated: core::sync::atomic::AtomicUsize,
    /// Снятые линии (LIFO-реюз).
    free: Mutex<Vec<u32>>,
    /// Владелец каждой живой линии (номер линии, процесс).
    owners: Mutex<Vec<(u32, ProcessId)>>,
    /// Сколько раз линия возвращалась в пул.
    generations: [core::sync::atomic::AtomicU32; MSI_IRQ_COUNT as usize],
}

impl MsiLines {
    /// Реестр на домен MSI (число линий — `MSI_IRQ_COUNT`).
    pub fn new() -> Self {
        Self {
            allocated: core::sync::atomic::AtomicUsize::new(0),
            free: Mutex::new(Vec::with_capacity(MSI_IRQ_COUNT as usize)),
            owners: Mutex::new(Vec::with_capacity(MSI_IRQ_COUNT as usize)),
            generations: [const { core::sync::atomic::AtomicU32::new(0) }; MSI_IRQ_COUNT as usize],
        }
    }

    fn generation(&self, irq: IrqId) -> &core::sync::atomic::AtomicU32 {
        &self.generations[(irq.as_u32() - MSI_IRQ_BASE) as usize]
    }

    /// Object id of the line's capabilities while its present owner has it.
    pub fn object_id(&self, irq: IrqId) -> usize {
        let generation = self.generation(irq).load(core::sync::atomic::Ordering::Acquire);
        system_types::capability::encode_object_id(
            IRQKObj::OBJID,
            system_types::gen_slots::compose(irq.as_u32() as usize, generation),
        )
    }

    /// Выделить линию домена MSI владельцу; `None` — домен исчерпан.
    pub fn alloc(&self, owner: ProcessId) -> Option<IrqId> {
        if let Some(line) = self.free.lock().pop() {
            self.owners.lock().push((line, owner));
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
                let line = MSI_IRQ_BASE + n as u32;
                self.owners.lock().push((line, owner));
                return Some(IrqId::new(line));
            }
        }
    }

    /// Вернуть линию в пул: запись владельца изъята, IRTE погашен, капы
    /// сняты. С этого момента линию может получить другой драйвер.
    pub fn free(&self, irq: IrqId) {
        debug_assert!(irq.is_msi(), "в пул домена MSI — только MSI-линия");
        debug_assert!(self.owners.lock().iter().all(|&(l, _)| l != irq.as_u32()));
        self.generation(irq).fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        self.free.lock().push(irq.as_u32());
    }

    /// Take the owner record of a live line: whoever gets it retires the
    /// line, everyone else is late. The line is not reusable before `free`.
    pub fn take(&self, irq: IrqId) -> bool {
        let mut owners = self.owners.lock();
        match owners.iter().position(|&(l, _)| l == irq.as_u32()) {
            Some(pos) => {
                owners.swap_remove(pos);
                true
            }
            None => false,
        }
    }

    /// Detach one line from the dead owner without an allocation.
    /// It is not reusable until the caller has invalidated the IRTE and
    /// returned it with free().
    pub fn take_owner_line(&self, owner: ProcessId) -> Option<IrqId> {
        let mut owners = self.owners.lock();
        let pos = owners.iter().position(|&(_, p)| p == owner)?;
        Some(IrqId::new(owners.swap_remove(pos).0))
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

/// The requester IDs one device has to itself, and for what.
struct Claim {
    who: Requesters,
    /// It has a domain, or may still be in one.
    domain: bool,
    /// Its interrupt lines, one bit each.
    lines: u128,
}

const _: () = assert!(MSI_IRQ_COUNT <= u128::BITS);

/// What a device claims its IDs for.
#[derive(Clone, Copy)]
enum For {
    Domain,
    Line(IrqId),
}

impl For {
    /// `(domain, lines)` of a [`Claim`].
    fn bits(self) -> (bool, u128) {
        match self {
            Self::Domain => (true, 0),
            Self::Line(irq) => (false, 1 << (irq.as_u32() - MSI_IRQ_BASE)),
        }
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
    /// Number of the next domain ([`DeviceDomain::space`]).
    next_space: core::sync::atomic::AtomicUsize,
    /// No two share an ID. A leaf lock.
    claims: Mutex<Vec<Claim>>,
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
            next_space: core::sync::atomic::AtomicUsize::new(0),
            claims: Mutex::new(Vec::new()),
        }
    }

    /// Under which IDs a claim of the device is, or would be. Reads
    /// configuration space: called with no lock held.
    fn requesters_of(&self, dev: DeviceId) -> Result<Requesters, IommuError> {
        // What is programmed is what counts, whatever became of the
        // bridges since.
        let known = self.claims.lock().iter().find(|c| c.who.device() == dev).map(|c| c.who);
        known.map_or_else(|| self.bridge.requesters(dev), Ok)
    }

    /// The device's IDs are its own from now on. Returns those the claim
    /// is under, and whether it is new: one that an unconfirmed attach
    /// left is not the caller's to give back.
    fn claim(&self, who: Requesters, what: For) -> Result<(Requesters, bool), SysError> {
        let (domain, lines) = what.bits();
        let mut claims = self.claims.lock();
        if let Some(mine) = claims.iter_mut().find(|c| c.who.device() == who.device()) {
            let new = !(mine.domain && domain) && mine.lines & lines == 0;
            mine.domain |= domain;
            mine.lines |= lines;
            return Ok((mine.who, new));
        }
        if claims.iter().any(|c| c.who.shares_with(&who)) {
            return Err(SysError::Dma(dma_code::DMA_GROUP_BUSY));
        }
        claims.try_reserve(1).map_err(|_| SysError::Map(MapError::OutOfMemory))?;
        claims.push(Claim { who, domain, lines });
        Ok((who, true))
    }

    /// The device has this no more: the hardware has confirmed it.
    fn release(&self, dev: DeviceId, what: For) {
        let (domain, lines) = what.bits();
        self.claims.lock().retain_mut(|c| {
            if c.who.device() == dev {
                c.domain &= !domain;
                c.lines &= !lines;
            }
            c.domain || c.lines != 0
        });
    }

    /// An interrupt line's entry is gone, whosever it was.
    fn release_line(&self, irq: IrqId) {
        let (_, line) = For::Line(irq).bits();
        self.claims.lock().retain_mut(|c| {
            c.lines &= !line;
            c.domain || c.lines != 0
        });
    }

    /// Break one mapping by object id (DMA_UNMAP, rollback, the death
    /// of its owner): domain unmap + IOTLB invalidation through the
    /// bridge (synchronous), IOVA back to the arena. `false` — no such
    /// mapping (already gone: double unmap, or its device retired).
    ///
    /// `settle` gets the range if its owner is gone and nothing else maps
    /// it: the caller returns it to its pool. Called with no lock held.
    pub fn retire_mapping(
        &self,
        unmap: &UnmapRegistry,
        object_id: usize,
        settle: &mut dyn FnMut(Orphan),
    ) -> bool {
        let orphan = {
            let mut domains = self.domains.lock();
            let Some(rec) = self.mappings.get(object_id) else { return false };
            let mut orphan = None;
            if let Some((_, dd)) = domains.iter_mut().find(|(o, _)| *o == rec.device_obj) {
                // Frame release reads the mapping table independently of the
                // domains lock. Keep the record visible through IOTLB invalidation.
                let iova = DmaAddress::new(rec.iova);
                if self.bridge.unmap(dd.domain.as_mut(), iova, rec.len).is_err() {
                    // The device may still reach the frame. Retain the same
                    // record and IOVA until the device is safely detached.
                    return true;
                }
                orphan = unmap.forget_site(dd.space, rec.iova);
                let _ = dd.arena.free(iova);
            }
            if self.mappings.remove(object_id).is_some() {
                self.devices.bump_mappings(rec.device_obj, -1);
            }
            orphan
        };
        if let Some(orphan) = orphan {
            settle(orphan);
        }
        true
    }

    /// The DMA a dead process leaves behind (kill path, 2026-12-09):
    /// its devices are retired ([`Self::retire_device`]: detach, every
    /// mapping into their domains dropped). Devices registered by
    /// another process keep their records, but domains attached by
    /// the dead process are detached before its remaining mappings
    /// are broken ([`Self::retire_mapping`]).
    /// When this returns no device reaches the dead process's frames
    /// through a mapping it owned — the registry of mappings answers for
    /// what others still map. The caller revokes foreign references
    /// first (no new resolve of the dead objects). `settle` as in
    /// [`Self::retire_mapping`].
    pub fn retire_dead_owner<A: Arch>(
        &self,
        unmap: &UnmapRegistry,
        owner: ProcessId,
        gone: &system_types::task::Process<A>,
        settle: &mut dyn FnMut(Orphan),
    ) -> DeadDma {
        let mut out = DeadDma::default();
        for oid in gone.owned_object_ids_iter::<DeviceKObj>() {
            match self.retire_device(unmap, oid, settle) {
                Ok(n) => {
                    out.devices += 1;
                    out.mappings += n;
                }
                Err(DmaSysError::Device(_)) => {} // already gone
                Err(_) => out.stuck += 1,
            }
        }
        // Domains it attached through a reference. Each is taken out under
        // the lock and settled after it; a domain attached meanwhile has
        // another owner and may be met twice, never missed.
        let mut pos = 0;
        loop {
            let detached = {
                let mut domains = self.domains.lock();
                let Some((device_obj, domain)) = domains.get(pos) else { break };
                let theirs = domain.attached_by == owner
                    && !gone.owned_object_ids_iter::<DeviceKObj>().any(|oid| oid == *device_obj);
                if theirs && self.devices.get(*device_obj).is_some() {
                    self.detach_domain(&mut domains, pos).map(Some)
                } else {
                    Ok(None)
                }
            };
            match detached {
                Ok(Some((n, domain))) => {
                    out.mappings += n;
                    self.settle_domain(unmap, domain, settle);
                }
                Ok(None) => pos += 1,
                Err(_) => {
                    out.stuck += 1;
                    pos += 1;
                }
            }
        }
        for oid in gone.owned_object_ids_iter::<DmaMappingKObj>() {
            if self.retire_mapping(unmap, oid, settle) {
                out.mappings += 1;
            }
        }
        out
    }

    /// Retire a device whose owner died (2026-12-09). Under the
    /// domains lock, in this order:
    ///
    /// 1. detach through the bridge — context cleared, the domain's
    ///    translation caches invalidated synchronously: from here the
    ///    device reaches no page through this domain;
    /// 2. every mapping into the domain is dropped — whoever owns it:
    ///    a process holding a REF to the device may have mapped too;
    /// 3. the record goes, so its BDF can be registered again.
    ///
    /// The rest needs no lock: the domain's tables go back whole, and
    /// `settle` gets the ranges whose last mapping was one of these.
    ///
    /// A `DMA_MAP`/`DMA_ATTACH` that resolved the device before the
    /// record went either finished before us (we see its work) or
    /// finds no domain/record after us. After `Ok` the frames the
    /// device mapped may go back to their pools. On a bridge failure
    /// nothing changes (`Err`): the mappings stay recorded, so their
    /// frames stay allocated — never handed out while a device might
    /// still write them.
    ///
    /// `Ok(n)` — mappings torn down. Their capabilities stay with their
    /// holders as dead handles: `DMA_ADDRESS` answers `DMA_NOT_MAPPED`,
    /// `DMA_UNMAP` succeeds as a double unmap.
    pub fn retire_device(
        &self,
        unmap: &UnmapRegistry,
        device_obj: usize,
        settle: &mut dyn FnMut(Orphan),
    ) -> Result<usize, DmaSysError> {
        let detached = {
            let mut domains = self.domains.lock();
            self.devices
                .get(device_obj)
                .ok_or(DmaSysError::Device(DeviceError::NoSuchDevice(device_obj)))?;
            let detached = match domains.iter().position(|(obj, _)| *obj == device_obj) {
                Some(pos) => Some(self.detach_domain(&mut domains, pos)?),
                // Never attached: nothing could be mapped.
                None => None,
            };
            let _ = self.devices.remove(device_obj);
            detached
        };
        Ok(detached.map_or(0, |(n, domain)| {
            self.settle_domain(unmap, domain, settle);
            n
        }))
    }

    /// Detaches the active domain and drops the records of its mappings
    /// while holding the lock shared with DMA_ATTACH, DMA_MAP, and
    /// DMA_UNMAP. The caller settles what comes back without the lock.
    fn detach_domain(
        &self,
        domains: &mut Vec<(usize, DeviceDomain)>,
        pos: usize,
    ) -> Result<(usize, DeviceDomain), DmaSysError> {
        let attached = &mut domains[pos].1;
        let who = attached.who;
        self.bridge.detach(who, attached.domain.as_mut()).map_err(DmaSysError::Iommu)?;
        self.release(who.device(), For::Domain);
        let (device_obj, domain) = domains.swap_remove(pos);
        let n = self.mappings.drain_device(device_obj, |_, _| {});
        self.devices.bump_mappings(device_obj, -(n as i32));
        Ok((n, domain))
    }

    /// A detached domain: its tables and id go back, and so do the frame
    /// ranges that only it still mapped.
    fn settle_domain(&self, unmap: &UnmapRegistry, domain: DeviceDomain, settle: &mut dyn FnMut(Orphan)) {
        let DeviceDomain { domain, space, .. } = domain;
        self.bridge.retire_domain(domain);
        unmap.forget_space_with(space, settle);
    }

    /// A name no other domain has had ([`DeviceDomain::space`]): numbers
    /// under a type tag that address spaces do not use.
    fn fresh_space(&self) -> usize {
        let n = self.next_space.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        system_types::capability::encode_object_id(DmaMappingKObj::OBJID, n)
    }

    /// The owner's end of an MSI line (`MSI_FREE`, its cap destroyed or
    /// revoked, the owner's death): the IRTE goes, then `drop_caps` takes
    /// every capability to the line, and only then may another driver get
    /// it. Returns the bridge's refusal; the line then stays out of the
    /// pool, since the device may still raise it.
    ///
    /// The caller has the line's owner record ([`MsiLines::take`]).
    pub fn retire_line(&self, irq: IrqId, drop_caps: impl FnOnce()) -> Result<(), MsiError> {
        let cleared = self.bridge.free_msi(irq);
        drop_caps();
        if cleared.is_ok() {
            self.release_line(irq);
            self.msi.free(irq);
        }
        cleared
    }
}

/// What [`DmaState::retire_dead_owner`] tore down.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeadDma {
    /// Devices retired (detached, records removed).
    pub devices: usize,
    /// Mappings broken (into retired devices and the owner's own).
    pub mappings: usize,
    /// Devices the bridge failed to detach: left as they were, their
    /// mappings stay recorded and their frames stay allocated.
    pub stuck: usize,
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
    /// Another device the IOMMU cannot tell from this one (both are
    /// behind a bridge to conventional PCI) has a domain or interrupts.
    pub const DMA_GROUP_BUSY: u32 = 920;
}

/// Код ABI ошибки MSI (шаг 25).
pub(crate) fn msi_code(e: MsiError) -> u32 {
    match e {
        MsiError::NotAllocated => dma_code::MSI_NOT_ALLOCATED,
        MsiError::Exhausted => dma_code::MSI_EXHAUSTED,
        MsiError::InvalidCpu => dma_code::MSI_INVALID_CPU,
        // InvalidIndex — ошибка таблицы устройства (сторона драйвера),
        // сюда не доходит; Unsupported — бэкенд без ремаппинга.
        MsiError::InvalidIndex | MsiError::Unsupported | MsiError::NotConfirmed => {
            dma_code::MSI_NOT_ALLOCATED
        }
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
        IommuError::OutOfMemory | IommuError::NotFlushed => dma_code::DMA_IOMMU,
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
        let who = dma.requesters_of(rec.device_id).map_err(|e| SysError::Dma(iommu_code(e)))?;
        let mut domains = dma.domains.lock();
        if domains.iter().any(|(o, _)| *o == obj) {
            return Err(SysError::Dma(dma_code::DMA_ALREADY_ATTACHED));
        }
        // Re-check under the domains lock: the device may have been
        // retired (its owner died) since it was resolved above — a
        // domain attached now would outlive the record.
        if dma.devices.get(obj).is_none() {
            return Err(SysError::Dma(dma_code::DEVICE_NOT_FOUND));
        }
        // Room for the record first: nothing may fail once the device is
        // attached.
        domains.try_reserve(1).map_err(|_| SysError::Map(MapError::OutOfMemory))?;
        crate::trace_point("attach: арена");
        let (base, len) = dma.bridge.iova_window(rec.device_id);
        // args[2] = the device's DMA address width in bits (`0` or 64 —
        // the backend's whole window). A device that cannot drive more
        // address lines than that (Polaris: 40) must never be handed an
        // IOVA beyond them: the arena is clamped, not trusted to the
        // driver's own bookkeeping.
        let mut len = len as u64;
        match args[2] {
            0 | 64 => {}
            bits @ 16..=63 => {
                let end = 1u64 << bits;
                let base = base.as_usize() as u64;
                if base >= end {
                    return Err(SysError::BadArgument);
                }
                len = len.min(end - base);
            }
            _ => return Err(SysError::BadArgument),
        }
        let mut arena =
            IovaArena::new(base.as_usize() as u64, len).map_err(|e| SysError::Dma(iommu_code(e)))?;
        // From here on every way out has to give a new claim back.
        let (who, new) = dma.claim(who, For::Domain)?;
        crate::trace_point("attach: new_domain");
        let domain = dma
            .bridge
            .reserved_ranges(who, &mut |base, len| arena.reserve(base, len))
            .map_err(AttachFailed::from)
            .and_then(|()| dma.bridge.attach_new_domain(who))
            .map_err(|e| {
                if new && !e.may_be_in {
                    dma.release(who.device(), For::Domain);
                }
                SysError::Dma(iommu_code(e.why))
            })?;
        domains.push((obj, DeviceDomain {
            arena,
            domain,
            who,
            attached_by: ctx.proc,
            space: dma.fresh_space(),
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
        // Серий-лок кадра держится до записи мапы: проверка maps_frame в
        // CAP_DESTROY_OWNED/CAP_REVOKE и sweep смерти владельца идут под
        // тем же локом, кадр не уйдёт в пул между резолвом и мапой.
        let (frame_obj, phys, pages, cap_rights, _frame_guard) = loop {
            let (obj, _, _, _, _) = self.frame_range(ctx, args[2], frame_kind, Rights::MAP)?;
            let guard = OBJECT_LOCKS.lock(obj);
            match self.frame_range(ctx, args[2], frame_kind, Rights::MAP) {
                Ok((obj2, phys, pages, _, rights)) if obj2 == obj => {
                    break (obj, phys, pages, rights, guard);
                }
                Ok(_) => continue,
                Err(e) => return Err(e),
            }
        };
        // Устройство не получает больше прав, чем даёт кап кадра:
        // READ|MAP-ссылка не открывает устройству запись (аудит 2026-12-19).
        if (flags.contains(DmaFlags::READ) && !cap_rights.contains(Rights::READ))
            || (flags.contains(DmaFlags::WRITE) && !cap_rights.contains(Rights::WRITE))
        {
            return Err(SysError::Cap(CapError::RightsMismatch));
        }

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
        // IOVA: выровнена на степень двойки не меньше длины — буфер не
        // пересечёт границ, которых боятся устройства (64 КиБ у колец).
        // Диапазон кадров бывает и не степенью двойки (срез, часть
        // разрезанного пула).
        let align = (len as u64)
            .checked_next_power_of_two()
            .ok_or(SysError::Map(MapError::InvalidLength))?;
        let iova = dd
            .arena
            .alloc(len as u64, align)
            .map_err(|e| SysError::Dma(iommu_code(e)))?;
        // Запись — до таблиц: её отказ не оставляет ничего, что пришлось
        // бы отбирать у устройства.
        let record = DmaRecord { device_obj: dev_obj, frame_obj, iova: iova.as_usize(), len };
        let object_id = dma.mappings.insert(record).map_err(|e| {
            let _ = dd.arena.free(iova);
            SysError::Dma(dma_code_of(e))
        })?;
        // Отображение в домен: права READ/WRITE (COHERENT добавляем
        // сами: x86 DMA когерентно всегда).
        let full = flags | DmaFlags::COHERENT;
        let mapped = dma.bridge.map(dd.domain.as_mut(), iova, phys, len, full);
        if matches!(mapped, Ok(()) | Err(IommuError::NotFlushed)) {
            // The device is one more place the range is mapped at: the
            // owner's death finds it here (the frame's object lock is
            // held). Pinned: only an unmap, never a sweep, takes it out —
            // or, if the IOMMU did not answer, the domain's retirement.
            self.unmap.record_with(frame_obj, dd.space, iova.as_usize(), len, cap_rights, true);
        } else {
            let _ = dd.arena.free(iova);
        }
        if let Err(e) = mapped {
            let _ = dma.mappings.remove(object_id);
            return Err(SysError::Dma(iommu_code(e)));
        }
        dma.devices.bump_mappings(dev_obj, 1);
        // The rollback below (`dma_unmap_record`) takes the domains lock
        // itself: a spinlock held here would deadlock this CPU.
        drop(domains);
        let inserted =self.procs.with_process(ctx.proc, |p| {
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

    /// Внутренний разрыв мапы по object id (общий путь unmap/отката).
    /// Мапы уже нет — не ошибка (повторный unmap, снятое устройство).
    pub(crate) fn dma_unmap_record(&self, dma: &DmaState, object_id: usize) {
        dma.retire_mapping(self.unmap, object_id, &mut |orphan| {
            // The frames' owner died earlier; the device was their last
            // user. A CPU may still have an unconfirmed flush of them.
            crate::mem::release_orphan::<A>(
                self.frames,
                self.pools,
                self.pages,
                self.groups,
                &orphan,
                crate::pending_fence(),
            );
        });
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
        self.dma_unmap_record(dma, removed.object_id());
        Ok(0)
    }

    // ---------- Шаг 25: MSI-X (векторы = линии домена MSI) ----------

    /// `MSI_ALLOC(device_handle, device_kind, cpu) -> (rax = msi_address,
    /// rdx = msi_data)` — право `WRITE` на капе устройства.
    ///
    /// Конвейер: линия домена MSI (`IrqId`, биекция с вектором IDT) →
    /// IRTE бэкенда с проверкой отправителя → сообщение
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
        let who = dma
            .requesters_of(rec.device_id)
            .map_err(|_| SysError::Dma(msi_code(MsiError::Unsupported)))?;
        let Some(line) = dma.msi.alloc(ctx.proc) else {
            return Err(SysError::Dma(dma_code::MSI_EXHAUSTED));
        };
        let (who, _) = dma.claim(who, For::Line(line)).inspect_err(|_| {
            if dma.msi.take(line) {
                dma.msi.free(line);
            }
        })?;
        // IRTE: сбой — линия назад в пул ДО каких-либо последствий
        // (капа у драйвера ещё нет). Если блок мог запомнить запись, линия
        // не достанется никому, как и после отказа `retire_line`.
        let msg = match dma.bridge.alloc_msi(who, line, cpu) {
            Ok(m) => m,
            Err(e) => {
                let gone = e != MsiError::NotConfirmed;
                if gone {
                    dma.release_line(line);
                }
                if dma.msi.take(line) && gone {
                    dma.msi.free(line);
                }
                return Err(SysError::Dma(msi_code(e)));
            }
        };
        // Кап линии в таблицу вызывающего: сбой вставки — гасим IRTE и
        // возвращаем линию (сообщения у драйвера ещё нет).
        let object_id = dma.msi.object_id(line);
        let inserted = self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<IRQKObj>(CapabilityData::new(object_id))
        });
        let refused: SysError = match inserted {
            Ok(Ok(_id)) => {
                return Ok(HandlerOutcome::ValueWithAux(msg.address as usize, msg.data as u64));
            }
            Ok(Err(e)) => e.into(),
            Err(e) => e.into(),
        };
        if dma.msi.take(line) {
            let _ = dma.retire_line(line, || {});
        }
        Err(refused)
    }

    /// `MSI_FREE(irq_handle, irq_kind)` — право `WRITE` на капе линии.
    ///
    /// Гасит IRTE (not-present + IEC-инвалидация бэкенда), снимает
    /// привязку линии (привязка живёт у очереди нотификаций) и
    /// возвращает линию в пул домена. Кап линии и ссылки на неё гаснут:
    /// следующая MSI_ALLOC может выдать линию другому драйверу, и
    /// прежний кап не должен управлять чужой линией (аудит 2026-12-19;
    /// раньше кап оставался у вызывающего). Демонтаж таблицы
    /// устройства — за драйвером.
    pub fn msi_free(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let dma = self.dma.as_ref().ok_or(SysError::Dma(dma_code::DMA_NO_IOMMU))?;
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        // Под локом линии и с капом, который всё ещё её называет: два
        // `MSI_FREE` одной линии не должны достать до её следующего
        // владельца.
        let (irq, irq_object, _line) = self.lock_irq(ctx, args[0], kind, Rights::WRITE)?;
        if !irq.is_msi() {
            // GSI-линия — не MSI-вектор: free по ней бессмысленен
            // (линия принадлежит контроллеру, а не драйверу).
            return Err(SysError::BadArgument);
        }
        // Запись владельца достаётся одному: смерть драйвера в этот же
        // момент снимает линию сама.
        if !dma.msi.take(irq) {
            return Err(SysError::Dma(dma_code::MSI_NOT_ALLOCATED));
        }
        self.retire_msi(dma, irq, irq_object).map_err(|e| SysError::Dma(msi_code(e)))?;
        Ok(0)
    }

    /// Снять взятую MSI-линию вместе с капами на неё. Под серий-локом
    /// объекта линии — против mint в полёте.
    fn retire_msi(&self, dma: &DmaState, irq: IrqId, irq_object: usize) -> Result<(), MsiError> {
        dma.retire_line(irq, || {
            self.nt.unbind_irq(irq);
            let _ = self.procs.remove_refs_everywhere(IRQKObj::OBJID, irq_object);
            self.procs.remove_owned_everywhere::<IRQKObj>(irq_object);
        })
    }

    /// The owner gave up its cap of an interrupt line (`CAP_DESTROY_OWNED`,
    /// `CAP_REVOKE`), references included: nobody may hear the line any
    /// more, and an MSI line goes back to the pool like in `MSI_FREE`
    /// (2026-12-22: it stayed taken, and its interrupts kept coming to
    /// the old queue, until the driver died).
    pub(crate) fn retire_irq_object(&self, irq_object: usize) {
        let Some(irq) = irq_from_object_id(irq_object) else { return };
        let _line = OBJECT_LOCKS.lock(irq_object);
        match self.dma.as_ref() {
            // The cap went before the lock was taken: an `MSI_FREE` of
            // another thread may have ended first, and the line may
            // already be another driver's (then its id is new).
            Some(dma) if irq.is_msi() => {
                if dma.msi.object_id(irq) == irq_object && dma.msi.take(irq) {
                    let _ = self.retire_msi(dma, irq, irq_object);
                }
            }
            _ => self.nt.unbind_irq(irq),
        }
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

    #[test]
    fn dying_msi_owner_streams_lines_without_growth_or_early_reuse() {
        let mut ids = slotmap::SlotMap::<ProcessId, ()>::with_key();
        let dying = ids.insert(());
        let live = ids.insert(());
        let lines = MsiLines::new();
        let max = MSI_IRQ_COUNT as usize;
        let owners_cap = lines.owners.lock().capacity();
        let free_cap = lines.free.lock().capacity();
        for i in 0..max {
            lines.alloc(if i % 2 == 0 { dying } else { live }).unwrap();
        }
        assert!(lines.alloc(live).is_none());
        let first = lines.take_owner_line(dying).unwrap();
        assert!(lines.alloc(live).is_none(), "detached IRTE not yet reusable");
        lines.free(first);
        assert_eq!(lines.alloc(live), Some(first));
        let mut freed = 1;
        while let Some(line) = lines.take_owner_line(dying) {
            lines.free(line);
            freed += 1;
        }
        assert_eq!(freed, max / 2);
        assert_eq!(lines.owners.lock().len(), max / 2 + 1);
        assert_eq!(lines.owners.lock().capacity(), owners_cap);
        assert_eq!(lines.free.lock().capacity(), free_cap);
    }

    // ---------- Мок-домен и мок-бэкенд ----------

    /// Наблюдаемый мок-домен: записи map/unmap/translate.
    #[derive(Default)]
    struct MockDomainState {
        entries: Vec<(u64, u64, u64, DmaFlags)>, // (iova, len, phys, flags)
        unmaps: Vec<(u64, u64)>,
        /// The bridge detached the device (context cleared + flush).
        detached: bool,
        /// The bridge took the domain back.
        retired: bool,
    }

    struct MockDomain {
        /// Its place among the domains the bridge made.
        nth: usize,
        state: Arc<Mutex<MockDomainState>>,
    }

    impl IommuDomain for MockDomain {
        fn root(&self) -> PhysicalAddress {
            PhysicalAddress::new(0xDEAD_0000 + self.nth * 0x1000)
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
    }

    /// Мок-бэкенд: домены-счётчики + окно IOVA.
    struct MockBridge {
        domains_created: AtomicUsizeLike,
        maps: Arc<Mutex<Vec<(u64, u64, u64)>>>,
        obs: Arc<Mutex<Obs>>,
    }

    /// What the mock bridge saw of domains and detaches.
    #[derive(Default)]
    struct Obs {
        /// (device, domain state) per attach.
        domains: Vec<(u32, Arc<Mutex<MockDomainState>>)>,
        /// Devices detached, in order.
        detached: Vec<u32>,
        /// Make `detach` fail (a broken IOMMU).
        fail_detach: bool,
        /// What `attach_new_domain` answers instead of a domain.
        fail_attach: Option<AttachFailed>,
        /// `(card, the ID of a bridge that signs for it)`.
        behind: Vec<(u32, u16)>,
        /// What `alloc_msi` answers instead of a message.
        fail_line: Option<MsiError>,
        /// Live interrupt lines and whose they are.
        lines: Vec<(IrqId, u32)>,
        /// What `map` answers once the entry is in the table.
        after_map: Option<IommuError>,
        /// Bus addresses the bridge keeps for itself.
        reserved: Vec<(u64, u64)>,
        complete_unmap: Option<Box<dyn Fn() -> Result<(), IommuError> + Send + Sync>>,
    }

    type AtomicUsizeLike = core::sync::atomic::AtomicUsize;

    impl MockBridge {
        fn new() -> (Self, Arc<Mutex<Vec<(u64, u64, u64)>>>) {
            let maps = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    domains_created: AtomicUsizeLike::new(0),
                    maps: maps.clone(),
                    obs: Arc::new(Mutex::new(Obs::default())),
                },
                maps,
            )
        }
    }

    impl DmaBridge for MockBridge {
        fn manages(&self, _dev: DeviceId) -> bool {
            true
        }
        fn requesters(&self, dev: DeviceId) -> Result<Requesters, IommuError> {
            let mut who = Requesters::alone(dev);
            for &(card, bridge) in &self.obs.lock().behind {
                if card == dev.as_u32() {
                    who.also(bridge).map_err(|_| IommuError::NotSupported)?;
                }
            }
            Ok(who)
        }
        fn attach_new_domain(&self, who: Requesters) -> Result<Box<dyn IommuDomain + Send>, AttachFailed> {
            if let Some(e) = self.obs.lock().fail_attach {
                return Err(e);
            }
            self.domains_created.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let state = Arc::new(Mutex::new(MockDomainState::default()));
            let mut obs = self.obs.lock();
            obs.domains.push((who.device().as_u32(), state.clone()));
            Ok(Box::new(MockDomain { nth: obs.domains.len() - 1, state }))
        }
        fn reserved_ranges(
            &self,
            _who: Requesters,
            each: &mut dyn FnMut(u64, u64) -> Result<(), IommuError>,
        ) -> Result<(), IommuError> {
            self.obs.lock().reserved.iter().try_for_each(|&(base, len)| each(base, len))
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
            domain.map(iova, phys, len, PageSize::Kb4, flags)?;
            self.obs.lock().after_map.map_or(Ok(()), Err)
        }
        fn unmap(
            &self,
            domain: &mut dyn IommuDomain,
            iova: DmaAddress,
            len: usize,
        ) -> Result<PhysicalAddress, IommuError> {
            let phys = domain.unmap(iova, len)?;
            if let Some(complete) = &self.obs.lock().complete_unmap {
                complete()?;
            }
            self.maps.lock().retain(|&(i, _, l)| !(i == iova.as_usize() as u64 && l == len as u64));
            Ok(phys)
        }
        fn iova_window(&self, _dev: DeviceId) -> (DmaAddress, usize) {
            (DmaAddress::new(0x10_0000), 1 << 32) // окно 4Г от 1М
        }
        fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>) {
            let nth = (domain.root().as_usize() - 0xDEAD_0000) / 0x1000;
            let state = self.obs.lock().domains[nth].1.clone();
            let mut st = state.lock();
            assert!(st.detached, "a domain goes back only after its device left it");
            assert!(!core::mem::replace(&mut st.retired, true), "and once");
        }
        fn alloc_msi(&self, who: Requesters, irq: IrqId, _cpu: Option<CpuId>) -> Result<MsiMessage, MsiError> {
            let mut obs = self.obs.lock();
            if let Some(e) = obs.fail_line {
                return Err(e);
            }
            obs.lines.push((irq, who.device().as_u32()));
            Ok(MsiMessage { address: 0xFEE0_0000, data: irq.as_u32() })
        }
        fn free_msi(&self, irq: IrqId) -> Result<(), MsiError> {
            let mut obs = self.obs.lock();
            let at = obs.lines.iter().position(|l| l.0 == irq).ok_or(MsiError::NotAllocated)?;
            obs.lines.swap_remove(at);
            Ok(())
        }
        fn detach(&self, who: Requesters, _domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
            let dev = who.device();
            let mut obs = self.obs.lock();
            if obs.fail_detach {
                return Err(IommuError::NotSupported);
            }
            obs.detached.push(dev.as_u32());
            for (d, st) in obs.domains.iter() {
                if *d == dev.as_u32() {
                    st.lock().detached = true;
                }
            }
            Ok(())
        }
    }

    /// Окружение с DMA-подсистемой на мок-бэкенде.
    struct DmaCtx {
        env: TestEnv,
        pid: system_types::task::ProcessId,
        task: system_types::task::TaskId,
        dma: DmaState,
        maps: Arc<Mutex<Vec<(u64, u64, u64)>>>,
        obs: Arc<Mutex<Obs>>,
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
        let obs = bridge.obs.clone();
        let dma = DmaState::new(Box::new(bridge), ecam);
        DmaCtx {
            env,
            pid,
            task,
            dma,
            maps,
            obs,
            ecam_cap,
        }
    }

    impl DmaCtx {
        fn call(&self, number: usize, args: [usize; 6]) -> usize {
            self.call_as(self.task, self.pid, number, args)
        }
        fn call_as(
            &self,
            task: system_types::task::TaskId,
            pid: system_types::task::ProcessId,
            number: usize,
            args: [usize; 6],
        ) -> usize {
            let sc = self
                .env
                .syscall()
                .with_dma(&self.dma);
            let ctx = self.env.ctx(task, pid);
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
        /// The driver's end as `kill.rs` does it: the ranges nothing maps
        /// any more go back to their pool.
        fn retire(&self, owner: system_types::task::ProcessId) -> DeadDma {
            self.env
                .procs
                .with_process(owner, |p| {
                    self.dma.retire_dead_owner(&self.env.unmap, owner, p, &mut |o| release(&self.env, &o))
                })
                .unwrap()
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

    fn release(env: &TestEnv, orphan: &Orphan) {
        crate::mem::release_orphan::<crate::mock::MockArch>(
            &env.frames,
            &env.pools,
            &env.pages,
            Some(env.groups),
            orphan,
            system_types::frames::Fence::Done,
        );
    }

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


    // ---------- Death of a DMA owner (2026-12-09) ----------

    /// A second process with its own task and a MAP reference to the
    /// first process's device (srv-dev hands devices to drivers so).
    fn peer_with_device_ref(
        c: &DmaCtx,
        dev: usize,
    ) -> (system_types::task::TaskId, system_types::task::ProcessId, usize) {
        let peer = c.env.procs.create(Process::new()).unwrap();
        let task = c.env.spawn_running(peer, 10);
        let src = CapId::<DeviceKObj>::new(system_types::task::cap_handle_index(dev));
        let r = c
            .env
            .procs
            .with_two_processes(c.pid, peer, |from, to| {
                Process::grant_reference::<DeviceKObj>(src, from, to, Rights::MAP, None)
            })
            .unwrap()
            .unwrap();
        (task, peer, r.handle())
    }

    /// A frame owned by `pid` (pool + MEM_ALLOC as that process).
    fn frame_of(c: &DmaCtx, task: system_types::task::TaskId, pid: system_types::task::ProcessId) -> usize {
        let pool_obj = c.env.seed_pool(1024, MAX_ORDER);
        let pool = c
            .env
            .procs
            .with_process(pid, |p| {
                p.insert_owned::<MemoryPoolKObj>(CapabilityData::new(pool_obj))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        let v = c.call_as(task, pid, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(decode_error(v), None);
        v
    }

    fn mapped_frames(c: &DmaCtx, pid: system_types::task::ProcessId) -> Vec<usize> {
        c.env
            .procs
            .with_process(pid, |p| p.owned_object_ids::<DmaMappingKObj>())
            .unwrap()
            .into_iter()
            .map(|m| c.dma.mappings.get(m).unwrap().frame_obj)
            .collect()
    }

    /// The driver that registered a device dies: the device is detached
    /// (one flush), every mapping into its domain goes — its own and a
    /// peer's made through a REF — before anything else; the frames are
    /// no longer DMA-pinned, the BDF can be registered again, and the
    /// peer's dead handles answer honestly.
    #[test]
    fn dead_device_owner_detaches_and_drops_every_mapping() {
        let c = dma_setup();
        let dev = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let fr = c.seed_frame();
        c.ok(
            abi::SYS_DMA_MAP,
            [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0],
        );
        let (ptask, peer, pdev) = peer_with_device_ref(&c, dev);
        let pfr = frame_of(&c, ptask, peer);
        let pmap = c.call_as(
            ptask,
            peer,
            abi::SYS_DMA_MAP,
            [pdev, abi::CAP_KIND_REF, pfr, abi::CAP_KIND_OWNED, RW, 0],
        );
        assert_eq!(decode_error(pmap), None);
        let frames: Vec<usize> = mapped_frames(&c, c.pid)
            .into_iter()
            .chain(mapped_frames(&c, peer))
            .collect();
        assert_eq!(frames.len(), 2);
        assert!(frames.iter().all(|f| c.dma.mappings.maps_frame(*f)));

        let live = c.env.pages_state.lock().live.len();
        assert_eq!(c.retire(c.pid), DeadDma { devices: 1, mappings: 2, stuck: 0 });

        let obs = c.obs.lock();
        assert_eq!(obs.detached, [0x0010]);
        let st = obs.domains[0].1.lock();
        assert!(st.retired, "the tables go back whole");
        assert!(st.unmaps.is_empty(), "no page is unmapped one by one");
        drop(st);
        drop(obs);
        assert!(frames.iter().all(|f| !c.dma.mappings.maps_frame(*f)));
        assert!(frames.iter().all(|f| c.env.unmap.site_count(*f) == 0));
        assert_eq!(c.env.pages_state.lock().live.len(), live, "owners keep their ranges");
        assert!(c.dma.domains.lock().is_empty());

        // The peer's handles are dead, not someone else's.
        assert_eq!(
            decode_error(c.call_as(ptask, peer, abi::SYS_DMA_ADDRESS, [pmap, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
            Some(crate::syserr::code::DMA_NOT_MAPPED)
        );
        assert_eq!(
            decode_error(c.call_as(ptask, peer, abi::SYS_DMA_UNMAP, [pmap, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
            None,
            "unmap of a retired mapping is a double unmap"
        );
        assert!(decode_error(c.call_as(
            ptask,
            peer,
            abi::SYS_DMA_ATTACH,
            [pdev, abi::CAP_KIND_REF, 0, 0, 0, 0],
        ))
        .is_some());
        // A restarted driver registers the BDF again.
        c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
    }

    /// A driver that mapped through a REF dies: only its mappings go
    /// (each unmapped with its flush), the device and the owner's
    /// mappings stay.
    #[test]
    fn dead_ref_holder_drops_only_its_mappings() {
        let c = dma_setup();
        let dev = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let fr = c.seed_frame();
        let map = c.ok(
            abi::SYS_DMA_MAP,
            [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0],
        );
        let (ptask, peer, pdev) = peer_with_device_ref(&c, dev);
        let pfr = frame_of(&c, ptask, peer);
        let pmap = c.call_as(
            ptask,
            peer,
            abi::SYS_DMA_MAP,
            [pdev, abi::CAP_KIND_REF, pfr, abi::CAP_KIND_OWNED, RW, 0],
        );
        assert_eq!(decode_error(pmap), None);
        let pframe = mapped_frames(&c, peer)[0];

        assert_eq!(c.retire(peer), DeadDma { devices: 0, mappings: 1, stuck: 0 });
        assert!(!c.dma.mappings.maps_frame(pframe));
        let obs = c.obs.lock();
        assert!(obs.detached.is_empty(), "the device lives on");
        assert_eq!(obs.domains[0].1.lock().entries.len(), 1);
        drop(obs);
        c.ok(abi::SYS_DMA_ADDRESS, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    }

    #[test]
    fn dead_attacher_leaves_the_registered_device_available_for_a_replacement() {
        let c = dma_setup();
        let dev = c.ok(abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        let (task, old, old_ref) = peer_with_device_ref(&c, dev);
        let attach = |task, pid, cap| c.call_as(task, pid, abi::SYS_DMA_ATTACH,
            [cap, abi::CAP_KIND_REF, 0, 0, 0, 0]);
        assert_eq!(decode_error(attach(task, old, old_ref)), None);
        let frame = frame_of(&c, task, old);
        let map = c.call_as(task, old, abi::SYS_DMA_MAP,
            [old_ref, abi::CAP_KIND_REF, frame, abi::CAP_KIND_OWNED, RW, 0]);
        assert_eq!(decode_error(map), None);
        let frame_obj = mapped_frames(&c, old)[0];

        assert_eq!(c.retire(old), DeadDma { devices: 0, mappings: 1, stuck: 0 });
        assert_eq!(c.obs.lock().detached, [0x0010]);
        assert!(!c.dma.mappings.maps_frame(frame_obj));

        let (task, replacement, new_ref) = peer_with_device_ref(&c, dev);
        assert_eq!(decode_error(attach(task, replacement, new_ref)), None);
        assert_eq!(c.dma.domains.lock().len(), 1);
    }

    /// The bridge cannot detach (broken IOMMU): the device is left as
    /// it was — the peer's mapping stays recorded, so its frame stays
    /// pinned, and the record stays.
    #[test]
    fn failed_detach_keeps_frames_pinned() {
        let c = dma_setup();
        let dev = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let (ptask, peer, pdev) = peer_with_device_ref(&c, dev);
        let pfr = frame_of(&c, ptask, peer);
        let pmap = c.call_as(
            ptask,
            peer,
            abi::SYS_DMA_MAP,
            [pdev, abi::CAP_KIND_REF, pfr, abi::CAP_KIND_OWNED, RW, 0],
        );
        assert_eq!(decode_error(pmap), None);
        let pframe = mapped_frames(&c, peer)[0];
        c.obs.lock().fail_detach = true;
        assert_eq!(c.retire(c.pid), DeadDma { devices: 0, mappings: 0, stuck: 1 });
        assert!(c.dma.mappings.maps_frame(pframe));
        assert_eq!(c.env.unmap.site_count(pframe), 1);
        assert!(!c.obs.lock().domains[0].1.lock().retired);
        assert_eq!(c.obs.lock().domains[0].1.lock().entries.len(), 1);
        assert_eq!(c.dma.domains.lock().len(), 1);
        let dev_obj = c
            .env
            .procs
            .with_process(c.pid, |p| p.owned_object_ids::<DeviceKObj>())
            .unwrap()[0];
        assert!(c.dma.devices.get(dev_obj).is_some());
    }

    // ---------- Devices behind one bridge (2026-12-24) ----------

    /// 00:02.0 and 00:03.0 behind a bridge that signs 00:01.0, and 00:04.0
    /// that signs for itself: a driver for each.
    fn cards_behind_a_bridge() -> (DmaCtx, [usize; 3]) {
        let c = dma_setup();
        c.obs.lock().behind = [(0x0010, 0x0008), (0x0018, 0x0008)].to_vec();
        // The bridge is no obstacle to registering what is there.
        let caps = [0x0010, 0x0018, 0x0020]
            .map(|bdf| c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, bdf, 0, 0, 0]));
        (c, caps)
    }

    fn attach(dev: usize) -> (usize, [usize; 6]) {
        (abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0])
    }

    fn message(dev: usize) -> (usize, [usize; 6]) {
        (abi::SYS_MSI_ALLOC, [dev, abi::CAP_KIND_OWNED, abi::MSI_CPU_DEFAULT, 0, 0, 0])
    }

    #[test]
    fn devices_the_iommu_cannot_tell_apart_go_to_one_driver() {
        let (c, [one, two, other]) = cards_behind_a_bridge();
        let refused = |(number, args)| assert_eq!(c.err(number, args), dma_code::DMA_GROUP_BUSY);
        let fine = |(number, args)| _ = c.ok(number, args);
        fine(attach(one));
        refused(attach(two));
        refused(message(two));
        fine(attach(other));
        fine(message(other));
        fine(message(one));
        assert_eq!(c.obs.lock().domains.len(), 2);
        // Nothing of the refused calls is left: no line is taken.
        assert_eq!(c.obs.lock().lines.len(), 2);
        assert_eq!(c.dma.msi.owners.lock().len(), 2);

        // The domain is gone, the interrupt line is not.
        let obj = |cap| {
            c.env
                .procs
                .with_process(c.pid, |p| {
                    crate::cap::resolve_in_process::<_, DeviceKObj>(p, cap, CapKind::Owned, Rights::MAP).unwrap()
                })
                .unwrap()
        };
        let first = obj(one);
        c.dma.retire_device(&c.env.unmap, first, &mut |_| {}).unwrap();
        refused(attach(two));
        let line = c.obs.lock().lines.iter().find(|l| l.1 == 0x0010).unwrap().0;
        assert!(c.dma.msi.take(line));
        c.dma.retire_line(line, || {}).unwrap();
        fine(message(two));
        fine(attach(two));
        // The other way round now.
        let again = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        refused(attach(again));
        refused(message(again));
    }

    #[test]
    fn a_line_alone_holds_the_group() {
        let (c, [one, two, _]) = cards_behind_a_bridge();
        c.ok(message(one).0, message(one).1);
        assert_eq!(c.err(attach(two).0, attach(two).1), dma_code::DMA_GROUP_BUSY);
        // The bridges above changed: what is programmed still counts.
        c.obs.lock().behind.clear();
        c.ok(attach(one).0, attach(one).1);
        assert_eq!(c.dma.domains.lock()[0].1.who.ids(), [0x0010, 0x0008]);
    }

    #[test]
    fn a_failed_attach_gives_the_group_back_unless_the_device_may_be_in() {
        let (c, [one, two, _]) = cards_behind_a_bridge();
        c.obs.lock().fail_attach = Some(IommuError::OutOfMemory.into());
        assert_eq!(c.err(attach(one).0, attach(one).1), dma_code::DMA_IOMMU);
        assert!(c.dma.claims.lock().is_empty());
        c.obs.lock().fail_attach = Some(AttachFailed { why: IommuError::NotFlushed, may_be_in: true });
        assert_eq!(c.err(attach(one).0, attach(one).1), dma_code::DMA_IOMMU);
        // An attempt that did not get as far says nothing of that one.
        c.obs.lock().fail_attach = Some(IommuError::OutOfMemory.into());
        assert_eq!(c.err(attach(one).0, attach(one).1), dma_code::DMA_IOMMU);
        c.obs.lock().fail_attach = None;
        assert_eq!(c.err(attach(two).0, attach(two).1), dma_code::DMA_GROUP_BUSY);
        // Its own next attempt may succeed.
        c.ok(attach(one).0, attach(one).1);
    }

    #[test]
    fn a_line_its_device_may_still_raise_is_given_to_no_one() {
        let (c, [one, two, other]) = cards_behind_a_bridge();
        let first = || IrqId::new(MSI_IRQ_BASE);
        c.obs.lock().fail_line = Some(MsiError::Unsupported);
        assert_eq!(c.err(message(one).0, message(one).1), dma_code::MSI_NOT_ALLOCATED);
        assert!(c.dma.claims.lock().is_empty());
        assert_eq!(*c.dma.msi.free.lock(), [first().as_u32()]);

        c.obs.lock().fail_line = Some(MsiError::NotConfirmed);
        assert_eq!(c.err(message(one).0, message(one).1), dma_code::MSI_NOT_ALLOCATED);
        c.obs.lock().fail_line = None;
        assert!(c.dma.msi.free.lock().is_empty() && c.dma.msi.owners.lock().is_empty());
        c.ok(message(other).0, message(other).1);
        assert_ne!(c.obs.lock().lines[0].0, first());
        assert_eq!(c.err(message(two).0, message(two).1), dma_code::DMA_GROUP_BUSY);
    }

    #[test]
    fn a_detach_that_failed_keeps_the_group() {
        let (c, [one, two, _]) = cards_behind_a_bridge();
        c.ok(attach(one).0, attach(one).1);
        c.obs.lock().fail_detach = true;
        let obj = c.dma.domains.lock()[0].0;
        assert!(c.dma.retire_device(&c.env.unmap, obj, &mut |_| {}).is_err());
        assert_eq!(c.err(attach(two).0, attach(two).1), dma_code::DMA_GROUP_BUSY);
        c.obs.lock().fail_detach = false;
        c.dma.retire_device(&c.env.unmap, obj, &mut |_| {}).unwrap();
        c.ok(attach(two).0, attach(two).1);
    }

    // ---------- A client's memory under a driver's device (2026-12-22) ----------

    /// A client in the root group owns a range; the driver (`c.pid`) got
    /// a reference to it and maps it for its device. Returns the range's
    /// id, the driver's mapping, and the client.
    fn client_buffer(c: &DmaCtx) -> (usize, usize, ProcessId) {
        let dev = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let (vm, _) = crate::mock::MockVm::new(0);
        let client = c.env.procs.create(Process::with_vm_and_group(vm, c.env.root_group)).unwrap();
        let task = c.env.spawn_running(client, 10);
        let buffer = CapId::<FrameRangeKObj>::new(system_types::task::cap_handle_index(frame_of(c, task, client)));
        let rights = Rights::READ.union(Rights::WRITE).union(Rights::MAP);
        let (frame_obj, lent) = c
            .env
            .procs
            .with_two_processes(client, c.pid, |from, to| {
                let lent = Process::grant_reference::<FrameRangeKObj>(buffer, from, to, rights, None);
                (from.owned_cap(buffer).unwrap().object_id(), lent.unwrap().handle())
            })
            .unwrap();
        let map = c.ok(abi::SYS_DMA_MAP, [dev, abi::CAP_KIND_OWNED, lent, abi::CAP_KIND_REF, RW, 0]);
        (frame_obj, map, client)
    }

    /// The client's end as `kill.rs` does it (`retire_dead_frames`).
    fn kill_client(c: &DmaCtx, client: ProcessId) {
        let gone = c.env.procs.destroy(client).unwrap();
        for oid in gone.owned_object_ids::<FrameRangeKObj>() {
            crate::cap::revoke_refs_of_dead_owner(&c.env.procs, FrameRangeKObj::OBJID, oid);
            let pages = c.env.frames.range_info(oid).map(|(_, p, _)| p as u64);
            let orphan = Orphan { frame: oid, group: gone.group(), pages };
            if !c.env.unmap.sweep(oid, system_types::unmap::Keep::All, orphan).orphaned {
                release(&c.env, &orphan);
            }
        }
    }

    fn charged(c: &DmaCtx) -> u64 {
        c.env.groups.record_of(c.env.root_group).unwrap().usage[system_types::task_group::TG_QUOTA_MEM]
    }

    /// The client dies while the device still uses its buffer: the
    /// frames stay taken as long as the device can write them, and then
    /// go back with their quota. They were lost for good before.
    #[test]
    fn a_dead_clients_buffer_goes_back_with_the_last_dma_mapping() {
        let c = dma_setup();
        let (frame_obj, map, client) = client_buffer(&c);
        assert_eq!((c.env.pages_state.lock().live.len(), charged(&c)), (1, 1));
        kill_client(&c, client);
        assert!(c.env.unmap.is_orphan(frame_obj));
        assert_eq!(
            (c.env.pages_state.lock().live.len(), charged(&c)),
            (1, 1),
            "the device may still write it"
        );
        c.ok(abi::SYS_DMA_UNMAP, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!((c.env.pages_state.lock().live.len(), charged(&c)), (0, 0));
        assert!(c.env.frames.range_info(frame_obj).is_none());
    }

    /// The same when the driver dies too, without unmapping anything.
    #[test]
    fn a_dead_clients_buffer_goes_back_with_the_device() {
        let c = dma_setup();
        let (_, _, client) = client_buffer(&c);
        kill_client(&c, client);
        assert_eq!(c.retire(c.pid), DeadDma { devices: 1, mappings: 1, stuck: 0 });
        assert_eq!((c.env.pages_state.lock().live.len(), charged(&c)), (0, 0));
        assert_eq!(c.env.unmap.total(), 0);
    }

    /// The driver goes first: the client's buffer is simply unmapped and
    /// stays the client's.
    #[test]
    fn a_live_clients_buffer_outlives_the_driver() {
        let c = dma_setup();
        let (frame_obj, _, client) = client_buffer(&c);
        c.retire(c.pid);
        assert_eq!(c.env.pages_state.lock().live.len(), 1);
        assert_eq!(c.env.unmap.site_count(frame_obj), 0);
        kill_client(&c, client);
        assert_eq!((c.env.pages_state.lock().live.len(), charged(&c)), (0, 0));
    }

    /// The IOMMU did not answer the flush after a map: the driver gets an
    /// error, but the device may see the range already, so neither the
    /// memory nor the bus addresses may be given to anyone else.
    #[test]
    fn an_unconfirmed_map_keeps_its_memory_until_the_device_goes() {
        let c = dma_setup();
        let dev = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let fr = c.seed_frame();
        c.obs.lock().after_map = Some(IommuError::NotFlushed);
        assert_eq!(
            c.err(abi::SYS_DMA_MAP, [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0]),
            dma_code::DMA_IOMMU
        );
        assert!(mapped_frames(&c, c.pid).is_empty());
        c.ok(abi::SYS_CAP_DESTROY_OWNED, [fr, 0, 0, 0, 0, 0]);
        assert_eq!(c.env.pages_state.lock().live.len(), 1, "the device may still reach it");
        // The next mapping gets other addresses.
        c.obs.lock().after_map = None;
        let other = c.seed_frame();
        c.ok(abi::SYS_DMA_MAP, [dev, abi::CAP_KIND_OWNED, other, abi::CAP_KIND_OWNED, RW, 0]);
        let maps = c.maps.lock().clone();
        assert_ne!(maps[0].0, maps[1].0);
        c.retire(c.pid);
        assert_eq!(c.env.pages_state.lock().live.len(), 1, "only the frame its owner still has");
    }

    /// A map the bridge refuses outright leaves nothing behind.
    #[test]
    fn a_refused_map_leaves_nothing_behind() {
        let c = dma_setup();
        let dev = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let fr = c.seed_frame();
        let map = [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0];
        c.obs.lock().after_map = Some(IommuError::OutOfMemory);
        assert_eq!(c.err(abi::SYS_DMA_MAP, map), dma_code::DMA_IOMMU);
        assert_eq!(c.env.unmap.total(), 0);
        c.obs.lock().domains[0].1.lock().entries.clear();
        c.obs.lock().after_map = None;
        c.ok(abi::SYS_DMA_MAP, map);
        let maps = c.maps.lock().clone();
        assert_eq!(maps[0].0, maps[1].0, "the addresses came back");
    }

    /// Ranges need not be a power of two long (a slice, a boot module):
    /// they are aligned to the next one.
    #[test]
    fn a_range_of_any_length_can_be_mapped() {
        let c = dma_setup();
        let dev = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let range = c.env.frames.seed(PhysicalAddress::new(0x4000_0000), 3).unwrap();
        let cap = c
            .env
            .procs
            .with_process(c.pid, |p| p.insert_owned::<FrameRangeKObj>(CapabilityData::new(range)).unwrap().handle())
            .unwrap();
        let map = c.ok(abi::SYS_DMA_MAP, [dev, abi::CAP_KIND_OWNED, cap, abi::CAP_KIND_OWNED, RW, 0]);
        let iova = c.ok(abi::SYS_DMA_ADDRESS, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(iova % 0x4000, 0);
        assert_eq!(c.maps.lock().as_slice(), [(iova as u64, 0x4000_0000, 0x3000)]);
    }

    /// What the bridge keeps for itself is never given to a mapping, and
    /// a part of it beyond a narrow device's reach is no reason to refuse
    /// the device.
    #[test]
    fn reserved_bus_addresses_are_skipped_and_may_lie_beyond_the_window() {
        let c = dma_setup();
        let dev = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        c.obs.lock().reserved = alloc::vec![(0xF_F000, 0x5000), (0xFEE0_0000, 0x10_0000)];
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 24, 0, 0, 0]);
        let fr = c.seed_frame();
        let map = c.ok(abi::SYS_DMA_MAP, [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0]);
        assert_eq!(c.ok(abi::SYS_DMA_ADDRESS, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0x10_4000);
    }

    #[test]
    fn dma_attach_clamps_the_arena_to_the_devices_address_width() {
        let c = dma_setup();
        let dev = c.ok(
            abi::SYS_DEVICE_REGISTER,
            [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0],
        );
        // A width the window's base already exceeds, and nonsense
        // widths, are refused rather than silently widened.
        for bits in [8usize, 20, 65, 1000] {
            assert_eq!(
                c.err(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, bits, 0, 0, 0]),
                crate::syserr::code::BAD_ARGUMENT,
                "{bits}"
            );
        }
        // 24 bits: the window shrinks to 16 MiB - 1 MiB; every mapped
        // IOVA lands below the device's reach.
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 24, 0, 0, 0]);
        let fr = c.seed_frame();
        let map = c.ok(
            abi::SYS_DMA_MAP,
            [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0],
        );
        let iova = c.ok(abi::SYS_DMA_ADDRESS, [map, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert!((iova as u64) < 1 << 24, "IOVA {iova:#x} within 24 bits");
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

    // ---------- Аудит памяти 2026-12-19 (падение = ошибка ядра) ----------

    fn audit_mapped() -> (DmaCtx, usize, usize) {
        let c = dma_setup();
        let dev = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        let fr = c.seed_frame();
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let map = c.ok(abi::SYS_DMA_MAP, [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0]);
        (c, fr, map)
    }

    fn audit_check(c: &DmaCtx, what: &str) {
        let device_maps = c.maps.lock().len();
        let live = c.env.pages_state.lock().live.len();
        assert!(device_maps == 0 || live == 1, "{what}: у устройства отображений {device_maps}, живых кадров {live}");
    }

    #[test]
    fn audit_destroy_owned_frame_under_live_dma() {
        let (c, fr, _) = audit_mapped();
        let _ = c.call(abi::SYS_CAP_DESTROY_OWNED, [fr, 0, 0, 0, 0, 0]);
        audit_check(&c, "CAP_DESTROY_OWNED");
    }

    #[test]
    fn audit_revoke_frame_under_live_dma() {
        let (c, fr, _) = audit_mapped();
        let _ = c.call(abi::SYS_CAP_REVOKE, [fr, 0, 0, 0, 0, 0]);
        audit_check(&c, "CAP_REVOKE");
    }

    /// Снятие капа мапы общим путём (не DMA_UNMAP) обязано рвать мапу.
    #[test]
    fn audit_destroying_a_mapping_cap_unmaps() {
        let (c, _, map) = audit_mapped();
        c.ok(abi::SYS_CAP_DESTROY_OWNED, [map, 0, 0, 0, 0, 0]);
        assert_eq!(c.maps.lock().len(), 0, "кап мапы снят, устройство всё ещё пишет в кадр");
    }

    #[test]
    fn a_frame_stays_pinned_until_unmap_invalidation_succeeds() {
        for fail in [false, true] {
            let (c, _, map) = audit_mapped();
            let object_id = c.env.procs.with_process_ref(c.pid, |p| {
                let id = CapId::<DmaMappingKObj>::new(system_types::task::cap_handle_index(map));
                p.owned_cap(id).unwrap().object_id()
            }).unwrap();
            let dma = Arc::new(c.dma);
            let record = dma.mappings.get(object_id).unwrap();
            let weak = Arc::downgrade(&dma);
            c.obs.lock().complete_unmap = Some(Box::new(move || {
                let dma = weak.upgrade().unwrap();
                assert!(dma.mappings.maps_frame(record.frame_obj));
                if fail { Err(IommuError::NotSupported) } else { Ok(()) }
            }));

            let owner_lives = &mut |o| panic!("{o:?} has an owner");
            assert!(dma.retire_mapping(&c.env.unmap, object_id, owner_lives));
            assert_eq!(c.env.unmap.site_count(record.frame_obj), usize::from(fail));
            assert_eq!(dma.mappings.maps_frame(record.frame_obj), fail);
            assert_eq!(dma.mappings.get(object_id).is_some(), fail);
        }
    }

    /// Кап кадра только на чтение не даёт устройству права записи.
    #[test]
    fn audit_dma_write_needs_write_on_the_frame_cap() {
        let c = dma_setup();
        let dev = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        let fr = c.seed_frame();
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let ro = Rights::READ.union(Rights::MAP).bits() as usize;
        let r = c.ok(abi::SYS_CAP_MINT, [fr, abi::CAP_KIND_OWNED, ro, 0, 0, 0]);
        let v = c.call(abi::SYS_DMA_MAP, [dev, abi::CAP_KIND_OWNED, r, abi::CAP_KIND_REF, RW, 0]);
        assert!(decode_error(v).is_some(), "DMA_MAP на запись прошёл по капу READ|MAP");
    }

    /// audit: the owner gives up a frame a device still maps.
    #[test]
    fn audit_dropping_a_dma_mapped_frame_does_not_recycle_it() {
        let c = dma_setup();
        let dev = c.ok(abi::SYS_DEVICE_REGISTER, [c.ecam_cap, abi::CAP_KIND_OWNED, 0x0010, 0, 0, 0]);
        c.ok(abi::SYS_DMA_ATTACH, [dev, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let fr = c.seed_frame();
        c.ok(abi::SYS_DMA_MAP, [dev, abi::CAP_KIND_OWNED, fr, abi::CAP_KIND_OWNED, RW, 0]);
        let frame_obj = mapped_frames(&c, c.pid)[0];
        let phys = c.env.frames.range_info(frame_obj).unwrap().0;
        let dropped = c.call(abi::SYS_CAP_DESTROY_OWNED, [fr, 0, 0, 0, 0, 0]);
        let still_mapped = c.obs.lock().domains[0].1.lock().entries.iter().any(|e| e.2 == phys.as_usize() as u64);
        assert!(
            !still_mapped || c.env.frames.range_info(frame_obj).is_some(),
            "destroy={:?}: frame {phys:?} went back to the pool, the device still reaches it",
            decode_error(dropped)
        );
    }
}
