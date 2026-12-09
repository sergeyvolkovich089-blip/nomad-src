//! DMA-подсистема ядра: парсинг DMAR/IVRS из RSDP, инициализация
//! VT-d (`arch_x86::iommu`) или AMD-Vi (`arch_x86::amd_iommu`) —
//! что найдёт ACPI, сборка [`DmaState`] поверх шова [`DmaBridge`].
//!
//! Boot-порядок: после таблиц ядра и arch-state (нужны UserFrames и
//! HHDM), до первого dispatch. Отсутствие IOMMU — НЕ фатал: ядро
//! работает, DMA-группа сисколлов отвечает `DMA_NO_IOMMU`
//! (полевые испытания юзерспейса не обязаны требовать VT-d).
//!
//! DMAR ищется по RSDP из BootInfo: загрузчик отдаёт физадрес
//! (`acpi_rsdp`), ядро само проходит XSDT (таблицы ACPI —
//! RESERVED-память прошивки, HHDM досягаем). Загрузчик MADT/HPET/MCFG
//! уже распарсил — DMAR оставлен ядру, чтобы не расширять BootInfo
//! v2 под одну таблицу.
//!
//! Инвалидации: `Vtd` — единственный владелец QI-очередей юнитов
//! (мьютекс на юниты), поэтому `map_domain`/`unmap_domain` —
//! типизированные методы `Vtd`; трейт-слой system_impl работает через
//! мост, который содержит `&'static Vtd`.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;

use arch_x86::amd_iommu::AmdVi;
use arch_x86::iommu::Vtd;
use arch_x86::state::HhdmView;
use amd_iommu::ivrs::IvrsTable;
use intel_iommu::dmar::{DeviceScope, DmarTable, RemapStruct, ScopeType};

use system_impl::dma::{DmaBridge, DmaState};
use system_types::traits::iommu::{
    DeviceId, DmaAddress, DmaFlags, IommuBackend, IommuDomain, IommuError,
};
use system_types::traits::irq::CpuId;
use system_types::traits::msix::{MsiController, MsiError, MsiMessage};
use system_types::traits::vm::{PageSize, PhysicalAddress, SystemPageAllocator};

/// Вектор IDT для не-MSI сообщений за IR. Занимает слот 0x41: стабильные
/// векторы ядра — #DB 0x01..#PF 0x0E, IRQ-зона начинается с 0x40
/// (WAKE_IPI_VECTOR = 0xFB). Линии домена MSI (шаг 25) пишутся СВОИМИ
/// векторами пула 0x50..0xAF (`arch_x86::irq::msi_vector`) — вектор
/// опознаёт линию на приёме; 0x41 остался не-MSI источникам за IR.
/// Обвязка «кто из юзерспейса зовёт alloc/free по линии» — сисколлы
/// MSI_ALLOC/MSI_FREE (см. traits/msix.rs).
pub const IRQ_VECTOR: u8 = 0x41;

/// Хост инвалидаций домена после map/unmap (у Vtd и AmdVi сигнатуры
/// совпадают; мост держит конкретный тип за dyn).
trait FlushHost {
    fn flush_map(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize)
        -> Result<(), IommuError>;
    fn flush_unmap(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize)
        -> Result<(), IommuError>;
}

#[derive(Clone, Copy)]
enum RmrrTarget {
    Endpoint(u16),
    BusRange(u8, u8),
}

impl RmrrTarget {
    fn contains(self, device: DeviceId) -> bool {
        let id = device.as_u32();
        if id > u16::MAX as u32 {
            return false;
        }
        match self {
            Self::Endpoint(bdf) => id == u32::from(bdf),
            Self::BusRange(first, last) => (first..=last).contains(&((id >> 8) as u8)),
        }
    }
}

#[derive(Clone, Copy)]
struct RmrrMapping {
    target: RmrrTarget,
    base: u64,
    len: u64,
}

/// Resolve a DMAR PCI path. Intermediate entries and sub-hierarchy
/// endpoints are bridges; their secondary bus numbers come from ECAM.
fn rmrr_target(
    scope: DeviceScope<'_>,
    ecam: system_impl::dma::EcamWindow,
    mut bridge_buses: impl FnMut(u8, u8, u8) -> Option<(u8, u8)>,
) -> Option<RmrrTarget> {
    if scope.path.is_empty() || scope.path.len() % 2 != 0 {
        return None;
    }
    let mut bus = scope.bus;
    let mut path = scope.path_pairs().peekable();
    while let Some((device, function)) = path.next() {
        if device >= 32 || function >= 8 || !(ecam.bus_lo..=ecam.bus_hi).contains(&bus) {
            return None;
        }
        if path.peek().is_none() {
            return match scope.ty {
                ScopeType::PciEndpoint => Some(RmrrTarget::Endpoint(
                    (u16::from(bus) << 8) | (u16::from(device) << 3) | u16::from(function),
                )),
                ScopeType::PciSubhierarchy => {
                    let (secondary, subordinate) = bridge_buses(bus, device, function)?;
                    (secondary != 0 && secondary <= subordinate && subordinate <= ecam.bus_hi)
                        .then_some(RmrrTarget::BusRange(secondary, subordinate))
                }
                _ => None,
            };
        }
        let (secondary, subordinate) = bridge_buses(bus, device, function)?;
        if secondary == 0 || secondary > subordinate || secondary > ecam.bus_hi {
            return None;
        }
        bus = secondary;
    }
    None
}

fn rmrr_mappings(
    dmar: &DmarTable<'_>,
    ecam: Option<system_impl::dma::EcamWindow>,
) -> Result<Vec<RmrrMapping>, &'static str> {
    let mut mappings = Vec::new();
    for structure in dmar.structs() {
        let RemapStruct::Rmrr(region) = structure else { continue };
        // This kernel represents PCI requesters by a segment-0 BDF.
        if region.segment() != 0 {
            return Err("DMAR: RMRR PCI segment unsupported");
        }
        let ecam = ecam.ok_or("DMAR: RMRR needs ECAM")?;
        let end = region.limit().checked_add(1).ok_or("DMAR: RMRR limit overflow")?;
        if region.base() & 4095 != 0 || end & 4095 != 0 || end <= region.base()
            || end > usize::MAX as u64
        {
            return Err("DMAR: invalid RMRR span");
        }
        let mut scopes = 0;
        for scope in region.scopes() {
            if !matches!(scope.ty, ScopeType::PciEndpoint | ScopeType::PciSubhierarchy) {
                return Err("DMAR: unsupported RMRR scope");
            }
            // HHDM maps RAM, not the ECAM MMIO window. A bridge path
            // requires an explicit kernel ECAM mapping; refuse the
            // platform until that exists instead of dereferencing a
            // physical MMIO address through HHDM.
            let target = rmrr_target(scope, ecam, |_, _, _| None)
                .ok_or("DMAR: unresolved RMRR PCI scope")?;
            mappings.push(RmrrMapping { target, base: region.base(), len: end - region.base() });
            scopes += 1;
        }
        if scopes == 0 {
            return Err("DMAR: RMRR without device scope");
        }
    }
    Ok(mappings)
}

#[cfg(test)]
mod rmrr_tests {
    use super::*;

    const ECAM: system_impl::dma::EcamWindow = system_impl::dma::EcamWindow {
        base: 0xe000_0000, pages: 256 * 256, bus_lo: 0, bus_hi: 255,
    };

    #[test]
    fn endpoint_and_bridge_scopes_resolve_to_requesters() {
        let endpoint = DeviceScope {
            ty: ScopeType::PciEndpoint, bus: 0, enumeration_id: 0,
            flags: 0, path: &[20, 0],
        };
        let target = rmrr_target(endpoint, ECAM, |_, _, _| None).unwrap();
        assert!(target.contains(DeviceId::new(20 << 3)));
        assert!(!target.contains(DeviceId::new(21 << 3)));

        let behind_bridge = DeviceScope { path: &[1, 0, 4, 0], ..endpoint };
        let target = rmrr_target(behind_bridge, ECAM, |bus, dev, _| {
            (bus == 0 && dev == 1).then_some((2, 2))
        }).unwrap();
        assert!(target.contains(DeviceId::new((2 << 8) | (4 << 3))));

        let hierarchy = DeviceScope {
            ty: ScopeType::PciSubhierarchy, path: &[1, 0], ..endpoint
        };
        let target = rmrr_target(hierarchy, ECAM, |_, _, _| Some((2, 5))).unwrap();
        assert!(target.contains(DeviceId::new((4 << 8) | (7 << 3))));
        assert!(!target.contains(DeviceId::new(6 << 8)));
    }

    #[test]
    fn malformed_or_unresolved_scope_is_refused() {
        let scope = DeviceScope {
            ty: ScopeType::PciEndpoint, bus: 0, enumeration_id: 0,
            flags: 0, path: &[1, 0, 4, 0],
        };
        assert!(rmrr_target(scope, ECAM, |_, _, _| None).is_none());
        assert!(rmrr_target(DeviceScope { path: &[32, 0], ..scope }, ECAM,
            |_, _, _| None).is_none());
    }
}

impl FlushHost for Vtd {
    fn flush_map(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize) -> Result<(), IommuError> {
        self.flush_domain_after_map(domain, iova, len)
    }
    fn flush_unmap(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize) -> Result<(), IommuError> {
        self.flush_domain_after_unmap(domain, iova, len)
    }
}

impl FlushHost for AmdVi {
    fn flush_map(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize) -> Result<(), IommuError> {
        self.flush_domain_after_map(domain, iova, len)
    }
    fn flush_unmap(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize) -> Result<(), IommuError> {
        self.flush_domain_after_unmap(domain, iova, len)
    }
}

/// Мост DmaBridge -> бэкенд (VT-d или AMD-Vi).
///
/// Домены создаёт бэкенд (типизированные VtdDomain/AmdDomain с DID);
/// стирание типа происходит здесь, для map/unmap мост зовёт
/// FlushHost — он же гонит инвалидации командного интерфейса.
///
/// Шаг 25: мост — единственный держатель таблицы «логический CPU →
/// APIC ID» (из BootInfo.cpus): бэкенды ждут ФИЗИЧЕСКИЙ APIC ID (Vtd
/// пишет его в destination IRTE; xAPIC-режим). Без записи в таблице —
/// идентичность (QEMU: apic_id == номеру ядра для малых счётов).
struct BackendBridge<B: FlushHost + IommuBackend + MsiController + 'static> {
    backend: &'static B,
    /// Логический CPU → APIC ID (индекс = номер ядра).
    apic: &'static [u64],
    rmrr: Vec<RmrrMapping>,
}

impl<B: FlushHost + IommuBackend + MsiController + 'static> BackendBridge<B> {
    /// Физический APIC ID логического ядра (маршрут доставки MSI).
    fn apic_of(&self, cpu: CpuId) -> CpuId {
        let idx = cpu.as_u32() as usize;
        match self.apic.get(idx) {
            Some(apic) => CpuId::new(*apic as u32),
            // CPU вне таблицы (bootinfo короче): идентичность — как
            // прежнее поведение Vtd (cpu как APIC ID).
            None => cpu,
        }
    }
}

impl<B: FlushHost + IommuBackend + MsiController + 'static> DmaBridge for BackendBridge<B> {
    fn manages(&self, dev: DeviceId) -> bool {
        self.backend.manages(dev)
    }

    fn attach_new_domain(&self, dev: DeviceId) -> Result<Box<dyn IommuDomain + Send>, IommuError> {
        let mut domain = self.backend.new_domain()?;
        for region in self.rmrr.iter().filter(|r| r.target.contains(dev)) {
            for offset in (0..region.len).step_by(4096) {
                let address = region.base + offset;
                let iova = DmaAddress::new(address as usize);
                if let Some((phys, flags)) = domain.translate(iova) {
                    if phys.as_usize() as u64 != address
                        || !flags.contains(DmaFlags::READ | DmaFlags::WRITE)
                    {
                        return Err(IommuError::AlreadyMapped);
                    }
                    continue;
                }
                domain.map(iova, PhysicalAddress::new(address as usize), 4096,
                    PageSize::Kb4, DmaFlags::READ | DmaFlags::WRITE)?;
            }
            self.backend.flush_map(&*domain, DmaAddress::new(region.base as usize), region.len as usize)?;
        }
        self.backend.attach(dev, &mut *domain)?;
        Ok(domain)
    }

    fn reserved_ranges(&self, dev: DeviceId) -> Vec<(u64, u64)> {
        let (window, len) = self.iova_window();
        let start = window.as_usize() as u64;
        let end = start + len as u64;
        self.rmrr.iter().filter(|r| r.target.contains(dev)).filter_map(|r| {
            let first = r.base.max(start);
            let last = (r.base + r.len).min(end);
            (first < last).then_some((first, last - first))
        }).collect()
    }

    fn map(
        &self,
        domain: &mut dyn IommuDomain,
        iova: DmaAddress,
        phys: PhysicalAddress,
        len: usize,
        flags: DmaFlags,
    ) -> Result<(), IommuError> {
        domain.map(iova, phys, len, PageSize::Kb4, flags)?;
        // IOTLB-инвалидация домена: типизированный путь бэкенда.
        self.backend.flush_map(domain, iova, len)
    }

    fn unmap(
        &self,
        domain: &mut dyn IommuDomain,
        iova: DmaAddress,
        len: usize,
    ) -> Result<PhysicalAddress, IommuError> {
        let phys = domain.unmap(iova, len)?;
        self.backend.flush_unmap(domain, iova, len)?;
        Ok(phys)
    }

    fn iova_window(&self) -> (DmaAddress, usize) {
        (DmaAddress::new(0x1000), 1 << 47)
    }

    fn detach(&self, dev: DeviceId, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        // Context (VT-d: + context-cache invalidation; AMD-Vi: DTE V=0),
        // then the domain's IOTLB and paging-structure caches — both
        // synchronous (QI wait / completion wait), so on return no
        // cached translation of the domain is left.
        self.backend.detach(dev)?;
        let (base, len) = self.iova_window();
        self.backend.flush_unmap(domain, base, len)
    }

    // ---------- Шаг 25: MSI-X ----------

    fn alloc_msi(
        &self,
        dev: DeviceId,
        irq: system_types::traits::irq::IrqId,
        cpu: Option<CpuId>,
    ) -> Result<MsiMessage, MsiError> {
        let dst = cpu.map(|c| self.apic_of(c));
        // SVT = ValidateSid по Requester ID устройства (BDF).
        self.backend
            .alloc_message_for(irq, dst, Some(dev.as_u32() as u16))
    }

    fn free_msi(&self, irq: system_types::traits::irq::IrqId) -> Result<(), MsiError> {
        self.backend.free_message(irq)
    }

    fn route_msi(
        &self,
        irq: system_types::traits::irq::IrqId,
        cpu: CpuId,
    ) -> Result<(), MsiError> {
        self.backend.route_message(irq, self.apic_of(cpu))
    }
}

/// Инициализация: DMAR/IVRS -> бэкенд -> DmaState. `Ok(None)` —
/// IOMMU нет (легальная платформа: DMA-группа сисколлов отвечает
/// отказом), `Err` — IOMMU есть, но не поднялся. `ecam` — окно из
/// видовой записи `BADGE_ECAM` (гейт `DEVICE_REGISTER`, п.12;
/// None — запись не найдена: динамическая регистрация закрыта,
/// seed-путь per-BDF работает). `apic_ids` — таблица «логический
/// CPU → APIC ID» (BootInfo.cpus; MSI-маршрутизация шага 25).
/// Возвращает состояние и строку описания юнитов для boot-лога.
pub fn init(
    rsdp_phys: u64,
    pages: &'static dyn SystemPageAllocator,
    hhdm: HhdmView,
    ecam: Option<system_impl::dma::EcamWindow>,
    apic_ids: Vec<u64>,
) -> Result<Option<(DmaState, alloc::string::String)>, &'static str> {
    // Приоритет: DMAR (Intel) -> IVRS (AMD). Одновременное наличие
    // на x86-платформе не встречается; если firmware положила обе,
    // работает первая найденная. Таблица CPU→APIC публикуется сразу
    // (маршрутизация GSI живёт и без IOMMU — RoutedIntc).
    let apic: &'static [u64] = Box::leak(apic_ids.into_boxed_slice());
    crate::boot::APIC_IDS.call_once(|| apic);
    if let Some(dmar_bytes) = unsafe { find_table(rsdp_phys, hhdm, b"DMAR") } {
        let dmar = DmarTable::new(dmar_bytes).map_err(|_| "DMAR: битая таблица")?;
        let rmrr = rmrr_mappings(&dmar, ecam)?;
        let vtd = match Vtd::init(&dmar, pages, hhdm, IRQ_VECTOR) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("VT-d init: {e}");
                crate::boot::trace(&msg);
                return Err("VT-d: init отказал");
            }
        };
        let desc = vtd.describe();
        let vtd: &'static Vtd = Box::leak(Box::new(vtd));
        let bridge = BackendBridge {
            backend: vtd,
            apic,
            rmrr,
        };
        let state = DmaState::new(Box::new(bridge), ecam);
        return Ok(Some((state, desc)));
    }

    if let Some(ivrs_bytes) = unsafe { find_table(rsdp_phys, hhdm, b"IVRS") } {
        let ivrs = IvrsTable::new(ivrs_bytes).map_err(|_| "IVRS: битая таблица")?;
        let amd = match AmdVi::init(&ivrs, pages, hhdm, IRQ_VECTOR) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("AMD-Vi init: {e}");
                crate::boot::trace(&msg);
                return Err("AMD-Vi: init отказал");
            }
        };
        let desc = amd.describe();
        let amd: &'static AmdVi = Box::leak(Box::new(amd));
        let bridge = BackendBridge {
            backend: amd,
            apic,
            rmrr: Vec::new(),
        };
        let state = DmaState::new(Box::new(bridge), ecam);
        return Ok(Some((state, desc)));
    }

    Ok(None)
}

/// Найти таблицу ACPI по подписи (DMAR/IVRS/...): v2 -> XSDT (u64),
/// v1 -> RSDT (u32).
///
/// SAFETY: вызывающий гарантирует, что `rsdp_phys` — валидный RSDP из
/// BootInfo и HHDM покрывает все таблицы (boot-контракт: ram_top выше
/// любых ACPI-адресов; таблицы прошивки — RESERVED).
pub(crate) unsafe fn find_table<'a>(rsdp_phys: u64, hhdm: HhdmView, want: &[u8; 4]) -> Option<&'a [u8]> {
    // Edition 2024: unsafe-операции — только в явных unsafe-блоках.
    unsafe fn rd8(phys: u64, hhdm: HhdmView, off: usize) -> u8 {
        // SAFETY: см. контракт find_dmar.
        unsafe { core::ptr::read_volatile((hhdm.base() + phys as usize + off) as *const u8) }
    }
    unsafe fn rd32(phys: u64, hhdm: HhdmView, off: usize) -> u32 {
        // SAFETY: см. контракт find_dmar.
        unsafe { core::ptr::read_volatile((hhdm.base() + phys as usize + off) as *const u32) }
    }
    unsafe fn rd64(phys: u64, hhdm: HhdmView, off: usize) -> u64 {
        // SAFETY: см. контракт find_dmar.
        unsafe { core::ptr::read_volatile((hhdm.base() + phys as usize + off) as *const u64) }
    }

    // SAFETY: весь блок — чтение ACPI-таблиц по контракту find_dmar.
    unsafe {
        if rsdp_phys == 0 {
            return None;
        }
        for (i, b) in b"RSD PTR ".iter().enumerate() {
            if rd8(rsdp_phys, hhdm, i) != *b {
                return None;
            }
        }
        let revision = rd8(rsdp_phys, hhdm, 15);
        let mut entries = Vec::new();
        if revision >= 2 {
            let xsdt = rd64(rsdp_phys, hhdm, 24);
            let len = rd32(xsdt, hhdm, 4) as usize;
            if !(36..=0x1_0000).contains(&len) {
                return None;
            }
            for i in 0..(len - 36) / 8 {
                entries.push(rd64(xsdt, hhdm, 36 + i * 8));
            }
        } else {
            let rsdt = rd32(rsdp_phys, hhdm, 16) as u64;
            let len = rd32(rsdt, hhdm, 4) as usize;
            if !(36..=0x1_0000).contains(&len) {
                return None;
            }
            for i in 0..(len - 36) / 4 {
                entries.push(rd32(rsdt, hhdm, 36 + i * 4) as u64);
            }
        }
        for entry in entries {
            if entry == 0 {
                continue;
            }
            let sig = [
                rd8(entry, hhdm, 0),
                rd8(entry, hhdm, 1),
                rd8(entry, hhdm, 2),
                rd8(entry, hhdm, 3),
            ];
            if sig == *want {
                let len = rd32(entry, hhdm, 4) as usize;
                if !(48..=0x1_0000).contains(&len) {
                    return None;
                }
                let ptr = (hhdm.base() + entry as usize) as *const u8;
                // SAFETY: таблица прошивки — статичная (RESERVED).
                return Some(core::slice::from_raw_parts(ptr, len));
            }
        }
        None
    }
}
