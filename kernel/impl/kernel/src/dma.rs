//! DMA-подсистема ядра: парсинг DMAR/IVRS из RSDP, инициализация
//! VT-d (`arch_x86::iommu`) или AMD-Vi (`arch_x86::amd_iommu`) —
//! что найдёт ACPI, сборка [`DmaState`] поверх шова [`DmaBridge`].
//!
//! Boot-порядок: после таблиц ядра и arch-state (нужны UserFrames и
//! HHDM), до первого dispatch. IOMMU обязателен: без него ядро
//! останавливается с паникой (решение 2026-12-19) — драйверы получают
//! DMA только через домены, обходного пути нет.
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
    /// Every translation of the domain, cached table entries included:
    /// what must precede [`IommuBackend::retire_domain`].
    fn flush_domain(&self, domain: &dyn IommuDomain) -> Result<(), IommuError>;
}

#[derive(Clone, Copy)]
enum RmrrTarget {
    Endpoint(u16),
    BusRange(u8, u8),
    /// AMD IVMD: DeviceID range of a segment (`None` — every segment).
    IdRange(Option<u16>, u16, u16),
}

impl RmrrTarget {
    fn contains(self, device: DeviceId) -> bool {
        let id = device.as_u32();
        match self {
            Self::IdRange(segment, first, last) => {
                segment.is_none_or(|s| u32::from(s) == id >> 16) && (first..=last).contains(&(id as u16))
            }
            _ if id > u16::MAX as u32 => false,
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
    /// Rights the firmware grants (RMRR: read+write; IVMD: by IR/IW).
    flags: DmaFlags,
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
            mappings.push(RmrrMapping { target, base: region.base(), len: end - region.base(), flags: DmaFlags::READ | DmaFlags::WRITE });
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
    fn flush_domain(&self, domain: &dyn IommuDomain) -> Result<(), IommuError> {
        self.flush_whole_domain(domain)
    }
}

impl FlushHost for AmdVi {
    fn flush_map(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize) -> Result<(), IommuError> {
        self.flush_domain_after_map(domain, iova, len)
    }
    fn flush_unmap(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize) -> Result<(), IommuError> {
        self.flush_domain_after_unmap(domain, iova, len)
    }
    fn flush_domain(&self, domain: &dyn IommuDomain) -> Result<(), IommuError> {
        self.flush_whole_domain(domain)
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
    /// Identity-maps the firmware's regions of `dev` into its new domain.
    fn map_firmware_regions(&self, dev: DeviceId, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        for region in self.rmrr.iter().filter(|r| r.target.contains(dev)) {
            for offset in (0..region.len).step_by(4096) {
                let address = region.base + offset;
                let iova = DmaAddress::new(address as usize);
                if let Some((phys, flags)) = domain.translate(iova) {
                    if phys.as_usize() as u64 != address || !flags.contains(region.flags) {
                        return Err(IommuError::AlreadyMapped);
                    }
                    continue;
                }
                domain.map(iova, PhysicalAddress::new(address as usize), 4096,
                    PageSize::Kb4, region.flags)?;
            }
            self.backend.flush_map(domain, DmaAddress::new(region.base as usize), region.len as usize)?;
        }
        Ok(())
    }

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
        let mut domain = self.backend.new_domain(dev)?;
        if let Err(e) = self.map_firmware_regions(dev, &mut *domain) {
            // No device has seen this domain.
            self.backend.retire_domain(domain);
            return Err(e);
        }
        if let Err(e) = self.backend.attach(dev, &mut *domain) {
            // The device may already walk the tables: they go back only
            // if it is certainly off them. Otherwise they stay allocated.
            if self.backend.detach(dev).is_ok() && self.backend.flush_domain(&*domain).is_ok() {
                self.backend.retire_domain(domain);
            }
            return Err(e);
        }
        Ok(domain)
    }

    fn reserved_ranges(
        &self,
        dev: DeviceId,
        each: &mut dyn FnMut(u64, u64) -> Result<(), IommuError>,
    ) -> Result<(), IommuError> {
        for &(base, len) in self.backend.untranslated() {
            each(base, len)?;
        }
        for region in self.rmrr.iter().filter(|r| r.target.contains(dev)) {
            each(region.base, region.len)?;
        }
        Ok(())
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
        // IOTLB-инвалидация домена: типизированный путь бэкенда. Отказ —
        // не откат: страницы уже в таблицах, и устройство могло их
        // увидеть (`NotFlushed` велит вызывающему держать память).
        self.backend.flush_map(domain, iova, len).map_err(|_| IommuError::NotFlushed)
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

    fn iova_window(&self, dev: DeviceId) -> (DmaAddress, usize) {
        self.backend.iova_window(dev)
    }

    fn detach(&self, dev: DeviceId, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        // Context (VT-d: + context-cache invalidation; AMD-Vi: the DTE
        // refuses), then the domain's IOTLB and paging-structure caches —
        // both synchronous (QI wait / completion wait), so on return no
        // cached translation of the domain is left.
        self.backend.detach(dev)?;
        self.backend.flush_domain(domain)
    }

    fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>) {
        self.backend.retire_domain(domain);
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

/// The register pages of every IOMMU unit the firmware names: `(base,
/// pages)`. The kernel's own devices — no claim may cover them.
pub fn unit_pages(rsdp_phys: u64, hhdm: HhdmView) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    // SAFETY: `init`'s contract — the loader's RSDP, tables in the HHDM.
    if let Some(dmar) = unsafe { find_table(rsdp_phys, hhdm, b"DMAR") }.and_then(|b| DmarTable::new(b).ok()) {
        for unit in dmar.drhd_units() {
            out.push((unit.register_base() & !0xFFF, unit.register_size().div_ceil(4096).max(1)));
        }
    }
    // SAFETY: as above.
    if let Some(ivrs) = unsafe { find_table(rsdp_phys, hhdm, b"IVRS") }.and_then(|b| IvrsTable::new(b).ok()) {
        for unit in ivrs.ivhd_units() {
            // The register block is 512 KiB when performance counters are
            // present; reserving all of it is harmless.
            out.push((unit.base_address() & !0xFFF, 128));
        }
    }
    out
}

/// Инициализация: DMAR/IVRS -> бэкенд -> DmaState. `Err` —
/// IOMMU нет или он не поднялся; boot падает с паникой. `ecam` — окно из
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
) -> Result<(DmaState, alloc::string::String), &'static str> {
    // Приоритет: DMAR (Intel) -> IVRS (AMD). Одновременное наличие
    // на x86-платформе не встречается; если firmware положила обе,
    // работает первая найденная. Таблица CPU→APIC публикуется сразу
    // (её же читает маршрутизация GSI — RoutedIntc).
    let apic: &'static [u64] = Box::leak(apic_ids.into_boxed_slice());
    if let Some(dmar_bytes) = unsafe { find_table(rsdp_phys, hhdm, b"DMAR") } {
        let dmar = DmarTable::new(dmar_bytes).map_err(|_| "DMAR: битая таблица")?;
        let rmrr = rmrr_mappings(&dmar, ecam)?;
        let vtd = match Vtd::init(&dmar, pages, hhdm, IRQ_VECTOR, arch_x86::apic::x2apic_possible()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("VT-d init: {e}");
                crate::boot::trace(&msg);
                return Err("VT-d: init отказал");
            }
        };
        // x2APIC only where the remapper takes 32-bit destinations.
        let x2 = arch_x86::apic::select_mode(vtd.eime());
        let desc = alloc::format!("{} x2apic={}", vtd.describe(), x2);
        let vtd: &'static Vtd = Box::leak(Box::new(vtd));
        let bridge = BackendBridge {
            backend: vtd,
            apic,
            rmrr,
        };
        let state = DmaState::new(Box::new(bridge), ecam);
        return Ok((state, desc));
    }

    if let Some(ivrs_bytes) = unsafe { find_table(rsdp_phys, hhdm, b"IVRS") } {
        let ivrs = IvrsTable::new(ivrs_bytes).map_err(|_| "IVRS: битая таблица")?;
        let ioapics = unsafe { find_table(rsdp_phys, hhdm, b"APIC") }.map_or(Vec::new(), madt_ioapic_ids);
        let amd = match AmdVi::init(&ivrs, pages, hhdm, IRQ_VECTOR, &ioapics) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("AMD-Vi init: {e}");
                crate::boot::trace(&msg);
                return Err("AMD-Vi: init отказал");
            }
        };
        // x2APIC only where every unit takes 32-bit destinations (XTSup +
        // GASup: 128-bit IRTEs); otherwise xAPIC (unless the firmware left
        // x2APIC on, which stays).
        let x2 = arch_x86::apic::select_mode(amd.x2apic_capable());
        let desc = alloc::format!("{} x2apic={}", amd.describe(), x2);
        let amd: &'static AmdVi = Box::leak(Box::new(amd));
        amd.watch_events();
        // IVMD regions stay mapped in a driver's domain too (as RMRR for
        // VT-d): attaching a driver must not cut the device off a
        // firmware buffer it is still using.
        let rmrr = arch_x86::amd_iommu::ivmd_regions(&ivrs)
            .into_iter()
            .map(|r| RmrrMapping {
                target: RmrrTarget::IdRange(r.segment, r.first, r.last),
                base: r.base,
                len: r.len,
                flags: r.rights,
            })
            .collect();
        let bridge = BackendBridge {
            backend: amd,
            apic,
            rmrr,
        };
        let state = DmaState::new(Box::new(bridge), ecam);
        return Ok((state, desc));
    }

    // Fatal by design: without remapping no driver can do DMA, and a system
    // with no disk, network or USB is worse than a clear stop at boot.
    Err("IOMMU не найден (нет DMAR и IVRS): включите VT-d или AMD-Vi в прошивке")
}

/// IDs of the IO-APICs a MADT declares (entry type 1: type, length, ID,
/// reserved, address, GSI base). AMD-Vi checks them against IVRS before
/// it blocks the interrupts of driverless devices.
fn madt_ioapic_ids(madt: &[u8]) -> Vec<u8> {
    let mut ids = Vec::new();
    // Header (36) + local APIC address (4) + flags (4).
    let mut at = 44;
    while at + 2 <= madt.len() {
        let (ty, len) = (madt[at], madt[at + 1] as usize);
        if len < 2 || at + len > madt.len() {
            break;
        }
        if ty == 1 && len >= 12 {
            ids.push(madt[at + 2]);
        }
        at += len;
    }
    ids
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
