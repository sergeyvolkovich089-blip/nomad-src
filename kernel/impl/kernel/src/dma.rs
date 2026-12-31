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
use arch_x86::ecam::Ecam;
use arch_x86::faults::PciConfig;
use arch_x86::ioapic::LineRemap;
use arch_x86::iommu::{Platform, Vtd};
use arch_x86::state::HhdmView;
use amd_iommu::ivrs::IvrsTable;
use intel_iommu::dmar::DmarTable;

use system_impl::dma::{AttachFailed, DmaBridge, DmaState};
use system_types::boot::{MemoryRegion, REGION_USABLE};
use system_types::requesters::{self, Requesters};
use system_types::traits::iommu::{
    DeviceId, DmaAddress, DmaFlags, IommuBackend, IommuDomain, IommuError,
};
use system_types::traits::irq::CpuId;
use system_types::traits::msix::{MsiController, MsiError, MsiMessage};
use system_types::traits::vm::{PageSize, PhysicalAddress, SystemPageAllocator};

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
/// Мост знает таблицу «логический CPU → APIC ID» (из BootInfo.cpus):
/// бэкенды направляют прерывания по физическому APIC ID.
struct BackendBridge<B: FlushHost + IommuBackend + MsiController + 'static> {
    backend: &'static B,
    /// Логический CPU → APIC ID (индекс = номер ядра).
    apic: &'static [u64],
    /// Where the bridges above a device are looked up. `None` — nowhere,
    /// and only the devices of bus 0 are known to have none.
    config: Option<Ecam>,
}

impl<B: FlushHost + IommuBackend + MsiController + 'static> BackendBridge<B> {
    /// Физический APIC ID логического ядра. Ядра, которого нет, не
    /// назначить: прерывания пропадали бы молча.
    fn apic_of(&self, cpu: CpuId) -> Result<CpuId, MsiError> {
        let apic = self.apic.get(cpu.as_u32() as usize).ok_or(MsiError::InvalidCpu)?;
        Ok(CpuId::new(*apic as u32))
    }
}

impl<B: FlushHost + IommuBackend + MsiController + 'static> DmaBridge for BackendBridge<B> {
    fn manages(&self, dev: DeviceId) -> bool {
        self.backend.manages(dev)
    }

    fn requesters(&self, dev: DeviceId) -> Result<Requesters, IommuError> {
        let mut who = match &self.config {
            Some(config) => config.requesters(dev).map_err(|_| IommuError::NotSupported)?,
            None if dev.as_u32() < 0x100 => Requesters::alone(dev),
            None => return Err(IommuError::NotSupported),
        };
        if let Some(alias) = self.backend.alias_of(dev) {
            who.also(alias).map_err(|_| IommuError::NotSupported)?;
        }
        Ok(who)
    }

    fn attach_new_domain(&self, who: Requesters) -> Result<Box<dyn IommuDomain + Send>, AttachFailed> {
        let mut domain = self.backend.new_domain(who)?;
        if let Err(why) = self.backend.attach(who, &mut *domain) {
            // The device may already walk the tables: they go back only
            // if it is certainly off them. Otherwise they stay allocated.
            let may_be_in =
                self.backend.detach(who).and_then(|()| self.backend.flush_domain(&*domain)).is_err();
            if !may_be_in {
                self.backend.retire_domain(domain);
            }
            return Err(AttachFailed { why, may_be_in });
        }
        Ok(domain)
    }

    fn reserved_ranges(
        &self,
        who: Requesters,
        each: &mut dyn FnMut(u64, u64) -> Result<(), IommuError>,
    ) -> Result<(), IommuError> {
        self.backend.reserved(who, each)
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

    fn detach(&self, who: Requesters, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        // Context (VT-d: + context-cache invalidation; AMD-Vi: the DTE
        // refuses), then the domain's IOTLB and paging-structure caches —
        // both synchronous (QI wait / completion wait), so on return no
        // cached translation of the domain is left.
        self.backend.detach(who)?;
        self.backend.flush_domain(domain)
    }

    fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>) {
        self.backend.retire_domain(domain);
    }

    // ---------- Шаг 25: MSI-X ----------

    fn alloc_msi(
        &self,
        who: Requesters,
        irq: system_types::traits::irq::IrqId,
        cpu: Option<CpuId>,
    ) -> Result<MsiMessage, MsiError> {
        self.backend.alloc_message(irq, self.apic_of(cpu.unwrap_or(CpuId::new(0)))?, who)
    }

    fn free_msi(&self, irq: system_types::traits::irq::IrqId) -> Result<(), MsiError> {
        self.backend.free_message(irq)
    }

    fn route_msi(
        &self,
        irq: system_types::traits::irq::IrqId,
        cpu: CpuId,
    ) -> Result<(), MsiError> {
        self.backend.route_message(irq, self.apic_of(cpu)?)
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
/// `memory` — карта памяти загрузчика, `ioapic_phys` — IO-APIC ядра.
/// Возвращает состояние, строку описания юнитов для boot-лога и, если
/// блок переназначает и линии IO-APIC, — того, кто это делает.
pub fn init(
    rsdp_phys: u64,
    pages: &'static dyn SystemPageAllocator,
    hhdm: HhdmView,
    ecam: Option<system_impl::dma::EcamWindow>,
    apic_ids: Vec<u64>,
    memory: &[MemoryRegion],
    ioapic_phys: u64,
) -> Result<(DmaState, alloc::string::String, Option<&'static dyn LineRemap>), &'static str> {
    // Приоритет: DMAR (Intel) -> IVRS (AMD). Одновременное наличие
    // на x86-платформе не встречается; если firmware положила обе,
    // работает первая найденная. Таблица CPU→APIC публикуется сразу
    // (её же читает маршрутизация GSI — RoutedIntc).
    let apic: &'static [u64] = Box::leak(apic_ids.into_boxed_slice());
    // SAFETY: the loader took the window from the MCFG; boot, no address
    // space of user space yet.
    let config = ecam.and_then(|w| unsafe { Ecam::new(w.base, w.bus_lo, w.bus_hi) }.ok());
    if config.is_none() {
        crate::boot::trace("pci: no configuration window, only the devices of bus 0 get DMA");
    }
    let ioapics = unsafe { find_table(rsdp_phys, hhdm, b"APIC") }.map_or(Vec::new(), madt_ioapics);
    if let Some(dmar_bytes) = unsafe { find_table(rsdp_phys, hhdm, b"DMAR") } {
        let dmar = DmarTable::new(dmar_bytes).map_err(|_| "DMAR: битая таблица")?;
        let platform = Platform {
            x2apic: arch_x86::apic::x2apic_already()
                || (arch_x86::apic::x2apic_possible() && !dmar.x2apic_opt_out()),
            ioapic: ioapics.iter().find(|a| a.1 == ioapic_phys).map(|a| a.0),
            // SAFETY: boot, one CPU, no driver yet.
            bridge_buses: &|bus, device, function| unsafe {
                arch_x86::dmar::bridge_buses(bus, device, function)
            },
            requesters: &|dev| {
                // SAFETY: as above.
                let config = unsafe { arch_x86::ioport::BootConfig::new() };
                let read = |bus, slot, offset| {
                    config.read(u16::from(bus) << 8 | u16::from(slot), offset as u8)
                };
                requesters::of_device(&read, (0, 0xFF), dev).ok()
            },
            ours: &|base, len| {
                memory.iter().any(|r| {
                    r.kind == REGION_USABLE && r.base < base + len && base < r.base + r.pages * 4096
                })
            },
        };
        let vtd = match Vtd::init(&dmar, pages, hhdm, &platform) {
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
        vtd.watch_faults(apic[0] as u32);
        let state = DmaState::new(Box::new(BackendBridge { backend: vtd, apic, config }), ecam);
        return Ok((state, desc, Some(vtd)));
    }

    if let Some(ivrs_bytes) = unsafe { find_table(rsdp_phys, hhdm, b"IVRS") } {
        let ivrs = IvrsTable::new(ivrs_bytes).map_err(|_| "IVRS: битая таблица")?;
        let ids: Vec<u8> = ioapics.iter().map(|a| a.0).collect();
        let mut amd = match AmdVi::init(&ivrs, pages, hhdm, &ids) {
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
        let lines = amd.take_ioapic(ioapics.iter().find(|a| a.1 == ioapic_phys).map(|a| a.0));
        let desc = alloc::format!("{} x2apic={} lines={}", amd.describe(), x2, lines);
        let amd: &'static AmdVi = Box::leak(Box::new(amd));
        // SAFETY: boot, one CPU, no driver yet.
        amd.watch_faults(apic[0] as u32, &unsafe { arch_x86::ioport::BootConfig::new() });
        let state = DmaState::new(Box::new(BackendBridge { backend: amd, apic, config }), ecam);
        return Ok((state, desc, lines.then_some(amd as &'static dyn LineRemap)));
    }

    // Fatal by design: without remapping no driver can do DMA, and a system
    // with no disk, network or USB is worse than a clear stop at boot.
    Err("IOMMU не найден (нет DMAR и IVRS): включите VT-d или AMD-Vi в прошивке")
}

/// `(ID, address)` of the IO-APICs a MADT declares (entry type 1: type,
/// length, ID, reserved, address, GSI base). AMD-Vi checks the IDs
/// against IVRS before it blocks the interrupts of driverless devices;
/// the DMAR names the requester of an IO-APIC by its ID.
fn madt_ioapics(madt: &[u8]) -> Vec<(u8, u64)> {
    let mut ids = Vec::new();
    // Header (36) + local APIC address (4) + flags (4).
    let mut at = 44;
    while at + 2 <= madt.len() {
        let (ty, len) = (madt[at], madt[at + 1] as usize);
        if len < 2 || at + len > madt.len() {
            break;
        }
        if ty == 1 && len >= 12 {
            let address = u32::from_le_bytes([madt[at + 4], madt[at + 5], madt[at + 6], madt[at + 7]]);
            ids.push((madt[at + 2], u64::from(address)));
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
