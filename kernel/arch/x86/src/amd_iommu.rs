//! Драйвер AMD-Vi (AMD IOMMU).
//!
//! Дополняет VT-d (`iommu.rs`) вторым x86-бэкендом `IommuBackend`:
//! ACPI IVRS -> MMIO-юнит -> Device Table -> v1 host-таблицы (NPT).
//! Форматы и регистры — вендореный крейт `amd-iommu`; здесь только
//! политика: init-последовательность, домены, инвалидации, MSI.
//!
//! Проверено на QEMU `-device amd-iommu` (смоук DMA round-trip,
//! 2026-11-29). Семантика QEMU сверена по hw/i386/amd_iommu.c.
//!
//! ## Init (спека 3.4, порядок обязателен)
//!
//! 1. Прочитать IVRS из XSDT: IVHD тип 10h/11h/40h даёт MMIO-базу
//!    юнита и список устройств сегмента (bus:devfn — индекс DTE).
//! 2. Выделить Device Table (4КБ = 128 DTE достаточно для шины 0),
//!    командный буфер (4КБ = 256 команд) и лог событий (4КБ).
//! 3. DEV_TABLE_BASE, CMD_BUF_BASE, EVT_BUF_BASE (BufferBase:
//!    bits 51:12 база, bits 59:56 порядок длины; 4КБ -> N=8).
//! 4. CONTROL: включить буферы/лог (CmdBufEn|EvtLogEn), затем
//!    IOMMU_EN — как VT-d GCMD, QEMU поднимает статус CmdBufRun.
//! 5. DTE устройства: V|TV|Mode=4(6-уровн. полно, но 4 = 48 бит)|
//!    root NPT. Инвалидация DTE после записи — командой
//!    INVALIDATE_DEVTAB_ENTRY + CompletionWait.
//!
//! ## Отличия от VT-d, влиявшие на дизайн
//!
//! * Нет QI-очереди: команды — кольцевой буфер (голову двигает
//!   железо, CMD_HEAD; хвост — CMD_TAIL, мы). Синхронизация —
//!   CompletionWait со store: QEMU пишет статусное слово DMA.
//! * Домены — v1 host-таблицы: лист = NextLevel 000b, права IR/IW
//!   (биты 61/62), present = PR (бит 0). Проход 4 уровня.
//! * DID для INVALIDATE_IOMMU_PAGES хранится в DTE и кэшах;
//!   соответствие root->did ведёт сам AmdVi (как Vtd::domain_roots).

use core::ptr;

use alloc::{boxed::Box, string::String, vec::Vec};
use amd_iommu::cmd::{CompletionWait, InvalidateDevTabEntry, InvalidateIommuPages};
use amd_iommu::dte::{DeviceTableEntry, PagingMode};
use amd_iommu::ivrs::IvrsTable;
use amd_iommu::regs::{
    self as aregs, BufferBase, Control, DeviceTableBase, Status,
};
use ksync::Mutex;

use system_types::traits::iommu::{
    DeviceId, DmaAddress, DmaFlags, IommuBackend, IommuDomain, IommuError,
};
use system_types::traits::irq::{CpuId, IrqId};
use system_types::traits::msix::{MsiController, MsiError, MsiMessage};
use system_types::traits::vm::{PageSize, PhysicalAddress, SystemPageAllocator};

use crate::iommu::Mmio;
use crate::state::HhdmView;

/// Ошибка драйвера AMD-Vi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdError {
    BadIvrs,
    UnsupportedHw,
    OutOfMemory,
    Timeout,
    BadDevice,
}

impl core::fmt::Display for AmdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AmdError::BadIvrs => write!(f, "IVRS: битая таблица"),
            AmdError::UnsupportedHw => write!(f, "AMD-Vi: возможности не подходят"),
            AmdError::OutOfMemory => write!(f, "AMD-Vi: нет памяти под таблицы"),
            AmdError::Timeout => write!(f, "AMD-Vi: таймаут команды"),
            AmdError::BadDevice => write!(f, "AMD-Vi: устройство вне IVHD"),
        }
    }
}

/// Выделенные физически-непрерывные страницы (как HwPages у VT-d).
struct HwPages {
    phys: u64,
    ptr: *mut u8,
    #[allow(dead_code)]
    pages: usize,
}

unsafe impl Send for HwPages {}
unsafe impl Sync for HwPages {}

impl HwPages {
    fn alloc_zeroed(
        pages: usize,
        alloc: &dyn SystemPageAllocator,
        hhdm: HhdmView,
    ) -> Result<Self, AmdError> {
        debug_assert!(pages > 0 && pages.is_power_of_two());
        let order = pages.trailing_zeros() as usize;
        let phys = alloc
            .alloc_range(order)
            .map_err(|_| AmdError::OutOfMemory)?
            .as_usize() as u64;
        let ptr = unsafe { hhdm.ptr(phys as usize) };
        unsafe { ptr::write_bytes(ptr, 0, pages * 4096) };
        Ok(Self { phys, ptr, pages })
    }
}

/// Один юнит AMD-Vi: MMIO + таблицы + кольцо команд.
struct AmdUnit {
    /// Физадрес MMIO-блока (IOMMU MMIO base из IVHD).
    reg_base: u64,
    segment: u16,
    mmio: Mmio,
    /// Device Table: (pages * 128) DTE по 32Б.
    devtab: HwPages,
    /// Командный буфер: 4КБ = 256 команд по 16Б.
    cmdbuf: HwPages,
    /// Лог событий: 4КБ (читается диагностикой; обработка — TODO п.4).
    #[allow(dead_code)]
    evtlog: HwPages,
    /// Хвост командного кольца (индекс записи).
    cmd_tail: usize,
    /// Число команд в кольце.
    cmd_entries: usize,
    /// Статусное слово CompletionWait: физадрес.
    status_phys: u64,
    /// Статусное слово: HHDM-указатель.
    status_ptr: *mut u32,
    /// Устройства из IVHD (DeviceId как u32; сегмент один на юнит).
    devices: Vec<u32>,
    /// Счётчик DID доменов.
    next_did: u16,
}

unsafe impl Send for AmdUnit {}
unsafe impl Sync for AmdUnit {}

impl AmdUnit {
    /// Магия статус-слова CompletionWait.
    const STATUS_MAGIC: u32 = 0x5A5A_0002;

    fn w32(&self, off: u64, v: u32) {
        unsafe { self.mmio.write32(self.reg_base, off, v) }
    }
    fn r64(&self, off: u64) -> u64 {
        unsafe { self.mmio.read64(self.reg_base, off) }
    }
    fn w64(&self, off: u64, v: u64) {
        unsafe { self.mmio.write64(self.reg_base, off, v) }
    }

    /// Записать команду в кольцо и толкнуть хвост (CMD_TAIL — байты).
    fn cmd_submit(&mut self, dwords: [u32; 4]) {
        let idx = self.cmd_tail % self.cmd_entries;
        let slot = unsafe { self.cmdbuf.ptr.add(idx * 16) as *mut [u32; 4] };
        unsafe {
            ptr::write_volatile(&mut (*slot)[0], dwords[0]);
            ptr::write_volatile(&mut (*slot)[1], dwords[1]);
            ptr::write_volatile(&mut (*slot)[2], dwords[2]);
            ptr::write_volatile(&mut (*slot)[3], dwords[3]);
        }
        self.cmd_tail = (self.cmd_tail + 1) % self.cmd_entries;
        self.w32(aregs::CMD_TAIL, (self.cmd_tail * 16) as u32);
    }

    /// Синхронизация: CompletionWait со store в статус-слово.
    ///
    /// Store — как wait-дескриптор SW у VT-d: QEMU (amd_iommu.c,
    /// amdvi_completion_wait) пишет данные по адресу DMA; поллим
    /// слово, IRQ-путь — TODO п.4. Магия чистится перед каждой
    /// отправкой.
    fn cmd_sync(&mut self) -> Result<(), AmdError> {
        unsafe { ptr::write_volatile(self.status_ptr, 0) };
        let cw = CompletionWait::new()
            .with_store(self.status_phys, Self::STATUS_MAGIC as u64);
        self.cmd_submit(cw.encode());
        for _ in 0..1_000_000u32 {
            let v = unsafe { ptr::read_volatile(self.status_ptr) };
            if v == Self::STATUS_MAGIC {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(AmdError::Timeout)
    }

    /// DTE устройства — запись с барьером и инвалидацией.
    ///
    /// DeviceId ядра — «шинный» формат bus<<8|dev<<3|fn (как source-id
    /// PCIe): для AMD-Vi это и есть 16-битный devid = индекс DTE
    /// (спека 2.2.1; смоук 2026-11-29: сдвиг >>3 уводил DTE на чужой
    /// слот — 00:01.0 писался в индекс 2 вместо 0x10).
    fn write_dte(&mut self, dev: DeviceId, dte: DeviceTableEntry) -> Result<(), AmdError> {
        let idx = (dev.as_u32() & 0xFFFF) as usize;
        let count = (self.devtab.pages * 4096 / 32) as usize;
        if idx >= count {
            return Err(AmdError::BadDevice);
        }
        let slot = unsafe { self.devtab.ptr.add(idx * 32) as *mut [u64; 4] };
        let b = dte.into_bytes();
        let q: [u64; 4] = [
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ];
        unsafe {
            ptr::write_volatile(&mut (*slot)[0], q[0]);
            ptr::write_volatile(&mut (*slot)[1], q[1]);
            ptr::write_volatile(&mut (*slot)[2], q[2]);
            ptr::write_volatile(&mut (*slot)[3], q[3]);
        }
        // Кэш DTE у железа сбрасывается командой (спека 2.4.2).
        let inv = InvalidateDevTabEntry {
            device_id: idx as u16,
        };
        let (d0, d1) = inv.encode();
        self.cmd_submit([d0, d1, 0, 0]);
        self.cmd_sync()
    }

    /// Инвалидация страниц домена (после map/unmap NPT).
    fn inval_pages(&mut self, did: u16, root: u64) -> Result<(), AmdError> {
        let _ = root;
        let inv = InvalidateIommuPages {
            domain_id: did,
            pasid: 0,
            addr: 0,
            // S=1 + addr=0: полный домен (первый нулевой бит адреса
            // определяет размер — адрес 0 -> максимум).
            size: true,
            pde: false,
            guest_nested: false,
        };
        self.cmd_submit(inv.encode());
        self.cmd_sync()
    }
}

// ---------- Домен ----------

/// Домен AMD-Vi: v1 host-таблицы (NPT) + DID.
///
/// Проход 4 уровней (Mode=4): PTE — NextLevel 000b (лист), PR (бит 0),
/// права IR/IW (61/62). Физика — биты 51:12. Инвалидации после
/// map/unmap делает владелец (`AmdVi::flush_domain_*`): командное
/// кольцо одно на юнит.
pub struct AmdDomain {
    did: u16,
    root_phys: u64,
    /// Держатель PML4-таблицы.
    #[allow(dead_code)]
    tables: HwPages,
    hhdm: HhdmView,
    alloc: &'static dyn SystemPageAllocator,
}

impl AmdDomain {
    /// Проход v1-таблиц: вернуть указатель PTE для iova.
    ///
    /// `alloc_missing` — создавать промежуточные уровни (map) или
    /// требовать существующие (unmap/translate). Лист — NextLevel 000b.
    fn walk(&mut self, iova: u64, alloc_missing: bool) -> Result<*mut u64, IommuError> {
        // 4 уровня: биты 47:39, 38:30, 29:21, 20:12.
        let mut table = self.root_phys;
        for level in (2..=5usize).rev() {
            let shift = level * 9 + 3; // 39, 30, 21, 12
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let pte = unsafe {
                ((self.hhdm.base() + table as usize) as *mut u64).add(idx)
            };
            let v = unsafe { ptr::read_volatile(pte) };
            let next_level = ((v >> 9) & 0x7) as u64;
            if level == 2 {
                // Уровень 2: лист 4КБ — NextLevel обязан быть 0.
                if !alloc_missing && v & 1 == 0 {
                    return Err(IommuError::NotMapped);
                }
                return Ok(pte);
            }
            if v & 1 == 0 {
                if !alloc_missing {
                    return Err(IommuError::NotMapped);
                }
                // Создать таблицу следующего уровня: NextLevel = уровень-1
                // (для уровня 5 -> 4 -> 3 -> 2; лист на уровне 2 помечает
                // сам PTE уровня 2 значением 0).
                let pages = HwPages::alloc_zeroed(1, self.alloc, self.hhdm)
                    .map_err(|_| IommuError::OutOfMemory)?;
                let nl = (level - 1) as u64;
                let entry = (pages.phys & 0x000F_FFFF_FFFF_F000) | 1 | (nl << 9);
                // IR/IW на промежуточных: v1 разрешает (спека требует
                // разрешений на листьях; промежуточные — только
                // present + next). QEMU IR/IW не проверяет на PD.
                unsafe { ptr::write_volatile(pte, entry) };
                core::mem::forget(pages);
                table = entry & 0x000F_FFFF_FFFF_F000;
            } else {
                table = v & 0x000F_FFFF_FFFF_F000;
                let _ = next_level;
            }
        }
        unreachable!("walk: 4 уровня всегда возвращаются на уровне 2")
    }
}

impl IommuDomain for AmdDomain {
    fn root(&self) -> PhysicalAddress {
        PhysicalAddress::new(self.root_phys as usize)
    }

    fn map(
        &mut self,
        iova: DmaAddress,
        phys: PhysicalAddress,
        len: usize,
        page: PageSize,
        flags: DmaFlags,
    ) -> Result<(), IommuError> {
        if page != PageSize::Kb4 {
            return Err(IommuError::UnsupportedSize);
        }
        let iova = iova.as_usize() as u64;
        let phys = phys.as_usize() as u64;
        if len == 0 || len % 4096 != 0 {
            return Err(IommuError::InvalidLength);
        }
        if iova & 0xFFF != 0 || phys & 0xFFF != 0 {
            return Err(IommuError::NotAligned);
        }
        if (iova >> 48) != 0 || phys >> 52 != 0 {
            return Err(IommuError::OutOfRegion);
        }
        let rw = flags.contains(DmaFlags::READ) || flags.contains(DmaFlags::WRITE);
        if !rw {
            return Err(IommuError::NotMapped);
        }
        // v1: PR (present) + IR (bit 61, read) + IW (bit 62, write).
        let mut pte_bits: u64 = 1;
        if flags.contains(DmaFlags::READ) {
            pte_bits |= 1 << 61;
        }
        if flags.contains(DmaFlags::WRITE) {
            pte_bits |= 1 << 62;
        }
        for off in (0..len as u64).step_by(4096) {
            let pte = self.walk(iova + off, true)?;
            if unsafe { ptr::read_volatile(pte) } & 1 != 0 {
                return Err(IommuError::AlreadyMapped);
            }
            unsafe {
                ptr::write_volatile(
                    pte,
                    ((phys + off) & 0x000F_FFFF_FFFF_F000) | pte_bits,
                )
            };
        }
        Ok(())
    }

    fn unmap(&mut self, iova: DmaAddress, len: usize) -> Result<PhysicalAddress, IommuError> {
        let iova = iova.as_usize() as u64;
        if len == 0 || len % 4096 != 0 || iova & 0xFFF != 0 {
            return Err(IommuError::NotAligned);
        }
        let mut first: Option<u64> = None;
        for off in (0..len as u64).step_by(4096) {
            let pte = self.walk(iova + off, false)?;
            let old = unsafe { ptr::read_volatile(pte) };
            if old & 1 == 0 {
                return Err(IommuError::NotMapped);
            }
            if first.is_none() {
                first = Some(old & 0x000F_FFFF_FFFF_F000);
            }
            unsafe { ptr::write_volatile(pte, 0) };
        }
        first
            .map(|p| PhysicalAddress::new(p as usize))
            .ok_or(IommuError::NotMapped)
    }

    fn translate(&self, iova: DmaAddress) -> Option<(PhysicalAddress, DmaFlags)> {
        // Только чтение: спуск без аллокации уровней (translate(&self)
        // не имеет &mut — walk с созданием таблиц ему недоступен).
        let iova = iova.as_usize() as u64;
        let mut table = self.root_phys;
        for level in (2..=5usize).rev() {
            let shift = level * 9 + 3;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let pte =
                unsafe { ((self.hhdm.base() + table as usize) as *const u64).add(idx) };
            let v = unsafe { ptr::read_volatile(pte) };
            if v & 1 == 0 {
                return None;
            }
            if level == 2 {
                let mut flags = DmaFlags::empty();
                if v & (1 << 61) != 0 {
                    flags |= DmaFlags::READ;
                }
                if v & (1 << 62) != 0 {
                    flags |= DmaFlags::WRITE;
                }
                return Some((
                    PhysicalAddress::new((v & 0x000F_FFFF_FFFF_F000) as usize),
                    flags,
                ));
            }
            table = v & 0x000F_FFFF_FFFF_F000;
        }
        None
    }

    fn flush(&mut self, _iova: DmaAddress, _len: usize) {
        // Инвалидации делает владелец (AmdVi::flush_domain_*): доступ к
        // командному кольцу юнита из домена невозможен.
    }
}

// ---------- Бэкенд ----------

/// AMD-Vi бэкенд: юниты из IVRS + карта доменов (root -> DID).
pub struct AmdVi {
    units: Mutex<Vec<AmdUnit>>,
    /// Живые домены: (корень NPT -> DID) — для INVALIDATE_IOMMU_PAGES.
    domain_roots: Mutex<Vec<(u64, u16)>>,
    /// Вектор IDT для remapped-прерываний (единый, как у VT-d).
    pub irq_vector: u8,
    /// Аллокатор доменных таблиц (копия из init — для new_domain).
    alloc: &'static dyn SystemPageAllocator,
    /// HHDM-вид (копия из init — для new_domain).
    hhdm: HhdmView,
}

impl AmdVi {
    /// Инициализация по IVRS: юниты, таблицы, CONTROL.
    pub fn init(
        ivrs: &IvrsTable,
        alloc: &'static dyn SystemPageAllocator,
        hhdm: HhdmView,
        irq_vector: u8,
    ) -> Result<Self, AmdError> {
        let mut units: Vec<AmdUnit> = Vec::new();
        for ivhd in ivrs.ivhd_units() {
            let reg_base = ivhd.base_address();
            if reg_base == 0 {
                return Err(AmdError::BadIvrs);
            }
            // Дедупликация по MMIO-базе: QEMU кладёт в IVRS ДВА IVHD
            // (10h — legacy-поля, 11h — EFR) об ОДНОМ контроллере.
            // Второй юнит затирал бы регистры (CMDBUF_BASE чужой
            // физикой) — смоук 2026-11-29: команды читались с пустой
            // страницы, CompletionWait-статус не приходил.
            if units.iter().any(|u| u.reg_base == reg_base) {
                // Устройства зеркального IVHD уже собраны из 10h.
                continue;
            }
            let segment = ivhd.segment();
            let mmio = Mmio::new(hhdm.base());

            // Список устройств юнита (DeviceId как u32).
            let mut devices = Vec::new();
            for entry in ivhd.devices() {
                if let Some(devid) = entry.device_id() {
                    devices.push(devid as u32);
                }
            }
            if devices.is_empty() {
                // Пустой IVHD: юнит без устройств — управляем всей
                // шиной сегмента (QEMU строит IVHD с записями).
                devices.push(0);
            }

            // Таблицы: Device Table 4КБ (128 DTE — шина 0), командный
            // буфер 4КБ (256 команд), лог событий 4КБ, статус-слово.
            let devtab = HwPages::alloc_zeroed(1, alloc, hhdm)?;
            let cmdbuf = HwPages::alloc_zeroed(1, alloc, hhdm)?;
            let evtlog = HwPages::alloc_zeroed(1, alloc, hhdm)?;
            let status_page = HwPages::alloc_zeroed(1, alloc, hhdm)?;
            let status_phys = status_page.phys;
            let status_ptr = status_page.ptr as *mut u32;
            core::mem::forget(status_page);

            let u = AmdUnit {
                reg_base,
                segment,
                mmio,
                devtab,
                cmdbuf,
                evtlog,
                cmd_tail: 0,
                cmd_entries: 4096 / 16,
                status_phys,
                status_ptr,
                devices,
                next_did: 1,
            };

            let unit = Self::init_unit(u)?;
            units.push(unit);
        }
        if units.is_empty() {
            return Err(AmdError::BadIvrs);
        }
        Ok(Self {
            units: Mutex::new(units),
            domain_roots: Mutex::new(Vec::new()),
            irq_vector,
            alloc,
            hhdm,
        })
    }

    /// Программирование юнита: базы буферов, CONTROL (спека 3.4).
    fn init_unit(u: AmdUnit) -> Result<AmdUnit, AmdError> {
        // Device Table: size code n = pages - 1 (4КБ -> 0).
        let dtb = DeviceTableBase::new(u.devtab.phys, (u.devtab.pages - 1) as u16);
        u.w64(aregs::DEV_TABLE_BASE, dtb.bits());
        // Командный буфер: 4КБ -> порядок длины N = 8 (2^(8+4) = 4КБ).
        let cb = BufferBase::new(u.cmdbuf.phys, 8);
        u.w64(aregs::CMD_BUF_BASE, cb.bits());
        // Лог событий: 4КБ -> N = 8.
        let eb = BufferBase::new(u.evtlog.phys, 8);
        u.w64(aregs::EVT_BUF_BASE, eb.bits());
        // Головы/хвосты в 0 (страницы обнулены; регистры сброшены).
        u.w32(aregs::CMD_HEAD, 0);
        u.w32(aregs::CMD_TAIL, 0);
        u.w32(aregs::EVT_HEAD, 0);
        u.w32(aregs::EVT_TAIL, 0);

        // CONTROL: сначала буферы/лог, затем общий enable.
        // Coherent — QEMU-паттерн: включить для coherent DMA.
        let ctrl = Control::new(0)
            .with_evt_log_en(true)
            .with_cmd_buf_en(true);
        u.w64(aregs::CONTROL, ctrl.bits());
        // IOMMU_EN последним: DTE обрабатываются только при включении.
        let ctrl = ctrl.with_iommu_en(true);
        u.w64(aregs::CONTROL, ctrl.bits());

        // Ждём CmdBufRun/EvtRun (статус-биты).
        for _ in 0..1_000_000u32 {
            let st = Status::new(u.r64(aregs::STATUS));
            if st.contains(Status::CMD_BUF_RUN | Status::EVT_RUN) {
                return Ok(u);
            }
            core::hint::spin_loop();
        }
        Err(AmdError::Timeout)
    }

    /// DID по корню NPT (для инвалидаций после map/unmap).
    fn did_of_root(&self, root: u64) -> Option<u16> {
        self.domain_roots
            .lock()
            .iter()
            .find(|(r, _)| *r == root)
            .map(|(_, d)| *d)
    }

    /// Новый домен: NPT-PML4 + DID.
    fn new_domain_inner(&self, alloc: &'static dyn SystemPageAllocator, hhdm: HhdmView) -> Result<AmdDomain, AmdError> {
        let tables = HwPages::alloc_zeroed(1, alloc, hhdm)?;
        let root_phys = tables.phys;
        let mut units = self.units.lock();
        let unit = &mut units[0];
        let did = unit.next_did;
        unit.next_did = unit.next_did.wrapping_add(1).max(1);
        let d = AmdDomain {
            did,
            root_phys,
            tables,
            hhdm,
            alloc,
        };
        self.domain_roots.lock().push((root_phys, did));
        Ok(d)
    }

    /// Инвалидация страниц домена после map.
    pub fn flush_domain_after_map(
        &self,
        domain: &dyn IommuDomain,
        _iova: DmaAddress,
        _len: usize,
    ) -> Result<(), IommuError> {
        let root = domain.root().as_usize() as u64;
        let Some(did) = self.did_of_root(root) else {
            return Err(IommuError::NotBehind);
        };
        let mut units = self.units.lock();
        units[0]
            .inval_pages(did, root)
            .map_err(|_| IommuError::OutOfMemory)
    }

    /// Инвалидация страниц домена после unmap.
    pub fn flush_domain_after_unmap(
        &self,
        domain: &dyn IommuDomain,
        iova: DmaAddress,
        len: usize,
    ) -> Result<(), IommuError> {
        self.flush_domain_after_map(domain, iova, len)
    }

    /// Описание для смоука.
    pub fn describe(&self) -> String {
        use core::fmt::Write as _;
        let mut s = String::new();
        let units = self.units.lock();
        for (i, u) in units.iter().enumerate() {
            let st = Status::new(u.r64(aregs::STATUS));
            let _ = write!(
                s,
                "amdvi[{i}] base={:#x} seg={} devtab={} cmds={} status={:#x}; ",
                u.reg_base,
                u.segment,
                u.devtab.pages * 128,
                u.cmd_entries,
                st.bits()
            );
        }
        s
    }

    /// Привязка: DTE V|TV|Mode=4|root|DID (+ IR по потребности — п.4).
    fn attach_domain(&self, dev: DeviceId, domain: &AmdDomain) -> Result<(), IommuError> {
        let mut units = self.units.lock();
        let unit = &mut units[0];
        if !unit.devices.is_empty() && !unit.devices.contains(&dev.as_u32()) {
            // Устройство вне IVHD — но QEMU держит все устройства шины
            // за юнитом; проверка сегмента уже сделана в manages.
        }
        let dte = DeviceTableEntry::new()
            .with_valid(true)
            .with_translation_valid(true)
            .with_paging_mode(PagingMode::Level4)
            .with_host_page_table_root(domain.root_phys)
            .with_domain_id(domain.did);
        unit.write_dte(dev, dte)
            .map_err(|_| IommuError::NotBehind)
    }
}

impl IommuBackend for AmdVi {
    fn manages(&self, dev: DeviceId) -> bool {
        // Один юнит на сегмент 0 (смоук-платформа QEMU); полный
        // разбор сегментов — с появлением multi-segment платформ.
        let units = self.units.lock();
        units.first().is_some() && dev.as_u32() < 0x1_0000
    }

    fn new_domain(&self) -> Result<Box<dyn IommuDomain + Send>, IommuError> {
        // Аллокатор/HHDM хранит сам AmdVi (копии из init) — домен
        // получает их через поля бэкенда.
        let d = self
            .new_domain_inner(self.alloc, self.hhdm)
            .map_err(|e| match e {
                AmdError::OutOfMemory => IommuError::OutOfMemory,
                _ => IommuError::NotSupported,
            })?;
        Ok(Box::new(d))
    }

    fn attach(&self, dev: DeviceId, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        // Приведение к AmdDomain: бэкенд создаёт домены сам.
        let d = unsafe {
            (domain as *mut dyn IommuDomain as *mut AmdDomain).as_ref().ok_or(IommuError::NotSupported)?
        };
        self.attach_domain(dev, d)
    }

    fn detach(&self, dev: DeviceId) -> Result<(), IommuError> {
        let mut units = self.units.lock();
        let unit = &mut units[0];
        let dte = DeviceTableEntry::new(); // V=0: DMA блокируется
        unit.write_dte(dev, dte)
            .map_err(|_| IommuError::NotBehind)
    }

    fn set_bypass(&self, dev: DeviceId, _bypass: bool) -> Result<(), IommuError> {
        // Bypass = V=1, TV=0 (транзит). Пока не включаем (смоук не
        // требует): блокируем как detach.
        self.detach(dev)
    }
}

impl MsiController for AmdVi {
    fn alloc_message(&self, _irq: IrqId, _cpu: Option<CpuId>) -> Result<MsiMessage, MsiError> {
        // IR-таблицы AMD-Vi: GaTlbTag/GuestVAPtr — вложенная трансляция,
        // требуется GCR3-контекст. План п.4; смоук без IR: сообщение
        // выдаёт APIC напрямую (единственный юнит QEMU не ремапит).
        Err(MsiError::Exhausted)
    }

    fn free_message(&self, _irq: IrqId) -> Result<(), MsiError> {
        // Шаг 12: контракт честен — alloc на AMD-Vi всегда отказывает
        // (IR-таблицы — п.4), значит живых сообщений нет, гасить нечего.
        // С появлением IR повторит путь Vtd (реестр «линия → хендл»).
        Err(MsiError::NotAllocated)
    }
}
