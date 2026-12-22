//! Драйвер Intel VT-d поверх крейта `intel-iommu` (форматы + регистры).
//!
//! Крейт-библиотека сознательно не делает ни аллокаций, ни MMIO: она
//! даёт `#[repr(C)]`-оверлеи (RootEntry/ContextEntry/Irte), декодеры
//! CAP/ECAP и билдеры слов RTADDR/IQA/IRTA/GCMD/QI. Этот модуль —
//! «движок»: аллокация таблиц из кадров ядра, программирование
//! регистров через MMIO, queued invalidation, привязка устройств,
//! interrupt remapping.
//!
//! # Модель (решения под QEMU `intel-iommu`, revision 2)
//!
//! * Один [`VtdUnit`] на DRHD; legacy root/context (не scalable):
//!   QEMU эмулирует legacy-формат. Root-таблица 4К = 256 записей на
//!   шины; context-таблица 4К = 256 записей на devfn.
//! * Домен = second-stage (EPT-подобная) страница + DID. Устройство
//!   привязывается context entry с TT = second-stage-only и AW = 48.
//! * QI-очередь 256 дескрипторов; каждая инвалидация завершается
//!   wait-дескриптором с поллингом IQH.
//! * IR-таблица 2^S+1 записей (S=13 → 16К) по 16Б; записи remapped-
//!   формата, source validation = validate SID.
//! * Включение: SRTP → QIE → SIRTP → IRE → TE (IRE до TE: иначе
//!   MSI-сообщения ранних устройств уходят в compatibility-режим).
//!
//! # Потоки
//!
//! Драйвер инициализируется boot-цепочкой до старта root-задачи, все
//! дальнейшие вызовы идут из сисколлов. Конкуренция юнитов защищена
//! [`ksync::Mutex`] на уровне владельца ([`Vtd`]); сам домен —
//! однозадачный ресурс драйвера юзерспейса.
//!
//! # MMIO
//!
//! Регистры юнита — HHDM-отображение физадреса из DRHD: ядро мапит
//! всю физпамять прямой половиной, отдельных регионов не нужно.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Write as _;
use core::ptr;

use intel_iommu::context::{AddrWidth, ContextEntry, RootEntry, TransType};
use intel_iommu::dmar::DmarTable;
use intel_iommu::irte::{DeliveryMode, Irte, SourceQualifier, SourceValidationType};
use intel_iommu::qi::{Granularity, QiCc, QiDesc, QiIec, QiIotlb, QiWait};
use intel_iommu::regs::{self, Cap, Ecap, Gcmd, Gsts};

use system_types::traits::iommu::{
    DeviceId, DmaAddress, DmaFlags, IommuBackend, IommuDomain, IommuError,
};
use system_types::traits::irq::{CpuId, IrqId, MSI_IRQ_COUNT};
use system_types::traits::msix::{MsiController, MsiError, MsiMessage};
use system_types::traits::vm::{MapError, PageSize, PhysicalAddress, SystemPageAllocator};

use crate::iommu_tables::{DomainIds, ENTRY_ADDR, HwPages, free_tree};
use crate::state::HhdmView;

// ---------- MMIO ----------

/// MMIO-окно юнита: HHDM-базис + физадрес регистра.
#[derive(Clone, Copy)]
pub struct Mmio {
    hhdm_base: usize,
}

impl Mmio {
    pub const fn new(hhdm_base: usize) -> Self {
        Self { hhdm_base }
    }

    /// # Safety
    /// `phys + off` обязан попадать в MMIO-блок живого юнита VT-d.
    pub unsafe fn read32(&self, phys: u64, off: u64) -> u32 {
        unsafe { ptr::read_volatile((self.hhdm_base + phys as usize + off as usize) as *const u32) }
    }

    /// # Safety
    /// Как [`Mmio::read32`].
    pub unsafe fn read64(&self, phys: u64, off: u64) -> u64 {
        unsafe { ptr::read_volatile((self.hhdm_base + phys as usize + off as usize) as *const u64) }
    }

    /// # Safety
    /// Как [`Mmio::read32`].
    pub unsafe fn write32(&self, phys: u64, off: u64, v: u32) {
        unsafe { ptr::write_volatile((self.hhdm_base + phys as usize + off as usize) as *mut u32, v) }
    }

    /// # Safety
    /// Как [`Mmio::read32`].
    pub unsafe fn write64(&self, phys: u64, off: u64, v: u64) {
        unsafe { ptr::write_volatile((self.hhdm_base + phys as usize + off as usize) as *mut u64, v) }
    }
}

// ---------- Ошибки ----------

/// Отказ инициализации/работы VT-d.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtdError {
    /// Требуемой возможности нет: QI, 4-уровневые SS-таблицы, IR.
    UnsupportedHw,
    /// Аллокатор кадров отказал.
    OutOfMemory,
    /// GCMD-хендшейк не завершился (регистр не установил бит).
    Timeout,
    /// Битый DMAR: нулевой базовый адрес DRHD.
    BadDmar,
    /// DRHD нет — платформа без VT-d.
    NotPresent,
}

impl fmt::Display for VtdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedHw => write!(f, "неподдержанное железо VT-d"),
            Self::OutOfMemory => write!(f, "отказ аллокатора кадров"),
            Self::Timeout => write!(f, "таймаут GCMD-хендшейка"),
            Self::BadDmar => write!(f, "битый DMAR"),
            Self::NotPresent => write!(f, "VT-d юнитов нет"),
        }
    }
}

impl From<MapError> for VtdError {
    fn from(_: MapError) -> Self {
        Self::OutOfMemory
    }
}

impl From<VtdError> for IommuError {
    fn from(e: VtdError) -> Self {
        match e {
            VtdError::OutOfMemory => IommuError::OutOfMemory,
            VtdError::Timeout => IommuError::NotFlushed,
            _ => IommuError::NotSupported,
        }
    }
}

// ---------- Таблицы ----------

/// QI-очередь: IQA считает байты как 2^(QS+12) — QS=0 даёт 4КБ =
/// 256 дескрипторов по 16Б (смоук 2026-11-29: QS=8 описывал 1МБ,
/// которых мы не выделяли).
const QI_ORDER: u16 = 0;
/// IR-таблица: 2^(13+1) = 16К записей по 16Б = 256К.
const IR_ORDER: u8 = 13;
/// DID 0 зарезервирован («не привязан»); счёт с 1.
const DID_NONE: u16 = 0;

// ---------- Юнит ----------

// Сырые указатели (таблицы, статус-слово) трогает только владелец под
// локом `Vtd::units` — Send/Sync ручные.
unsafe impl Send for VtdUnit {}
unsafe impl Sync for VtdUnit {}

/// Один юнит VT-d (DRHD): MMIO-регистры + root/QI/IR-таблицы.
pub struct VtdUnit {
    /// Физадрес MMIO-блока регистров.
    pub reg_base: u64,
    /// Номер PCIe-сегмента.
    pub segment: u16,
    mmio: Mmio,
    /// Root table (256 шин).
    root: HwPages,
    /// QI-очередь.
    qi: HwPages,
    /// IR-таблица.
    ir: HwPages,
    /// IR-таблица в режиме x2APIC (EIME): адресат IRTE — 32 бита.
    eime: bool,
    /// Индекс следующего свободного QI-слота (по модулю очереди).
    qi_tail: usize,
    /// Число QI-записей (степень двойки).
    qi_entries: usize,
    /// Статус-слово wait-дескриптора: физадрес (для QEMU-записи).
    status_word_phys: u64,
    /// Статус-слово wait-дескриптора: HHDM-указатель (для поллинга).
    status_word_ptr: *mut u32,
    /// Число, которое запишет туда последний wait-дескриптор.
    wait_seq: u32,
    /// Живые домены юнита и их DID.
    ids: DomainIds,
    /// CAP (декодирован).
    pub cap: Cap,
    /// ECAP (декодирован).
    pub ecap: Ecap,
    /// Аллокатор таблиц доменов.
    alloc: &'static dyn SystemPageAllocator,
    hhdm: HhdmView,
}

impl VtdUnit {
    /// Регистры юнита: читать/писать 32/64.
    fn r32(&self, off: u64) -> u32 {
        unsafe { self.mmio.read32(self.reg_base, off) }
    }
    fn w32(&self, off: u64, v: u32) {
        unsafe { self.mmio.write32(self.reg_base, off, v) }
    }
    fn r64(&self, off: u64) -> u64 {
        unsafe { self.mmio.read64(self.reg_base, off) }
    }
    fn w64(&self, off: u64, v: u64) {
        unsafe { self.mmio.write64(self.reg_base, off, v) }
    }

    /// Ждать бит GSTS после команды GCMD (хендшейк; QEMU мгновенный).
    fn wait_gsts(&self, bit: Gsts) -> Result<(), VtdError> {
        for _ in 0..1_000_000u32 {
            if Gsts::from_bits_truncate(self.r32(regs::GSTS)).contains(bit) {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(VtdError::Timeout)
    }

    /// Инициализация юнита: таблицы -> SRTP -> QIE -> SIRTP -> IRE -> TE.
    pub fn init(
        reg_base: u64,
        segment: u16,
        alloc: &'static dyn SystemPageAllocator,
        hhdm: HhdmView,
        x2apic: bool,
    ) -> Result<Self, VtdError> {
        if reg_base == 0 {
            return Err(VtdError::BadDmar);
        }
        let mmio = Mmio::new(hhdm.base());

        // Возможности — до первой записи в регистры.
        let cap = Cap::new(unsafe { mmio.read64(reg_base, regs::CAP) });
        let ecap = Ecap::new(unsafe { mmio.read64(reg_base, regs::ECAP) });
        if !ecap.queued_inval() {
            return Err(VtdError::UnsupportedHw); // QI обязателен
        }
        if cap.sagaw() & (1 << 2) == 0 {
            return Err(VtdError::UnsupportedHw); // 4-уровневые SS-таблицы
        }
        if !ecap.intr_remap() {
            return Err(VtdError::UnsupportedHw); // IR обязателен
        }

        let root = HwPages::alloc_zeroed(1, alloc, hhdm)?;
        let qi = HwPages::alloc_zeroed(1usize << QI_ORDER, alloc, hhdm)?;
        let ir = HwPages::alloc_zeroed((1usize << (IR_ORDER + 1)) * 16 / 4096, alloc, hhdm)?;
        // 4КБ очереди = 256 дескрипторов по 16Б (смоук 2026-11-29:
        // qi_entries = 1<<QI_ORDER давал 1 запись при QS=0 — IQT
        // навсегда 0, инвалидации молча не исполнялись).
        let qi_entries = (1usize << QI_ORDER) * (4096 / 16);
        // Статус-слово wait-дескрипторов: отдельная страница (QEMU
        // пишет в неё DMA; страница — из аллокатора ядра, HHDM-вид).
        let status_page = HwPages::alloc_zeroed(1, alloc, hhdm)?;
        let status_word_phys = status_page.phys;
        let status_word_ptr = status_page.ptr as *mut u32;

        // x2APIC просят, а юнит не умеет EIM — остаёмся в xAPIC-формате
        // (вызывающий узнаёт из `eime()` и не включает x2APIC).
        let eime = x2apic && ecap.extended_intr_mode();
        let u = Self {
            reg_base,
            segment,
            mmio,
            root,
            qi,
            ir,
            eime,
            qi_tail: 0,
            qi_entries,
            status_word_phys,
            status_word_ptr,
            wait_seq: 0,
            ids: DomainIds::new(cap.domain_ids()),
            cap,
            ecap,
            alloc,
            hhdm,
        };

        // Порядок включения (спека + семантика QEMU vtd_handle_gcmd_write):
        // enable-биты TE/QIE/IRE — УРОВНЕВЫЕ: обработчик сравнивает
        // записанное слово с GSTS (changed = GSTS ^ GCMD), и бит 0 в
        // записи при живом статусе означает «выключить». Одиночные
        // записи гасили предыдущие биты — смоук 2026-11-29 показал
        // финальный GSTS = TES|RTPS|QIES|IRTPS (IRE умер при записи
        // ENABLE). Поэтому пишем ТЕНЕВОЕ слово с накоплением
        // enable-битов (как драйвер Linux), а разовые команды (SRTP/
        // SIRTP) добавляем к нему же.

        // 1. Root table (legacy-формат: RTADDR.TTM = 0).
        u.w64(regs::RTADDR, intel_iommu::regs::Rtaddr((u.root.phys) | 0).0);
        u.w32(regs::GCMD, Gcmd::SRTP.bits());
        u.wait_gsts(Gsts::RTPS)?;

        // 2. QI-очередь.
        u.w64(
            regs::IQA,
            intel_iommu::regs::Iqa::new(u.qi.phys, QI_ORDER, false).0,
        );
        u.w32(regs::IQT, 0);
        let mut cmds = Gcmd::empty();
        cmds |= Gcmd::QIE;
        u.w32(regs::GCMD, cmds.bits());
        u.wait_gsts(Gsts::QIES)?;

        // 3. IR-таблица (EIME = 0: ядро в xAPIC-режиме, 8-битные APIC-ID).
        u.w64(
            regs::IRTA,
            intel_iommu::regs::Irta::new(u.ir.phys, IR_ORDER, eime).0,
        );
        cmds |= Gcmd::SIRTP;
        u.w32(regs::GCMD, cmds.bits());
        u.wait_gsts(Gsts::IRTPS)?;

        // 4. Interrupt remapping — до трансляции.
        cmds |= Gcmd::IRE;
        u.w32(regs::GCMD, cmds.bits());
        u.wait_gsts(Gsts::IRES)?;

        // 5. Трансляция (в слове сохранены QIE|IRE — не гасим их).
        cmds |= Gcmd::ENABLE;
        u.w32(regs::GCMD, cmds.bits());
        u.wait_gsts(Gsts::TES)?;

        Ok(u)
    }

    /// Поставить дескриптор в QI-очередь и толкнуть хвост.
    fn qi_submit(&mut self, d: QiDesc) {
        let idx = self.qi_tail % self.qi_entries;
        let words = d.words();
        let slot = unsafe { self.qi.ptr.add(idx * 16) as *mut [u64; 2] };
        unsafe {
            ptr::write_volatile(&mut (*slot)[0], words[0]);
            ptr::write_volatile(&mut (*slot)[1], words[1]);
        }
        self.qi_tail = (self.qi_tail + 1) % self.qi_entries;
        // IQT — смещение хвоста в байтах.
        self.w32(regs::IQT, (self.qi_tail * 16) as u32);
    }

    /// Синхронная инвалидация: дескриптор + wait со статус-записью.
    ///
    /// Wait-дескриптор — ТОЛЬКО со Status Write (SW): QEMU (и спека в
    /// строгом чтении) отвергает «голый» fence — vtd_process_wait_desc
    /// требует SW или IF, иначе IQE и очередь замирает (смоук
    /// 2026-11-29: FSTS=0x10, IQH застрял на первом дескрипторе).
    /// QEMU записывает `status_data` по `status_addr` по завершении
    /// обработки — поллим это слово; IQH не гоняем (аппаратная голова
    /// может идти с задержкой, статус-запись — архитектурный сигнал).
    ///
    /// У каждого ожидания своё число: ответ прошлого, опоздавший после
    /// таймаута, не сойдёт за ответ этого. Пока на прошлое не ответили,
    /// новое не ставится — кольцо замершей очереди не переполнится.
    fn qi_sync(&mut self, d: QiDesc) -> Result<(), VtdError> {
        if !self.answered() {
            return Err(VtdError::Timeout);
        }
        self.wait_seq = self.wait_seq.wrapping_add(1);
        self.qi_submit(d);
        self.qi_submit(QiDesc::Wait(QiWait::status_write(
            self.status_word_phys,
            self.wait_seq,
        )));
        for _ in 0..1_000_000u32 {
            if self.answered() {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(VtdError::Timeout)
    }

    /// Последний wait-дескриптор исполнен.
    fn answered(&self) -> bool {
        // SAFETY: слово в странице юнита, пишет его железо.
        unsafe { ptr::read_volatile(self.status_word_ptr) == self.wait_seq }
    }

    /// Инвалидация контекст-кэша (после записей в context entries).
    fn inval_context_cache(&mut self) -> Result<(), VtdError> {
        self.qi_sync(QiDesc::ContextCache(QiCc::new(
            Granularity::Global,
            DID_NONE,
            0,
            0,
        )))
    }

    /// Инвалидация IOTLB домена (после map/unmap в SS-таблицах).
    fn inval_iotlb_domain(&mut self, did: u16) -> Result<(), VtdError> {
        self.qi_sync(QiDesc::Iotlb(QiIotlb::new(
            Granularity::Domain,
            did,
            0,
            0,
        )))
    }

    /// Инвалидация IEC (после записи IRTE).
    fn inval_iec(&mut self) -> Result<(), VtdError> {
        self.qi_sync(QiDesc::Iec(QiIec::new(true, 0, 0)))
    }

    /// Записать context entry (bus:devfn) на домен DID/SSPTPTR.
    fn set_context(&mut self, dev: DeviceId, did: u16, ssptptr: u64) -> Result<(), VtdError> {
        let bdf = dev.as_u32();
        let bus = (bdf >> 8) as usize;
        let devfn = (bdf & 0xFF) as usize;

        // Root entry шины: context-таблицу выделяем при первом обращении.
        trace_point("set_context: root entry");
        let root_entries =
            unsafe { core::slice::from_raw_parts_mut(self.root.ptr as *mut RootEntry, 256) };
        let re = &mut root_entries[bus];
        let ct_phys = if re.present() {
            re.context_table()
        } else {
            let ct = HwPages::alloc_zeroed(1, self.alloc, self.hhdm)?;
            *re = RootEntry::new(ct.phys);
            ct.phys
        };

        trace_point("set_context: запись CE");
        let ct = unsafe {
            core::slice::from_raw_parts_mut(
                self.hhdm.ptr(ct_phys as usize) as *mut ContextEntry,
                256,
            )
        };
        ct[devfn] = ContextEntry::new()
            .with_present(true)
            .with_translation_type(TransType::SecondStage)
            .with_second_stage_ptr(ssptptr)
            .with_address_width(AddrWidth::Agaw48)
            .with_domain_id(did);
        trace_point("set_context: inval CC");
        let r = self.inval_context_cache();
        if r.is_err() {
            // Дамп регистров ошибок QI: IQERCD (0xb0) + FSTS (0x34) —
            // смоук сразу видит, что забраковал эмулятор.
            let iqercd = self.r64(0xb0);
            let fsts = self.r32(0x34);
            trace_point2(&alloc::format!(
                "qi err: IQERCD={iqercd:#x} FSTS={fsts:#x} IQH={:#x} IQT={:#x}",
                self.r32(regs::IQH),
                self.r32(regs::IQT)
            ));
        }
        r
    }

    /// Снять context entry (detach / блокировка устройства).
    fn clear_context(&mut self, dev: DeviceId) -> Result<(), VtdError> {
        let bdf = dev.as_u32();
        let bus = (bdf >> 8) as usize;
        let devfn = (bdf & 0xFF) as usize;
        let root_entries =
            unsafe { core::slice::from_raw_parts_mut(self.root.ptr as *mut RootEntry, 256) };
        let re = &root_entries[bus];
        if !re.present() {
            return Ok(()); // уже чисто
        }
        let ct = unsafe {
            core::slice::from_raw_parts_mut(
                self.hhdm.ptr(re.context_table() as usize) as *mut ContextEntry,
                256,
            )
        };
        ct[devfn] = ContextEntry::new(); // not present
        self.inval_context_cache()
    }

    /// Новый пустой домен: SS-PML4 + DID.
    fn new_domain(&mut self) -> Result<VtdDomain, VtdError> {
        let sspt = HwPages::alloc_zeroed(1, self.alloc, self.hhdm)?;
        if self.ids.insert(sspt.phys).is_none() {
            let _ = self.alloc.free_range(PhysicalAddress::new(sspt.phys as usize), 0);
            return Err(VtdError::OutOfMemory);
        }
        Ok(VtdDomain {
            ssptptr: sspt.phys,
            hhdm: self.hhdm,
            alloc: self.alloc,
            mgaw_bits: self.mgaw_bits(),
        })
    }

    /// MGAW юнита: предел IOVA (диагностика/проверки).
    pub fn mgaw_bits(&self) -> u32 {
        self.cap.mgaw()
    }

    /// GSTS для смоук-лога.
    pub fn status_bits(&self) -> u32 {
        self.r32(regs::GSTS)
    }

    /// VER для смоук-лога.
    pub fn version(&self) -> u64 {
        self.r64(regs::VER)
    }

    /// Записать IRTE с индексом `handle` в IR-таблицу юнита.
    ///
    /// Remapped-формат; source validation задаёт вызывающий (SVT =
    /// ValidateSid для MSI от известного устройства, NoValidation для
    /// IO-APIC за remapping). Возвращает remappable-сообщение MSI.
    fn write_irte(
        &mut self,
        handle: u16,
        vector: u8,
        dst_apic_id: u32,
        trigger_level: bool,
        source_id: u16,
        svt: SourceValidationType,
        sq: SourceQualifier,
    ) -> Result<MsiRemapMsg, VtdError> {
        let irte = Irte::new_remapped()
            .with_present(true)
            .with_destination_mode_logical(false)
            .with_trigger_mode_level(trigger_level)
            .with_delivery_mode(DeliveryMode::Fixed)
            .with_vector(vector)
            // EIME=0: читаются только биты 47:40 (8-битный APIC ID).
            .with_destination(if self.eime { dst_apic_id } else { dst_apic_id << 8 })
            .with_source_id(source_id)
            .with_source_qualifier(sq)
            .with_source_validation(svt);
        // Источник (старшее слово) — до бита P; вектор и адресат лежат
        // вместе с P в младшем: смена маршрута не бывает половинчатой.
        let slot = self.irte_slot(handle);
        let [low, high] = irte.words();
        unsafe {
            ptr::write_volatile(slot.add(1), high);
            ptr::write_volatile(slot, low);
        }
        self.inval_iec()?;
        Ok(MsiRemapMsg::remapped(handle))
    }

    /// Запись IR-таблицы: два слова по 64 бита.
    fn irte_slot(&self, handle: u16) -> *mut u64 {
        // SAFETY: хендлы выдаёт `IrteBook` в пределах таблицы.
        unsafe { (self.ir.ptr as *mut u64).add(handle as usize * 2) }
    }

    /// Погасить IRTE (шаг 12: освобождение по линии): запись без бита P +
    /// IEC-инвалидация, чтобы железо её забыло. Отказ — линия может ещё
    /// прийти, хендл нельзя выдавать снова.
    fn clear_irte(&mut self, handle: u16) -> Result<(), VtdError> {
        let slot = self.irte_slot(handle);
        unsafe {
            ptr::write_volatile(slot, 0);
            ptr::write_volatile(slot.add(1), 0);
        }
        self.inval_iec()
    }
}

// ---------- Домен ----------

/// Домен трансляции VT-d: дерево second-stage таблиц.
///
/// DID знает юнит, по корню дерева ([`VtdUnit::ids`]); он же делает
/// инвалидации после map/unmap (`Vtd::flush_domain_after_map/unmap`):
/// QI-очередь одна на юнит. Страницы дерева возвращает
/// [`IommuBackend::retire_domain`].
pub struct VtdDomain {
    ssptptr: u64,
    hhdm: HhdmView,
    alloc: &'static dyn SystemPageAllocator,
    mgaw_bits: u32,
}

impl VtdDomain {
    /// Обход second-stage таблиц: указатель на PTE-лист 4К для IOVA.
    ///
    /// `create = true` строит недостающие промежуточные уровни
    /// (PML4 → PDPT → PD → PT). Формат EPT-подобный: бит 0 = READ,
    /// бит 1 = WRITE, бит 3 у промежуточных = большой лист (не
    /// используем: листья только 4К).
    fn walk_ss(&self, iova: u64, create: bool) -> Result<*mut u64, IommuError> {
        let mut table = self.ssptptr;
        for level in (1..=3usize).rev() {
            let shift = 12 + 9 * level;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry =
                unsafe { ((self.hhdm.base() as u64 + table) as *mut u64).add(idx) };
            let v = unsafe { ptr::read_volatile(entry) };
            if v & 0x1 == 0 {
                if !create {
                    return Err(IommuError::NotMapped);
                }
                let nt = HwPages::alloc_zeroed(1, self.alloc, self.hhdm)
                    .map_err(|_| IommuError::OutOfMemory)?;
                // Промежуточный уровень: READ|WRITE — права решает лист.
                unsafe { ptr::write_volatile(entry, nt.phys | 0x3) };
            }
            table = unsafe { ptr::read_volatile(entry) } & ENTRY_ADDR;
        }
        let idx = ((iova >> 12) & 0x1FF) as usize;
        Ok(unsafe { ((self.hhdm.base() as u64 + table) as *mut u64).add(idx) })
    }

    /// Откат частично установленной мапы: уже записанные PTE — в ноль,
    /// иначе неудачный map оставляет устройству достижимые страницы
    /// (аудит 2026-12-19). Таблицы уровней остаются жить в домене.
    fn undo_partial(&mut self, iova: u64, written: u64) {
        for off in (0..written).step_by(4096) {
            if let Ok(pte) = self.walk_ss(iova + off, false) {
                unsafe { ptr::write_volatile(pte, 0) };
            }
        }
    }
}

impl IommuDomain for VtdDomain {
    fn root(&self) -> PhysicalAddress {
        PhysicalAddress::new(self.ssptptr as usize)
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
        // Весь диапазон, а не только его начало: хвост за MGAW юнит
        // отвергал бы уже на железе.
        let ends_within = |base: u64, bits: u32| {
            base.checked_add(len as u64 - 1).is_some_and(|last| last >> bits == 0)
        };
        if !ends_within(iova, self.mgaw_bits.min(48)) || !ends_within(phys, 52) {
            return Err(IommuError::OutOfRegion);
        }
        // EPT-подобные права: READ = бит 0, WRITE = бит 1. COHERENT на
        // x86 всегда (шейred coherent fabric) — отдельного бита нет.
        let rw = flags.contains(DmaFlags::READ) || flags.contains(DmaFlags::WRITE);
        if !rw {
            return Err(IommuError::NotMapped);
        }
        let mut pte_bits: u64 = 0;
        if flags.contains(DmaFlags::READ) {
            pte_bits |= 0x1;
        }
        if flags.contains(DmaFlags::WRITE) {
            pte_bits |= 0x2;
        }
        let mut written = 0u64;
        for off in (0..len as u64).step_by(4096) {
            let pte = match self.walk_ss(iova + off, true) {
                Ok(pte) => pte,
                Err(e) => {
                    self.undo_partial(iova, written);
                    return Err(e);
                }
            };
            // Присутствие — READ или WRITE: мапа только на запись тоже
            // занята (бит 0 один — не признак присутствия).
            if unsafe { ptr::read_volatile(pte) } & 0x3 != 0 {
                self.undo_partial(iova, written);
                return Err(IommuError::AlreadyMapped);
            }
            unsafe { ptr::write_volatile(pte, (phys + off) | pte_bits) };
            written += 4096;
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
            let pte = self.walk_ss(iova + off, false)?;
            let old = unsafe { ptr::read_volatile(pte) };
            if old & 0x3 == 0 {
                return Err(IommuError::NotMapped);
            }
            if first.is_none() {
                first = Some(old & ENTRY_ADDR);
            }
            unsafe { ptr::write_volatile(pte, 0) };
        }
        first
            .map(|p| PhysicalAddress::new(p as usize))
            .ok_or(IommuError::NotMapped)
    }

    fn translate(&self, iova: DmaAddress) -> Option<(PhysicalAddress, DmaFlags)> {
        let pte = self.walk_ss(iova.as_usize() as u64, false).ok()?;
        let v = unsafe { ptr::read_volatile(pte) };
        if v & 0x3 == 0 {
            return None;
        }
        let mut flags = DmaFlags::empty();
        if v & 0x1 != 0 {
            flags |= DmaFlags::READ;
        }
        if v & 0x2 != 0 {
            flags |= DmaFlags::WRITE;
        }
        Some((PhysicalAddress::new((v & ENTRY_ADDR) as usize), flags))
    }

    fn flush(&mut self, _iova: DmaAddress, _len: usize) {
        // См. flush_iotlb: инвалидацию делает владелец-юнит.
    }
}

// ---------- MSI с interrupt remapping ----------

/// Сообщение MSI в remappable-формате VT-d (спека 5.1.5).
///
/// Адрес: 0xFEE_00000 | (handle << 5) | SHV(=1)<<3 | Format-bit 4 (XTD,
/// для x2APIC; EIME=0 — не ставим). Данные: subhandle = 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiRemapMsg {
    pub address: u64,
    pub data: u32,
}

impl MsiRemapMsg {
    /// Remappable-сообщение для IRTE-хендла (EIME = 0, xAPIC).
    pub const fn remapped(handle: u16) -> Self {
        Self {
            address: 0xFEE0_0000 | (1 << 4) | ((handle as u64) << 5),
            data: 0,
        }
    }
}

// ---------- Реестр IRTE-хендлов (шаг 12: освобождение по линии) ----------

/// Бухгалтерия IRTE-хендлов: пары «линия → хендл» + LIFO-пул свободных.
///
/// Чистая логика без железа — покрыта host-тестами модуля; MMIO-часть
/// (запись/гашение IRTE, IEC-инвалидация) — тонкая обвязка `Vtd` поверх.
/// Хендлы кратные 0x10 НЕ выдаются: младшие 5 бит MSI-адреса — поле
/// формата (XTD/SHV/EIME), хендл обязан в него не попадать.
struct IrteBook {
    /// Монотонный источник новых хендлов (не перевыдаётся).
    next: usize,
    /// Живые линии: хендл + параметры записи IRTE (для перепрограм
    /// мирования маршрута без смены сообщения). Место под все линии
    /// домена MSI занято сразу: выдача и возврат памяти не просят.
    live: Vec<Line>,
    /// Возвращённые хендлы (LIFO — горячий реюз).
    free: Vec<u16>,
}

/// Живая линия реестра: хендл IRTE + параметры, которыми запись писалась.
struct Line {
    irq: IrqId,
    handle: u16,
    /// Requester ID (SVT = ValidateSid) или None (NoValidation).
    source_id: Option<u16>,
    /// Триггер-уровень записи (MSI — edge).
    trigger_level: bool,
}

impl IrteBook {
    fn new() -> Self {
        Self {
            next: 1,
            live: Vec::with_capacity(MSI_IRQ_COUNT as usize),
            free: Vec::with_capacity(MSI_IRQ_COUNT as usize),
        }
    }

    /// Хендл живой линии (идемпотентность alloc_message).
    fn handle_of(&self, irq: IrqId) -> Option<u16> {
        self.live.iter().find(|l| l.irq == irq).map(|l| l.handle)
    }

    /// Параметры живой линии (route_message переписывает запись).
    fn line_of(&self, irq: IrqId) -> Option<&Line> {
        self.live.iter().find(|l| l.irq == irq)
    }

    /// Выделить хендл: из пула (LIFO), иначе из монотонного счётчика,
    /// пропуская кратные 0x10 — поле формата MSI-адреса. Предел —
    /// размер IR-таблицы (2^(IR_ORDER+1) записей).
    fn alloc(&mut self) -> Result<u16, MsiError> {
        if let Some(h) = self.free.pop() {
            return Ok(h);
        }
        loop {
            let h = self.next;
            self.next += 1;
            if h >= (1 << (IR_ORDER + 1)) {
                return Err(MsiError::Exhausted);
            }
            if h & 0xF != 0 {
                return Ok(h as u16);
            }
        }
    }

    /// Зарегистрировать линию (после успешной записи IRTE).
    fn insert(&mut self, irq: IrqId, handle: u16, source_id: Option<u16>, trigger_level: bool) {
        debug_assert!(
            self.handle_of(irq).is_none(),
            "линия уже с хендлом — двойная регистрация"
        );
        self.live.push(Line {
            irq,
            handle,
            source_id,
            trigger_level,
        });
    }

    /// Снять линию; хендл — в пул (LIFO-реюз). `None` — линии
    /// в реестре нет (free по невыделенной — NotAllocated).
    fn take(&mut self, irq: IrqId) -> Option<u16> {
        let pos = self.live.iter().position(|l| l.irq == irq)?;
        let line = self.live.swap_remove(pos);
        self.free.push(line.handle);
        Some(line.handle)
    }
}

// ---------- Бэкенд ----------

/// Владелец VT-d юнитов: IommuBackend + MsiController.
///
/// Юниты под мьютексом: сисколлы DMA и MSI идут из задач, boot —
/// единственный писатель до раздачи капов.
pub struct Vtd {
    units: ksync::Mutex<Vec<VtdUnit>>,
    /// Откуда таблицы доменов взяты и куда возвращаются.
    hhdm: HhdmView,
    alloc: &'static dyn SystemPageAllocator,
    /// Реестр IRTE-хендлов (шаг 12): «линия → хендл» + LIFO-пул
    /// возвращённых — освобождение сообщений по линии.
    irq_handles: ksync::Mutex<IrteBook>,
    /// Вектор IDT для не-MSI сообщений за IR (единая точка входа,
    /// константа смоука). Линии домена MSI (шаг 25) пишутся СВОИМ
    /// вектором из пула `crate::irq::msi_vector` — вектор опознаёт
    /// линию на приёме.
    pub irq_vector: u8,
}

/// Юнит, за которым стоит устройство. QEMU: единственный юнит сегмента
/// 0, INCLUDE_PCI_ALL.
fn unit_index(units: &[VtdUnit], _dev: DeviceId) -> Option<usize> {
    (!units.is_empty()).then_some(0)
}

impl Vtd {
    /// Инициализация по DMAR: юнит на каждый DRHD.
    pub fn init(
        dmar: &DmarTable,
        alloc: &'static dyn SystemPageAllocator,
        hhdm: HhdmView,
        irq_vector: u8,
        x2apic: bool,
    ) -> Result<Self, VtdError> {
        let mut units = Vec::new();
        for drhd in dmar.drhd_units() {
            units.push(VtdUnit::init(
                drhd.register_base(),
                drhd.segment(),
                alloc,
                hhdm,
                x2apic,
            )?);
        }
        if units.is_empty() {
            return Err(VtdError::NotPresent);
        }
        Ok(Self {
            units: ksync::Mutex::new(units),
            hhdm,
            alloc,
            irq_handles: ksync::Mutex::new(IrteBook::new()),
            irq_vector,
        })
    }

    /// Все юниты приняли адресатов x2APIC (EIME): x2APIC можно включать.
    pub fn eime(&self) -> bool {
        self.units.lock().iter().all(|u| u.eime)
    }

    /// Забыть всё, что юнит закэшировал о домене: IOTLB и кэш
    /// промежуточных записей (инвалидация по домену, не по страницам).
    pub fn flush_whole_domain(&self, domain: &dyn IommuDomain) -> Result<(), IommuError> {
        let root = domain.root().as_usize() as u64;
        let mut units = self.units.lock();
        for unit in units.iter_mut() {
            if let Some(d) = unit.ids.get(root) {
                return unit.inval_iotlb_domain(d.did).map_err(IommuError::from);
            }
        }
        Err(IommuError::NotBehind)
    }

    /// Инвалидация IOTLB домена после map (мост звал домен напрямую).
    pub fn flush_domain_after_map(
        &self,
        domain: &dyn IommuDomain,
        _iova: DmaAddress,
        _len: usize,
    ) -> Result<(), IommuError> {
        self.flush_whole_domain(domain)
    }

    /// Инвалидация IOTLB домена после unmap.
    pub fn flush_domain_after_unmap(
        &self,
        domain: &dyn IommuDomain,
        _iova: DmaAddress,
        _len: usize,
    ) -> Result<(), IommuError> {
        self.flush_whole_domain(domain)
    }

    /// Выделить remapped-MSI для линии: IRTE + сообщение.
    ///
    /// `source_id` — Requester ID устройства (SVT = validate SID);
    /// для не-MSI источников (IO-APIC за IR) — 0 с SVT = no validation.
    ///
    /// Шаг 12: линия регистрируется в реестре «линия → хендл» —
    /// `free_message` гасит запись IRTE и возвращает хендл в пул.
    /// Повторный alloc для живой линии идемпотентен — выдаётся то же
    /// сообщение (двойной alloc без free не течёт хендлами).
    ///
    /// Шаг 25: линии домена MSI пишутся СВОИМ вектором IDT (биекция
    /// «линия ↔ вектор», см. `crate::irq::msi_vector`) — на приёме
    /// вектор опознаёт линию; прежний единый `irq_vector` остался
    /// не-MSI источникам за IR.
    ///
    /// Порядок локов: `irq_handles` → `units` (в `free_message` и
    /// `route_message` так же; обратный порядок запрещён). Реестр
    /// держим до конца — пара «линия ↔ хендл» атомарна относительно
    /// конкурирующих alloc/free той же линии.
    pub fn alloc_message_for(
        &self,
        irq: IrqId,
        cpu: Option<CpuId>,
        source_id: Option<u16>,
    ) -> Result<MsiMessage, MsiError> {
        let mut book = self.irq_handles.lock();
        if let Some(h) = book.handle_of(irq) {
            let msg = MsiRemapMsg::remapped(h);
            return Ok(MsiMessage {
                address: msg.address,
                data: msg.data,
            });
        }
        let handle = book.alloc()?;
        // Цель: физический APIC ID (ядро в xAPIC). Таблицу «логический
        // CPU → APIC ID» держит мост impl/kernel (шаг 25); сюда приходит
        // уже физический идентификатор, None — цель по умолчанию (cpu 0).
        let dst: u32 = cpu.map(|c| c.as_u32()).unwrap_or(0);
        let (sid, svt, sq) = match source_id {
            Some(sid) => (sid, SourceValidationType::VerifyRequesterId, SourceQualifier::FullId),
            None => (0, SourceValidationType::NoValidation, SourceQualifier::FullId),
        };
        let msg = {
            let mut units = self.units.lock();
            let unit = &mut units[0];
            unit.write_irte(handle, self.vector_of_line(irq), dst, false, sid, svt, sq)
        };
        // Хендл с несброшенной записью не возвращается: он потерян.
        let msg = msg.map_err(|_| MsiError::Unsupported)?;
        book.insert(irq, handle, source_id, false);
        Ok(MsiMessage {
            address: msg.address,
            data: msg.data,
        })
    }

    /// Вектор IDT линии (шаг 25): домен MSI — биекция с пулом векторов
    /// `crate::irq::msi_vector` (на приёме вектор опознаёт линию);
    /// не-MSI источники за IR — единая точка входа `irq_vector`.
    fn vector_of_line(&self, irq: IrqId) -> u8 {
        if irq.as_u32() >= system_types::traits::irq::MSI_IRQ_BASE {
            crate::irq::msi_vector(irq.as_u32())
        } else {
            self.irq_vector
        }
    }

    /// Перепрограммировать пункт назначения линии (IRQ affinity, шаг 25):
    /// та же запись IRTE (хендл, вектор, source validation), новый dst.
    /// Сообщение (адрес/данные) НЕ меняется — ключ ремаппинга стабилен,
    /// драйвер не переписывает таблицу MSI-X устройства.
    ///
    /// Порядок локов — как у `alloc_message_for` (`irq_handles` →
    /// `units`). Невыданная линия — `NotAllocated`.
    pub fn route_message(&self, irq: IrqId, cpu: CpuId) -> Result<(), MsiError> {
        let book = self.irq_handles.lock();
        let Some(line) = book.line_of(irq) else {
            return Err(MsiError::NotAllocated);
        };
        let dst: u32 = cpu.as_u32();
        let (sid, svt, sq) = match line.source_id {
            Some(sid) => (sid, SourceValidationType::VerifyRequesterId, SourceQualifier::FullId),
            None => (0, SourceValidationType::NoValidation, SourceQualifier::FullId),
        };
        let mut units = self.units.lock();
        units[0].write_irte(
            line.handle,
            self.vector_of_line(irq),
            dst,
            line.trigger_level,
            sid,
            svt,
            sq,
        )
        .map_err(|_| MsiError::Unsupported)?;
        Ok(())
    }

    /// Смоук-сводка юнитов.
    pub fn describe(&self) -> String {
        let mut s = String::new();
        let units = self.units.lock();
        for (i, u) in units.iter().enumerate() {
            let _ = write!(
                s,
                "vtd[{i}] base={:#x} seg={} ver={:#x} dids={} mgaw={} te|ire|qie={:#x}; ",
                u.reg_base,
                u.segment,
                u.version(),
                u.cap.domain_ids(),
                u.mgaw_bits(),
                u.status_bits()
            );
        }
        s
    }

}

impl IommuBackend for Vtd {
    fn manages(&self, dev: DeviceId) -> bool {
        unit_index(&self.units.lock(), dev).is_some()
    }

    fn new_domain(&self, dev: DeviceId) -> Result<Box<dyn IommuDomain + Send>, IommuError> {
        let mut units = self.units.lock();
        let at = unit_index(&units, dev).ok_or(IommuError::NotBehind)?;
        Ok(Box::new(units[at].new_domain()?))
    }

    fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>) {
        let root = domain.root().as_usize() as u64;
        drop(domain);
        let known = self.units.lock().iter_mut().find_map(|u| u.ids.remove(root));
        if known.is_some() {
            // SAFETY: дерево построил `VtdDomain` из страниц `alloc`;
            // устройство отвязано, кэши домена сброшены (контракт
            // трейта), самого домена уже нет.
            unsafe { free_tree(root, self.hhdm, self.alloc) };
        }
    }

    fn attach(&self, dev: DeviceId, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        let root = domain.root().as_usize() as u64;
        let mut units = self.units.lock();
        let at = unit_index(&units, dev).ok_or(IommuError::NotBehind)?;
        let unit = &mut units[at];
        let did = unit.ids.get(root).ok_or(IommuError::NotBehind)?.did;
        trace_point("vtd: set_context");
        unit.set_context(dev, did, root)?;
        trace_point("vtd: inval_iotlb");
        unit.inval_iotlb_domain(did)?;
        trace_point("vtd: attach готов");
        Ok(())
    }

    fn detach(&self, dev: DeviceId) -> Result<(), IommuError> {
        let mut units = self.units.lock();
        let at = unit_index(&units, dev).ok_or(IommuError::NotBehind)?;
        Ok(units[at].clear_context(dev)?)
    }

    fn iova_window(&self, dev: DeviceId) -> (DmaAddress, usize) {
        let units = self.units.lock();
        let bits = unit_index(&units, dev).map_or(47, |at| units[at].mgaw_bits().min(47));
        (DmaAddress::new(0x1000), (1 << bits) - 0x1000)
    }

    fn untranslated(&self) -> &'static [(u64, u64)] {
        &[crate::iommu_tables::MSI_WINDOW]
    }
}

impl MsiController for Vtd {
    fn alloc_message(&self, irq: IrqId, cpu: Option<CpuId>) -> Result<MsiMessage, MsiError> {
        self.alloc_message_for(irq, cpu, None)
    }

    fn alloc_message_for(
        &self,
        irq: IrqId,
        cpu: Option<CpuId>,
        source_id: Option<u16>,
    ) -> Result<MsiMessage, MsiError> {
        Vtd::alloc_message_for(self, irq, cpu, source_id)
    }

    fn free_message(&self, irq: IrqId) -> Result<(), MsiError> {
        // Шаг 12 (IRTE-освобождение по линии): погасить запись IRTE
        // (not-present + IEC-инвалидация), затем снять пару «линия →
        // хендл» и вернуть хендл в пул — следующий alloc линии
        // переиспользует его. Невыданной линии честно отказываем.
        let mut book = self.irq_handles.lock();
        let handle = book.handle_of(irq).ok_or(MsiError::NotAllocated)?;
        self.units.lock()[0].clear_irte(handle).map_err(|_| MsiError::Unsupported)?;
        let _ = book.take(irq);
        Ok(())
    }

    fn route_message(&self, irq: IrqId, cpu: CpuId) -> Result<(), MsiError> {
        Vtd::route_message(self, irq, cpu)
    }
}

// ---------- Трассировка DMA-пути (диагностика смоука) ----------

/// Sink трассировки: ядро регистрирует на boot'е (serial); no-op в
/// host-тестах арх-слоя. Тот же паттерн, что system_impl::TRACE —
/// слои не пересекаются.
static TRACE: spin::Once<fn(&str)> = spin::Once::new();

/// Подключить sink (однократно, boot).
pub fn set_trace_sink(f: fn(&str)) {
    TRACE.call_once(|| f);
}

/// Записать точку трассировки.
pub(crate) fn trace_point(what: &str) {
    if let Some(f) = TRACE.get() {
        f(what);
    }
}

/// Трассировка с форматированной строкой (diag-дамп регистров QI).
pub(crate) fn trace_point2(msg: &str) {
    if let Some(f) = TRACE.get() {
        f(msg);
    }
}

#[cfg(test)]
mod tests {
    //! Host-тесты реестра IRTE-хендлов (`IrteBook`, шаг 12):
    //! освобождение по линии — чистая логика, железо (запись IRTE,
    //! IEC-инвалидация) — тонкая обвязка, её проверяет загрузка в QEMU.

    use super::*;

    #[test]
    fn alloc_skips_format_handles_and_is_monotonic() {
        let mut book = IrteBook::new();
        // Первая сотня: 1..0xF, затем пропуск 0x10, 0x11..
        let mut seen = Vec::new();
        for _ in 0..100 {
            seen.push(book.alloc().unwrap());
        }
        // Ни один хендл не попадает в поле формата MSI-адреса.
        assert!(seen.iter().all(|h| h & 0xF != 0), "хендлы кратные 0x10 запрещены");
        // Монотонность свежих хендлов (пул пуст).
        assert!(seen.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(seen[0], 1, "счётчик начинается с 1 (0 — не хендл)");
        assert_eq!(seen[14], 0xF, "последняя выдача перед пропуском 0x10");
        assert_eq!(seen[15], 0x11, "0x10 пропущен: поле формата адреса");
        assert_eq!(seen[30], 0x21, "0x20 пропущен тоже");
    }

    #[test]
    fn alloc_exhausts_at_ir_table_size() {
        let mut book = IrteBook::new();
        // Размер IR-таблицы 2^(IR_ORDER+1) = 16384 записей; хендлы
        // выдаются из 1..16384 минус кратные 0x10 → 15360 выдач.
        let mut n = 0usize;
        loop {
            match book.alloc() {
                Ok(_) => n += 1,
                Err(MsiError::Exhausted) => break,
                Err(e) => panic!("неожиданная ошибка: {e:?}"),
            }
        }
        let cap = 1usize << (IR_ORDER + 1);
        let skipped = (cap - 1) / 16; // 0x10..0x3FF0: 1023 штуки
        assert_eq!(n, cap - 1 - skipped, "выданы все хендлы, кроме поля формата");
        // Дальше — только отказ: счётчик не перевыдаётся.
        assert_eq!(book.alloc(), Err(MsiError::Exhausted));
    }

    #[test]
    fn take_recycles_handles_lifo() {
        let mut book = IrteBook::new();
        let a = book.alloc().unwrap();
        let b = book.alloc().unwrap();
        let c = book.alloc().unwrap();
        book.insert(IrqId::new(5), a, Some(0x11), false);
        book.insert(IrqId::new(6), b, None, false);
        book.insert(IrqId::new(7), c, None, false);
        // Снимаем среднюю линию: хендл уходит в пул (LIFO).
        assert_eq!(book.take(IrqId::new(6)), Some(b));
        // Следующий alloc — реюз освобождённого хендла, не нового.
        assert_eq!(book.alloc().unwrap(), b, "LIFO-реюз хендла линии 6");
        // Линия 6 больше не живая: повторный take — None.
        assert_eq!(book.take(IrqId::new(6)), None);
    }

    #[test]
    fn handle_of_is_idempotent_per_line() {
        let mut book = IrteBook::new();
        let h1 = book.alloc().unwrap();
        let h2 = book.alloc().unwrap();
        let h3 = book.alloc().unwrap();
        book.insert(IrqId::new(1), h1, None, false);
        book.insert(IrqId::new(2), h2, Some(0x22), false);
        book.insert(IrqId::new(3), h3, None, false);
        // Живая линия видна ровно своим хендлом.
        assert_eq!(book.handle_of(IrqId::new(2)), Some(h2));
        assert_eq!(book.handle_of(IrqId::new(9)), None);
        // Параметры записи линии — маршруту (route_message).
        assert_eq!(book.line_of(IrqId::new(2)).map(|l| l.source_id), Some(Some(0x22)));
        assert!(book.line_of(IrqId::new(9)).is_none());
        // Снятие линии гасит её; чужие — не задеты.
        assert_eq!(book.take(IrqId::new(2)), Some(h2));
        assert_eq!(book.handle_of(IrqId::new(2)), None);
        assert!(book.line_of(IrqId::new(2)).is_none(), "снятая линия теряет и параметры");
        assert_eq!(book.handle_of(IrqId::new(1)), Some(h1));
        assert_eq!(book.handle_of(IrqId::new(3)), Some(h3));
    }

    #[test]
    fn exhaustion_recovers_after_take() {
        let mut book = IrteBook::new();
        // Первая линия — единственная, что выживет после исчерпания.
        let first = book.alloc().unwrap();
        book.insert(IrqId::new(0), first, None, false);
        // Выжигаем все остальные хендлы.
        while book.alloc().is_ok() {}
        assert_eq!(book.alloc(), Err(MsiError::Exhausted));
        // Снятие единственной живой линии возвращает хендл в пул —
        // аллокатор восстанавливается без переинициализации.
        assert_eq!(book.take(IrqId::new(0)), Some(first));
        assert_eq!(book.alloc().unwrap(), first, "хендл снятой линии снова выдан");
    }

    #[test]
    fn remapped_message_carries_handle_in_address() {
        // Договор адреса remappable-MSI: хендл — биты 19:5, XTD — бит 4.
        let msg = MsiRemapMsg::remapped(0x11);
        assert_eq!(msg.address & 0xFEE0_0000, 0xFEE0_0000);
        assert_eq!((msg.address >> 5) & 0xFFFF, 0x11);
        assert_eq!(msg.address & (1 << 4), 1 << 4, "XTD-бит установлен");
        assert_eq!(msg.data, 0, "subhandle = 0");
    }

    fn audit_domain() -> VtdDomain {
        crate::test_support::setup();
        let hhdm = crate::state::hhdm();
        let alloc: &'static dyn SystemPageAllocator = crate::test_support::alloc();
        let sspt = HwPages::alloc_zeroed(1, alloc, hhdm).unwrap();
        VtdDomain { ssptptr: sspt.phys, hhdm, alloc, mgaw_bits: 48 }
    }

    /// The whole range must be within the unit's address width: checking
    /// its start alone let the tail through, and the unit refused it.
    #[test]
    fn a_range_that_ends_beyond_the_address_width_is_refused() {
        let _arena = crate::test_support::arena_lock();
        let mut d = audit_domain();
        d.mgaw_bits = 39;
        let phys = PhysicalAddress::new(0x5000_0000);
        let top = 1usize << 39;
        let mut map = |iova: usize, len| {
            d.map(DmaAddress::new(iova), phys, len, PageSize::Kb4, DmaFlags::READ)
        };
        assert_eq!(map(top - 0x1000, 0x1000), Ok(()), "the last page fits");
        assert_eq!(map(top - 0x2000, 0x3000), Err(IommuError::OutOfRegion));
        assert_eq!(map(top, 0x1000), Err(IommuError::OutOfRegion));
        assert_eq!(map(usize::MAX & !0xFFF, 0x2000), Err(IommuError::OutOfRegion), "no wrap-around");
    }

    /// audit: DMA_MAP accepts WRITE without READ (rights 0b10).
    #[test]
    fn audit_write_only_mapping_can_be_unmapped() {
        let _arena = crate::test_support::arena_lock();
        let mut d = audit_domain();
        let iova = DmaAddress::new(0x1000);
        d.map(iova, PhysicalAddress::new(0x5000_0000), 4096, PageSize::Kb4, DmaFlags::WRITE).unwrap();
        assert_eq!(d.unmap(iova, 4096), Ok(PhysicalAddress::new(0x5000_0000)));
    }

    /// audit: a map that fails half way must leave nothing the device
    /// can reach: the caller records no mapping for it.
    #[test]
    fn audit_failed_map_leaves_no_pages() {
        let _arena = crate::test_support::arena_lock();
        let mut d = audit_domain();
        let a = crate::test_support::alloc();
        // PDPT + PD + the first PT succeed, the second PT does not.
        a.fail_after.store(a.issued_frames() + 3, core::sync::atomic::Ordering::Relaxed);
        let iova = DmaAddress::new(4 << 20);
        let r = d.map(iova, PhysicalAddress::new(0x5000_0000), 4 << 20, PageSize::Kb4, DmaFlags::READ | DmaFlags::WRITE);
        a.fail_after.store(0, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(r, Err(IommuError::OutOfMemory));
        assert!(d.translate(iova).is_none(), "still mapped: {:?}", d.translate(iova));
    }
}
