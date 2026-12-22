//! Драйвер AMD-Vi (AMD IOMMU).
//!
//! Дополняет VT-d (`iommu.rs`) вторым x86-бэкендом `IommuBackend`:
//! ACPI IVRS -> MMIO-юниты -> Device Table -> v1 host-таблицы (NPT).
//! Форматы и регистры — вендореный крейт `amd-iommu`; здесь только
//! политика: init-последовательность, домены, инвалидации, MSI.
//!
//! Проверено на QEMU `-device amd-iommu,dma-remap=on,intremap=on`
//! (`debug.py --amd-iommu`) и на Zen+ (B450). Семантика QEMU сверена по
//! hw/i386/amd_iommu.c.
//!
//! ## Init (спека 3.4, порядок обязателен)
//!
//! 1. IVRS: на каждую MMIO-базу — один IVHD старшего типа (10h/11h/40h
//!    описывают один блок по-разному). Его записи дают диапазоны
//!    DeviceID блока, настройки DTE (Lint0/Lint1/NMI/SysMgt…), алиасы
//!    мостов и DeviceID IO-APIC/HPET (48h).
//! 2. Таблицы: Device Table на 65536 DTE (2 МиБ), командный буфер и
//!    журнал событий по 4 КиБ. Все DTE — запрет (V=1, TV=1, Mode=0); если
//!    IVRS назвал IO-APIC — и прерываниям тоже (IV=1, IntCtl=00b), кроме
//!    самих IO-APIC/HPET.
//! 3. Области IVMD — тождественные домены, ещё до включения блока.
//! 4. CONTROL: флаги IVHD (Coherent, PassPW, Isoc…), тайм-аут
//!    инвалидации, буферы, затем IOMMU_EN; при IASup — INVALIDATE_ALL.
//!
//! ## Отличия от VT-d, влиявшие на дизайн
//!
//! * Нет QI-очереди: команды — кольцевой буфер (голову двигает
//!   железо, CMD_HEAD; хвост — CMD_TAIL, мы). Синхронизация —
//!   CompletionWait со store в статусное слово.
//! * Домены — v1 host-таблицы: лист = NextLevel 000b, права IR/IW
//!   (биты 61/62), present = PR (бит 0). Проход 4 уровня.
//! * DID общий на все блоки; домен помнит, к каким блокам привязан, и
//!   инвалидации идут только туда.

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use crate::debug;

use alloc::{boxed::Box, string::String, vec::Vec};
use amd_iommu::cmd::{CompletionWait, InvalidateDevTabEntry, InvalidateIommuPages, Opcode};
use amd_iommu::dte::{DeviceTableEntry, PagingMode};
use amd_iommu::ivrs::{dte_setting, DeviceRange, EntryType, Ivhd, IvrsTable, SpecialDevice};
use amd_iommu::regs::{self as aregs, BufferBase, Control, DeviceTableBase, Status};
use ksync::Mutex;

use system_types::traits::iommu::{
    DeviceId, DmaAddress, DmaFlags, IommuBackend, IommuDomain, IommuError,
};
use system_types::traits::irq::{CpuId, IrqId, MSI_IRQ_COUNT};
use system_types::traits::msix::{MsiController, MsiError, MsiMessage};
use system_types::traits::vm::{MapError, PageSize, PhysicalAddress, SystemPageAllocator};

use crate::iommu::Mmio;
use crate::iommu_tables::{DomainIds, ENTRY_ADDR, HwPages, MSI_WINDOW, free_tree};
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

impl From<MapError> for AmdError {
    fn from(_: MapError) -> Self {
        Self::OutOfMemory
    }
}

impl From<AmdError> for IommuError {
    fn from(e: AmdError) -> Self {
        match e {
            AmdError::OutOfMemory => IommuError::OutOfMemory,
            AmdError::Timeout => IommuError::NotFlushed,
            AmdError::BadDevice => IommuError::NotBehind,
            _ => IommuError::NotSupported,
        }
    }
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

/// Биты EFR (Extended Feature Register, MMIO 0x30; спека 3.4.2).
mod efr {
    /// x2APIC-получатели прерываний (XTSup).
    pub const XT_SUP: u64 = 1 << 2;
    /// INVALIDATE_IOMMU_ALL (IASup).
    pub const IA_SUP: u64 = 1 << 6;
    /// Guest APIC / 128-битные IRTE (GASup).
    pub const GA_SUP: u64 = 1 << 7;
    /// Глубина host-таблиц: 00b — 4 уровня, 01b — 5, 10b — 6 (HATS).
    pub const HATS_SHIFT: u64 = 10;
}

/// Флаги IVHD (байт 1, таблица 96) и соответствующие биты CONTROL.
mod ivhd_flags {
    pub const HT_TUN_EN: u8 = 1 << 0;
    pub const PASS_PW: u8 = 1 << 1;
    pub const RES_PASS_PW: u8 = 1 << 2;
    pub const ISOC: u8 = 1 << 3;
    pub const COHERENT: u8 = 1 << 5;
}

/// Тайм-аут инвалидации в CONTROL: 4 = 1 с (как у Linux).
const INV_TIMEOUT_1S: u8 = 4;

/// Блок без когерентного обхода таблиц (IVHD без Coherent) читает
/// память мимо кэша CPU: каждую запись таблиц, которую он читает, надо
/// вытолкнуть из кэша, иначе отозванное отображение продолжит работать.
static FLUSH_TABLES: AtomicBool = AtomicBool::new(false);

/// Вытолкнуть строки кэша `[p, p+len)` в память, если блок некогерентен.
fn flush_lines(p: *const u8, len: usize) {
    if !FLUSH_TABLES.load(Ordering::Relaxed) {
        return;
    }
    let start = p as usize & !63;
    let end = p as usize + len;
    let mut line = start;
    while line < end {
        // SAFETY: строка принадлежит живой таблице в HHDM.
        unsafe { core::arch::x86_64::_mm_clflush(line as *const u8) };
        line += 64;
    }
    // SAFETY: барьер без операндов.
    unsafe { core::arch::x86_64::_mm_mfence() };
}

/// Атомарная 16-байтная запись (128-битная IRTE). `p` выровнен на 16.
#[target_feature(enable = "cmpxchg16b")]
unsafe fn store128(p: *mut u128, v: u128) {
    use core::sync::atomic::Ordering::SeqCst;
    // SAFETY: p — живая выровненная запись таблицы (контракт вызывающего).
    let mut cur = unsafe { ptr::read_volatile(p) };
    loop {
        let prev = unsafe { core::arch::x86_64::cmpxchg16b(p, cur, v, SeqCst, SeqCst) };
        if prev == cur {
            return;
        }
        cur = prev;
    }
}

/// Таблица переназначения прерываний одного устройства (спека 2.2.5):
/// 1024 IRTE — по 32 бита (страница) или, в режиме x2APIC, по 128 бит
/// (4 страницы). MSI устройства несёт в
/// data[10:0] индекс записи; вектор и получателя задаёт запись — само
/// устройство (и драйвер, пишущий его таблицу MSI-X) выбрать их не может.
struct Irt {
    dev: u16,
    table: HwPages,
    used: [u64; IRT_ENTRIES / 64],
}

/// log2 числа записей IRT (IntTabLen).
const IRT_LEN_LOG2: u64 = 10;
const IRT_ENTRIES: usize = 1 << IRT_LEN_LOG2;

/// Поля прерываний в q2 DTE (биты 191:128): IV (128), IntTabLen
/// (132:129), IntTablePtr (179:134), INITPass/EIntPass/NMIPass
/// (186:184), IntCtl (189:188), Lint0Pass/Lint1Pass (191:190).
const DTE_IR_MASK: u64 = 0x1F | (((1u64 << 46) - 1) << 6) | (0b111 << 56) | (0b11 << 60) | (0b11 << 62);
/// SysMgt в q1 DTE (биты 105:104).
const DTE_SYSMGT_MASK: u64 = 0b11 << 40;

/// Блоки для разбора журнала событий по таймеру.
static ACTIVE: AtomicPtr<AmdVi> = AtomicPtr::new(core::ptr::null_mut());
/// TSC последнего разбора (не чаще раза в ~2^28 тактов, ~0.1 с).
static LAST_POLL: AtomicU64 = AtomicU64::new(0);

/// Разбор журнала событий из таймерного прерывания: сбой DMA виден и
/// тогда, когда драйвер завис и отображений больше не делает. Лок
/// блоков берётся только `try_lock` (прерванный код мог держать его сам).
pub fn poll_events() {
    let amd = ACTIVE.load(Ordering::Acquire);
    if amd.is_null() {
        return;
    }
    let now = unsafe { core::arch::x86_64::_rdtsc() };
    let last = LAST_POLL.load(Ordering::Relaxed);
    if now.wrapping_sub(last) < 1 << 28
        || LAST_POLL.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err()
    {
        return;
    }
    // SAFETY: ACTIVE хранит &'static AmdVi (leak в dma::init).
    let amd = unsafe { &*amd };
    if let Some(mut units) = amd.units.try_lock() {
        for unit in units.iter_mut() {
            unit.drain_events();
        }
    }
}

/// DTE запрета: V=1, TV=1 без таблицы страниц, IR=IW=0.
fn deny_dte() -> DeviceTableEntry {
    DeviceTableEntry::new().with_valid(true).with_translation_valid(true)
}

/// DTE домена с таблицей страниц (права решают листья).
fn domain_dte(root: u64, did: u16) -> DeviceTableEntry {
    DeviceTableEntry::new()
        .with_valid(true)
        .with_translation_valid(true)
        .with_paging_mode(PagingMode::Level4)
        .with_host_page_table_root(root)
        .with_domain_id(did)
        .with_ir(true)
        .with_iw(true)
}

/// Device Table на полное 16-битное пространство DeviceID: 65536 DTE
/// по 32 Б = 512 страниц (size code 511, спека 3.3.1).
const DEVTAB_PAGES: usize = 512;
const DEVTAB_ENTRIES: usize = DEVTAB_PAGES * 4096 / 32;

/// Прямая область IVMD (Unity/ExclusionRange): устройства должны видеть
/// её как есть — буферы прошивки (USB legacy, SMM, кадр встроенной
/// графики). Держится и в домене драйвера (`dma.rs`, как RMRR у VT-d).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnityRegion {
    /// Сегмент PCI; `None` — все устройства всех блоков (IVMD 20h).
    pub segment: Option<u16>,
    pub first: u16,
    pub last: u16,
    /// Физический = IOVA, выровнено по странице.
    pub base: u64,
    pub len: u64,
    pub rights: DmaFlags,
}

impl UnityRegion {
    fn applies(&self, segment: u16, id: u16) -> bool {
        self.segment.is_none_or(|s| s == segment) && (self.first..=self.last).contains(&id)
    }
}

/// Прямые области IVMD таблицы (флаги: бит 0 Unity, 1 IR, 2 IW, 3
/// ExclusionRange). Область без прав пропускается.
pub fn ivmd_regions(ivrs: &IvrsTable) -> Vec<UnityRegion> {
    let mut out = Vec::new();
    for m in ivrs.ivmd_units() {
        let flags = m.flags();
        if flags & 0b1001 == 0 || m.length_bytes() == 0 {
            continue;
        }
        let excl = flags & 0b1000 != 0;
        let mut rights = DmaFlags::empty();
        if excl || flags & 0b10 != 0 {
            rights |= DmaFlags::READ;
        }
        if excl || flags & 0b100 != 0 {
            rights |= DmaFlags::WRITE;
        }
        if rights.is_empty() {
            continue;
        }
        let (segment, first, last) = match m.type_byte() {
            0x20 => (None, 0, u16::MAX),
            0x21 => (Some(m.segment()), m.device_id(), m.device_id()),
            0x22 => (Some(m.segment()), m.device_id(), m.aux_data()),
            _ => continue,
        };
        if first > last {
            continue;
        }
        let base = m.base() & !0xFFF;
        let end = (m.base().saturating_add(m.length_bytes()) + 0xFFF) & !0xFFF;
        out.push(UnityRegion { segment, first, last, base, len: end - base, rights });
    }
    out
}

/// Один блок AMD-Vi: MMIO + таблицы + кольцо команд.
struct AmdUnit {
    /// Физадрес MMIO-блока (IOMMU MMIO base из IVHD).
    reg_base: u64,
    segment: u16,
    mmio: Mmio,
    /// Флаги выбранного IVHD.
    ivhd_flags: u8,
    /// Extended Feature Register.
    efr: u64,
    /// Device Table: 65536 DTE по 32Б.
    devtab: HwPages,
    /// Командный буфер: 4КБ = 256 команд по 16Б.
    cmdbuf: HwPages,
    /// Журнал событий: 4КБ.
    evtlog: HwPages,
    /// Хвост командного кольца (индекс записи).
    cmd_tail: usize,
    /// Число команд в кольце.
    cmd_entries: usize,
    /// Статусное слово CompletionWait: физадрес.
    status_phys: u64,
    /// Статусное слово: HHDM-указатель.
    status_ptr: *mut u32,
    /// Число, которое запишет туда последний CompletionWait.
    wait_seq: u32,
    /// Включён ли блок: до включения DTE пишутся без инвалидаций.
    enabled: bool,
    /// 128-битные IRTE с 32-битным получателем (GAEn + XTEn): x2APIC.
    ga: bool,
    /// Диапазоны DeviceID из IVHD (с настройками, алиасами, 48h).
    ranges: Vec<DeviceRange>,
    /// Прерывания устройств без таблицы IRT отклоняются (IV=1,
    /// IntCtl=00b). Только если IVRS назвал IO-APIC: его DeviceID
    /// остаётся с IV=0, иначе погибли бы все GSI (таймер, SCI, PS/2).
    block_irq: bool,
    /// Домены прямых областей IVMD: `(первый, последний DeviceID,
    /// корень, DID)` — DTE после detach возвращается к ним, а не к запрету.
    unity: Vec<(u16, u16, u64, u16)>,
    /// Таблицы переназначения прерываний (IRT) по устройствам.
    irts: Vec<Irt>,
    /// Последнее показанное событие и сколько раз оно повторилось.
    last_event: u64,
    repeats: u64,
}

unsafe impl Send for AmdUnit {}
unsafe impl Sync for AmdUnit {}

impl AmdUnit {
    fn w32(&self, off: u64, v: u32) {
        unsafe { self.mmio.write32(self.reg_base, off, v) }
    }
    fn r64(&self, off: u64) -> u64 {
        unsafe { self.mmio.read64(self.reg_base, off) }
    }
    fn w64(&self, off: u64, v: u64) {
        unsafe { self.mmio.write64(self.reg_base, off, v) }
    }

    /// Покрывает ли IVHD блока DeviceID.
    fn covers(&self, id: u16) -> bool {
        self.ranges.iter().any(|r| (r.first..=r.last).contains(&id))
    }

    /// Настройка DTE из IVHD (последняя подходящая запись точнее).
    fn setting_of(&self, id: u16) -> u8 {
        self.ranges.iter().rev().find(|r| (r.first..=r.last).contains(&id)).map_or(0, |r| r.setting)
    }

    /// Requester ID, под которым приходят запросы устройства (42h/43h).
    fn alias_of(&self, id: u16) -> Option<u16> {
        self.ranges
            .iter()
            .rev()
            .find(|r| r.alias.is_some() && (r.first..=r.last).contains(&id))
            .and_then(|r| r.alias)
            .filter(|&a| a != id)
    }

    /// IO-APIC или HPET (48h): их прерывания идут как есть.
    fn is_special(&self, id: u16) -> bool {
        self.ranges.iter().any(|r| r.special.is_some() && r.first == id)
    }

    /// Домен IVMD устройства, если прошивка его требует.
    fn unity_of(&self, id: u16) -> Option<(u64, u16)> {
        self.unity.iter().find(|u| (u.0..=u.1).contains(&id)).map(|u| (u.2, u.3))
    }

    /// DTE устройства из перевода `base`: SysMgt и pass-биты из IVHD,
    /// поля прерываний — таблица IRT, транзит (IO-APIC/HPET, или запрет
    /// выключен) или отказ.
    fn compose(&self, id: u16, mut dte: DeviceTableEntry) -> DeviceTableEntry {
        let setting = self.setting_of(id);
        dte.q1 = (dte.q1 & !DTE_SYSMGT_MASK) | dte_setting::q1_bits(setting);
        dte.q2 &= !DTE_IR_MASK;
        if let Some(irt) = self.irts.iter().find(|t| t.dev == id) {
            // IV=1, 2^10 записей, IntCtl=10b (переназначать fixed/arbitrated).
            dte.q2 |= 1 | (IRT_LEN_LOG2 << 1) | (irt.table.phys & (((1u64 << 46) - 1) << 6)) | (0b10 << 60);
            dte.q2 |= dte_setting::q2_bits(setting);
        } else if self.block_irq && !self.is_special(id) {
            // IV=1, IntCtl=00b: fixed/arbitrated — отказ; NMI/INIT/ExtInt/
            // LINT — как велит IVHD.
            dte.q2 |= 1 | dte_setting::q2_bits(setting);
        }
        dte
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
        flush_lines(slot as *const u8, 16);
        self.cmd_tail = (self.cmd_tail + 1) % self.cmd_entries;
        self.w32(aregs::CMD_TAIL, (self.cmd_tail * 16) as u32);
    }

    /// Исполнить команды: за ними — CompletionWait со store в
    /// статус-слово, которое и поллим.
    ///
    /// У каждого ожидания своё число: ответ прошлого, опоздавший после
    /// таймаута, не сойдёт за ответ этого. Пока на прошлое не ответили,
    /// новые команды не ставятся — кольцо замершего блока не
    /// переполнится.
    fn run(&mut self, commands: &[[u32; 4]]) -> Result<(), AmdError> {
        if !self.answered() {
            return Err(AmdError::Timeout);
        }
        self.wait_seq = self.wait_seq.wrapping_add(1);
        for &command in commands {
            self.cmd_submit(command);
        }
        let cw = CompletionWait::new().with_store(self.status_phys, u64::from(self.wait_seq));
        self.cmd_submit(cw.encode());
        for _ in 0..1_000_000u32 {
            if self.answered() {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(AmdError::Timeout)
    }

    /// Последний CompletionWait исполнен.
    fn answered(&self) -> bool {
        if FLUSH_TABLES.load(Ordering::Relaxed) {
            // Некогерентный блок пишет слово мимо кэша.
            // SAFETY: строка статусной страницы блока.
            unsafe { core::arch::x86_64::_mm_clflush(self.status_ptr as *const u8) };
        }
        // SAFETY: слово в странице блока, пишет его железо.
        unsafe { ptr::read_volatile(self.status_ptr) == self.wait_seq }
    }

    /// Разбирает журнал событий блока (16-байтные записи между EVT_HEAD
    /// и EVT_TAIL) в журнал ядра: IO_PAGE_FAULT, ILLEGAL_DEV_TABLE_ENTRY
    /// и прочие. Без этого сбой DMA на железе тих — устройство просто
    /// «не отвечает». Зовётся на map/unmap/attach/detach и по таймеру
    /// (EventIntEn ждёт MSI самого IOMMU — нужен PCI config блока).
    fn drain_events(&mut self) {
        // Без кучи и без ожидания порта: зовётся и из таймерного IRQ.
        use core::fmt::Write as _;
        let mut out = debug::PanicSink;
        const SIZE: usize = 4096;
        const SHOWN: usize = 8;
        let mut head = (self.r64(aregs::EVT_HEAD) as usize) & (SIZE - 1) & !0xF;
        let tail = (self.r64(aregs::EVT_TAIL) as usize) & (SIZE - 1) & !0xF;
        let mut shown = 0usize;
        let mut skipped = 0usize;
        while head != tail {
            let w = unsafe {
                let p = self.evtlog.ptr.add(head) as *const u32;
                if FLUSH_TABLES.load(Ordering::Relaxed) {
                    core::arch::x86_64::_mm_clflush(p as *const u8);
                }
                [
                    ptr::read_volatile(p),
                    ptr::read_volatile(p.add(1)),
                    ptr::read_volatile(p.add(2)),
                    ptr::read_volatile(p.add(3)),
                ]
            };
            // Одинаковые подряд (устройство, адрес, код) — одной строкой:
            // отказ устройства без драйвера повторяется тысячами.
            let key = (w[0] & 0xFFFF) as u64 | ((w[1] >> 28) as u64) << 16 | ((w[3] as u64) << 32 | w[2] as u64) << 20;
            if key == self.last_event {
                self.repeats += 1;
                head = (head + 16) % SIZE;
                continue;
            }
            if self.repeats > 0 {
                let _ = write!(out, "amdvi: (repeated {} times)\n", self.repeats);
                self.repeats = 0;
            }
            self.last_event = key;
            if shown < SHOWN {
                let code = w[1] >> 28;
                let name = match code {
                    0x1 => "ILLEGAL_DEV_TABLE_ENTRY",
                    0x2 => "IO_PAGE_FAULT",
                    0x3 => "DEV_TAB_HARDWARE_ERROR",
                    0x4 => "PAGE_TAB_HARDWARE_ERROR",
                    0x5 => "ILLEGAL_COMMAND_ERROR",
                    0x6 => "COMMAND_HARDWARE_ERROR",
                    0x7 => "IOTLB_INV_TIMEOUT",
                    0x8 => "INVALID_DEVICE_REQUEST",
                    _ => "event",
                };
                let dev = w[0] & 0xFFFF;
                let addr = (w[3] as u64) << 32 | w[2] as u64;
                let _ = write!(
                    out,
                    "amdvi: {name} dev={:02x}:{:02x}.{} addr={:#x} flags={:#x} dom={:#x}\n",
                    dev >> 8,
                    (dev >> 3) & 0x1F,
                    dev & 7,
                    addr,
                    (w[1] >> 16) & 0xFFF,
                    w[1] & 0xFFFF,
                );
                shown += 1;
            } else {
                skipped += 1;
            }
            head = (head + 16) % SIZE;
        }
        self.w64(aregs::EVT_HEAD, head as u64);
        if skipped > 0 {
            let _ = write!(out, "amdvi: {skipped} more events\n");
        }
        // Переполнение останавливает журнал: сбросить (W1C) и включить
        // заново (спека 3.4.11: EventLogEn 0 -> 1).
        if Status::new(self.r64(aregs::STATUS)).contains(Status::EVT_OVERFLOW) {
            let _ = out.write_str("amdvi: event log overflow\n");
            let ctrl = self.r64(aregs::CONTROL);
            self.w64(aregs::CONTROL, ctrl & !Control::EVT_LOG_EN.bits());
            self.w64(aregs::STATUS, Status::EVT_OVERFLOW.bits());
            self.w64(aregs::EVT_HEAD, 0);
            self.w64(aregs::EVT_TAIL, 0);
            self.w64(aregs::CONTROL, ctrl | Control::EVT_LOG_EN.bits());
        }
    }

    /// DTE устройства (через [`Self::compose`]) и его алиаса из IVHD.
    fn write_dte_aliased(&mut self, id: u16, base: DeviceTableEntry) -> Result<(), AmdError> {
        let dte = self.compose(id, base);
        self.write_dte(id, dte)?;
        if let Some(alias) = self.alias_of(id) {
            self.write_dte(alias, dte)?;
        }
        Ok(())
    }

    /// Текущая DTE устройства.
    fn read_dte(&self, id: u16) -> DeviceTableEntry {
        let slot = unsafe { self.devtab.ptr.add(id as usize * 32) as *const u64 };
        unsafe {
            DeviceTableEntry {
                q0: ptr::read_volatile(slot),
                q1: ptr::read_volatile(slot.add(1)),
                q2: ptr::read_volatile(slot.add(2)),
                q3: ptr::read_volatile(slot.add(3)),
            }
        }
    }

    /// Свободный индекс IRT устройства; таблица создаётся при первом
    /// MSI и ставится в его DTE (домен и права не меняются).
    fn irte_alloc(&mut self, id: u16, alloc: &dyn SystemPageAllocator, hhdm: HhdmView) -> Result<u16, MsiError> {
        if !self.irts.iter().any(|t| t.dev == id) {
            self.irts.try_reserve(1).map_err(|_| MsiError::Exhausted)?;
            let pages = if self.ga { 4 } else { 1 };
            let table = HwPages::alloc_zeroed(pages, alloc, hhdm).map_err(|_| MsiError::Exhausted)?;
            flush_lines(table.ptr, pages * 4096);
            self.irts.push(Irt { dev: id, table, used: [0; IRT_ENTRIES / 64] });
            let dte = self.read_dte(id);
            self.write_dte_aliased(id, dte).map_err(|_| MsiError::Unsupported)?;
        }
        let irt = self.irts.iter_mut().find(|t| t.dev == id).ok_or(MsiError::Exhausted)?;
        for (w, word) in irt.used.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros() as usize;
                *word |= 1 << bit;
                return Ok((w * 64 + bit) as u16);
            }
        }
        Err(MsiError::Exhausted)
    }

    /// Записать IRTE: RemapEn, Fixed, физический режим, получатель (APIC
    /// ID), вектор; `None` гасит запись и, когда блок её забыл,
    /// освобождает индекс. Формат —
    /// 32-битный (GAEn=0: получатель 8 бит) или 128-битный с GuestMode=0
    /// (получатель 31:8 + 127:120, вектор 71:64). Затем
    /// INVALIDATE_INTERRUPT_TABLE для устройства и его алиаса.
    fn irte_write(&mut self, id: u16, index: u16, target: Option<(u8, u32)>) -> Result<(), MsiError> {
        let ga = self.ga;
        if let Some((_, dest)) = target {
            if !ga && dest > 0xFF {
                return Err(MsiError::InvalidCpu);
            }
        }
        let at = self.irts.iter().position(|t| t.dev == id).ok_or(MsiError::NotAllocated)?;
        let irt = &self.irts[at];
        if ga {
            let (lo, hi) = match target {
                Some((vector, dest)) => (
                    1 | (u64::from(dest & 0xFF_FFFF) << 8),
                    u64::from(vector) | (u64::from(dest >> 24) << 56),
                ),
                None => (0, 0),
            };
            let slot = unsafe { (irt.table.ptr as *mut u128).add(index as usize) };
            // Одной 16-байтной записью: блок не должен увидеть получателя,
            // собранного из старой и новой половин.
            unsafe { store128(slot, u128::from(lo) | u128::from(hi) << 64) };
            flush_lines(slot as *const u8, 16);
        } else {
            let value = match target {
                Some((vector, dest)) => 1 | (dest << 8) | (u32::from(vector) << 16),
                None => 0,
            };
            let slot = unsafe { (irt.table.ptr as *mut u32).add(index as usize) };
            unsafe { ptr::write_volatile(slot, value) };
            flush_lines(slot as *const u8, 4);
        }
        let forget = |dev: u16| {
            [u32::from(dev), (Opcode::INVALIDATE_INTERRUPT_TABLE.0 as u32) << 28, 0, 0]
        };
        match self.alias_of(id) {
            Some(alias) => self.run(&[forget(id), forget(alias)]),
            None => self.run(&[forget(id)]),
        }
        .map_err(|_| MsiError::Unsupported)?;
        if target.is_none() {
            self.irts[at].used[index as usize / 64] &= !(1 << (index % 64));
        }
        Ok(())
    }

    fn write_dte(&mut self, id: u16, dte: DeviceTableEntry) -> Result<(), AmdError> {
        let idx = id as usize;
        if idx >= DEVTAB_ENTRIES {
            return Err(AmdError::BadDevice);
        }
        let slot = unsafe { self.devtab.ptr.add(idx * 32) as *mut [u64; 4] };
        // q0 (V, TV, корень) — последним: блок не должен увидеть новый
        // перевод со старыми правами и прерываниями.
        unsafe {
            ptr::write_volatile(&mut (*slot)[3], dte.q3);
            ptr::write_volatile(&mut (*slot)[2], dte.q2);
            ptr::write_volatile(&mut (*slot)[1], dte.q1);
            ptr::write_volatile(&mut (*slot)[0], dte.q0);
        }
        flush_lines(slot as *const u8, 32);
        if !self.enabled {
            return Ok(());
        }
        // Кэш DTE у железа сбрасывается командой (спека 2.4.2).
        let (d0, d1) = InvalidateDevTabEntry { device_id: id }.encode();
        self.run(&[[d0, d1, 0, 0]])
    }

    /// Инвалидация `[iova, iova+len)` домена: наименьший выровненный
    /// блок степени двойки (спека 2.4.3). `pde` — и промежуточные записи
    /// (после map: новые таблицы уровней; NpCache без PCI config не
    /// узнать, поэтому сброс после map остаётся).
    fn inval_pages(&mut self, did: u16, iova: u64, len: u64, pde: bool) -> Result<(), AmdError> {
        self.run(&[InvalidateIommuPages::range(did, iova, len, pde).encode()])
    }

    /// Программирование блока: базы буферов (CONTROL ещё выключен).
    fn program_bases(&self) {
        // Прошивка могла оставить блок включённым: менять базы на ходу
        // нельзя (спека 3.4.1).
        let ctrl = self.r64(aregs::CONTROL);
        if ctrl & Control::IOMMU_EN.bits() != 0 {
            debug::log(&alloc::format!("amdvi: unit {:#x} left enabled by firmware, resetting\n", self.reg_base));
            self.w64(aregs::CONTROL, 0);
        }
        let dtb = DeviceTableBase::new(self.devtab.phys, (self.devtab.pages - 1) as u16);
        self.w64(aregs::DEV_TABLE_BASE, dtb.bits());
        // Командный буфер и журнал: 4КБ -> порядок длины N = 8.
        self.w64(aregs::CMD_BUF_BASE, BufferBase::new(self.cmdbuf.phys, 8).bits());
        self.w64(aregs::EVT_BUF_BASE, BufferBase::new(self.evtlog.phys, 8).bits());
        self.w32(aregs::CMD_HEAD, 0);
        self.w32(aregs::CMD_TAIL, 0);
        self.w32(aregs::EVT_HEAD, 0);
        self.w32(aregs::EVT_TAIL, 0);
    }

    /// Включение: флаги IVHD в CONTROL, буферы, затем IOMMU_EN; кэши
    /// блока — INVALIDATE_IOMMU_ALL, если он его умеет.
    fn enable(&mut self) -> Result<(), AmdError> {
        let f = self.ivhd_flags;
        let mut ctrl = Control::new(0)
            .with_evt_log_en(true)
            .with_cmd_buf_en(true)
            .with_invalidation_timeout(INV_TIMEOUT_1S)
            .bits();
        for (flag, bit) in [
            (ivhd_flags::HT_TUN_EN, Control::HT_TUN_EN),
            (ivhd_flags::PASS_PW, Control::PASSPW_EN),
            (ivhd_flags::RES_PASS_PW, Control::RESPASSPW_EN),
            (ivhd_flags::ISOC, Control::ISOC_EN),
            (ivhd_flags::COHERENT, Control::COHERENT_EN),
        ] {
            if f & flag != 0 {
                ctrl |= bit.bits();
            }
        }
        if self.ga {
            // 128-битные IRTE без виртуального APIC (GAMEn=000b) и
            // 32-битные получатели.
            ctrl |= Control::GA_EN.bits() | Control::XT_EN.bits();
        }
        self.w64(aregs::CONTROL, ctrl);
        // IOMMU_EN последним: DTE обрабатываются только при включении.
        self.w64(aregs::CONTROL, ctrl | Control::IOMMU_EN.bits());
        let mut running = false;
        for _ in 0..1_000_000u32 {
            let st = Status::new(self.r64(aregs::STATUS));
            if st.contains(Status::CMD_BUF_RUN | Status::EVT_RUN) {
                running = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !running {
            return Err(AmdError::Timeout);
        }
        self.enabled = true;
        if self.efr & efr::IA_SUP != 0 {
            self.run(&[[0, (Opcode::INVALIDATE_IOMMU_ALL.0 as u32) << 28, 0, 0]])?;
        }
        Ok(())
    }
}

// ---------- Домен ----------

/// Домен AMD-Vi: дерево v1 host-таблиц (NPT).
///
/// Проход 4 уровней (Mode=4): PTE — NextLevel 000b (лист), PR (бит 0),
/// права IR/IW (61/62). Физика — биты 51:12. DID знает [`AmdVi`], по
/// корню дерева; он же делает инвалидации после map/unmap
/// (`AmdVi::flush_domain_*`): командные кольца у блоков. Страницы
/// дерева возвращает [`IommuBackend::retire_domain`].
pub struct AmdDomain {
    root_phys: u64,
    hhdm: HhdmView,
    alloc: &'static dyn SystemPageAllocator,
}

impl AmdDomain {
    /// Проход v1-таблиц: вернуть указатель PTE для iova.
    ///
    /// `alloc_missing` — создавать промежуточные уровни (map) или
    /// требовать существующие (unmap/translate). Лист — NextLevel 000b.
    fn walk(&mut self, iova: u64, alloc_missing: bool) -> Result<*mut u64, IommuError> {
        // 4 уровня: биты 47:39, 38:30, 29:21, 20:12. `level` 5..2 здесь —
        // уровни спецификации 4..1 (лист — уровень 1, наш 2).
        let mut table = self.root_phys;
        for level in (2..=5usize).rev() {
            let shift = (level - 2) * 9 + 12; // 39, 30, 21, 12
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let pte = unsafe {
                ((self.hhdm.base() + table as usize) as *mut u64).add(idx)
            };
            let v = unsafe { ptr::read_volatile(pte) };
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
                let pages = HwPages::alloc_zeroed(1, self.alloc, self.hhdm)
                    .map_err(|_| IommuError::OutOfMemory)?;
                flush_lines(pages.ptr, 4096);
                // NextLevel — уровень (по спецификации) таблицы, на которую
                // указывает запись: 3, 2, 1.
                let nl = (level - 2) as u64;
                // IR/IW на промежуточных: AMD-Vi проверяет права на каждом
                // уровне обхода (И по пути); ограничивает лист.
                let entry = (pages.phys & ENTRY_ADDR) | 1 | (nl << 9) | (1 << 61) | (1 << 62);
                unsafe { ptr::write_volatile(pte, entry) };
                flush_lines(pte as *const u8, 8);
                table = pages.phys;
            } else {
                table = v & ENTRY_ADDR;
            }
        }
        unreachable!("walk: 4 уровня всегда возвращаются на уровне 2")
    }

    /// Откат частично установленной мапы: уже записанные PTE — в ноль
    /// (аудит 2026-12-19, та же ошибка, что в VT-d).
    fn undo_partial(&mut self, iova: u64, written: u64) {
        for off in (0..written).step_by(4096) {
            if let Ok(pte) = self.walk(iova + off, false) {
                unsafe { ptr::write_volatile(pte, 0) };
                flush_lines(pte as *const u8, 8);
            }
        }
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
        // 4 уровня = 48 бит IOVA (HATS ≥ 4 у любого блока).
        let ends_within = |base: u64, bits: u32| {
            base.checked_add(len as u64 - 1).is_some_and(|last| last >> bits == 0)
        };
        if !ends_within(iova, 48) || !ends_within(phys, 52) {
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
        let mut written = 0u64;
        for off in (0..len as u64).step_by(4096) {
            let pte = match self.walk(iova + off, true) {
                Ok(pte) => pte,
                Err(e) => {
                    self.undo_partial(iova, written);
                    return Err(e);
                }
            };
            if unsafe { ptr::read_volatile(pte) } & 1 != 0 {
                self.undo_partial(iova, written);
                return Err(IommuError::AlreadyMapped);
            }
            unsafe {
                ptr::write_volatile(
                    pte,
                    ((phys + off) & ENTRY_ADDR) | pte_bits,
                )
            };
            flush_lines(pte as *const u8, 8);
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
            let pte = self.walk(iova + off, false)?;
            let old = unsafe { ptr::read_volatile(pte) };
            if old & 1 == 0 {
                return Err(IommuError::NotMapped);
            }
            if first.is_none() {
                first = Some(old & ENTRY_ADDR);
            }
            unsafe { ptr::write_volatile(pte, 0) };
            flush_lines(pte as *const u8, 8);
        }
        first
            .map(|p| PhysicalAddress::new(p as usize))
            .ok_or(IommuError::NotMapped)
    }

    fn translate(&self, iova: DmaAddress) -> Option<(PhysicalAddress, DmaFlags)> {
        // Только чтение: спуск без аллокации уровней.
        let iova = iova.as_usize() as u64;
        let mut table = self.root_phys;
        for level in (2..=5usize).rev() {
            let shift = (level - 2) * 9 + 12;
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
                    PhysicalAddress::new((v & ENTRY_ADDR) as usize),
                    flags,
                ));
            }
            table = v & ENTRY_ADDR;
        }
        None
    }

    fn flush(&mut self, _iova: DmaAddress, _len: usize) {
        // Инвалидации делает владелец (AmdVi::flush_domain_*): доступ к
        // командным кольцам блоков из домена невозможен.
    }
}

// ---------- Бэкенд ----------

/// AMD-Vi бэкенд: блоки из IVRS + карта доменов.
pub struct AmdVi {
    units: Mutex<Vec<AmdUnit>>,
    /// Живые домены: DID общий на все блоки, домен помнит, к каким его
    /// привязывали. Порядок локов: `msi_book` → `units` → `domains`.
    domains: Mutex<DomainIds>,
    /// Выданные MSI: `(линия, DeviceID, индекс IRTE)`. Место под все
    /// линии домена MSI занято сразу.
    msi_book: Mutex<Vec<(u32, u16, u16)>>,
    /// Вектор IDT для remapped-прерываний (единый, как у VT-d).
    pub irq_vector: u8,
    /// Аллокатор доменных таблиц (копия из init — для new_domain).
    alloc: &'static dyn SystemPageAllocator,
    /// HHDM-вид (копия из init — для new_domain).
    hhdm: HhdmView,
}

/// Блок, которому принадлежит устройство: покрывающий его IVHD своего
/// сегмента, иначе первый блок сегмента (устройство, о котором IVHD
/// умолчал, всё равно идёт через корневой комплекс сегмента).
fn unit_index(units: &[AmdUnit], dev: u32) -> Option<usize> {
    let segment = (dev >> 16) as u16;
    let id = dev as u16;
    units
        .iter()
        .position(|u| u.segment == segment && u.covers(id))
        .or_else(|| units.iter().position(|u| u.segment == segment))
}

/// Ранг типа IVHD: из нескольких описаний одного блока берётся старший.
fn ivhd_rank(h: &Ivhd<'_>) -> u8 {
    match h.entry_type() {
        EntryType::IvhdType40 => 3,
        EntryType::IvhdType11 => 2,
        _ => 1,
    }
}

impl AmdVi {
    /// Инициализация по IVRS: блоки, таблицы, IVMD, CONTROL.
    pub fn init(
        ivrs: &IvrsTable,
        alloc: &'static dyn SystemPageAllocator,
        hhdm: HhdmView,
        irq_vector: u8,
        madt_ioapics: &[u8],
    ) -> Result<Self, AmdError> {
        // Один IVHD на MMIO-базу: QEMU и прошивки кладут 10h и 11h (и
        // 40h) об одном блоке — второй юнит затёр бы регистры первого.
        let mut chosen: Vec<Ivhd<'_>> = Vec::new();
        for ivhd in ivrs.ivhd_units() {
            if ivhd.base_address() == 0 {
                return Err(AmdError::BadIvrs);
            }
            match chosen.iter_mut().find(|c| c.base_address() == ivhd.base_address()) {
                Some(c) if ivhd_rank(&ivhd) > ivhd_rank(c) => *c = ivhd,
                Some(_) => {}
                None => chosen.push(ivhd),
            }
        }
        if chosen.is_empty() || chosen.len() > 32 {
            return Err(AmdError::BadIvrs);
        }
        // Таблицы выталкиваются из кэша, если хоть один блок некогерентен.
        let coherent = chosen.iter().all(|h| h.flags() & ivhd_flags::COHERENT != 0);
        FLUSH_TABLES.store(!coherent, Ordering::Relaxed);

        let mut units: Vec<AmdUnit> = Vec::new();
        for ivhd in &chosen {
            let reg_base = ivhd.base_address();
            let mmio = Mmio::new(hhdm.base());
            let ranges: Vec<DeviceRange> = ivhd.device_ranges().collect();
            let devtab = HwPages::alloc_zeroed(DEVTAB_PAGES, alloc, hhdm)?;
            let cmdbuf = HwPages::alloc_zeroed(1, alloc, hhdm)?;
            let evtlog = HwPages::alloc_zeroed(1, alloc, hhdm)?;
            let status_page = HwPages::alloc_zeroed(1, alloc, hhdm)?;
            let status_phys = status_page.phys;
            let status_ptr = status_page.ptr as *mut u32;
            let mut unit = AmdUnit {
                reg_base,
                segment: ivhd.segment(),
                mmio,
                ivhd_flags: ivhd.flags(),
                efr: 0,
                devtab,
                cmdbuf,
                evtlog,
                cmd_tail: 0,
                cmd_entries: 4096 / 16,
                status_phys,
                status_ptr,
                wait_seq: 0,
                enabled: false,
                ga: false,
                ranges,
                block_irq: false,
                unity: Vec::new(),
                irts: Vec::new(),
                last_event: u64::MAX,
                repeats: 0,
            };
            unit.efr = unit.r64(aregs::EXT_FEATURES);
            // HATS 11b — зарезервировано; 4 уровня умеет любой блок.
            if (unit.efr >> efr::HATS_SHIFT) & 0b11 == 0b11 {
                return Err(AmdError::UnsupportedHw);
            }
            units.push(unit);
        }
        // x2APIC-получатели — только если их умеют все блоки: MSI любого
        // устройства должен дойти до любого CPU.
        let ga = units.iter().all(|u| u.efr & efr::XT_SUP != 0 && u.efr & efr::GA_SUP != 0);
        let block = Self::irq_block_allowed(&units, madt_ioapics);
        for unit in units.iter_mut() {
            unit.ga = ga;
            unit.block_irq = block.is_ok();
            // Запрет по умолчанию: каждая DTE — V=1, TV=1, Mode=0, IR=IW=0
            // (V=0 пропустил бы DMA без трансляции), поля прерываний и
            // SysMgt — по IVHD. Блок выключен — инвалидаций не нужно.
            for id in 0..DEVTAB_ENTRIES {
                let _ = unit.write_dte(id as u16, unit.compose(id as u16, deny_dte()));
            }
            unit.program_bases();
            Self::log_unit(unit);
        }
        if let Err(why) = block {
            debug::log(&alloc::format!("amdvi: interrupts of driverless devices not blocked: {why}\n"));
        }
        let amd = Self {
            units: Mutex::new(units),
            domains: Mutex::new(DomainIds::new(1 << 16)),
            msi_book: Mutex::new(Vec::with_capacity(MSI_IRQ_COUNT as usize)),
            irq_vector,
            alloc,
            hhdm,
        };
        amd.apply_ivmd(&ivmd_regions(ivrs))?;
        for unit in amd.units.lock().iter_mut() {
            unit.enable()?;
        }
        Ok(amd)
    }

    /// Можно ли отклонять прерывания устройств без драйвера (IV=1,
    /// IntCtl=00b). Только когда IVRS точно называет DeviceID каждого
    /// IO-APIC: иначе его линии (таймер HPET на GSI 2, SCI, PS/2) пришли
    /// бы от «устройства без драйвера» и погибли. Как Linux
    /// (`check_ioapic_information`): каждый IO-APIC из MADT — в 48h, и
    /// южный мост (FCH) — на 00:14.0. Прошивки Ryzen нередко этого не
    /// выполняют (`IOAPIC[x] not in IVRS table`).
    fn irq_block_allowed(units: &[AmdUnit], madt_ioapics: &[u8]) -> Result<(), &'static str> {
        /// DeviceID IO-APIC южного моста AMD (00:14.0).
        const SB_IOAPIC_DEVID: u16 = 0x00A0;
        let listed = |want: u8| {
            units.iter().flat_map(|u| u.ranges.iter()).any(|r| r.special == Some(SpecialDevice::IoApic(want)))
        };
        if madt_ioapics.is_empty() {
            return Err("no IOAPIC in MADT");
        }
        if madt_ioapics.iter().any(|&id| !listed(id)) {
            return Err("an IOAPIC of the MADT is not in IVRS");
        }
        let sb = units.iter().flat_map(|u| u.ranges.iter()).any(|r| {
            matches!(r.special, Some(SpecialDevice::IoApic(_))) && r.first == SB_IOAPIC_DEVID
        });
        if !sb {
            return Err("no southbridge IOAPIC at 00:14.0 in IVRS");
        }
        Ok(())
    }

    /// Строка о блоке в журнал загрузки: что из IVRS понято.
    fn log_unit(u: &AmdUnit) {
        use core::fmt::Write as _;
        let mut s = alloc::format!(
            "amdvi: unit {:#x} seg={} ivhd_flags={:#x} efr={:#x} ranges={} aliases={} irq_block={} x2apic={}",
            u.reg_base,
            u.segment,
            u.ivhd_flags,
            u.efr,
            u.ranges.len(),
            u.ranges.iter().filter(|r| r.alias.is_some()).count(),
            u.block_irq,
            u.ga,
        );
        for r in u.ranges.iter() {
            if let Some(sp) = r.special {
                let _ = write!(s, " {:?}@{:02x}:{:02x}.{}", sp, r.first >> 8, (r.first >> 3) & 0x1F, r.first & 7);
            }
        }
        if u.ivhd_flags & ivhd_flags::COHERENT == 0 {
            s.push_str(" non-coherent(clflush)");
        }
        s.push('\n');
        debug::log(&s);
    }

    /// Включает разбор журнала событий по таймеру ([`poll_events`]).
    pub fn watch_events(&'static self) {
        ACTIVE.store(self as *const Self as *mut Self, Ordering::Release);
    }

    /// Принимают ли блоки 32-битных получателей (XTSup и GASup у всех:
    /// IRTE 128-битные, XTEn): тогда ядру можно включить x2APIC.
    pub fn x2apic_capable(&self) -> bool {
        self.units.lock().iter().all(|u| u.ga)
    }

    /// Домены прямых областей IVMD (блок ещё выключен). Устройства блока
    /// режутся на отрезки DeviceID с одинаковым набором областей; на
    /// каждый набор — свой тождественный домен, чтобы одно устройство
    /// не видело областей, обещанных другому.
    fn apply_ivmd(&self, regions: &[UnityRegion]) -> Result<(), AmdError> {
        if regions.is_empty() {
            return Ok(());
        }
        let mut units = self.units.lock();
        for (ui, unit) in units.iter_mut().enumerate() {
            let mine: Vec<&UnityRegion> =
                regions.iter().filter(|r| r.segment.is_none_or(|s| s == unit.segment)).take(64).collect();
            if mine.is_empty() {
                continue;
            }
            let mut cuts: Vec<u32> = alloc::vec![0, 0x1_0000];
            for r in &mine {
                cuts.push(u32::from(r.first));
                cuts.push(u32::from(r.last) + 1);
            }
            cuts.sort_unstable();
            cuts.dedup();
            let mut sets: Vec<(u64, u64)> = Vec::new();
            for w in cuts.windows(2) {
                let (first, last) = (w[0] as u16, (w[1] - 1) as u16);
                let mask = mine
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.applies(unit.segment, first))
                    .fold(0u64, |m, (i, _)| m | 1 << i);
                if mask == 0 {
                    continue;
                }
                let root = match sets.iter().find(|s| s.0 == mask) {
                    Some(&(_, root)) => root,
                    None => {
                        // Живёт до выключения машины.
                        let mut domain = self.new_domain_inner()?;
                        for (_, r) in mine.iter().enumerate().filter(|(i, _)| mask & 1 << i != 0) {
                            map_identity(&mut domain, r).map_err(|_| AmdError::OutOfMemory)?;
                        }
                        sets.push((mask, domain.root_phys));
                        domain.root_phys
                    }
                };
                let did = self.domains.lock().mark(root, ui).ok_or(AmdError::OutOfMemory)?.did;
                unit.unity.push((first, last, root, did));
                for id in first..=last {
                    unit.write_dte_aliased(id, domain_dte(root, did))?;
                }
            }
            debug::log(&alloc::format!(
                "amdvi: IVMD {} region(s) -> {} domain(s) on unit {:#x}\n",
                mine.len(),
                sets.len(),
                unit.reg_base
            ));
        }
        Ok(())
    }

    /// Новый домен: NPT-PML4 + свободный DID (общий на все блоки).
    fn new_domain_inner(&self) -> Result<AmdDomain, AmdError> {
        let table = HwPages::alloc_zeroed(1, self.alloc, self.hhdm)?;
        flush_lines(table.ptr, 4096);
        if self.domains.lock().insert(table.phys).is_none() {
            let _ = self.alloc.free_range(PhysicalAddress::new(table.phys as usize), 0);
            return Err(AmdError::OutOfMemory);
        }
        Ok(AmdDomain { root_phys: table.phys, hhdm: self.hhdm, alloc: self.alloc })
    }

    /// Инвалидация `[iova, iova+len)` домена во всех блоках, к которым
    /// он привязан. Домен, ещё ни к кому не привязанный, кэшей не имеет.
    fn flush_range(&self, domain: &dyn IommuDomain, iova: DmaAddress, len: usize, pde: bool) -> Result<(), IommuError> {
        let root = domain.root().as_usize() as u64;
        let live = self.domains.lock().get(root).ok_or(IommuError::NotBehind)?;
        if live.units == 0 {
            return Ok(());
        }
        let mut units = self.units.lock();
        for (ui, unit) in units.iter_mut().enumerate() {
            if live.units & 1 << ui == 0 {
                continue;
            }
            unit.drain_events();
            unit.inval_pages(live.did, iova.as_usize() as u64, len as u64, pde)?;
        }
        Ok(())
    }

    /// Инвалидация после map: диапазон и промежуточные записи (новые
    /// таблицы уровней; кэширует ли блок отсутствующие записи (NpCache),
    /// без PCI config блока не узнать).
    pub fn flush_domain_after_map(
        &self,
        domain: &dyn IommuDomain,
        iova: DmaAddress,
        len: usize,
    ) -> Result<(), IommuError> {
        self.flush_range(domain, iova, len, true)
    }

    /// Инвалидация после unmap: только листья диапазона (таблицы уровней
    /// не освобождаются и не меняются).
    pub fn flush_domain_after_unmap(
        &self,
        domain: &dyn IommuDomain,
        iova: DmaAddress,
        len: usize,
    ) -> Result<(), IommuError> {
        self.flush_range(domain, iova, len, false)
    }

    /// Забыть всё, что блоки закэшировали о домене, вместе с
    /// промежуточными записями: его таблицы сейчас вернутся в пул.
    pub fn flush_whole_domain(&self, domain: &dyn IommuDomain) -> Result<(), IommuError> {
        self.flush_range(domain, DmaAddress::new(0), usize::MAX, true)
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
                "amdvi[{i}] base={:#x} seg={} ranges={} irq_block={} efr={:#x} status={:#x}; ",
                u.reg_base,
                u.segment,
                u.ranges.len(),
                u.block_irq,
                u.efr,
                st.bits()
            );
        }
        s
    }
}

/// Тождественное отображение области IVMD; страницы, уже отображённые
/// другой областью того же набора, пропускаются.
fn map_identity(domain: &mut AmdDomain, r: &UnityRegion) -> Result<(), IommuError> {
    for off in (0..r.len).step_by(4096) {
        let a = r.base + off;
        if domain.translate(DmaAddress::new(a as usize)).is_some() {
            continue;
        }
        domain.map(DmaAddress::new(a as usize), PhysicalAddress::new(a as usize), 4096, PageSize::Kb4, r.rights)?;
    }
    Ok(())
}

impl IommuBackend for AmdVi {
    fn manages(&self, dev: DeviceId) -> bool {
        unit_index(&self.units.lock(), dev.as_u32()).is_some()
    }

    fn new_domain(&self, _dev: DeviceId) -> Result<Box<dyn IommuDomain + Send>, IommuError> {
        Ok(Box::new(self.new_domain_inner()?))
    }

    fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>) {
        let root = domain.root().as_usize() as u64;
        drop(domain);
        let known = self.domains.lock().remove(root);
        if known.is_some() {
            // SAFETY: дерево построил `AmdDomain` из страниц `alloc`; DTE
            // устройства и его алиаса переписаны, кэши домена сброшены
            // вместе с промежуточными записями (контракт трейта), самого
            // домена уже нет.
            unsafe { free_tree(root, self.hhdm, self.alloc) };
        }
    }

    fn attach(&self, dev: DeviceId, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        let root = domain.root().as_usize() as u64;
        let mut units = self.units.lock();
        let ui = unit_index(&units, dev.as_u32()).ok_or(IommuError::NotBehind)?;
        // Сначала маска: инвалидации после attach уже должны идти сюда.
        let did = self.domains.lock().mark(root, ui).ok_or(IommuError::NotBehind)?.did;
        let unit = &mut units[ui];
        unit.drain_events();
        Ok(unit.write_dte_aliased(dev.as_u32() as u16, domain_dte(root, did))?)
    }

    fn detach(&self, dev: DeviceId) -> Result<(), IommuError> {
        let mut units = self.units.lock();
        let ui = unit_index(&units, dev.as_u32()).ok_or(IommuError::NotBehind)?;
        let unit = &mut units[ui];
        unit.drain_events();
        // Обратно к запрету (V=0 открыл бы DMA без трансляции) или к
        // домену прямых областей IVMD, если прошивка их требует.
        let id = dev.as_u32() as u16;
        let dte = match unit.unity_of(id) {
            Some((root, did)) => domain_dte(root, did),
            None => deny_dte(),
        };
        Ok(unit.write_dte_aliased(id, dte)?)
    }

    fn untranslated(&self) -> &'static [(u64, u64)] {
        // Вторая область — служебные адреса HyperTransport (спека 2.1.2,
        // таблица 3): FD_0000_0000h..FF_FFFF_FFFFh.
        &[MSI_WINDOW, (0xFD_0000_0000, 0x3_0000_0000)]
    }
}

impl MsiController for AmdVi {
    fn alloc_message(&self, irq: IrqId, cpu: Option<CpuId>) -> Result<MsiMessage, MsiError> {
        // Таблица прерываний — на устройство: без Requester ID не выдать.
        let _ = (irq, cpu);
        Err(MsiError::Unsupported)
    }

    /// Сообщение линии через IRT устройства `source_id`: адрес
    /// FEE0_0000, data = индекс IRTE. Вектор — из пула MSI ядра
    /// (`crate::irq::msi_vector`), получатель — APIC ID (8 бит в xAPIC,
    /// 32 в x2APIC).
    fn alloc_message_for(&self, irq: IrqId, cpu: Option<CpuId>, source_id: Option<u16>) -> Result<MsiMessage, MsiError> {
        let id = source_id.ok_or(MsiError::Unsupported)?;
        let dest = cpu.map_or(0, |c| c.as_u32());
        let message = |index: u16| MsiMessage { address: 0xFEE0_0000, data: u32::from(index) };
        let mut book = self.msi_book.lock();
        if let Some(&(_, _, index)) = book.iter().find(|e| e.0 == irq.as_u32()) {
            return Ok(message(index));
        }
        let mut units = self.units.lock();
        let ui = unit_index(&units, u32::from(id)).ok_or(MsiError::Unsupported)?;
        let unit = &mut units[ui];
        let index = unit.irte_alloc(id, self.alloc, self.hhdm)?;
        let vector = crate::irq::msi_vector(irq.as_u32());
        if let Err(e) = unit.irte_write(id, index, Some((vector, dest))) {
            let _ = unit.irte_write(id, index, None);
            return Err(e);
        }
        book.push((irq.as_u32(), id, index));
        Ok(message(index))
    }

    fn free_message(&self, irq: IrqId) -> Result<(), MsiError> {
        let mut book = self.msi_book.lock();
        let at = book.iter().position(|e| e.0 == irq.as_u32()).ok_or(MsiError::NotAllocated)?;
        let (_, id, index) = book[at];
        {
            let mut units = self.units.lock();
            let ui = unit_index(&units, u32::from(id)).ok_or(MsiError::NotAllocated)?;
            units[ui].irte_write(id, index, None)?;
        }
        book.swap_remove(at);
        Ok(())
    }

    fn route_message(&self, irq: IrqId, cpu: CpuId) -> Result<(), MsiError> {
        let dest = cpu.as_u32();
        let book = self.msi_book.lock();
        let &(line, id, index) = book.iter().find(|e| e.0 == irq.as_u32()).ok_or(MsiError::NotAllocated)?;
        let mut units = self.units.lock();
        let ui = unit_index(&units, u32::from(id)).ok_or(MsiError::NotAllocated)?;
        units[ui].irte_write(id, index, Some((crate::irq::msi_vector(line), dest)))
    }
}
