//! Драйвер AMD-Vi (AMD IOMMU).
//!
//! Дополняет VT-d (`iommu.rs`) вторым x86-бэкендом `IommuBackend`:
//! ACPI IVRS -> MMIO-юниты -> Device Table -> v1 host-таблицы (NPT).
//! Форматы и регистры — вендореный крейт `amd-iommu`; здесь только
//! политика: init-последовательность, домены, инвалидации, MSI.
//!
//! Проверено на QEMU `-device amd-iommu,dma-remap=on,intremap=on`
//! (`debug.py --amd-iommu`) и на Zen+ (B450). Семантика QEMU сверена по
//! hw/i386/amd_iommu.c. Чего нет в QEMU (кэши, отставание остановки,
//! чтение памяти мимо кэша CPU, несколько блоков) — на модели
//! `amdvi_model` в host-тестах.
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
//! 4. Прошивка могла оставить блок включённым: он останавливается, и
//!    базы меняются, только когда оба буфера действительно встали.
//! 5. CONTROL: флаги IVHD (Coherent, PassPW, Isoc…), тайм-аут
//!    инвалидации, буферы, затем IOMMU_EN. Всё, что блок закэшировал до
//!    ядра, забывается: INVALIDATE_ALL, без IASup — по одному.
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

use crate::debug;

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use amd_iommu::cmd::{CompletionWait, InvalidateDevTabEntry, InvalidateIommuPages, Opcode};
use amd_iommu::dte::{DeviceTableEntry, PagingMode};
use amd_iommu::ivrs::{dte_setting, DeviceRange, EntryType, Ivhd, IvrsTable, SpecialDevice};
use amd_iommu::regs::{self as aregs, BufferBase, Control, DeviceTableBase, Status};
use ksync::Mutex;

use system_types::requesters::Requesters;
use system_types::traits::iommu::{
    DeviceId, DmaAddress, DmaFlags, IommuBackend, IommuDomain, IommuError,
};
use system_types::traits::irq::{CpuId, IrqError, IrqId, MSI_IRQ_COUNT};
use system_types::traits::msix::{MsiController, MsiError, MsiMessage};
use system_types::traits::vm::{MapError, SystemPageAllocator};

use crate::faults::{FAULT_VECTOR, FaultLog, PciConfig, Report, set_message};
use crate::ioapic::{LineRemap, Named};
use crate::iommu::Mmio;
use crate::iommu_tables::{
    DomainIds, DomainTables, FirmwareRegion, Format, HwPages, MSI_WINDOW, free_tree, of_set,
    reserved, runs_by_regions, with_regions, write_back,
};
use crate::state::HhdmView;

/// Ошибка драйвера AMD-Vi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdError {
    BadIvrs,
    UnsupportedHw,
    OutOfMemory,
    Timeout,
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

/// v1 host-таблицы: PR (бит 0), права IR/IW (61/62), лист — NextLevel
/// 000b. Права проверяются на каждом уровне обхода, поэтому ссылка
/// разрешает всё; она же несёт уровень таблицы (биты 11:9).
pub(crate) const TABLES: Format = Format {
    present: 1,
    read: 1 << 61,
    write: 1 << 62,
    leaf: 1,
    link: 1 | 1 << 61 | 1 << 62,
    level_at: Some(9),
};
/// Уровней умеет любой блок (HATS): 48 бит шинного адреса.
const LEVELS: u8 = 4;

/// Атомарная 16-байтная запись: 128-битная IRTE, половина DTE. Блок не
/// должен увидеть запись, собранную из старой и новой частей.
/// CMPXCHG16B есть у каждого процессора AMD с IOMMU.
///
/// # Safety
/// `p` — живая запись таблицы, выровненная на 16.
unsafe fn store128(p: *mut u128, v: u128) {
    // SAFETY: контракт вызывающего. RBX занят LLVM: его берут на время
    // взаймы. Первая неудача кладёт в RDX:RAX то, что в памяти сейчас.
    unsafe {
        core::arch::asm!(
            "xchg rsi, rbx",
            "2: lock cmpxchg16b [rdi]",
            "jnz 2b",
            "xchg rsi, rbx",
            in("rdi") p,
            inout("rsi") v as u64 => _,
            in("rcx") (v >> 64) as u64,
            inout("rax") 0u64 => _,
            inout("rdx") 0u64 => _,
            options(nostack),
        );
    }
}

/// Таблица переназначения прерываний одного устройства (спека 2.2.5):
/// 512 IRTE — по 32 бита (страница) или, в режиме x2APIC, по 128 бит
/// (2 страницы). MSI устройства несёт в
/// data[8:0] индекс записи; вектор и получателя задаёт запись — само
/// устройство (и драйвер, пишущий его таблицу MSI-X) выбрать их не может.
struct Irt {
    dev: u16,
    table: HwPages,
    used: [u64; IRT_ENTRIES / 64],
}

/// log2 числа записей IRT (IntTabLen). Больше 512 нельзя: data[10:8]
/// сообщения — его тип, и через записи идут только типы 0 и 1 (спека,
/// таблица 19). Индекс от 512 был бы SMI, NMI или INIT.
const IRT_LEN_LOG2: u64 = 9;
const IRT_ENTRIES: usize = 1 << IRT_LEN_LOG2;

/// Поля прерываний в q2 DTE (биты 191:128): IV (128), IntTabLen
/// (132:129), IntTablePtr (179:134), INITPass/EIntPass/NMIPass
/// (186:184), IntCtl (189:188), Lint0Pass/Lint1Pass (191:190).
const DTE_IR_MASK: u64 = 0x1F | (((1u64 << 46) - 1) << 6) | (0b111 << 56) | (0b11 << 60) | (0b11 << 62);
/// SysMgt в q1 DTE (биты 105:104).
const DTE_SYSMGT_MASK: u64 = 0b11 << 40;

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

/// DeviceID IO-APIC южного моста AMD (00:14.0).
const SB_IOAPIC_DEVID: u16 = 0x00A0;

/// Device Table на полное 16-битное пространство DeviceID: 65536 DTE
/// по 32 Б = 512 страниц (size code 511, спека 3.3.1).
const DEVTAB_PAGES: usize = 512;
const DEVTAB_ENTRIES: usize = DEVTAB_PAGES * 4096 / 32;

/// Прямые области IVMD таблицы (флаги: бит 0 Unity, 1 IR, 2 IW, 3
/// ExclusionRange). Область без прав пропускается.
fn ivmd_regions(ivrs: &IvrsTable) -> Vec<FirmwareRegion> {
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
        out.push(FirmwareRegion { segment, first, last, base, len: end - base, rights });
    }
    out
}

/// Регистр CONTROL блока. Пишут его двое: драйвер под своим локом и
/// прерывание журнала, которому ждать того лока нельзя. Поэтому у
/// регистра лок свой, и держат его только с запрещёнными прерываниями.
struct ControlReg {
    reg_base: u64,
    mmio: Mmio,
    value: Mutex<u64>,
}

impl ControlReg {
    fn change(&self, f: impl FnOnce(u64) -> u64) {
        crate::pcid::without_interrupts(|| {
            let mut value = self.value.lock();
            *value = f(*value);
            // SAFETY: регистр живого блока, как у `AmdUnit::w64`.
            unsafe { self.mmio.write64(self.reg_base, aregs::CONTROL, *value) };
        });
    }

    fn set(&self, bits: Control) {
        self.change(|v| v | bits.bits());
    }

    fn clear(&self, bits: Control) {
        self.change(|v| v & !bits.bits());
    }
}

/// XT IOMMU General Interrupt Control (спека 3.4.10): сообщение самого
/// блока с 32-битным получателем. Получатель 31:8 и 63:56, вектор 39:32.
const XT_GENERAL_INT: u64 = 0x170;

/// Один блок AMD-Vi: MMIO + таблицы + кольцо команд.
struct AmdUnit {
    /// Физадрес MMIO-блока (IOMMU MMIO base из IVHD).
    reg_base: u64,
    segment: u16,
    mmio: Mmio,
    control: Arc<ControlReg>,
    /// PCI-функция самого блока (DeviceID).
    function: u16,
    /// Журнал умеет прерывать: сообщение блока настроено.
    interrupts: bool,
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
    /// Блок читает таблицы через кэш CPU (Coherent в IVHD). Иначе каждую
    /// запись, которую он читает, надо вытолкнуть в память: отозванное
    /// отображение продолжило бы работать.
    coherent: bool,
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
    /// Чья таблица у номера: `(requester ID, устройство)`. Номер моста
    /// достаётся тому устройству за ним, у которого есть линии.
    signs_for: Vec<(u16, u16)>,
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

    /// Вытолкнуть `[p, p + len)` в память, если блок некогерентен.
    fn flush_lines(&self, p: *const u8, len: usize) {
        if !self.coherent {
            write_back(p, len);
        }
    }

    /// Ждёт условия на регистр состояния не дольше `tries` чтений.
    fn status_becomes(&self, tries: u32, good: impl Fn(Status) -> bool) -> bool {
        for _ in 0..tries {
            if good(Status::new(self.r64(aregs::STATUS))) {
                return true;
            }
            core::hint::spin_loop();
        }
        false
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

    /// IO-APIC или HPET (48h): их прерывания идут как есть. IO-APIC
    /// южного моста — и тогда, когда прошивка о нём умолчала.
    fn is_special(&self, id: u16) -> bool {
        id == SB_IOAPIC_DEVID || self.ranges.iter().any(|r| r.special.is_some() && r.first == id)
    }

    /// Домен IVMD устройства, если прошивка его требует.
    fn unity_of(&self, id: u16) -> Option<(u64, u16)> {
        self.unity.iter().find(|u| (u.0..=u.1).contains(&id)).map(|u| (u.2, u.3))
    }

    /// DTE устройства из перевода `base`: SysMgt и pass-биты из IVHD,
    /// поля прерываний — таблица IRT, транзит (IO-APIC/HPET, или запрет
    /// выключен) или отказ.
    ///
    /// `driven` — устройством распоряжается драйвер. Тогда оно шлёт
    /// только то, что ему выдано: ни NMI/INIT/ExtInt, которые IVHD
    /// разрешал прошивке, ни прерываний мимо таблицы — даже на плате,
    /// чей IVRS не назвал IO-APIC и запрет для остальных выключен.
    fn compose(&self, id: u16, mut dte: DeviceTableEntry, driven: bool) -> DeviceTableEntry {
        let setting = self.setting_of(id);
        dte.q1 = (dte.q1 & !DTE_SYSMGT_MASK) | dte_setting::q1_bits(setting);
        dte.q2 &= !DTE_IR_MASK;
        let dev = self.signs_for.iter().find(|s| s.0 == id).map(|s| s.1);
        if let Some(irt) = self.irts.iter().find(|t| Some(t.dev) == dev) {
            // IV=1, 2^9 записей, IntCtl=10b (переназначать fixed/arbitrated).
            dte.q2 |= 1 | (IRT_LEN_LOG2 << 1) | (irt.table.phys & (((1u64 << 46) - 1) << 6)) | (0b10 << 60);
        } else if self.is_special(id) {
            // IV=0: линии IO-APIC идут как есть, пока у него нет таблицы.
        } else if driven {
            // IV=1, IntCtl=00b, ни одного pass-бита.
            dte.q2 |= 1;
        } else if self.block_irq {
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
        self.flush_lines(slot as *const u8, 16);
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
        // CmdBufRun = 0 — блок отверг команду и встал (спека 2.4).
        use core::fmt::Write as _;
        let _ = write!(
            debug::PanicSink,
            "amdvi: unit {:#x} did not answer: status={:#x} head={:#x} tail={:#x}\n",
            self.reg_base,
            self.r64(aregs::STATUS),
            self.r64(aregs::CMD_HEAD),
            self.r64(aregs::CMD_TAIL),
        );
        Err(AmdError::Timeout)
    }

    /// Последний CompletionWait исполнен. Блок, который молчит, не получает
    /// ни новых устройств, ни новых линий: что они убраны, он тоже не
    /// подтвердит.
    fn answered(&self) -> bool {
        if !self.coherent {
            // Некогерентный блок пишет слово мимо кэша.
            // SAFETY: строка статусной страницы блока.
            unsafe { core::arch::x86_64::_mm_clflush(self.status_ptr as *const u8) };
        }
        // SAFETY: слово в странице блока, пишет его железо.
        unsafe { ptr::read_volatile(self.status_ptr) == self.wait_seq }
    }

    /// Разбирает журнал событий блока (16-байтные записи между EVT_HEAD
    /// и EVT_TAIL) в журнал ядра: IO_PAGE_FAULT, ILLEGAL_DEV_TABLE_ENTRY
    /// и прочие.
    ///
    /// `listen` — следующее событие снова прерывает. EventLogInt
    /// защёлкнут, пока его не сбросят, и новое прерывание даёт только его
    /// взвод, поэтому порядок такой: сброс, EventIntEn, чтение. Событие
    /// посередине либо прочтётся здесь, либо прервёт.
    fn drain_events(&mut self, out: &mut Report<'_>, listen: bool) {
        const SIZE: usize = 4096;
        if listen && self.interrupts {
            self.w64(aregs::STATUS, Status::EVT_INT.bits());
            self.control.set(Control::EVT_INT_EN);
        }
        // Первой строкой: поток событий займёт остальные.
        let overflow = Status::new(self.r64(aregs::STATUS)).contains(Status::EVT_OVERFLOW);
        if overflow {
            out.line(format_args!("amdvi: the event log was full, later events are lost"));
        }
        let mut head = (self.r64(aregs::EVT_HEAD) as usize) & (SIZE - 1) & !0xF;
        let tail = (self.r64(aregs::EVT_TAIL) as usize) & (SIZE - 1) & !0xF;
        while head != tail {
            let w = unsafe {
                let p = self.evtlog.ptr.add(head) as *const u32;
                if !self.coherent {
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
                out.line(format_args!("amdvi: (repeated {} times)", self.repeats));
                self.repeats = 0;
            }
            self.last_event = key;
            let name = match w[1] >> 28 {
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
            out.line(format_args!(
                "amdvi: {name} dev={:02x}:{:02x}.{} addr={:#x} flags={:#x} dom={:#x}",
                dev >> 8,
                (dev >> 3) & 0x1F,
                dev & 7,
                (w[3] as u64) << 32 | w[2] as u64,
                (w[1] >> 16) & 0xFFF,
                w[1] & 0xFFFF,
            ));
            head = (head + 16) % SIZE;
        }
        self.w64(aregs::EVT_HEAD, head as u64);
        if overflow {
            self.restart_log();
        }
    }

    /// Переполнение останавливает журнал. Порядок перезапуска — спека
    /// 2.5.1: дождаться, пока встанет, выключить, сбросить указатели и
    /// флаги (W1C), включить. QEMU сам не останавливает — выключает его
    /// EventLogEn, поэтому ожидания коротки и не обязаны удаться.
    fn restart_log(&mut self) {
        const TRIES: u32 = 1000;
        let stopped = |st: Status| !st.contains(Status::EVT_RUN);
        self.status_becomes(TRIES, stopped);
        self.control.clear(Control::EVT_LOG_EN);
        if !self.status_becomes(TRIES, stopped) {
            // Живой журнал не трогать; следующий взгляд попробует снова:
            // EventOverflow остался.
            return;
        }
        self.w32(aregs::EVT_HEAD, 0);
        self.w32(aregs::EVT_TAIL, 0);
        self.w64(aregs::STATUS, (Status::EVT_OVERFLOW | Status::EVT_INT).bits());
        self.control.set(Control::EVT_LOG_EN);
    }

    /// Настраивает сообщение, которым блок прерывает ядро `apic`: само
    /// оно не переназначается. С 32-битными получателями — регистром
    /// блока, иначе — MSI его PCI-функции (порты достают до сегмента 0).
    fn route_events(&mut self, apic: u32, config: &dyn PciConfig) -> bool {
        self.interrupts = if self.ga {
            let dest = u64::from(apic);
            let word = (dest & 0xFF_FFFF) << 8 | u64::from(FAULT_VECTOR) << 32 | (dest >> 24) << 56;
            self.w64(XT_GENERAL_INT, word);
            self.control.set(Control::INTCAPXT_EN);
            true
        } else {
            // 0xFF — не ядро, а все сразу.
            self.segment == 0 && apic < 0xFF && set_message(config, self.function, apic as u8)
        };
        self.interrupts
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

    /// Свободный индекс IRT устройства.
    fn irte_alloc(
        &mut self,
        who: &Requesters,
        alloc: &dyn SystemPageAllocator,
        hhdm: HhdmView,
    ) -> Result<u16, MsiError> {
        self.irt_for(who, alloc, hhdm)?;
        let id = who.device().as_u32() as u16;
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

    /// Таблица IRT устройства, поставленная в DTE всех его номеров.
    fn irt_for(
        &mut self,
        who: &Requesters,
        alloc: &dyn SystemPageAllocator,
        hhdm: HhdmView,
    ) -> Result<(), MsiError> {
        let id = who.device().as_u32() as u16;
        if !self.irts.iter().any(|t| t.dev == id) {
            self.irts.try_reserve(1).map_err(|_| MsiError::Exhausted)?;
            let pages = if self.ga { 2 } else { 1 };
            let table = HwPages::alloc_zeroed(pages, alloc, hhdm).map_err(|_| MsiError::Exhausted)?;
            self.flush_lines(table.ptr, pages * 4096);
            // Таблица остаётся за устройством и при отказе ниже: блок мог
            // уже прочесть DTE с ней.
            self.irts.push(Irt { dev: id, table, used: [0; IRT_ENTRIES / 64] });
        }
        // Повторяется и для готовой таблицы: прошлая запись DTE могла
        // остаться без ответа блока, а номер моста — побыть у соседа.
        self.signs_for.try_reserve(who.ids().len()).map_err(|_| MsiError::Exhausted)?;
        for &requester in who.ids() {
            self.signs_for.retain(|s| s.0 != requester);
            self.signs_for.push((requester, id));
            let old = self.read_dte(requester);
            let new = self.compose(requester, old, true);
            if old.q2 & DTE_IR_MASK != new.q2 & DTE_IR_MASK {
                self.write_dte(requester, new).map_err(|_| MsiError::Unsupported)?;
            }
        }
        Ok(())
    }

    /// Записать IRTE: RemapEn, Fixed, физический режим, получатель (APIC
    /// ID), вектор; `None` гасит запись и, когда блок её забыл,
    /// освобождает индекс. Формат —
    /// 32-битный (GAEn=0: получатель 8 бит) или 128-битный с GuestMode=0
    /// (получатель 31:8 + 127:120, вектор 71:64). Затем
    /// INVALIDATE_INTERRUPT_TABLE для всех номеров устройства.
    fn irte_write(&mut self, id: u16, index: u16, target: Option<(u8, u32)>) -> Result<(), MsiError> {
        let ga = self.ga;
        if let Some((_, dest)) = target {
            // Старший номер — не ядро, а все сразу.
            if dest >= if ga { u32::MAX } else { 0xFF } {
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
            self.flush_lines(slot as *const u8, 16);
        } else {
            let value = match target {
                Some((vector, dest)) => 1 | (dest << 8) | (u32::from(vector) << 16),
                None => 0,
            };
            let slot = unsafe { (irt.table.ptr as *mut u32).add(index as usize) };
            unsafe { ptr::write_volatile(slot, value) };
            self.flush_lines(slot as *const u8, 4);
        }
        // И номера, под которыми оно было до перенумерации шин: их больше,
        // чем вмещает набор.
        let mut next = 0;
        while next < self.signs_for.len() {
            let mut commands = [[0u32; 4]; Requesters::MOST];
            let mut count = 0;
            while let Some(sign) = self.signs_for.get(next).filter(|_| count < commands.len()) {
                next += 1;
                if sign.1 == id {
                    commands[count] =
                        [u32::from(sign.0), (Opcode::INVALIDATE_INTERRUPT_TABLE.0 as u32) << 28, 0, 0];
                    count += 1;
                }
            }
            if count > 0 {
                self.run(&commands[..count]).map_err(|_| MsiError::Unsupported)?;
            }
        }
        if target.is_none() {
            self.irts[at].used[index as usize / 64] &= !(1 << (index % 64));
        }
        Ok(())
    }

    /// Положить запись в таблицу; возвращает её адрес.
    fn store_dte(&self, id: u16, dte: DeviceTableEntry) -> *const u8 {
        // SAFETY: таблица на все 65536 номеров.
        let slot = unsafe { self.devtab.ptr.add(id as usize * 32) as *mut u128 };
        // Две половины, каждая — одной записью (спека 2.2.2.2):
        // прерывания (q2) и перевод (q0, q1). Корень таблицы и DID лежат
        // в разных словах: по отдельности блок прочёл бы новый DID со
        // старым корнем и закэшировал бы чужие страницы под номером,
        // который за них никто не сбросит.
        let halves = [
            (1, u128::from(dte.q2) | u128::from(dte.q3) << 64),
            (0, u128::from(dte.q0) | u128::from(dte.q1) << 64),
        ];
        for (half, value) in halves {
            // SAFETY: запись таблицы устройств: 32 байта, выровнена на 32.
            unsafe { store128(slot.add(half), value) };
            #[cfg(test)]
            if self.enabled {
                crate::vtd_model::stored(slot as *const u8);
            }
        }
        slot as *const u8
    }

    fn write_dte(&mut self, id: u16, dte: DeviceTableEntry) -> Result<(), AmdError> {
        let slot = self.store_dte(id, dte);
        self.flush_lines(slot, 32);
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

    /// Останавливает блок, оставленный прошивкой включённым: базы буферов
    /// меняются, только когда оба встали (спека 2.4, 2.5.1).
    fn stop(&self) -> Result<(), AmdError> {
        let ctrl = self.r64(aregs::CONTROL);
        if ctrl & Control::IOMMU_EN.bits() != 0 {
            debug::log(&alloc::format!("amdvi: unit {:#x} left enabled by firmware, resetting\n", self.reg_base));
        }
        self.control.change(|_| 0);
        if !self.status_becomes(1_000_000, |st| !st.intersects(Status::CMD_BUF_RUN | Status::EVT_RUN)) {
            return Err(AmdError::Timeout);
        }
        self.w64(aregs::STATUS, (Status::EVT_OVERFLOW | Status::EVT_INT | Status::COM_WAIT_INT).bits());
        Ok(())
    }

    /// Программирование остановленного блока: базы таблиц и буферов.
    fn program_bases(&self) {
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
    /// блока забываются.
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
        self.control.change(|_| ctrl);
        // IOMMU_EN последним: DTE обрабатываются только при включении.
        self.control.set(Control::IOMMU_EN);
        if !self.status_becomes(1_000_000, |st| st.contains(Status::CMD_BUF_RUN | Status::EVT_RUN)) {
            return Err(AmdError::Timeout);
        }
        self.enabled = true;
        self.forget_all()
    }

    /// Забыть всё закэшированное: выключение и новые базы сами ничего не
    /// сбрасывают. Без INVALIDATE_ALL (первое поколение) — каждую DTE,
    /// таблицу прерываний и домен, как Linux.
    fn forget_all(&mut self) -> Result<(), AmdError> {
        if self.efr & efr::IA_SUP != 0 {
            return self.run(&[[0, (Opcode::INVALIDATE_IOMMU_ALL.0 as u32) << 28, 0, 0]]);
        }
        // Сначала все DTE: по старой записи устройство наполнило бы уже
        // сброшенный домен заново.
        let entry = |id: u16| {
            let (d0, d1) = InvalidateDevTabEntry { device_id: id }.encode();
            [d0, d1, 0, 0]
        };
        let interrupts = |id: u16| [u32::from(id), (Opcode::INVALIDATE_INTERRUPT_TABLE.0 as u32) << 28, 0, 0];
        let domain = |id: u16| InvalidateIommuPages::range(id, 0, u64::MAX, true).encode();
        for command in [&entry as &dyn Fn(u16) -> [u32; 4], &interrupts, &domain] {
            for first in (0..=u16::MAX).step_by(128) {
                self.run(&core::array::from_fn::<_, 128, _>(|i| command(first + i as u16)))?;
            }
        }
        Ok(())
    }
}

// ---------- Бэкенд ----------

/// AMD-Vi бэкенд: блоки из IVRS + карта доменов.
pub struct AmdVi {
    units: Mutex<Vec<AmdUnit>>,
    /// CONTROL каждого блока — для прерывания, мимо `units`.
    controls: Vec<Arc<ControlReg>>,
    /// Живые домены: DID общий на все блоки, домен помнит, к каким его
    /// привязывали. Порядок локов: `msi_book` → `units` → `domains`.
    domains: Mutex<DomainIds>,
    /// Выданные MSI: `(линия, устройство, индекс IRTE)`. Место под все
    /// линии домена MSI занято сразу.
    msi_book: Mutex<Vec<(u32, DeviceId, u16)>>,
    /// Прямые области прошивки: они есть и в домене драйвера.
    regions: Vec<FirmwareRegion>,
    /// The requester of the kernel's IO-APIC, if its lines are remapped.
    ioapic: Option<DeviceId>,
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
                control: Arc::new(ControlReg { reg_base, mmio, value: Mutex::new(0) }),
                function: ivhd.device_id(),
                interrupts: false,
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
                coherent: ivhd.flags() & ivhd_flags::COHERENT != 0,
                ga: false,
                ranges,
                block_irq: false,
                unity: Vec::new(),
                irts: Vec::new(),
                signs_for: Vec::new(),
                last_event: u64::MAX,
                repeats: 0,
            };
            for pages in [&unit.cmdbuf, &unit.evtlog, &status_page] {
                unit.flush_lines(pages.ptr, pages.pages * 4096);
            }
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
                unit.store_dte(id as u16, unit.compose(id as u16, deny_dte(), false));
            }
            unit.flush_lines(unit.devtab.ptr, DEVTAB_PAGES * 4096);
            unit.stop()?;
            unit.program_bases();
            Self::log_unit(unit);
        }
        if let Err(why) = block {
            debug::log(&alloc::format!("amdvi: interrupts of driverless devices not blocked: {why}\n"));
        }
        let amd = Self {
            controls: units.iter().map(|u| u.control.clone()).collect(),
            units: Mutex::new(units),
            domains: Mutex::new(DomainIds::new(1 << 16)),
            msi_book: Mutex::new(Vec::with_capacity(MSI_IRQ_COUNT as usize)),
            regions: ivmd_regions(ivrs),
            ioapic: None,
            alloc,
            hhdm,
        };
        amd.apply_ivmd()?;
        for unit in amd.units.lock().iter_mut() {
            unit.enable()?;
        }
        Ok(amd)
    }

    /// The kernel's IO-APIC is the one the MADT calls `id`. Returns whether
    /// its lines can go through remapping: where the IVRS cannot be relied
    /// on for the requester ID of an IO-APIC, they pass as they are, and
    /// reach only the CPUs that 8 bits name.
    pub fn take_ioapic(&mut self, id: Option<u8>) -> bool {
        let units = self.units.lock();
        let found = id.filter(|_| units.iter().all(|u| u.block_irq)).and_then(|id| {
            units.iter().find_map(|u| {
                let range = u.ranges.iter().find(|r| r.special == Some(SpecialDevice::IoApic(id)))?;
                Some(DeviceId::new(u32::from(u.segment) << 16 | u32::from(range.first)))
            })
        });
        drop(units);
        self.ioapic = found;
        found.is_some()
    }

    /// Можно ли отклонять прерывания устройств без драйвера (IV=1,
    /// IntCtl=00b). Только когда IVRS точно называет DeviceID каждого
    /// IO-APIC: иначе его линии (таймер HPET на GSI 2, SCI, PS/2) пришли
    /// бы от «устройства без драйвера» и погибли. Как Linux
    /// (`check_ioapic_information`): каждый IO-APIC из MADT — в 48h, и
    /// южный мост (FCH) — на 00:14.0. Прошивки Ryzen нередко этого не
    /// выполняют (`IOAPIC[x] not in IVRS table`).
    fn irq_block_allowed(units: &[AmdUnit], madt_ioapics: &[u8]) -> Result<(), &'static str> {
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

    /// С этого момента отказы видны: блоки прерывают ядро `apic`, и
    /// таймер заглядывает в журналы. Второго хватает там, где сообщение
    /// блока не настроить. `config` — PCI config сегмента 0 (boot).
    pub fn watch_faults(&'static self, apic: u32, config: &dyn PciConfig) {
        self.route_events(apic, config);
        crate::faults::watch(self);
    }

    fn route_events(&self, apic: u32, config: &dyn PciConfig) {
        for unit in self.units.lock().iter_mut() {
            if !unit.route_events(apic, config) {
                debug::log(&alloc::format!("amdvi: unit {:#x} has no interrupt of its own, polled\n", unit.reg_base));
            }
        }
    }

    /// Принимают ли блоки 32-битных получателей (XTSup и GASup у всех:
    /// IRTE 128-битные, XTEn): тогда ядру можно включить x2APIC.
    pub fn x2apic_capable(&self) -> bool {
        self.units.lock().iter().all(|u| u.ga)
    }

    /// Домены прямых областей IVMD (блок ещё выключен): на каждый набор
    /// областей — свой, чтобы одно устройство не видело обещанного
    /// другому.
    fn apply_ivmd(&self) -> Result<(), AmdError> {
        let mut units = self.units.lock();
        for (ui, unit) in units.iter_mut().enumerate() {
            let mut sets: Vec<(u64, u64)> = Vec::new();
            for (first, last, set) in runs_by_regions(&self.regions, unit.segment) {
                let root = match sets.iter().find(|s| s.0 == set) {
                    Some(&(_, root)) => root,
                    None => {
                        // Живёт до выключения машины.
                        let mut domain = self.new_tables(unit.coherent)?;
                        for region in of_set(&self.regions, set) {
                            region.map_into(&mut domain).map_err(|_| AmdError::OutOfMemory)?;
                        }
                        let root = domain.root().as_usize() as u64;
                        sets.push((set, root));
                        root
                    }
                };
                let did = self.domains.lock().mark(root, ui).ok_or(AmdError::OutOfMemory)?.did;
                unit.unity.push((first, last, root, did));
                for id in first..=last {
                    // И номер, под которым придут запросы: первому из
                    // устройств за ним.
                    let alias = unit.alias_of(id).filter(|&a| unit.unity_of(a).is_none());
                    unit.unity.extend(alias.map(|a| (a, a, root, did)));
                    for id in core::iter::once(id).chain(alias) {
                        unit.write_dte(id, unit.compose(id, domain_dte(root, did), false))?;
                    }
                }
            }
            if !sets.is_empty() {
                debug::log(&alloc::format!(
                    "amdvi: IVMD {} region(s) -> {} domain(s) on unit {:#x}\n",
                    self.regions.len(),
                    sets.len(),
                    unit.reg_base
                ));
            }
        }
        Ok(())
    }

    /// Пустые таблицы домена и свободный DID (общий на все блоки).
    /// `coherent` — читает ли их блок через кэш CPU.
    fn new_tables(&self, coherent: bool) -> Result<DomainTables, AmdError> {
        let tables = DomainTables::new(LEVELS, 48, TABLES, coherent, self.alloc, self.hhdm)?;
        if self.domains.lock().insert(tables.root().as_usize() as u64).is_none() {
            let _ = self.alloc.free_range(tables.root(), 0);
            return Err(AmdError::OutOfMemory);
        }
        Ok(tables)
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

impl FaultLog for AmdVi {
    fn silence(&self) {
        self.controls.iter().for_each(|c| c.clear(Control::EVT_INT_EN));
    }

    fn read_faults(&self, report: &mut Report<'_>, listen: bool) {
        // Прерванный код мог держать лок сам: тогда — следующий тик.
        if let Some(mut units) = self.units.try_lock() {
            units.iter_mut().for_each(|u| u.drain_events(report, listen));
        }
    }
}

impl IommuBackend for AmdVi {
    fn manages(&self, dev: DeviceId) -> bool {
        unit_index(&self.units.lock(), dev.as_u32()).is_some()
    }

    fn alias_of(&self, dev: DeviceId) -> Option<u16> {
        let units = self.units.lock();
        units[unit_index(&units, dev.as_u32())?].alias_of(dev.as_u32() as u16)
    }

    fn new_domain(&self, who: Requesters) -> Result<Box<dyn IommuDomain + Send>, IommuError> {
        let coherent = {
            let units = self.units.lock();
            let unit = &units[unit_index(&units, who.device().as_u32()).ok_or(IommuError::NotBehind)?];
            if !unit.answered() {
                return Err(IommuError::NotFlushed);
            }
            unit.coherent
        };
        with_regions(self, &self.regions, who, Box::new(self.new_tables(coherent)?))
    }

    fn retire_domain(&self, domain: Box<dyn IommuDomain + Send>) {
        let root = domain.root().as_usize() as u64;
        drop(domain);
        let known = self.domains.lock().remove(root);
        if known.is_some() {
            // SAFETY: дерево построил `DomainTables` из страниц `alloc`; DTE
            // всех номеров устройства переписаны, кэши домена сброшены
            // вместе с промежуточными записями (контракт трейта), самого
            // домена уже нет.
            unsafe { free_tree(root, LEVELS, self.hhdm, self.alloc) };
        }
    }

    fn attach(&self, who: Requesters, domain: &mut dyn IommuDomain) -> Result<(), IommuError> {
        let root = domain.root().as_usize() as u64;
        let mut units = self.units.lock();
        // Мосты, что подписывают запросы, стоят на пути к тому же блоку.
        let ui = unit_index(&units, who.device().as_u32()).ok_or(IommuError::NotBehind)?;
        // Сначала маска: инвалидации после attach уже должны идти сюда.
        let did = self.domains.lock().mark(root, ui).ok_or(IommuError::NotBehind)?.did;
        let unit = &mut units[ui];
        for &id in who.ids() {
            unit.write_dte(id, unit.compose(id, domain_dte(root, did), true))?;
        }
        Ok(())
    }

    fn detach(&self, who: Requesters) -> Result<(), IommuError> {
        let mut units = self.units.lock();
        let ui = unit_index(&units, who.device().as_u32()).ok_or(IommuError::NotBehind)?;
        let unit = &mut units[ui];
        // Все номера, что бы ни стало с остальными.
        let mut result = Ok(());
        for &id in who.ids() {
            // Обратно к запрету (V=0 открыл бы DMA без трансляции) или к
            // домену прямых областей IVMD, если прошивка их требует.
            let dte = match unit.unity_of(id) {
                Some((root, did)) => domain_dte(root, did),
                None => deny_dte(),
            };
            result = result.and(unit.write_dte(id, unit.compose(id, dte, false)));
        }
        Ok(result?)
    }

    fn reserved(
        &self,
        who: Requesters,
        each: &mut dyn FnMut(u64, u64) -> Result<(), IommuError>,
    ) -> Result<(), IommuError> {
        // Служебные адреса HyperTransport (спека 2.1.2, таблица 3):
        // FD_0000_0000h..FF_FFFF_FFFFh.
        const HT: (u64, u64) = (0xFD_0000_0000, 0x3_0000_0000);
        reserved(&[MSI_WINDOW, HT], &self.regions, who, each)
    }
}

/// The lines of the kernel's IO-APIC go through a table like a device's
/// messages: a CPU beyond 8 bits is a target too, and nobody but the
/// IO-APIC raises them.
///
/// The low byte of a redirection entry is the index (Table 19), and the
/// IO-APIC compares the same byte with the vector of an EOI. So a line's
/// entry is at the number of its vector.
impl LineRemap for AmdVi {
    fn direct(&self, _line: u32, vector: u8, apic: u32, _level: bool) -> Result<Named, IrqError> {
        let source = self.ioapic.ok_or(IrqError::Unsupported)?;
        let mut units = self.units.lock();
        let ui = unit_index(&units, source.as_u32()).ok_or(IrqError::Unsupported)?;
        let (unit, id, index) = (&mut units[ui], source.as_u32() as u16, usize::from(vector));
        unit.irt_for(&Requesters::alone(source), self.alloc, self.hhdm).map_err(|_| IrqError::Unsupported)?;
        // The IO-APIC of an FCH has the ID of the SMBus function, 00:14.0:
        // a message of that device must not get a line's entry.
        if let Some(irt) = unit.irts.iter_mut().find(|t| t.dev == id) {
            irt.used[index / 64] |= 1 << (index % 64);
        }
        unit.irte_write(id, u16::from(vector), Some((vector, apic))).map_err(|_| IrqError::Unsupported)?;
        Ok(Named::BY_VECTOR)
    }

    fn loses_level(&self) -> bool {
        true
    }
}

impl MsiController for AmdVi {
    /// Сообщение линии через IRT устройства: адрес FEE0_0000, data —
    /// индекс IRTE. Вектор — из пула MSI ядра (`crate::irq::msi_vector`),
    /// получатель — APIC ID (8 бит в xAPIC, 32 в x2APIC).
    fn alloc_message(&self, irq: IrqId, cpu: CpuId, source: Requesters) -> Result<MsiMessage, MsiError> {
        let (dev, dest) = (source.device(), cpu.as_u32());
        let id = dev.as_u32() as u16;
        let message = |index: u16| MsiMessage { address: 0xFEE0_0000, data: u32::from(index) };
        let mut book = self.msi_book.lock();
        if let Some(&(_, _, index)) = book.iter().find(|e| e.0 == irq.as_u32()) {
            return Ok(message(index));
        }
        let mut units = self.units.lock();
        let ui = unit_index(&units, dev.as_u32()).ok_or(MsiError::Unsupported)?;
        let unit = &mut units[ui];
        if !unit.answered() {
            return Err(MsiError::Unsupported);
        }
        let index = unit.irte_alloc(&source, self.alloc, self.hhdm)?;
        let vector = crate::irq::msi_vector(irq.as_u32());
        if let Err(e) = unit.irte_write(id, index, Some((vector, dest))) {
            // Запись видел блок этого устройства, а новый владелец линии
            // может быть за другим.
            return Err(unit.irte_write(id, index, None).map_or(MsiError::NotConfirmed, |()| e));
        }
        book.push((irq.as_u32(), dev, index));
        Ok(message(index))
    }

    fn free_message(&self, irq: IrqId) -> Result<(), MsiError> {
        let mut book = self.msi_book.lock();
        let at = book.iter().position(|e| e.0 == irq.as_u32()).ok_or(MsiError::NotAllocated)?;
        let (_, dev, index) = book[at];
        {
            let mut units = self.units.lock();
            let ui = unit_index(&units, dev.as_u32()).ok_or(MsiError::NotAllocated)?;
            units[ui].irte_write(dev.as_u32() as u16, index, None)?;
        }
        book.swap_remove(at);
        Ok(())
    }

    fn route_message(&self, irq: IrqId, cpu: CpuId) -> Result<(), MsiError> {
        let dest = cpu.as_u32();
        let book = self.msi_book.lock();
        let &(line, dev, index) = book.iter().find(|e| e.0 == irq.as_u32()).ok_or(MsiError::NotAllocated)?;
        let mut units = self.units.lock();
        let ui = unit_index(&units, dev.as_u32()).ok_or(MsiError::NotAllocated)?;
        units[ui].irte_write(dev.as_u32() as u16, index, Some((crate::irq::msi_vector(line), dest)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::faults;
    use crate::amdvi_model::*;
    use crate::test_support;
    use crate::vtd_model::{Device, Handle, Interrupt, plug};
    use std::vec;
    use system_types::traits::irq::MSI_IRQ_BASE;
    use system_types::traits::vm::{PageSize, PhysicalAddress};

    /// Behind the first unit: a card on bus 1.
    const GPU: u16 = 0x0100;
    /// Behind the second: the rest of the board.
    const USB: u16 = 0x00A3;
    const NIC: u16 = 0x0300;
    pub const IOAPIC: u16 = 0x00A0;

    const RW: DmaFlags = DmaFlags::READ.union(DmaFlags::WRITE);
    const MODERN: u64 = EFR_XT | EFR_IA | EFR_GA;

    // ---------- The firmware's table ----------

    fn sealed(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut table = vec![0; 48];
        table[..4].copy_from_slice(b"IVRS");
        table[8] = 2;
        blocks.iter().for_each(|b| table.extend(b));
        let len = table.len() as u32;
        table[4..8].copy_from_slice(&len.to_le_bytes());
        table[9] = table.iter().fold(0u8, |a, b| a.wrapping_sub(*b));
        table
    }

    fn ivhd(base: u64, flags: u8, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut block = vec![0; 40];
        (block[0], block[1]) = (0x11, flags);
        block[4..6].copy_from_slice(&((base >> 12) as u16).to_le_bytes());
        block[6..8].copy_from_slice(&CAPABILITY.to_le_bytes());
        block[8..16].copy_from_slice(&base.to_le_bytes());
        entries.iter().for_each(|e| block.extend(e));
        let len = block.len() as u16;
        block[2..4].copy_from_slice(&len.to_le_bytes());
        block
    }

    fn entry(kind: u8, id: u16, setting: u8) -> Vec<u8> {
        vec![kind, id as u8, (id >> 8) as u8, setting]
    }

    fn range(first: u16, last: u16) -> Vec<u8> {
        [entry(3, first, 0), entry(4, last, 0)].concat()
    }

    fn ioapic(handle: u8, id: u16) -> Vec<u8> {
        vec![0x48, 0, 0, 0xD7, handle, id as u8, (id >> 8) as u8, 1]
    }

    /// `id` signs its requests `signs`.
    fn alias(id: u16, signs: u16) -> Vec<u8> {
        let ([low, high], [alias_low, alias_high]) = (id.to_le_bytes(), signs.to_le_bytes());
        vec![0x42, low, high, 0, 0, alias_low, alias_high, 0]
    }

    fn ivmd(id: u16, base: u64, len: u64) -> Vec<u8> {
        let mut block = vec![0; 32];
        (block[0], block[1], block[2]) = (0x21, 0b111, 32);
        block[4..6].copy_from_slice(&id.to_le_bytes());
        block[16..24].copy_from_slice(&base.to_le_bytes());
        block[24..32].copy_from_slice(&len.to_le_bytes());
        block
    }

    /// The units' own PCI functions: each is numbered by its registers.
    struct Functions;

    impl Functions {
        fn at<R>(id: u16, f: impl FnOnce(&mut Unit) -> R) -> R {
            crate::vtd_model::at((0xF_0000 | u64::from(id)) << 12).expect("a unit").amd(f)
        }
    }

    impl PciConfig for Functions {
        fn read(&self, id: u16, offset: u8) -> u32 {
            Self::at(id, |u| u.config[usize::from(offset) / 4])
        }

        fn write(&self, id: u16, offset: u8, value: u32) {
            Self::at(id, |u| u.config[usize::from(offset) / 4] = value);
        }
    }

    // ---------- The board ----------

    pub struct Board {
        pub amd: AmdVi,
        gpu: Handle,
        pub rest: Handle,
    }

    /// A board after its firmware: two units, both left running. The
    /// IO-APIC (its number in the MADT is 2) is behind the second.
    fn board(gpu: Unit, rest: Unit, flags: u8, extra: &[Vec<u8>], regions: &[Vec<u8>]) -> Result<Board, AmdError> {
        build(gpu, rest, flags, extra, regions, 2)
    }

    /// The same, the IVRS calling the IO-APIC `named`.
    fn board_with(efr: u64, named: u8, extra: &[Vec<u8>]) -> Board {
        build(Unit::new(efr), Unit::new(efr), 0, extra, &[], named).unwrap()
    }

    fn build(
        gpu: Unit,
        rest: Unit,
        flags: u8,
        extra: &[Vec<u8>],
        regions: &[Vec<u8>],
        named: u8,
    ) -> Result<Board, AmdError> {
        test_support::setup();
        let (gpu_base, gpu) = plug(Device::Amd(gpu.used_by_firmware(GPU)));
        let (rest_base, rest) = plug(Device::Amd(rest.used_by_firmware(USB)));
        let mut second = vec![range(0, 0xFF), range(0x200, 0xFFFF), ioapic(named, IOAPIC)];
        second.extend(extra.iter().cloned());
        let mut blocks =
            vec![ivhd(gpu_base, flags, &[range(0x100, 0x1FF)]), ivhd(rest_base, flags, &second)];
        blocks.extend(regions.iter().cloned());
        let table = sealed(&blocks);
        let amd = AmdVi::init(
            &IvrsTable::new(&table).unwrap(),
            test_support::alloc(),
            crate::state::hhdm(),
            &[2],
        )?;
        Ok(Board { amd, gpu, rest })
    }

    pub fn desktop(extra: &[Vec<u8>], regions: &[Vec<u8>]) -> Board {
        board(Unit::new(MODERN), Unit::new(MODERN), 0, extra, regions).unwrap()
    }

    fn dev(id: u16) -> Requesters {
        Requesters::alone(DeviceId::new(u32::from(id)))
    }

    /// What the kernel's bridge does for a driver.
    fn attach(amd: &AmdVi, id: u16) -> Box<dyn IommuDomain + Send> {
        let mut domain = amd.new_domain(dev(id)).unwrap();
        amd.attach(dev(id), &mut *domain).unwrap();
        domain
    }

    fn map(amd: &AmdVi, domain: &mut dyn IommuDomain, iova: u64, phys: u64, len: usize, rights: DmaFlags) {
        let at = DmaAddress::new(iova as usize);
        domain.map(at, PhysicalAddress::new(phys as usize), len, PageSize::Kb4, rights).unwrap();
        amd.flush_domain_after_map(domain, at, len).unwrap();
    }

    fn unmap(amd: &AmdVi, domain: &mut dyn IommuDomain, iova: u64, len: usize) {
        let at = DmaAddress::new(iova as usize);
        domain.unmap(at, len).unwrap();
        amd.flush_domain_after_unmap(domain, at, len).unwrap();
    }

    fn leave(amd: &AmdVi, id: u16, domain: Box<dyn IommuDomain + Send>) {
        amd.detach(dev(id)).unwrap();
        amd.flush_whole_domain(&*domain).unwrap();
        amd.retire_domain(domain);
    }

    fn look(unit: Handle, id: u16, address: u64, write: bool) -> Result<u64, u8> {
        unit.amd(|u| u.dma(id, address, write))
    }

    fn refused(unit: Handle, id: u16) {
        for address in [0, 0x5000, 0x3F000, 0x7000_0000] {
            for write in [false, true] {
                assert_eq!(look(unit, id, address, write), Err(PAGE_FAULT), "{id:#x} {address:#x}");
            }
        }
    }

    /// A driver's whole life with its device, on any kind of unit.
    fn a_driver_comes_and_goes(b: &Board) {
        refused(b.gpu, GPU);
        refused(b.rest, USB);
        refused(b.rest, NIC);
        for round in 0..3 {
            let mut usb = attach(&b.amd, USB);
            let mut gpu = attach(&b.amd, GPU);
            // The tables grow under a device that is already looking.
            assert_eq!(look(b.rest, USB, 0x5000, false), Err(PAGE_FAULT), "round {round}");
            map(&b.amd, &mut *usb, 0x5000, 0x1234_5000, 0x3000, RW);
            map(&b.amd, &mut *usb, 0x8000, 0x5678_9000, 0x1000, DmaFlags::READ);
            map(&b.amd, &mut *usb, 0x9000, 0x5678_A000, 0x1000, DmaFlags::WRITE);
            map(&b.amd, &mut *gpu, 0x5000, 0x4000_0000, 0x1000, RW);
            assert_eq!(look(b.rest, USB, 0x7123, true), Ok(0x1234_7123));
            assert_eq!(look(b.rest, USB, 0x8010, false), Ok(0x5678_9010));
            assert_eq!(look(b.rest, USB, 0x8010, true), Err(PAGE_FAULT));
            assert_eq!(look(b.rest, USB, 0x9010, true), Ok(0x5678_A010));
            assert_eq!(look(b.rest, USB, 0x9010, false), Err(PAGE_FAULT));
            assert_eq!(look(b.rest, USB, 0xA000, false), Err(PAGE_FAULT));
            assert_eq!(look(b.gpu, GPU, 0x5000, true), Ok(0x4000_0000));
            assert_eq!(look(b.gpu, GPU, 0x6000, true), Err(PAGE_FAULT));
            refused(b.rest, NIC);
            // Exactly the unmapped range is gone, cached or not.
            unmap(&b.amd, &mut *usb, 0x6000, 0x2000);
            assert_eq!(look(b.rest, USB, 0x5000, true), Ok(0x1234_5000));
            assert_eq!(look(b.rest, USB, 0x6000, true), Err(PAGE_FAULT));
            assert_eq!(look(b.rest, USB, 0x7123, true), Err(PAGE_FAULT));
            assert_eq!(look(b.rest, USB, 0x8010, false), Ok(0x5678_9010));
            // The same address again, another page.
            map(&b.amd, &mut *usb, 0x6000, 0x7000_0000, 0x1000, RW);
            assert_eq!(look(b.rest, USB, 0x6000, true), Ok(0x7000_0000));
            leave(&b.amd, USB, usb);
            refused(b.rest, USB);
            assert_eq!(look(b.gpu, GPU, 0x5000, true), Ok(0x4000_0000));
            leave(&b.amd, GPU, gpu);
            refused(b.gpu, GPU);
        }
    }

    #[test]
    fn a_device_reaches_only_what_it_is_given() {
        let _arena = test_support::arena_lock();
        // A unit that does not snoop; one that does; one that forgets
        // absent entries; the first generation: no INVALIDATE_ALL, 8-bit
        // destinations.
        let forgetful = || {
            let mut unit = Unit::new(MODERN);
            unit.np_cache = false;
            unit
        };
        a_driver_comes_and_goes(&desktop(&[], &[]));
        a_driver_comes_and_goes(&board(forgetful(), forgetful(), 0, &[], &[]).unwrap());
        a_driver_comes_and_goes(&board(Unit::new(0), Unit::new(0), 0, &[], &[]).unwrap());
        let snoops = ivhd_flags::COHERENT;
        a_driver_comes_and_goes(&board(Unit::new(MODERN), Unit::new(MODERN), snoops, &[], &[]).unwrap());
    }

    #[test]
    fn one_unit_that_does_not_snoop_beside_one_that_does() {
        let _arena = test_support::arena_lock();
        test_support::setup();
        let (first_base, first) = plug(Device::Amd(Unit::new(MODERN)));
        let (second_base, second) = plug(Device::Amd(Unit::new(MODERN)));
        let table = sealed(&[
            ivhd(first_base, ivhd_flags::COHERENT, &[range(0x100, 0x1FF)]),
            ivhd(second_base, 0, &[range(0, 0xFF), range(0x200, 0xFFFF), ioapic(2, IOAPIC)]),
        ]);
        let ivrs = IvrsTable::new(&table).unwrap();
        let amd = AmdVi::init(&ivrs, test_support::alloc(), crate::state::hhdm(), &[2]).unwrap();
        a_driver_comes_and_goes(&Board { amd, gpu: first, rest: second });
    }

    #[test]
    fn a_unit_is_asked_about_its_own_devices_only() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[], &[]);
        let asked = |unit: Handle| unit.amd(|u| u.done.len());
        let before = asked(b.gpu);
        let mut usb = attach(&b.amd, USB);
        map(&b.amd, &mut *usb, 0x5000, 0x1234_5000, 0x1000, RW);
        unmap(&b.amd, &mut *usb, 0x5000, 0x1000);
        let line = IrqId::new(MSI_IRQ_BASE + 20);
        b.amd.alloc_message(line, CpuId::new(1), dev(USB)).unwrap();
        b.amd.route_message(line, CpuId::new(2)).unwrap();
        b.amd.free_message(line).unwrap();
        leave(&b.amd, USB, usb);
        assert_eq!(asked(b.gpu), before, "nothing for the other unit");
        let before = asked(b.rest);
        leave(&b.amd, GPU, attach(&b.amd, GPU));
        assert_eq!(asked(b.rest), before);
    }

    #[test]
    fn what_the_firmware_left_is_forgotten() {
        let _arena = test_support::arena_lock();
        // With INVALIDATE_ALL and without it.
        for efr in [MODERN, 0] {
            let b = board(Unit::new(efr), Unit::new(efr), 0, &[], &[]).unwrap();
            refused(b.rest, USB);
            refused(b.gpu, GPU);
            let seen = b.rest.amd(|u| u.interrupt(USB, 0xFEE0_0000, 3));
            assert_eq!(seen, Err(PAGE_FAULT), "the entry the firmware left");
            assert_eq!(b.rest.amd(|u| u.pending_events().1), false);
        }
    }

    #[test]
    fn an_entry_is_whole_whenever_the_unit_reads_it() {
        let _arena = test_support::arena_lock();
        // Only a unit that snoops can read between two stores.
        let units = || Unit::new(MODERN);
        let regions = [ivmd(USB, 0x7A10_0000, 0x1000)];
        let b = board(units(), units(), ivhd_flags::COHERENT, &[], &regions).unwrap();
        for _ in 0..3 {
            for id in [USB, NIC] {
                let domain = attach(&b.amd, id);
                leave(&b.amd, id, domain);
            }
        }
    }

    #[test]
    fn firmware_regions_are_there_with_and_without_a_driver() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[], &[ivmd(GPU, 0x7B00_0000, 0x2000), ivmd(USB, 0x7A10_0000, 0x1000)]);
        let usb_sees = |address| look(b.rest, USB, address, true);
        assert_eq!(usb_sees(0x7A10_0040), Ok(0x7A10_0040), "before any driver");
        assert_eq!(usb_sees(0x7B00_0000), Err(PAGE_FAULT), "another device's region");
        assert_eq!(look(b.gpu, GPU, 0x7B00_1000, false), Ok(0x7B00_1000));
        assert_eq!(look(b.rest, NIC, 0x7A10_0000, false), Err(PAGE_FAULT));
        let mut domain = attach(&b.amd, USB);
        map(&b.amd, &mut *domain, 0x5000, 0x1234_5000, 0x1000, RW);
        assert_eq!(usb_sees(0x7A10_0040), Ok(0x7A10_0040), "the driver's domain has it");
        assert_eq!(usb_sees(0x5000), Ok(0x1234_5000));
        leave(&b.amd, USB, domain);
        assert_eq!(usb_sees(0x7A10_0040), Ok(0x7A10_0040), "and it stays after the driver");
        assert_eq!(usb_sees(0x5000), Err(PAGE_FAULT), "the driver's memory does not");
    }

    #[test]
    fn only_the_owner_of_a_line_raises_it() {
        let _arena = test_support::arena_lock();
        for (efr, far) in [(MODERN, 0x1_0002), (0, 0xFE)] {
            let b = board(Unit::new(efr), Unit::new(efr), 0, &[], &[]).unwrap();
            let line = |n| IrqId::new(MSI_IRQ_BASE + n);
            let raise = |unit: Handle, id, m: MsiMessage| unit.amd(|u| u.interrupt(id, m.address, m.data));
            let to = |n, apic| {
                Ok(Interrupt { vector: crate::irq::msi_vector(MSI_IRQ_BASE + n), apic, level: false })
            };
            let usb = b.amd.alloc_message(line(6), CpuId::new(4), dev(USB)).unwrap();
            assert_eq!(raise(b.gpu, GPU, usb), Err(PAGE_FAULT), "no entry of its own yet");
            let gpu = b.amd.alloc_message(line(7), CpuId::new(5), dev(GPU)).unwrap();
            assert_eq!(raise(b.rest, USB, usb), to(6, 4));
            assert_eq!(raise(b.gpu, GPU, gpu), to(7, 5), "in the unit of its device");
            assert_eq!(raise(b.rest, NIC, usb), Err(PAGE_FAULT));
            assert_eq!(raise(b.rest, USB ^ 1, usb), Err(PAGE_FAULT), "another function");
            assert_eq!(b.amd.alloc_message(line(6), CpuId::new(4), dev(USB)), Ok(usb), "asked again");
            // No message of its own making gets through: another entry, a
            // vector, an NMI, an INIT, an ExtINT.
            for data in [1, 0x31, 0x1FF, 0x400, 0x500, 0x700] {
                let m = MsiMessage { address: 0xFEE0_4000, data };
                assert_eq!(raise(b.rest, USB, m), Err(PAGE_FAULT), "{data:#x}");
            }
            b.amd.route_message(line(6), CpuId::new(far)).unwrap();
            assert_eq!(raise(b.rest, USB, usb), to(6, far));
            b.amd.free_message(line(6)).unwrap();
            assert_eq!(raise(b.rest, USB, usb), Err(PAGE_FAULT));
            assert_eq!(b.amd.free_message(line(6)), Err(MsiError::NotAllocated));
            assert_eq!(b.amd.route_message(line(6), CpuId::new(1)), Err(MsiError::NotAllocated));
            // The line's next owner: another device, behind another unit.
            let again = b.amd.alloc_message(line(6), CpuId::new(1), dev(GPU)).unwrap();
            assert_eq!(raise(b.gpu, GPU, again), to(6, 1));
            assert_eq!(raise(b.rest, USB, again), Err(PAGE_FAULT));
        }
    }

    /// Two cards behind a PCIe-to-PCI bridge, and the ID it signs with.
    const CARD: u16 = 0x0508;
    const TWIN: u16 = 0x0510;
    const BRIDGE: u16 = 0x0500;

    #[test]
    fn a_card_behind_a_bridge_is_served_under_the_bridges_id() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[], &[]);
        let asked = b.gpu.amd(|u| u.done.len());
        let raise = |id, m: MsiMessage| b.rest.amd(|u| u.interrupt(id, m.address, m.data));
        let line = |n| IrqId::new(MSI_IRQ_BASE + n);
        // First the one card, then the other: the bridge signs for both.
        for (card, phys, n) in [(CARD, 0x1234_5000, 30), (TWIN, 0x5678_9000, 31), (CARD, 0x4000_0000, 32)] {
            let who = test_support::requesters_of(DeviceId::new(u32::from(card)));
            let mut domain = b.amd.new_domain(who).unwrap();
            b.amd.attach(who, &mut *domain).unwrap();
            map(&b.amd, &mut *domain, 0x5000, phys, 0x1000, RW);
            for id in [BRIDGE, card] {
                assert_eq!(look(b.rest, id, 0x5010, true), Ok(phys + 0x10));
            }
            refused(b.rest, card ^ 0x18);

            // The entry is in the card's own table, whoever signs.
            let m = b.amd.alloc_message(line(n), CpuId::new(3), who).unwrap();
            let vector = crate::irq::msi_vector(MSI_IRQ_BASE + n);
            for id in [BRIDGE, card] {
                assert_eq!(raise(id, m), Ok(Interrupt { vector, apic: 3, level: false }));
            }
            assert_eq!(raise(USB, m), Err(PAGE_FAULT));
            b.amd.free_message(line(n)).unwrap();
            assert!(raise(BRIDGE, m).is_err() && raise(card, m).is_err());

            b.amd.detach(who).unwrap();
            b.amd.flush_whole_domain(&*domain).unwrap();
            b.amd.retire_domain(domain);
            refused(b.rest, BRIDGE);
            refused(b.rest, card);
        }
        assert_eq!(b.gpu.amd(|u| u.done.len()), asked, "nothing for the other unit");
    }

    #[test]
    fn the_firmware_names_the_id_a_device_signs_with() {
        let _arena = test_support::arena_lock();
        // 05:01.0 signs 05:00.0; the region is there before any driver.
        let b = desktop(&[alias(CARD, BRIDGE)], &[ivmd(CARD, 0x7A10_0000, 0x1000)]);
        assert_eq!(b.amd.alias_of(dev(CARD).device()), Some(BRIDGE));
        assert_eq!(b.amd.alias_of(dev(USB).device()), None);
        let region = || look(b.rest, BRIDGE, 0x7A10_0040, true);
        assert_eq!(region(), Ok(0x7A10_0040));
        let mut who = dev(CARD);
        who.also(BRIDGE).unwrap();
        let mut domain = b.amd.new_domain(who).unwrap();
        b.amd.attach(who, &mut *domain).unwrap();
        map(&b.amd, &mut *domain, 0x5000, 0x1234_5000, 0x1000, RW);
        assert_eq!(look(b.rest, BRIDGE, 0x5000, true), Ok(0x1234_5000));
        assert_eq!(region(), Ok(0x7A10_0040));
        b.amd.detach(who).unwrap();
        assert_eq!(region(), Ok(0x7A10_0040));
        assert_eq!(look(b.rest, BRIDGE, 0x5000, true), Err(PAGE_FAULT));
    }

    #[test]
    fn a_driven_device_sends_no_interrupt_it_was_not_given() {
        let _arena = test_support::arena_lock();
        // The firmware lets it send NMI, INIT and ExtINT; and a board whose
        // table does not name the IO-APIC of the MADT: nothing is blocked
        // for devices without a driver.
        for named in [2, 9] {
            let b = board_with(MODERN, named, &[entry(2, USB, 0b111)]);
            let send = |data| b.rest.amd(|u| u.interrupt(USB, 0xFEE0_1000, data)).is_ok();
            assert_eq!(send(0x31), named == 9, "without a driver");
            assert!(send(0x400) && send(0x500) && send(0x700), "as the firmware wants");
            let domain = attach(&b.amd, USB);
            assert!(![0x31, 0x400, 0x500, 0x700].into_iter().any(send), "DMA only");
            b.amd.alloc_message(IrqId::new(MSI_IRQ_BASE + 9), CpuId::new(1), dev(USB)).unwrap();
            assert!(![0x31, 0x400, 0x500, 0x700].into_iter().any(send), "with a line of its own");
            leave(&b.amd, USB, domain);
            assert!(b.rest.amd(|u| u.interrupt(IOAPIC, 0xFEE0_1000, 0x24)).is_ok(), "the IO-APIC as before");
        }
    }

    #[test]
    fn every_line_of_the_machine_fits_one_device() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[], &[]);
        for n in 0..MSI_IRQ_COUNT {
            let m = b.amd.alloc_message(IrqId::new(MSI_IRQ_BASE + n), CpuId::new(1), dev(NIC)).unwrap();
            let seen = b.rest.amd(|u| u.interrupt(NIC, m.address, m.data)).unwrap();
            assert_eq!(seen.vector, crate::irq::msi_vector(MSI_IRQ_BASE + n));
        }
        // What the unit can remap: types 0 and 1 of 256 vectors each.
        let entry = b.rest.amd(|u| u.entry_of(NIC));
        assert!(1 << (entry[2] >> 1 & 0xF) <= 512, "an index past 511 is an NMI or an SMI");
    }

    #[test]
    fn eight_bit_destinations_if_one_unit_knows_no_others() {
        let _arena = test_support::arena_lock();
        let b = board(Unit::new(EFR_IA), Unit::new(MODERN), 0, &[], &[]).unwrap();
        assert!(!b.amd.x2apic_capable(), "one mode for the machine");
        let line = IrqId::new(MSI_IRQ_BASE);
        let m = b.amd.alloc_message(line, CpuId::new(0xAB), dev(USB)).unwrap();
        let seen = || b.rest.amd(|u| u.interrupt(USB, m.address, m.data)).unwrap().apic;
        assert_eq!(seen(), 0xAB);
        // 0xFF is not a CPU: it is all of them.
        for far in [0xFF, 0x102] {
            assert_eq!(b.amd.route_message(line, CpuId::new(far)), Err(MsiError::InvalidCpu));
            assert_eq!(seen(), 0xAB, "a refusal changes nothing");
        }
        assert!(desktop(&[], &[]).amd.x2apic_capable());
    }

    #[test]
    fn an_unconfirmed_invalidation_is_an_error_and_its_late_answer_is_no_ones() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[], &[]);
        let mut usb = attach(&b.amd, USB);
        map(&b.amd, &mut *usb, 0x5000, 0x1234_5000, 0x2000, RW);
        assert_eq!(look(b.rest, USB, 0x5000, true), Ok(0x1234_5000));
        b.rest.amd(|u| u.deaf = true);
        let (at, page) = (DmaAddress::new(0x5000), 0x1000);
        usb.unmap(at, page).unwrap();
        assert_eq!(b.amd.flush_domain_after_unmap(&*usb, at, page), Err(IommuError::NotFlushed));
        assert_eq!(look(b.rest, USB, 0x5000, true), Ok(0x1234_5000), "it still reaches the page");
        // Nothing more is queued: the ring of a dead unit does not wrap.
        for _ in 0..1000 {
            assert_eq!(b.amd.flush_domain_after_unmap(&*usb, at, page), Err(IommuError::NotFlushed));
        }
        // Nothing new for it: there would be no way back.
        assert_eq!(b.amd.new_domain(dev(USB)).err(), Some(IommuError::NotFlushed));
        let line = |n| IrqId::new(MSI_IRQ_BASE + n);
        assert_eq!(b.amd.alloc_message(line(0), CpuId::new(1), dev(USB)), Err(MsiError::Unsupported));
        // The other unit does not care.
        leave(&b.amd, GPU, attach(&b.amd, GPU));
        // It wakes up and answers what it was asked long ago.
        b.rest.amd(|u| u.wake());
        assert_eq!(look(b.rest, USB, 0x5000, true), Err(PAGE_FAULT));
        unmap(&b.amd, &mut *usb, 0x6000, page);
        assert_eq!(look(b.rest, USB, 0x6000, true), Err(PAGE_FAULT));
        // It falls silent over the entry of a line.
        b.amd.alloc_message(line(0), CpuId::new(1), dev(USB)).unwrap();
        b.rest.amd(|u| u.deaf = true);
        assert_eq!(b.amd.alloc_message(line(1), CpuId::new(1), dev(USB)), Err(MsiError::NotConfirmed));
        assert_eq!(b.amd.alloc_message(line(2), CpuId::new(1), dev(USB)), Err(MsiError::Unsupported));
        b.rest.amd(|u| u.wake());
        assert!(b.amd.alloc_message(line(2), CpuId::new(1), dev(USB)).is_ok());
    }

    #[test]
    fn an_overflown_log_goes_on() {
        let _arena = test_support::arena_lock();
        let b = desktop(&[], &[]);
        for round in 0..3 {
            for address in 0..300u64 {
                let _ = look(b.rest, NIC, address << 12, false);
            }
            assert_eq!(b.rest.amd(|u| (u.pending_events(), u.logging())), ((255, true), false), "round {round}");
            assert!(faults::read(&b.amd, true).contains("IO_PAGE_FAULT dev=03:00.0"));
            assert_eq!(b.rest.amd(|u| (u.pending_events(), u.logging())), ((0, false), true));
        }
        // The interrupted code holds the lock: no waiting.
        let _ = look(b.rest, NIC, 0, false);
        let units = b.amd.units.lock();
        faults::read(&b.amd, true);
        drop(units);
        assert_eq!(b.rest.amd(|u| u.pending_events().0), 1);
        faults::read(&b.amd, true);
        assert_eq!(b.rest.amd(|u| u.pending_events().0), 0);
    }

    #[test]
    fn a_refused_access_interrupts_once_until_the_next_look() {
        let _arena = test_support::arena_lock();
        // Through the unit's register, or through the MSI of its function;
        // a unit that keeps its status bit, or one that (as QEMU's) sends a
        // message for each event.
        for (efr, apic, chatty) in [(MODERN, 0x1200_3456, false), (MODERN, 7, true), (0, 5, false), (0, 0xFE, true)] {
            let unit = || {
                let mut unit = Unit::new(efr);
                unit.chatty = chatty;
                unit
            };
            let b = board(unit(), unit(), 0, &[], &[]).unwrap();
            let told = |unit: Handle| unit.amd(|u| core::mem::take(&mut u.messages));
            let fault = |page: u64| assert!(look(b.rest, NIC, page << 12, true).is_err());
            fault(1);
            b.amd.route_events(apic, &Functions);
            assert!(faults::read(&b.amd, true).contains("0x1000"));
            assert_eq!(told(b.rest), []);
            let ours = Interrupt { vector: FAULT_VECTOR, apic, level: false };
            for round in 0..3 {
                (0..5).for_each(fault);
                assert_eq!(told(b.rest), vec![ours; if chatty { 5 } else { 1 }], "round {round}");
                // The interrupt comes while its lock is taken, then again.
                let units = b.amd.units.lock();
                b.amd.silence();
                faults::read(&b.amd, false);
                drop(units);
                assert!(faults::read(&b.amd, false).contains("0x4000"));
                (0..300).for_each(fault);
                assert_eq!(told(b.rest), [], "a flood is silent, its overflow too");
                assert!(faults::read(&b.amd, true).contains("later events are lost"));
                assert_eq!((told(b.rest), b.rest.amd(|u| u.logging())), (vec![], true));
            }
            assert_eq!(told(b.gpu), []);
        }
    }

    #[test]
    fn a_unit_without_an_interrupt_is_polled() {
        let _arena = test_support::arena_lock();
        // Its function has no MSI, no capabilities; a CPU 8 bits cannot name.
        for (capability, status, apic) in [(0x0F | 3 << 16, 1 << 20, 0), (0, 0, 0), (0x0F | 0x64 << 8, 1 << 20, 0x100)] {
            let b = board(Unit::new(0), Unit::new(0), 0, &[], &[]).unwrap();
            b.rest.amd(|u| (u.config[0x10], u.config[1]) = (capability, status));
            b.amd.route_events(apic, &Functions);
            faults::read(&b.amd, true);
            assert!(look(b.rest, NIC, 0x5000, true).is_err());
            assert_eq!(b.rest.amd(|u| u.messages.len()), 0);
            assert!(faults::read(&b.amd, true).contains("0x5000"));
        }
    }
}
