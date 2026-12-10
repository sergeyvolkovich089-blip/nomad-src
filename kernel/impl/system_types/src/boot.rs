//! Boot-протокол: контракт между bootloader и ядром.
//!
//! Bootloader может быть на C, поэтому layout фиксирован (`repr(C)`,
//! поля `u64`/указатели): bootloader парсит ELF, строит page tables
//! и SMP, передаёт в ядро готовую таблицу — ядро получает её указателем
//! и валидирует. Решения пользователя 2026-11-22.
//!
//! v3 (п.19, план 2026-12-01): BootResourceTable — массив `ResDesc`
//! (`res_ptr`/`res_len`) с ресурсами устройств: видовые записи обвязки
//! + пер-устройственные BAR'ы из ECAM-энумерации загрузчика.

/// Магия заголовка («HNOMAD», версия в младших битах).
pub const BOOT_MAGIC: u64 = 0x484E_4F4D_4144_0001;

/// Версия протокола, которую понимает это ядро. v3: ресурсы устройств
/// (BootResourceTable/res_desc). Старое ядро честно отвергнет v3
/// (BadVersion) — защита от расползания протокола; миграций нет,
/// версия идёт вверх.
pub const BOOT_VERSION: u64 = 5;

/// Регион memory_map: пригоден для аллокатора кадров.
pub const REGION_USABLE: u64 = 1;
/// Регион memory_map: зарезервирован (ядро/аппаратура/ bootloader).
pub const REGION_RESERVED: u64 = 2;
/// Регион memory_map: MMIO-диапазон устройств. Ядро регистрирует его
/// FrameRange'ом с device-атрибутом: NO_CACHE форсируется при map,
/// scrub/возврат в пул исключены.
pub const REGION_MMIO: u64 = 3;

/// Пространство бейджей сид-капов: ядро отчеканивает init-серверу
/// ссылки на устройства с бейджем = номер вида (сопоставление капа
/// с описанием из BootInfo без парсинга адресов).
pub mod badge {
    /// Спан REGION_MMIO из memory map.
    pub const MMIO_SPAN: usize = 0;
    /// Фреймбуфер.
    pub const FB: usize = 1;
    /// LAPIC MMIO.
    pub const LAPIC: usize = 2;
    /// MSI-X структуры.
    pub const MSIX: usize = 3;
    /// ECAM (MMCONFIG) — база конфигурационного пространства PCIe.
    pub const ECAM: usize = 4;
    /// IOAPIC MMIO.
    pub const IOAPIC: usize = 5;
    /// HPET MMIO.
    pub const HPET: usize = 6;
    /// ACPI RSDP (таблицы — через MMIO-спаны/reserved от обвязки).
    pub const ACPI: usize = 7;
    /// DTB.
    pub const DTB: usize = 8;
    /// Число видовых бейджей: селектор BOOT_INFO_QUERY меньше этого числа
    /// трактуется как бейдж, больший — как индекс таблицы.
    pub const COUNT: usize = 9;
}

// ---------------------------------------------------------------------------
// v3: res_desc — единый дескриптор ресурса
// (зеркало bootloader/core/bootinfo.zig; comptime-контроль раскладки ниже).
// ---------------------------------------------------------------------------

/// Ресурс: спан MMIO (BAR / диапазон обвязки).
pub const RES_MMIO: u64 = 1;
/// Ресурс: линия IO-APIC (GSI; phys = номер линии, len = 0).
pub const RES_IRQ: u64 = 2;
/// Ресурс: окно портов ввода-вывода (phys = база, len = размер).
pub const RES_IOPORT: u64 = 3;
/// Ресурс: фреймбуфер (видовая запись; phys/len — спан).
pub const RES_FB: u64 = 4;

/// Формат пикселя фреймбуфера (имена DRM fourcc; оба — 4 байта на пиксель).
/// XRGB8888: в памяти байты B, G, R, X (UEFI BlueGreenRedReserved).
pub const FB_FMT_XRGB8888: u64 = 1;
/// XBGR8888: в памяти байты R, G, B, X (UEFI RedGreenBlueReserved).
pub const FB_FMT_XBGR8888: u64 = 2;

/// Геометрия `RES_FB` в flags: 16..31 — ширина, 32..47 — шаг строки в
/// пикселях, 48..55 — `FB_FMT_*`; высота = len / (шаг * 4)
/// (зеркало `bootinfo.zig::fbFlags`).
pub const RES_FB_WIDTH_SHIFT: u32 = 16;
pub const RES_FB_PITCH_SHIFT: u32 = 32;
pub const RES_FB_FORMAT_SHIFT: u32 = 48;

/// Геометрия фреймбуфера из записи `RES_FB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FbGeometry {
    pub width: u32,
    pub height: u32,
    /// Шаг строки в пикселях (≥ width).
    pub pitch: u32,
    /// `FB_FMT_*`.
    pub format: u8,
}

impl FbGeometry {
    /// Разбор полей записи; `None` — не `RES_FB` или геометрия битая.
    pub const fn from_desc(kind: u64, len: u64, flags: u64) -> Option<FbGeometry> {
        if kind != RES_FB {
            return None;
        }
        let width = ((flags >> RES_FB_WIDTH_SHIFT) & 0xFFFF) as u32;
        let pitch = ((flags >> RES_FB_PITCH_SHIFT) & 0xFFFF) as u32;
        let format = ((flags >> RES_FB_FORMAT_SHIFT) & 0xFF) as u8;
        if width == 0 || pitch < width || (format as u64 != FB_FMT_XRGB8888 && format as u64 != FB_FMT_XBGR8888) {
            return None;
        }
        let height = len / (pitch as u64 * 4);
        if height == 0 || height > 0xFFFF {
            return None;
        }
        Some(FbGeometry { width, height: height as u32, pitch, format })
    }

    /// Байт на строку.
    pub const fn stride(&self) -> usize {
        self.pitch as usize * 4
    }

    /// Байт видимой области (строки × шаг).
    pub const fn bytes(&self) -> usize {
        self.stride() * self.height as usize
    }
}

/// Маска cache-атрибута в flags (биты 8..9).
pub const RES_CACHE_MASK: u64 = 0x300;
/// Кэшируемая память (writeback; RSDP/DTB в RAM).
pub const RES_CACHE_WB: u64 = 0;
/// Write-combining (prefetchable MMIO, фреймбуфер).
pub const RES_CACHE_WC: u64 = 1 << 8;
/// Uncacheable (регистровые спаны устройств, обвязка).
pub const RES_CACHE_UC: u64 = 2 << 8;

/// Права доступа в flags дескриптора (младшие биты; кэш — старшие).
pub const RES_R: u64 = 1;
pub const RES_W: u64 = 2;

// ---------------------------------------------------------------------------
// Платформенные устройства (вне PCI): `devid` с битом 63
// ---------------------------------------------------------------------------
//
// Устройство без BDF (RTC, блок питания ACPI, 8042, …) идентифицируется
// PnP-ID в сжатом EISA-формате — тем же 32-битным словом, каким ACPI
// хранит `_HID` (`EISAID("PNP0B00")` = 0x000BD041):
//
//   devid = DEVID_PLATFORM | eisa << 16 | uid
//
// Драйвер сопоставляется по ID, а не по адресам: источник записей —
// загрузчик (FADT, без AML), позже — AML-сервер (`_HID`/`_CRS`), на
// не-x86 — device tree. Несколько записей одного устройства (порты,
// линии) несут один devid. Биты 48..64 `flags` платформенной записи —
// доп. слово записи (`PLAT_AUX_SHIFT`), смысл задаёт ID устройства
// (см. `plat::`).

/// Признак платформенного устройства в `devid` (бит 63).
pub const DEVID_PLATFORM: u64 = 1 << 63;
/// Сдвиг доп. слова платформенной записи в `flags` (биты 48..64).
pub const PLAT_AUX_SHIFT: u32 = 48;

/// Сжатый EISA PnP-ID из 7 символов `AAAхххх` (3 заглавные буквы + 4
/// заглавные hex-цифры); `None` — строка не EISA-формата.
pub const fn eisa_id(s: &[u8; 7]) -> Option<u32> {
    let mut l = [0u32; 3];
    let mut i = 0;
    while i < 3 {
        let c = s[i];
        if c < b'A' || c > b'Z' {
            return None;
        }
        l[i] = (c - 0x40) as u32;
        i += 1;
    }
    let mut h = [0u32; 4];
    let mut j = 0;
    while j < 4 {
        let c = s[3 + j];
        h[j] = match c {
            b'0'..=b'9' => (c - b'0') as u32,
            b'A'..=b'F' => (c - b'A' + 10) as u32,
            _ => return None,
        };
        j += 1;
    }
    let b0 = (l[0] << 2) | (l[1] >> 3);
    let b1 = ((l[1] & 7) << 5) | l[2];
    let b2 = (h[0] << 4) | h[1];
    let b3 = (h[2] << 4) | h[3];
    Some(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
}

/// Обратное к [`eisa_id`]: 7 символов PnP-ID (для логов и сравнения).
pub const fn eisa_str(id: u32) -> [u8; 7] {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let b0 = id & 0xFF;
    let b1 = (id >> 8) & 0xFF;
    let b2 = (id >> 16) & 0xFF;
    let b3 = (id >> 24) & 0xFF;
    [
        (0x40 + ((b0 >> 2) & 0x1F)) as u8,
        (0x40 + (((b0 & 3) << 3) | (b1 >> 5))) as u8,
        (0x40 + (b1 & 0x1F)) as u8,
        HEX[(b2 >> 4) as usize],
        HEX[(b2 & 0xF) as usize],
        HEX[(b3 >> 4) as usize],
        HEX[(b3 & 0xF) as usize],
    ]
}

/// `devid` платформенного устройства.
pub const fn platform_devid(eisa: u32, uid: u16) -> u64 {
    DEVID_PLATFORM | ((eisa as u64) << 16) | uid as u64
}

/// Известные платформенные ID и смысл доп. слова их записей.
pub mod plat {
    /// CMOS RTC (MC146818-совместимый). Окно портов (индекс/данные);
    /// доп. слово: младший байт — индекс регистра века в CMOS (из FADT
    /// `CENTURY`, 0 — нет).
    pub const RTC_CMOS: u32 = match super::eisa_id(b"PNP0B00") {
        Some(v) => v,
        None => 0,
    };
    /// Блок питания ACPI fixed hardware (собственный ID nomad: у блока
    /// нет `_HID` — это регистры FADT, не устройство namespace). Записи —
    /// окна портов; доп. слово: младший байт — роль окна
    /// (`ROLE_PM1A_CNT`/`ROLE_PM1B_CNT`/`ROLE_RESET`, бит `VALUE_VALID`),
    /// старший — значение: `SLP_TYP` состояния S5 для PM1x_CNT, байт
    /// сброса для RESET.
    pub const ACPI_POWER: u32 = match super::eisa_id(b"NMD0001") {
        Some(v) => v,
        None => 0,
    };
    /// Контроллер i8042, порт клавиатуры (`PNP0303`). Синтезируется по
    /// флагу 8042 из FADT (IAPC_BOOT_ARCH бит 1), без AML. Записи: окно
    /// данных 0x60 (доп. слово `ROLE_PS2_DATA`), окно команд/статуса 0x64
    /// (`ROLE_PS2_CMD`) и линия IRQ1 после override MADT.
    pub const PS2_KBD: u32 = match super::eisa_id(b"PNP0303") {
        Some(v) => v,
        None => 0,
    };
    pub const ROLE_PS2_DATA: u16 = 0;
    pub const ROLE_PS2_CMD: u16 = 1;
    pub const ROLE_PM1A_CNT: u16 = 0;
    pub const ROLE_PM1B_CNT: u16 = 1;
    pub const ROLE_RESET: u16 = 2;
    /// Старший байт доп. слова значим (S5 найден / сброс поддержан).
    pub const VALUE_VALID: u16 = 0x80;
}

/// Дескриптор ресурса устройств (v3): «один дескриптор, два транспорта» —
/// массив в BootInfo при boot, тот же формат в IPC после старта.
///
/// Пер-устройственные записи несут devid = BDF
/// (`bus << 20 | dev << 15 | fn << 12`); видовые — devid = 0 и
/// `badge` = номер вида. Ядро конвертирует дескриптор в сид-капы
/// (`impl/kernel/src/boot.rs`), init читает таблицу через
/// `BOOT_INFO_QUERY` и коррелирует капы по phys/len.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ResDesc {
    /// `RES_MMIO` / `RES_IRQ` / `RES_IOPORT` / `RES_FB`.
    pub kind: u64,
    /// Базовый физадрес (для IRQ — GSI).
    pub phys: u64,
    /// Длина в байтах (для IRQ — 0).
    pub len: u64,
    /// `RES_R`|`RES_W` | cache-атрибут (`RES_CACHE_MASK`); для видовой
    /// записи `BADGE_ECAM` биты 48..64 дополнительно несут диапазон шин
    /// сегмента MCFG (bus_lo / bus_hi) — см. [`ResDesc::ecam_bus_range`].
    pub flags: u64,
    /// Источник: BDF (bus<<20|dev<<15|fn<<12) или 0 для видового.
    pub devid: u64,
    /// Видовой бейдж (`badge::`; 0 — MMIO_SPAN либо периферия).
    pub badge: u64,
}

impl ResDesc {
    /// Cache-атрибут дескриптора (значение с битами на месте: WB/WC/UC).
    pub const fn cache(&self) -> u64 {
        self.flags & RES_CACHE_MASK
    }

    /// Права доступа дескриптора → права ядра (READ/WRITE).
    pub fn rights(&self) -> crate::capability::Rights {
        let mut r = crate::capability::Rights::empty();
        if self.flags & RES_R != 0 {
            r |= crate::capability::Rights::READ;
        }
        if self.flags & RES_W != 0 {
            r |= crate::capability::Rights::WRITE;
        }
        r
    }

    /// BDF-источник как 16-битный Requester ID (bus<<8|dev<<3|fn),
    /// None для видовых записей — для регистрации DeviceKObj по devid.
    pub const fn bdf(&self) -> Option<u32> {
        if self.devid == 0 || self.devid & DEVID_PLATFORM != 0 {
            return None;
        }
        let bus = (self.devid >> 20) as u32;
        let dev = ((self.devid >> 15) & 0x1F) as u32;
        let fno = ((self.devid >> 12) & 0x7) as u32;
        Some((bus << 8) | (dev << 3) | fno)
    }

    /// Платформенное устройство записи: `(eisa_id, uid)`; `None` — PCI
    /// либо видовая запись.
    pub const fn platform(&self) -> Option<(u32, u16)> {
        if self.devid & DEVID_PLATFORM == 0 {
            return None;
        }
        Some((((self.devid >> 16) & 0xFFFF_FFFF) as u32, (self.devid & 0xFFFF) as u16))
    }

    /// Доп. слово платформенной записи (биты 48..64 flags).
    pub const fn plat_aux(&self) -> u16 {
        (self.flags >> PLAT_AUX_SHIFT) as u16
    }

    /// Диапазон шин сегмента ECAM видовой записи (`BADGE_ECAM`):
    /// `(bus_lo, bus_hi)` в битах 48..64 flags (MCFG start/end bus).
    /// None — запись не ECAM. Страница конфигурации функции BDF живёт
    /// в окне по чистой математике:
    /// `phys + (bus - bus_lo) << 20 | dev << 15 | fn << 12` — ядро без
    /// этих бит знало бы только спан, а гейту DEVICE_REGISTER (п.12)
    /// нужен диапазон шин.
    pub const fn ecam_bus_range(&self) -> Option<(u8, u8)> {
        if self.badge != badge::ECAM as u64 {
            return None;
        }
        Some((
            ((self.flags >> 48) & 0xFF) as u8,
            ((self.flags >> 56) & 0xFF) as u8,
        ))
    }

    /// Геометрия фреймбуфера (`RES_FB`); `None` — запись не фреймбуфер.
    pub const fn fb_geometry(&self) -> Option<FbGeometry> {
        FbGeometry::from_desc(self.kind, self.len, self.flags)
    }
}

/// Флаги сегмента модуля (битовая маска).
pub const SEG_READ: u64 = 1;
pub const SEG_WRITE: u64 = 2;
pub const SEG_EXEC: u64 = 4;

/// Заголовок boot-таблицы. Массивы лежат отдельно, заголовок несёт
/// указатели и длины (как multiboot — удобно для C-бутлоадера).
#[repr(C)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u64,
    /// Указатель на массив регионов памяти.
    pub regions_ptr: *const MemoryRegion,
    pub regions_len: u64,
    /// Указатель на массив модулей.
    pub modules_ptr: *const ModuleInfo,
    pub modules_len: u64,
    /// Указатель на массив CPU.
    pub cpus_ptr: *const CpuInfo,
    pub cpus_len: u64,
    /// Фреймбуфер для раннего вывода (kernel log).
    pub framebuffer: FramebufferInfo,
    /// Физический адрес MMIO LAPIC (EOI/IPI).
    pub lapic_mmio: u64,
    /// v5: физадрес boot pack (`/nomad/boot.pak`; 0 — пака нет).
    /// Загрузчик проверил раскладку; память — REGION_RESERVED. Ядро
    /// отдаёт init один кап только-чтения на весь пак (BOOT_CAP_PACK).
    pub pack_phys: u64,
    /// Физический адрес RSDP (v2, 0 — ACPI нет).
    pub acpi_rsdp: u64,
    /// Физический адрес device tree (v2, 0 — нет).
    pub dtb_phys: u64,
    /// Число страниц 4К DTB (v2).
    pub dtb_pages: u64,
    /// v5: длина boot pack в байтах.
    pub pack_len: u64,
    /// Физический адрес IOAPIC (v2, 0 — нет).
    pub ioapic_phys: u64,
    /// Физический адрес HPET (v2, 0 — нет).
    pub hpet_phys: u64,
    /// v3: указатель на массив ResDesc (BootResourceTable).
    /// Память — REGION_RESERVED (страницы BootInfo), указатель — HHDM VMA
    /// (те же правила v2).
    pub res_ptr: *const ResDesc,
    /// v3: число записей BootResourceTable (0 — таблицы нет).
    pub res_len: u64,
    pub source: BootSource,
}

#[repr(C)]
pub struct BootSource {
    args_len: u32,
    path_len: u32,
    args: [u16; 512],
    path: [u8; 1024],
}

impl BootSource {
    /// Original UTF-16 command line, excluding the terminating NUL.
    pub fn command_line(&self) -> &[u16] {
        self.args.get(..self.args_len as usize).unwrap_or_default()
    }

    /// Whitespace-separated arguments. Consumers with quoting rules can use command_line().
    pub fn arguments(&self) -> impl Iterator<Item = &[u16]> {
        self.command_line().split(|c| matches!(*c, 9..=13 | 32)).filter(|arg| !arg.is_empty())
    }

    /// Partition signature in EFI GUID byte order from the hard-drive media node.
    pub fn gpt_partition_guid(&self) -> Option<&[u8; 16]> {
        let mut path = self.device_path()?;
        while path.len() >= 4 {
            let size = u16::from_le_bytes([path[2], path[3]]) as usize;
            if size < 4 { return None; }
            let (node, rest) = path.split_at_checked(size)?;
            if node[..2] == [4, 1] && size == 42 && node[40..] == [2, 2] {
                return node[24..40].try_into().ok();
            }
            path = rest;
        }
        None
    }

    /// Complete EFI_DEVICE_PATH_PROTOCOL from LoadedImage.DeviceHandle.
    pub fn device_path(&self) -> Option<&[u8]> {
        self.path.get(..self.path_len as usize).filter(|p| !p.is_empty())
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemoryRegion {
    /// Физический базовый адрес.
    pub base: u64,
    /// Число страниц 4К.
    pub pages: u64,
    /// [`REGION_USABLE`] или [`REGION_RESERVED`].
    pub kind: u64,
}

/// Сегмент модуля: bootloader уже замапил его в page tables модуля.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SegmentInfo {
    pub phys: u64,
    pub virt: u64,
    pub pages: u64,
    /// [`SEG_READ`]/[`SEG_WRITE`]/[`SEG_EXEC`].
    pub flags: u64,
}

/// Модуль: единица начального userspace (ELF уже разобран bootloader'ом).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ModuleInfo {
    /// Виртуальный адрес входа первой задачи.
    pub entry: u64,
    /// Готовый корень page tables модуля — значение для CR3.
    pub aspace_cr3: u64,
    /// Виртуальный адрес пользовательского стека (замаплен bootloader'ом).
    pub user_stack: u64,
    /// Указатель на массив сегментов.
    pub segments_ptr: *const SegmentInfo,
    pub segments_len: u64,
    /// Стартовый приоритет задачи в планировщике.
    pub priority: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CpuInfo {
    /// Логический номер ядра.
    pub id: u64,
    /// Аппаратный идентификатор (для маршрутизации IPI).
    pub apic_id: u64,
}

/// Фреймбуфер: ранний вывод ядра (kernel log) до полноценных драйверов.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FramebufferInfo {
    pub phys: u64,
    pub width: u64,
    pub height: u64,
    /// Байт на строку.
    pub stride: u64,
    /// Формат пикселя (`FB_FMT_*`); раньше поле несло bpp (читателей не
    /// было, раскладка та же).
    pub format: u64,
}

/// Ошибка валидации boot-таблицы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootError {
    BadMagic,
    BadVersion,
    NullArray,
}

impl BootInfo {
    /// Валидация заголовка (magic/version).
    pub fn validate(&self) -> Result<(), BootError> {
        if self.magic != BOOT_MAGIC {
            return Err(BootError::BadMagic);
        }
        if self.version != BOOT_VERSION {
            return Err(BootError::BadVersion);
        }
        Ok(())
    }

    /// Регионы памяти (bootloader гарантирует валидность массива;
    /// заголовок проверен [`BootInfo::validate`]).
    ///
    /// # Safety
    /// Указатели массивов должны быть валидны `regions_len` элементов —
    /// контракт bootloader'а.
    pub unsafe fn regions(&self) -> &[MemoryRegion] {
        if self.regions_len == 0 {
            return &[];
        }
        // Safety: указатель/длина валидны по контракту bootloader'а (unsafe-fn)
        unsafe { core::slice::from_raw_parts(self.regions_ptr, self.regions_len as usize) }
    }

    /// Модули начального userspace.
    ///
    /// # Safety
    /// Аналогично [`BootInfo::regions`].
    pub unsafe fn modules(&self) -> &[ModuleInfo] {
        if self.modules_len == 0 {
            return &[];
        }
        // Safety: указатель/длина валидны по контракту bootloader'а (unsafe-fn)
        unsafe { core::slice::from_raw_parts(self.modules_ptr, self.modules_len as usize) }
    }

    /// Список CPU.
    ///
    /// # Safety
    /// Аналогично [`BootInfo::regions`].
    pub unsafe fn cpus(&self) -> &[CpuInfo] {
        if self.cpus_len == 0 {
            return &[];
        }
        // Safety: указатель/длина валидны по контракту bootloader'а (unsafe-fn)
        unsafe { core::slice::from_raw_parts(self.cpus_ptr, self.cpus_len as usize) }
    }

    /// Сегменты модуля.
    ///
    /// # Safety
    /// Указатель и длина — из валидной boot-таблицы.
    pub unsafe fn segments(module: &ModuleInfo) -> &[SegmentInfo] {
        if module.segments_len == 0 {
            return &[];
        }
        // Safety: указатель/длина валидны по контракту bootloader'а (unsafe-fn)
        unsafe { core::slice::from_raw_parts(module.segments_ptr, module.segments_len as usize) }
    }

    /// BootResourceTable (v3): видовые записи обвязки + ресурсы устройств
    /// из ECAM-энумерации загрузчика. Основа чеканки сид-капов (ядро) и
    /// ответа `BOOT_INFO_QUERY` (init).
    ///
    /// # Safety
    /// Аналогично [`BootInfo::regions`]: указатель/длина — контракт
    /// bootloader'а, заголовок уже валидирован.
    pub unsafe fn resources(&self) -> &[ResDesc] {
        if self.res_len == 0 {
            return &[];
        }
        // Safety: указатель/длина валидны по контракту bootloader'а (unsafe-fn)
        unsafe { core::slice::from_raw_parts(self.res_ptr, self.res_len as usize) }
    }
}

// ---------------------------------------------------------------------------
// Контроль раскладки v3: 6 полей u64 — шаг 8, размер 48; BootInfo v4 — 2240.
// Любое несовпадение — зеркало разъехалось с загрузчиком (bootinfo.zig).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn res_desc_repr_c_layout() {
        assert_eq!(core::mem::size_of::<ResDesc>(), 48);
        assert_eq!(core::mem::align_of::<ResDesc>(), 8);
        assert_eq!(core::mem::offset_of!(ResDesc, kind), 0);
        assert_eq!(core::mem::offset_of!(ResDesc, phys), 8);
        assert_eq!(core::mem::offset_of!(ResDesc, len), 16);
        assert_eq!(core::mem::offset_of!(ResDesc, flags), 24);
        assert_eq!(core::mem::offset_of!(ResDesc, devid), 32);
        assert_eq!(core::mem::offset_of!(ResDesc, badge), 40);
    }

    #[test]
    fn bootinfo_v4_fields() {
        assert_eq!(core::mem::size_of::<BootInfo>(), 2240);
        assert_eq!(core::mem::offset_of!(BootInfo, res_ptr), 168);
        assert_eq!(core::mem::offset_of!(BootInfo, res_len), 176);
        assert_eq!(core::mem::offset_of!(BootInfo, source), 184);
    }

    #[test]
    fn boot_source_arguments_and_device() {
        let mut source = BootSource { args_len: 5, path_len: 4, args: [0; 512], path: [0; 1024] };
        source.args[..5].copy_from_slice(&[32, 945, 9, 98, 32]);
        source.path[..4].copy_from_slice(&[127, 255, 4, 0]);
        let mut args = source.arguments();
        assert_eq!(args.next(), Some(&[945u16][..]));
        assert_eq!(args.next(), Some(&[98u16][..]));
        assert_eq!(args.next(), None);
        drop(args);
        assert_eq!(source.device_path(), Some(&[127u8, 255, 4, 0][..]));
        source.path_len = 46;
        source.path[..4].copy_from_slice(&[4, 1, 42, 0]);
        source.path[24..40].fill(7);
        source.path[40..46].copy_from_slice(&[2, 2, 127, 255, 4, 0]);
        assert_eq!(source.gpt_partition_guid(), Some(&[7; 16]));
        source.path_len = 0;
        assert_eq!(source.device_path(), None);
    }

    #[test]
    fn res_desc_rights_and_bdf_decode() {
        let d = ResDesc {
            kind: RES_MMIO,
            phys: 0xE110_0000,
            len: 0x1000,
            flags: RES_R | RES_W | RES_CACHE_UC,
            devid: (0 << 20) | (1 << 15) | (0 << 12),
            badge: 0,
        };
        assert_eq!(d.cache(), RES_CACHE_UC);
        assert!(d.rights().contains(crate::capability::Rights::READ));
        assert!(d.rights().contains(crate::capability::Rights::WRITE));
        // devid 00:01.0 -> Requester ID 0x08.
        assert_eq!(d.bdf(), Some(0x08));
        // Видовая запись — devid 0, бейдж вида.
        let s = ResDesc {
            kind: RES_MMIO,
            phys: 0xFEE0_0000,
            len: 4096,
            flags: RES_R | RES_W | RES_CACHE_UC,
            devid: 0,
            badge: badge::LAPIC as u64,
        };
        assert_eq!(s.bdf(), None);
        assert_eq!(badge::COUNT, 9);
    }

    #[test]
    fn res_desc_ecam_bus_range() {
        // Видовая ECAM: bus_lo/bus_hi в битах 48..64 flags (п.12 —
        // гейт DEVICE_REGISTER), прочие атрибуты записи не задеты.
        let e = ResDesc {
            kind: RES_MMIO,
            phys: 0xE000_0000,
            len: 3 << 20, // 3 шины = 3 МиБ
            flags: RES_R | RES_W | RES_CACHE_UC | (0x10 << 48) | (0x1F << 56),
            devid: 0,
            badge: badge::ECAM as u64,
        };
        assert_eq!(e.ecam_bus_range(), Some((0x10, 0x1F)));
        assert_eq!(e.cache(), RES_CACHE_UC, "биты шин не задевают cache-атрибут");
        assert!(e.rights().contains(crate::capability::Rights::READ));
        // Не-ECAM запись (тот же диапазон шин в flags — None по бейджу).
        let s = ResDesc { badge: badge::LAPIC as u64, ..e };
        assert_eq!(s.ecam_bus_range(), None);
        // Ровная запись без шин (старый загрузчик): диапазон [0, 0].
        let old = ResDesc {
            flags: RES_R | RES_W | RES_CACHE_UC,
            badge: badge::ECAM as u64,
            ..e
        };
        assert_eq!(old.ecam_bus_range(), Some((0, 0)));
    }
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    #[test]
    fn eisa_ids_match_the_acpi_encoding() {
        // EISAID("PNP0B00") из спецификации ACPI / таблиц QEMU.
        assert_eq!(eisa_id(b"PNP0B00"), Some(0x000B_D041));
        assert_eq!(eisa_id(b"PNP0303"), Some(0x0303_D041));
        assert_eq!(&eisa_str(0x000B_D041), b"PNP0B00");
        assert_eq!(&eisa_str(plat::ACPI_POWER), b"NMD0001");
        assert_eq!(&eisa_str(plat::PS2_KBD), b"PNP0303");
        assert_eq!(eisa_id(b"pnp0b00"), None);
        assert_eq!(eisa_id(b"PNP0G00"), None);
    }
}

#[cfg(test)]
mod fb_geometry_tests {
    use super::*;

    #[test]
    fn fb_geometry_round_trip() {
        let flags = RES_R | RES_W | RES_CACHE_WC
            | (1280 << RES_FB_WIDTH_SHIFT)
            | (1296 << RES_FB_PITCH_SHIFT)
            | (FB_FMT_XRGB8888 << RES_FB_FORMAT_SHIFT);
        let g = FbGeometry::from_desc(RES_FB, 1296 * 4 * 800, flags).unwrap();
        assert_eq!(g, FbGeometry { width: 1280, height: 800, pitch: 1296, format: 1 });
        assert_eq!(g.stride(), 5184);
        assert!(FbGeometry::from_desc(RES_MMIO, 1296 * 4 * 800, flags).is_none());
        // Старый загрузчик: геометрии в flags нет.
        assert!(FbGeometry::from_desc(RES_FB, 4096, RES_R | RES_W | RES_CACHE_WC).is_none());
    }
}
