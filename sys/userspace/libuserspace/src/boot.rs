//! res_desc — единый дескриптор ресурса (v3): зеркало
//! `impl/system_types/src/boot.rs::ResDesc` == `bootloader/core/bootinfo.zig`.
//!
//! «Один дескриптор, два транспорта» (план 4.1): массив в BootInfo при
//! boot (читается `boot_info_query`), тот же формат в IPC после старта
//! ([`crate::resproto`]).
//!
//! Дисциплина зеркал: правка ядра/загрузчика — синхронная правка здесь;
//! раскладка контролируется тестом ниже (repr(C), 48 байт).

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

/// Права доступа в flags (младшие биты).
pub const RES_R: u64 = 1;
pub const RES_W: u64 = 2;

/// Видовые бейджи (зеркало `system_types::boot::badge` / bootinfo.zig).
pub mod badge {
    pub const MMIO_SPAN: u64 = 0;
    pub const FB: u64 = 1;
    pub const LAPIC: u64 = 2;
    pub const MSIX: u64 = 3;
    pub const ECAM: u64 = 4;
    pub const IOAPIC: u64 = 5;
    pub const HPET: u64 = 6;
    pub const ACPI: u64 = 7;
    pub const DTB: u64 = 8;
    /// Число видовых бейджей — граница селекторов BOOT_INFO_QUERY.
    pub const COUNT: usize = 9;
}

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

/// Дескриптор ресурса устройств (repr(C), 6 полей u64 = 48 байт).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResDesc {
    pub kind: u64,
    pub phys: u64,
    pub len: u64,
    pub flags: u64,
    /// Источник: BDF (bus<<20|dev<<15|fn<<12) или 0 для видового.
    pub devid: u64,
    /// Видовой бейдж (badge::; 0 — MMIO_SPAN либо периферия).
    pub badge: u64,
}

impl ResDesc {
    /// Нулевой (пустой) дескриптор — для статических буферов .bss.
    pub const ZERO: ResDesc = ResDesc {
        kind: 0,
        phys: 0,
        len: 0,
        flags: 0,
        devid: 0,
        badge: 0,
    };

    /// Cache-атрибут дескриптора (биты на месте: 0/0x100/0x200).
    pub const fn cache(&self) -> u64 {
        self.flags & RES_CACHE_MASK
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

    /// Геометрия фреймбуфера (`RES_FB`); `None` — запись не фреймбуфер.
    pub const fn fb_geometry(&self) -> Option<FbGeometry> {
        FbGeometry::from_desc(self.kind, self.len, self.flags)
    }

    /// BDF-источник «00:01.0»-строкой (для диагностики init'а).
    pub fn bdf_string(&self) -> Option<(u64, u64, u64)> {
        if self.devid == 0 || self.devid & DEVID_PLATFORM != 0 {
            return None;
        }
        Some((self.devid >> 20, (self.devid >> 15) & 0x1F, (self.devid >> 12) & 0x7))
    }
}

/// Найти собственный boot-кап описанного ресурса.
pub fn lookup_resource(d: &ResDesc) -> Option<crate::cap::CapHandle> {
    lookup_cap(d.kind as usize, d.devid as usize, d.badge as usize, d.phys as usize)
}

/// Найти один из стартовых капов BOOT_CAP_ROOT_GROUP / SELF_AS / ROOT_POOL.
pub fn lookup_seed(kind: usize) -> Option<crate::cap::CapHandle> {
    lookup_cap(kind, 0, 0, 0)
}

fn lookup_cap(kind: usize, devid: usize, badge: usize, phys: usize) -> Option<crate::cap::CapHandle> {
    crate::syscall::syscall4(crate::abi::SYS_BOOT_CAP_LOOKUP, kind, devid, badge, phys)
        .ok()
        .map(crate::cap::CapHandle)
}

// ---------- v3 (п.19): BOOT_INFO_QUERY ----------

/// Размер записи таблицы (repr(C): 6 × u64).
pub const RES_DESC_SIZE: usize = core::mem::size_of::<ResDesc>();

/// Размер выборки (фаза 1 двухфазного запроса, без аллокации).
///
/// `selector < badge::COUNT` — все записи этого видового бейджа;
/// `selector >= badge::COUNT` — единственная запись по индексу
/// (`selector - badge::COUNT`).
pub fn query_size(selector: usize) -> crate::SysResult {
    crate::syscall::syscall3(crate::abi::SYS_BOOT_INFO_QUERY, selector, 0, 0)
}

/// Прочитать дескрипторы в буфер (фаза 2).
///
/// `buf.len()` обязан быть кратен [`RES_DESC_SIZE`]; возвращает число
/// СКОПИРОВАННЫХ байт (кратно размеру записи). Буфер больше выборки —
/// копируется выборка.
pub fn query_into(selector: usize, buf: &mut [u8]) -> crate::SysResult {
    crate::syscall::syscall3(
        crate::abi::SYS_BOOT_INFO_QUERY,
        selector,
        buf.as_mut_ptr() as usize,
        buf.len(),
    )
}

/// Селектор индекса записи (helper: index → selector).
pub const fn index_selector(index: usize) -> usize {
    badge::COUNT + index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn res_desc_repr_c_layout_matches_kernel() {
        // Зеркало system_types::boot::ResDesc и bootinfo.zig: 6 × u64.
        assert_eq!(core::mem::size_of::<ResDesc>(), 48);
        assert_eq!(core::mem::align_of::<ResDesc>(), 8);
        assert_eq!(core::mem::offset_of!(ResDesc, kind), 0);
        assert_eq!(core::mem::offset_of!(ResDesc, phys), 8);
        assert_eq!(core::mem::offset_of!(ResDesc, len), 16);
        assert_eq!(core::mem::offset_of!(ResDesc, flags), 24);
        assert_eq!(core::mem::offset_of!(ResDesc, devid), 32);
        assert_eq!(core::mem::offset_of!(ResDesc, badge), 40);
        assert_eq!(badge::COUNT, 9);
        assert_eq!(RES_DESC_SIZE, 48);
    }

    #[test]
    fn cache_bits_and_bdf_decode() {
        let d = ResDesc {
            kind: RES_MMIO,
            phys: 0xE110_0000,
            len: 0x1000,
            flags: RES_R | RES_W | RES_CACHE_UC,
            devid: (0 << 20) | (1 << 15) | (0 << 12),
            badge: 0,
        };
        assert_eq!(d.cache(), RES_CACHE_UC);
        assert_eq!(d.bdf_string(), Some((0, 1, 0)));
        assert_eq!(index_selector(2), badge::COUNT + 2);
    }
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    #[test]
    fn eisa_ids_mirror_the_kernel() {
        assert_eq!(eisa_id(b"PNP0B00"), Some(0x000B_D041));
        assert_eq!(&eisa_str(plat::ACPI_POWER), b"NMD0001");
        assert_eq!(&eisa_str(plat::PS2_KBD), b"PNP0303");
        let d = ResDesc {
            kind: RES_IOPORT,
            phys: 0x70,
            len: 2,
            flags: RES_R | RES_W | (0x32 << PLAT_AUX_SHIFT),
            devid: platform_devid(plat::RTC_CMOS, 0),
            badge: 0,
        };
        assert_eq!(d.platform(), Some((plat::RTC_CMOS, 0)));
        assert_eq!(d.plat_aux(), 0x32);
        assert_eq!(d.bdf_string(), None);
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
