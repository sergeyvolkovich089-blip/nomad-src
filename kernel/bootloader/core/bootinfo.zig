//! Контракт boot-передачи: зеркало `impl/system_types/src/boot.rs` (repr(C)).
//!
//! ЕДИНСТВЕННАЯ точка согласования загрузчика с Rust-ядром: любое изменение
//! раскладки на стороне ядра — версия протокола вверх (BOOT_VERSION) и
//! синхронная правка этого файла. Zig `extern struct` == Rust `repr(C)`:
//! порядок полей фиксирован, выравнивание u64/указателей совпадает.
//!
//! Вся память, на которую смотрят указатели (массивы, сегменты, page tables
//! модулей), обязана быть REGION_RESERVED в memory map — иначе пейджер ядра
//! возьмёт эти кадры под аллокатор.

/// Магия заголовка («HNOMAD», версия в младших битах).
pub const BOOT_MAGIC: u64 = 0x484E_4F4D_4144_0001;

/// Версия протокола, которую понимает ядро (impl/system_types).
/// v3: BootResourceTable — массив ResDesc (res_ptr/res_len) с ресурсами
/// платформы и таблиц прошивки.
/// v5: boot pack (pack_phys/pack_len на месте бывших резервов 112/144).
pub const BOOT_VERSION: u64 = 5;

/// Регион memory_map: пригоден для аллокатора кадров ядра.
pub const REGION_USABLE: u64 = 1;
/// Регион memory_map: зарезервирован (ядро/аппаратура/bootloader).
pub const REGION_RESERVED: u64 = 2;
/// Регион memory_map: MMIO-диапазон устройств (x86 EFI обычно пуст).
pub const REGION_MMIO: u64 = 3;

/// Флаги сегмента модуля (битовая маска; отрицательная кодировка PTE:
/// !READ -> W, !EXEC -> NX — на стороне ядра).
pub const SEG_READ: u64 = 1;
pub const SEG_WRITE: u64 = 2;
pub const SEG_EXEC: u64 = 4;

/// Регион памяти: физический спан, выровненный на 4К.
pub const MemoryRegion = extern struct {
    /// Физический базовый адрес.
    base: u64,
    /// Число страниц 4К.
    pages: u64,
    /// REGION_USABLE / REGION_RESERVED / REGION_MMIO.
    kind: u64,
};

/// Сегмент модуля: bootloader уже замапил его в page tables модуля.
pub const SegmentInfo = extern struct {
    phys: u64,
    virt: u64,
    pages: u64,
    /// SEG_READ / SEG_WRITE / SEG_EXEC.
    flags: u64,
};

/// Модуль начального userspace: ELF разобран, AS построен загрузчиком.
pub const ModuleInfo = extern struct {
    /// Виртуальный адрес входа первой задачи.
    entry: u64,
    /// Готовый корень page tables модуля — значение для CR3.
    aspace_cr3: u64,
    /// Виртуальный адрес пользовательского стека (замаплен загрузчиком).
    user_stack: u64,
    segments_ptr: [*]const SegmentInfo,
    segments_len: u64,
    /// Стартовый приоритет задачи в планировщике (пока 0).
    priority: u64,
};

/// Описание CPU: discovery (MADT LAPIC, enabled). Подъём AP делает
/// ЗАГРУЗЧИК (trampoline + SIPI после ExitBootServices, per-AP стеки
/// RESERVED) — ядро получает их уже в __ap_kstart (шлюз SMP_GATE,
/// per-CPU init — п.18).
pub const CpuInfo = extern struct {
    /// Логический номер ядра.
    id: u64,
    /// Аппаратный идентификатор (APIC ID; для маршрутизации IPI).
    apic_id: u64,
};

/// Фреймбуфер для раннего вывода ядра (kernel log до драйверов).
/// Отсутствие — все нули (U-Boot GOP ненадёжен: см. память `bootloader`).
pub const FramebufferInfo = extern struct {
    phys: u64,
    width: u64,
    height: u64,
    /// Байт на строку.
    stride: u64,
    /// Формат пикселя (FB_FMT_*; оба формата — 4 байта на пиксель).
    /// Раньше поле несло bpp; читателей у него не было, раскладка та же.
    format: u64,
};

/// Формат пикселя фреймбуфера (имена DRM fourcc, порядок — от старшего
/// бита слова к младшему; в памяти little-endian байты идут наоборот).
/// XRGB8888: байты B, G, R, X — UEFI PixelBlueGreenRedReserved8BitPerColor.
pub const FB_FMT_XRGB8888: u64 = 1;
/// XBGR8888: байты R, G, B, X — UEFI PixelRedGreenBlueReserved8BitPerColor.
pub const FB_FMT_XBGR8888: u64 = 2;

/// Геометрия RES_FB в flags (биты выше прав и cache-атрибута):
/// 16..31 — ширина в пикселях, 32..47 — шаг строки в пикселях,
/// 48..55 — FB_FMT_*. Высота = len / (шаг * 4). Так userspace (init →
/// srv-display) и ядро (экран паники) читают геометрию из одной записи.
pub const RES_FB_WIDTH_SHIFT: u6 = 16;
pub const RES_FB_PITCH_SHIFT: u6 = 32;
pub const RES_FB_FORMAT_SHIFT: u6 = 48;

/// Слово flags записи RES_FB: права, WC и геометрия. null — геометрия не
/// влезает в поля (ширина/шаг > 65535) или формат не 32-битный.
pub fn fbFlags(fb: FramebufferInfo) ?u64 {
    if (fb.format != FB_FMT_XRGB8888 and fb.format != FB_FMT_XBGR8888) return null;
    if (fb.stride % 4 != 0) return null;
    const pitch = fb.stride / 4;
    if (fb.width == 0 or fb.width > pitch or pitch > 0xFFFF) return null;
    return RES_R | RES_W | RES_CACHE_WC |
        (fb.width << RES_FB_WIDTH_SHIFT) |
        (pitch << RES_FB_PITCH_SHIFT) |
        (fb.format << RES_FB_FORMAT_SHIFT);
}

test "fbFlags: геометрия в flags RES_FB" {
    const f = fbFlags(.{ .phys = 0x8000_0000, .width = 1280, .height = 800, .stride = 1280 * 4 + 64, .format = FB_FMT_XRGB8888 }).?;
    try std.testing.expectEqual(RES_CACHE_WC, resCache(f));
    try std.testing.expectEqual(@as(u64, 1280), (f >> RES_FB_WIDTH_SHIFT) & 0xFFFF);
    try std.testing.expectEqual(@as(u64, 1296), (f >> RES_FB_PITCH_SHIFT) & 0xFFFF);
    try std.testing.expectEqual(FB_FMT_XRGB8888, (f >> RES_FB_FORMAT_SHIFT) & 0xFF);
    try std.testing.expect(fbFlags(.{ .phys = 1, .width = 8, .height = 8, .stride = 32, .format = 0 }) == null);
    try std.testing.expect(fbFlags(.{ .phys = 1, .width = 9, .height = 8, .stride = 32, .format = 1 }) == null);
}

// ---------------------------------------------------------------------------
// BootResourceTable v3: res_desc — единый дескриптор ресурса
// (план 2026-12-01, «один дескриптор, два транспорта»: массив в BootInfo
// при boot, тот же формат в IPC после старта).
// ---------------------------------------------------------------------------

/// Ресурс: спан MMIO (BAR / диапазон обвязки).
pub const RES_MMIO: u64 = 1;
/// Ресурс: линия IO-APIC (GSI; phys = номер линии, len = 0).
pub const RES_IRQ: u64 = 2;
/// Ресурс: окно портов ввода-вывода (phys = база, len = размер).
pub const RES_IOPORT: u64 = 3;
/// Ресурс: фреймбуфер (видовая запись; phys/len — спан).
pub const RES_FB: u64 = 4;

/// Маска cache-атрибута в flags (биты 8..9): WB(0)/WC(1)/UC(2).
/// Константы значений уже СДВИНУТЫ в позицию битов — не OR-аются с правами
/// младших битов и не требуют повторного сдвига при сравнении.
pub const RES_CACHE_SHIFT: u6 = 8;
pub const RES_CACHE_MASK: u64 = 0x300;
/// Кэшируемая память (обычная RAM-память, writeback).
pub const RES_CACHE_WB: u64 = 0;
/// Write-combining (prefetchable MMIO, фреймбуфер).
pub const RES_CACHE_WC: u64 = 1 << 8;
/// Uncacheable (регистровые спаны устройств, обвязка).
pub const RES_CACHE_UC: u64 = 2 << 8;

/// Права доступа в flags (младшие биты; только R|W — EXEC у MMIO
/// не бывает, остальное — атрибуты ядра, не boot-протокола).
pub const RES_R: u64 = 1;
pub const RES_W: u64 = 2;


/// Видовой бейдж из mirror-пространства ядра (`badge::`).
/// Ссылается на те же номера, что `impl/system_types/src/boot.rs::badge`.
pub const BADGE_MMIO_SPAN: u64 = 0;
pub const BADGE_FB: u64 = 1;
pub const BADGE_LAPIC: u64 = 2;
// Badges 3 and 4 are reserved for resources created after the handoff.
pub const BADGE_IOAPIC: u64 = 5;
pub const BADGE_HPET: u64 = 6;
pub const BADGE_ACPI: u64 = 7;
pub const BADGE_DTB: u64 = 8;

/// Число видовых бейджей (порог «selector < N = badge» в BOOT_INFO_QUERY
/// и валидаторе дескрипторов; зеркало в ядре — `badge::COUNT`).
pub const BADGE_KIND_COUNT: u64 = 9;

// --- Платформенные устройства: devid с битом 63 -----------------------------
// Зеркало `system_types::boot` (DEVID_PLATFORM/eisa_id/plat::). Устройство
// идентифицируется PnP-ID в сжатом EISA-формате — тем же словом,
// каким ACPI хранит `_HID`: devid = DEVID_PLATFORM | eisa << 16 | uid.
// Биты 48..64 flags платформенной записи — доп. слово (смысл — по ID).

pub const DEVID_PLATFORM: u64 = 1 << 63;
pub const PLAT_AUX_SHIFT: u6 = 48;

/// Сжатый EISA PnP-ID из `AAAхххх` (3 буквы + 4 hex-цифры, заглавные).
pub fn eisaId(comptime s: *const [7]u8) u32 {
    return comptime blk: {
        var l: [3]u32 = undefined;
        for (0..3) |i| {
            if (s[i] < 'A' or s[i] > 'Z') @compileError("EISA: буква вне A..Z");
            l[i] = s[i] - 0x40;
        }
        var h: [4]u32 = undefined;
        for (0..4) |j| {
            const c = s[3 + j];
            h[j] = switch (c) {
                '0'...'9' => c - '0',
                'A'...'F' => c - 'A' + 10,
                else => @compileError("EISA: цифра вне 0..F"),
            };
        }
        const b0 = (l[0] << 2) | (l[1] >> 3);
        const b1 = ((l[1] & 7) << 5) | l[2];
        const b2 = (h[0] << 4) | h[1];
        const b3 = (h[2] << 4) | h[3];
        break :blk b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
    };
}

pub fn platformDevid(eisa: u32, uid: u16) u64 {
    return DEVID_PLATFORM | (@as(u64, eisa) << 16) | uid;
}

/// CMOS RTC; доп. слово: индекс регистра века (FADT CENTURY, 0 — нет).
pub const PLAT_RTC_CMOS: u32 = eisaId("PNP0B00");
/// Блок питания ACPI fixed hardware (ID nomad); доп. слово: младший
/// байт — роль окна (| PLAT_VALUE_VALID), старший — значение (SLP_TYP S5
/// для PM1x_CNT, байт сброса для RESET).
pub const PLAT_ACPI_POWER: u32 = eisaId("NMD0001");
/// Контроллер i8042, порт клавиатуры (по флагу 8042 из FADT); доп.
/// слово окна портов — роль: данные 0x60 / команды и статус 0x64.
pub const PLAT_PS2_KBD: u32 = eisaId("PNP0303");
pub const PLAT_ROLE_PS2_DATA: u64 = 0;
pub const PLAT_ROLE_PS2_CMD: u64 = 1;
pub const PLAT_ROLE_PM1A_CNT: u64 = 0;
pub const PLAT_ROLE_PM1B_CNT: u64 = 1;
pub const PLAT_ROLE_RESET: u64 = 2;
pub const PLAT_VALUE_VALID: u64 = 0x80;

test "EISA-ID совпадает с кодировкой ACPI (и Rust-зеркалом)" {
    try std.testing.expectEqual(@as(u32, 0x000B_D041), PLAT_RTC_CMOS);
    try std.testing.expectEqual(@as(u32, 0x0303_D041), eisaId("PNP0303"));
    try std.testing.expectEqual(@as(u64, 1 << 63 | 0x000B_D041 << 16 | 3), platformDevid(PLAT_RTC_CMOS, 3));
}

/// Дескриптор ресурса устройств: загрузчик → ядро → init (v3).
///
/// Платформенные устройства используют PnP-ID в devid; видовые записи
/// (LAPIC/HPET/...) имеют devid = 0, badge = номер вида.
/// «Бейдж вида связывает кап с дескриптором без
/// парсинга адресов» (план 3.5).
pub const ResDesc = extern struct {
    /// RES_MMIO / RES_IRQ / RES_IOPORT / RES_FB.
    kind: u64,
    /// Базовый физадрес (для IRQ — GSI).
    phys: u64,
    /// Длина в байтах (для IRQ — 0; для IOPORT — размер окна в байтах).
    len: u64,
    /// RES_R|RES_W | cache-атрибут (RES_CACHE_MASK).
    flags: u64,
    /// Идентификатор платформенного устройства или 0 для видового.
    devid: u64,
    /// Видовой бейдж (BADGE_*; 0 — MMIO_SPAN либо периферия).
    badge: u64,
};

/// Сборка дескриптора одной строкой (литералы полей — константы выше).
pub fn resDesc(kind: u64, phys: u64, len: u64, flags: u64, devid: u64, badge: u64) ResDesc {
    return .{ .kind = kind, .phys = phys, .len = len, .flags = flags, .devid = devid, .badge = badge };
}

/// Cache-атрибут из flags дескриптора (значение в битах 8..9 —
/// 0/RES_CACHE_WB, 0x100/RES_CACHE_WC, 0x200/RES_CACHE_UC).
pub fn resCache(flags: u64) u64 {
    return flags & RES_CACHE_MASK;
}

/// UEFI load options as UTF-16 and the binary device path of the image volume.
pub const BootSource = extern struct {
    args_len: u32 = 0,
    path_len: u32 = 0,
    args: [512]u16 = @splat(0),
    path: [1024]u8 = @splat(0),
};

/// Заголовок boot-таблицы. Массивы лежат отдельно, заголовок несёт
/// указатели и длины (как multiboot — удобно для любого bootloader'а,
/// в т.ч. на C через C-interop).
pub const BootInfo = extern struct {
    magic: u64,
    version: u64,
    regions_ptr: [*]const MemoryRegion,
    regions_len: u64,
    modules_ptr: [*]const ModuleInfo,
    modules_len: u64,
    cpus_ptr: [*]const CpuInfo,
    cpus_len: u64,
    framebuffer: FramebufferInfo,
    /// Физический адрес MMIO LAPIC (EOI/IPI).
    lapic_mmio: u64,
    /// v5: физадрес boot pack (/nomad/boot.pak, проверен по
    /// core/bootpak.zig; 0 — пака нет). Память — REGION_RESERVED.
    pack_phys: u64,
    /// Физический адрес RSDP (0 — ACPI нет).
    acpi_rsdp: u64,
    /// Физический адрес device tree (0 — нет; x86: 0).
    dtb_phys: u64,
    /// Число страниц 4К DTB.
    dtb_pages: u64,
    /// Reserved ABI slot, written as zero.
    /// v5: длина boot pack в байтах (total_len заголовка).
    pack_len: u64,
    /// Физический адрес первого IOAPIC (0 — нет).
    ioapic_phys: u64,
    /// Физический адрес HPET (0 — нет).
    hpet_phys: u64,
    /// v3: указатель на массив ResDesc (BootResourceTable).
    /// Память — REGION_RESERVED (страницы BootInfo), указатель — HHDM VMA.
    res_ptr: [*]const ResDesc,
    /// v3: число записей BootResourceTable (0 — таблицы нет).
    res_len: u64,
    source: BootSource,

    /// Валидация заголовка (magic/version) — зеркало Rust-стороны.
    pub fn validate(self: *const BootInfo) bool {
        return self.magic == BOOT_MAGIC and self.version == BOOT_VERSION;
    }
};

// ---------------------------------------------------------------------------
// Контрольные значения: рассчитаны по Rust-декларациям (repr(C), все поля
// u64/указатели => шаг 8). Любое несовпадение — зеркало разъехалось с ядром.
// ---------------------------------------------------------------------------

test "размеры совпадают с Rust repr(C)" {
    // BootInfo: 8 полей до framebuffer (64) + FramebufferInfo (40) +
    // 8 полей v2 (64) + res_ptr/res_len v3 (16).
    try std.testing.expectEqual(2240, @sizeOf(BootInfo));
    try std.testing.expectEqual(24, @sizeOf(MemoryRegion));
    try std.testing.expectEqual(32, @sizeOf(SegmentInfo));
    // entry/aspace_cr3/user_stack/segments_ptr/segments_len/priority.
    try std.testing.expectEqual(48, @sizeOf(ModuleInfo));
    try std.testing.expectEqual(16, @sizeOf(CpuInfo));
    try std.testing.expectEqual(40, @sizeOf(FramebufferInfo));
    // v3: kind/phys/len/flags/devid/badge — шаг 8.
    try std.testing.expectEqual(48, @sizeOf(ResDesc));
}

test "офсеты ключевых полей BootInfo" {
    try std.testing.expectEqual(0, @offsetOf(BootInfo, "magic"));
    try std.testing.expectEqual(8, @offsetOf(BootInfo, "version"));
    try std.testing.expectEqual(16, @offsetOf(BootInfo, "regions_ptr"));
    try std.testing.expectEqual(24, @offsetOf(BootInfo, "regions_len"));
    try std.testing.expectEqual(32, @offsetOf(BootInfo, "modules_ptr"));
    try std.testing.expectEqual(40, @offsetOf(BootInfo, "modules_len"));
    try std.testing.expectEqual(48, @offsetOf(BootInfo, "cpus_ptr"));
    try std.testing.expectEqual(56, @offsetOf(BootInfo, "cpus_len"));
    try std.testing.expectEqual(64, @offsetOf(BootInfo, "framebuffer"));
    try std.testing.expectEqual(104, @offsetOf(BootInfo, "lapic_mmio"));
    try std.testing.expectEqual(112, @offsetOf(BootInfo, "pack_phys"));
    try std.testing.expectEqual(120, @offsetOf(BootInfo, "acpi_rsdp"));
    try std.testing.expectEqual(128, @offsetOf(BootInfo, "dtb_phys"));
    try std.testing.expectEqual(136, @offsetOf(BootInfo, "dtb_pages"));
    try std.testing.expectEqual(144, @offsetOf(BootInfo, "pack_len"));
    try std.testing.expectEqual(152, @offsetOf(BootInfo, "ioapic_phys"));
    try std.testing.expectEqual(160, @offsetOf(BootInfo, "hpet_phys"));
    try std.testing.expectEqual(168, @offsetOf(BootInfo, "res_ptr"));
    try std.testing.expectEqual(176, @offsetOf(BootInfo, "res_len"));
}

test "валидация magic/version" {
    var bi = std.mem.zeroes(BootInfo);
    try std.testing.expect(!bi.validate());
    bi.magic = BOOT_MAGIC;
    try std.testing.expect(!bi.validate());
    bi.version = BOOT_VERSION;
    try std.testing.expect(bi.validate());
}

test "res_desc: cache-атрибут и права живут в разных битах" {
    const d = resDesc(RES_MMIO, 0xF000_0000, 0x1000, RES_R | RES_W | RES_CACHE_UC, 0, BADGE_LAPIC);
    try std.testing.expectEqual(RES_MMIO, d.kind);
    try std.testing.expectEqual(RES_CACHE_UC, resCache(d.flags));
    // WB = биты 8..9 нулевые.
    try std.testing.expectEqual(RES_CACHE_WB, resCache(RES_R | RES_W));
    // WC отдельно от прав: биты 0..7 не тронуты.
    try std.testing.expectEqual(RES_R | RES_W, d.flags & 0xFF);
    try std.testing.expectEqual(BADGE_LAPIC, d.badge);
}

const std = @import("std");
