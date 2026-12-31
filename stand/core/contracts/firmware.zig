//! Контракт firmware-слоя: что загрузчик просит у прошивки.
//!
//! Реализации: modules/firmware/uefi.zig (сейчас), firmware/bios.zig
//! (будущее). Мок — tests/mock_firmware.zig. Правило изоляции №1: модули
//! зависят ТОЛЬКО от этого контракта — никаких EFI-типов в домене L1.
//!
//! Толерантность (правило изоляции для U-Boot-as-EFI): отсутствие GOP/RSDP —
//! нормальный путь (null), а не ошибка.

const bootinfo = @import("../bootinfo.zig");

pub const Span = struct {
    base: u64,
    pages: u64,
};

pub const Firmware = struct {
    ctx: *anyopaque,

    /// Нормализованная memory map прошивки -> регионы BootInfo.
    /// Классификация — забота реализации (UEFI: CONVENTIONAL -> USABLE,
    /// всё прочее -> RESERVED). buf — буфер вызывающего (стадия frames
    /// знает лимит регионов); возвращается заполненный префикс buf.
    memoryMapFn: *const fn (ctx: *anyopaque, buf: []bootinfo.MemoryRegion) anyerror![]bootinfo.MemoryRegion,

    /// GOP/видеорежим; отсутствует — null (U-Boot GOP ненадёжен:
    /// fb-absent путь в BootInfo).
    framebufferFn: *const fn (ctx: *anyopaque) ?bootinfo.FramebufferInfo,

    /// Физадрес RSDP (EFI config table); отсутствует — null, тогда
    /// modules/acpi.zig делает fallback-скан EBDA/0xE0000-0xFFFFF.
    rsdpFn: *const fn (ctx: *anyopaque) ?u64,

    /// Физадрес Flattened Device Tree (EFI_DTB_TABLE_GUID); отсутствует — null.
    dtbFn: ?*const fn (ctx: *anyopaque) ?u64 = null,

    /// Страничные спаны памяти прошивки ACPI (Reclaim + NVS) для AML OpRegions
    /// и таблиц (2026-12-11). Отсутствует — пустой срез (фолбэк на table_spans).
    acpiSpansFn: ?*const fn (ctx: *anyopaque, buf: []Span) []Span = null,

    /// Чтение файла с загрузочного тома (ESP) целиком в buf; возвращает
    /// заполненный префикс buf. Ошибка, если файла нет/не влез.
    readFileSyncFn: *const fn (ctx: *anyopaque, path: []const u8, buf: []u8) anyerror![]u8,

    /// Файл целиком в буфер ровно по его размеру, выделенный прошивкой
    /// (UEFI: страницы LoaderData — memory map, снятый ПОСЛЕ, не отдаёт
    /// их как Usable). Без потолка размера (правка 2026-12-08: был
    /// статический 16-МиБ буфер, поднимавшийся руками).
    loadFileFn: *const fn (ctx: *anyopaque, path: []const u8) anyerror![]u8,

    pub fn memoryMap(self: Firmware, buf: []bootinfo.MemoryRegion) anyerror![]bootinfo.MemoryRegion {
        return self.memoryMapFn(self.ctx, buf);
    }

    pub fn framebuffer(self: Firmware) ?bootinfo.FramebufferInfo {
        return self.framebufferFn(self.ctx);
    }

    pub fn rsdpPhys(self: Firmware) ?u64 {
        return self.rsdpFn(self.ctx);
    }

    pub fn dtbPhys(self: Firmware) ?u64 {
        return if (self.dtbFn) |f| f(self.ctx) else null;
    }

    pub fn acpiSpans(self: Firmware, buf: []Span) []Span {
        return if (self.acpiSpansFn) |f| f(self.ctx, buf) else buf[0..0];
    }

    pub fn loadFile(self: Firmware, path: []const u8) anyerror![]u8 {
        return self.loadFileFn(self.ctx, path);
    }

    pub fn readFileSync(self: Firmware, path: []const u8, buf: []u8) anyerror![]u8 {
        return self.readFileSyncFn(self.ctx, path, buf);
    }
};
