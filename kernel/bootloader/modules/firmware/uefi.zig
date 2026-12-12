//! Реализация контракта firmware.zig поверх EFI Boot Services.
//!
//! Толерантность (правило изоляции): протоколы ищутся feature-detect'ом —
//! отсутствие GOP/SFS — null/ошибка чтения, не паника (U-Boot efi_loader —
//! тот же путь, см. память `bootloader`).
//!
//! Классификация memory map: CONVENTIONAL -> REGION_USABLE, всё прочее
//! (loader/boot-services/runtime/MMIO/persistent) -> REGION_RESERVED —
//! безопасно by construction: память прошивки и нашего загрузчика никогда
//! не попадёт в пул ядра.

const std = @import("std");
const uefi = std.os.uefi;
const bootinfo = @import("../../core/bootinfo.zig");
const firmware = @import("../../core/contracts/firmware.zig");

/// Лимиты статических буферов EFI-фазы (heap ещё не жив; всё — fixed).
pub const MMAP_BUF_SIZE = 64 * 1024; // ~1638 дескрипторов по 40Б
pub const REGIONS_MAX = 256;
pub const PATH_MAX = 256; // u16-символов

/// GUID ACPI 2.0 RSDP в EFI configuration table
/// (8868E871-E4F1-11D3-BC22-0080C73C8881).
const ACPI_20_GUID = uefi.Guid{
    .time_low = 0x8868e871,
    .time_mid = 0xe4f1,
    .time_high_and_version = 0x11d3,
    .clock_seq_high_and_reserved = 0xbc,
    .clock_seq_low = 0x22,
    .node = [6]u8{ 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81 },
};

/// GUID ACPI 1.0 RSDP (EB9D2D30-2D88-11D3-9A16-0090273FC14D).
const ACPI_10_GUID = uefi.Guid{
    .time_low = 0xeb9d2d30,
    .time_mid = 0x2d88,
    .time_high_and_version = 0x11d3,
    .clock_seq_high_and_reserved = 0x9a,
    .clock_seq_low = 0x16,
    .node = [6]u8{ 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d },
};

/// GUID Flattened Device Tree (B1B621D5-F19C-41A5-830B-D9152C69AAE0).
const EFI_DTB_TABLE_GUID = uefi.Guid{
    .time_low = 0xb1b621d5,
    .time_mid = 0xf19c,
    .time_high_and_version = 0x41a5,
    .clock_seq_high_and_reserved = 0x83,
    .clock_seq_low = 0x0b,
    .node = [6]u8{ 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0 },
};

pub const ACPI_SPANS_MAX = 64;

pub const Uefi = struct {
    bs: *uefi.tables.BootServices,
    /// Диагностический лог (смоук; можно оставить null).
    dbg: ?@import("../../core/contracts/log.zig").Log = null,

    /// Буфер под сырую memory map (выравнивание под MemoryDescriptor).
    mmap_buf: [MMAP_BUF_SIZE]u8 align(@alignOf(uefi.tables.MemoryDescriptor)) = undefined,
    /// Выход: нормализованные регионы BootInfo.
    regions_out: [REGIONS_MAX]bootinfo.MemoryRegion = undefined,
    /// Спаны памяти прошивки ACPI (Reclaim + NVS), собранные из memory map.
    acpi_spans: [ACPI_SPANS_MAX]firmware.Span = undefined,
    acpi_spans_n: usize = 0,

    /// Кэш корневого каталога ESP (лениво; жив до ExitBootServices).
    volume: ?*uefi.protocol.File = null,

    pub fn iface(self: *Uefi) firmware.Firmware {
        return .{
            .ctx = self,
            .memoryMapFn = memoryMapFn,
            .framebufferFn = framebufferFn,
            .rsdpFn = rsdpFn,
            .dtbFn = dtbFn,
            .acpiSpansFn = acpiSpansFn,
            .readFileSyncFn = readFileSyncFn,
            .loadFileFn = loadFileFn,
        };
    }

    // ---- memory map ----------------------------------------------------

    fn memoryMapFn(ctx: *anyopaque, buf: []bootinfo.MemoryRegion) anyerror![]bootinfo.MemoryRegion {
        const self: *Uefi = @ptrCast(@alignCast(ctx));

        const map = try self.bs.getMemoryMap(&self.mmap_buf);
        self.acpi_spans_n = 0;
        // Прошивка может отдать descriptor_size > sizeof(MemoryDescriptor)
        // (UEFI 2.x расширения) — итерация строго по descriptor_size,
        // иначе стрид по структуре читает мусор (аудит-урок смоука:
        // паника integer overflow на pages*4096).
        var di: usize = 0;
        var n: usize = 0;
        while (di < map.info.len) : (di += 1) {
            const d: *const uefi.tables.MemoryDescriptor =
                @ptrFromInt(@intFromPtr(map.ptr) + di * map.info.descriptor_size);
            if (n >= buf.len) return error.NoSpaceLeft;
            const base = d.physical_start;
            const pages = d.number_of_pages;
            if ((d.type == .acpi_reclaim_memory or d.type == .acpi_memory_nvs) and pages > 0) {
                if (self.acpi_spans_n > 0 and
                    self.acpi_spans[self.acpi_spans_n - 1].base +%
                    self.acpi_spans[self.acpi_spans_n - 1].pages *% 4096 == base)
                {
                    self.acpi_spans[self.acpi_spans_n - 1].pages += pages;
                } else if (self.acpi_spans_n < ACPI_SPANS_MAX) {
                    self.acpi_spans[self.acpi_spans_n] = .{ .base = base, .pages = pages };
                    self.acpi_spans_n += 1;
                }
            }
            // Слияние с предыдущим регионом того же типа (UEFI любит
            // резать Conventional на куски) — экономим REGIONS_MAX.
            const kind: u64 = switch (d.type) {
                .conventional_memory => bootinfo.REGION_USABLE,
                .memory_mapped_io, .memory_mapped_io_port_space => bootinfo.REGION_MMIO,
                else => bootinfo.REGION_RESERVED,
            };
            if (n > 0 and buf[n - 1].kind == kind and
                buf[n - 1].base +% buf[n - 1].pages *% 4096 == base)
            {
                buf[n - 1].pages += pages;
            } else {
                buf[n] = .{ .base = base, .pages = pages, .kind = kind };
                n += 1;
            }
        }
        return buf[0..n];
    }

    // ---- framebuffer ---------------------------------------------------

    fn framebufferFn(ctx: *anyopaque) ?bootinfo.FramebufferInfo {
        const self: *Uefi = @ptrCast(@alignCast(ctx));

        // GOP может отсутствовать (U-Boot x86 без видеодрайвера) — null.
        const gop = self.bs.locateProtocol(uefi.protocol.GraphicsOutput, null) catch return null;
        const g = gop orelse return null;

        const mode = g.mode;
        const info = mode.info;
        // Только линейные 32-битные форматы; bit_mask/blt_only ->
        // fb-absent путь.
        const format: u64 = switch (info.pixel_format) {
            .blue_green_red_reserved_8_bit_per_color => bootinfo.FB_FMT_XRGB8888,
            .red_green_blue_reserved_8_bit_per_color => bootinfo.FB_FMT_XBGR8888,
            else => return null,
        };
        return .{
            .phys = mode.frame_buffer_base,
            .width = info.horizontal_resolution,
            .height = info.vertical_resolution,
            .stride = @as(u64, info.pixels_per_scan_line) * 4,
            .format = format,
        };
    }

    // ---- RSDP / DTB / ACPI spans ---------------------------------------

    fn findConfigTable(guid: uefi.Guid) ?u64 {
        const st = uefi.system_table;
        const want = std.mem.toBytes(guid);
        for (st.configuration_table[0..st.number_of_table_entries]) |entry| {
            if (std.mem.eql(u8, &std.mem.toBytes(entry.vendor_guid), &want)) {
                return @intFromPtr(entry.vendor_table);
            }
        }
        return null;
    }

    fn rsdpFn(ctx: *anyopaque) ?u64 {
        _ = ctx;
        if (findConfigTable(ACPI_20_GUID)) |p| return p;
        if (findConfigTable(ACPI_10_GUID)) |p| return p;
        // Нет в config table — acpi.zig сделает fallback-скан EBDA/0xE0000.
        return null;
    }

    fn dtbFn(ctx: *anyopaque) ?u64 {
        _ = ctx;
        return findConfigTable(EFI_DTB_TABLE_GUID);
    }

    fn acpiSpansFn(ctx: *anyopaque, buf: []firmware.Span) []firmware.Span {
        const self: *Uefi = @ptrCast(@alignCast(ctx));
        const count = @min(self.acpi_spans_n, buf.len);
        @memcpy(buf[0..count], self.acpi_spans[0..count]);
        return buf[0..count];
    }

    // ---- том ESP -------------------------------------------------------

    /// UTF-8/ASCII путь -> UTF-16 NUL-терминированный в фиксированном буфере.
    /// '/' -> '\\': EDK2-FAT принимает только спецификационные сепараторы
    /// (см. смоук 2026-11-29: "/nomad/x" -> InvalidParameter).
    fn toWide(path: []const u8, buf: *[PATH_MAX]u16) ![:0]u16 {
        if (path.len >= PATH_MAX) return error.NameTooLong;
        for (path, 0..) |c, i| buf[i] = if (c == '/') '\\' else c;
        buf[path.len] = 0;
        return buf[0..path.len :0];
    }

    fn volumeOf(self: *Uefi) anyerror!*uefi.protocol.File {
        if (self.volume) |v| return v;
        const d = self.dbg;

        // BOOTX64.EFI -> LoadedImage -> device_handle -> SimpleFileSystem.
        const li = try self.bs.openProtocol(
            uefi.protocol.LoadedImage,
            uefi.handle,
            .{ .get_protocol = .{ .agent = uefi.handle, .controller = null } },
        );
        const li_ok = li orelse return error.NoDevice; // 0.17: openProtocol -> ?*T
        const dev = li_ok.device_handle orelse return error.NoDevice;
        if (d) |l| l.print("fs: loaded_image ok, dev={x}\n", .{@intFromPtr(dev)});

        const sfs_opt = try self.bs.openProtocol(
            uefi.protocol.SimpleFileSystem,
            dev,
            .{ .get_protocol = .{ .agent = uefi.handle, .controller = null } },
        );
        if (d) |l| l.print("fs: sfs={any}\n", .{sfs_opt != null});
        if (sfs_opt == null) return error.NoSimpleFileSystem;
        const vol = try sfs_opt.?.openVolume();
        if (d) |l| l.write("fs: volume ok\n");
        self.volume = vol;
        return vol;
    }

    fn loadFileFn(ctx: *anyopaque, path: []const u8) anyerror![]u8 {
        const self: *Uefi = @ptrCast(@alignCast(ctx));
        const vol = try self.volumeOf();
        var wide: [PATH_MAX]u16 = undefined;
        const wpath = try toWide(path, &wide);
        if (self.dbg) |l| l.print("fs: load {s}\n", .{path});
        const file = try vol.open(wpath, .read, .{});
        defer file.close() catch {};
        // Размер: позиция «конец файла» (UEFI: 0xFFFF…FFFF) → getPosition.
        try file.setPosition(0xFFFF_FFFF_FFFF_FFFF);
        const size: usize = @intCast(try file.getPosition());
        try file.setPosition(0);
        const pages = @max(1, (size + 4095) / 4096);
        const mem = try self.bs.allocatePages(.any, .loader_data, pages);
        errdefer self.bs.freePages(mem) catch {};
        const buf: [*]u8 = @ptrCast(mem.ptr);
        var total: usize = 0;
        while (total < size) {
            const got = try file.read(buf[total..size]);
            if (got == 0) return error.UnexpectedEof;
            total += got;
        }
        return buf[0..size];
    }

    fn readFileSyncFn(ctx: *anyopaque, path: []const u8, buf: []u8) anyerror![]u8 {
        const self: *Uefi = @ptrCast(@alignCast(ctx));

        const vol = try self.volumeOf();
        var wide: [PATH_MAX]u16 = undefined;
        const wpath = try toWide(path, &wide);

        // Реальная ошибка EFI пробрасывается наверх (диагностика смоука).
        if (self.dbg) |l| l.print("fs: open {s}\n", .{path});

        const file = try vol.open(wpath, .read, .{});
        if (self.dbg) |l| l.print("fs: open ok\n", .{});
        defer file.close() catch {};

        var total: usize = 0;
        while (total < buf.len) {
            const got = try file.read(buf[total..]);
            if (got == 0) break; // EOF
            total += got;
        }
        if (total == buf.len) {
            // Буфер мог кончиться ровно на EOF или раньше — проверим ещё раз.
            var probe: [1]u8 = undefined;
            const more = file.read(&probe) catch 0;
            if (more != 0) return error.NoSpaceLeft;
        }
        return buf[0..total];
    }
};
