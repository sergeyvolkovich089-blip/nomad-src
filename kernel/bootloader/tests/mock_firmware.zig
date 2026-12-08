//! Мок-реализация контракта `core/contracts/firmware.zig`: фикстуры
//! памяти + файловая карта вместо EFI Boot Services. Даёт хост-тесты
//! стадий frames/target без QEMU (правило изоляции №3).

const std = @import("std");
const bootinfo = @import("../core/bootinfo.zig");
const firmware = @import("../core/contracts/firmware.zig");

pub const MockFirmware = struct {
    regions: []const bootinfo.MemoryRegion,
    fb: ?bootinfo.FramebufferInfo = null,
    rsdp: ?u64 = null,
    /// Файловая карта ESP: путь -> содержимое (срезы фикстур).
    files: []const struct { path: []const u8, contents: []const u8 },

    pub fn iface(self: *MockFirmware) firmware.Firmware {
        return .{
            .ctx = self,
            .memoryMapFn = memoryMapFn,
            .framebufferFn = framebufferFn,
            .rsdpFn = rsdpFn,
            .readFileSyncFn = readFileSyncFn,
            .loadFileFn = loadFileFn,
        };
    }

    fn memoryMapFn(ctx: *anyopaque, buf: []bootinfo.MemoryRegion) anyerror![]bootinfo.MemoryRegion {
        const self: *MockFirmware = @ptrCast(@alignCast(ctx));
        if (buf.len < self.regions.len) return error.NoSpaceLeft;
        @memcpy(buf[0..self.regions.len], self.regions);
        return buf[0..self.regions.len];
    }

    fn framebufferFn(ctx: *anyopaque) ?bootinfo.FramebufferInfo {
        const self: *MockFirmware = @ptrCast(@alignCast(ctx));
        return self.fb;
    }

    fn rsdpFn(ctx: *anyopaque) ?u64 {
        const self: *MockFirmware = @ptrCast(@alignCast(ctx));
        return self.rsdp;
    }

    fn loadFileFn(ctx: *anyopaque, path: []const u8) anyerror![]u8 {
        const self: *MockFirmware = @ptrCast(@alignCast(ctx));
        for (self.files) |f| {
            if (std.mem.eql(u8, f.path, path)) {
                return std.heap.page_allocator.dupe(u8, f.contents);
            }
        }
        return error.FileNotFound;
    }

    fn readFileSyncFn(ctx: *anyopaque, path: []const u8, buf: []u8) anyerror![]u8 {
        const self: *MockFirmware = @ptrCast(@alignCast(ctx));
        for (self.files) |f| {
            if (std.mem.eql(u8, f.path, path)) {
                if (buf.len < f.contents.len) return error.NoSpaceLeft;
                @memcpy(buf[0..f.contents.len], f.contents);
                return buf[0..f.contents.len];
            }
        }
        return error.FileNotFound;
    }
};

test "мок отдаёт фикстуры через контракт" {
    var m = MockFirmware{
        .regions = &.{
            .{ .base = 0x100000, .pages = 16, .kind = bootinfo.REGION_USABLE },
            .{ .base = 0x0, .pages = 16, .kind = bootinfo.REGION_RESERVED },
        },
        .files = &.{.{ .path = "nomad/kernel.elf", .contents = "ELF!" }},
    };

    const fw = m.iface();

    var buf: [4]bootinfo.MemoryRegion = undefined;
    const regions = try fw.memoryMap(&buf);
    try std.testing.expectEqual(@as(usize, 2), regions.len);
    try std.testing.expectEqual(bootinfo.REGION_USABLE, regions[0].kind);

    try std.testing.expectEqual(@as(?u64, null), fw.rsdpPhys());

    var fbuf: [16]u8 = undefined;
    const data = try fw.readFileSync("nomad/kernel.elf", &fbuf);
    try std.testing.expectEqualStrings("ELF!", data);
    try std.testing.expectError(error.FileNotFound, fw.readFileSync("нет", &fbuf));
}
