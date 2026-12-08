//! Мок-реализация контракта `core/contracts/log.zig`: буфер в памяти
//! вместо COM-порта/EFI-консоли. Нужен, чтобы хост-тесты стадий конвейера
//! (в т.ч. target/*) проверяли лог-вывод без железа и QEMU.

const std = @import("std");
const log = @import("../core/contracts/log.zig");

pub const MockLog = struct {
    // std.ArrayList в 0.15+ unmanaged: без поля аллокатора, методы принимают
    // gpa; инициализация — константой .empty.
    buf: std.ArrayList(u8) = .empty,
    alloc: std.mem.Allocator,

    /// Sink под контракт: безопасный @ptrCast/@alignCast — ctx всегда self.
    pub fn sink(self: *MockLog) log.Log {
        return .{ .ctx = self, .writeFn = writeFn };
    }

    fn writeFn(ctx: *anyopaque, msg: []const u8) void {
        const self: *MockLog = @ptrCast(@alignCast(ctx));
        self.buf.appendSlice(self.alloc, msg) catch {};
    }
};

test "мок пишет в буфер через контракт" {
    var m = MockLog{ .alloc = std.testing.allocator };
    defer m.buf.deinit(std.testing.allocator);

    const l = m.sink();
    l.write("boot: ");
    l.print("regions={d} version={d}", .{ 3, 2 });

    try std.testing.expectEqualStrings("boot: regions=3 version=2", m.buf.items);
}
