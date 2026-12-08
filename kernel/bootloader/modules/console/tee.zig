//! Тройник лога: один контракт log.Log, два sink'а (serial + efi_text).
//! Ранний вывод идёт в оба: serial — для run-qemu (QEMU -serial stdio
//! не всегда зеркалит EFI-консоль), efi_text — для реального UEFI.

const std = @import("std");
const log = @import("../../core/contracts/log.zig");

pub const Tee = struct {
    a: log.Log,
    b: log.Log,

    pub fn sink(self: *Tee) log.Log {
        return .{ .ctx = self, .writeFn = writeFn };
    }

    fn writeFn(ctx: *anyopaque, msg: []const u8) void {
        const self: *Tee = @ptrCast(@alignCast(ctx));
        self.a.write(msg);
        self.b.write(msg);
    }
};

test "tee пишет в оба sink'а" {
    const mem = std.testing.allocator;
    var la = @import("../../tests/mock_log.zig").MockLog{ .alloc = mem };
    defer la.buf.deinit(mem);
    var lb = @import("../../tests/mock_log.zig").MockLog{ .alloc = mem };
    defer lb.buf.deinit(mem);

    var t = Tee{ .a = la.sink(), .b = lb.sink() };
    t.sink().print("x={d}", .{7});

    try std.testing.expectEqualStrings("x=7", la.buf.items);
    try std.testing.expectEqualStrings("x=7", lb.buf.items);
}
