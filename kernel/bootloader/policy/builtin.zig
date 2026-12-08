//! Встроенная политика: фиксированные пути на ESP (до манифеста).
//! LoadOptions у U-Boot bootflow пустые — фиксированные пути делают нас
//! firmware-агностиком (решение в памяти `bootloader`). Манифест-парсер
//! (modules/policy/config-file.zig) заменит это без изменения контракта.

const policy = @import("../core/contracts/policy.zig");

pub const KERNEL_PATH = "/nomad/kernel.elf";
pub const MODULE_PATHS = [_][]const u8{"/nomad/init.elf"};

/// Пути константны — статическое время жизни (сильнее контракта buf).
pub const Builtin = struct {
    pub fn iface(self: *Builtin) policy.Policy {
        return .{ .ctx = self, .planFn = planFn };
    }

    fn planFn(ctx: *anyopaque, buf: []u8) anyerror!policy.Plan {
        _ = ctx;
        _ = buf;
        return .{ .kernel_path = KERNEL_PATH, .module_paths = &MODULE_PATHS };
    }
};

test "policy: builtin отдаёт фиксированные пути" {
    var b = Builtin{};
    const plan = try b.iface().plan(&.{});
    try std.testing.expectEqualStrings("/nomad/kernel.elf", plan.kernel_path);
    try std.testing.expectEqual(@as(usize, 1), plan.module_paths.len);
    try std.testing.expectEqualStrings("/nomad/init.elf", plan.module_paths[0]);
}

const std = @import("std");
