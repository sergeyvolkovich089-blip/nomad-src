const std = @import("std");

pub const io = @import("io.zig").io;
pub const cwd = @import("io.zig").cwd;
pub const allocator: std.mem.Allocator = .{
    .ptr = undefined,
    .vtable = &.{
        .alloc = alloc,
        .resize = std.mem.Allocator.noResize,
        .remap = std.mem.Allocator.noRemap,
        .free = release,
    },
};

pub const std_options: std.Options = .{
    .logFn = log,
    .page_size_min = 4096,
    .page_size_max = 4096,
};

extern fn aligned_alloc(alignment: usize, size: usize) ?[*]u8;
extern fn free(memory: [*]u8) void;
extern fn __nomad_zig_log(data: [*]const u8, size: usize) void;
extern fn __nomad_zig_abort() noreturn;

fn alloc(_: *anyopaque, size: usize, alignment: std.mem.Alignment, _: usize) ?[*]u8 {
    const align_bytes = @max(alignment.toByteUnits(), @sizeOf(usize));
    const padded = std.math.add(usize, size, align_bytes - 1) catch return null;
    return aligned_alloc(align_bytes, padded & ~(align_bytes - 1));
}

fn release(_: *anyopaque, memory: []u8, _: std.mem.Alignment, _: usize) void {
    free(memory.ptr);
}

pub fn panic(message: []const u8, _: ?usize) noreturn {
    __nomad_zig_log(message.ptr, message.len);
    __nomad_zig_abort();
}

fn log(comptime level: std.log.Level, comptime scope: @EnumLiteral(), comptime format: []const u8, args: anytype) void {
    var buffer: [512]u8 = @splat(0);
    const prefix = comptime if (scope == .default) level.asText() ++ ": " else level.asText() ++ "(" ++ @tagName(scope) ++ "): ";
    const line = std.fmt.bufPrint(&buffer, prefix ++ format, args) catch &buffer;
    __nomad_zig_log(line.ptr, line.len);
}
