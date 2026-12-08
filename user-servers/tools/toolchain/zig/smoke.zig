const std = @import("std");
const nomad = @import("nomad");

pub const std_options = nomad.std_options;
pub const std_options_debug_io = nomad.io;
pub const std_options_cwd = nomad.cwd;
pub const panic = std.debug.FullPanic(nomad.panic);

export fn main(_: c_int, _: ?[*]const ?[*:0]const u8, _: ?[*]const ?[*:0]const u8) callconv(.c) c_int {
    smoke() catch |err| {
        std.log.err("ZIG-SMOKE-FAIL {s}", .{@errorName(err)});
        return 1;
    };
    std.log.info("ZIG-SMOKE-OK", .{});
    return 0;
}

fn smoke() !void {
    const io = nomad.io;
    const before = std.Io.Clock.awake.now(io);
    const bytes = try nomad.allocator.alignedAlloc(u8, .fromByteUnits(4096), 640);
    defer nomad.allocator.free(bytes);
    @memset(bytes, 0);
    try io.randomSecure(bytes);
    if (std.mem.allEqual(u8, bytes, 0)) return error.EmptyEntropy;

    // This guest's FS session is rooted at the system's /tmp mount.
    const path = "/zig-smoke.bin";
    const cwd = std.Io.Dir.cwd();
    const file = try cwd.createFile(io, path, .{ .read = true });
    errdefer cwd.deleteFile(io, path) catch {};
    {
        defer file.close(io);
        try file.writePositionalAll(io, bytes, 0);
    }
    {
        const reopened = try cwd.openFile(io, path, .{});
        defer reopened.close(io);
        if (try reopened.length(io) != bytes.len) return error.WrongLength;
        var probe: [16]u8 = undefined;
        if (try reopened.readPositional(io, &.{&probe}, 256) != probe.len or
            !std.mem.eql(u8, &probe, bytes[256..][0..probe.len])) return error.WrongContent;
    }
    try cwd.deleteFile(io, path);
    if (std.Io.Clock.awake.now(io).nanoseconds < before.nanoseconds) return error.ClockWentBackwards;
}
