const std = @import("std");
const Io = std.Io;
const File = Io.File;
const Dir = Io.Dir;

extern fn __nomad_fs_getcwd(buf: [*]u8, len: usize) c_int;
extern fn __nomad_fs_chdir(path: [*:0]const u8) c_int;
extern fn __nomad_zig_open(path: [*:0]const u8, create: bool, exclusive: bool, truncate: bool, handle: *u64) c_int;
extern fn __nomad_zig_read(handle: u64, offset: u64, bytes: [*]u8, len: usize, count: *usize) c_int;
extern fn __nomad_zig_write(handle: u64, offset: u64, bytes: [*]const u8, len: usize, count: *usize) c_int;
extern fn __nomad_zig_size(handle: u64, size: *u64) c_int;
extern fn __nomad_zig_close(handle: u64) void;
extern fn __nomad_zig_remove(path: [*:0]const u8) c_int;
extern fn __nomad_zig_ticks() i64;
extern fn __nomad_zig_frequency() i64;
extern fn __nomad_zig_realtime() i64;
extern fn __nomad_zig_random(bytes: [*]u8, len: usize) bool;
extern fn __nomad_native_stdio_read(slot: c_int, bytes: [*]u8, len: usize, err: *c_int) isize;
extern fn __nomad_native_stdio_write(slot: c_int, bytes: [*]const u8, len: usize, err: *c_int) isize;
extern fn __nomad_native_stdio_close(slot: c_int) void;
extern fn __nomad_zig_abort() noreturn;

const OpenFile = struct {
    handle: u64,
    read: bool,
    write: bool,
};

// The current freestanding runtime executes I/O on one thread. The handles
// below are local indexes; the actual FS session handles are 64-bit words.
var files: [64]?OpenFile = @splat(null);
const first_file = 3;

pub const io: Io = .{ .userdata = null, .vtable = &vtable };
const vtable: Io.VTable = blk: {
    var v = Io.failing.vtable.*;
    v.dirOpenFile = openFile;
    v.dirCreateFile = createFile;
    v.dirDeleteFile = deleteFile;
    v.processCurrentPath = currentPath;
    v.processSetCurrentPath = setCurrentPath;
    v.processSetCurrentDir = setCurrentDir;
    v.fileClose = closeFiles;
    v.fileLength = length;
    v.fileReadPositional = readAt;
    v.fileWritePositional = writeAt;
    v.operate = operate;
    v.now = now;
    v.clockResolution = resolution;
    v.random = random;
    v.randomSecure = randomSecure;
    break :blk v;
};

pub fn cwd() Dir {
    return .{ .handle = -1 };
}

fn pathFor(dir: Dir, path: []const u8, buffer: *[4096]u8) error{ BadPathName, NameTooLong, Unexpected }![:0]const u8 {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.BadPathName;
    if (dir.handle != cwd().handle and path[0] != '/') return error.Unexpected;
    if (path.len >= buffer.len) return error.NameTooLong;
    @memcpy(buffer[0..path.len], path);
    buffer[path.len] = 0;
    return buffer[0..path.len :0];
}

fn currentPath(_: ?*anyopaque, buffer: []u8) std.process.CurrentPathError!usize {
    var scratch: [4096]u8 = undefined;
    if (__nomad_fs_getcwd(&scratch, scratch.len) != 0) return error.Unexpected;
    const len = std.mem.indexOfScalar(u8, &scratch, 0) orelse return error.PathExceedsLimit;
    if (buffer.len < len) return error.NameTooLong;
    @memcpy(buffer[0..len], scratch[0..len]);
    return len;
}

fn setCurrentPath(_: ?*anyopaque, path: []const u8) std.process.SetCurrentPathError!void {
    var buffer: [4096]u8 = undefined;
    const name = try pathFor(cwd(), path, &buffer);
    return switch (__nomad_fs_chdir(name)) {
        0 => {},
        2 => error.FileNotFound,
        13 => error.AccessDenied,
        20 => error.NotDir,
        22 => error.BadPathName,
        36 => error.NameTooLong,
        40 => error.SymLinkLoop,
        else => error.Unexpected,
    };
}

fn setCurrentDir(_: ?*anyopaque, dir: Dir) std.process.SetCurrentDirError!void {
    if (dir.handle != cwd().handle) return error.OperationUnsupported;
}

fn openFile(_: ?*anyopaque, dir: Dir, path: []const u8, options: Dir.OpenFileOptions) File.OpenError!File {
    if (options.lock != .none) return error.FileLocksUnsupported;
    if (options.path_only or options.resolve_beneath or !options.follow_symlinks) return error.Unexpected;
    return open(dir, path, options.isRead(), options.isWrite(), false, false, false);
}

fn createFile(_: ?*anyopaque, dir: Dir, path: []const u8, options: Dir.CreateFileOptions) File.OpenError!File {
    if (options.lock != .none) return error.FileLocksUnsupported;
    if (options.resolve_beneath or options.permissions != .default_file) return error.Unexpected;
    return open(dir, path, options.read, true, true, options.exclusive, options.truncate);
}

fn open(dir: Dir, path: []const u8, read: bool, write: bool, create: bool, exclusive: bool, truncate: bool) File.OpenError!File {
    var buffer: [4096]u8 = undefined;
    const name = try pathFor(dir, path, &buffer);
    for (&files, 0..) |*slot, index| {
        if (slot.* != null) continue;
        var handle: u64 = undefined;
        switch (__nomad_zig_open(name, create, exclusive, truncate, &handle)) {
            0 => {},
            2 => return error.FileNotFound,
            12 => return error.SystemResources,
            13 => return error.AccessDenied,
            17 => return error.PathAlreadyExists,
            20 => return error.NotDir,
            21 => return error.IsDir,
            28 => return error.NoSpaceLeft,
            30 => return error.ReadOnlyFileSystem,
            36 => return error.NameTooLong,
            40 => return error.SymLinkLoop,
            else => return error.Unexpected,
        }
        slot.* = .{ .handle = handle, .read = read, .write = write };
        return .{ .handle = @intCast(index + first_file), .flags = .{ .nonblocking = false } };
    }
    return error.ProcessFdQuotaExceeded;
}

fn deleteFile(_: ?*anyopaque, dir: Dir, path: []const u8) Dir.DeleteFileError!void {
    var buffer: [4096]u8 = undefined;
    const name = try pathFor(dir, path, &buffer);
    return switch (__nomad_zig_remove(name)) {
        0 => {},
        2 => error.FileNotFound,
        13 => error.AccessDenied,
        20 => error.NotDir,
        21 => error.IsDir,
        30 => error.ReadOnlyFileSystem,
        36 => error.NameTooLong,
        40 => error.SymLinkLoop,
        else => error.Unexpected,
    };
}

fn fileSlot(file: File) ?*?OpenFile {
    if (file.handle < first_file or file.handle >= first_file + files.len) return null;
    return &files[@intCast(file.handle - first_file)];
}

fn get(file: File) ?OpenFile {
    return if (fileSlot(file)) |slot| slot.* else null;
}

fn closeFiles(_: ?*anyopaque, open_files: []const File) void {
    for (open_files) |file| {
        if (file.handle >= 0 and file.handle < first_file) {
            __nomad_native_stdio_close(@intCast(file.handle));
            continue;
        }
        const slot = fileSlot(file) orelse continue;
        if (slot.*) |entry| __nomad_zig_close(entry.handle);
        slot.* = null;
    }
}

fn length(_: ?*anyopaque, file: File) File.LengthError!u64 {
    const entry = get(file) orelse return error.Unexpected;
    var size: u64 = undefined;
    if (__nomad_zig_size(entry.handle, &size) != 0) return error.Unexpected;
    return size;
}

fn readAt(_: ?*anyopaque, file: File, data: []const []u8, offset: u64) File.ReadPositionalError!usize {
    const entry = get(file) orelse return error.Unseekable;
    if (!entry.read) return error.NotOpenForReading;
    for (data) |buffer| {
        if (buffer.len == 0) continue;
        var count: usize = 0;
        if (__nomad_zig_read(entry.handle, offset, buffer.ptr, buffer.len, &count) != 0 and count == 0)
            return error.InputOutput;
        return count;
    }
    return 0;
}

fn writeAt(_: ?*anyopaque, file: File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) File.WritePositionalError!usize {
    const entry = get(file) orelse return error.Unseekable;
    if (!entry.write) return error.NotOpenForWriting;
    const bytes = firstWritePart(header, data, splat);
    if (bytes.len == 0) return 0;
    var count: usize = 0;
    const status = __nomad_zig_write(entry.handle, offset, bytes.ptr, bytes.len, &count);
    if (count != 0) return count;
    return switch (status) {
        13 => error.AccessDenied,
        27 => error.FileTooBig,
        28 => error.NoSpaceLeft,
        else => error.InputOutput,
    };
}

fn firstWritePart(header: []const u8, data: []const []const u8, splat: usize) []const u8 {
    if (header.len != 0) return header;
    if (data.len == 0) return &.{};
    for (data[0 .. data.len - 1]) |bytes| {
        if (bytes.len != 0) return bytes;
    }
    return if (splat == 0) &.{} else data[data.len - 1];
}

fn operate(userdata: ?*anyopaque, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
    switch (operation) {
        .file_read_streaming => |request| {
            if (request.file.handle == 0) {
                for (request.data) |bytes| {
                    if (bytes.len == 0) continue;
                    var err: c_int = 0;
                    const n = __nomad_native_stdio_read(0, bytes.ptr, bytes.len, &err);
                    if (n == 0) return .{ .file_read_streaming = error.EndOfStream };
                    if (n < 0) return .{ .file_read_streaming = if (err == 12) error.SystemResources else error.InputOutput };
                    return .{ .file_read_streaming = @intCast(n) };
                }
                return .{ .file_read_streaming = 0 };
            }
        },
        .file_write_streaming => |request| {
            if (request.file.handle == 1 or request.file.handle == 2) {
                const bytes = firstWritePart(request.header, request.data, request.splat);
                if (bytes.len == 0) return .{ .file_write_streaming = 0 };
                var err: c_int = 0;
                const n = __nomad_native_stdio_write(@intCast(request.file.handle), bytes.ptr, bytes.len, &err);
                if (n < 0) return .{ .file_write_streaming = switch (err) {
                    32 => error.BrokenPipe,
                    12 => error.SystemResources,
                    else => error.InputOutput,
                } };
                return .{ .file_write_streaming = @intCast(n) };
            }
        },
        else => {},
    }
    return Io.failingOperate(userdata, operation);
}

fn now(_: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
    switch (clock) {
        .real => {
            const nanos = __nomad_zig_realtime();
            return .fromNanoseconds(@max(0, nanos));
        },
        .awake, .boot => {
            const ticks = __nomad_zig_ticks();
            const frequency = __nomad_zig_frequency();
            if (ticks < 0 or frequency <= 0) return .zero;
            return .fromNanoseconds(@intCast(@divTrunc(@as(i128, ticks) * std.time.ns_per_s, frequency)));
        },
        .cpu_process, .cpu_thread => return .zero,
    }
}

fn resolution(_: ?*anyopaque, clock: Io.Clock) Io.Clock.ResolutionError!Io.Duration {
    return switch (clock) {
        .real => if (__nomad_zig_realtime() < 0) error.ClockUnavailable else .{ .nanoseconds = 1 },
        .awake, .boot => blk: {
            const frequency = __nomad_zig_frequency();
            if (frequency <= 0) return error.ClockUnavailable;
            break :blk .{ .nanoseconds = @max(1, @divTrunc(std.time.ns_per_s, frequency)) };
        },
        .cpu_process, .cpu_thread => error.ClockUnavailable,
    };
}

fn randomSecure(_: ?*anyopaque, bytes: []u8) Io.RandomSecureError!void {
    if (!__nomad_zig_random(bytes.ptr, bytes.len)) return error.EntropyUnavailable;
}

fn random(userdata: ?*anyopaque, bytes: []u8) void {
    randomSecure(userdata, bytes) catch __nomad_zig_abort();
}
