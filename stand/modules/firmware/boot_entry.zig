//! Запись установленной системы в списке загрузки прошивки (Boot####,
//! BootOrder). Из работающей системы прошивка недоступна, поэтому
//! установщик (user-servers/native/libinstall) оставляет на новом
//! загрузочном разделе просьбу, а исполняет её загрузчик:
//!
//! ```text
//! nomad-boot-entry 1 first|last
//! gone <GUID стёртого загрузочного раздела>     (0..GONE_MAX строк)
//! ```
//!
//! Просьбу на своём томе исполняет любой загрузчик: система уже запущена
//! с него. На чужих томах её ищет только загрузчик установочного образа
//! (план его boot.pak открывает дверь install) — иначе любая вставленная
//! флешка меняла бы порядок загрузки машины.

const std = @import("std");
const uefi = std.os.uefi;
const log = @import("../../core/contracts/log.zig");
const bootpak = @import("../../core/bootpak.zig");

pub const REQUEST = "\\nomad\\boot-entry.req";
const LOADER = "\\EFI\\BOOT\\BOOTX64.EFI";
const LABEL = "Nomad";
const HEAD = "nomad-boot-entry 1 ";
pub const GONE_MAX = 16;
const ORDER_MAX = 256;
const OPTION_MAX = 1024;

const ACTIVE: u32 = 1; // LOAD_OPTION_ACTIVE
const HD_NODE_LEN = 42; // узел «жёсткий диск»: UEFI 2.10, 10.3.5.1
const LOADER_NODE_LEN = 4 + 2 * (LOADER.len + 1);

const Guid = [16]u8; // как лежит на диске

pub const Request = struct {
    first: bool,
    gone: [GONE_MAX]Guid = undefined,
    gone_len: usize = 0,

    pub fn parse(text: []const u8) ?Request {
        var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, text, "\n"), '\n');
        const head = lines.next().?;
        if (!std.mem.startsWith(u8, head, HEAD)) return null;
        var self: Request = .{ .first = std.mem.eql(u8, head[HEAD.len..], "first") };
        if (!self.first and !std.mem.eql(u8, head[HEAD.len..], "last")) return null;
        while (lines.next()) |line| {
            if (!std.mem.startsWith(u8, line, "gone ") or self.gone_len == GONE_MAX) return null;
            self.gone[self.gone_len] = parseGuid(line["gone ".len..]) orelse return null;
            self.gone_len += 1;
        }
        return self;
    }

    fn isGone(self: *const Request, guid: Guid) bool {
        for (self.gone[0..self.gone_len]) |gone| if (std.mem.eql(u8, &gone, &guid)) return true;
        return false;
    }
};

fn parseGuid(text: []const u8) ?Guid {
    if (text.len != 36) return null;
    const layout = [16]u8{ 3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15 };
    var guid: Guid = undefined;
    var at: usize = 0;
    for (layout) |byte| {
        if (at == 8 or at == 13 or at == 18 or at == 23) {
            if (text[at] != '-') return null;
            at += 1;
        }
        guid[byte] = std.fmt.parseInt(u8, text[at..][0..2], 16) catch return null;
        if (!std.ascii.isHex(text[at])) return null; // parseInt пустил бы знак
        at += 2;
    }
    return guid;
}

/// Узел «жёсткий диск» с GUID раздела GPT в пути устройства, если есть.
/// Путь читается не дальше `path`.
fn hardDrive(path: []const u8) ?*const [HD_NODE_LEN]u8 {
    var at: usize = 0;
    while (at + 4 <= path.len) {
        const len = std.mem.readInt(u16, path[at + 2 ..][0..2], .little);
        if (len < 4 or len > path.len - at or path[at] == 0x7f) return null;
        // MBRType 2 (GPT), SignatureType 2 (GUID).
        if (path[at] == 4 and path[at + 1] == 1 and len == HD_NODE_LEN and path[at + 40] == 2 and path[at + 41] == 2)
            return path[at..][0..HD_NODE_LEN];
        at += len;
    }
    return null;
}

fn partitionOf(node: *const [HD_NODE_LEN]u8) Guid {
    return node[24..40].*;
}

/// EFI_LOAD_OPTION: раздел и загрузчик на нём (короткий путь, 3.1.2 —
/// прошивка находит диск по GUID, куда бы его ни переставили).
fn option(buf: *[OPTION_MAX]u8, node: *const [HD_NODE_LEN]u8) []u8 {
    var w: std.Io.Writer = .fixed(buf);
    write(&w, node) catch unreachable; // длина известна и меньше буфера
    return w.buffered();
}

fn write(w: *std.Io.Writer, node: *const [HD_NODE_LEN]u8) !void {
    try w.writeInt(u32, ACTIVE, .little);
    try w.writeInt(u16, HD_NODE_LEN + LOADER_NODE_LEN + 4, .little);
    for (LABEL ++ "\x00") |c| try w.writeInt(u16, c, .little);
    try w.writeAll(node);
    try w.writeAll(&.{ 4, 4 }); // путь к файлу
    try w.writeInt(u16, LOADER_NODE_LEN, .little);
    for (LOADER ++ "\x00") |c| try w.writeInt(u16, c, .little);
    try w.writeAll(&.{ 0x7f, 0xff, 4, 0 });
}

/// Раздел, на который указывает сохранённая запись; null — не на раздел GPT.
fn target(bytes: []const u8) ?Guid {
    if (bytes.len < 6) return null;
    const path_len = std.mem.readInt(u16, bytes[4..6], .little);
    var at: usize = 6;
    while (at + 2 <= bytes.len and (bytes[at] != 0 or bytes[at + 1] != 0)) at += 2;
    at += 2;
    if (at > bytes.len or path_len > bytes.len - at) return null;
    return partitionOf(hardDrive(bytes[at..][0..path_len]) orelse return null);
}

/// Порядок с `entry` в начале либо в конце и без `gone`.
fn order(buf: *[ORDER_MAX]u16, old: []const u16, entry: u16, first: bool, gone: []const u16) []u16 {
    var n: usize = 0;
    if (first) {
        buf[0] = entry;
        n = 1;
    }
    for (old) |item| {
        if (item == entry or std.mem.indexOfScalar(u16, gone, item) != null) continue;
        if (n + @intFromBool(!first) == buf.len) break;
        buf[n] = item;
        n += 1;
    }
    if (!first) {
        buf[n] = entry;
        n += 1;
    }
    return buf[0..n];
}

/// Номер из имени «Boot####»; null — другая переменная.
fn number(name: []const u16) ?u16 {
    if (name.len != 8) return null;
    var text: [8]u8 = undefined;
    for (name, &text) |unit, *c| c.* = if (unit < 0x80) @intCast(unit) else return null;
    if (!std.mem.eql(u8, text[0..4], "Boot")) return null;
    for (text[4..]) |c| if (!std.ascii.isDigit(c) and !(c >= 'A' and c <= 'F')) return null;
    return std.fmt.parseInt(u16, text[4..], 16) catch null;
}

fn nameOf(entry: u16) [8:0]u16 {
    var text: [8]u8 = undefined;
    _ = std.fmt.bufPrint(&text, "Boot{X:0>4}", .{entry}) catch unreachable;
    var name: [8:0]u16 = undefined;
    for (text, &name) |c, *unit| unit.* = c;
    name[8] = 0;
    return name;
}

/// План установочного образа: srv-exec получает дверь install.
fn installs(plan: []const u8) bool {
    var lines = std.mem.splitScalar(u8, plan, '\n');
    while (lines.next()) |line| {
        var words = std.mem.tokenizeScalar(u8, line, ' ');
        while (words.next()) |word| {
            if (word[0] == '#') break;
            if (!std.mem.startsWith(u8, word, "doors=")) continue;
            var doors = std.mem.splitScalar(u8, word["doors=".len..], ',');
            while (doors.next()) |door| if (std.mem.eql(u8, door, "install")) return true;
        }
    }
    return false;
}

// ---- прошивка ----------------------------------------------------------

const KEEP: uefi.tables.RuntimeServices.VariableAttributes =
    .{ .non_volatile = true, .bootservice_access = true, .runtime_access = true };
const GLOBAL: uefi.Guid = .{
    .time_low = 0x8be4df61,
    .time_mid = 0x93ca,
    .time_high_and_version = 0x11d2,
    .clock_seq_high_and_reserved = 0xaa,
    .clock_seq_low = 0x0d,
    .node = .{ 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c },
};
const wide = std.unicode.utf8ToUtf16LeStringLiteral;

const Machine = struct {
    bs: *uefi.tables.BootServices,
    rt: *uefi.tables.RuntimeServices,
    l: log.Log,

    fn protocol(self: Machine, P: type, handle: uefi.Handle) ?*P {
        return self.bs.openProtocol(P, handle, .{ .get_protocol = .{ .agent = uefi.handle, .controller = null } }) catch null;
    }

    /// Узел раздела, на котором лежит том.
    fn node(self: Machine, volume: uefi.Handle, buf: *[HD_NODE_LEN]u8) bool {
        var at: [*]const u8 = @ptrCast(self.protocol(uefi.protocol.DevicePath, volume) orelse return false);
        for (0..64) |_| {
            const len = std.mem.readInt(u16, at[2..4], .little);
            if (len < 4 or at[0] == 0x7f) return false;
            if (hardDrive(at[0..len])) |found| {
                buf.* = found.*;
                return true;
            }
            at += len;
        }
        return false;
    }

    fn enter(self: Machine, disk: *const [HD_NODE_LEN]u8, request: *const Request) !u16 {
        var used: std.StaticBitSet(1 << 16) = .empty;
        var gone: [ORDER_MAX]u16 = undefined;
        var gone_len: usize = 0;
        var mine: ?u16 = null;
        // Все записи прошивки. Имена перечисляются до первой правки:
        // менять переменные посреди перечисления нельзя (8.2).
        var name: [256]u16 = @splat(0);
        var vendor: uefi.Guid = undefined;
        while (true) {
            var bytes: usize = @sizeOf(@TypeOf(name));
            switch (self.rt._getNextVariableName(&bytes, @ptrCast(&name), &vendor)) {
                .success => {},
                .not_found => break,
                // Имя длиннее нашего буфера — перечисление дальше не пойдёт.
                else => return error.Variables,
            }
            if (!std.mem.eql(u8, std.mem.asBytes(&vendor), std.mem.asBytes(&GLOBAL))) continue;
            const entry = number(std.mem.sliceTo(&name, 0)) orelse continue;
            used.set(entry);
        }
        var entries = used.iterator(.{});
        while (entries.next()) |i| {
            const entry: u16 = @intCast(i);
            var data: [4096]u8 = undefined;
            const got = self.rt.getVariable(&nameOf(entry), &GLOBAL, &data) catch continue;
            const guid = target((got orelse continue)[0]) orelse continue;
            if (std.mem.eql(u8, &guid, &partitionOf(disk))) {
                mine = mine orelse entry;
            } else if (request.isGone(guid) and gone_len < gone.len) {
                gone[gone_len] = entry;
                gone_len += 1;
            }
        }
        const entry = mine orelse free: {
            var i: u16 = 0;
            while (used.isSet(i)) i = std.math.add(u16, i, 1) catch return error.Variables;
            break :free i;
        };
        var buf: [OPTION_MAX]u8 = undefined;
        try self.rt.setVariable(&nameOf(entry), &GLOBAL, KEEP, option(&buf, disk));

        var old: [ORDER_MAX]u16 = undefined;
        const got = try self.rt.getVariable(wide("BootOrder"), &GLOBAL, std.mem.sliceAsBytes(&old));
        const len = if (got) |g| g[0].len / 2 else 0;
        var fresh: [ORDER_MAX]u16 = undefined;
        const list = order(&fresh, old[0..len], entry, request.first, gone[0..gone_len]);
        try self.rt.setVariable(wide("BootOrder"), &GLOBAL, KEEP, std.mem.sliceAsBytes(list));
        // Только теперь на стёртые разделы никто не ссылается.
        for (gone[0..gone_len]) |dead| self.rt.setVariable(&nameOf(dead), &GLOBAL, KEEP, &.{}) catch {};
        return entry;
    }

    /// Просьба тома, если она есть и исполнена: номер записи.
    fn serve(self: Machine, volume: uefi.Handle) ?u16 {
        const fs = self.protocol(uefi.protocol.SimpleFileSystem, volume) orelse return null;
        const root = fs.openVolume() catch return null;
        defer root.close() catch {};
        const file = root.open(wide(REQUEST), .read_write, .{}) catch return null;
        const entry = self.obey(volume, file) catch |err| {
            self.l.print("boot entry: refused: {any}\n", .{err});
            file.close() catch {};
            return null;
        };
        // Просьба исполняется один раз. Не стёрлась — на том нельзя писать,
        // и перезагрузка по ней повторялась бы вечно.
        if (!(file.delete() catch false)) {
            self.l.write("boot entry: the request stays on its volume\n");
            return null;
        }
        self.l.print("boot entry: Boot{X:0>4}\n", .{entry});
        return entry;
    }

    fn obey(self: Machine, volume: uefi.Handle, file: *uefi.protocol.File) !u16 {
        var text: [1024]u8 = undefined;
        const request = Request.parse(text[0..try file.read(&text)]) orelse return error.BadRequest;
        var disk: [HD_NODE_LEN]u8 = undefined;
        if (!self.node(volume, &disk)) return error.NotAPartition;
        return self.enter(&disk, &request);
    }

    /// Запущены ли мы с установочного образа.
    fn installer(self: Machine, own: uefi.Handle) bool {
        const fs = self.protocol(uefi.protocol.SimpleFileSystem, own) orelse return false;
        const root = fs.openVolume() catch return false;
        defer root.close() catch {};
        const pack = root.open(wide("\\nomad\\boot.pak"), .read, .{}) catch return false;
        defer pack.close() catch {};
        var buf: [4096]u8 = undefined;
        const n = pack.read(buf[0 .. bootpak.HEADER_LEN + bootpak.ENTRY_LEN]) catch return false;
        const at = bootpak.planSpan(buf[0..n]) orelse return false;
        pack.setPosition(at[0]) catch return false;
        const plan = pack.read(buf[0..@min(at[1], buf.len)]) catch return false;
        return installs(buf[0..plan]);
    }
};

/// Исполняет просьбы. Возвращается, если дальше грузиться отсюда.
pub fn run(bs: *uefi.tables.BootServices, l: log.Log) void {
    const m: Machine = .{ .bs = bs, .rt = uefi.system_table.runtime_services, .l = l };
    const image = m.protocol(uefi.protocol.LoadedImage, uefi.handle) orelse return;
    const own = image.device_handle orelse return;
    _ = m.serve(own);
    if (!m.installer(own)) return;

    // Прошивка подключает не все диски: «быстрая загрузка» знает только тот,
    // с которого грузится.
    const all = bs.locateHandleBuffer(.all_handles) catch return;
    for (all orelse return) |handle| bs.connectController(handle, null, null, true) catch {};
    const volumes = bs.locateHandleBuffer(.{ .by_protocol = &uefi.protocol.SimpleFileSystem.guid }) catch return;
    for (volumes orelse return) |volume| {
        if (volume == own) continue;
        const entry = m.serve(volume) orelse continue;
        m.rt.setVariable(wide("BootNext"), &GLOBAL, KEEP, std.mem.asBytes(&entry)) catch {};
        l.write("boot entry: starting the new system\n");
        m.rt.resetSystem(.cold, .success, null);
    }
}

// ---- тесты --------------------------------------------------------------

const DISK_GUID: Guid = .{ 0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
const DISK_TEXT = "00112233-4455-6677-8899-aabbccddeeff";

fn testNode(guid: Guid) [HD_NODE_LEN]u8 {
    var hd: [HD_NODE_LEN]u8 = @splat(0);
    hd[0..4].* = .{ 4, 1, HD_NODE_LEN, 0 };
    hd[24..40].* = guid;
    hd[40..42].* = .{ 2, 2 };
    return hd;
}

test "просьба установщика" {
    const ok = Request.parse("nomad-boot-entry 1 first\n").?;
    try std.testing.expect(ok.first and ok.gone_len == 0);
    const gone = Request.parse("nomad-boot-entry 1 last\ngone " ++ DISK_TEXT ++ "\n").?;
    try std.testing.expect(!gone.first and gone.isGone(DISK_GUID) and !gone.isGone(@splat(1)));
    for ([_][]const u8{
        "",                                                          "nomad-boot-entry 2 first\n",
        "nomad-boot-entry 1 firstly\n",                              "nomad-boot-entry 1 first\nmore\n",
        "nomad-boot-entry 1 first\ngone 00112233\n",                 "nomad-boot-entry 1 first\ngone " ++ DISK_TEXT ++ "0\n",
        "nomad-boot-entry 1 first\ngone +0112233-4455-6677-8899-aabbccddeeff\n",
    }) |bad| try std.testing.expect(Request.parse(bad) == null);
    var many: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&many);
    try w.writeAll(HEAD ++ "first\n");
    for (0..GONE_MAX) |_| try w.writeAll("gone " ++ DISK_TEXT ++ "\n");
    try std.testing.expect(Request.parse(w.buffered()).?.gone_len == GONE_MAX);
    try w.writeAll("gone " ++ DISK_TEXT ++ "\n");
    try std.testing.expect(Request.parse(w.buffered()) == null);
}

test "запись указывает на свой раздел" {
    const hd = testNode(DISK_GUID);
    var buf: [OPTION_MAX]u8 = undefined;
    const bytes = option(&buf, &hd);
    try std.testing.expectEqual(ACTIVE, std.mem.readInt(u32, bytes[0..4], .little));
    try std.testing.expectEqual(DISK_GUID, target(bytes).?);
    // Обрезанная запись не читается за концом.
    for (0..bytes.len) |n| _ = target(bytes[0..n]);
    try std.testing.expect(target(bytes[0 .. bytes.len - 1]) == null);
    // Запись не на раздел: путь из одного конца.
    try std.testing.expect(target(&.{ 1, 0, 0, 0, 4, 0, 'A', 0, 0, 0, 0x7f, 0xff, 4, 0 }) == null);
}

test "порядок загрузки" {
    var buf: [ORDER_MAX]u16 = undefined;
    try std.testing.expectEqualSlices(u16, &.{ 7, 1, 2 }, order(&buf, &.{ 1, 2 }, 7, true, &.{}));
    try std.testing.expectEqualSlices(u16, &.{ 1, 2, 7 }, order(&buf, &.{ 1, 2 }, 7, false, &.{}));
    try std.testing.expectEqualSlices(u16, &.{ 7, 1 }, order(&buf, &.{ 1, 7, 2 }, 7, true, &.{2}));
    try std.testing.expectEqualSlices(u16, &.{7}, order(&buf, &.{}, 7, false, &.{}));
    const full: [ORDER_MAX]u16 = @splat(3);
    try std.testing.expectEqual(ORDER_MAX, order(&buf, &full, 7, true, &.{}).len);
    const last = order(&buf, &full, 7, false, &.{});
    try std.testing.expect(last.len == ORDER_MAX and last[last.len - 1] == 7);
}

test "имена записей" {
    try std.testing.expectEqual(0x1A2F, number(wide("Boot1A2F")).?);
    try std.testing.expectEqualSlices(u16, wide("Boot00FE"), &nameOf(0xFE));
    for ([_][:0]const u16{ wide("BootOrder"), wide("Boot00fe"), wide("Boot+0FE"), wide("Key00001"), wide("Boot1") }) |bad|
        try std.testing.expect(number(bad) == null);
}

test "план установочного образа" {
    try std.testing.expect(installs("# plan\nexec exec 80 srv-exec doors=install\n"));
    try std.testing.expect(!installs("exec exec 80 srv-exec\n# doors=install\n"));
}
