//! Boot pack (/nomad/boot.pak): проверка раскладки до передачи ядру.
//!
//! Зеркало `user-servers/abi/bootpak/src/lib.rs` — правки только парой,
//! с подъёмом VERSION. Загрузчик пак не разбирает дальше: ядро отдаёт
//! init один кап только-чтения на весь пак, init сам находит файлы по
//! именам. Здесь — только «пак цел и не выходит за свои границы», чтобы
//! битый файл с ESP отказывал загрузку громко, а не ронял init.
//!
//! ```text
//! 0   заголовок (64): magic "NMDBPAK1", version u32 = 1, count u32,
//!                     total_len u64, table_off u64 = 64, резерв [32]
//! 64  записи (64): name [48] ASCII [A-Za-z0-9._-] + NUL-хвост,
//!                  off u64 (кратен 4096, за таблицей), len u64
//! ```

const std = @import("std");

pub const MAGIC = "NMDBPAK1";
pub const VERSION: u32 = 1;
pub const HEADER_LEN: usize = 64;
pub const ENTRY_LEN: usize = 64;
pub const NAME_LEN: usize = 48;
pub const MAX_ENTRIES: usize = 256;
pub const ALIGN: u64 = 4096;
pub const PATH = "/nomad/boot.pak";
pub const PLAN = "boot.plan";

pub const Error = error{
    PackShort,
    PackMagic,
    PackVersion,
    PackTooMany,
    PackBadTable,
    PackBadName,
    PackDuplicateName,
    PackBadSpan,
};

fn rd32(b: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, b[off..][0..4], .little);
}

fn rd64(b: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, b[off..][0..8], .little);
}

fn nameOf(raw: []const u8) Error![]const u8 {
    const end = std.mem.indexOfScalar(u8, raw, 0) orelse raw.len;
    if (end == 0) return Error.PackBadName;
    for (raw[0..end]) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-';
        if (!ok) return Error.PackBadName;
    }
    for (raw[end..]) |c| if (c != 0) return Error.PackBadName;
    return raw[0..end];
}

/// Смещение и длина плана загрузки по заголовку и первой записи: план
/// всегда лежит первым (build-bundle). null — не пак или первым не план.
pub fn planSpan(head: []const u8) ?[2]u64 {
    if (head.len < HEADER_LEN + ENTRY_LEN or !std.mem.eql(u8, head[0..8], MAGIC) or rd32(head, 8) != VERSION) return null;
    if (rd32(head, 12) == 0 or rd64(head, 24) != HEADER_LEN) return null;
    const entry = head[HEADER_LEN..][0..ENTRY_LEN];
    if (!std.mem.eql(u8, nameOf(entry[0..NAME_LEN]) catch return null, PLAN)) return null;
    return .{ rd64(entry, NAME_LEN), rd64(entry, NAME_LEN + 8) };
}

/// Проверяет пак; возвращает его собственную длину (total_len ≤ len).
pub fn validate(bytes: []const u8) Error!u64 {
    if (bytes.len < HEADER_LEN) return Error.PackShort;
    if (!std.mem.eql(u8, bytes[0..8], MAGIC)) return Error.PackMagic;
    if (rd32(bytes, 8) != VERSION) return Error.PackVersion;
    const count: usize = rd32(bytes, 12);
    if (count > MAX_ENTRIES) return Error.PackTooMany;
    const total = rd64(bytes, 16);
    if (total > bytes.len or total < HEADER_LEN) return Error.PackShort;
    if (rd64(bytes, 24) != HEADER_LEN) return Error.PackBadTable;
    const table_end: u64 = HEADER_LEN + count * ENTRY_LEN;
    if (table_end > total) return Error.PackBadTable;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const e = bytes[HEADER_LEN + i * ENTRY_LEN ..][0..ENTRY_LEN];
        const name = try nameOf(e[0..NAME_LEN]);
        const off = rd64(e, 48);
        const len = rd64(e, 56);
        if (off % ALIGN != 0 or off < table_end) return Error.PackBadSpan;
        const end = std.math.add(u64, off, len) catch return Error.PackBadSpan;
        if (end > total) return Error.PackBadSpan;
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const other = try nameOf(bytes[HEADER_LEN + j * ENTRY_LEN ..][0..NAME_LEN]);
            if (std.mem.eql(u8, other, name)) return Error.PackDuplicateName;
        }
    }
    return total;
}

// ---------------------------------------------------------------------------
// Тесты: тот же набор отказов, что у Rust-зеркала.
// ---------------------------------------------------------------------------

fn sample(buf: []u8) []u8 {
    @memset(buf, 0);
    @memcpy(buf[0..8], MAGIC);
    std.mem.writeInt(u32, buf[8..12], VERSION, .little);
    std.mem.writeInt(u32, buf[12..16], 2, .little);
    std.mem.writeInt(u64, buf[16..24], 3 * 4096, .little);
    std.mem.writeInt(u64, buf[24..32], HEADER_LEN, .little);
    const e0 = buf[HEADER_LEN..][0..ENTRY_LEN];
    @memcpy(e0[0..9], "boot.plan");
    std.mem.writeInt(u64, e0[48..56], 4096, .little);
    std.mem.writeInt(u64, e0[56..64], 10, .little);
    const e1 = buf[HEADER_LEN + ENTRY_LEN ..][0..ENTRY_LEN];
    @memcpy(e1[0..9], "srv-timer");
    std.mem.writeInt(u64, e1[48..56], 8192, .little);
    std.mem.writeInt(u64, e1[56..64], 4096, .little);
    return buf[0 .. 3 * 4096];
}

test "bootpak: целый пак проходит, хвост прошивки не мешает" {
    var buf: [4 * 4096]u8 = undefined;
    _ = sample(&buf);
    try std.testing.expectEqual(@as(u64, 3 * 4096), try validate(&buf));
    try std.testing.expectEqual([2]u64{ 4096, 10 }, planSpan(buf[0 .. HEADER_LEN + ENTRY_LEN]).?);
    try std.testing.expect(planSpan(buf[0..HEADER_LEN]) == null);
    buf[HEADER_LEN] = 'B';
    try std.testing.expect(planSpan(&buf) == null);
}

test "bootpak: враждебные раскладки отказывают" {
    var buf: [3 * 4096]u8 = undefined;
    var b = sample(&buf);
    b[0] = 'X';
    try std.testing.expectError(Error.PackMagic, validate(b));
    b = sample(&buf);
    b[8] = 2;
    try std.testing.expectError(Error.PackVersion, validate(b));
    b = sample(&buf);
    std.mem.writeInt(u32, b[12..16], 1000, .little);
    try std.testing.expectError(Error.PackTooMany, validate(b));
    b = sample(&buf);
    std.mem.writeInt(u64, b[HEADER_LEN + ENTRY_LEN + 56 ..][0..8], std.math.maxInt(u64), .little);
    try std.testing.expectError(Error.PackBadSpan, validate(b));
    b = sample(&buf);
    std.mem.writeInt(u64, b[HEADER_LEN + 48 ..][0..8], 4097, .little);
    try std.testing.expectError(Error.PackBadSpan, validate(b));
    b = sample(&buf);
    std.mem.writeInt(u64, b[HEADER_LEN + 48 ..][0..8], 0, .little);
    try std.testing.expectError(Error.PackBadSpan, validate(b));
    b = sample(&buf);
    b[HEADER_LEN + 4] = '/';
    try std.testing.expectError(Error.PackBadName, validate(b));
    b = sample(&buf);
    b[HEADER_LEN + 40] = 'x';
    try std.testing.expectError(Error.PackBadName, validate(b));
    b = sample(&buf);
    @memcpy(b[HEADER_LEN + ENTRY_LEN ..][0..9], "boot.plan");
    try std.testing.expectError(Error.PackDuplicateName, validate(b));
    b = sample(&buf);
    try std.testing.expectError(Error.PackShort, validate(b[0 .. b.len - 1]));
}
