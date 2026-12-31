//! EFI SimpleTextOutput -> log.Log. OutputString ждёт UTF-16
//! (NUL-терминировано): пишем блоками фиксированного размера, '\n'
//! переводим в '\r\n'. Отсутствие con_out — нормальный путь (U-Boot):
//! реализация не создаётся вовсе.
//!
//! Кодировка: лог-сообщения загрузчика — UTF-8; перед OutputString
//! байты декодируются в UTF-16 (code point -> суррогатная пара для
//! astral-плоскостей). Смоук 2026-11-29 поймал mojibake: «модуль»
//! превращался в «Ð¼Ð¾Ð´ÑÐ»Ñ», потому что байты UTF-8 отдавались в
//! UCS-2 по одному (0xD0 0xBC -> U+00D0 U+00BC = «Ð¼»).

const std = @import("std");
const uefi = std.os.uefi;
const log = @import("../../core/contracts/log.zig");

/// Размер блока записи (без слота терминатора).
pub const CHUNK: usize = 128;

/// Заполнить buf (CHUNK:0) из msg начиная с start; вернёт новый start.
/// '\n' -> "\r\n"; если '\n' попал на последнюю позицию блока, он
/// обрабатывается в следующем блоке (i не двигается по нему здесь).
///
/// Многобайтовые code point декодируются из UTF-8; суррогатная пара
/// (>= U+10000) не рвётся по границе блока: уходит целиком в следующий.
/// Битая последовательность -> U+FFFD: загрузка не молчит из-за кривой
/// строки, но и не выводит мусор вместо текста.
pub fn encodeChunk(msg: []const u8, start: usize, buf: *[CHUNK:0]u16) usize {
    var i = start;
    var w: usize = 0;
    while (i < msg.len and w < CHUNK) : (i += 1) {
        if (msg[i] == '\n') {
            if (w + 2 > CHUNK) break; // пара не влезает — в следующий блок
            buf[w] = '\r';
            buf[w + 1] = '\n';
            w += 2;
        } else if (msg[i] < 0x80) {
            buf[w] = msg[i];
            w += 1;
        } else if (msg[i] & 0xE0 == 0xC0) {
            // 2-байтовая: 110ccccc 10cccccc.
            if (i + 1 >= msg.len or msg[i + 1] & 0xC0 != 0x80) {
                buf[w] = 0xFFFD;
                w += 1;
                continue;
            }
            const cp = (@as(u21, msg[i] & 0x1F) << 6) | (msg[i + 1] & 0x3F);
            buf[w] = @intCast(cp);
            w += 1;
            i += 1;
        } else if (msg[i] & 0xF0 == 0xE0) {
            // 3-байтовая: кириллица, CJK.
            if (i + 2 >= msg.len or msg[i + 1] & 0xC0 != 0x80 or msg[i + 2] & 0xC0 != 0x80) {
                buf[w] = 0xFFFD;
                w += 1;
                continue;
            }
            const cp = (@as(u21, msg[i] & 0x0F) << 12) |
                (@as(u21, msg[i + 1] & 0x3F) << 6) | (msg[i + 2] & 0x3F);
            buf[w] = @intCast(cp);
            w += 1;
            i += 2;
        } else if (msg[i] & 0xF8 == 0xF0) {
            // 4-байтовая: суррогатная пара, 2 слота.
            if (i + 3 >= msg.len or msg[i + 1] & 0xC0 != 0x80 or
                msg[i + 2] & 0xC0 != 0x80 or msg[i + 3] & 0xC0 != 0x80)
            {
                buf[w] = 0xFFFD;
                w += 1;
                continue;
            }
            if (w + 2 > CHUNK) break; // пара целиком в следующий блок
            const cp = (@as(u32, msg[i] & 0x07) << 18) |
                (@as(u32, msg[i + 1] & 0x3F) << 12) |
                (@as(u32, msg[i + 2] & 0x3F) << 6) | (msg[i + 3] & 0x3F);
            const v = cp - 0x10000;
            buf[w] = @intCast(0xD800 + (v >> 10));
            buf[w + 1] = @intCast(0xDC00 + (v & 0x3FF));
            w += 2;
            i += 3;
        } else {
            buf[w] = 0xFFFD; // continuation-байт без лидера
            w += 1;
        }
    }
    buf[w] = 0; // конец ТЕКСТА: иначе консоль печатает хвост прошлого блока
    return i;
}

pub const EfiText = struct {
    con: *uefi.protocol.SimpleTextOutput,
    buf: [CHUNK:0]u16 = undefined,

    pub fn sink(self: *EfiText) log.Log {
        return .{ .ctx = self, .writeFn = writeFn };
    }

    fn writeFn(ctx: *anyopaque, msg: []const u8) void {
        const self: *EfiText = @ptrCast(@alignCast(ctx));
        var i: usize = 0;
        while (i < msg.len) {
            i = encodeChunk(msg, i, &self.buf);
            // 0.17: Error!bool — payload (успех) отбрасываем сознательно.
            _ = self.con.outputString(&self.buf) catch false;
        }
    }
};

test "encodeChunk: чанкование и перевод \\n" {
    var buf: [CHUNK:0]u16 = undefined;

    // Короткая строка целиком.
    var next = encodeChunk("a\nb", 0, &buf);
    try std.testing.expectEqual(@as(usize, 3), next);
    try std.testing.expectEqual(@as(u16, 'a'), buf[0]);
    try std.testing.expectEqual(@as(u16, '\r'), buf[1]);
    try std.testing.expectEqual(@as(u16, '\n'), buf[2]);
    try std.testing.expectEqual(@as(u16, 'b'), buf[3]);
    try std.testing.expectEqual(@as(u16, 0), buf[4]);

    // Короткая после длинной: терминатор сразу за текстом, не в конце блока.
    const long: [CHUNK]u8 = @splat('x');
    _ = encodeChunk(&long, 0, &buf);
    try std.testing.expectEqual(@as(u16, 0), buf[CHUNK]);
    _ = encodeChunk("a\nb", 0, &buf);
    try std.testing.expectEqual(@as(u16, 0), buf[4]);

    // '\n' на границе блока: остаётся на следующий проход.
    var msg: [CHUNK]u8 = undefined;
    @memset(&msg, 'x');
    msg[CHUNK - 1] = '\n';
    next = encodeChunk(&msg, 0, &buf);
    try std.testing.expectEqual(@as(usize, CHUNK - 1), next);
    next = encodeChunk(&msg, next, &buf);
    try std.testing.expectEqual(@as(usize, CHUNK), next);
    try std.testing.expectEqual(@as(u16, '\r'), buf[0]);
    try std.testing.expectEqual(@as(u16, '\n'), buf[1]);
}

test "encodeChunk: кириллица UTF-8 -> UTF-16 без mojibake" {
    var buf: [CHUNK:0]u16 = undefined;
    // «модуль» = D0 BC D0 BE D0 B4 D1 83 D0 BB D1 8C (UTF-8, 12Б)
    //          = 043C 043E 0434 0443 043B 044C       (UTF-16)
    const next = encodeChunk("модуль", 0, &buf);
    try std.testing.expectEqual(@as(usize, 12), next);
    const want = [_]u16{ 0x043C, 0x043E, 0x0434, 0x0443, 0x043B, 0x044C };
    for (want, 0..) |wc, i| {
        try std.testing.expectEqual(wc, buf[i]);
    }
}

test "encodeChunk: эмодзи (astral) -> суррогатная пара" {
    var buf: [CHUNK:0]u16 = undefined;
    // U+1F680 = F0 9F 9A 80; пара: D83D DE80.
    const next = encodeChunk("\u{1F680}", 0, &buf);
    try std.testing.expectEqual(@as(usize, 4), next);
    try std.testing.expectEqual(@as(u16, 0xD83D), buf[0]);
    try std.testing.expectEqual(@as(u16, 0xDE80), buf[1]);
}

test "encodeChunk: битый UTF-8 -> U+FFFD, не зависает" {
    var buf: [CHUNK:0]u16 = undefined;
    // Лишний continuation-байт между ASCII.
    const next = encodeChunk("a\xBDb", 0, &buf);
    try std.testing.expectEqual(@as(usize, 3), next);
    try std.testing.expectEqual(@as(u16, 'a'), buf[0]);
    try std.testing.expectEqual(@as(u16, 0xFFFD), buf[1]);
    try std.testing.expectEqual(@as(u16, 'b'), buf[2]);
}
