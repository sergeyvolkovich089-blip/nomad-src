//! Контракт лога: sink раннего вывода. Единственная «глобалка» загрузчика —
//! передаётся явно каждой стадии конвейера (правило изоляции №2).
//!
//! Реализации: modules/console/serial.zig (COM1, polled) и
//! modules/console/efi_text.zig (EFI SimpleTextOutput). Мок — в tests/.

pub const Log = struct {
    ctx: *anyopaque,
    writeFn: *const fn (ctx: *anyopaque, msg: []const u8) void,

    /// Записать строку (без гарантии newline; реализация решает сама).
    pub fn write(self: Log, msg: []const u8) void {
        self.writeFn(self.ctx, msg);
    }

    /// Форматированный вывод поверх фиксированного буфера: без аллокации.
    /// Возвращает число записанных байт (обрезка по буферу — не ошибка).
    pub fn print(self: Log, comptime fmt: []const u8, args: anytype) void {
        var buf: [512]u8 = undefined;
        const out = std.fmt.bufPrint(&buf, fmt, args) catch buf[0..]; // NoSpaceLeft -> сколько влезло
        self.write(out);
    }
};

const std = @import("std");
