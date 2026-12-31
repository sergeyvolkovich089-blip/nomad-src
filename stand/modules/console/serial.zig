//! COM1 16550, polled. На QEMU/OVMF UART инициализирован прошивкой, но
//! init() перестраховывается стандартной программировкой 115200 8N1.
//! Контракт: core/contracts/log.zig (правило изоляции №1 — знает только
//! контракт, не EFI).

const std = @import("std");
const log = @import("../../core/contracts/log.zig");

pub const COM1: u16 = 0x3F8;

pub inline fn outb(port: u16, value: u8) void {
    asm volatile ("outb %[val], %[port]"
        :
        : [port] "{dx}" (port), [val] "{al}" (value)
        : .{ .memory = true }); // 0.17: clobbers — структура, не строка
}

pub inline fn inb(port: u16) u8 {
    return asm volatile ("inb %[port], %[ret]"
        : [ret] "={al}" (-> u8),
        : [port] "{dx}" (port),
        : .{ .memory = true });
}

pub const Serial = struct {
    /// Стандартная программировка 16550: делитель 1 (115200), 8N1, FIFO.
    pub fn init() void {
        outb(COM1 + 1, 0x00); // IRQ off
        outb(COM1 + 3, 0x80); // DLAB on
        outb(COM1 + 0, 0x01); // делитель 1
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1, DLAB off
        outb(COM1 + 2, 0xC7); // FIFO clear+enable
        outb(COM1 + 4, 0x0B); // RTS|DTR|OUT2
    }

    pub fn sink(self: *Serial) log.Log {
        return .{ .ctx = self, .writeFn = writeFn };
    }

    fn writeFn(ctx: *anyopaque, msg: []const u8) void {
        _ = ctx;
        for (msg) |c| writeByte(c);
    }

    /// LSR (COM1+5), бит 5 (THRE) — буфер передатчика пуст. Поллинг с
    /// предохранителем: молчащий порт не подвешивает загрузчик.
    fn writeByte(c: u8) void {
        var guard: u32 = 100_000;
        while ((inb(COM1 + 5) & 0x20) == 0 and guard > 0) : (guard -= 1) {}
        outb(COM1, c);
    }
};
