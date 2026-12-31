//! Bump-выделитель кадров из memory map прошивки + учёт занятого.
//!
//! Классификация сделана firmware-слоем (CONVENTIONAL -> REGION_USABLE,
//! прочее -> REGION_RESERVED); здесь поверх Usable-спанов работает bump,
//! из которого загрузчик берёт кадры под: page tables (ядро+модули),
//! копии сегментов модулей, user-стеки, AP-стеки, копию BootInfo.
//! Фиксированные назначения (образ ядра по p_paddr, low-трамплин <1МиБ)
//! передаются `excluded` и вырезаются из пула.
//!
//! Правило контракта handoff: всё, что выделил/занял загрузчик, обязано
//! прийти в ядро как REGION_RESERVED — реализация этого в pipeline.zig
//! (спаны выделений записываются в reserved-список BootInfo).
//!
//! Гранулярность 4К; выравнивание базы Usable валидируется (урок P2-5).

const std = @import("std");
const bootinfo = @import("../core/bootinfo.zig");

pub const Error = error{
    /// База Usable-региона не выровнена на 4К.
    BadRegion,
    /// Внутренняя таблица регионов переполнена.
    NoSpaceLeft,
    /// Пул исчерпан.
    OutOfFrames,
};

/// Физический спан [start, end).
pub const Span = struct {
    start: u64,
    end: u64,

    pub fn len(self: Span) u64 {
        return self.end - self.start;
    }
};

pub const MAX_REGIONS = 64;
pub const PAGE: u64 = 4096;

pub const Frames = struct {
    regions: [MAX_REGIONS]Span = undefined,
    n: usize = 0,
    idx: usize = 0,
    cur: usize = 0,
    used: u64 = 0,

    /// Собрать пул из Usable-регионов и вырезать занятое (образ ядра,
    /// bootinfo, low-трамплин и т.п.).
    pub fn init(usable: []const bootinfo.MemoryRegion, excluded: []const Span) Error!Frames {
        var f = Frames{};

        // 1) Usable -> спаны (валидация выравнивания, слияние соседних).
        // Физ-страница 0 не выдаётся: identity-дереф загрузчика (@ptrFromInt(0))
        // — null-каст (см. смоук 2026-11-29; зеркально test_support arch_x86).
        for (usable) |r| {
            if (r.kind != bootinfo.REGION_USABLE or r.pages == 0) continue;
            if (r.base % PAGE != 0) return error.BadRegion;
            var start = r.base;
            if (start < PAGE) {
                if (r.base + r.pages * PAGE <= PAGE) continue;
                start = PAGE;
            }
            try f.addSorted(.{ .start = start, .end = r.base + r.pages * PAGE });
        }

        // 2) Вырезки: каждый регион минус каждый excluded-спан.
        for (excluded) |ex| {
            if (ex.end <= ex.start) continue;
            var i: usize = 0;
            while (i < f.n) {
                const r = f.regions[i];
                if (ex.start >= r.end or ex.end <= r.start) {
                    i += 1;
                    continue;
                }
                // Пересечение: собрать части и заменить ими регион i.
                var parts: [2]Span = undefined;
                var pn: usize = 0;
                if (ex.start > r.start) {
                    parts[pn] = .{ .start = r.start, .end = ex.start };
                    pn += 1;
                }
                if (ex.end < r.end) {
                    parts[pn] = .{ .start = ex.end, .end = r.end };
                    pn += 1;
                }
                if (pn == 2 and f.n >= MAX_REGIONS) return error.NoSpaceLeft;
                if (pn == 2) {
                    // Сдвиг хвоста вправо на 1: регион i заменяют двумя.
                    var t = f.n;
                    while (t > i + 1) : (t -= 1) {
                        f.regions[t] = f.regions[t - 1];
                    }
                    f.n += 1;
                }
                for (parts[0..pn], 0..) |p, k| f.regions[i + k] = p;
                i += pn;
            }
        }

        // 3) Нормализация: сортировка + слияние соседей (после вырезок).
        f.sortMerge();
        f.reset();
        return f;
    }

    fn addSorted(self: *Frames, s: Span) Error!void {
        // Слияние с предыдущим соседом.
        if (self.n > 0) {
            const last = self.regions[self.n - 1];
            if (s.start <= last.end) {
                if (s.end > last.end) self.regions[self.n - 1].end = s.end;
                return;
            }
        }
        if (self.n >= MAX_REGIONS) return error.NoSpaceLeft;
        self.regions[self.n] = s;
        self.n += 1;
    }

    fn sortMerge(self: *Frames) void {
        // n <= 64: сортировка вставками.
        var i: usize = 1;
        while (i < self.n) : (i += 1) {
            const key = self.regions[i];
            var j = i;
            while (j > 0 and self.regions[j - 1].start > key.start) : (j -= 1) {
                self.regions[j] = self.regions[j - 1];
            }
            self.regions[j] = key;
        }
        // Слияние соседей.
        var w: usize = 0;
        for (self.regions[0..self.n]) |r| {
            if (w > 0 and r.start <= self.regions[w - 1].end) {
                if (r.end > self.regions[w - 1].end) self.regions[w - 1].end = r.end;
            } else {
                self.regions[w] = r;
                w += 1;
            }
        }
        self.n = w;
    }

    fn reset(self: *Frames) void {
        self.idx = 0;
        self.used = 0;
        self.cur = if (self.n > 0) self.regions[0].start else 0;
    }

    /// Выделить pages подряд идущих 4К-кадров; вернуть физ. базу.
    pub fn alloc(self: *Frames, pages: usize) Error!u64 {
        const bytes = @as(u64, pages) * PAGE;
        if (pages == 0) return error.OutOfFrames;
        while (self.idx < self.n) {
            const r = self.regions[self.idx];
            if (self.cur + bytes <= r.end) {
                const got = self.cur;
                self.cur += bytes;
                self.used += pages;
                return got;
            }
            self.idx += 1;
            if (self.idx < self.n) self.cur = self.regions[self.idx].start;
        }
        return error.OutOfFrames;
    }

    /// Сколько страниц уже выдано (для диагностики/reserved-учёта).
    pub fn usedPages(self: *Frames) u64 {
        return self.used;
    }

    /// Спаны, съеденные bump'ом: пройденные регионы целиком, текущий —
    /// до курсора. Это loader-owned префиксы Usable (таблицы страниц,
    /// сегменты модулей, стеки) — pipeline обязан пометить их
    /// REGION_RESERVED в BootInfo, иначе пейджер ядра их переиспользует.
    pub fn consumedSpans(self: *const Frames, out: []Span) Error![]Span {
        var n: usize = 0;
        for (self.regions[0..self.n], 0..) |r, i| {
            const upto: u64 = if (i < self.idx) r.end else if (i == self.idx) self.cur else r.start;
            if (upto > r.start) {
                if (n >= out.len) return error.NoSpaceLeft;
                out[n] = .{ .start = r.start, .end = upto };
                n += 1;
            }
        }
        return out[0..n];
    }

    /// Регионы пула после вырезок (диагностика/лог).
    pub fn spans(self: *const Frames) []const Span {
        return self.regions[0..self.n];
    }
};

// ---------------------------------------------------------------------------
// Тесты
// ---------------------------------------------------------------------------

fn region(base: u64, pages: u64) bootinfo.MemoryRegion {
    return .{ .base = base, .pages = pages, .kind = bootinfo.REGION_USABLE };
}

test "frames: выравнивание, вырезка середины, переход через дыру" {
    const usable = [_]bootinfo.MemoryRegion{ region(0x100_000, 0x80) }; // 0x100000..0x180000... 0x80 стр = 0x80000
    // Точнее: 0x80 страниц = 512К: [0x100000, 0x180000).
    var f = try Frames.init(&usable, &.{.{ .start = 0x110_000, .end = 0x120_000 }});

    try std.testing.expectEqual(@as(usize, 2), f.spans().len);
    // alloc(1) -> база выровнена, идёт до вырезки.
    const a = try f.alloc(16); // 0x100000..0x110000
    try std.testing.expectEqual(@as(u64, 0x100_000), a);
    // Следующий — после вырезки.
    const b = try f.alloc(16); // 0x120000..0x130000
    try std.testing.expectEqual(@as(u64, 0x120_000), b);
    try std.testing.expectEqual(@as(u64, 32), f.usedPages());
}

test "frames: слияние соседних регионов и исчерпание" {
    const usable = [_]bootinfo.MemoryRegion{
        region(0x100_000, 16),
        region(0x110_000, 16), // сосед — сольётся
        region(0x200_000, 4), // через дыру
    };
    var f = try Frames.init(&usable, &.{});
    try std.testing.expectEqual(@as(usize, 2), f.spans().len);

    // 32 страницы из первого спана.
    const a = try f.alloc(32);
    try std.testing.expectEqual(@as(u64, 0x100_000), a);
    // Через дыру: следующий со второго спана.
    const b = try f.alloc(2);
    try std.testing.expectEqual(@as(u64, 0x200_000), b);
    // Осталась 2 страницы.
    _ = try f.alloc(2);
    try std.testing.expectError(error.OutOfFrames, f.alloc(1));
    try std.testing.expectEqual(@as(u64, 36), f.usedPages());
}

test "frames: consumedSpans — префиксы съеденного для RESERVED" {
    const usable = [_]bootinfo.MemoryRegion{
        region(0x100_000, 16),
        region(0x200_000, 16),
    };
    var f = try Frames.init(&usable, &.{});
    var out: [8]Span = undefined;

    // Ничего не выдано — пусто.
    try std.testing.expectEqual(@as(usize, 0), (try f.consumedSpans(&out)).len);

    // 6 страниц из первого региона; второй alloc (12) не влезает в
    // остаток (10 страниц) -> переходит во второй регион.
    _ = try f.alloc(6);
    _ = try f.alloc(12);
    const spans = try f.consumedSpans(&out);
    try std.testing.expectEqual(@as(usize, 2), spans.len);
    try std.testing.expectEqual(@as(u64, 0x100_000), spans[0].start);
    try std.testing.expectEqual(@as(u64, 0x110_000), spans[0].end); // регион съеден целиком
    try std.testing.expectEqual(@as(u64, 0x200_000), spans[1].start);
    try std.testing.expectEqual(@as(u64, 0x20C_000), spans[1].end);
}

test "frames: вырезка хвоста региона и невыровненная база" {
    const usable = [_]bootinfo.MemoryRegion{ region(0x100_000, 16) };
    var f = try Frames.init(&usable, &.{.{ .start = 0x108_000, .end = 0x110_000 }});
    try std.testing.expectEqual(@as(usize, 1), f.spans().len);
    try std.testing.expectEqual(@as(u64, 0x108_000), f.spans()[0].end);

    // Вырезка за концом региона — ничего не меняет.
    var g = try Frames.init(&usable, &.{.{ .start = 0x400_000, .end = 0x500_000 }});
    try std.testing.expectEqual(@as(usize, 1), g.spans().len);
    try std.testing.expectEqual(@as(u64, 0x110_000), g.spans()[0].end);

    // Невыровненная база — отказ (урок P2-5: индексация кадров ломается).
    const bad = [_]bootinfo.MemoryRegion{region(0x100_800, 16)};
    try std.testing.expectError(error.BadRegion, Frames.init(&bad, &.{}));
}
