//! Манифест модуля: заголовок прав рядом с ELF на ESP (п.19/план 4.5).
//!
//! Манифест — это список ЗАПРАШИВАЕМЫХ ресурсов модуля; файлы этого уровня
//! доверены и проверяются загрузчиком (решение пользователя 2026-12-01).
//! Статическая валидация: «ни один модуль, кроме init, не просит больше,
//! чем его тип легитимно требует»; «манифест "дай всё" — это и есть root»
//! — шаблон `all` запрещён всем.
//!
//! Формат — построчный текст (firmware-агностизм: тот же файл катается
//! в любую прошивку; парсер ~100 строк):
//!
//! ```text
//! type init
//! request badge fb rw
//! request device net0 rw
//! priority 10
//! ```
//!
//! Манифест НЕ входит в BootInfo. Загрузчик применяет приоритет и
//! проверяет видовые запросы; запросы устройств остаются непрозрачными
//! до разбора сервером устройств после handoff.

const std = @import("std");
const bootinfo = @import("../core/bootinfo.zig");

pub const Error = error{
    /// Строка не разобрана (мусор/переполнение).
    BadLine,
    /// Запрос сверх легитимных для типа модуля.
    NotLegit,
    /// Шаблон «дай всё» — root, запрещён всем.
    Wildcard,
};

/// Тип модуля: легитимный потолок запросов зависит от него.
pub const Kind = enum {
    /// init — кассир раздачи: может просить любые виды (не устройства!).
    init,
    /// Драйвер устройства: ресурсы выделяет сервер устройств.
    driver,
    /// Сервис: только виды без периферии (fb — серверу вывода).
    service,
};

/// Один запрос: вид (бейдж) либо отложенный выбор устройства.
pub const Request = struct {
    /// Видовой бейдж BADGE_* либо null для запроса устройства.
    badge: ?u64,
    /// Права rw / r (w без r бессмысленнен для MMIO).
    write: bool,
};

/// Разобранный манифест.
pub const Manifest = struct {
    kind: Kind = .service,
    requests: []const Request = &.{},
    /// Стартовый приоритет задачи (в ModuleInfo.priority).
    priority: u64 = 0,
};

/// Легитимный потолок вида для типа модуля (план 4.5: «запросы ≤
/// легитимных для типа»). init — кассир: виды обвязки (fb/acpi/ioapic...)
/// перечислимы, устройства — позже по манифесту. Драйверу — ничего видового
/// кроме hpet. Сервису — только fb (сервер вывода).
fn badgeLegit(kind: Kind, badge: u64) bool {
    return switch (kind) {
        .init => badge <= bootinfo.BADGE_DTB, // любые виды, НИКАКИХ wildcards
        .driver => badge == bootinfo.BADGE_HPET,
        .service => badge == bootinfo.BADGE_FB,
    };
}

fn parseRights(text: []const u8) Error!bool {
    if (std.mem.eql(u8, text, "rw")) return true;
    if (std.mem.eql(u8, text, "r")) return false;
    return Error.BadLine;
}

/// Разбор манифеста (текст ESP-файла). Число запросов копится в buf
/// (арена вызывающего); возвращает манифест с срезом из buf.
pub fn parse(text: []const u8, buf: []Request) Error!Manifest {
    var m = Manifest{};
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        var line = raw;
        if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        if (line.len == 0) continue;
        var words = std.mem.splitScalar(u8, line, ' ');
        const verb = words.next() orelse continue;
        if (std.mem.eql(u8, verb, "type")) {
            const what = words.next() orelse return Error.BadLine;
            m.kind = std.meta.stringToEnum(Kind, what) orelse return Error.BadLine;
        } else if (std.mem.eql(u8, verb, "priority")) {
            const what = words.next() orelse return Error.BadLine;
            m.priority = std.fmt.parseInt(u64, what, 10) catch return Error.BadLine;
        } else if (std.mem.eql(u8, verb, "request")) {
            // Формат: request <scope> <значение> <r|rw>.
            const what = words.next() orelse return Error.BadLine;
            const value_txt = words.next() orelse return Error.BadLine;
            const rights_txt = words.next() orelse return Error.BadLine;
            if (words.next() != null or what.len == 0 or value_txt.len == 0) return Error.BadLine;
            if (std.mem.eql(u8, value_txt, "all")) return Error.Wildcard;
            if (n >= buf.len) return Error.BadLine; // переполнение арены
            if (std.mem.eql(u8, what, "badge")) {
                const badge = std.fmt.parseInt(u64, value_txt, 10) catch return Error.BadLine;
                buf[n] = .{ .badge = badge, .write = try parseRights(rights_txt) };
            } else {
                // Устройство и его селектор разбирает сервер устройств.
                buf[n] = .{ .badge = null, .write = try parseRights(rights_txt) };
            }
            n += 1;
        } else {
            return Error.BadLine; // неизвестный глагол — мусор не пропускаем
        }
    }
    m.requests = buf[0..n];
    return m;
}

/// Статическая валидация: запросы ≤ легитимных для типа модуля.
/// Манифест «дай всё» уже отвергнут парсером (Wildcard).
pub fn validate(m: *const Manifest) Error!void {
    for (m.requests) |r| {
        if (r.badge) |badge| {
            if (!badgeLegit(m.kind, badge)) return Error.NotLegit;
        }
    }
}

// ---------------------------------------------------------------------------
// Хост-тесты: парсер + валидатор.
// ---------------------------------------------------------------------------

test "manifest: init с видом и отложенным устройством" {
    var buf: [8]Request = undefined;
    const m = try parse(
        \\type init
        \\request badge 1 rw
        \\request device net0 rw
        \\priority 10
    , buf[0..]);
    try std.testing.expectEqual(Kind.init, m.kind);
    try std.testing.expectEqual(@as(u64, 10), m.priority);
    try std.testing.expectEqual(@as(usize, 2), m.requests.len);
    try std.testing.expectEqual(@as(?u64, bootinfo.BADGE_FB), m.requests[0].badge);
    try std.testing.expectEqual(@as(?u64, null), m.requests[1].badge);
    try validate(&m);
}

test "manifest: драйвер не смеет просить fb; сервис — только fb" {
    var buf: [8]Request = undefined;
    // драйвер просит fb — сверх типа.
    {
        const m = try parse(
            \\type driver
            \\request badge 1 rw
        , buf[0..]);
        try std.testing.expectError(Error.NotLegit, validate(&m));
    }
    // сервис с fb — легитимно.
    {
        const m = try parse(
            \\type service
            \\request badge 1 rw
        , buf[0..]);
        try validate(&m);
    }
    // сервис просит lapic — сверх типа.
    {
        const m = try parse(
            \\type service
            \\request badge 2 rw
        , buf[0..]);
        try std.testing.expectError(Error.NotLegit, validate(&m));
    }
    // драйверу hpet — легитимно.
    {
        const m = try parse(
            \\type driver
            \\request badge 6 r
        , buf[0..]);
        try validate(&m);
    }
}

test "manifest: «дай всё» — root, запрещён даже init" {
    var buf: [8]Request = undefined;
    try std.testing.expectError(Error.Wildcard, parse(
        \\type init
        \\request badge all rw
    , buf[0..]));
    try std.testing.expectError(Error.Wildcard, parse(
        \\type driver
        \\request device all rw
    , buf[0..]));
}

test "manifest: мусорная строка отклоняется, CR-концы строк съедаются" {
    var buf: [8]Request = undefined;
    try std.testing.expectError(Error.BadLine, parse("type init\nnonsense verb\n", buf[0..]));
    try std.testing.expectError(Error.BadLine, parse("type", buf[0..]));
    // CR LF — файл мог приехать из DOS-мира.
    const m = try parse("type init\r\nrequest badge 1 rw\r\n", buf[0..]);
    try std.testing.expectEqual(@as(usize, 1), m.requests.len);
}

test "manifest: пустой манифест — сервис без запросов, валиден" {
    var buf: [8]Request = undefined;
    const m = try parse("", buf[0..]);
    try std.testing.expectEqual(Kind.service, m.kind);
    try std.testing.expectEqual(@as(usize, 0), m.requests.len);
    try validate(&m);
}
