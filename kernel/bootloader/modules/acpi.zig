//! Минимальный парсер ACPI фиксированных таблиц (решение 2026-11-28:
//! AML на handoff мёртв, свой парсер вместо библиотеки — ~200 строк).
//! RSDP (v1/v2, checksums) -> XSDT (u64) / RSDT (u32) -> MADT/HPET и платформенные таблицы.
//!
//! Философия feature-detect (правило fw.zig): корневая таблица битая ->
//! ошибка (вызывающий уйдёт в fallback-скан); битый/чужой ребёнок XSDT ->
//! пропускается; нет таблицы -> поле 0 (контракт BootInfo v2).
//!
//! Два пути:
//!  * `parseAt` — чистая функция, хост-тестируется на фикстурах;
//!  * `scanLowMemory` — ТОЛЬКО UEFI/QEMU: скан EBDA (word 0x40E) и
//!    0xE0000-0xFFFFF, когда прошивка не отдала RSDP через config table
//!    (U-Boot-случай). На хосте эти адреса не маплены — не тестировать!
//!
//! SAFETY: физадреса читаются напрямую — загрузчик в identity map
//! UEFI-фазы; ядро получает результат через BootInfo (физадреса полей).

const std = @import("std");
const bootinfo = @import("../core/bootinfo.zig");

pub const ParseError = error{
    /// Адрес 0 или не выровнен на 8.
    BadAddress,
    /// Сигнатура не "RSD PTR ".
    BadSignature,
    /// Контрольная сумма (RSDP или корневой SDT) не сходится.
    BadChecksum,
    /// Блоков IOMMU больше, чем места под них.
    NoSpaceLeft,
};

/// Спан ACPI-таблицы (для BootResourceTable): физадрес заголовка и длина
/// по полю length. Юзерспейс мапит таблицы капами (badge ACPI) — обход
/// RSDP -> XSDT -> DSDT/… без новых сисколлов.
pub const TableSpan = struct {
    phys: u64 = 0,
    len: u64 = 0,
};

/// Буфер спанов таблиц: корень (XSDT/RSDT) + дети. OVMF — ~10; 32 — с запасом.
pub const MAX_TABLES = 32;
/// Блоков IOMMU, чьи регистры попадают в окно ядра.
pub const MAX_IOMMU = 24;

/// Факты FADT, нужные платформенным записям (без AML: только
/// фиксированные поля + `\_S5` из DSDT поиском по байтам — временная
/// замена интерпретатору до AML-сервера).
pub const Fadt = struct {
    present: bool = false,
    /// ISA-линия SCI (до override MADT).
    sci_irq: u16 = 0,
    /// Порты PM1a/PM1b control (SystemIO; 0 — нет) и длина блока.
    pm1a_cnt: u64 = 0,
    pm1b_cnt: u64 = 0,
    pm1_cnt_len: u8 = 0,
    /// Регистр сброса (только SystemIO; 0 — нет/не поддержан).
    reset_port: u64 = 0,
    reset_value: u8 = 0,
    /// Индекс регистра века в CMOS (0 — нет).
    century: u8 = 0,
    /// IAPC_BOOT_ARCH (бит 1 — 8042, бит 5 — CMOS RTC отсутствует).
    boot_arch: u16 = 0,
    /// DSDT (физадрес; 0 — нет) и SLP_TYPa/b состояния S5.
    dsdt: u64 = 0,
    s5: ?[2]u8 = null,

    pub const BOOT_ARCH_8042: u16 = 1 << 1;
    pub const BOOT_ARCH_NO_CMOS_RTC: u16 = 1 << 5;

    pub fn has8042(self: Fadt) bool {
        return self.present and self.boot_arch & BOOT_ARCH_8042 != 0;
    }

    pub fn rtcPresent(self: Fadt) bool {
        return self.present and self.boot_arch & BOOT_ARCH_NO_CMOS_RTC == 0;
    }
};

/// Результат: поля BootInfo v2 (0 = таблицы нет) + список CPU.
pub const Parsed = struct {
    /// FADT ("FACP"): блок питания, RTC, DSDT.
    fadt: Fadt = .{},
    lapic_mmio: u64 = 0,
    ioapic_phys: u64 = 0,
    hpet_phys: u64 = 0,
    /// ISA IRQ0 after a MADT interrupt-source override (0 if absent).
    timer0_gsi: u32 = 0,
    /// ISA IRQ1 (клавиатура i8042) после override MADT; без override — 1.
    kbd_gsi: u32 = 1,
    cpus: []const bootinfo.CpuInfo = &.{},
    /// Включённых ядер сверх буфера: машина работает без них.
    cpus_left: usize = 0,
    /// Физадреса MMIO-регистров IOMMU-юнитов (DRHD из DMAR — VT-d;
    /// IVHD из IVRS — AMD-Vi): ядро читает их через HHDM — загрузчик
    /// обязан включить в окно (смоук 2026-11-29: запись CONTROL по
    /// незамапленной базе AMD-Vi = #PF e=0x2 в AmdVi::init).
    /// На плате с Thunderbolt их до шести, на серверной — больше.
    vtd_units: [MAX_IOMMU]u64 = @splat(0),
    n_vtd: usize = 0,
    /// Спаны валидных таблиц (корень + дети; 2026-12-02): записи
    /// BootResourceTable для юзерспейс-обхода ACPI. Битые дети не
    /// попадают (feature-detect), порядок — порядок XSDT.
    table_spans: [MAX_TABLES]TableSpan = @splat(.{}),
    n_tables: usize = 0,

    /// Запомнить блок IOMMU. IVRS описывает один и тот же блок
    /// несколькими IVHD (10h, 11h, 40h). Лишний блок — отказ: ядро
    /// упало бы на его регистрах, которых нет в окне.
    fn recordUnit(self: *Parsed, base: u64) ParseError!void {
        if (base == 0 or std.mem.indexOfScalar(u64, self.vtd_units[0..self.n_vtd], base) != null) return;
        if (self.n_vtd == self.vtd_units.len) return error.NoSpaceLeft;
        self.vtd_units[self.n_vtd] = base;
        self.n_vtd += 1;
    }

    /// Запомнить спан таблицы (переполнение — тихий срез: таблицы
    /// сверх буфера не выдаются, discovery не ломается).
    fn recordTable(self: *Parsed, phys: u64, len: u64) void {
        if (self.n_tables >= self.table_spans.len) return;
        self.table_spans[self.n_tables] = .{ .phys = phys, .len = len };
        self.n_tables += 1;
    }
};

const Rsdp = extern struct {
    signature: [8]u8,
    checksum: u8,
    oem_id: [6]u8,
    revision: u8,
    rsdt_address: u32,
    length: u32,
    xsdt_address: u64,
    extended_checksum: u8,
    reserved: [3]u8,
};

const SDT_HDR_LEN = 36;

const SdtHeader = extern struct {
    signature: [4]u8,
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [6]u8,
    oem_table_id: [8]u8,
    oem_revision: u32,
    creator_id: u32,
    creator_revision: u32,
};

inline fn rd(base: usize, off: usize, comptime T: type) T {
    return std.mem.readInt(T, @as(*const [@sizeOf(T)]u8, @ptrFromInt(base + off)), .little);
}

inline fn sum8(bytes: []const u8) u8 {
    var s: u8 = 0;
    for (bytes) |b| s +%= b;
    return s;
}

/// Распарсить RSDP по физадресу и пройти корневую таблицу.
pub fn parseAt(rsdp_phys: u64, cpus_buf: []bootinfo.CpuInfo) ParseError!Parsed {
    // OVMF config table отдаёт 4-выровненный RSDP — читаем побайтово
    // (rd() не требует выравнивания), валиден >= 4.
    if (rsdp_phys == 0 or rsdp_phys % 4 != 0) return error.BadAddress;
    const base: usize = @intCast(rsdp_phys);
    const bytes: [*]const u8 = @ptrFromInt(base);

    if (!std.mem.eql(u8, bytes[0..8], "RSD PTR ")) return error.BadSignature;
    // v1-checksum: первые 20 байт.
    if (sum8(bytes[0..20]) != 0) return error.BadChecksum;

    var out = Parsed{};
    const revision = bytes[15];
    const xsdt = rd(base, 24, u64);
    const rsdt: u64 = rd(base, 16, u32);

    if (revision >= 2) {
        // v2: длина и расширенная checksum обязательны.
        const length = rd(base, 20, u32);
        if (length != 36) return error.BadChecksum;
        if (sum8(bytes[0..36]) != 0) return error.BadChecksum;
    }

    if (revision >= 2 and xsdt != 0) {
        try walkRoot(xsdt, true, cpus_buf, &out);
    } else if (rsdt != 0) {
        // v1 (или v2 без XSDT): RSDT с 32-битными указателями.
        try walkRoot(rsdt, false, cpus_buf, &out);
    }
    return out;
}

/// Корневая таблица (XSDT/RSDT): checksum по length, дети — по сигнатурам.
fn walkRoot(root_phys: u64, wide: bool, cpus_buf: []bootinfo.CpuInfo, out: *Parsed) ParseError!void {
    const root: usize = @intCast(root_phys);
    const hdr_len = rd(root, 4, u32);
    if (hdr_len < SDT_HDR_LEN) return error.BadChecksum;
    const root_bytes: [*]const u8 = @ptrFromInt(root);
    if (sum8(root_bytes[0..hdr_len]) != 0) return error.BadChecksum;

    // Корень — тоже таблица для юзерспейса: без неё обход RSDP->XSDT
    // упирается в незамапленный XSDT (спан выдаётся только здесь).
    out.recordTable(root_phys, hdr_len);

    const entry_size: usize = if (wide) 8 else 4;
    var pos = root + SDT_HDR_LEN;
    const end = root + hdr_len;
    while (pos + entry_size <= end) : (pos += entry_size) {
        const child: u64 = if (wide) rd(pos, 0, u64) else rd(pos, 0, u32);
        if (child == 0) continue;
        const c: usize = @intCast(child);
        if (c % 4 != 0) continue; // битый указатель — пропустить
        const cbytes: [*]const u8 = @ptrFromInt(c);
        const clen = rd(c, 4, u32);
        if (clen < SDT_HDR_LEN) continue;
        // Битый ребёнок не роняет discovery — пропускаем (фича-детект).
        if (sum8(cbytes[0..clen]) != 0) continue;

        // Валидный ребёнок — спан в BootResourceTable (DSDT/SSDT тоже:
        // AML-интерпретатору юзерспейса они понадобятся, парсер их не ест).
        out.recordTable(child, clen);

        const sig = cbytes[0..4];
        if (std.mem.eql(u8, sig, "APIC")) {
            try parseMadt(c, cpus_buf, out);
        } else if (std.mem.eql(u8, sig, "HPET")) {
            // Generic address: space/width/offset/access @36..40, address @44.
            const addr = rd(c, 44, u64);
            if (addr != 0) out.hpet_phys = addr;
        } else if (std.mem.eql(u8, sig, "DMAR")) {
            // Заголовок DMAR @48 — цепочка remapping-структур.
            // DRHD (тип 0): flags u8 @4, size u8 @5, segment u16 @6,
            // register_base u64 @8 от начала структуры.
            var dpos = c + 48;
            const dend = c + clen;
            while (dpos + 16 <= dend) {
                const stype = rd(dpos, 0, u8);
                const slen = rd(dpos, 2, u16);
                if (slen < 16 or dpos + slen > dend) break;
                if (stype == 0) {
                    try out.recordUnit(rd(dpos, 8, u64));
                }
                dpos += slen;
            }
        } else if (std.mem.eql(u8, sig, "FACP")) {
            parseFadt(c, clen, out);
        } else if (std.mem.eql(u8, sig, "IVRS")) {
            // IVHD (типы 10h/11h/40h): база MMIO @8 — та же роль, что
            // DRHD для VT-d (регистровый блок в HHDM-окно ядра).
            // Заголовок IVRS: 36 SDT + IVinfo u32 + reserved u64 = 48
            // до первого IVHD (смоук 2026-11-29: старт с 36 читал
            // IVinfo как длину — blen=0, цикл молча выходил).
            var ipos = c + 48;
            const iend = c + clen;
            while (ipos + 24 <= iend) {
                const btype = rd(ipos, 0, u8);
                const blen = rd(ipos, 2, u16);
                if (blen < 24 or ipos + blen > iend) break;
                if (btype == 0x10 or btype == 0x11 or btype == 0x40) {
                    try out.recordUnit(rd(ipos, 8, u64));
                }
                ipos += blen;
            }
        }
    }
}

/// Адрес SystemIO-регистра FADT: X_-поле (GAS, space 1) при наличии,
/// иначе 32-битное legacy-поле.
fn fadtIo(c: usize, len: usize, x_off: usize, legacy_off: usize) u64 {
    if (len >= x_off + 12 and rd(c, x_off, u8) == 1) {
        const a = rd(c, x_off + 4, u64);
        if (a != 0) return a;
    }
    if (len >= legacy_off + 4) return rd(c, legacy_off, u32);
    return 0;
}

/// FADT: поля по смещениям ACPI 6.x (короткие ревизии — по длине).
fn parseFadt(c: usize, clen: u32, out: *Parsed) void {
    const len: usize = clen;
    if (len < 116) return; // ACPI 1.0 FADT — минимум 116 байт
    var f = Fadt{ .present = true };
    f.sci_irq = rd(c, 46, u16);
    f.pm1a_cnt = fadtIo(c, len, 172, 64);
    f.pm1b_cnt = fadtIo(c, len, 184, 68);
    f.pm1_cnt_len = rd(c, 89, u8);
    f.century = rd(c, 108, u8);
    f.boot_arch = rd(c, 109, u16);
    // RESET_REG (GAS @116) + RESET_VALUE @128, флаг RESET_REG_SUP (бит 10).
    if (len >= 129 and rd(c, 112, u32) & (1 << 10) != 0 and rd(c, 116, u8) == 1) {
        f.reset_port = rd(c, 120, u64);
        f.reset_value = rd(c, 128, u8);
    }
    // FACS: X_FIRMWARE_CTRL @132 (если есть), иначе FIRMWARE_CTRL @36.
    // В XSDT не перечислен, но нужен uACPI (Global Lock / waking vector).
    var facs: u64 = 0;
    if (len >= 140) facs = rd(c, 132, u64);
    if (facs == 0) facs = rd(c, 36, u32);
    if (facs != 0 and facs % 4 == 0) {
        const fc: usize = @intCast(facs);
        const fcbytes: [*]const u8 = @ptrFromInt(fc);
        if (std.mem.eql(u8, fcbytes[0..4], "FACS")) {
            const fclen = rd(fc, 4, u32);
            if (fclen >= 64) out.recordTable(facs, fclen);
        }
    }
    // DSDT: X_DSDT @140 (если есть), иначе DSDT @40.
    var dsdt: u64 = 0;
    if (len >= 148) dsdt = rd(c, 140, u64);
    if (dsdt == 0) dsdt = rd(c, 40, u32);
    if (dsdt != 0 and dsdt % 4 == 0) {
        const d: usize = @intCast(dsdt);
        const dbytes: [*]const u8 = @ptrFromInt(d);
        if (std.mem.eql(u8, dbytes[0..4], "DSDT")) {
            const dlen = rd(d, 4, u32);
            if (dlen >= SDT_HDR_LEN and sum8(dbytes[0..dlen]) == 0) {
                f.dsdt = dsdt;
                // DSDT в XSDT не перечислен — без этой записи AML-серверу
                // юзерспейса нечего мапить.
                out.recordTable(dsdt, dlen);
                f.s5 = findS5(dbytes[SDT_HDR_LEN..dlen]);
            }
        }
    }
    out.fadt = f;
}

/// `Name (_S5, Package () { SLP_TYPa, SLP_TYPb, … })` — поиск по байтам
/// AML без интерпретатора: NameOp (0x08, опционально `\`), "_S5_",
/// PackageOp (0x12), PkgLength, NumElements, два элемента — BytePrefix
/// (0x0A) + байт, ZeroOp (0x00) или OneOp (0x01). Другие формы (метод,
/// условное определение) — null: честное «не найдено».
pub fn findS5(aml: []const u8) ?[2]u8 {
    var i: usize = 0;
    while (i + 4 <= aml.len) : (i += 1) {
        if (!std.mem.eql(u8, aml[i .. i + 4], "_S5_")) continue;
        const named = (i >= 1 and aml[i - 1] == 0x08) or
            (i >= 2 and aml[i - 1] == '\\' and aml[i - 2] == 0x08);
        if (!named) continue;
        var p = i + 4;
        if (p >= aml.len or aml[p] != 0x12) continue;
        p += 1;
        if (p >= aml.len) return null;
        p += 1 + (aml[p] >> 6); // PkgLength: старшие 2 бита — число доп. байт
        p += 1; // NumElements
        var vals: [2]u8 = undefined;
        for (&vals) |*v| {
            if (p >= aml.len) return null;
            switch (aml[p]) {
                0x0A => {
                    if (p + 1 >= aml.len) return null;
                    v.* = aml[p + 1];
                    p += 2;
                },
                0x00, 0x01 => {
                    v.* = aml[p];
                    p += 1;
                },
                else => return null,
            }
        }
        return vals;
    }
    return null;
}

/// MADT (сигнатура "APIC"): LAPIC-MMIO из заголовка, enabled-ядра (типы
/// 0 и 9), IO-APIC линий ISA (тип 1) и override линии ISA IRQ0 (тип 2).
fn parseMadt(base: usize, cpus_buf: []bootinfo.CpuInfo, out: *Parsed) ParseError!void {
    // Заголовок MADT: local_apic_address u32 @36, flags u32 @40.
    const lapic = rd(base, 36, u32);
    if (lapic != 0) out.lapic_mmio = lapic;

    var pos = base + 44;
    const end = base + rd(base, 4, u32);
    var n: usize = 0;
    var ioapic_gsi: u32 = 0;
    while (pos + 2 <= end) {
        const etype = rd(pos, 0, u8);
        const elen = rd(pos, 1, u8);
        if (elen < 2 or pos + elen > end) break; // битая запись — стоп
        if (etype == 0 and elen >= 8) {
            // Processor Local APIC: acpi_id @2, apic_id @3, flags @4.
            // Номер 0xFF — «всем сразу», а не ядро; прошивки пишут его в
            // запасные записи.
            const id = rd(pos, 3, u8);
            if (rd(pos, 4, u32) & 1 != 0 and id != 0xFF) addCpu(cpus_buf, &n, id, out);
        } else if (etype == 9 and elen >= 16) {
            // Processor Local x2APIC: x2apic_id @4, flags @8. Ядра с
            // номером от 255 есть только здесь, прочие — где угодно.
            const id = rd(pos, 4, u32);
            if (rd(pos, 8, u32) & 1 != 0 and id != 0xFFFF_FFFF) addCpu(cpus_buf, &n, id, out);
        } else if (etype == 1 and elen >= 12) {
            // IO APIC: id @2, reserved @3, address @4, gsi_base @8. Ядру
            // нужен тот, на котором линии ISA и SCI: он не всегда первый.
            const addr = rd(pos, 4, u32);
            const gsi = rd(pos, 8, u32);
            if (addr != 0 and (out.ioapic_phys == 0 or gsi < ioapic_gsi)) {
                out.ioapic_phys = addr;
                ioapic_gsi = gsi;
            }
        } else if (etype == 2 and elen >= 10) {
            // Bus 0 = ISA; HPET legacy replacement timer 0 uses IRQ0.
            if (rd(pos, 2, u8) == 0 and rd(pos, 3, u8) == 0)
                out.timer0_gsi = rd(pos, 4, u32);
            if (rd(pos, 2, u8) == 0 and rd(pos, 3, u8) == 1)
                out.kbd_gsi = rd(pos, 4, u32);
        }
        pos += elen;
    }
    out.cpus = cpus_buf[0..n];
}

/// Ядро, о котором таблица сказала дважды (типы 0 и 9), — одно. Ядра
/// сверх буфера только считаются: 128-поточная машина обязана загрузиться
/// на стольких, сколько умеет ядро системы.
fn addCpu(cpus: []bootinfo.CpuInfo, n: *usize, apic_id: u64, out: *Parsed) void {
    for (cpus[0..n.*]) |c| if (c.apic_id == apic_id) return;
    if (n.* == cpus.len) {
        out.cpus_left += 1;
        return;
    }
    cpus[n.*] = .{ .id = n.*, .apic_id = apic_id };
    n.* += 1;
}

/// Логический CPU 0 — тот, что исполняется сейчас: порядок MADT этого не
/// обещает, а при обрезке списка его могло там и не оказаться. Возвращает
/// число ядер в `cpus`.
pub fn bspFirst(cpus: []bootinfo.CpuInfo, found: usize, bsp: u64) usize {
    var n = found;
    const at = for (cpus[0..n], 0..) |c, i| {
        if (c.apic_id == bsp) break i;
    } else blk: {
        if (n < cpus.len) n += 1;
        cpus[n - 1] = .{ .id = n - 1, .apic_id = bsp };
        break :blk n - 1;
    };
    std.mem.swap(u64, &cpus[at].apic_id, &cpus[0].apic_id);
    return n;
}

/// Fallback-дискавери RSDP (когда config table пуст): EBDA по word 0x40E,
/// затем классический скан 0xE0000-0xFFFFF с шагом 16.
/// ТОЛЬКО UEFI/QEMU: на хосте эти адреса не маплены.
pub fn scanLowMemory(cpus_buf: []bootinfo.CpuInfo) ?Parsed {
    const ebda: u64 = @as(u64, rd(0x40E, 0, u16)) << 4;
    if (ebda != 0) {
        if (scanRange(ebda, ebda + 0x400, cpus_buf)) |p| return p;
    }
    if (scanRange(0xE0000, 0x100000, cpus_buf)) |p| return p;
    return null;
}

fn scanRange(start: u64, end: u64, cpus_buf: []bootinfo.CpuInfo) ?Parsed {
    var a = (start + 0xF) & ~@as(u64, 0xF);
    while (a + 36 <= end) : (a += 16) {
        const p = parseAt(a, cpus_buf) catch continue;
        return p;
    }
    return null;
}

// ---------------------------------------------------------------------------
// Хост-тесты: фикстуры собираются в памяти, указатели в XSDT — реальные
// адреса тестовых массивов (identity map не нужен).
// ---------------------------------------------------------------------------

fn buildTable(sig: *const [4]u8, body: []const u8, buf: []u8) []u8 {
    const total = SDT_HDR_LEN + body.len;
    const out = buf[0..total];
    @memset(out, 0);
    @memcpy(out[0..4], sig);
    std.mem.writeInt(u32, out[4..8], @intCast(total), .little);
    out[8] = 1; // revision
    @memcpy(out[SDT_HDR_LEN..], body);
    out[9] = 0 -% sum8(out); // checksum по length байтам
    return out;
}

fn buildXsdt(children: []const usize, buf: []u8) []u8 {
    const total = SDT_HDR_LEN + children.len * 8;
    const out = buf[0..total];
    @memset(out, 0);
    @memcpy(out[0..4], "XSDT");
    std.mem.writeInt(u32, out[4..8], @intCast(total), .little);
    out[8] = 1;
    for (children, 0..) |p, i| std.mem.writeInt(u64, out[SDT_HDR_LEN + i * 8 ..][0..8], p, .little);
    out[9] = 0 -% sum8(out);
    return out;
}

fn buildRsdt(children: []const usize, buf: []u8) []u8 {
    const total = SDT_HDR_LEN + children.len * 4;
    const out = buf[0..total];
    @memset(out, 0);
    @memcpy(out[0..4], "RSDT");
    std.mem.writeInt(u32, out[4..8], @intCast(total), .little);
    out[8] = 1;
    for (children, 0..) |p, i| std.mem.writeInt(u32, out[SDT_HDR_LEN + i * 4 ..][0..4], @intCast(p), .little);
    out[9] = 0 -% sum8(out);
    return out;
}

fn buildRsdpV2(xsdt: usize, buf: []u8) []u8 {
    const out = buf[0..36];
    @memset(out, 0);
    @memcpy(out[0..8], "RSD PTR ");
    out[15] = 2;
    std.mem.writeInt(u32, out[20..24], 36, .little);
    std.mem.writeInt(u64, out[24..32], xsdt, .little);
    out[8] = 0 -% sum8(out[0..20]);
    out[32] = 0 -% sum8(out[0..36]);
    return out;
}

fn buildRsdpV1(rsdt: usize, buf: []u8) []u8 {
    const out = buf[0..20];
    @memset(out, 0);
    @memcpy(out[0..8], "RSD PTR ");
    out[15] = 1;
    std.mem.writeInt(u32, out[16..20], @intCast(rsdt), .little);
    out[8] = 0 -% sum8(out[0..20]);
    return out;
}

fn w32(buf: []u8, off: usize, v: u32) usize {
    std.mem.writeInt(u32, buf[off..][0..4], v, .little);
    return off + 4;
}

fn put(buf: []u8, off: usize, bytes: []const u8) usize {
    @memcpy(buf[off..][0..bytes.len], bytes);
    return off + bytes.len;
}

test "v2: XSDT -> MADT/HPET/MCFG, enabled-ядра" {
    var madt_buf: [256]u8 align(8) = undefined;
    var hpet_buf: [64]u8 align(8) = undefined;
    var mcfg_buf: [64]u8 align(8) = undefined;
    var xsdt_buf: [128]u8 align(8) = undefined;
    var rsdp_buf: [36]u8 align(8) = undefined;
    var cpus: [8]bootinfo.CpuInfo = undefined;

    // MADT: LAPIC-MMIO + IO-APIC + 2 enabled + 1 disabled.
    var madt_body: [64]u8 = undefined;
    var w: usize = 0;
    w = w32(&madt_body, w, 0xFEE0_0000);
    w = w32(&madt_body, w, 0);
    w = put(&madt_body, w, &[_]u8{ 0, 8, 0, 0 } ++ std.mem.toBytes(@as(u32, 1)));
    w = put(&madt_body, w, &[_]u8{ 1, 12, 2, 0 } ++ std.mem.toBytes(@as(u32, 0xFEC0_0000)) ++ std.mem.toBytes(@as(u32, 0)));
    w = put(&madt_body, w, &[_]u8{ 2, 10, 0, 0 } ++ std.mem.toBytes(@as(u32, 7)) ++ std.mem.toBytes(@as(u16, 0)));
    w = put(&madt_body, w, &[_]u8{ 0, 8, 1, 7 } ++ std.mem.toBytes(@as(u32, 0)));
    const madt = buildTable("APIC", madt_body[0..w], &madt_buf);

    var hpet_body: [16]u8 = undefined;
    var w2: usize = 0;
    w2 = w32(&hpet_body, w2, 0x8086_A201);
    hpet_body[4] = 0; // space: memory
    hpet_body[5] = 64; // bit width
    hpet_body[6] = 0;
    hpet_body[7] = 0;
    std.mem.writeInt(u64, hpet_body[8..16], 0xFED0_0000, .little);
    const hpet = buildTable("HPET", &hpet_body, &hpet_buf);

    var mcfg_body: [20]u8 = undefined;
    @memset(&mcfg_body, 0);
    std.mem.writeInt(u64, mcfg_body[8..16], 0xE000_0000, .little);
    mcfg_body[16] = 0; // bus_start
    mcfg_body[17] = 0xFF; // bus_end
    mcfg_body[19] = 0xFF;
    const mcfg = buildTable("MCFG", &mcfg_body, &mcfg_buf);

    const xsdt = buildXsdt(&.{ @intFromPtr(madt.ptr), @intFromPtr(hpet.ptr), @intFromPtr(mcfg.ptr) }, &xsdt_buf);
    const rsdp = buildRsdpV2(@intFromPtr(xsdt.ptr), &rsdp_buf);

    const parsed = try parseAt(@intFromPtr(rsdp.ptr), &cpus);
    try std.testing.expectEqual(@as(u64, 0xFEE0_0000), parsed.lapic_mmio);
    try std.testing.expectEqual(@as(u64, 0xFEC0_0000), parsed.ioapic_phys);
    try std.testing.expectEqual(@as(u64, 0xFED0_0000), parsed.hpet_phys);
    try std.testing.expectEqual(@as(u32, 7), parsed.timer0_gsi);
    // disabled-ядро (apic_id=7) пропущено, id — индекс по порядку.
    try std.testing.expectEqual(@as(usize, 1), parsed.cpus.len);
    try std.testing.expectEqual(@as(u64, 0), parsed.cpus[0].apic_id);
    // Спаны таблиц: корень + все валидные дети (в порядке XSDT).
    try std.testing.expectEqual(@as(usize, 4), parsed.n_tables);
    try std.testing.expectEqual(@as(u64, @intFromPtr(xsdt.ptr)), parsed.table_spans[0].phys);
    try std.testing.expectEqual(@as(u64, xsdt.len), parsed.table_spans[0].len);
    for ([_]struct { i: usize, p: []const u8 }{
        .{ .i = 1, .p = madt },
        .{ .i = 2, .p = hpet },
        .{ .i = 3, .p = mcfg },
    }) |t| {
        try std.testing.expectEqual(@as(u64, @intFromPtr(t.p.ptr)), parsed.table_spans[t.i].phys);
        try std.testing.expectEqual(@as(u64, t.p.len), parsed.table_spans[t.i].len);
    }
}

test "v1: RSDT с 32-битными указателями" {
    // u32-указатели RSDT обязаны быть < 4 ГиБ: на хосте просим mmap
    // низкую страницу; среда не дала — пропускаем тест.
    const low = std.posix.mmap(
        @ptrFromInt(0x2000_0000),
        0x1000,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    ) catch return error.SkipZigTest;
    defer std.posix.munmap(low);
    if (@intFromPtr(low.ptr) + 0x1000 > 0x1_0000_0000) return error.SkipZigTest;

    var cpus: [4]bootinfo.CpuInfo = undefined;

    var madt_body: [16]u8 = undefined;
    var w: usize = 0;
    w = w32(&madt_body, w, 0xFEE0_0000);
    w = w32(&madt_body, w, 0);
    w = put(&madt_body, w, &[_]u8{ 0, 8, 0, 2 } ++ std.mem.toBytes(@as(u32, 1)));

    const low_buf: []u8 = @as([*]u8, @ptrCast(low.ptr))[0..0x1000];
    const madt = buildTable("APIC", madt_body[0..w], low_buf);
    const rsdt = buildRsdt(&.{@intFromPtr(madt.ptr)}, low_buf[0x400..]);
    const rsdp = buildRsdpV1(@intFromPtr(rsdt.ptr), low_buf[0x800..]);

    const parsed = try parseAt(@intFromPtr(rsdp.ptr), &cpus);
    try std.testing.expectEqual(@as(u64, 0xFEE0_0000), parsed.lapic_mmio);
    try std.testing.expectEqual(@as(usize, 1), parsed.cpus.len);
    try std.testing.expectEqual(@as(u64, 2), parsed.cpus[0].apic_id);
    try std.testing.expectEqual(@as(u64, 0), parsed.hpet_phys);
}

test "битая checksum RSDP -> BadChecksum" {
    var rsdp_buf: [36]u8 align(8) = undefined;
    var xsdt_buf: [64]u8 align(8) = undefined;
    const xsdt = buildXsdt(&.{}, &xsdt_buf);
    const rsdp = buildRsdpV2(@intFromPtr(xsdt.ptr), &rsdp_buf);
    rsdp[10] ^= 0xFF; // oem_id
    try std.testing.expectError(error.BadChecksum, parseAt(@intFromPtr(rsdp.ptr), &.{}));
}

test "нет таблиц: поля 0; малый cpus_buf — лишние ядра только посчитаны" {
    var madt_buf: [128]u8 align(8) = undefined;
    var xsdt_buf: [64]u8 align(8) = undefined;
    var rsdp_buf: [36]u8 align(8) = undefined;
    var cpus: [4]bootinfo.CpuInfo = undefined;

    // MADT без IO-APIC, без LAPIC-адреса, 2 enabled.
    var madt_body: [24]u8 = undefined;
    @memset(&madt_body, 0);
    var w: usize = 0;
    w = w32(&madt_body, w, 0); // local apic address = 0
    w = w32(&madt_body, w, 0);
    w = put(&madt_body, w, &[_]u8{ 0, 8, 0, 0 } ++ std.mem.toBytes(@as(u32, 1)));
    w = put(&madt_body, w, &[_]u8{ 0, 8, 0, 3 } ++ std.mem.toBytes(@as(u32, 1)));
    const madt = buildTable("APIC", &madt_body, &madt_buf);
    const xsdt = buildXsdt(&.{@intFromPtr(madt.ptr)}, &xsdt_buf);
    const rsdp = buildRsdpV2(@intFromPtr(xsdt.ptr), &rsdp_buf);

    const parsed = try parseAt(@intFromPtr(rsdp.ptr), &cpus);
    try std.testing.expectEqual(@as(u64, 0), parsed.lapic_mmio);
    try std.testing.expectEqual(@as(u64, 0), parsed.ioapic_phys);
    try std.testing.expectEqual(@as(u64, 0), parsed.hpet_phys);
    try std.testing.expectEqual(@as(usize, 2), parsed.cpus.len);

    // Места на одно ядро: второе посчитано, но загрузке не мешает.
    var one: [1]bootinfo.CpuInfo = undefined;
    const cut = try parseAt(@intFromPtr(rsdp.ptr), &one);
    try std.testing.expectEqual(@as(usize, 1), cut.cpus.len);
    try std.testing.expectEqual(@as(usize, 1), cut.cpus_left);
}

test "логический CPU 0 — BSP, где бы таблица его ни назвала" {
    const ids = struct {
        fn of(cpus: []const bootinfo.CpuInfo, out: []u64) []u64 {
            for (cpus, 0..) |c, i| {
                std.debug.assert(c.id == i);
                out[i] = c.apic_id;
            }
            return out[0..cpus.len];
        }
    }.of;
    var out: [4]u64 = undefined;
    var cpus: [4]bootinfo.CpuInfo = undefined;
    for ([_]u64{ 0, 1, 4 }, 0..) |id, i| cpus[i] = .{ .id = i, .apic_id = id };
    try std.testing.expectEqualSlices(u64, &.{ 4, 1, 0 }, ids(cpus[0..bspFirst(&cpus, 3, 4)], &out));
    // Не назван вовсе: добавлен; при полном списке — вместо последнего.
    try std.testing.expectEqualSlices(u64, &.{ 9, 1, 0, 4 }, ids(cpus[0..bspFirst(&cpus, 3, 9)], &out));
    try std.testing.expectEqualSlices(u64, &.{ 7, 1, 0, 9 }, ids(cpus[0..bspFirst(&cpus, 4, 7)], &out));
    try std.testing.expectEqualSlices(u64, &.{5}, ids(cpus[0..bspFirst(&cpus, 0, 5)], &out));
}

test "MADT: ядра x2APIC и IO-APIC линий ISA" {
    var madt_buf: [256]u8 align(8) = undefined;
    var xsdt_buf: [64]u8 align(8) = undefined;
    var rsdp_buf: [36]u8 align(8) = undefined;
    var cpus: [8]bootinfo.CpuInfo = undefined;
    const u32b = struct {
        fn f(v: u32) [4]u8 {
            return std.mem.toBytes(v);
        }
    }.f;

    var body: [128]u8 = undefined;
    var w: usize = 0;
    w = w32(&body, w, 0xFEE0_0000);
    w = w32(&body, w, 0);
    w = put(&body, w, &[_]u8{ 0, 8, 0, 4 } ++ u32b(1));
    // Второй IO-APIC назван первым.
    w = put(&body, w, &[_]u8{ 1, 12, 9, 0 } ++ u32b(0xFEC0_1000) ++ u32b(24));
    w = put(&body, w, &[_]u8{ 1, 12, 2, 0 } ++ u32b(0xFEC0_0000) ++ u32b(0));
    w = put(&body, w, &[_]u8{ 9, 16, 0, 0 } ++ u32b(4) ++ u32b(1) ++ u32b(0)); // то же ядро
    w = put(&body, w, &[_]u8{ 9, 16, 0, 0 } ++ u32b(0x102) ++ u32b(1) ++ u32b(1));
    w = put(&body, w, &[_]u8{ 9, 16, 0, 0 } ++ u32b(0x104) ++ u32b(0) ++ u32b(2)); // выключено
    w = put(&body, w, &[_]u8{ 0, 8, 7, 0xFF } ++ u32b(1)); // «всем», а не ядро
    w = put(&body, w, &[_]u8{ 9, 16, 0, 0 } ++ u32b(0xFFFF_FFFF) ++ u32b(1) ++ u32b(3));
    const madt = buildTable("APIC", body[0..w], &madt_buf);
    const xsdt = buildXsdt(&.{@intFromPtr(madt.ptr)}, &xsdt_buf);
    const rsdp = buildRsdpV2(@intFromPtr(xsdt.ptr), &rsdp_buf);

    const p = try parseAt(@intFromPtr(rsdp.ptr), &cpus);
    try std.testing.expectEqual(@as(u64, 0xFEC0_0000), p.ioapic_phys);
    try std.testing.expectEqual(@as(usize, 2), p.cpus.len);
    try std.testing.expectEqual(@as(u64, 4), p.cpus[0].apic_id);
    try std.testing.expectEqual(@as(u64, 0x102), p.cpus[1].apic_id);
    try std.testing.expectEqual(@as(u64, 1), p.cpus[1].id);
}

test "блоки IOMMU: все, каждый один раз, лишний — отказ" {
    var dmar_buf: [512]u8 align(8) = undefined;
    var xsdt_buf: [64]u8 align(8) = undefined;
    var rsdp_buf: [36]u8 align(8) = undefined;
    var cpus: [1]bootinfo.CpuInfo = undefined;
    for ([_]struct { n: usize, ok: bool }{ .{ .n = 6, .ok = true }, .{ .n = MAX_IOMMU + 1, .ok = false } }) |c| {
        // Заголовок DMAR после SDT — 12 байт; DRHD — 16, база @8.
        var body: [12 + (MAX_IOMMU + 2) * 16]u8 = @splat(0);
        for (0..c.n + 1) |i| {
            const d = body[12 + i * 16 ..][0..16];
            std.mem.writeInt(u16, d[2..4], 16, .little);
            // Последняя запись повторяет первую.
            std.mem.writeInt(u64, d[8..16], 0xFED9_0000 + (i % c.n) * 0x1000, .little);
        }
        const dmar = buildTable("DMAR", body[0 .. 12 + (c.n + 1) * 16], &dmar_buf);
        const xsdt = buildXsdt(&.{@intFromPtr(dmar.ptr)}, &xsdt_buf);
        const rsdp = buildRsdpV2(@intFromPtr(xsdt.ptr), &rsdp_buf);
        const r = parseAt(@intFromPtr(rsdp.ptr), &cpus);
        if (!c.ok) {
            try std.testing.expectError(error.NoSpaceLeft, r);
            continue;
        }
        const p = try r;
        try std.testing.expectEqual(c.n, p.n_vtd);
        for (p.vtd_units[0..p.n_vtd], 0..) |base, i|
            try std.testing.expectEqual(@as(u64, 0xFED9_0000 + i * 0x1000), base);
    }
}

test "findS5: формы Package и отказы" {
    // Name(\_S5, Package(4){0x05, Zero, Zero, Zero}) — с корневым префиксом.
    const a = [_]u8{ 0x10, 0x08, '\\', '_', 'S', '5', '_', 0x12, 0x0A, 0x04, 0x0A, 0x05, 0x00, 0x00, 0x00 };
    try std.testing.expectEqual([2]u8{ 5, 0 }, findS5(&a).?);
    // Name(_S5_, Package(2){One, 0x07}) — без префикса.
    const b = [_]u8{ 0x08, '_', 'S', '5', '_', 0x12, 0x06, 0x02, 0x01, 0x0A, 0x07 };
    try std.testing.expectEqual([2]u8{ 1, 7 }, findS5(&b).?);
    // Строка "_S5_" не после NameOp (ссылка из метода) — пропуск.
    const c = [_]u8{ 0x70, '_', 'S', '5', '_', 0x12, 0x04, 0x02, 0x00, 0x00 };
    try std.testing.expectEqual(@as(?[2]u8, null), findS5(&c));
    // Обрезанный пакет — null, не чтение за край.
    const d = [_]u8{ 0x08, '_', 'S', '5', '_', 0x12, 0x06, 0x02, 0x0A };
    try std.testing.expectEqual(@as(?[2]u8, null), findS5(&d));
}

test "FADT: блок питания, RTC, DSDT с _S5 (q35-подобная фикстура)" {
    var dsdt_buf: [64]u8 align(8) = undefined;
    var fadt_buf: [300]u8 align(8) = undefined;
    var xsdt_buf: [64]u8 align(8) = undefined;
    var rsdp_buf: [36]u8 align(8) = undefined;
    var cpus: [4]bootinfo.CpuInfo = undefined;

    const aml = [_]u8{ 0x08, '_', 'S', '5', '_', 0x12, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00 };
    const dsdt = buildTable("DSDT", &aml, &dsdt_buf);

    // Тело FADT ACPI 6 (244 байта всего, тело — 208): смещения от начала
    // таблицы минус заголовок 36.
    var body: [244 - SDT_HDR_LEN]u8 = undefined;
    @memset(&body, 0);
    const o = SDT_HDR_LEN;
    // X_DSDT @140 (u64): хост-адрес фикстуры шире 32 бит.
    std.mem.writeInt(u64, body[140 - o ..][0..8], @intFromPtr(dsdt.ptr), .little);
    std.mem.writeInt(u16, body[46 - o ..][0..2], 9, .little); // SCI
    std.mem.writeInt(u32, body[64 - o ..][0..4], 0x604, .little); // PM1a_CNT
    body[89 - o] = 2; // PM1_CNT_LEN
    body[108 - o] = 0x32; // CENTURY
    std.mem.writeInt(u16, body[109 - o ..][0..2], 1 << 1, .little); // 8042, RTC есть
    std.mem.writeInt(u32, body[112 - o ..][0..4], 1 << 10, .little); // RESET_REG_SUP
    body[116 - o] = 1; // RESET_REG: SystemIO
    body[117 - o] = 8;
    std.mem.writeInt(u64, body[120 - o ..][0..8], 0xCF9, .little);
    body[128 - o] = 0x06; // RESET_VALUE
    // X_PM1a_CNT_BLK (GAS @172): SystemIO 0x604 — имеет приоритет.
    body[172 - o] = 1;
    body[173 - o] = 16;
    std.mem.writeInt(u64, body[176 - o ..][0..8], 0x604, .little);
    const fadt = buildTable("FACP", &body, &fadt_buf);

    const xsdt = buildXsdt(&.{@intFromPtr(fadt.ptr)}, &xsdt_buf);
    const rsdp = buildRsdpV2(@intFromPtr(xsdt.ptr), &rsdp_buf);
    const p = try parseAt(@intFromPtr(rsdp.ptr), &cpus);

    try std.testing.expect(p.fadt.present);
    try std.testing.expect(p.fadt.rtcPresent());
    try std.testing.expectEqual(@as(u16, 9), p.fadt.sci_irq);
    try std.testing.expectEqual(@as(u64, 0x604), p.fadt.pm1a_cnt);
    try std.testing.expectEqual(@as(u64, 0), p.fadt.pm1b_cnt);
    try std.testing.expectEqual(@as(u8, 2), p.fadt.pm1_cnt_len);
    try std.testing.expectEqual(@as(u64, 0xCF9), p.fadt.reset_port);
    try std.testing.expectEqual(@as(u8, 6), p.fadt.reset_value);
    try std.testing.expectEqual(@as(u8, 0x32), p.fadt.century);
    try std.testing.expectEqual([2]u8{ 0, 0 }, p.fadt.s5.?);
    // DSDT попал в спаны таблиц (XSDT, FACP, DSDT).
    try std.testing.expectEqual(@as(usize, 3), p.n_tables);
    try std.testing.expectEqual(@as(u64, @intFromPtr(dsdt.ptr)), p.table_spans[2].phys);

    // RTC «отсутствует» по IAPC_BOOT_ARCH — записи не будет.
    var f2 = p.fadt;
    f2.boot_arch |= Fadt.BOOT_ARCH_NO_CMOS_RTC;
    try std.testing.expect(!f2.rtcPresent());
}
