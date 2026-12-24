//! Оркестрация handoff-пайплайна (слой L3: сборка, никакой логики).
//!
//! Порядок (контракт памяти `bootloader`):
//!  1. memory map прошивки (firmware-слой уже классифицировал);
//!  2. ACPI: RSDP (config table) -> XSDT -> MADT/HPET, fallback-скан;
//!  3. policy -> пути;
//!  4. kernel ELF: план (контракт VMA=LMA+HHDM, символы) — HHDM сверяется;
//!  5. frames: Usable с вырезкой сегментов ядра;
//!  6. модули: план + copyIn + install (cr3), BootInfo-сегменты;
//!  7. kernel root: HHDM-окно + сегменты + identity трамплина + стеки;
//!  8. smp: трамплин-страница + blob;
//!  9. BootInfo: сборка на выделенной странице (указатели — HHDM VMA),
//!     RESERVED-учёт: consumedSpans + kernel segs + fb + trampoline;
//! 10. Handoff: entry/efi.zig делает EBS -> smp.bringUp -> jump-стаб.
//!
//! Состояние — статический PIPELINE (boot однопоточен, без heap).
//! Чистые функции (buildRegions/owned-спаны) — хост-тесты; шаги с
//! identity-доступом (copyIn, writeCode, page-маппинг) — QEMU-only.

const std = @import("std");
const bootinfo = @import("bootinfo.zig");
const log = @import("contracts/log.zig");
const firmware = @import("contracts/firmware.zig");
const policy = @import("contracts/policy.zig");
const acpi = @import("../modules/acpi.zig");
const manifest = @import("../policy/manifest.zig");
const bootpak = @import("bootpak.zig");
const elf = @import("../modules/elf.zig");
const frames = @import("../modules/frames.zig");
const paging = @import("../modules/paging.zig");
const smp = @import("../modules/smp/x86.zig");
const kernel_target = @import("../target/kernel.zig");
const modules_target = @import("../target/modules.zig");

pub const Error = error{
    /// HHDM ядра не совпал с конвенцией загрузчика.
    HhdmMismatch,
    /// BootInfo-страница: не влезли регионы/модули/cpus.
    NoSpaceLeft,
    /// Место ядра занято буфером самого загрузчика.
    KernelOverlap,
    /// Занятое загрузчиком попало в карту ядра свободным.
    OwnedUsable,
    /// v3: манифест модуля бит/сверх типа — загрузка честно отказывается.
    BadManifest,
} || frames.Error || paging.Error || kernel_target.Error || modules_target.Error || bootpak.Error;

pub const Handoff = struct {
    bootinfo_phys: u64,
    kernel_entry: u64,
    ap_entry: u64,
    kernel_cr3: u64,
    hhdm_base: u64,
    lapic_mmio: u64,
    tramp_page: u64,
    stub_phys: u64,
    stack_top_vma: u64,
    /// HPET (из ACPI): точные задержки INIT-SIPI в bringUp
    /// (0 — HPET нет: грубые циклы, как раньше).
    hpet_phys: u64,
    /// APIC ID всех ядер, `[0]` — BSP, и стеки (VMA) по их логическим
    /// номерам. После подъёма AP — `keepCpus`.
    apic_ids: []u64,
    ap_stacks_vma: []const u64,
    /// ELF ядра (буфер LoaderData): сегменты копируются на место ПОСЛЕ
    /// ExitBootServices — до него по p_paddr может жить память прошивки.
    kernel_image: []const u8,
    kernel_info: kernel_target.Info,
    framebuffer: ?bootinfo.FramebufferInfo,
};

/// Записать то, что ложится на фиксированные физадреса: образ ядра и
/// трамплин. Только после ExitBootServices.
pub fn placeFixed(h: *const Handoff) void {
    kernel_target.copyIn(h.kernel_image, h.kernel_info);
    smp.writeCode(physSlice(u8, h.tramp_page, 4096), h.tramp_page);
}

/// Оставить в BootInfo только те ядра, что есть: `ids` — их APIC ID по
/// логическим номерам. Ядро системы раздаёт задачи очередям всех ядер
/// списка. Между `smp.bringUp` и прыжком: карта прошивки ещё жива.
pub fn keepCpus(h: *const Handoff, ids: []const u64) void {
    const bi = &physSlice(bootinfo.BootInfo, h.bootinfo_phys, 1)[0];
    const cpus = physSlice(bootinfo.CpuInfo, @intFromPtr(bi.cpus_ptr) - h.hhdm_base, @intCast(bi.cpus_len));
    for (ids, 0..) |id, i| cpus[i] = .{ .id = i, .apic_id = id };
    bi.cpus_len = ids.len;
}

// --- лимиты и статическое состояние -----------------------------------------

pub const Limits = struct {
    pub const REGIONS = 64; //BootInfo-страница: регионы после сплита
    pub const FW_REGIONS = 128;
    pub const MODULES = 8;
    /// Как у ядра системы (`percpu::MAX_CPUS`): больше оно не примет.
    pub const CPUS = 64;
    // KERNEL_ELF/MODULE_ELF (статические 1 и 16 МиБ, поднимались руками
    // по мере роста srv-init) убраны 2026-12-08: ELF'ы читаются в буферы
    // прошивки ровно по размеру файла (`Firmware.loadFile`).
    pub const LOADER_SPANS = 64;
    pub const AP_STACK_PAGES: u64 = 4; // 16 КиБ на AP
    pub const HANDOFF_STACK_PAGES: u64 = 4;
    /// Таблица платформенных ресурсов с запасом для ACPI-описаний.
    pub const RES = 256;
    /// Запросов манифеста на модуль (арена пайплайна).
    pub const MANIFEST_REQS = 8;
};

var PIPELINE: Pipeline = undefined;

const Pipeline = struct {
    log: log.Log = undefined,
    fr: frames.Frames = undefined,
    paging: paging.Paging = undefined,

    regions_fw: [Limits.FW_REGIONS]bootinfo.MemoryRegion = undefined,
    cpus: [Limits.CPUS]bootinfo.CpuInfo = undefined,
    ksegs: [16]paging.LoadSeg = undefined,
    module_segs: [Limits.MODULES][16]bootinfo.SegmentInfo = undefined,
    module_lsegs: [Limits.MODULES][16]paging.LoadSeg = undefined,
    modules_meta: [Limits.MODULES]bootinfo.ModuleInfo = undefined,
    /// Карта памяти, регистры IOMMU, LAPIC, IO-APIC, HPET, фреймбуфер.
    ram_spans: [Limits.FW_REGIONS + acpi.MAX_IOMMU + 4]frames.Span = undefined,
    owned: [Limits.LOADER_SPANS]frames.Span = undefined,
    ap_ids: [Limits.CPUS]u64 = undefined,
    ap_stacks: [Limits.CPUS]u64 = undefined,
    fw_fb: ?bootinfo.FramebufferInfo = null,
    fw_rsdp: ?u64 = null,
    fw_dtb_phys: u64 = 0,
    fw_dtb_pages: u64 = 0,
    acpi_fw_spans: [64]firmware.Span = undefined,
    /// v5: boot pack — физадрес буфера прошивки (LoaderData: в карте
    /// ядра он REGION_RESERVED навсегда) и проверенная длина; 0 — нет.
    pack_phys: u64 = 0,
    pack_len: u64 = 0,

    /// v3: BootResourceTable (платформенные ресурсы).
    res: [Limits.RES]bootinfo.ResDesc = undefined,
    /// Число живых записей таблицы (заполняется фазой 2а).
    res_n: usize = 0,
    /// Манифесты: арена запросов на модуль.
    manifest_reqs: [Limits.MODULES][Limits.MANIFEST_REQS]manifest.Request = undefined,
    /// Буфер пути «<модуль>.manifest» и буфер текста манифеста.
    manifest_path_buf: [192]u8 = undefined,
    manifest_buf: [512]u8 = undefined,

    // BootInfo-страница (собирается здесь, копируется на выделенную страницу)
    bi_page: [3 * 4096]u8 align(8) = undefined,
};

/// Адрес физического x: identity в UEFI-фазе.
fn physSlice(comptime T: type, phys: u64, len: usize) []T {
    return @as([*]T, @ptrFromInt(@as(usize, @intCast(phys))))[0..len];
}


/// Путь манифеста модуля: "<путь ELF>.manifest" в буфере вызывающего.
/// Слишком длинный путь — возврат исходного (файл не найдётся — дефолт).
fn manifestPathOf(buf: []u8, path: []const u8) []const u8 {
    const suffix = ".manifest";
    if (path.len + suffix.len > buf.len) return path;
    @memcpy(buf[0..path.len], path);
    @memcpy(buf[path.len..][0..suffix.len], suffix);
    return buf[0 .. path.len + suffix.len];
}

/// Сортирует спаны по началу, выбрасывает пустые и склеивает
/// пересекающиеся и соседние. Возвращает число оставшихся спанов (они
/// лежат в начале `spans`). Окно HHDM мапится без перезаписи, поэтому
/// любое перекрытие двух спанов — `AlreadyMapped`.
fn normalizeSpans(spans: []frames.Span) usize {
    var n: usize = 0;
    for (spans) |sp| {
        if (sp.end <= sp.start) continue;
        spans[n] = sp;
        n += 1;
    }
    var i: usize = 1;
    while (i < n) : (i += 1) {
        const cur = spans[i];
        var j = i;
        while (j > 0 and spans[j - 1].start > cur.start) : (j -= 1) spans[j] = spans[j - 1];
        spans[j] = cur;
    }
    var out: usize = 0;
    for (spans[0..n]) |sp| {
        if (out > 0 and sp.start <= spans[out - 1].end) {
            if (sp.end > spans[out - 1].end) spans[out - 1].end = sp.end;
        } else {
            spans[out] = sp;
            out += 1;
        }
    }
    return out;
}

test "pipeline: normalizeSpans — порядок, перекрытия, соседи, пустые" {
    var spans = [_]frames.Span{
        .{ .start = 0x9000, .end = 0xA000 },
        .{ .start = 0x1000, .end = 0x4000 },
        .{ .start = 0x3000, .end = 0x5000 }, // перекрывает предыдущий
        .{ .start = 0x5000, .end = 0x6000 }, // сосед
        .{ .start = 0x7000, .end = 0x7000 }, // пустой
        .{ .start = 0x9800, .end = 0x9900 }, // внутри
    };
    const n = normalizeSpans(&spans);
    try std.testing.expectEqual(@as(usize, 2), n);
    try std.testing.expectEqual(@as(u64, 0x1000), spans[0].start);
    try std.testing.expectEqual(@as(u64, 0x6000), spans[0].end);
    try std.testing.expectEqual(@as(u64, 0x9000), spans[1].start);
    try std.testing.expectEqual(@as(u64, 0xA000), spans[1].end);
}

test "pipeline: manifestPathOf клеит суффикс .manifest" {
    var buf: [192]u8 = undefined;
    const p = manifestPathOf(buf[0..], "/nomad/init.elf");
    try std.testing.expectEqualStrings("/nomad/init.elf.manifest", p);
    // Переполнение — путь не меняется (файл не найдётся, дефолт).
    var long_arr: [190]u8 = undefined;
    @memset(&long_arr, '/');
    const long: []const u8 = long_arr[0..];
    var small: [100]u8 = undefined;
    try std.testing.expectEqualStrings(long, manifestPathOf(small[0..], long));
}

// --- чистая сборка регионов (host-тестируемая) -------------------------------

/// Прошивочные регионы + loader-owned спаны -> BootInfo-регионы:
/// owned-части = REGION_RESERVED, обычные conventional = USABLE,
/// прочее = RESERVED, MMIO проходит как есть.
pub fn buildRegions(
    fw: []const bootinfo.MemoryRegion,
    owned: []const frames.Span,
    out: []bootinfo.MemoryRegion,
) Error![]bootinfo.MemoryRegion {
    var n: usize = 0;
    for (fw) |r| {
        const base = r.base;
        const end = r.base + r.pages * 4096;
        if (r.kind == bootinfo.REGION_MMIO) {
            try pushRegion(out, &n, base, r.pages, bootinfo.REGION_MMIO);
            continue;
        }
        // Разрезаем по owned-спанам, слева направо.
        var cur = base;
        const rest = end;
        while (cur < rest) {
            // Ближайший по АДРЕСУ: список owned не отсортирован, а cur
            // назад не ходит — пропущенный спан ушёл бы ядру свободным.
            var next: ?frames.Span = null;
            for (owned) |o| {
                if (o.start >= rest or o.end <= cur or o.end <= o.start) continue;
                if (next == null or o.start < next.?.start) next = o;
            }
            const o = next orelse break;
            const lo = @max(cur, o.start);
            const hi = @min(rest, o.end);
            // Промежуток до owned — с исходным kind.
            if (lo > cur) try pushRegion(out, &n, cur, (lo - cur) / 4096, r.kind);
            try pushRegion(out, &n, lo, (hi - lo) / 4096, bootinfo.REGION_RESERVED);
            cur = hi;
        }
        if (cur < rest) {
            try pushRegion(out, &n, cur, (rest - cur) / 4096, r.kind);
        }
    }
    return out[0..n];
}

/// Досталась ли ядру как свободная хоть часть занятого загрузчиком
/// (стеки AP, таблицы страниц, BootInfo). Такая карта — порча памяти.
fn ownedIsUsable(regions: []const bootinfo.MemoryRegion, owned: []const frames.Span) bool {
    for (regions) |r| {
        if (r.kind != bootinfo.REGION_USABLE) continue;
        for (owned) |o| {
            if (o.start < r.base + r.pages * 4096 and r.base < o.end) return true;
        }
    }
    return false;
}

fn pushRegion(out: []bootinfo.MemoryRegion, n: *usize, base: u64, pages: u64, kind: u64) Error!void {
    if (pages == 0) return;
    if (n.* >= out.len) return error.NoSpaceLeft;
    // Слияние с предыдущим того же вида.
    if (n.* > 0) {
        const last = out[n.* - 1];
        if (last.kind == kind and last.base + last.pages * 4096 == base) {
            out[n.* - 1].pages += pages;
            return;
        }
    }
    out[n.*] = .{ .base = base, .pages = pages, .kind = kind };
    n.* += 1;
}

test "pipeline: buildRegions — owned вырезки -> RESERVED" {
    const fw = [_]bootinfo.MemoryRegion{
        .{ .base = 0x0000_0000, .pages = 0x100, .kind = bootinfo.REGION_RESERVED }, // low RAM
        .{ .base = 0x100_000, .pages = 0x400, .kind = bootinfo.REGION_USABLE }, // 4 МиБ
        .{ .base = 0xF000_0000, .pages = 0x100, .kind = bootinfo.REGION_MMIO },
    };
    // Ядро: [0x200000, 0x300000); loader-owned внутри Usable.
    const owned = [_]frames.Span{
        .{ .start = 0x200_000, .end = 0x300_000 },
        .{ .start = 0x0000_0000, .end = 0x010_000 }, // trampoline в low RAM
    };
    var out: [64]bootinfo.MemoryRegion = undefined;
    const regions = try buildRegions(&fw, &owned, &out);

    // low RAM: owned [0..0x10000) + fw-RESERVED слились в ОДИН регион.
    try std.testing.expectEqual(@as(u64, 0x0000_0000), regions[0].base);
    try std.testing.expectEqual(@as(u64, 0x100_000), regions[0].pages * 4096);
    try std.testing.expectEqual(bootinfo.REGION_RESERVED, regions[0].kind);
    // Usable: [0x100000..0x200000) USABLE, [0x200000..0x300000) RESERVED,
    // [0x300000..0x500000) USABLE.
    try std.testing.expectEqual(@as(u64, 0x100_000), regions[1].base);
    try std.testing.expectEqual(bootinfo.REGION_USABLE, regions[1].kind);
    try std.testing.expectEqual(@as(u64, 0x200_000), regions[2].base);
    try std.testing.expectEqual(bootinfo.REGION_RESERVED, regions[2].kind);
    try std.testing.expectEqual(@as(u64, 0x300_000), regions[3].base);
    try std.testing.expectEqual(bootinfo.REGION_USABLE, regions[3].kind);
    // MMIO проходит без изменений.
    const last = regions[regions.len - 1];
    try std.testing.expectEqual(@as(u64, 0xF000_0000), last.base);
    try std.testing.expectEqual(bootinfo.REGION_MMIO, last.kind);
}

test "pipeline: buildRegions — owned не по порядку адресов (железо 2026-12-11)" {
    // Порядок, в котором спаны собирает run(): образ ядра, трамплин,
    // затем съеденное bump'ом — оно лежит НИЖЕ ядра в том же регионе.
    const fw = [_]bootinfo.MemoryRegion{
        .{ .base = 0, .pages = 0xA0, .kind = bootinfo.REGION_USABLE },
        .{ .base = 0x100_000, .pages = 0x9BFF, .kind = bootinfo.REGION_USABLE },
    };
    const owned = [_]frames.Span{
        .{ .start = 0x200_000, .end = 0x360_000 }, // ядро
        .{ .start = 0x90_000, .end = 0x91_000 }, // трамплин
        .{ .start = 0x1000, .end = 0x90_000 },
        .{ .start = 0x91_000, .end = 0xA0_000 },
        .{ .start = 0x100_000, .end = 0x13B_000 }, // стеки AP, BootInfo
    };
    var out: [64]bootinfo.MemoryRegion = undefined;
    const regions = try buildRegions(&fw, &owned, &out);
    try std.testing.expect(!ownedIsUsable(regions, &owned));
}

// --- чистая сборка v3-таблицы ресурсов (host-тестируемая) --------------------

/// Разбор заголовка Flattened Device Tree (FDT, big-endian magic 0xd00dfeed,
/// totalsize @4): странично-выровненный спан и внутристраничное смещение.
pub const DtbSpan = struct {
    raw_phys: u64,
    page_base: u64,
    pages: u64,
    off: u64,
};

pub fn probeDtbAt(dtb_phys: u64) ?DtbSpan {
    if (dtb_phys == 0 or dtb_phys % 4 != 0) return null;
    const hdr: [*]const u8 = @ptrFromInt(@as(usize, @intCast(dtb_phys)));
    const magic = std.mem.readInt(u32, hdr[0..4], .big);
    if (magic != 0xd00dfeed) return null;
    const totalsize = std.mem.readInt(u32, hdr[4..8], .big);
    if (totalsize < 40 or totalsize > 16 * 1024 * 1024) return null;
    const page_base = dtb_phys & ~@as(u64, 4095);
    const off = dtb_phys & 4095;
    const pages = (off + totalsize + 4095) / 4096;
    return .{ .raw_phys = dtb_phys, .page_base = page_base, .pages = pages, .off = off };
}

/// Видовые записи BootResourceTable: обвязка из ACPI/BootInfo-полей v2,
/// fb, dtb, RSDP + странично-выровненные спаны таблиц/NVS ACPI + MMIO-спаны.
/// Порядок фиксирован (детерминизм чеканки ядра): lapic, ioapic, hpet,
/// acpi (страница RSDP со смещением в flags[48..60], затем слитые без
/// пересечений 4К-спаны Reclaim/NVS/таблиц), dtb, fb, mmio-спаны, FADT.
pub fn buildSpecies(
    a: acpi.Parsed,
    fb: ?bootinfo.FramebufferInfo,
    rsdp: ?u64,
    dtb: ?DtbSpan,
    fw: []const bootinfo.MemoryRegion,
    out: []bootinfo.ResDesc,
) Error![]bootinfo.ResDesc {
    return buildSpeciesFull(a, &.{}, fb, rsdp, dtb, fw, out);
}

pub fn buildSpeciesFull(
    a: acpi.Parsed,
    acpi_fw: []const firmware.Span,
    fb: ?bootinfo.FramebufferInfo,
    rsdp: ?u64,
    dtb: ?DtbSpan,
    fw: []const bootinfo.MemoryRegion,
    out: []bootinfo.ResDesc,
) Error![]bootinfo.ResDesc {
    var n: usize = 0;
    const push = struct {
        fn call(buf: []bootinfo.ResDesc, pos: *usize, d: bootinfo.ResDesc) Error!void {
            if (pos.* >= buf.len) return error.NoSpaceLeft;
            buf[pos.*] = d;
            pos.* += 1;
        }
    }.call;
    const rw_uc = bootinfo.RES_R | bootinfo.RES_W | bootinfo.RES_CACHE_UC;
    const rw_wb = bootinfo.RES_R | bootinfo.RES_W | bootinfo.RES_CACHE_WB;
    if (a.lapic_mmio != 0)
        try push(out, &n, bootinfo.resDesc(bootinfo.RES_MMIO, a.lapic_mmio, 4096, rw_uc, 0, bootinfo.BADGE_LAPIC));
    if (a.ioapic_phys != 0)
        try push(out, &n, bootinfo.resDesc(bootinfo.RES_MMIO, a.ioapic_phys, 4096, rw_uc, 0, bootinfo.BADGE_IOAPIC));
    if (a.hpet_phys != 0) {
        try push(out, &n, bootinfo.resDesc(bootinfo.RES_MMIO, a.hpet_phys, 4096, rw_uc, 0, bootinfo.BADGE_HPET));
        // Legacy replacement использует IRQ0; MADT ISO задаёт её GSI.
        // Бейдж связывает линию с HPET для раздачи таймеру.
        try push(out, &n, bootinfo.resDesc(bootinfo.RES_IRQ, a.timer0_gsi, 1, 0, 0, bootinfo.BADGE_HPET));
    }
    var rsdp_page: ?u64 = null;
    if (rsdp) |r| {
        // RSDP часто не выровнен на 4К (OVMF: 0x...014), а MEM_MAP ядра
        // требует 4К-границы: кладём страницу и сохраняем смещение в aux.
        const page = r & ~@as(u64, 4095);
        const off = r & 4095;
        rsdp_page = page;
        try push(out, &n, bootinfo.resDesc(
            bootinfo.RES_MMIO,
            page,
            4096,
            rw_wb | (off << bootinfo.PLAT_AUX_SHIFT),
            0,
            bootinfo.BADGE_ACPI,
        ));
    }
    // Страничные спаны ACPI (Reclaim/NVS прошивки + таблицы XSDT/DSDT/FACS):
    // сливаем в непересекающиеся 4К-диапазоны (MEM_MAP требует кратности 4К,
    // а BOOT_CAP_LOOKUP индексирует по phys) и вырезаем уже выданную страницу RSDP.
    var aspans: [64 + acpi.MAX_TABLES]frames.Span = undefined;
    var nasp: usize = 0;
    for (acpi_fw) |s| {
        if (s.pages == 0 or nasp >= aspans.len) continue;
        const p0 = s.base & ~@as(u64, 4095);
        const p1 = (s.base + s.pages * 4096 + 4095) & ~@as(u64, 4095);
        if (p1 > p0) {
            aspans[nasp] = .{ .start = p0, .end = p1 };
            nasp += 1;
        }
    }
    for (a.table_spans[0..a.n_tables]) |t| {
        if (t.len == 0 or nasp >= aspans.len) continue;
        const p0 = t.phys & ~@as(u64, 4095);
        const p1 = (t.phys + t.len + 4095) & ~@as(u64, 4095);
        if (p1 > p0) {
            aspans[nasp] = .{ .start = p0, .end = p1 };
            nasp += 1;
        }
    }
    nasp = normalizeSpans(aspans[0..nasp]);
    for (aspans[0..nasp]) |sp| {
        if (rsdp_page) |rp| {
            const re = rp + 4096;
            if (sp.start < rp) {
                const hi = @min(sp.end, rp);
                if (hi > sp.start)
                    try push(out, &n, bootinfo.resDesc(bootinfo.RES_MMIO, sp.start, hi - sp.start, rw_wb, 0, bootinfo.BADGE_ACPI));
            }
            if (sp.end > re) {
                const lo = @max(sp.start, re);
                if (sp.end > lo)
                    try push(out, &n, bootinfo.resDesc(bootinfo.RES_MMIO, lo, sp.end - lo, rw_wb, 0, bootinfo.BADGE_ACPI));
            }
        } else {
            try push(out, &n, bootinfo.resDesc(bootinfo.RES_MMIO, sp.start, sp.end - sp.start, rw_wb, 0, bootinfo.BADGE_ACPI));
        }
    }
    if (dtb) |d| {
        const dflags = bootinfo.RES_R | bootinfo.RES_CACHE_WB | (d.off << bootinfo.PLAT_AUX_SHIFT);
        try push(out, &n, bootinfo.resDesc(bootinfo.RES_MMIO, d.page_base, d.pages << 12, dflags, 0, bootinfo.BADGE_DTB));
    }
    if (fb) |f| {
        if (f.phys != 0) {
            // Фреймбуфер — WC (prefetchable-классика; PLAN 3.6.5: атрибут
            // в res_desc, форсируется при map).
            // Геометрия — в flags (bootinfo.fbFlags); не влезла — записи
            // нет: экран без геометрии userspace не нарисует.
            const len = f.stride * f.height;
            if (bootinfo.fbFlags(f)) |flags|
                try push(out, &n, bootinfo.resDesc(bootinfo.RES_FB, f.phys, len, flags, 0, bootinfo.BADGE_FB));
        }
    }
    // MMIO-спаны карты прошивки (x86 EFI обычно пуст — E820 не репортит).
    for (fw) |r| {
        if (r.kind != bootinfo.REGION_MMIO) continue;
        try push(out, &n, bootinfo.resDesc(bootinfo.RES_MMIO, r.base, r.pages * 4096, rw_uc, 0, bootinfo.BADGE_MMIO_SPAN));
    }
    try pushPlatform(a.fadt, a.kbd_gsi, out, &n);
    return out[0..n];
}

/// Платформенные устройства из FADT (без AML) — последними в видовой
/// части. Драйвер находит их по PnP-ID в devid, не по адресам.
///  * PNP0B00 (CMOS RTC), если прошивка не объявила его отсутствие
///    (IAPC_BOOT_ARCH бит 5): окно 0x70..0x71 — ресурс ISA-устройства по
///    умолчанию (без `_CRS`, которого без AML не прочесть); доп. слово —
///    индекс регистра века.
///  * NMD0001 (блок питания ACPI fixed hardware): окна PM1a/PM1b_CNT и
///    регистра сброса; доп. слово — роль окна и значение (SLP_TYP S5 /
///    байт сброса).
///  * PNP0303 (i8042, клавиатура), если FADT объявил 8042 (IAPC_BOOT_ARCH
///    бит 1): окна 0x60 (данные) и 0x64 (команды/статус) — ресурсы
///    ISA по умолчанию, доп. слово — роль окна; линия IRQ1 (GSI после
///    override MADT).
fn pushPlatform(f: acpi.Fadt, kbd_gsi: u32, out: []bootinfo.ResDesc, n: *usize) Error!void {
    if (!f.present) return;
    const rw = bootinfo.RES_R | bootinfo.RES_W;
    const push = struct {
        fn call(buf: []bootinfo.ResDesc, pos: *usize, d: bootinfo.ResDesc) Error!void {
            if (pos.* >= buf.len) return error.NoSpaceLeft;
            buf[pos.*] = d;
            pos.* += 1;
        }
    }.call;
    const aux = struct {
        fn call(role: u64, value: u8, valid: bool) u64 {
            const v: u64 = if (valid) bootinfo.PLAT_VALUE_VALID else 0;
            return (role | v | (@as(u64, value) << 8)) << bootinfo.PLAT_AUX_SHIFT;
        }
    }.call;
    if (f.rtcPresent()) {
        const dev = bootinfo.platformDevid(bootinfo.PLAT_RTC_CMOS, 0);
        try push(out, n, bootinfo.resDesc(bootinfo.RES_IOPORT, 0x70, 2, rw | (@as(u64, f.century) << bootinfo.PLAT_AUX_SHIFT), dev, 0));
    }
    if (f.has8042()) {
        const kbd = bootinfo.platformDevid(bootinfo.PLAT_PS2_KBD, 0);
        const role = struct {
            fn call(r: u64) u64 {
                return r << bootinfo.PLAT_AUX_SHIFT;
            }
        }.call;
        try push(out, n, bootinfo.resDesc(bootinfo.RES_IOPORT, 0x60, 1, rw | role(bootinfo.PLAT_ROLE_PS2_DATA), kbd, 0));
        try push(out, n, bootinfo.resDesc(bootinfo.RES_IOPORT, 0x64, 1, rw | role(bootinfo.PLAT_ROLE_PS2_CMD), kbd, 0));
        try push(out, n, bootinfo.resDesc(bootinfo.RES_IRQ, kbd_gsi, 1, 0, kbd, 0));
    }
    const pwr = bootinfo.platformDevid(bootinfo.PLAT_ACPI_POWER, 0);
    const cnt_len: u64 = if (f.pm1_cnt_len != 0) f.pm1_cnt_len else 2;
    const s5 = f.s5 orelse [2]u8{ 0, 0 };
    if (f.pm1a_cnt != 0 and f.pm1a_cnt < 0x1_0000)
        try push(out, n, bootinfo.resDesc(bootinfo.RES_IOPORT, f.pm1a_cnt, cnt_len, rw | aux(bootinfo.PLAT_ROLE_PM1A_CNT, s5[0], f.s5 != null), pwr, 0));
    if (f.pm1b_cnt != 0 and f.pm1b_cnt < 0x1_0000)
        try push(out, n, bootinfo.resDesc(bootinfo.RES_IOPORT, f.pm1b_cnt, cnt_len, rw | aux(bootinfo.PLAT_ROLE_PM1B_CNT, s5[1], f.s5 != null), pwr, 0));
    if (f.reset_port != 0 and f.reset_port < 0x1_0000)
        try push(out, n, bootinfo.resDesc(bootinfo.RES_IOPORT, f.reset_port, 1, rw | aux(bootinfo.PLAT_ROLE_RESET, f.reset_value, true), pwr, 0));
}

test "pipeline: платформенные записи FADT — RTC и блок питания" {
    var a = acpi.Parsed{};
    a.fadt = .{
        .present = true,
        .pm1a_cnt = 0x604,
        .pm1_cnt_len = 2,
        .reset_port = 0xCF9,
        .reset_value = 6,
        .century = 0x32,
        .s5 = .{ 5, 0 },
    };
    var out: [8]bootinfo.ResDesc = undefined;
    const res = try buildSpecies(a, null, null, null, &.{}, out[0..]);
    try std.testing.expectEqual(@as(usize, 3), res.len);

    const rtc = res[0];
    try std.testing.expectEqual(bootinfo.RES_IOPORT, rtc.kind);
    try std.testing.expectEqual(@as(u64, 0x70), rtc.phys);
    try std.testing.expectEqual(@as(u64, 2), rtc.len);
    try std.testing.expectEqual(bootinfo.platformDevid(bootinfo.PLAT_RTC_CMOS, 0), rtc.devid);
    try std.testing.expectEqual(@as(u64, 0x32), rtc.flags >> 48);

    const pm1a = res[1];
    try std.testing.expectEqual(@as(u64, 0x604), pm1a.phys);
    try std.testing.expectEqual(bootinfo.platformDevid(bootinfo.PLAT_ACPI_POWER, 0), pm1a.devid);
    // роль 0 | VALID, SLP_TYPa = 5 в старшем байте.
    try std.testing.expectEqual(@as(u64, 0x0580), pm1a.flags >> 48);

    const reset = res[2];
    try std.testing.expectEqual(@as(u64, 0xCF9), reset.phys);
    try std.testing.expectEqual(@as(u64, 1), reset.len);
    try std.testing.expectEqual(@as(u64, 0x0682), reset.flags >> 48);
    // Права не задеты доп. словом.
    try std.testing.expectEqual(bootinfo.RES_R | bootinfo.RES_W, reset.flags & 0xFFFF);

    // Нет FADT — нет платформенных записей.
    const none = try buildSpecies(acpi.Parsed{}, null, null, null, &.{}, out[0..]);
    try std.testing.expectEqual(@as(usize, 0), none.len);
}

test "pipeline: платформенные записи FADT — i8042 по флагу 8042" {
    var a = acpi.Parsed{};
    a.fadt = .{ .present = true, .boot_arch = acpi.Fadt.BOOT_ARCH_8042 | acpi.Fadt.BOOT_ARCH_NO_CMOS_RTC };
    a.kbd_gsi = 1;
    var out: [8]bootinfo.ResDesc = undefined;
    const res = try buildSpecies(a, null, null, null, &.{}, out[0..]);
    try std.testing.expectEqual(@as(usize, 3), res.len);
    const kbd = bootinfo.platformDevid(bootinfo.PLAT_PS2_KBD, 0);
    try std.testing.expectEqual(@as(u64, 0x60), res[0].phys);
    try std.testing.expectEqual(kbd, res[0].devid);
    try std.testing.expectEqual(@as(u64, 0), res[0].flags >> 48);
    try std.testing.expectEqual(@as(u64, 0x64), res[1].phys);
    try std.testing.expectEqual(@as(u64, 1), res[1].flags >> 48);
    try std.testing.expectEqual(bootinfo.RES_IRQ, res[2].kind);
    try std.testing.expectEqual(@as(u64, 1), res[2].phys);
    try std.testing.expectEqual(kbd, res[2].devid);
}

test "pipeline: buildSpecies — порядок и бейджи видовых записей" {
    var a = acpi.Parsed{};
    a.lapic_mmio = 0xFEE0_0000;
    a.ioapic_phys = 0xFEC0_0000;
    a.hpet_phys = 0xFED0_0000;
    a.timer0_gsi = 2;
    const fb = bootinfo.FramebufferInfo{
        .phys = 0xFD00_0000,
        .width = 640,
        .height = 480,
        .stride = 2560,
        .format = bootinfo.FB_FMT_XRGB8888,
    };
    const fw = [_]bootinfo.MemoryRegion{
        .{ .base = 0x1000, .pages = 16, .kind = bootinfo.REGION_USABLE },
        .{ .base = 0xF000_0000, .pages = 4, .kind = bootinfo.REGION_MMIO },
    };
    var out: [16]bootinfo.ResDesc = undefined;
    const res = try buildSpecies(a, fb, @as(u64, 0xF0000), null, &fw, out[0..]);

    try std.testing.expectEqual(@as(usize, 7), res.len);
    try std.testing.expectEqual(bootinfo.BADGE_LAPIC, res[0].badge);
    try std.testing.expectEqual(bootinfo.BADGE_IOAPIC, res[1].badge);
    try std.testing.expectEqual(bootinfo.BADGE_HPET, res[2].badge);
    try std.testing.expectEqual(bootinfo.RES_IRQ, res[3].kind);
    try std.testing.expectEqual(@as(u64, 2), res[3].phys);
    try std.testing.expectEqual(bootinfo.BADGE_HPET, res[3].badge);
    try std.testing.expectEqual(bootinfo.BADGE_ACPI, res[4].badge);
    try std.testing.expectEqual(bootinfo.RES_CACHE_WB, bootinfo.resCache(res[4].flags));
    try std.testing.expectEqual(bootinfo.RES_FB, res[5].kind);
    try std.testing.expectEqual(@as(u64, 2560 * 480), res[5].len);
    try std.testing.expectEqual(bootinfo.RES_CACHE_WC, bootinfo.resCache(res[5].flags));
    try std.testing.expectEqual(@as(u64, 640), (res[5].flags >> bootinfo.RES_FB_WIDTH_SHIFT) & 0xFFFF);
    try std.testing.expectEqual(@as(u64, 640), (res[5].flags >> bootinfo.RES_FB_PITCH_SHIFT) & 0xFFFF);
    try std.testing.expectEqual(bootinfo.BADGE_MMIO_SPAN, res[6].badge);
    try std.testing.expectEqual(@as(u64, 0xF000_0000), res[6].phys);
    try std.testing.expectEqual(@as(u64, 4 * 4096), res[6].len);
}

test "pipeline: buildSpecies — спаны ACPI-таблиц и DTB выровнены на 4К" {
    // Невыровненный RSDP (0xBF7A_0014), две таблицы в одной странице 0xBFE0_D000
    // и таблица, пересекающая границу страницы 0xBFE1_0F80..0xBFE1_1040, плюс NVS-спан.
    var a = acpi.Parsed{};
    a.table_spans[0] = .{ .phys = 0xBFE0_D000, .len = 84 }; // XSDT
    a.table_spans[1] = .{ .phys = 0xBFE0_D100, .len = 148 }; // MADT в той же 4К странице
    a.table_spans[2] = .{ .phys = 0xBFE1_0F80, .len = 192 }; // пересекает 4К
    a.n_tables = 3;
    const acpi_fw = [_]firmware.Span{
        .{ .base = 0xBF79_F000, .pages = 3 }, // включает RSDP-страницу 0xBF7A_0000 посередине
    };
    var fdt_buf: [64]u8 align(4) = @splat(0);
    std.mem.writeInt(u32, fdt_buf[0..4], 0xd00dfeed, .big);
    std.mem.writeInt(u32, fdt_buf[4..8], 64, .big);
    const dtb = probeDtbAt(@intFromPtr(&fdt_buf)).?;

    var out: [16]bootinfo.ResDesc = undefined;
    const res = try buildSpeciesFull(
        a,
        &acpi_fw,
        null,
        @as(u64, 0xBF7A_0014), // RSDP со смещением 0x14
        dtb,
        &[_]bootinfo.MemoryRegion{},
        out[0..],
    );

    // RSDP page + [0xBF79_F000, +4K) + [0xBF7A_1000, +4K) + [0xBFE0_D000, +4K) + [0xBFE1_0000, +8K) + DTB = 6
    try std.testing.expectEqual(@as(usize, 6), res.len);
    // Страница RSDP — первая, 4К-выровнена, смещение 0x14 в aux (flags >> 48).
    try std.testing.expectEqual(bootinfo.BADGE_ACPI, res[0].badge);
    try std.testing.expectEqual(@as(u64, 0xBF7A_0000), res[0].phys);
    try std.testing.expectEqual(@as(u64, 4096), res[0].len);
    try std.testing.expectEqual(@as(u64, 0x14), res[0].flags >> bootinfo.PLAT_AUX_SHIFT);
    // Срезанные половинки NVS-спана вокруг страницы RSDP — уникальные phys!
    try std.testing.expectEqual(@as(u64, 0xBF79_F000), res[1].phys);
    try std.testing.expectEqual(@as(u64, 4096), res[1].len);
    try std.testing.expectEqual(@as(u64, 0xBF7A_1000), res[2].phys);
    try std.testing.expectEqual(@as(u64, 4096), res[2].len);
    // Две таблицы в 0xBFE0_D000 слились в один 4К-спан RW+WB.
    try std.testing.expectEqual(bootinfo.BADGE_ACPI, res[3].badge);
    try std.testing.expectEqual(@as(u64, 0xBFE0_D000), res[3].phys);
    try std.testing.expectEqual(@as(u64, 4096), res[3].len);
    try std.testing.expectEqual(bootinfo.RES_CACHE_WB, bootinfo.resCache(res[3].flags));
    try std.testing.expect(res[3].flags & bootinfo.RES_W != 0);
    // Таблица через границу страницы дала 8К-спан.
    try std.testing.expectEqual(@as(u64, 0xBFE1_0000), res[4].phys);
    try std.testing.expectEqual(@as(u64, 8192), res[4].len);
    // DTB — 4К-выровнен, смещение сохранено в aux.
    try std.testing.expectEqual(bootinfo.BADGE_DTB, res[5].badge);
    try std.testing.expectEqual(@as(u64, 0), res[5].phys & 4095);
    try std.testing.expectEqual(dtb.raw_phys & 4095, res[5].flags >> bootinfo.PLAT_AUX_SHIFT);
}

// --- run ---------------------------------------------------------------------

pub fn run(l: log.Log, fw: firmware.Firmware, pol: policy.Policy, hhdm_base: u64, jump_code: u64, source: *const bootinfo.BootSource) anyerror!Handoff {
    const self = &PIPELINE;
    self.log = l;
    self.paging = .{ .alloc = &self.fr, .hhdm_base = hhdm_base };
    // Крупные 1Г-листья — только если CPU заявляет PDPE1GB (CPUID
    // 0x80000001:EDX[26]); иначе HHDM-окно деградирует в 2М/4К
    // (paging.zig; без деградации вход в окно = #PF(RSVD)).
    if (!paging.cpuHasPdpe1gb()) {
        self.paging.setG1(false);
        l.write("pipeline: PDPE1GB нет — HHDM-окно деградирует до 2М/4К\n");
    }
    l.write("pipeline: start\n");

    // 0. План и файлы — ДО memory map: буферы прошивки (LoaderData)
    //    попадают в карту занятыми, и frames их не раздаёт.
    const plan = try pol.plan(&.{});
    if (plan.module_paths.len > Limits.MODULES) return error.NoSpaceLeft;
    l.print("pipeline: читаю {s}\n", .{plan.kernel_path});
    const kbytes = try fw.loadFile(plan.kernel_path);
    var module_bytes: [Limits.MODULES][]u8 = undefined;
    for (plan.module_paths, 0..) |path, i| {
        l.print("pipeline: читаю {s}\n", .{path});
        module_bytes[i] = try fw.loadFile(path);
    }
    // 0а. Boot pack: необязателен (нет файла — init без пака, громко в
    //     его логе); есть, но битый — отказ загрузки, не догадка.
    self.pack_phys = 0;
    self.pack_len = 0;
    if (fw.loadFile(bootpak.PATH)) |pack| {
        self.pack_len = bootpak.validate(pack) catch |e| {
            l.print("pipeline: {s} отвергнут: {any}\n", .{ bootpak.PATH, e });
            return e;
        };
        self.pack_phys = @intFromPtr(pack.ptr);
        l.print("pipeline: boot pack {d}Б @ {x}\n", .{ self.pack_len, self.pack_phys });
    } else |_| {
        l.print("pipeline: {s} нет — init без пака\n", .{bootpak.PATH});
    }

    // 1. Memory map прошивки.
    const fw_regions = try fw.memoryMap(self.regions_fw[0..]);
    l.print("pipeline: map ok, регионов: {d}\n", .{fw_regions.len});

    // 2. ACPI.
    var acp: ?acpi.Parsed = null;
    if (fw.rsdpPhys()) |rsdp| {
        self.fw_rsdp = rsdp;
        if (acpi.parseAt(rsdp, self.cpus[0..])) |p| {
            acp = p;
        } else |_| {
            l.print("acpi: RSDP @ {x} отклонён — fallback-скан\n", .{rsdp});
            acp = acpi.scanLowMemory(self.cpus[0..]);
        }
    } else {
        acp = acpi.scanLowMemory(self.cpus[0..]);
    }
    self.fw_fb = fw.framebuffer();
    var a = acp orelse ParsedEmpty;
    if (a.cpus.len == 0) l.write("acpi: ядер не найдено — продолжаю с 1 CPU\n");
    if (a.cpus_left != 0) l.print("acpi: ещё {d} ядер сверх {d} — без них\n", .{ a.cpus_left, Limits.CPUS });
    if (a.lapic_mmio != 0) {
        const n = acpi.bspFirst(self.cpus[0..], a.cpus.len, smp.currentApicId(a.lapic_mmio));
        a.cpus = self.cpus[0..n];
    }
    l.print("acpi: cpus={d} lapic={x} ioapic={x} hpet={x} vtd={d}\n", .{ a.cpus.len, a.lapic_mmio, a.ioapic_phys, a.hpet_phys, a.n_vtd });
    if (a.fadt.present) {
        const s5 = a.fadt.s5 orelse [2]u8{ 0xFF, 0xFF };
        l.print("acpi: fadt pm1a={x} pm1b={x} reset={x}/{x} sci={d} century={x} rtc={} s5={x}/{x}\n", .{ a.fadt.pm1a_cnt, a.fadt.pm1b_cnt, a.fadt.reset_port, a.fadt.reset_value, a.fadt.sci_irq, a.fadt.century, a.fadt.rtcPresent(), s5[0], s5[1] });
    }
    for (a.vtd_units[0..a.n_vtd]) |base| {
        l.print("acpi: vtd unit @ {x}\n", .{base});
    }

    // 2а. Platform resources and opaque firmware tables (ACPI + DTB).
    const acpi_fw = fw.acpiSpans(self.acpi_fw_spans[0..]);
    var dtb_span: ?DtbSpan = null;
    self.fw_dtb_phys = 0;
    self.fw_dtb_pages = 0;
    if (fw.dtbPhys()) |dp| {
        if (probeDtbAt(dp)) |ds| {
            dtb_span = ds;
            self.fw_dtb_phys = ds.raw_phys;
            self.fw_dtb_pages = ds.pages;
            l.print("dtb: fdt @ {x} ({d} страниц)\n", .{ ds.raw_phys, ds.pages });
        } else {
            l.print("dtb: битый FDT @ {x} — пропуск\n", .{dp});
        }
    }
    const species = try buildSpeciesFull(a, acpi_fw, self.fw_fb, self.fw_rsdp, dtb_span, fw_regions, self.res[0..]);
    self.res_n = species.len;
    l.print("res: platform records={d}\n", .{species.len});

    // 3. policy -> пути: план прочитан в шаге 0.

    // 4. Kernel ELF: план + контракт HHDM.
    l.print("pipeline: kernel elf: {d}Б\n", .{kbytes.len});
    const kinfo = try kernel_target.plan(kbytes, self.ksegs[0..]);
    if (kinfo.hhdm_base != hhdm_base) return error.HhdmMismatch;
    // Копия сегментов — placeFixed, после ExitBootServices.
    for (kinfo.segs) |s| {
        const end = s.dest_phys + s.mem_pages * 4096;
        var usable = false;
        for (fw_regions) |r| {
            if (r.kind == bootinfo.REGION_USABLE and r.base <= s.dest_phys and end <= r.base + r.pages * 4096) usable = true;
        }
        if (!usable) l.print("pipeline: сегмент ядра {x}..{x} занят прошивкой\n", .{ s.dest_phys, end });
        const sources = [_]frames.Span{
            .{ .start = @intFromPtr(kbytes.ptr), .end = @intFromPtr(kbytes.ptr) + kbytes.len },
            .{ .start = self.pack_phys, .end = self.pack_phys + self.pack_len },
            .{ .start = jump_code & ~@as(u64, 4095), .end = (jump_code & ~@as(u64, 4095)) + 8192 },
        };
        for (sources) |x| {
            if (x.start < end and s.dest_phys < x.end) return error.KernelOverlap;
        }
    }
    l.print("pipeline: kernel entry={x} ap={x} hhdm={x} segs={d}\n", .{ kinfo.entry, kinfo.ap_entry, kinfo.hhdm_base, kinfo.segs.len });

    // 5. frames: Usable минус сегменты ядра.
    var kspans: [16]frames.Span = undefined;
    for (kinfo.segs, 0..) |s, i| {
        kspans[i] = .{ .start = s.dest_phys, .end = s.dest_phys + s.mem_pages * 4096 };
    }
    // 5а. Трамплин: страница < 1МиБ выбирается ДО frames.init — иначе
    //     consumed-префиксы (модули ~0.7МБ) заливают low-память и все
    //     кандидаты уходят в clash (смоук 2026-11-29: NoLowPage).
    const tramp = try smp.pickTrampolinePage(fw_regions, kspans[0..kinfo.segs.len]);
    var frames_excluded: [18]frames.Span = undefined;
    var nen: usize = 0;
    for (kspans[0..kinfo.segs.len]) |s| {
        frames_excluded[nen] = s;
        nen += 1;
    }
    frames_excluded[nen] = .{ .start = tramp, .end = tramp + 4096 };
    nen += 1;
    if (dtb_span) |ds| {
        frames_excluded[nen] = .{ .start = ds.page_base, .end = ds.page_base + ds.pages * 4096 };
        nen += 1;
    }
    self.fr = try frames.Frames.init(fw_regions, frames_excluded[0..nen]);
    l.print("pipeline: frames ok (spans={d}), tramp={x}\n", .{ self.fr.spans().len, tramp });

    // 6. Модули: план+copyIn+install.
    var nmods: usize = 0;
    for (plan.module_paths, 0..) |path, mi| {
        const mbytes = module_bytes[mi];
        l.print("pipeline: модуль elf: {d}Б\n", .{mbytes.len});

        // 6а. Манифест модуля (п.19/план 4.5): «<путь>.manifest» рядом с ELF.
        //     Отсутствие файла — дефолт (service без запросов): init.elf
        //     в смоук-образе приходит без манифеста. БИТЫЙ манифест —
        //     отказ загрузки (файлы этого уровня доверены — их проверяет
        //     загрузчик, решение пользователя).
        var module_prio: u64 = 0;
        if (fw.readFileSync(manifestPathOf(&self.manifest_path_buf, path), self.manifest_buf[0..])) |mtxt| {
            const m = manifest.parse(mtxt, self.manifest_reqs[nmods][0..]) catch |e| {
                l.print("manifest: {s} — парс/валидация отказ {any}\n", .{ path, e });
                return error.BadManifest;
            };
            manifest.validate(&m) catch |e| {
                l.print("manifest: {s} — запрос сверх типа, отказ {any}\n", .{ path, e });
                return error.BadManifest;
            };
            l.print("manifest: {s}: type={s} requests={d} prio={d}\n", .{ path, @tagName(m.kind), m.requests.len, m.priority });
            module_prio = m.priority;
        } else |_| {
            l.print("manifest: {s} нет — дефолт (service, без запросов)\n", .{path});
        }

        const mp = try modules_target.plan(&self.fr, mbytes, self.module_segs[nmods][0..], self.module_lsegs[nmods][0..]);
        l.print("pipeline: модуль plan ok, dest={x}\n", .{mp.lsegs[0].dest_phys});
        modules_target.copyIn(mp, mbytes);
        l.write("pipeline: copyIn ok\n");
        // PIE-модуль (rust-lld линкует no_std-бинарь как ET_DYN): его
        // абсолютные слова лежат в .rela.dyn — без них GOT нулевая и
        // первый косвенный вызов уходит в 0.
        const relocs = try modules_target.relocate(mp, mbytes);
        l.print("pipeline: relocate: {d} записей R_X86_64_RELATIVE\n", .{relocs});
        const cr3 = try modules_target.install(&self.paging, mp);
        l.print("pipeline: модуль cr3={x}\n", .{cr3});
        self.modules_meta[nmods] = .{
            .entry = mp.entry,
            .aspace_cr3 = cr3,
            .user_stack = mp.user_stack,
            .segments_ptr = mp.segs.ptr,
            .segments_len = mp.segs.len,
            .priority = module_prio,
        };
        l.print("pipeline: модуль {s}: entry={x} cr3={x} segs={d}\n", .{ path, mp.entry, cr3, mp.segs.len });
        nmods += 1;
    }
    if (nmods == 0) return error.NoSpaceLeft; // ядру нужен модуль 0

    // 7. Kernel root: HHDM-окно на всю RAM + MMIO-регионы + регистры
    // VT-d (DRHD из DMAR — прошивка не отдаёт их memory map'ом; смоук
    // 2026-11-29: #PF на чтении CAP по 0xFED91000) + сегменты поверх.
    var nram: usize = 0;
    for (fw_regions) |r| {
        self.ram_spans[nram] = .{ .start = r.base, .end = r.base + r.pages * 4096 };
        nram += 1;
    }
    // DRHD/IVHD-юниты: 16К на юнит (регистровый блок AMD-Vi —
    // AMDVI_MMIO_SIZE 0x4000 в QEMU; головы/хвосты буферов — вторая
    // страница; VT-d хватает 4К, берём максимум). Дедупликация баз:
    // QEMU кладёт в IVRS два IVHD (10h+11h) об одном юните —
    // повторный маппинг того же диапазона = AlreadyMapped (смоук
    // 2026-11-29, amd-iommu).
    if (acp) |ac| {
        outer: for (ac.vtd_units[0..ac.n_vtd]) |base| {
            if (base == 0) continue;
            for (self.ram_spans[0..nram]) |s| {
                if (base >= s.start and base < s.end) continue :outer;
            }
            self.ram_spans[nram] = .{ .start = base, .end = base + 0x4000 };
            nram += 1;
        }
    }
    // Контроллеры прерываний/времени (п.4): LAPIC (4К), IO-APIC (4К),
    // HPET (4К) — тоже вне UEFI memory map (смоук 2026-11-29: #PF на
    // записи LVT0 по 0xFEE00000). Тот же дедуп-паттерн.
    if (acp) |ac| {
        const intc_bases = [3]u64{ ac.lapic_mmio, ac.ioapic_phys, ac.hpet_phys };
        for (intc_bases) |base| {
            if (base == 0) continue;
            outer2: for (self.ram_spans[0..nram]) |s| {
                if (base >= s.start and base < s.end) continue :outer2;
            }
            self.ram_spans[nram] = .{ .start = base, .end = base + 4096 };
            nram += 1;
        }
    }
    // Фреймбуфер (этап 2): ядро рисует экран паники через HHDM-псевдоним
    // буфера (и само переводит его в WC до первого пользовательского
    // отображения). GOP-память обычно вне memory map; часть, уже
    // покрытая спаном, не дублируется (AlreadyMapped).
    if (self.fw_fb) |f| fb: {
        if (f.phys == 0) break :fb;
        var start = f.phys & ~@as(u64, 4095);
        const end = (f.phys + f.stride * f.height + 4095) & ~@as(u64, 4095);
        for (self.ram_spans[0..nram]) |s| {
            if (start >= s.start and start < s.end) start = s.end;
        }
        if (start >= end) break :fb;
        if (nram == self.ram_spans.len) return error.NoSpaceLeft;
        self.ram_spans[nram] = .{ .start = start, .end = end };
        nram += 1;
    }
    // Спаны собраны из разных источников (карта памяти прошивки, DRHD,
    // LAPIC/IO-APIC/HPET, фреймбуфер) без порядка и могут пересекаться
    // (на железе — AlreadyMapped в kernelRoot, смоук 2026-12-11): сортируем
    // по началу и склеиваем пересечения и соседей.
    nram = normalizeSpans(self.ram_spans[0..nram]);
    const kcr3 = try self.paging.kernelRoot(self.ram_spans[0..nram], kinfo.segs);
    if (kcr3 >= 0x1_0000_0000) return error.Cr3TooHigh; // инвариант трамплина

    // Верхняя половина kernel root -> модульным AS (п.3, И3): после
    // set_as_current ядро исполняется в AS модуля — образ ядра и
    // HHDM-окно (kernel-стеки/данные под syscall) обязаны быть досягаемы.
    for (self.modules_meta[0..nmods]) |m| {
        self.paging.copyUpperHalf(kcr3, m.aspace_cr3);
    }

    // 8. Трамплин: blob + identity-маппинг в kernel root; owned-учёт
    //    (kernel segs + tramp + consumed-префиксы) для buildRegions.
    var owned_n: usize = 0;
    for (frames_excluded[0..nen]) |s| {
        self.owned[owned_n] = s;
        owned_n += 1;
    }
    // identity трамплина в kernel root (fetch после mov cr3 — см. smp).
    // Флаги БЕЗ NX: страница содержит исполняемый код (handoff-стаб BSP +
    // 64-бит продолжение AP; смоук 2026-11-29: PTE_KERNEL_RAM с NX давал
    // #PF e=0x11 по fetch 0x9041f сразу после mov cr3 -> triple fault).
    try self.paging.map(kcr3, tramp, tramp, 1, paging.P_WRITABLE, false);
    // Код `jump` загрузчика: CR3 меняется в нём, а не в трамплине —
    // таблицы прошивки вправе держать страницу трамплина с NX.
    const jp = jump_code & ~@as(u64, 4095);
    try self.paging.map(kcr3, jp, jp, 2, 0, false);

    // 9. Стеки: handoff (BSP) + AP (cpus[1..]).
    // Стеки BSP/AP не нуждаются в отдельном маппинге: HHDM-окно уже
    // покрывает всю RAM с правами PTE_KERNEL_RAM (supervisor RW NX).
    // Отдельный map по тем же VMA ловил AlreadyMapped (смоук 2026-11-29).
    const hstack_phys = try self.fr.alloc(@intCast(Limits.HANDOFF_STACK_PAGES));
    const hstack_top = hhdm_base + hstack_phys + Limits.HANDOFF_STACK_PAGES * 4096;

    var nap: usize = 0;
    for (a.cpus) |cpu| {
        const phys = try self.fr.alloc(@intCast(Limits.AP_STACK_PAGES));
        self.ap_ids[nap] = cpu.apic_id;
        self.ap_stacks[nap] = hhdm_base + phys + Limits.AP_STACK_PAGES * 4096;
        nap += 1;
    }
    // BootInfo.cpus — полный список (BSP включён), AP-план — тот же порядок.
    const ap_slice = self.ap_ids[0..nap];
    const ap_stacks = self.ap_stacks[0..nap];

    // 10. BootInfo: reserved-учёт + сборка на странице.
    if (fw.framebuffer()) |fb| {
        if (fb.phys != 0) {
            const fb_bytes = fb.stride * fb.height;
            const fb_pages = (fb_bytes >> 12) + 1;
            self.owned[owned_n] = .{ .start = fb.phys, .end = fb.phys + fb_pages * 4096 };
            owned_n += 1;
        }
    }
    const bi_phys = try self.fr.alloc(self.bi_page.len / 4096); // BI + регионы + модули + cpus + сегменты
    // v3: страницы BootResourceTable — отдельные кадры. Даже пустая
    // таблица (res_n=0) получает страницу: res_ptr обязан быть валидным
    // указателем — ядро валидирует заголовок, не разыменовывая длину.
    const res_bytes = self.res_n * @sizeOf(bootinfo.ResDesc);
    const res_pages: u64 = @intCast(@max(1, (res_bytes + 4095) / 4096));
    const res_phys = try self.fr.alloc(res_pages);
    // Include every frame allocated up to the handoff, including BootInfo itself.
    const consumed = try self.fr.consumedSpans(self.owned[owned_n..]);
    owned_n += consumed.len;
    const bi_page = try buildBootinfo(self, fw_regions, self.owned[0..owned_n], a, nmods, nram, hhdm_base, bi_phys, res_phys, source);

    l.print("pipeline: bootinfo @ {x} ({d}Б), kernel_cr3={x}, tramp={x}\n", .{ bi_phys, bi_page.len, kcr3, tramp });
    l.print("pipeline: res table @ {x} ({d} записей, {d} страниц)\n", .{ res_phys, self.res_n, res_pages });

    return .{
        .bootinfo_phys = bi_phys,
        .kernel_entry = kinfo.entry,
        .ap_entry = kinfo.ap_entry,
        .kernel_cr3 = kcr3,
        .hhdm_base = hhdm_base,
        .lapic_mmio = a.lapic_mmio,
        .tramp_page = tramp,
        .stub_phys = tramp + smp.STUB_OFF,
        .stack_top_vma = hstack_top,
        .hpet_phys = a.hpet_phys,
        .apic_ids = ap_slice,
        .ap_stacks_vma = ap_stacks,
        .kernel_image = kbytes,
        .kernel_info = kinfo,
        .framebuffer = self.fw_fb,
    };
}

/// Заглушка «ACPI нет» (поля 0, cpus пуст).
const ParsedEmpty: acpi.Parsed = .{};

/// Собрать BootInfo-страницу (struct + массивы, указатели = HHDM VMA) и
/// скопировать на выделенную страницу. Возвращает срез-копию для лога.
fn buildBootinfo(
    self: *Pipeline,
    fw_regions: []const bootinfo.MemoryRegion,
    owned: []const frames.Span,
    a: acpi.Parsed,
    nmods: usize,
    nram: usize,
    hhdm_base: u64,
    dest_phys: u64,
    res_phys: u64,
    source: *const bootinfo.BootSource,
) Error![]u8 {
    _ = nram;
    // Массивы в статическом буфере страницы.
    // Порядок страницы: [BootInfo][regions][modules][cpus][segments].
    const reg_off: usize = @sizeOf(bootinfo.BootInfo);
    const reg_ptr: [*]bootinfo.MemoryRegion = @ptrCast(@alignCast(&self.bi_page[reg_off]));
    const regions = try buildRegions(fw_regions, owned, reg_ptr[0..Limits.REGIONS]);
    if (ownedIsUsable(regions, owned)) return error.OwnedUsable;
    const mod_off = reg_off + regions.len * @sizeOf(bootinfo.MemoryRegion);
    const cpu_off = mod_off + nmods * @sizeOf(bootinfo.ModuleInfo);
    // Сегменты модулей — В страницу BootInfo (контракт: все указатели —
    // HHDM VMA; указатель на .bss загрузчика ядро прочитать не может —
    // смоук 2026-11-29: #PF по identity 0x7d057258 в seed-цикле).
    const seg_start = cpu_off + a.cpus.len * @sizeOf(bootinfo.CpuInfo);
    var seg_w: usize = seg_start;
    const bi_vma_ = hhdm_base + dest_phys;
    var mi: usize = 0;
    while (mi < nmods) : (mi += 1) {
        const cnt = self.modules_meta[mi].segments_len;
        const seg_bytes = cnt * @sizeOf(bootinfo.SegmentInfo);
        if (seg_w + seg_bytes > self.bi_page.len) return error.NoSpaceLeft;
        const src: [*]bootinfo.SegmentInfo = @ptrFromInt(@intFromPtr(&self.module_segs[mi]));
        const dst: [*]bootinfo.SegmentInfo = @ptrFromInt(@intFromPtr(&self.bi_page[seg_w]));
        @memcpy(dst[0..cnt], src[0..cnt]);
        self.modules_meta[mi].segments_ptr = @ptrFromInt(bi_vma_ + seg_w);
        seg_w += seg_bytes;
    }
    const total = seg_w;
    if (total > self.bi_page.len) return error.NoSpaceLeft;

    // v3: копия таблицы ресурсов на выделенные страницы.
    // Указатель — HHDM VMA; память — REGION_RESERVED (кадры из frames,
    // consumed-учёт).
    const res_len_bytes = self.res_n * @sizeOf(bootinfo.ResDesc);
    const res_dst = physSlice(u8, res_phys, res_len_bytes);
    if (res_len_bytes > 0) {
        const res_src: [*]const u8 = @ptrCast(&self.res[0]);
        @memcpy(res_dst, res_src[0..res_len_bytes]);
    }

    // Указатели — HHDM VMA (ядро читает в своём AS).
    const bi_vma = hhdm_base + dest_phys;
    const bi = bootinfo.BootInfo{
        .magic = bootinfo.BOOT_MAGIC,
        .version = bootinfo.BOOT_VERSION,
        .regions_ptr = @ptrFromInt(bi_vma + reg_off),
        .regions_len = regions.len,
        .modules_ptr = @ptrFromInt(bi_vma + mod_off),
        .modules_len = nmods,
        .cpus_ptr = @ptrFromInt(bi_vma + cpu_off),
        .cpus_len = a.cpus.len,
        .framebuffer = if (self.fw_fb) |fb| fb else std.mem.zeroes(bootinfo.FramebufferInfo),
        .lapic_mmio = a.lapic_mmio,
        .pack_phys = self.pack_phys,
        .acpi_rsdp = self.fw_rsdp orelse 0,
        .dtb_phys = self.fw_dtb_phys,
        .dtb_pages = self.fw_dtb_pages,
        .pack_len = self.pack_len,
        .ioapic_phys = a.ioapic_phys,
        .hpet_phys = a.hpet_phys,
        .res_ptr = @ptrFromInt(hhdm_base + res_phys),
        .res_len = self.res_n,
        .source = source.*,
    };
    // struct + массивы -> страница (указатели bi уже HHDM VMA).
    const bi_ptr: *bootinfo.BootInfo = @ptrCast(@alignCast(&self.bi_page[0]));
    bi_ptr.* = bi;
    const mod_ptr: [*]bootinfo.ModuleInfo = @ptrCast(@alignCast(&self.bi_page[mod_off]));
    @memcpy(mod_ptr[0..nmods], self.modules_meta[0..nmods]);
    const cpu_ptr: [*]bootinfo.CpuInfo = @ptrCast(@alignCast(&self.bi_page[cpu_off]));
    @memcpy(cpu_ptr[0..a.cpus.len], self.cpus[0..a.cpus.len]);
    const dest = physSlice(u8, dest_phys, self.bi_page.len);
    @memcpy(dest, &self.bi_page);
    return dest;
}

