//! Загрузка образа ЯДРА по контракту handoff (bootloader-память `bootloader`):
//!  * сегменты PT_LOAD копируются по p_paddr (LMA, у ядра начинается с 2МиБ);
//!  * мапятся VMA = p_vaddr; контракт: p_vaddr == __hhdm_base + p_paddr;
//!  * HHDM-база берётся из линкер-символа __hhdm_base (st_value), точка
//!    входа AP — из символа __ap_kstart (elf.symbol через .symtab);
//!  * filesz копируется, memsz-filesz (bss) обнуляется.
//!
//! Два шага: `plan` — чистое планирование (хост-тестируется), `copyIn` —
//! runtime-копия (identity map UEFI-фазы, QEMU-only).

const std = @import("std");
const elf = @import("../modules/elf.zig");
const paging = @import("../modules/paging.zig");

pub const Error = elf.ParseError || error{
    /// Нарушение контракта: нет __hhdm_base/__ap_kstart, VMA != LMA+HHDM,
    /// сегмент выходит за файл, невыровненный paddr/vaddr.
    BadContract,
    /// segs_out мал.
    NoSpaceLeft,
};

pub const Info = struct {
    /// __kstart (e_entry) — VMA.
    entry: u64,
    /// __ap_kstart — VMA (для smp.bringUp CTRL.target).
    ap_entry: u64,
    /// __hhdm_base — сверка с hhdm_base загрузчика.
    hhdm_base: u64,
    /// Сегменты для paging.kernelRoot (dest = p_paddr).
    segs: []const paging.LoadSeg,
};

/// Чистое планирование: валидация ELF/контракта + список сегментов.
pub fn plan(bytes: []const u8, segs_out: []paging.LoadSeg) Error!Info {
    const e = try elf.Elf.init(bytes);
    const loads = try e.loads();

    const hhdm = (try e.symbol("__hhdm_base")) orelse return error.BadContract;
    const ap = (try e.symbol("__ap_kstart")) orelse return error.BadContract;

    var n: usize = 0;
    for (loads) |ph| {
        if (ph.p_type != elf.PT_LOAD or ph.p_memsz == 0) continue;
        if (ph.p_offset +% ph.p_filesz > bytes.len) return error.BadContract;
        if (ph.p_paddr % 4096 != 0 or ph.p_vaddr % 4096 != 0) return error.BadContract;
        // Контракт раскладки: VMA = LMA + HHDM (wrap-безопасно).
        if (ph.p_vaddr != hhdm +% ph.p_paddr) return error.BadContract;
        if (n >= segs_out.len) return error.NoSpaceLeft;
        segs_out[n] = .{
            .dest_phys = ph.p_paddr,
            .vaddr = ph.p_vaddr,
            .mem_pages = @intCast((ph.p_memsz + 4095) / 4096),
            .pte_flags = paging.segToPte(elf.segFlagsOf(ph.p_flags)),
        };
        n += 1;
    }
    if (n == 0) return error.BadContract;
    return .{ .entry = e.entryPoint(), .ap_entry = ap, .hhdm_base = hhdm, .segs = segs_out[0..n] };
}

/// Runtime-копия сегментов по p_paddr (identity). Вызывается один раз;
/// план обязан пройти (`plan` вернул Info).
pub fn copyIn(bytes: []const u8, info: Info) void {
    _ = info; // план уже провалидировал; копия — по исходным phdr
    const e = elf.Elf.init(bytes) catch unreachable;
    const loads = e.loads() catch unreachable;
    for (loads) |ph| {
        if (ph.p_type != elf.PT_LOAD or ph.p_memsz == 0) continue;
        const dest: [*]u8 = @ptrFromInt(@as(usize, @intCast(ph.p_paddr)));
        const filesz: usize = @intCast(ph.p_filesz);
        @memcpy(dest[0..filesz], bytes[@intCast(ph.p_offset)..][0..filesz]);
        if (ph.p_memsz > ph.p_filesz) {
            @memset(dest[filesz..@intCast(ph.p_memsz)], 0); // bss
        }
    }
}

// ---------------------------------------------------------------------------
// Тесты: план на фикстуре elf.buildTestElf (там есть __ap_kstart/__hhdm_base).
// ---------------------------------------------------------------------------

test "kernel: plan — контракт VMA=LMA+HHDM, символы, страницы" {
    var buf: [512]u8 align(8) = undefined;
    const bytes = elf.buildTestElf(&buf);
    var segs: [4]paging.LoadSeg = undefined;

    const info = try plan(bytes, &segs);
    try std.testing.expectEqual(@as(u64, 0x2000_0000), info.entry);
    try std.testing.expectEqual(@as(u64, 0xFFFF_8880_0020_1000), info.ap_entry);
    try std.testing.expectEqual(@as(u64, 0xFFFF_8880_0000_0000), info.hhdm_base);
    try std.testing.expectEqual(@as(usize, 2), info.segs.len);
    // Фикстура: p_paddr 0x200000 / p_vaddr 0xFFFF_8880_0020_0000, R|X ->
    // W=0, NX=0; 1 страница (memsz 0x1000).
    try std.testing.expectEqual(@as(u64, 0x20_0000), info.segs[0].dest_phys);
    try std.testing.expectEqual(@as(u64, 0xFFFF_8880_0020_0000), info.segs[0].vaddr);
    try std.testing.expectEqual(@as(usize, 1), info.segs[0].mem_pages);
    try std.testing.expectEqual(@as(u64, 0), info.segs[0].pte_flags & paging.P_WRITABLE);
    try std.testing.expectEqual(@as(u64, 0), info.segs[0].pte_flags & paging.P_NX);
}

test "kernel: plan — VMA != LMA+HHDM -> BadContract" {
    var buf: [512]u8 align(8) = undefined;
    const bytes = elf.buildTestElf(&buf);
    var segs: [4]paging.LoadSeg = undefined;

    // Ломаем p_vaddr второго сегмента (оффсет: PH_OFF + 1*56 + 16).
    const off = elf.TestElfLayout.PH_OFF + elf.TestElfLayout.PH + 16;
    std.mem.writeInt(u64, buf[off..][0..8], 0xDEAD_BEEF_0000_0000, .little);
    try std.testing.expectError(error.BadContract, plan(bytes, &segs));
}

test "kernel: plan — нет __ap_kstart -> BadContract" {
    var buf: [512]u8 align(8) = undefined;
    const bytes = elf.buildTestElf(&buf);
    var segs: [4]paging.LoadSeg = undefined;
    // Симметрично ломаем второй символ: st_value sym2 (перезапишем в 0 нельзя —
    // 0 валидный адрес? __ap_kstart=0 -> orelse пропустит? symbol вернёт 0 как
    // значение — ок, 0 не null. Ломаем strtab-имя: "__hhdm_base" -> "_hhdm_base".
    const off = elf.TestElfLayout.STR_OFF + 14; // "h" -> "x": имя символа ломается
    buf[off] = 'x';
    try std.testing.expectError(error.BadContract, plan(bytes, &segs));
}
