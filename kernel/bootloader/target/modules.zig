//! Загрузка модулей начального userspace (ELF64 юзерских):
//!  * каждому PT_LOAD — кадры из frames (dest_phys), filesz копируется,
//!    bss обнуляется (copyIn, identity);
//!  * сегменты мапятся в свежий корень по p_vaddr с флагами SEG_*
//!    (USER всегда; W = SEG_WRITE, NX = !SEG_EXEC);
//!  * юзер-стек 16 КиБ: кадры + map, вершина = user_stack в BootInfo;
//!  * entry = e_entry, cr3 = moduleRoot.
//!
//! Два шага: `plan`+`install` тестируемы на хосте (frames/paging работают
//! через арену), `copyIn` — identity, только UEFI/QEMU.

const std = @import("std");
const bootinfo = @import("../core/bootinfo.zig");
const elf = @import("../modules/elf.zig");
const frames = @import("../modules/frames.zig");
const paging = @import("../modules/paging.zig");

pub const Error = elf.ParseError || frames.Error || paging.Error || error{
    /// Сегменты не влезают в segs_out/lsegs_out.
    NoSpaceLeft,
    /// Сегмент выходит за файл / нет PT_LOAD.
    BadContract,
};

/// 64 КиБ юзер-стека корневого процесса; растёт вниз, вершина =
/// USER_STACK_TOP. Init держит на стеке мир загрузки и кадр
/// `Loader::spawn` (~12 КиБ с пробами): 16 КиБ кончились на первой
/// же платформенной таблице.
pub const USER_STACK_PAGES: u64 = 16;
pub const USER_STACK_TOP: u64 = 0x0000_7FFF_F000_0000;
pub const USER_STACK_BASE: u64 = USER_STACK_TOP - USER_STACK_PAGES * 4096;

pub const Planned = struct {
    /// e_entry — VMA входа первой задачи.
    entry: u64,
    /// Сегменты для BootInfo (включая юзер-стек последним).
    segs: []const bootinfo.SegmentInfo,
    /// Сегменты для paging.moduleRoot (включая юзер-стек последним).
    lsegs: []const paging.LoadSeg,
    /// Вершина юзер-стека (VMA) — в BootInfo.user_stack.
    user_stack: u64,
};

/// Чистое планирование (кадры выделяются — числа, разыменований нет).
pub fn plan(
    alloc: *frames.Frames,
    bytes: []const u8,
    segs_out: []bootinfo.SegmentInfo,
    lsegs_out: []paging.LoadSeg,
) Error!Planned {
    const e = try elf.Elf.init(bytes);
    const loads = try e.loads();
    // Место: по записи на годный PT_LOAD (memsz > 0) плюс юзер-стек.
    // loads() отдаёт ВСЕ phdr'ы (PHDR/NOTE/RELRO/STACK записей не дают),
    // поэтому считаем годные, а не длину среза.
    var nloads: usize = 0;
    for (loads) |ph| {
        if (ph.p_type == elf.PT_LOAD and ph.p_memsz != 0) nloads += 1;
    }
    if (nloads == 0 or nloads + 1 > segs_out.len or nloads + 1 > lsegs_out.len)
        return error.NoSpaceLeft;

    var n: usize = 0;
    for (loads) |ph| {
        if (ph.p_type != elf.PT_LOAD or ph.p_memsz == 0) continue;
        if (ph.p_offset +% ph.p_filesz > bytes.len) return error.BadContract;
        // p_vaddr может начинаться внутри страницы: rust-lld кладёт соседние
        // сегменты вплотную (у srv-init — 0x…540/0x…570), а маппинг
        // страничный. База вниз, хвост memsz вверх. Конгруэнтность
        // p_offset и p_vaddr по 4К не нужна: мы копируем байты, а не
        // mmap'им файл, — смещение внутри кадра задаёт только p_vaddr.
        const in_off: u64 = ph.p_vaddr % 4096;
        const base: u64 = ph.p_vaddr - in_off;
        const pages: usize = @intCast((in_off + ph.p_memsz + 4095) / 4096);
        const dest = try alloc.alloc(pages);
        segs_out[n] = .{
            .phys = dest,
            .virt = base,
            .pages = pages,
            .flags = elf.segFlagsOf(ph.p_flags),
        };
        lsegs_out[n] = .{
            .dest_phys = dest,
            .vaddr = base,
            .mem_pages = pages,
            .pte_flags = paging.segToPte(elf.segFlagsOf(ph.p_flags)),
        };
        n += 1;
    }
    if (n == 0) return error.BadContract;

    // Юзер-стек: кадры + нули (copyIn обнулит), map USER RW NX.
    const stack_phys = try alloc.alloc(@intCast(USER_STACK_PAGES));
    segs_out[n] = .{
        .phys = stack_phys,
        .virt = USER_STACK_BASE,
        .pages = @intCast(USER_STACK_PAGES),
        .flags = bootinfo.SEG_READ | bootinfo.SEG_WRITE,
    };
    lsegs_out[n] = .{
        .dest_phys = stack_phys,
        .vaddr = USER_STACK_BASE,
        .mem_pages = @intCast(USER_STACK_PAGES),
        .pte_flags = paging.PTE_USER_RW,
    };
    n += 1;

    return .{
        .entry = e.entryPoint(),
        .segs = segs_out[0..n],
        .lsegs = lsegs_out[0..n],
        .user_stack = USER_STACK_TOP,
    };
}

/// Runtime-копия: PT_LOAD по dest_phys (identity), bss-нули, юзер-стек нули.
pub fn copyIn(planned: Planned, bytes: []const u8) void {
    for (planned.lsegs) |s| {
        const dest: [*]u8 = @ptrFromInt(@as(usize, @intCast(s.dest_phys)));
        @memset(dest[0 .. s.mem_pages * 4096], 0);
    }
    const e = elf.Elf.init(bytes) catch unreachable;
    const loads = e.loads() catch unreachable;
    var i: usize = 0;
    for (loads) |ph| {
        if (ph.p_type != elf.PT_LOAD or ph.p_memsz == 0) continue;
        // Данные сегмента начинаются со смещением внутри первого кадра
        // (plan округлил базу вниз); bss-хвост уже обнулён выше.
        const in_off: usize = @intCast(ph.p_vaddr % 4096);
        const dest: [*]u8 = @ptrFromInt(@as(usize, @intCast(planned.lsegs[i].dest_phys)));
        const filesz: usize = @intCast(ph.p_filesz);
        @memcpy(dest[in_off..][0..filesz], bytes[@intCast(ph.p_offset)..][0..filesz]);
        i += 1;
    }
}

/// Построить корень модуля; вернуть CR3 (вызывать после copyIn).
pub fn install(p: *paging.Paging, planned: Planned) paging.Error!u64 {
    return p.moduleRoot(planned.lsegs);
}

/// Релокации PIE-модуля (R_X86_64_RELATIVE из .rela.dyn по PT_DYNAMIC).
///
/// rust-lld линкует no_std-бинарь как ET_DYN, и его абсолютные слова
/// (GOT, адреса fn-предметов/vtable) живут в .rela.dyn: без обработки они
/// нулевые и первый же косвенный вызов уходит в ноль (смоук 2026-12-05 на
/// реальном srv-init: #PF v=14 e=0x15 rip=0x0 — present+user+instruction
/// fetch, NX-страница нуля). Сегменты грузятся строго по своим p_vaddr,
/// поэтому bias загрузки = 0 и значение записи — сам addend.
///
/// Любой другой тип релокации — отказ: символов у свободностоящего модуля
/// нет, разрешать их нечем (честное BadContract вместо тихой порчи).
/// Возвращает число применённых записей; 0 — у статического образа.
pub fn relocate(planned: Planned, bytes: []const u8) Error!usize {
    const e = try elf.Elf.init(bytes);
    const phdrs = try e.loads();

    // PT_DYNAMIC несёт файловое смещение таблицы в самом phdr.
    var dyn_off: u64 = 0;
    var dyn_sz: u64 = 0;
    for (phdrs) |ph| {
        if (ph.p_type != elf.PT_DYNAMIC) continue;
        dyn_off = ph.p_offset;
        dyn_sz = ph.p_filesz;
    }
    if (dyn_sz == 0) return 0; // статический образ: релокаций нет
    if (dyn_off +% dyn_sz > bytes.len) return error.BadContract;

    // .dynamic: DT_RELA (vaddr таблицы), DT_RELASZ, DT_RELAENT.
    var rela_va: u64 = 0;
    var rela_sz: u64 = 0;
    var rela_ent: u64 = @sizeOf(elf.Elf64Rela);
    const dyn_items: usize = @intCast(dyn_sz / @sizeOf(elf.Elf64Dyn));
    for (0..dyn_items) |i| {
        const at: usize = @intCast(dyn_off + i * @sizeOf(elf.Elf64Dyn));
        const d: *const elf.Elf64Dyn = @ptrCast(@alignCast(bytes[at..].ptr));
        switch (d.d_tag) {
            elf.DT_RELA => rela_va = d.d_val,
            elf.DT_RELASZ => rela_sz = d.d_val,
            elf.DT_RELAENT => rela_ent = d.d_val,
            elf.DT_NULL => break,
            else => {},
        }
    }
    if (rela_sz == 0) return 0;
    if (rela_ent != @sizeOf(elf.Elf64Rela)) return error.BadContract;
    const rela_off = fileOffsetOf(phdrs, rela_va) orelse return error.BadContract;
    if (rela_off +% rela_sz > bytes.len) return error.BadContract;

    // Записи: slot = addend + bias(=0); slot ищется по vaddr в загруженных
    // сегментах (пишем физически — identity, как copyIn).
    var applied: usize = 0;
    const n: usize = @intCast(rela_sz / rela_ent);
    for (0..n) |i| {
        const at: usize = @intCast(rela_off + i * rela_ent);
        const r: *const elf.Elf64Rela = @ptrCast(@alignCast(bytes[at..].ptr));
        if (@as(u32, @truncate(r.r_info)) != elf.R_X86_64_RELATIVE) return error.BadContract;
        const phys = physOf(planned, r.r_offset) orelse return error.BadContract;
        const slot: *u64 = @ptrFromInt(@as(usize, @intCast(phys)));
        slot.* = @bitCast(r.r_addend);
        applied += 1;
    }
    return applied;
}

/// Файловое смещение vaddr'а по PT_LOAD'ам (таблица .rela.dyn живёт внутри
/// загружаемого сегмента — у lld это read-only LOAD).
fn fileOffsetOf(phdrs: []const elf.Elf64Phdr, va: u64) ?u64 {
    for (phdrs) |ph| {
        if (ph.p_type != elf.PT_LOAD) continue;
        if (va >= ph.p_vaddr and va - ph.p_vaddr < ph.p_filesz)
            return ph.p_offset + (va - ph.p_vaddr);
    }
    return null;
}

/// Физический адрес, куда лёг vaddr: страничная база сегмента (plan
/// округлил её вниз) + смещение внутри.
fn physOf(planned: Planned, va: u64) ?u64 {
    for (planned.lsegs) |s| {
        const end = s.vaddr + s.mem_pages * 4096;
        if (va >= s.vaddr and va < end) return s.dest_phys + (va - s.vaddr);
    }
    return null;
}

// ---------------------------------------------------------------------------
// Тесты (арена): plan + install; copyIn — identity, QEMU-only.
// ---------------------------------------------------------------------------

fn region(base: u64, pages: u64) bootinfo.MemoryRegion {
    return .{ .base = base, .pages = pages, .kind = bootinfo.REGION_USABLE };
}

test "modules: plan/install — сегменты, стек, USER-бит, NX/W" {
    const arena = std.testing.allocator.alignedAlloc(u8, .fromByteUnits(4096), 256 * 1024) catch unreachable;
    defer std.testing.allocator.free(arena);

    const usable = [_]bootinfo.MemoryRegion{region(0x1000, 60)};
    var f = try frames.Frames.init(&usable, &.{});
    var p = paging.Paging{ .alloc = &f, .hhdm_base = 0xFFFF_8880_0000_0000, .mem_base = @intFromPtr(arena.ptr) };

    var buf: [512]u8 align(8) = undefined;
    const bytes = elf.buildTestElf(&buf);

    var segs: [16]bootinfo.SegmentInfo = undefined;
    var lsegs: [16]paging.LoadSeg = undefined;
    const planned = try plan(&f, bytes, &segs, &lsegs);

    // 2 PT_LOAD + стек.
    try std.testing.expectEqual(@as(usize, 3), planned.segs.len);
    try std.testing.expectEqual(@as(u64, 0x2000_0000), planned.entry);
    try std.testing.expectEqual(USER_STACK_TOP, planned.user_stack);
    // Сегменты BootInfo: код R|X (flags = SEG_READ|SEG_EXEC = 5), данные R|W (3).
    try std.testing.expectEqual(@as(u64, 5), planned.segs[0].flags);
    try std.testing.expectEqual(@as(u64, 3), planned.segs[1].flags);
    // Стек последним: R|W, base/top.
    const st = planned.segs[2];
    try std.testing.expectEqual(USER_STACK_BASE, st.virt);
    try std.testing.expectEqual(@as(u64, USER_STACK_PAGES), st.pages);
    try std.testing.expectEqual(@as(u64, bootinfo.SEG_READ | bootinfo.SEG_WRITE), st.flags);

    const cr3 = try install(&p, planned);

    // Лист кода: USER, EXEC (NX снят), не W; полный 4-уровневый обход.
    const idx_c = indices(0xFFFF_8880_0020_0000); // VMA кода из фикстуры
    const leaf_c = leafAt(&p, cr3, idx_c);
    try std.testing.expect(leaf_c & paging.P_PRESENT != 0);
    try std.testing.expect(leaf_c & paging.P_USER != 0);
    try std.testing.expect(leaf_c & paging.P_NX == 0);
    try std.testing.expect(leaf_c & paging.P_WRITABLE == 0);
    try std.testing.expectEqual(@as(u64, 0x1000), leaf_c & paging.ADDR_MASK); // первый кадр пула

    // Лист стека: USER W NX, вершина внутри диапазона.
    const idx_s = indices(USER_STACK_BASE);
    const leaf_s = leafAt(&p, cr3, idx_s);
    try std.testing.expect(leaf_s & paging.P_WRITABLE != 0);
    try std.testing.expect(leaf_s & paging.P_NX != 0);
    try std.testing.expect(leaf_s & paging.P_USER != 0);
}

/// Прямой обход PML4->PDPT->PD->PT до листа.
fn leafAt(p: *const paging.Paging, root: u64, idx: [4]usize) u64 {
    const pml4 = p.table(root);
    const pdpt = p.table(pml4[idx[0]] & paging.ADDR_MASK);
    const pd = p.table(pdpt[idx[1]] & paging.ADDR_MASK);
    const pt = p.table(pd[idx[2]] & paging.ADDR_MASK);
    return pt[idx[3]];
}

fn indices(vaddr: u64) [4]usize {
    return .{
        @intCast((vaddr >> 39) & 0x1FF),
        @intCast((vaddr >> 30) & 0x1FF),
        @intCast((vaddr >> 21) & 0x1FF),
        @intCast((vaddr >> 12) & 0x1FF),
    };
}
