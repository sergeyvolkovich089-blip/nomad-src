//! 4-уровневые таблицы страниц x86-64 для handoff (контракт загрузчика):
//!  * корень ЯДРА: HHDM-окно на всю RAM (VMA = HHDM_BASE + phys, RW/NX,
//!    supervisor) крупными листами — 1Г-чанки и 2М-блоки, края и диапазоны
//!    сегментов 4К (сегментам нужна своя политика RO/EXEC, крупный лист
//!    не расщепляется) + сегменты образа по p_vaddr поверх (overwrite);
//!  * корень МОДУЛЯ: свежий PML4, сегменты по p_vaddr с флагами из SEG_*
//!    (положительное присутствие: W = SEG_WRITE, NX = !SEG_EXEC, USER
//!    всегда), юзер-стек добавляется pipeline'ом как ещё один сегмент.
//!
//! Промежуточные таблицы — из frames.Frames, обнуляются при выделении;
//! флаг P_USER на промежуточных уровнях ставится только для юзерских
//! корней (иначе юзер смог бы гулять по HHDM-окну ядра).
//!
//! Доступ к физпамяти: `mem_base + phys` (UEFI-фаза: identity, mem_base=0;
//! хост-тесты: база арены — как в arch_x86 test_support).

const std = @import("std");
const frames = @import("frames.zig");
const bootinfo = @import("../core/bootinfo.zig");

/// Есть ли у CPU PDPE1GB (1Г-листья на PDPT): CPUID 0x80000001:EDX[26].
/// RUNTIME-only (asm) — хост-тесты НЕ вызывают (деградацию они ставят
/// руками через [`Paging.setG1`]). Неиспользуемые листы в discard не
/// отправляем — переменные уже выходы asm.
pub fn cpuHasPdpe1gb() bool {
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile (
        "cpuid"
        : [eax] "={eax}" (eax),
          [ebx] "={ebx}" (ebx),
          [ecx] "={ecx}" (ecx),
          [edx] "={edx}" (edx),
        : [leaf] "{eax}" (@as(u32, 0x8000_0001)),
          [sub] "{ecx}" (@as(u32, 0)),
    );
    std.mem.doNotOptimizeAway(eax);
    std.mem.doNotOptimizeAway(ebx);
    std.mem.doNotOptimizeAway(ecx);
    return edx & (1 << 26) != 0;
}

pub const Error = frames.Error || error{
    /// Лист уже замаплен и overwrite=false.
    AlreadyMapped,
    /// Промежуточная запись объявлена huge-листом (не ожидается в загрузчике).
    HugeConflict,
    /// Сегменты ядра не влезли в таблицы исключений крупного окна.
    GranuleOverflow,
};

// --- биты PTE ---------------------------------------------------------------

pub const P_PRESENT: u64 = 1 << 0;
pub const P_WRITABLE: u64 = 1 << 1;
pub const P_USER: u64 = 1 << 2;
pub const P_HUGE: u64 = 1 << 7;
pub const P_NX: u64 = 1 << 63;
pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000; // биты 12..51

/// RAM в HHDM-окне: supervisor RW, NX (исполняться может только .text).
pub const PTE_KERNEL_RAM: u64 = P_WRITABLE | P_NX;
/// Юзер-стек/сегменты модуля без EXEC: USER RW NX.
pub const PTE_USER_RW: u64 = P_WRITABLE | P_NX | P_USER;

/// SEG_* BootInfo (SEG_READ=1, SEG_WRITE=2, SEG_EXEC=4) -> биты PTE листа
/// (без P/P_USER — их добавляет map). W = присутствует SEG_WRITE,
/// NX = нет SEG_EXEC (контракт handoff; «отрицательная кодировка» ядра
/// (!READ -> W) — о его внутреннем MemoryFlags, не о PTE загрузчика).
pub fn segToPte(seg_flags: u64) u64 {
    var pte: u64 = 0;
    if (seg_flags & bootinfo.SEG_WRITE != 0) pte |= P_WRITABLE;
    if (seg_flags & bootinfo.SEG_EXEC == 0) pte |= P_NX;
    return pte;
}

/// Сегмент для map: назначение (физ.), VMA, размер, готовые биты PTE.
pub const LoadSeg = struct {
    dest_phys: u64,
    vaddr: u64,
    mem_pages: usize,
    pte_flags: u64,
};

/// Гранула крупного листа (PS-бит): на PDPT — 1Г, на PD — 2М.
/// 1Г-листья требуют PDPE1GB (CPUID 0x80000001:EDX[26]): без него
/// процессор даёт #PF(RSVD) на входе в окно — таблица строится с
/// деградацией ([`Paging.setG1`]): всё крупное окно — 2М-листьями
/// (края — как обычно 4К). 2М-листья — часть базового набора long mode.
pub const HugeSize = enum { m2, g1 };

const M2: u64 = 1 << 21;
const G1: u64 = 1 << 30;

/// Чанки 1Г и блоки 2М, содержащие сегменты ядра — исключения из крупного
/// окна: сегменты обязаны лечь 4К-листьями (своя политика RO/W/EXEC),
/// подмешать 4К под живой PS-лист нельзя. Сегмент может пересекать границу
/// гранулы — отмечаем каждую затронутую.
const SegGranules = struct {
    chunks: [16]u64 = undefined,
    nchunks: usize = 0,
    blocks: [32]u64 = undefined,
    nblocks: usize = 0,
};

fn pushGranule(list: []u64, n: *usize, v: u64) Error!void {
    for (list[0..n.*]) |x| {
        if (x == v) return; // уже отмечен
    }
    if (n.* >= list.len) return error.GranuleOverflow;
    list[n.*] = v;
    n.* += 1;
}

fn segGranules(segs: []const LoadSeg) Error!SegGranules {
    var g = SegGranules{};
    for (segs) |s| {
        const first = s.dest_phys;
        const last = s.dest_phys + s.mem_pages * PAGE - 1;
        var c = first / G1;
        while (c <= last / G1) : (c += 1) {
            try pushGranule(g.chunks[0..], &g.nchunks, c);
        }
        var b = first / M2;
        while (b <= last / M2) : (b += 1) {
            try pushGranule(g.blocks[0..], &g.nblocks, b);
        }
    }
    return g;
}

fn contains(list: []const u64, v: u64) bool {
    for (list) |x| {
        if (x == v) return true;
    }
    return false;
}

inline fn alignUp(x: u64, a: u64) u64 {
    return (x + a - 1) & ~(a - 1); // phys < 2^52, переполнения нет
}

inline fn alignDown(x: u64, a: u64) u64 {
    return x & ~(a - 1);
}

pub const Paging = struct {
    alloc: *frames.Frames,
    /// База HHDM-окна (контракт: 0xFFFF_8880_0000_0000, сверяется с
    /// __hhdm_base ядра на стороне pipeline).
    hhdm_base: u64,
    /// Смещение физической памяти: host_ptr = mem_base + phys.
    /// UEFI-фаза: 0 (identity map прошивки). Хост-тесты: база арены.
    mem_base: u64 = 0,
    /// USER-бит промежуточных таблиц: 0 (kernel) / P_USER (module);
    /// выставляется kernelRoot/moduleRoot перед построением.
    intermediate_user: u64 = 0,
    /// Разрешены ли 1Г-листья (п. «деградация»): CPUID 0x80000001:EDX[26]
    /// решает на runtime-стороне ([`cpuHasPdpe1gb`]), хост-тесты ставят
    /// руками. false — mapWindow строит всё окно 2М/4К (QEMU без 1Г и
    /// старые CPU больше не ловят #PF(RSVD) на HHDM).
    g1_ok: bool = true,

    /// Свежий нулевой PML4; возвращает физадрес (значение для CR3).
    pub fn newRoot(self: *Paging) Error!u64 {
        return self.allocTable();
    }

    /// Установить признак поддержки 1Г-листьев (runtime: решает
    /// [`cpuHasPdpe1gb`] по CPUID). Вызывать ДО kernelRoot.
    pub fn setG1(self: *Paging, ok: bool) void {
        self.g1_ok = ok;
    }

    /// Отмапить pages подряд идущих 4К-страниц.
    /// `pte_flags` — биты листа БЕЗ P_PRESENT (map ставит сам);
    /// `overwrite` — разрешить перезапись существующих листов (нужно
    /// kernel-образу поверх HHDM-окна).
    pub fn map(self: *Paging, root: u64, vaddr: u64, phys: u64, pages: usize, pte_flags: u64, overwrite: bool) Error!void {
        var va = vaddr;
        var pa = phys;
        var i: usize = 0;
        while (i < pages) : ({
            i += 1;
            va += PAGE;
            pa += PAGE;
        }) {
            try self.mapPage(root, va, pa, pte_flags, overwrite);
        }
    }

    fn mapPage(self: *Paging, root: u64, vaddr: u64, phys: u64, pte_flags: u64, overwrite: bool) Error!void {
        const idx = indices(vaddr);
        var table_phys = root;
        // NX промежуточных уровней НАСЛЕДУЕТСЯ от флагов листа: бит NX в
        // PML4/PDPT/PD запрещает исполнение всего поддерева — исполняемые
        // маппинги (.text, трамплин) обязаны иметь путь без NX (смоук
        // 2026-11-29: #PF e=0x11 на fetch трамплина при NX-промежуточных).
        const leaf_nx: u64 = if (pte_flags & P_NX != 0) P_NX else 0;
        // PML4 -> PDPT -> PD (3 промежуточных уровня).
        for (0..3) |lvl| {
            const t = self.table(table_phys);
            const entry = &t[idx[lvl]];
            if (entry.* & P_PRESENT == 0) {
                const t2 = try self.allocTable();
                // Промежуточная: P|W (+USER для юзерских корней)+NX-наследование.
                entry.* = t2 | P_PRESENT | P_WRITABLE | leaf_nx | self.intermediate_user;
            } else if (entry.* & P_HUGE != 0) {
                return error.HugeConflict;
            } else if (leaf_nx == 0 and entry.* & P_NX != 0) {
                entry.* &= ~P_NX; // путь был NX (RAM-окно) — исполняемый маппинг
            }
            table_phys = entry.* & ADDR_MASK;
        }
        const pt = self.table(table_phys);
        const leaf = &pt[idx[3]];
        if (leaf.* & P_PRESENT != 0 and !overwrite) return error.AlreadyMapped;
        leaf.* = (phys & ADDR_MASK) | (pte_flags & ~P_PRESENT) | P_PRESENT;
    }

    /// Замапить крупный лист (PS-бит): 1Г на уровне PDPT, 2М на уровне PD.
    /// vaddr/phys обязаны быть выровнены на гранулу; лист — свободен
    /// (расщеплять живой лист загрузчик не умеет: диапазоны сегментов
    /// исключаются из крупного окна заранее, см. kernelRoot).
    pub fn mapHuge(self: *Paging, root: u64, vaddr: u64, phys: u64, size: HugeSize, pte_flags: u64) Error!void {
        const shift: u6 = switch (size) {
            .m2 => 21,
            .g1 => 30,
        };
        const gran: u64 = @as(u64, 1) << shift;
        std.debug.assert(vaddr % gran == 0);
        std.debug.assert(phys % gran == 0);

        const idx = indices(vaddr);
        // Промежуточных уровней до листа: 1Г — PML4, 2М — PML4+PDPT.
        const levels: usize = switch (size) {
            .m2 => 2,
            .g1 => 1,
        };
        var table_phys = root;
        // NX-наследование — как в mapPage (блокируем exec всего поддерева).
        const leaf_nx: u64 = if (pte_flags & P_NX != 0) P_NX else 0;
        for (0..levels) |lvl| {
            const t = self.table(table_phys);
            const entry = &t[idx[lvl]];
            if (entry.* & P_PRESENT == 0) {
                const t2 = try self.allocTable();
                entry.* = t2 | P_PRESENT | P_WRITABLE | leaf_nx | self.intermediate_user;
            } else if (entry.* & P_HUGE != 0) {
                return error.HugeConflict;
            } else if (leaf_nx == 0 and entry.* & P_NX != 0) {
                entry.* &= ~P_NX;
            }
            table_phys = entry.* & ADDR_MASK;
        }
        const t = self.table(table_phys);
        const leaf = &t[idx[levels]];
        if (leaf.* & P_PRESENT != 0) return error.AlreadyMapped;
        leaf.* = (phys & ADDR_MASK) | (pte_flags & ~P_PRESENT) | P_HUGE | P_PRESENT;
    }

    fn allocTable(self: *Paging) Error!u64 {
        const phys = try self.alloc.alloc(1);
        const p: [*]u8 = @ptrFromInt(@as(usize, @intCast(self.mem_base + phys)));
        @memset(p[0..@intCast(PAGE)], 0);
        return phys;
    }

    /// Доступ к таблице по физадресу (mem_base+phys) — тестам и отладке.
    pub inline fn table(self: *const Paging, phys: u64) *[512]u64 {
        return @ptrFromInt(@as(usize, @intCast(self.mem_base + phys)));
    }

    /// Корень ядра: HHDM-окно на RAM крупными листами + сегменты поверх.
    /// `ram` — Usable+Reserved спаны (вся RAM без MMIO). Репорт BootInfo
    /// остаётся 4К-гранулярным — крупное окно только в таблицах страниц.
    pub fn kernelRoot(self: *Paging, ram: []const frames.Span, segs: []const LoadSeg) Error!u64 {
        self.intermediate_user = 0;
        const root = try self.newRoot();
        const g = try segGranules(segs);
        for (ram) |r| {
            try self.mapWindow(root, r.start, r.start + r.len(), &g);
        }
        for (segs) |s| {
            try self.map(root, s.vaddr, s.dest_phys, s.mem_pages, s.pte_flags, true);
        }
        return root;
    }

    /// Окно на [start, end) (4К-выровнено): полные 1Г-чанки — 1Г-листья,
    /// края — через mapSmall. Диапазоны меньше одного полного чанка идут
    /// целиком в mapSmall (2М-середина + 4К-края). Деградация (нет
    /// PDPE1GB): весь диапазон — в mapSmall — 2М-листья + 4К-края.
    fn mapWindow(self: *Paging, root: u64, start: u64, end: u64, g: *const SegGranules) Error!void {
        if (!self.g1_ok) {
            // CPU без 1Г-листьев: 1Г-чанк стал бы #PF(RSVD) — строим
            // окно целиком мелкой гранулой (2М + 4К-края).
            return self.mapSmall(root, start, end, g);
        }
        const s1 = alignUp(start, G1);
        const e1 = alignDown(end, G1);
        if (s1 >= e1) {
            return self.mapSmall(root, start, end, g);
        }
        if (start < s1) try self.mapSmall(root, start, s1, g);
        if (e1 < end) try self.mapSmall(root, e1, end, g);
        var c = s1;
        while (c < e1) : (c += G1) {
            if (contains(g.chunks[0..g.nchunks], c / G1)) {
                try self.mapSmall(root, c, c + G1, g);
            } else {
                try self.mapHuge(root, self.hhdm_base + c, c, .g1, PTE_KERNEL_RAM);
            }
        }
    }

    /// [start, end) мелкой гранулой: полные 2М-блоки — 2М-листья (кроме
    /// сегментных), края — 4К. Диапазон любой длины (края 1Г-чанков
    /// не пересекают границы 1Г, но сам вызов — может).
    fn mapSmall(self: *Paging, root: u64, start: u64, end: u64, g: *const SegGranules) Error!void {
        const s2 = alignUp(start, M2);
        const e2 = alignDown(end, M2);
        if (s2 >= e2) {
            return self.map4k(root, start, end);
        }
        if (start < s2) try self.map4k(root, start, s2);
        if (e2 < end) try self.map4k(root, e2, end);
        var b = s2;
        while (b < e2) : (b += M2) {
            if (contains(g.blocks[0..g.nblocks], b / M2)) {
                try self.map4k(root, b, b + M2);
            } else {
                try self.mapHuge(root, self.hhdm_base + b, b, .m2, PTE_KERNEL_RAM);
            }
        }
    }

    /// 4К-окно на [start, end): обычная RAM (RW NX supervisor).
    fn map4k(self: *Paging, root: u64, start: u64, end: u64) Error!void {
        try self.map(root, self.hhdm_base + start, start, @intCast((end - start) / PAGE), PTE_KERNEL_RAM, false);
    }

    /// Корень модуля: свежий PML4, всё user; стек pipeline добавит сегментом.
    pub fn moduleRoot(self: *Paging, segs: []const LoadSeg) Error!u64 {
        self.intermediate_user = P_USER;
        const root = try self.newRoot();
        for (segs) |s| {
            try self.map(root, s.vaddr, s.dest_phys, s.mem_pages, s.pte_flags | P_USER, false);
        }
        return root;
    }

    /// Верхняя половина PML4 донора -> dst (kernel-мэппинги видны в
    /// user-AS): после set_as_current (п.3, И3) ядро исполняется в чужом
    /// AS — образ ядра и HHDM-окно обязаны быть досягаемы (kernel-стеки,
    /// таблицы, данные). Записи, уже присутствующие в dst, НЕ трогаются:
    /// сегменты модуля с HHDM-VMA (kernel-elf как модуль) живут в тех же
    /// PML4-слотах и перекрывают донорские. Промежуточные таблицы общие
    /// (копия записи — тот же поддерево, ноль аллокаций).
    pub fn copyUpperHalf(self: *Paging, donor_root: u64, dst_root: u64) void {
        const donor = self.table(donor_root);
        const dst = self.table(dst_root);
        for (256..512) |i| {
            if (dst[i] & P_PRESENT == 0) dst[i] = donor[i];
        }
    }

    /// Вспомогательное: VMA физадреса в HHDM-окне.
    pub fn hhdmVaddr(self: *const Paging, phys: u64) u64 {
        return self.hhdm_base + phys;
    }
};

const PAGE: u64 = frames.PAGE;

fn indices(vaddr: u64) [4]usize {
    return .{
        @intCast((vaddr >> 39) & 0x1FF),
        @intCast((vaddr >> 30) & 0x1FF),
        @intCast((vaddr >> 21) & 0x1FF),
        @intCast((vaddr >> 12) & 0x1FF),
    };
}

// ---------------------------------------------------------------------------
// Тесты: арена как «физическая память» (mem_base = адрес арены), phys =
// смещения в ней — как в arch_x86 test_support.
// ---------------------------------------------------------------------------

const Arena = struct {
    buf: []align(frames.PAGE) u8,

    fn init(size: usize) Arena {
        const b = std.testing.allocator.alignedAlloc(u8, .fromByteUnits(4096), size) catch unreachable;
        return .{ .buf = b };
    }
};

fn region(base: u64, pages: u64) bootinfo.MemoryRegion {
    return .{ .base = base, .pages = pages, .kind = bootinfo.REGION_USABLE };
}

test "paging: map/readback/переиспользование уровней/AlreadyMapped/overwrite" {
    const arena = Arena.init(256 * 1024);
    defer std.testing.allocator.free(arena.buf);

    const usable = [_]bootinfo.MemoryRegion{region(0x1000, 60)};
    var f = try frames.Frames.init(&usable, &.{});
    var p = Paging{ .alloc = &f, .hhdm_base = 0xFFFF_8880_0000_0000, .mem_base = @intFromPtr(arena.buf.ptr) };

    const root = try p.newRoot();
    const flags = PTE_KERNEL_RAM; // RW NX supervisor

    try p.map(root, 0x7F00_0000_1000, 0x2000, 2, flags, false);
    // Лист 1: прямой обход PML4->PDPT->PD->PT.
    const idx1 = indices(0x7F00_0000_1000);
    const pml4 = p.table(root);
    try std.testing.expect(pml4[idx1[0]] & P_PRESENT != 0);
    const pdpt = p.table(pml4[idx1[0]] & ADDR_MASK);
    const pd = p.table(pdpt[idx1[1]] & ADDR_MASK);
    const pt = p.table(pd[idx1[2]] & ADDR_MASK);
    try std.testing.expectEqual(@as(u64, 0x2000 | P_PRESENT | flags), pt[idx1[3]]);
    try std.testing.expectEqual(@as(u64, 0x3000 | P_PRESENT | flags), pt[idx1[3] + 1]);

    // Уровни переиспользованы: вторая страница рядом не аллоцировала таблиц.
    const used_after_two = f.usedPages();
    try p.map(root, 0x7F00_0000_3000, 0x4000, 1, flags, false);
    try std.testing.expectEqual(used_after_two, f.usedPages());

    // AlreadyMapped без overwrite; overwrite=true перезаписывает.
    try std.testing.expectError(error.AlreadyMapped, p.map(root, 0x7F00_0000_1000, 0x5000, 1, flags, false));
    try p.map(root, 0x7F00_0000_1000, 0x6000, 1, flags, true);
    try std.testing.expectEqual(@as(u64, 0x6000 | P_PRESENT | flags), pt[idx1[3]]);
}

test "paging: kernelRoot — HHDM RW/NX supervisor, .text EXEC поверх" {
    const arena = Arena.init(256 * 1024);
    defer std.testing.allocator.free(arena.buf);

    const usable = [_]bootinfo.MemoryRegion{region(0x1000, 60)};
    var f = try frames.Frames.init(&usable, &.{});
    var p = Paging{ .alloc = &f, .hhdm_base = 0xFFFF_8880_0000_0000, .mem_base = @intFromPtr(arena.buf.ptr) };

    const ram = [_]frames.Span{.{ .start = 0x0000_0000, .end = 0x3_0000 }}; // 3 страницы RAM
    const segs = [_]LoadSeg{.{
        .dest_phys = 0x1_0000,
        .vaddr = 0xFFFF_8880_0001_0000, // HHDM_BASE + 0x10000 (контракт VMA=LMA+HHDM)
        .mem_pages = 1,
        .pte_flags = segToPte(bootinfo.SEG_READ | bootinfo.SEG_EXEC), // R+X, NX снят
    }};
    const root = try p.kernelRoot(&ram, &segs);

    // Обычная RAM в окне: RW NX supervisor (USER снят).
    const idx_ram = indices(0xFFFF_8880_0000_1000);
    const pt_ram = p.table(p.table(p.table(root)[idx_ram[0]] & ADDR_MASK)[idx_ram[1]] & ADDR_MASK)[idx_ram[2]];
    const leaf_ram = p.table(pt_ram & ADDR_MASK)[idx_ram[3]];
    try std.testing.expectEqual(@as(u64, 0x1000 | PTE_KERNEL_RAM), leaf_ram & ~@as(u64, P_PRESENT));
    try std.testing.expect(leaf_ram & P_USER == 0);
    try std.testing.expect(leaf_ram & P_NX != 0);

    // Страница .text поверх: EXEC (NX снят), тот же phys.
    const idx_tx = indices(0xFFFF_8880_0001_0000);
    const pt_tx = p.table(p.table(p.table(root)[idx_tx[0]] & ADDR_MASK)[idx_tx[1]] & ADDR_MASK)[idx_tx[2]];
    const leaf_tx = p.table(pt_tx & ADDR_MASK)[idx_tx[3]];
    try std.testing.expect(leaf_tx & P_PRESENT != 0);
    try std.testing.expect(leaf_tx & P_NX == 0); // .text исполняем
    try std.testing.expectEqual(@as(u64, 0x1_0000), leaf_tx & ADDR_MASK);
}

test "paging: kernelRoot huge — 1Г/2М листья, сегментный блок 4К" {
    const arena = Arena.init(256 * 1024);
    defer std.testing.allocator.free(arena.buf);

    const usable = [_]bootinfo.MemoryRegion{region(0x1000, 60000)};
    var f = try frames.Frames.init(&usable, &.{});
    var p = Paging{ .alloc = &f, .hhdm_base = 0xFFFF_8880_0000_0000, .mem_base = @intFromPtr(arena.buf.ptr) };

    // 6 ГиБ RAM одним спаном: чанки 0-5. .text @ 0x200000 -> чанк 0, блок 1.
    const ram = [_]frames.Span{.{ .start = 0x0000_0000, .end = 0x1_8000_0000 }};
    const segs = [_]LoadSeg{.{
        .dest_phys = 0x20_0000,
        .vaddr = 0xFFFF_8880_0020_0000,
        .mem_pages = 1,
        .pte_flags = segToPte(bootinfo.SEG_READ | bootinfo.SEG_EXEC), // R+X
    }};
    const root = try p.kernelRoot(&ram, &segs);

    const pml4 = p.table(root);
    const pdpt = p.table(pml4[indices(0xFFFF_8880_0000_0000)[0]] & ADDR_MASK);

    // Чанк 2 (phys 0x80000000): 1Г-лист P|W|NX|HUGE.
    const idx_c2 = indices(0xFFFF_8880_8000_0000);
    const g2 = pdpt[idx_c2[1]];
    try std.testing.expect(g2 & P_PRESENT != 0);
    try std.testing.expect(g2 & P_HUGE != 0);
    try std.testing.expectEqual(@as(u64, 0x8000_0000), g2 & ADDR_MASK);
    try std.testing.expect(g2 & P_WRITABLE != 0);
    try std.testing.expect(g2 & P_NX != 0);
    try std.testing.expect(g2 & P_USER == 0);

    // Чанк 0 (сегментный): PD-уровень. Блок 0 — 2М-лист NX, адрес 0.
    const pd0 = p.table(pdpt[indices(0xFFFF_8880_0000_0000)[1]] & ADDR_MASK);
    const b0 = pd0[0];
    try std.testing.expect(b0 & P_HUGE != 0);
    try std.testing.expectEqual(@as(u64, 0), b0 & ADDR_MASK);
    try std.testing.expect(b0 & P_NX != 0);
    // Блок 2 — 2М-лист, адрес 0x400000.
    try std.testing.expect(pd0[2] & P_HUGE != 0);
    try std.testing.expectEqual(@as(u64, 0x40_0000), pd0[2] & ADDR_MASK);

    // .text — 4К-лист EXEC поверх 4К-окна блокa 1; путь без NX.
    const idx_tx = indices(0xFFFF_8880_0020_0000);
    const pt_tx = p.table(pd0[idx_tx[2]] & ADDR_MASK);
    const leaf_tx = pt_tx[idx_tx[3]];
    try std.testing.expect(leaf_tx & P_PRESENT != 0);
    try std.testing.expect(leaf_tx & P_HUGE == 0);
    try std.testing.expect(leaf_tx & P_NX == 0);
    try std.testing.expectEqual(@as(u64, 0x20_0000), leaf_tx & ADDR_MASK);
    try std.testing.expect(pml4[idx_tx[0]] & P_NX == 0); // наследование снято

    // Таблиц всего 4: root + PDPT + PD(чанк 0) + PT(.text-блок). Весь
    // смысл крупного окна: без него на 6 ГиБ понадобилось бы ~1.5М кадров.
    try std.testing.expectEqual(@as(u64, 4), f.usedPages());

    // mapHuge на занятый лист — AlreadyMapped.
    try std.testing.expectError(error.AlreadyMapped, p.mapHuge(root, 0xFFFF_8880_4000_0000, 0x4000_0000, .g1, PTE_KERNEL_RAM));
    // mapHuge 1Г поверх 4К-пути (PDPT-запись занята таблицей) — тоже.
    try std.testing.expectError(error.AlreadyMapped, p.mapHuge(root, 0xFFFF_8880_0000_0000, 0x0000_0000, .g1, PTE_KERNEL_RAM));
    // mapHuge 2М поверх PT-пути сегментного блока — AlreadyMapped.
    try std.testing.expectError(error.AlreadyMapped, p.mapHuge(root, 0xFFFF_8880_0020_0000, 0x20_0000, .m2, PTE_KERNEL_RAM));
    // mapHuge 2М под 1Г-листом — HugeConflict.
    try std.testing.expectError(error.HugeConflict, p.mapHuge(root, 0xFFFF_8880_8000_0000, 0x8000_0000, .m2, PTE_KERNEL_RAM));

    // Два сегмента в одном чанке/блоке не задваивают исключения; сегмент,
    // пересекающий границу 2М, отмечает оба блока.
    const segs2 = [_]LoadSeg{
        .{ .dest_phys = 0x1F_F000, .vaddr = 0xFFFF_8880_001F_F000, .mem_pages = 2, .pte_flags = PTE_KERNEL_RAM },
        .{ .dest_phys = 0x20_0000, .vaddr = 0xFFFF_8880_0020_0000, .mem_pages = 1, .pte_flags = segToPte(bootinfo.SEG_READ | bootinfo.SEG_EXEC) },
    };
    const g3 = try segGranules(&segs2);
    try std.testing.expectEqual(@as(usize, 1), g3.nchunks);
    try std.testing.expectEqual(@as(usize, 2), g3.nblocks); // 0x1FF000 (блок 0) и 0x200000 (блок 1)
}

test "paging: kernelRoot без 1Г (setG1(false)) — окно 2М/4К, PDPT без PS" {
    const arena = Arena.init(1024 * 1024);
    defer std.testing.allocator.free(arena.buf);

    const usable = [_]bootinfo.MemoryRegion{region(0x1000, 60000)};
    var f = try frames.Frames.init(&usable, &.{});
    var p = Paging{ .alloc = &f, .hhdm_base = 0xFFFF_8880_0000_0000, .mem_base = @intFromPtr(arena.buf.ptr) };
    p.setG1(false); // CPU без PDPE1GB — деградация

    // 2 ГиБ RAM одним спаном; сегмент .text @ 0x200000 (блок 1).
    const ram = [_]frames.Span{.{ .start = 0x0000_0000, .end = 0x8000_0000 }};
    const segs = [_]LoadSeg{.{
        .dest_phys = 0x20_0000,
        .vaddr = 0xFFFF_8880_0020_0000,
        .mem_pages = 1,
        .pte_flags = segToPte(bootinfo.SEG_READ | bootinfo.SEG_EXEC),
    }};
    const root = try p.kernelRoot(&ram, &segs);

    const pml4 = p.table(root);
    const pdpt = p.table(pml4[indices(0xFFFF_8880_0000_0000)[0]] & ADDR_MASK);

    // Ни одна PDPT-запись не HUGE: 1Г-листьев нет вообще.
    for (pdpt[0..512]) |e| {
        try std.testing.expect(e & P_HUGE == 0);
    }

    // Чанк 1 (phys 0x40000000): вместо 1Г-листа — PD-таблица с 2М-листьями.
    const idx_c1 = indices(0xFFFF_8880_4000_0000);
    const pd_c1 = p.table(pdpt[idx_c1[1]] & ADDR_MASK);
    try std.testing.expect(pd_c1[0] & P_HUGE != 0);
    try std.testing.expectEqual(@as(u64, 0x4000_0000), pd_c1[0] & ADDR_MASK);
    try std.testing.expect(pd_c1[511] & P_HUGE != 0);
    try std.testing.expectEqual(@as(u64, 0x7FE0_0000), pd_c1[511] & ADDR_MASK);
    try std.testing.expect(pd_c1[0] & P_NX != 0); // RW NX supervisor — то же

    // Сегментный блок 1 — как обычно 4К (сегмент исключён из крупного окна).
    const pd0 = p.table(pdpt[indices(0xFFFF_8880_0000_0000)[1]] & ADDR_MASK);
    try std.testing.expect(pd0[0] & P_HUGE != 0); // блок 0 — 2М-лист
    const idx_tx = indices(0xFFFF_8880_0020_0000);
    try std.testing.expect(pd0[idx_tx[2]] & P_HUGE == 0); // блок 1 — PT
    const pt_tx = p.table(pd0[idx_tx[2]] & ADDR_MASK);
    const leaf_tx = pt_tx[idx_tx[3]];
    try std.testing.expect(leaf_tx & P_NX == 0); // .text EXEC
    try std.testing.expectEqual(@as(u64, 0x20_0000), leaf_tx & ADDR_MASK);
}

test "paging: moduleRoot — USER, NX/W по SEG_*, OOM посреди walk" {
    const arena = Arena.init(256 * 1024);
    defer std.testing.allocator.free(arena.buf);

    const usable = [_]bootinfo.MemoryRegion{region(0x1000, 60)};
    var f = try frames.Frames.init(&usable, &.{});
    var p = Paging{ .alloc = &f, .hhdm_base = 0xFFFF_8880_0000_0000, .mem_base = @intFromPtr(arena.buf.ptr) };

    const segs = [_]LoadSeg{
        .{ .dest_phys = 0x40_0000, .vaddr = 0x401_000, .mem_pages = 1, .pte_flags = segToPte(bootinfo.SEG_READ | bootinfo.SEG_EXEC) },
        .{ .dest_phys = 0x41_0000, .vaddr = 0x500_000, .mem_pages = 1, .pte_flags = segToPte(bootinfo.SEG_READ | bootinfo.SEG_WRITE) },
    };
    const root = try p.moduleRoot(&segs);

    // Код: USER, EXEC (NX снят), не W.
    const idx_c = indices(0x401_000);
    const pd_c = p.table(p.table(root)[idx_c[0]] & ADDR_MASK)[idx_c[1]];
    const pt_c = p.table(pd_c & ADDR_MASK)[idx_c[2]];
    const leaf_c = p.table(pt_c & ADDR_MASK)[idx_c[3]];
    try std.testing.expect(leaf_c & P_USER != 0);
    try std.testing.expect(leaf_c & P_NX == 0);
    try std.testing.expect(leaf_c & P_WRITABLE == 0);
    // Промежуточные таблицы юзер-доступны.
    try std.testing.expect(p.table(root)[idx_c[0]] & P_USER != 0);

    // Данные: W, NX (полный 4-уровневый путь).
    const idx_d = indices(0x500_000);
    const leaf_d = p.table(p.table(p.table(p.table(root)[idx_d[0]] & ADDR_MASK)[idx_d[1]] & ADDR_MASK)[idx_d[2]] & ADDR_MASK)[idx_d[3]];
    try std.testing.expect(leaf_d & P_WRITABLE != 0);
    try std.testing.expect(leaf_d & P_NX != 0);

    // OOM: ровно 4 кадра = корень+PDPT+PD+PT (обе сегмента делят уровни);
    // доп. map на чужой PML4-слот требует 3 новых таблиц -> OutOfFrames.
    const tiny = [_]bootinfo.MemoryRegion{region(0x8000, 4)};
    var f2 = try frames.Frames.init(&tiny, &.{});
    var p2 = Paging{ .alloc = &f2, .hhdm_base = 0xFFFF_8880_0000_0000, .mem_base = @intFromPtr(arena.buf.ptr) };
    const r2 = try p2.moduleRoot(&segs);
    try std.testing.expectError(error.OutOfFrames, p2.map(r2, 0x3000_0000_0000, 0x1000, 1, PTE_USER_RW, false));
}
