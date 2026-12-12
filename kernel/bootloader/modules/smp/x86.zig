//! Подъём AP (модель пользователя: arch-зависимая работа — на загрузчике).
//!
//! Поток (СТРОГО после ExitBootServices — порядок держит pipeline):
//!  1. pickTrampolinePage: свободная страница < 1 МиБ (non-MMIO, вне excluded);
//!  2. writeCode: копирует hand-байты трамплина (real mode -> long mode)
//!     и 64-битное продолжение; GDTR/GDT/CTRL раскладка внутри страницы;
//!  3. на каждый AP (по apic_id из MADT/BootInfo): INIT -> 10мс -> SIPI ->
//!     200мкс -> SIPI; CTRL-блок патчится per-AP (target=__ap_kstart VMA,
//!     stack=per-AP VMA, cpu_id); BSP ждёт CTRL.started (AP сам ставит 1).
//!
//! Инвариант CR3: трамплин грузит CR3 в 32-битной стадии (REX в real/compat
//! недоступен) => kernel root и корни модулей обязаны быть < 4 ГиБ
//! (bringUp проверяет). Real-mode blob использует disp16/moffs16 внутри
//! страницы (DS=CS=P>>4), 64-битное продолжение — abs disp32/moffs64
//! (P < 4 ГиБ гарантирован).
//!
//! Runtime-часть (rdmsr/порты/MMIO ICR) на хосте не тестируется — только
//! QEMU-смоук; побайтовая верификация blob'а — host-тесты.

const std = @import("std");
const bootinfo = @import("../../core/bootinfo.zig");
const frames = @import("../frames.zig");
const log = @import("../../core/contracts/log.zig");

pub const Error = error{
    /// Ни одной свободной non-MMIO страницы < 1 МиБ.
    NoLowPage,
    /// Kernel root >= 4 ГиБ — трамплин не сможет его загрузить (см. инвариант).
    Cr3TooHigh,
};

pub const PAGE: u64 = frames.PAGE;

// --- раскладка трамплин-страницы -------------------------------------------

pub const GDTR_OFF: u64 = 0x100; // 6-байтная запись: limit16 + base32
pub const GDT_OFF: u64 = 0x106; // null + CS64
pub const CTRL_OFF: u64 = 0x200;
pub const CONT_OFF: u64 = 0x300;
/// Handoff-стаб для BSP: страница identity-маплена в ОБОИХ адресных
/// пространствах (kernel root мапит её физически), поэтому переход через
/// mov cr3 внутри стба безопасен.
pub const STUB_OFF: u64 = 0x400;

pub const CTRL_TARGET: u64 = CTRL_OFF + 0; // u64: __ap_kstart VMA
pub const CTRL_STACK: u64 = CTRL_OFF + 8; // u64: per-AP stack top (VMA)
pub const CTRL_CR3: u64 = CTRL_OFF + 16; // u64: kernel root (<< 4ГиБ)
pub const CTRL_CPU_ID: u64 = CTRL_OFF + 24; // u32
pub const CTRL_MAGIC: u64 = CTRL_OFF + 28; // u32
pub const CTRL_STARTED: u64 = CTRL_OFF + 32; // u32: AP ставит 1
/// Стадия блоба (дистанционная диагностика без serial): 1 вошли, 2 GDTR,
/// 3 CR3, 4 PG, 5 64-бит вошли, 6 started записан; 0 = SIPI не принят.
pub const CTRL_DEBUG: u64 = CTRL_OFF + 40; // u32

pub const CTRL_MAGIC_VALUE: u32 = 0x4E4F_4D53; // "NOMS"

// --- выбор трамплин-страницы ------------------------------------------------

/// Кандидаты: классические свободные окна ниже 1 МиБ.
const LOW_CANDIDATES = [_]u64{ 0x90000, 0x80000, 0x70000, 0x60000, 0x50000, 0x40000 };

/// Первая страница-кандидат, лежащая в non-MMIO регионе memory map и не
/// пересекающаяся с excluded (образ ядра и т.п.).
pub fn pickTrampolinePage(regions: []const bootinfo.MemoryRegion, excluded: []const frames.Span) Error!u64 {
    // Сначала свободная память; занятая прошивкой — запасной вариант
    // (пишем туда только после ExitBootServices).
    for ([_]bool{ true, false }) |strict| for (LOW_CANDIDATES) |c| {
        const cend = c + PAGE;
        var in_ram = false;
        for (regions) |r| {
            if (r.kind == bootinfo.REGION_MMIO) continue;
            if (strict and r.kind != bootinfo.REGION_USABLE) continue;
            if (r.base <= c and cend <= r.base + r.pages * PAGE) {
                in_ram = true;
                break;
            }
        }
        if (!in_ram) continue;
        var clash = false;
        for (excluded) |ex| {
            if (c < ex.end and ex.start < cend) {
                clash = true;
                break;
            }
        }
        if (!clash) return c;
    };
    return error.NoLowPage;
}

// --- построение blob'а -------------------------------------------------------

inline fn w(page: []u8, off: u64, comptime T: type, v: T) void {
    std.mem.writeInt(T, page[@intCast(off)..][0..@sizeOf(T)], v, .little);
}

/// Копировать hand-байты трамплина в страницу P (identity-доступ).
/// Стадии блоба пишутся в CTRL_DEBUG (u32) — BSP читает после таймаута:
/// 1 вошли (real mode), 2 GDTR, 3 CR3, 4 PG, 5 64-бит вошли, 6 started.
pub fn writeCode(page: []u8, page_phys: u64) void {
    @memset(page, 0);

    // --- real mode (CS = P>>4, DS = CS, disp16 внутри страницы) ---
    // mov dword [ds:CTRL_DEBUG], stage: 66 C7 06 disp16 imm32 (ModRM 0x06:
    // mod=00 reg=/0 rm=110 = disp16; DS обязателен ДО первой записи).
    const code = [_]u8{
        0xFA,                               // cli
        0x8C, 0xC8,                         // mov ax, cs
        0x8E, 0xD8,                         // mov ds, ax
        0x66, 0xC7, 0x06, 0x28, 0x02, 0x01, 0x00, 0x00, 0x00, // stage:=1
        0x8E, 0xD0,                         // mov ss, ax
        0xBC, 0x00, 0xFF,                   // mov sp, 0xFF00
        0x0F, 0x01, 0x16, 0x00, 0x01,       // lgdt [ds:0x100] — ModRM 0x16:
        //   mod=00 reg=/2 rm=110 (disp16). 0x15 в 16-битном режиме это
        //   [DS:DI] (смоук 2026-11-29: GDTR грузился из начала блоба).
        0x66, 0xC7, 0x06, 0x28, 0x02, 0x02, 0x00, 0x00, 0x00, // stage:=2
        0x0F, 0x20, 0xE0,                   // mov eax, cr4
        0x66, 0x0D, 0x20, 0x00, 0x00, 0x00, // or eax, PAE — 0x66 ОБЯЗАТЕЛЕН:
        //   в 16-битном real mode 0D без префикса это `or ax, imm16` (3 байта),
        //   и хвост `00 00` исполнялся как `add [bx+si], al` — портил байт 0
        //   трамплина и рассинхронизировал весь поток (смоук 2026-11-29:
        //   AP глохли на stage=3, PG не включался, far jump в LM = #GP -> reset).
        0x0F, 0x22, 0xE0,                   // mov cr4, eax
        0x66, 0xA1, 0x10, 0x02,             // mov eax, [ds:CTRL_CR3] (moffs16)
        0x0F, 0x22, 0xD8,                   // mov cr3, eax
        0x66, 0xC7, 0x06, 0x28, 0x02, 0x03, 0x00, 0x00, 0x00, // stage:=3
        0x66, 0xB9, 0x80, 0x00, 0x00, 0xC0, // mov ecx, 0xC0000080 (EFER;
        //   imm32 LE — было 0x80000000: rdmsr чужого MSR = #GP real mode)
        0x0F, 0x32,                         // rdmsr
        0x66, 0x0D, 0x00, 0x09, 0x00, 0x00, // or eax, LME|NXE (0x900: бит 8 =
        //   LME, бит 11 = NXE). NXE ОБЯЗАТЕЛЕН: PTE kernel root несут P_NX
        //   (бит 63), а при EFER.NXE=0 бит 63 зарезервирован => #PF e=0x0A
        //   (RSVD) на первом пуше в AP-стек (смоук 2026-11-29). Стаб BSP
        //   включает NXE тем же шагом. Было 0x00010000 — резервный бит EFER.
        0x0F, 0x30,                         // wrmsr
        0x0F, 0x20, 0xC0,                   // mov eax, cr0
        0x66, 0x0D, 0x01, 0x00, 0x00, 0x80, // or eax, PG|PE
        0x0F, 0x22, 0xC0,                   // mov cr0, eax — long mode ON
        0x66, 0xC7, 0x06, 0x28, 0x02, 0x04, 0x00, 0x00, 0x00, // stage:=4
        // far jump -> 64-bit CS, линейный адрес P+CONT_OFF
        0x66, 0xEA,
    };
    @memcpy(page[0..code.len], &code);
    var o: usize = code.len;
    // far jump imm32 (заплатка: линейный адрес продолжения)
    w(page, o, u32, @intCast(page_phys + CONT_OFF));
    o += 4;
    w(page, o, u16, 0x08); // CS64 selector
    o += 2;
    std.debug.assert(o <= GDTR_OFF);

    // --- GDTR + GDT ---
    w(page, GDTR_OFF, u16, 0x0F); // limit: 2 записи
    w(page, GDTR_OFF + 2, u32, @intCast(page_phys + GDT_OFF));
    // ДВЕ записи: [0] = null, [1] = CS64. Far jump идёт с селектором 0x08 =>
    // запись [1]; массив из 8 байт клал CS64 в [0], а [1] оставался нулями от
    // memset (смоук 2026-11-29: AP молча сбрасывался).
    // Дескриптор = канон Linux trampoline_gdt (0x00af9a000000ffff):
    //   access 0x9A = P|ring0|code|exec|read, флаги 0xAF = G|L (D/B=0).
    // G=1 + limit 0xFFFFF ОБЯЗАТЕЛЬНЫ: far jump исполняется ещё в
    // compatibility mode, и new_eip (P+CONT_OFF) против limit=0 давал
    // #GP(0x08) — в 64-битном режиме лимит игнорируется, но не при загрузке
    // дескриптора (смоук 2026-11-29).
    const gdt = [_]u8{
        0, 0, 0, 0, 0, 0, 0, 0, // [0] null
        0xFF, 0xFF, 0, 0, 0, 0x9A, 0xAF, 0, // [1] CS64: base 0, limit 4Г, L=1
    };
    @memcpy(page[@intCast(GDT_OFF)..][0..gdt.len], &gdt);

    // --- 64-битное продолжение (REX легален) ---
    var c: usize = @intCast(CONT_OFF);
    // stage:=5 (64-бит вошли)
    page[c] = 0xC7;
    page[c + 1] = 0x04;
    page[c + 2] = 0x25;
    w(page, c + 3, u32, @intCast(page_phys + CTRL_DEBUG));
    w(page, c + 7, u32, 5);
    c += 11;
    // started = 1
    page[c] = 0xC7;
    page[c + 1] = 0x04;
    page[c + 2] = 0x25;
    w(page, c + 3, u32, @intCast(page_phys + CTRL_STARTED));
    w(page, c + 7, u32, 1);
    c += 11;
    // stage:=6 (started записан)
    page[c] = 0xC7;
    page[c + 1] = 0x04;
    page[c + 2] = 0x25;
    w(page, c + 3, u32, @intCast(page_phys + CTRL_DEBUG));
    w(page, c + 7, u32, 6);
    c += 11;
    // mov rsp, [abs stack]
    page[c] = 0x48;
    page[c + 1] = 0x8B;
    page[c + 2] = 0x24;
    page[c + 3] = 0x25;
    w(page, c + 4, u32, @intCast(page_phys + CTRL_STACK));
    c += 8;
    // mov edi, [abs cpu_id]
    page[c] = 0x8B;
    page[c + 1] = 0x3C;
    page[c + 2] = 0x25;
    w(page, c + 3, u32, @intCast(page_phys + CTRL_CPU_ID));
    c += 7;
    // mov rax, [moffs64 target]
    page[c] = 0x48;
    page[c + 1] = 0xA1;
    w(page, c + 2, u64, page_phys + CTRL_TARGET);
    c += 10;
    // jmp rax
    page[c] = 0xFF;
    page[c + 1] = 0xE0;
}

/// Патч CTRL-блока под конкретного AP (до каждого SIPI).
pub fn writeCtrl(page: []u8, target: u64, stack_top_vma: u64, cr3: u64, cpu_id: u64) void {
    w(page, CTRL_TARGET, u64, target);
    w(page, CTRL_STACK, u64, stack_top_vma);
    w(page, CTRL_CR3, u64, cr3);
    w(page, CTRL_CPU_ID, u32, @intCast(cpu_id));
    w(page, CTRL_MAGIC, u32, CTRL_MAGIC_VALUE);
    w(page, CTRL_STARTED, u32, 0);
}

/// BSP-стаб: исполняется под identity (firmware), переключает CR3 на
/// kernel root (rax от вызывающего), включает NXE/WP и прыгает в
/// __kstart (VMA) с rdi=bootinfo VMA, rsp=handoff-стек. После
/// `mov cr3` фетч продолжается по ТЕМ ЖЕ линейным адресам (страница
/// identity-маплена в kernel root) — потому стаб и живёт на 0x400.
pub fn writeHandoffStub(page: []u8, bi_vma: u64, stack_vma: u64, target: u64) void {
    var c: usize = @intCast(STUB_OFF);
    // cli ПЕРВЫМ: IF=1 при смене CR3 => таймер уходит в прошивочный IDT,
    // которого в kernel-AS нет => двойной фолт -> reset (смоук 2026-11-29:
    // v=20-вхождения в int-логе прямо перед крашем). Контракт handoff:
    // прерывания выключены.
    page[c] = 0xFA; // cli
    c += 1;
    // Kernel CR3 приходит в RAX от вызывающего; NXE/CR0-шаги ниже затирают
    // EAX — сохраняем в RBX СРАЗУ (аудит-фикс смоука 2026-11-29: mov cr3, eax
    // грузил CR0-значение, #PF по fetch kernel-VMA под прошивочным CR3).
    page[c] = 0x48; // mov rbx, rax
    page[c + 1] = 0x89;
    page[c + 2] = 0xC3;
    c += 3;
    // EFER.NXE: rdmsr/or/wrmsr (PTE ядра несут NX; включить ДО cr3).
    page[c] = 0xB9; // mov ecx, 0xC0000080
    w(page, c + 1, u32, 0xC000_0080);
    c += 5;
    page[c] = 0x0F;
    page[c + 1] = 0x32; // rdmsr
    c += 2;
    page[c] = 0x0D; // or eax, 0x800 (NXE)
    w(page, c + 1, u32, 0x800);
    c += 5;
    page[c] = 0x0F;
    page[c + 1] = 0x30; // wrmsr
    c += 2;
    // CR0.WP
    page[c] = 0x0F;
    page[c + 1] = 0x20;
    page[c + 2] = 0xC0; // mov eax, cr0
    c += 3;
    page[c] = 0x0D; // or eax, 0x10000 (WP)
    w(page, c + 1, u32, 0x1_0000);
    c += 5;
    page[c] = 0x0F;
    page[c + 1] = 0x22;
    page[c + 2] = 0xC0; // mov cr0, eax
    c += 3;
    // CR3 = rbx (kernel root; инвариант < 4 ГиБ)
    page[c] = 0x0F;
    page[c + 1] = 0x22;
    page[c + 2] = 0xDB; // mov cr3, ebx
    c += 3;
    // mov rdi, imm64 (bootinfo VMA)
    page[c] = 0x48;
    page[c + 1] = 0xBF;
    w(page, c + 2, u64, bi_vma);
    c += 10;
    // mov rsp, imm64 (handoff stack)
    page[c] = 0x48;
    page[c + 1] = 0xBC;
    w(page, c + 2, u64, stack_vma);
    c += 10;
    // mov rax, imm64 (__kstart)
    page[c] = 0x48;
    page[c + 1] = 0xB8;
    w(page, c + 2, u64, target);
    c += 10;
    page[c] = 0xFF;
    page[c + 1] = 0xE0; // jmp rax
}

// --- IPI (ICR) --------------------------------------------------------------

/// INIT IPI: DM=101, level-assert.
pub fn icrInit(dest_apic_id: u64) [2]u32 {
    return .{ 0x0000_4500, @intCast((dest_apic_id & 0xFF) << 24) };
}

/// SIPI: DM=110 (биты 10:8 ICR low => 0x600), вектор = страница трамплина
/// (P>>12, биты 7:0). Level/Trigger не выставляем: 0x6000 давало DM=000
/// (Fixed) с вектором 0x90 плюс зарезервированный бит 13 — AP в
/// wait-for-SIPI такое игнорировал и stage оставался 0 (смоук 2026-11-29).
pub fn icrSipi(dest_apic_id: u64, page_phys: u64) [2]u32 {
    const vec: u32 = @intCast(page_phys >> 12);
    std.debug.assert(vec < 0x100);
    // DM=110 в битах 10:8 => 0x600 (не 0x6000: это Fixed-доставка с вектором
    // P>>12 и зарезервированным битом 13 — AP в wait-for-SIPI её игнорирует).
    return .{ 0x0000_0600 | vec, @intCast((dest_apic_id & 0xFF) << 24) };
}

// --- runtime (UEFI/QEMU only; хост-тесты не вызывают) ------------------------

inline fn rdmsr(msr: u32) u64 {
    var lo: u32 = undefined;
    var hi: u32 = undefined;
    asm volatile ("rdmsr"
        : [lo] "={eax}" (lo),
          [hi] "={edx}" (hi),
        : [idx] "{ecx}" (msr),
        : .{ .memory = true });
    return (@as(u64, hi) << 32) | lo;
}

inline fn mmioRd(addr: u64) u32 {
    return @as(*volatile u32, @ptrFromInt(@as(usize, @intCast(addr)))).*;
}

inline fn mmioWr(addr: u64, v: u32) void {
    @as(*volatile u32, @ptrFromInt(@as(usize, @intCast(addr)))).* = v;
}

/// x2APIC-режим? (IA32_APIC_BASE bit 10 EXTD).
pub fn isX2apic() bool {
    return rdmsr(0x1B) & (1 << 10) != 0;
}

/// APIC ID текущего (BSP) процессора. ВАЖНО: IA32_APIC_BASE хранит БАЗУ
/// (0xFEE00800 >> 24 = 0xFE, не ID!) — ID читается из LAPIC ID-регистра
/// (xAPIC: MMIO 0x20 биты 31:24; x2APIC: MSR 0x802).
pub fn currentApicId(lapic_mmio: u64) u64 {
    if (isX2apic()) return rdmsr(0x802) & 0xFFFF_FFFF;
    return mmioRd(lapic_mmio + 0x20) >> 24;
}

fn delayLoops(loops: u32) void {
    var i: u32 = 0;
    while (i < loops) : (i += 1) {
        asm volatile ("outb %%al, $0x80"
            :
            : [zero] "{al}" (@as(u8, 0)),
            : .{ .memory = true });
    }
}

// --- HPET: точные задержки INIT-SIPI ----------------------------------------
//
// Прошивка может держать HPET выключенным (счётчик стоит) — берем и
// включаем сами (GCFG.ENABLE). Конфликта с UEFI после ExitBootServices
// нет: таймеры прошивки мертвы вместе с boot services. Период считан
// из CAPS (старший dword — фемтосекунды на тик), счётчик — MMIO 0xF0.
// Неверный/нулевой период или мусорные чтения (all-ones — регион не
// замаплен) — деградация на грубые циклы delayLoops.

var HPET: Hpet = .{};

const Hpet = struct {
    base: u64 = 0,
    /// Фемтосекунд на тик счётчика (0 — HPET не валиден).
    period_fs: u64 = 0,

    /// Проба: прочитать CAPS, взять период, пустить счётчик.
    fn probe(base: u64) Hpet {
        if (base == 0) return .{};
        // CAPS (0x00): старший dword = COUNTER_CLK_PERIOD (fs). Читаем
        // как два 32-битных — HPET допускает dword-доступ.
        const period = mmioRd(base + 4);
        // 0 — регион не HPET; all-ones — несуществующий MMIO-регион
        // (транзит шины читается FF): оба — нет HPET.
        if (period == 0 or period == 0xFFFF_FFFF) return .{};
        // GCFG (0x10): ENABLE_CNF (bit0) — счётчик может стоять;
        // поднимаем, LEG_RT не трогаем (замена legacy не нужна).
        const gcfg = mmioRd(base + 0x10);
        if (gcfg & 1 == 0) {
            mmioWr(base + 0x10, gcfg | 1);
        }
        return .{ .base = base, .period_fs = period };
    }

    /// Главный счётчик (0xF0, 64-бит — читаем двумя dword).
    fn counter(self: *const Hpet) u64 {
        const lo = mmioRd(self.base + 0xF0);
        const hi = mmioRd(self.base + 0xF4);
        return (@as(u64, hi) << 32) | lo;
    }

    /// Ждать ns: тики = ns·10^6 / period_fs (1 тик = period_fs·10⁻¹⁵ с).
    fn waitNs(self: *const Hpet, ns: u64) void {
        const ticks = ns * 1_000_000 / self.period_fs;
        const start = self.counter();
        while (self.counter() -% start < ticks) {
            asm volatile ("pause" ::: .{ .memory = true });
        }
    }
};

/// Задержки протокола INIT-SIPI (10мс / 200мкс): HPET — точная
/// (реальный полигон), без HPET — грубые циклы (QEMU-смоук живёт на
/// них и раньше). Проба — один раз в bringUp.
fn delayMs(ms: u32) void {
    if (HPET.period_fs != 0) {
        HPET.waitNs(@as(u64, ms) * 1_000_000);
        return;
    }
    delayLoops(ms * 30_000);
}

fn delayUs(us: u32) void {
    if (HPET.period_fs != 0) {
        HPET.waitNs(@as(u64, us) * 1_000);
        return;
    }
    delayLoops(us * 30);
}

fn sendIcr(lapic_mmio: u64, x2apic: bool, pair: [2]u32) void {
    if (x2apic) {
        wrMsrIcr((@as(u64, pair[1]) << 32) | pair[0]);
    } else {
        // xAPIC: сначала HIGH (dest), затем LOW (триггер отправки).
        mmioWr(lapic_mmio + 0x310, pair[1]);
        mmioWr(lapic_mmio + 0x300, pair[0]);
    }
}

/// ESR (регистр ошибок LAPIC) — write-to-read: сначала запись 0, потом чтение.
/// Ненулевой = IPI не дошёл (illegal vector / dest unavailable и т.п.).
fn esrRead(lapic_mmio: u64, x2apic: bool) u32 {
    if (x2apic) return @truncate(rdmsr(0x828));
    mmioWr(lapic_mmio + 0x280, 0);
    return mmioRd(lapic_mmio + 0x280);
}

inline fn wrMsrIcr(v: u64) void {
    asm volatile ("wrmsr"
        :
        : [idx] "{ecx}" (@as(u32, 0x830)),
          [lo] "{eax}" (@as(u32, @truncate(v))),
          [hi] "{edx}" (@as(u32, @intCast(v >> 32))),
        : .{ .memory = true });
}

/// Включить LAPIC BSP (xAPIC: SVR bit8); x2APIC включён прошивкой.
fn ensureLapicEnabled(lapic_mmio: u64, x2apic: bool) void {
    if (x2apic) {
        const svr = rdmsr(0x80F);
        wrMsrGeneric(0x80F, svr | 0x100);
    } else {
        mmioWr(lapic_mmio + 0xF0, mmioRd(lapic_mmio + 0xF0) | 0x100 | 0xFF);
    }
}

inline fn wrMsrGeneric(msr: u32, v: u64) void {
    asm volatile ("wrmsr"
        :
        : [idx] "{ecx}" (msr),
          [lo] "{eax}" (@as(u32, @truncate(v))),
          [hi] "{edx}" (@as(u32, @intCast(v >> 32))),
        : .{ .memory = true });
}

// --- bringUp -----------------------------------------------------------------

pub const Plan = struct {
    tramp_page_phys: u64,
    cr3: u64, // kernel root (проверка < 4 ГиБ)
    target_vma: u64, // __ap_kstart
    lapic_mmio: u64,
    /// HPET для точных задержек INIT-SIPI (0 — грубые циклы).
    hpet_phys: u64 = 0,
    apic_ids: []const u64,
    stack_tops_vma: []const u64, // 1:1 к apic_ids
};

/// Подъём всех AP (вызывать ПОСЛЕ ExitBootServices). AP, не поднявшийся за
/// таймаут, логируется и пропускается — boot продолжается меньшим числом ядер.
/// Логический номер CPU = индекс в `apic_ids` (порядок BootInfo.cpus);
/// APIC ID — только адрес: у Ryzen 5 они идут с дырой (0–5, 8–13).
pub fn bringUp(plan: Plan, identity_page: []u8, l: log.Log, mark: *const fn (started: bool) void) void {
    const x2 = isX2apic();
    if (plan.cr3 >= 0x1_0000_0000) {
        l.print("smp: CR3={x} >= 4ГиБ — AP не поднять (инвариант трамплина)\n", .{plan.cr3});
        return;
    }
    ensureLapicEnabled(plan.lapic_mmio, x2);
    // HPET-проба: точные задержки протокола (период+пуск счётчика);
    // неудача — молча деградируем на циклы (смоук-полигон QEMU).
    HPET = Hpet.probe(plan.hpet_phys);
    if (HPET.period_fs != 0) {
        l.print("smp: hpet @ {x} (period={d} fs) — точные задержки\n", .{ plan.hpet_phys, HPET.period_fs });
    } else {
        l.print("smp: hpet нет/крив ({x}) — грубые циклы задержек\n", .{plan.hpet_phys});
    }
    l.print("smp: tramp @ {x}, cr3={x}, target={x}, x2apic={}\n", .{ plan.tramp_page_phys, plan.cr3, plan.target_vma, x2 });

    for (plan.apic_ids, 0..) |id, i| {
        if (id == currentApicId(plan.lapic_mmio)) continue; // BSP уже исполняется
        const stack = if (i < plan.stack_tops_vma.len) plan.stack_tops_vma[i] else 0;
        writeCtrl(identity_page, plan.target_vma, stack, plan.cr3, i);
        l.print("smp: INIT -> {d}\n", .{id});
        sendIcr(plan.lapic_mmio, x2, icrInit(id));
        // MP-протокол: пауза между INIT и первым SIPI. SIPI, пришедший ДО
        // обработки INIT, теряется: do_cpu_init делает cpu_reset, который
        // чистит CPU_INTERRUPT_SIPI (QEMU hw/i386/x86.c do_cpu_init).
        delayMs(10);
        // SIPI-ретраи: каждый SIPI, принятый после INIT (wait_for_sipi=1),
        // стартует AP. Три СИПИ с паузами — против гонок планирования TCG.
        var attempt: usize = 0;
        while (attempt < 4) : (attempt += 1) {
            sendIcr(plan.lapic_mmio, x2, icrSipi(id, plan.tramp_page_phys));
            delayMs(5);
            if (mmioRd(plan.tramp_page_phys + CTRL_STARTED) != 0) break;
        }
        const started = mmioRd(plan.tramp_page_phys + CTRL_STARTED) != 0;
        const stage = mmioRd(plan.tramp_page_phys + CTRL_DEBUG);
        mark(started);
        if (started) {
            l.print("smp: AP apic_id={d} стартовал (cpu_id={d}, stack={x})\n", .{ id, i, stack });
        } else {
            l.print("smp: AP apic_id={d} НЕ ответил: stage={x} esr={x}\n", .{ id, stage, esrRead(plan.lapic_mmio, x2) });
        }
    }
}

// ---------------------------------------------------------------------------
// Хост-тесты: побайтовая верификация blob'а и чистые функции.
// ---------------------------------------------------------------------------

test "smp: blob — раскладка, stage-ячейка, GDT, продолжение" {
    var page: [4096]u8 align(8) = undefined;
    const P: u64 = 0x90_000;
    writeCode(&page, P);

    // real-mode: cli; DS=CS; stage:=1; ss/sp; lgdt; stage:=2; cr4/cr3;
    // stage:=3; EFER/LME; cr0 PG|PE; stage:=4; far jump.
    try std.testing.expectEqual(@as(u8, 0xFA), page[0]);
    // stage-запись: 66 C7 06 <disp16=CTRL_DEBUG> <stage LE> — disp16 ловим.
    try std.testing.expectEqualSlices(u8, &.{ 0x66, 0xC7, 0x06 }, page[5..8]);
    try std.testing.expectEqual(@as(u16, @intCast(CTRL_DEBUG)), std.mem.readInt(u16, page[8..10], .little));
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, page[10..14], .little));
    // lgdt: 0F 01 16 00 01 — ModRM 0x16 = disp16 (0x15 в 16-бит это [DI]!)
    try std.testing.expectEqualSlices(u8, &.{ 0x0F, 0x01, 0x16, 0x00, 0x01 }, page[19..24]);
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, page[29..33], .little));
    // or eax, PAE: 66 0D <imm32> — без 0x66 это or ax,imm16 и рассинхрон потока.
    try std.testing.expectEqualSlices(u8, &.{ 0x66, 0x0D, 0x20, 0x00, 0x00, 0x00 }, page[36..42]);
    // moffs16 cr3: 66 A1 10 02
    try std.testing.expectEqualSlices(u8, &.{ 0x66, 0xA1, 0x10, 0x02 }, page[45..49]);
    // mov ecx, 0xC0000080 (EFER): imm32 LE — байтовый порядок ловим тестом.
    try std.testing.expectEqualSlices(u8, &.{ 0x66, 0xB9, 0x80, 0x00, 0x00, 0xC0 }, page[61..67]);
    // or eax, 0x900 (LME|NXE): 0x66 + imm32 LE.
    try std.testing.expectEqualSlices(u8, &.{ 0x66, 0x0D, 0x00, 0x09, 0x00, 0x00 }, page[69..75]);
    // or eax, 0x80000001 (PG|PE): 0x66 + imm32 LE.
    try std.testing.expectEqualSlices(u8, &.{ 0x66, 0x0D, 0x01, 0x00, 0x00, 0x80 }, page[80..86]);
    try std.testing.expectEqual(@as(u32, 4), std.mem.readInt(u32, page[94..98], .little));
    // far jump 66 EA <P+CONT_OFF> <0x08> — ищем сканом (оффсеты плавают
    // при правках, но far jump всегда последний перед GDT).
    var fj: usize = 0;
    while (fj + 8 < GDTR_OFF and !(page[fj] == 0x66 and page[fj + 1] == 0xEA)) fj += 1;
    try std.testing.expect(fj + 8 <= GDTR_OFF);
    try std.testing.expectEqual(P + CONT_OFF, std.mem.readInt(u32, page[fj + 2 ..][0..4], .little));
    try std.testing.expectEqual(@as(u16, 0x08), std.mem.readInt(u16, page[fj + 6 ..][0..2], .little));

    // GDTR: limit 0x0F, base = P+GDT_OFF; [0] null, [1] CS64 = FF FF 00 00 00 9A AF 00.
    try std.testing.expectEqual(@as(u16, 0x0F), std.mem.readInt(u16, page[@intCast(GDTR_OFF)..][0..2], .little));
    try std.testing.expectEqual(@as(u32, @intCast(P + GDT_OFF)), std.mem.readInt(u32, page[@intCast(GDTR_OFF + 2)..][0..4], .little));
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 0 }, page[@intCast(GDT_OFF)..][0..8]);
    try std.testing.expectEqualSlices(u8, &.{ 0xFF, 0xFF, 0, 0, 0, 0x9A, 0xAF, 0 }, page[@intCast(GDT_OFF + 8)..][0..8]);

    // continuation: stage:=5; started:=1; stage:=6; rsp; edi; rax; jmp rax.
    const c: usize = @intCast(CONT_OFF);
    try std.testing.expectEqualSlices(u8, &.{ 0xC7, 0x04, 0x25 }, page[c .. c + 3]);
    try std.testing.expectEqual(@as(u32, @intCast(P + CTRL_DEBUG)), std.mem.readInt(u32, page[c + 3 ..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 5), std.mem.readInt(u32, page[c + 7 ..][0..4], .little));
    try std.testing.expectEqual(@as(u32, @intCast(P + CTRL_STARTED)), std.mem.readInt(u32, page[c + 14 ..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, page[c + 18 ..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 6), std.mem.readInt(u32, page[c + 29 ..][0..4], .little));
    try std.testing.expectEqualSlices(u8, &.{ 0x48, 0x8B, 0x24, 0x25 }, page[c + 33 .. c + 37]);
    try std.testing.expectEqual(@as(u32, @intCast(P + CTRL_STACK)), std.mem.readInt(u32, page[c + 37 ..][0..4], .little));
    try std.testing.expectEqualSlices(u8, &.{ 0x8B, 0x3C, 0x25 }, page[c + 41 .. c + 44]);
    try std.testing.expectEqual(@as(u32, @intCast(P + CTRL_CPU_ID)), std.mem.readInt(u32, page[c + 44 ..][0..4], .little));
    try std.testing.expectEqualSlices(u8, &.{ 0x48, 0xA1 }, page[c + 48 .. c + 50]);
    try std.testing.expectEqual(P + CTRL_TARGET, std.mem.readInt(u64, page[c + 50 ..][0..8], .little));
    try std.testing.expectEqualSlices(u8, &.{ 0xFF, 0xE0 }, page[c + 58 .. c + 60]);
}

test "smp: writeCtrl кладёт поля на свои оффсеты" {
    var page: [4096]u8 align(8) = undefined;
    writeCtrl(&page, 0xFFFF_8880_0020_1000, 0xFFFF_8880_0080_0000, 0x12_0000, 7);
    try std.testing.expectEqual(@as(u64, 0xFFFF_8880_0020_1000), std.mem.readInt(u64, page[@intCast(CTRL_TARGET)..][0..8], .little));
    try std.testing.expectEqual(@as(u64, 0xFFFF_8880_0080_0000), std.mem.readInt(u64, page[@intCast(CTRL_STACK)..][0..8], .little));
    try std.testing.expectEqual(@as(u64, 0x12_0000), std.mem.readInt(u64, page[@intCast(CTRL_CR3)..][0..8], .little));
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, page[@intCast(CTRL_CPU_ID)..][0..4], .little));
    try std.testing.expectEqual(CTRL_MAGIC_VALUE, std.mem.readInt(u32, page[@intCast(CTRL_MAGIC)..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, page[@intCast(CTRL_STARTED)..][0..4], .little));
}

// Стаб BSP — точный побайтовый контракт: рассинхронизация длин здесь
// означает, что процессор исполняет мусор и затирает таблицы страниц
// (смоук 2026-11-29: BA F8 03 вместо BA F8 03 00 00 -> triple fault).
test "smp: handoff-стаб — побайтовая раскладка" {
    var page: [4096]u8 align(8) = undefined;
    @memset(&page, 0);
    const bi: u64 = 0xFFFF_8880_0005_C000;
    const stack: u64 = 0xFFFF_8880_0004_C000;
    const target: u64 = 0xFFFF_8880_0020_0000;
    writeHandoffStub(&page, bi, stack, target);

    const expect = [_]u8{
        0xFA,                                     // cli
        0x48, 0x89, 0xC3,                         // mov rbx, rax
        0xB9, 0x80, 0x00, 0x00, 0xC0,             // mov ecx, 0xC0000080 (EFER)
        0x0F, 0x32,                               // rdmsr
        0x0D, 0x00, 0x08, 0x00, 0x00,             // or eax, 0x800 (NXE)
        0x0F, 0x30,                               // wrmsr
        0x0F, 0x20, 0xC0,                         // mov eax, cr0
        0x0D, 0x00, 0x00, 0x01, 0x00,             // or eax, 0x10000 (WP)
        0x0F, 0x22, 0xC0,                         // mov cr0, eax
        0x0F, 0x22, 0xDB,                         // mov cr3, ebx
        0x48, 0xBF,                               // mov rdi, imm64
        0x00, 0xC0, 0x05, 0x00, 0x80, 0x88, 0xFF, 0xFF,
        0x48, 0xBC,                               // mov rsp, imm64
        0x00, 0xC0, 0x04, 0x00, 0x80, 0x88, 0xFF, 0xFF,
        0x48, 0xB8,                               // mov rax, imm64
        0x00, 0x00, 0x20, 0x00, 0x80, 0x88, 0xFF, 0xFF,
        0xFF, 0xE0,                               // jmp rax
    };
    try std.testing.expectEqualSlices(u8, &expect, page[@intCast(STUB_OFF)..][0..expect.len]);
    // Стаб обязан целиком лежать в трамплин-странице.
    try std.testing.expect(STUB_OFF + expect.len <= PAGE);
}

test "smp: icr-энкодинг INIT/SIPI" {
    const ini = icrInit(0x2A);
    try std.testing.expectEqual(@as(u32, 0x4500), ini[0]);
    try std.testing.expectEqual(@as(u32, 0x2A << 24), ini[1]);
    const sip = icrSipi(0x2A, 0x90_000);
    // DM=110 (биты 10:8) | вектор 0x90; биты 13/14 обязаны быть нулевыми.
    try std.testing.expectEqual(@as(u32, 0x690), sip[0]);
    try std.testing.expectEqual(@as(u32, 0), sip[0] & 0xC000);
    try std.testing.expectEqual(@as(u32, 0x2A << 24), sip[1]);
}

test "smp: pickTrampolinePage — non-MMIO, вне excluded, иначе NoLowPage" {
    const regions = [_]bootinfo.MemoryRegion{
        .{ .base = 0, .pages = 0x100, .kind = bootinfo.REGION_RESERVED }, // 0..1МиБ RAM
        .{ .base = 0x100_000, .pages = 0x1000, .kind = bootinfo.REGION_USABLE },
    };
    // 0x90000 свободна -> кандидат.
    const p1 = try pickTrampolinePage(&regions, &.{});
    try std.testing.expectEqual(@as(u64, 0x90_000), p1);
    // Заняли 0x90000..0x91000 -> следующий кандидат 0x80000.
    const p2 = try pickTrampolinePage(&regions, &.{.{ .start = 0x90_000, .end = 0x91_000 }});
    try std.testing.expectEqual(@as(u64, 0x80_000), p2);
    // MMIO-регион не кандидат.
    const mmio = [_]bootinfo.MemoryRegion{.{ .base = 0, .pages = 0x100, .kind = bootinfo.REGION_MMIO }};
    try std.testing.expectError(error.NoLowPage, pickTrampolinePage(&mmio, &.{}));
}
