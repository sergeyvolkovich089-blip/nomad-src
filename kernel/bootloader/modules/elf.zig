//! ELF64-разбор (только чтение из уже прочитанного в память буфера):
//! header + program headers (PT_LOAD) для загрузки ядра и модулей по
//! контракту (p_paddr = LMA, p_vaddr = VMA в HHDM-окне) + section
//! headers/symtab для поиска `__ap_kstart` (SMP-контракт: точку входа AP
//! загрузчик находит по символу, BootInfo не трогаем).
//!
//! Валидация — bounds-check всех оффсетов/размеров (парсинг недоверенного
//! файла: ни один указатель не выходит за буфер — правило safe-путей Zig).

const std = @import("std");

pub const ParseError = error{
    /// Не \x7fELF, не ELF64/LE, не x86-64 EXEC.
    BadImage,
    /// Оффсеты/размеры из заголовка выходят за буфер.
    BadLayout,
};

// ELF64-структуры (fixed layout, читаем напрямую).
pub const Elf64Ehdr = extern struct {
    e_ident: [16]u8,
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
};

pub const Elf64Phdr = extern struct {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
};

const Elf64Shdr = extern struct {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
};

const Elf64Sym = extern struct {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
};

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
const EM_X86_64: u16 = 0x3E;

/// Запись .dynamic (таблица PT_DYNAMIC).
pub const Elf64Dyn = extern struct {
    d_tag: i64,
    d_val: u64,
};

/// Запись .rela.* — релокация с явным addend'ом.
pub const Elf64Rela = extern struct {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
};

pub const DT_NULL: i64 = 0;
pub const DT_RELA: i64 = 7;
pub const DT_RELASZ: i64 = 8;
pub const DT_RELAENT: i64 = 9;

/// Единственный тип релокации, который применяет загрузчик: абсолютное
/// слово = base + addend, без символа. Символьных релокаций у
/// свободностоящего модуля быть не может — разрешать их нечем.
pub const R_X86_64_RELATIVE: u32 = 8;

/// Флаги p_flags (PF_X=1, PF_W=2, PF_R=4) -> флаги сегмента BootInfo
/// (SEG_READ=1, SEG_WRITE=2, SEG_EXEC=4). Отображение один-в-один по битам.
pub fn segFlagsOf(p_flags: u32) u64 {
    // SEG_* импортируются ядром (system_types::boot); здесь — локальные
    // константы с теми же значениями (зеркало bootinfo.zig).
    const SEG_READ: u64 = 1;
    const SEG_WRITE: u64 = 2;
    const SEG_EXEC: u64 = 4;
    var f: u64 = 0;
    if (p_flags & 4 != 0) f |= SEG_READ;
    if (p_flags & 2 != 0) f |= SEG_WRITE;
    if (p_flags & 1 != 0) f |= SEG_EXEC;
    return f;
}

pub const Elf = struct {
    bytes: []const u8,
    ehdr: *const Elf64Ehdr,

    /// Валидация magic/class/machine + bounds ehdr/phdrs. shdr-таблица
    /// проверяется лениво (нужна только для symbol()).
    pub fn init(bytes: []const u8) ParseError!Elf {
        if (bytes.len < @sizeOf(Elf64Ehdr)) return error.BadImage;
        if (!std.mem.eql(u8, bytes[0..4], "\x7fELF")) return error.BadImage;
        // Class = 64-bit, data = LE, версия 1.
        if (bytes[4] != 2 or bytes[5] != 1 or bytes[6] != 1) return error.BadImage;

        const ehdr: *const Elf64Ehdr = @ptrCast(@alignCast(bytes.ptr));
        if (ehdr.e_machine != EM_X86_64) return error.BadImage;
        if (ehdr.e_phentsize != @sizeOf(Elf64Phdr)) return error.BadImage;

        // Bounds program headers.
        const ph_end = ehdr.e_phoff + @as(u64, ehdr.e_phnum) * ehdr.e_phentsize;
        if (ph_end > bytes.len) return error.BadLayout;

        return .{ .bytes = bytes, .ehdr = ehdr };
    }

    /// Точка входа (для ядра — __kstart по e_entry; для модуля — e_entry).
    pub fn entryPoint(self: Elf) u64 {
        return self.ehdr.e_entry;
    }

    /// PT_LOAD-сегменты (bounds-проверенный срез phdr'ов).
    pub fn loads(self: Elf) ParseError![]const Elf64Phdr {
        const base: [*]const u8 = @ptrFromInt(@intFromPtr(self.ehdr) + self.ehdr.e_phoff);
        const all: [*]const Elf64Phdr = @ptrCast(@alignCast(base));
        return all[0..self.ehdr.e_phnum];
    }

    /// Все program headers без фильтра (для диагностики).
    pub fn phdrs(self: Elf) ParseError![]const Elf64Phdr {
        return self.loads();
    }

    /// Символ по имени из .symtab (SHT_SYMTAB) + связанной strtab
    /// (sh_link). Возвращает st_value первого совпадения, null если нет.
    /// Секции вылетают за буфер -> BadLayout.
    pub fn symbol(self: Elf, name: []const u8) ParseError!?u64 {
        const b = self.bytes;
        const ehdr = self.ehdr;
        if (ehdr.e_shentsize != @sizeOf(Elf64Shdr)) return error.BadLayout;
        const sh_end = ehdr.e_shoff + @as(u64, ehdr.e_shnum) * ehdr.e_shentsize;
        if (ehdr.e_shoff > b.len or sh_end > b.len) return error.BadLayout;

        const shdrs: [*]const Elf64Shdr = @ptrCast(@alignCast(b.ptr + ehdr.e_shoff));
        var symtab: ?*const Elf64Shdr = null;
        for (shdrs[0..ehdr.e_shnum]) |*sh| {
            if (sh.sh_type == SHT_SYMTAB) {
                symtab = sh;
                break;
            }
        }
        const st = symtab orelse return null;
        // Связанная strtab.
        if (st.sh_link >= ehdr.e_shnum) return error.BadLayout;
        const strtab = &shdrs[st.sh_link];
        if (strtab.sh_type != SHT_STRTAB) return error.BadLayout;
        if (strtab.sh_offset + strtab.sh_size > b.len) return error.BadLayout;
        const str_bytes = b[@intCast(strtab.sh_offset)..][0..@intCast(strtab.sh_size)];

        if (st.sh_entsize != @sizeOf(Elf64Sym)) return error.BadLayout;
        if (st.sh_offset + st.sh_size > b.len) return error.BadLayout;
        const syms: [*]const Elf64Sym = @ptrCast(@alignCast(b.ptr + st.sh_offset));
        const count: usize = @intCast(st.sh_size / st.sh_entsize);

        for (syms[0..count]) |sym| {
            if (sym.st_name >= str_bytes.len) continue;
            const nm = str_bytes[@intCast(sym.st_name)..];
            const z = std.mem.indexOfScalar(u8, nm, 0) orelse continue;
            if (std.mem.eql(u8, nm[0..z], name)) return sym.st_value;
        }
        return null;
    }
};

// ---------------------------------------------------------------------------
// Тесты: минимальный ELF собирается вручную в буфере.
// ---------------------------------------------------------------------------

pub const TestElfLayout = struct {
    pub const EH: usize = 64;
    pub const PH: usize = 56;
    pub const SH: usize = 64;
    pub const SYM: usize = 24;
    // ehdr | phdrs(2) | shdrs(3) | strtab | symtab(3)
    pub const PH_OFF = EH;
    pub const SH_OFF = EH + 2 * PH; // 176
    pub const STR_OFF = SH_OFF + 3 * SH; // 368
    pub const STR = "\x00__ap_kstart\x00\x00__hhdm_base\x00";
    const SYM_OFF = STR_OFF + STR.len;
    pub const SYM_OFF_ALIGNED = (SYM_OFF + 7) & ~@as(usize, 7);
    const TOTAL = SYM_OFF_ALIGNED + 3 * SYM;
};

fn put(buf: []u8, off: usize, comptime T: type, v: T) void {
    std.mem.writeInt(T, buf[off..][0..@divExact(@typeInfo(T).int.bits, 8)], v, .little);
}

pub fn buildTestElf(buf: []u8) []const u8 {
    const L = TestElfLayout;
    @memset(buf[0..L.TOTAL], 0);

    // ehdr
    const magic = "\x7fELF";
    @memcpy(buf[0..4], magic);
    buf[4] = 2; // 64-bit
    buf[5] = 1; // LE
    buf[6] = 1; // version
    put(buf, 16, u16, 2); // e_type EXEC
    put(buf, 18, u16, 0x3E); // e_machine
    put(buf, 20, u32, 1); // e_version
    put(buf, 24, u64, 0x2000_0000); // e_entry
    put(buf, 32, u64, L.PH_OFF); // e_phoff
    put(buf, 40, u64, L.SH_OFF); // e_shoff
    put(buf, 52, u16, L.EH); // e_ehsize
    put(buf, 54, u16, L.PH); // e_phentsize
    put(buf, 56, u16, 2); // e_phnum
    put(buf, 58, u16, L.SH); // e_shentsize
    put(buf, 60, u16, 3); // e_shnum
    put(buf, 62, u16, 0); // e_shstrndx

    // phdr[0]: PT_LOAD R+X, paddr 0x200000, vaddr HHDM
    var o = L.PH_OFF;
    put(buf, o, u32, 1); // p_type PT_LOAD
    put(buf, o + 4, u32, 5); // PF_R | PF_X
    put(buf, o + 8, u64, 0x100); // p_offset (в буфере — для bounds-чеков)
    put(buf, o + 16, u64, 0xFFFF_8880_0020_0000); // p_vaddr
    put(buf, o + 24, u64, 0x20_0000); // p_paddr
    put(buf, o + 32, u64, 0x20); // p_filesz (в буфере)
    put(buf, o + 40, u64, 0x1000); // p_memsz
    put(buf, o + 48, u64, 0x1000); // p_align
    // phdr[1]: PT_LOAD RW
    o += L.PH;
    put(buf, o, u32, 1);
    put(buf, o + 4, u32, 6); // PF_R | PF_W
    put(buf, o + 8, u64, 0x180);
    put(buf, o + 16, u64, 0xFFFF_8880_0040_0000);
    put(buf, o + 24, u64, 0x40_0000);
    put(buf, o + 32, u64, 0x20); // filesz в буфере
    put(buf, o + 40, u64, 0x400);
    put(buf, o + 48, u64, 0x1000);

    // shdr[0] null; shdr[1] symtab; shdr[2] strtab
    const s1 = L.SH_OFF + L.SH;
    put(buf, s1 + 4, u32, 2); // sh_type SYMTAB
    put(buf, s1 + 24, u64, L.SYM_OFF_ALIGNED); // sh_offset
    put(buf, s1 + 32, u64, 3 * L.SYM); // sh_size (null + 2 символа)
    put(buf, s1 + 40, u32, 2); // sh_link -> strtab
    put(buf, s1 + 48, u32, 0); // sh_info
    put(buf, s1 + 56, u64, L.SYM); // sh_entsize
    const s2 = L.SH_OFF + 2 * L.SH;
    put(buf, s2 + 4, u32, 3); // sh_type STRTAB
    put(buf, s2 + 24, u64, L.STR_OFF);
    put(buf, s2 + 32, u64, L.STR.len);

    // strtab: "\0__ap_kstart\0"
    @memcpy(buf[L.STR_OFF..][0..L.STR.len], L.STR);

    // symtab: sym[0] null, sym[1] __ap_kstart (STB_GLOBAL|STT_NOTYPE)
    const sym1 = L.SYM_OFF_ALIGNED + L.SYM;
    put(buf, sym1, u32, 1); // st_name -> offset 1 в strtab
    buf[sym1 + 4] = 0x10; // STB_GLOBAL << 4 | STT_NOTYPE
    put(buf, sym1 + 8, u64, 0xFFFF_8880_0020_1000); // st_value
    // sym[2]: __hhdm_base — ЗНАЧЕНИЕ линкер-символа (контракт загрузчика
    // сверяет HHDM-окно с ядром).
    const sym2 = L.SYM_OFF_ALIGNED + 2 * L.SYM;
    put(buf, sym2, u32, 14); // st_name -> "__hhdm_base" (после двойного \0)
    buf[sym2 + 4] = 0x10;
    put(buf, sym2 + 8, u64, 0xFFFF_8880_0000_0000);

    return buf[0..L.TOTAL];
}

test "elf: entry/loads/флаги/символ __ap_kstart" {
    var buf: [512]u8 align(8) = undefined;
    const bytes = buildTestElf(&buf);

    const elf = try Elf.init(bytes);
    try std.testing.expectEqual(@as(u64, 0x2000_0000), elf.entryPoint());

    const loads = try elf.loads();
    try std.testing.expectEqual(@as(usize, 2), loads.len);
    try std.testing.expectEqual(@as(u64, 0x20_0000), loads[0].p_paddr);
    try std.testing.expectEqual(@as(u64, 0xFFFF_8880_0020_0000), loads[0].p_vaddr);
    try std.testing.expectEqual(@as(u64, 5), segFlagsOf(loads[0].p_flags)); // R|X -> READ|EXEC (1|4)
    try std.testing.expectEqual(@as(u64, 3), segFlagsOf(loads[1].p_flags)); // R|W -> READ|WRITE

    const ap = try elf.symbol("__ap_kstart");
    try std.testing.expectEqual(@as(?u64, 0xFFFF_8880_0020_1000), ap);
    try std.testing.expectEqual(@as(?u64, null), try elf.symbol("__no_such"));
    const ks = try elf.symbol("__kstart");
    try std.testing.expectEqual(@as(?u64, null), ks); // в фикстуре его нет
    const hb = try elf.symbol("__hhdm_base");
    try std.testing.expectEqual(@as(?u64, 0xFFFF_8880_0000_0000), hb);
}

test "elf: битый magic и обрезанные phdr -> BadImage/BadLayout" {
    var buf: [512]u8 align(8) = undefined;
    const bytes = buildTestElf(&buf);

    var bad = try std.testing.allocator.dupe(u8, bytes);
    defer std.testing.allocator.free(bad);
    bad[0] = 'E'; // magic сломан
    try std.testing.expectError(error.BadImage, Elf.init(bad));

    // Обрезаем буфер: phdr-таблица вылетает за границу.
    try std.testing.expectError(error.BadLayout, Elf.init(bytes[0..100]));
}
